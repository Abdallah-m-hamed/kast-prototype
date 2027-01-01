// Moving an account to another device.
#include <map>
#include <vector>
#include <stdexcept>
#include "backup.hpp"
#include "codec.hpp"
#include "files.hpp"

namespace fs = std::filesystem;

namespace kast::storage {

namespace {

using Files = std::map<std::string, std::string>;      // relative path -> content

bool digits(const std::string& s) {
    return !s.empty() && s.size() <= 5 && s.find_first_not_of("0123456789") == std::string::npos;
}

// the only paths a backup may hold: anything else (proof states, temporary files, "..") is refused
bool allowed(const std::string& path) {
    if (path == "account") return true;
    if (path.size() < 66 || path.find_first_not_of("0123456789ABCDEF") != 64 || path[64] != '/') return false;
    const std::string rest = path.substr(65);
    for (const char* name : {"manifest", "signature", "code", "state", "roster", "voters", "secret", "approved"})
        if (rest == name) return true;
    if (rest.compare(0, 7, "shares/") == 0) return digits(rest.substr(7));
    return rest.compare(0, 8, "ballots/") == 0 && digits(rest.substr(8));
}

void add(std::string& out, const std::string& field) { out += std::to_string(field.size()) + ":" + field; }

std::string field(const std::string& in, std::size_t& at) {
    std::size_t n = 0, count = 0;
    while (at < in.size() && in[at] >= '0' && in[at] <= '9' && count < 9) { n = n * 10 + (in[at++] - '0'); ++count; }
    need(count && at < in.size() && in[at] == ':' && n <= in.size() - at - 1, "damaged data");
    const std::string out = in.substr(++at, n); at += n;
    return out;
}

Files unpack(const std::string& in) {
    Files files; std::size_t at = 0;
    need(field(in, at) == "kast-backup-1", "unknown backup version");
    while (at < in.size()) {
        const std::string path = field(in, at);
        need(allowed(path) && files.emplace(path, field(in, at)).second, "backup holds an unexpected file");
    }
    need(files.count("account"), "backup has no account");
    for (auto& [path, body] : files)                   // a manifest must belong to its folder
        if (path.size() > 65 && path.substr(65) == "manifest")
            need(election::electionId(election::decodeManifest(body)) == path.substr(0, 64), "manifest does not match");
    return files;
}
}

void saveAccount(const fs::path& root, const Account& a) {
    need(!a.name.empty() && a.signing.secret.size() == 32 && a.encryption.secret.size() == 32, "bad account");
    ownerOnly(root);
    std::string out;
    for (const std::string* f : {&a.name, &a.signing.secret, &a.signing.publicKey, &a.encryption.secret, &a.encryption.publicKey})
        add(out, *f);
    write(root / "account", out, true);
}

Account loadAccount(const fs::path& root) {
    const std::string in = read(root / "account");
    std::size_t at = 0; Account a;
    for (std::string* f : {&a.name, &a.signing.secret, &a.signing.publicKey, &a.encryption.secret, &a.encryption.publicKey})
        *f = field(in, at);
    need(at == in.size(), "damaged account file");
    return a;
}

void exportBackup(const fs::path& root, const fs::path& file, const std::string& password) {
    loadAccount(root);                                  // fails early if there is no account
    std::string out;
    add(out, "kast-backup-1");
    for (auto& f : fs::recursive_directory_iterator(root)) {
        const std::string path = f.path().lexically_relative(root).generic_string();
        if (f.is_regular_file() && allowed(path)) { add(out, path); add(out, read(f.path())); }
    }
    write(file, crypto::sealWithPassword(password, out), true);
}

void importBackup(const fs::path& root, const fs::path& file, const std::string& password) {
    need(fs::file_size(file) < 64000100, "file too large");
    const Files files = unpack(crypto::unsealWithPassword(password, read(file)));

    for (auto& [path, body] : files)                    // check everything before writing anything
        need(!fs::exists(root / path) || read(root / path) == body, "this device already has different data");

    ownerOnly(root);
    for (auto& [path, body] : files) {
        const fs::path to = root / path;
        if (fs::exists(to)) continue;
        std::vector<fs::path> dirs;
        for (fs::path d = to.parent_path(); d != root; d = d.parent_path()) dirs.push_back(d);
        for (auto d = dirs.rbegin(); d != dirs.rend(); ++d) ownerOnly(*d);
        write(to, body, true);
    }
}
}
