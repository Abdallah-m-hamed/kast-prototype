// Safe file writing (POSIX).
#include <fcntl.h>
#include <unistd.h>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include "files.hpp"

namespace fs = std::filesystem;

namespace kast::storage {


void need(bool ok, const char* why) {
    if (!ok) throw std::runtime_error(why);
}

std::string read(const fs::path& p) {
    std::ifstream in(p, std::ios::binary); need(bool(in), "cannot read a stored file");
    std::stringstream s; s << in.rdbuf(); return s.str();
}

void syncDir(const fs::path& d) {
    int fd = ::open(d.c_str(), O_RDONLY);
    need(fd >= 0, "cannot open directory");
    bool ok = ::fsync(fd) == 0; ::close(fd);
    need(ok, "cannot sync directory");
}

// once: fail if the file already exists
void write(const fs::path& p, const std::string& body, bool once) {
    std::string tmp = p.string() + ".XXXXXX";
    int fd = ::mkstemp(&tmp[0]);                    // created with mode 0600
    need(fd >= 0, "cannot create a file");
    bool ok = true;
    for (std::size_t done = 0; ok && done < body.size();) {
        auto n = ::write(fd, body.data() + done, body.size() - done);
        ok = n > 0; if (ok) done += std::size_t(n);
    }
    ok = ok && ::fsync(fd) == 0;
    ::close(fd);
    if (ok) ok = once ? ::link(tmp.c_str(), p.c_str()) == 0 : ::rename(tmp.c_str(), p.c_str()) == 0;
    ::unlink(tmp.c_str());
    need(ok, once ? "already stored, or cannot write" : "cannot write");
    syncDir(p.parent_path());
}

void ownerOnly(const fs::path& d) {
    fs::create_directories(d);
    fs::permissions(d, fs::perms::owner_all, fs::perm_options::replace);
}
}
