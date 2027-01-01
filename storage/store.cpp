// Files on disk (POSIX). Every write is complete or absent.
#include <fcntl.h>
#include <unistd.h>
#include <algorithm>
#include <fstream>
#include <sstream>
#include <stdexcept>
#include "codec.hpp"
#include "store.hpp"

namespace fs = std::filesystem;

namespace kast::storage {

namespace {

void need(bool ok, const char* why) {
    if (!ok) throw std::runtime_error(why);
}

Blob read(const fs::path& p) {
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
void write(const fs::path& p, const Blob& body, bool once) {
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

Store::Store(const fs::path& root, const election::Manifest& m, const Blob& adminSignature) {
    need(election::checkManifest(m, adminSignature), "manifest is not signed by its admin");
    ownerOnly(root);
    dir = root / election::electionId(m);
    ownerOnly(dir); ownerOnly(dir / "ballots"); ownerOnly(dir / "shares");
    if (!fs::exists(dir / "manifest")) write(dir / "manifest", election::encode(m), true);
    need(election::electionId(manifest()) == dir.filename().string(), "stored manifest was changed");
    if (!fs::exists(dir / "state")) write(dir / "state", election::name(election::State::Created), true);
}

election::Manifest Store::manifest() const { return election::decodeManifest(read(dir / "manifest")); }

election::State Store::state() const { return election::parseState(read(dir / "state")); }

void Store::move(election::State to) {
    need(election::canMove(state(), to), "this step is not allowed in the current state");
    need(to != election::State::Open || fs::exists(dir / "voters"), "lock the voter list before opening");
    write(dir / "state", election::name(to), false);
}

void Store::saveSecret(const Blob& secret) { write(dir / "secret", secret, true); }

Blob Store::secret() const { return read(dir / "secret"); }

void Store::saveProofState(const Blob& state) { write(dir / "proof", state, true); }

Blob Store::takeProofState() {
    const fs::path taken = dir / "proof.used";
    need(::rename((dir / "proof").c_str(), taken.c_str()) == 0, "no unused proof state");   // only one caller wins
    const Blob out = read(taken);
    need(::unlink(taken.c_str()) == 0, "cannot delete proof state");
    syncDir(dir);
    return out;
}

void Store::saveShare(const election::SealedShare& s) {
    need(s.from >= 1 && s.from <= 100, "unknown sender");
    write(dir / "shares" / std::to_string(s.from), election::encode(s), true);
}

election::SealedShare Store::share(int from) const {
    return election::decodeSealedShare(read(dir / "shares" / std::to_string(from)));
}

election::Roster Store::roster() const {
    if (!fs::exists(dir / "roster")) return {};
    return election::decodeRoster(read(dir / "roster"));
}

void Store::saveRoster(const election::Roster& r) {
    need(!fs::exists(dir / "voters") && state() < election::State::Open, "the voter list is closed");
    write(dir / "roster", election::encode(r), false);
}

election::Signed Store::voterList() const { return election::decodeSigned(read(dir / "voters")); }

election::Signed Store::lockVoters(const Blob& adminSecret) {
    need(state() < election::State::Open, "too late to lock the list");
    const auto list = election::signVoterList(manifest(), roster().voters, adminSecret);
    write(dir / "voters", election::encode(list), true);
    return list;
}

election::Signed Store::approve(const election::Board& board, const std::vector<election::Ballot>& record,
                                int guardian, const Blob& guardianSecret) {
    Blob approved = fs::exists(dir / "approved") ? read(dir / "approved") : "";
    const bool first = approved.empty();
    auto out = election::approveRecord(manifest(), board, record, guardian, guardianSecret, approved);
    if (first) write(dir / "approved", approved, true);
    return out;
}

void Store::acceptBallot(const std::vector<election::Signed>& commitments, const election::Ballot& b) {
    need(state() == election::State::Open, "voting is not open");
    need(election::checkBallot(manifest(), {commitments, voterList()}, b), "ballot rejected");
    write(dir / "ballots" / std::to_string(b.voter), election::encode(b), true);
}

std::vector<election::Ballot> Store::ballots() const {
    std::vector<election::Ballot> out;
    for (auto& f : fs::directory_iterator(dir / "ballots"))
        if (f.path().extension().empty())           // skips unfinished temporary files
            out.push_back(election::decodeBallot(read(f.path())));
    std::sort(out.begin(), out.end(), [](auto& a, auto& b) { return a.voter < b.voter; });
    return out;
}
}
