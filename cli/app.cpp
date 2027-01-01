// What each command does. Election rules live in election/, disk in storage/, network in net/.
#include <algorithm>
#include <cstdlib>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <sstream>
#include <stdexcept>
#include "app.hpp"
#include "backup.hpp"
#include "codec.hpp"
#include "files.hpp"
#include "join.hpp"
#include "store.hpp"
#include "terminal.hpp"
#include "xmpp.hpp"

namespace fs = std::filesystem;

namespace kast::cli {

using namespace kast::election;
using kast::storage::need;
using kast::storage::read;
using kast::storage::write;
using kast::storage::ownerOnly;
namespace kc = kast::crypto;

std::string Args::get(const std::string& name, const std::string& other) const {
    auto it = options.find(name);
    return it == options.end() ? other : it->second.back();
}

namespace {

// ------------------------------------------------------------------ account and settings

fs::path home() {
    if (const char* h = std::getenv("KAST_HOME")) return h;
    const char* user = std::getenv("HOME");
    need(user, "HOME is not set");
    return fs::path(user) / ".local/share/kast";
}

bool goodJid(const std::string& s) {                   // also used as a folder name
    const auto at = s.find('@');
    if (s.size() > 200 || at == std::string::npos || at == 0 || at + 1 >= s.size() || s.find('@', at + 1) != std::string::npos
        || s[0] == '.') return false;
    return std::all_of(s.begin(), s.end(), [](unsigned char c) { return std::isalnum(c) || std::string("@._-+").find(c) != std::string::npos; });
}

struct Session { fs::path root; storage::Account me; std::string host, ca; int port; };

std::string currentJid() {
    const fs::path p = home() / "current";
    return fs::exists(p) ? read(p) : "";
}

Session session() {
    const std::string jid = currentJid();
    need(goodJid(jid), "not logged in: run 'kast register' or 'kast login <jid>'");
    Session s{home() / jid, storage::loadAccount(home() / jid), "", "", 5222};
    std::istringstream config(read(s.root / "config"));
    std::string port;
    std::getline(config, s.host); std::getline(config, port); std::getline(config, s.ca);
    s.port = std::stoi(port);
    return s;
}

std::string password() {
    if (const char* p = std::getenv("KAST_PASSWORD")) return p;     // for scripts and tests
    return askPassword("XMPP password: ");
}

std::unique_ptr<net::Connection> connect(const Session& s) {
    return std::make_unique<net::Connection>(net::Login{s.me.name, password(), s.host, s.port, s.ca});
}

// server settings from the options, then signs in once to check them
void useServer(const std::string& jid, const Args& a) {
    const fs::path root = home() / jid;
    std::string host = "", port = "5222", ca = "";
    if (fs::exists(root / "config")) {
        std::istringstream config(read(root / "config"));
        std::getline(config, host); std::getline(config, port); std::getline(config, ca);
    }
    host = a.get("host", host); port = a.get("port", port); ca = a.get("ca", ca);
    if (!ca.empty()) ca = fs::absolute(ca).string();
    need(!port.empty() && port.size() < 6 && port.find_first_not_of("0123456789") == std::string::npos, "bad port");
    need((host + ca).find('\n') == std::string::npos, "bad setting");
    net::Connection check(net::Login{jid, password(), host, std::stoi(port), ca});
    write(root / "config", host + "\n" + port + "\n" + ca + "\n", false);
    write(home() / "current", jid, false);
}

std::string toHex(const std::string& raw) {
    static const char* digits = "0123456789ABCDEF";
    std::string out; for (unsigned char c : raw) { out += digits[c >> 4]; out += digits[c & 15]; }
    return out;
}

std::string fromHex(const std::string& s) {
    auto value = [](char c) { return c >= '0' && c <= '9' ? c - '0' : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1; };
    need(s.size() % 2 == 0, "bad key");
    std::string out;
    for (std::size_t i = 0; i < s.size(); i += 2) {
        need(value(s[i]) >= 0 && value(s[i + 1]) >= 0, "bad key");
        out += char(value(s[i]) * 16 + value(s[i + 1]));
    }
    return out;
}

std::string fingerprint(const std::string& key) { return kc::sha256Hex(key).substr(0, 16); }

// kast:card?jid=..&sign=..&enc=..  (public keys only)
Person parseCard(const std::string& text) {
    const auto j = text.find("kast:card?jid="), s = text.find("&sign="), e = text.find("&enc=");
    need(j == 0 && s != std::string::npos && e != std::string::npos && s < e, "not a KAST card");
    Person p{text.substr(14, s - 14), fromHex(text.substr(s + 6, e - s - 6)), fromHex(text.substr(e + 5))};
    need(goodJid(p.name) && p.publicKey.size() == 32 && p.encryptKey.size() == 32, "bad KAST card");
    return p;
}

// ------------------------------------------------------------------ elections on disk

struct Election {
    Manifest m; Blob signature; std::string id;
    std::unique_ptr<storage::Store> store;
};

std::vector<std::string> electionIds(const Session& s) {
    std::vector<std::string> out;
    for (auto& f : fs::directory_iterator(s.root))
        if (f.is_directory() && f.path().filename().string().size() == 64 && fs::exists(f.path() / "signature"))
            out.push_back(f.path().filename().string());
    std::sort(out.begin(), out.end());
    return out;
}

// an id or its first 6 or more characters
Election open(const Session& s, const std::string& start) {
    need(start.size() >= 6, "give at least 6 characters of the election id");
    std::vector<std::string> found;
    for (auto& id : electionIds(s))
        if (id.compare(0, start.size(), start) == 0) found.push_back(id);
    need(found.size() == 1, found.empty() ? "no such election" : "that matches more than one election");
    Election e;
    e.id = found[0];
    e.m = decodeManifest(read(s.root / e.id / "manifest"));
    e.signature = read(s.root / e.id / "signature");
    e.store = std::make_unique<storage::Store>(s.root, e.m, e.signature);
    return e;
}

bool isAdmin(const Session& s, const Manifest& m) { return m.admin.publicKey == s.me.signing.publicKey; }

void needAdmin(const Session& s, const Manifest& m) { need(isAdmin(s, m), "only the election admin can do this"); }

std::string nodeName(const std::string& id, const std::string& what) { return "kast:" + id + ":" + what; }

std::string value(const Args& a, const std::string& name, const std::string& prompt, const std::string& other = "") {
    if (a.options.count(name)) return a.get(name);
    if (!a.get("yes").empty() && !other.empty()) return other;
    const std::string v = ask(prompt + (other.empty() ? "" : " [" + other + "]") + ": ");
    return v.empty() ? other : v;
}

int number(const std::string& s, int least, int most) {
    need(!s.empty() && s.size() < 6 && s.find_first_not_of("0123456789") == std::string::npos, "not a number");
    const int n = std::stoi(s);
    need(n >= least && n <= most, "number out of range");
    return n;
}

std::vector<std::string> list(const Args& a, const std::string& name, const std::string& prompt) {
    if (a.options.count(name)) return a.options.at(name);
    std::vector<std::string> out;
    for (;;) {
        const std::string v = ask(prompt + " (empty line to finish): ");
        if (v.empty()) return out;
        out.push_back(v);
    }
}

// join requests wait on the server until the admin signs in; every one of them is handled here
void receiveRequests(const Session& s) {
    auto server = connect(s);
    for (;;) {
        net::Incoming in;
        try { in = server->receive(3000); }
        catch (const std::exception&) { return; }                   // nothing more arrived
        try {
            const JoinRequest r = decodeJoinRequest(in.data);
            need(r.election.size() == 64, "bad request");
            Election e = open(s, r.election);
            needAdmin(s, e.m);
            Roster roster = e.store->roster();
            const JoinResult result = join(e.m, roster, r, in.from, std::time(nullptr));
            e.store->saveRoster(roster);
            std::cout << safe(in.from) << (result == JoinResult::Joined ? " joined " : " asks to join ") << safe(e.m.title) << '\n';
        }
        catch (const std::exception& error) { std::cout << "ignored a message from " << safe(in.from) << ": " << safe(error.what()) << '\n'; }
    }
}
}

// ------------------------------------------------------------------ commands: account

void registerAccount(const Args& a) {
    const std::string jid = a.words.size() > 1 ? a.words[1] : ask("XMPP address (JID): ");
    need(goodJid(jid), "that is not a usable JID");
    need(!fs::exists(home() / jid / "account"), "this account already has keys here: use 'kast login'");
    std::cout << "The XMPP account must already exist on the server.\n"
                 "On your own Prosody: sudo prosodyctl adduser " << jid << '\n';
    ownerOnly(home()); ownerOnly(home() / jid);
    useServer(jid, a);
    storage::saveAccount(home() / jid, {jid, kc::newSigningKey(), kc::newEncryptionKey()});
    std::cout << "Registered. Your keys are stored on this device: make a backup with 'kast account export'.\n";
}

void login(const Args& a) {
    const std::string jid = a.words.size() > 1 ? a.words[1] : ask("XMPP address (JID): ");
    need(goodJid(jid) && fs::exists(home() / jid / "account"), "no keys for this account here: register or import first");
    useServer(jid, a);
    std::cout << "Logged in as " << jid << '\n';
}

void logout() {
    fs::remove(home() / "current");
    std::cout << "Logged out. Your keys stay on this device.\n";
}

void status() {
    if (currentJid().empty()) { std::cout << "Not logged in.\n"; return; }
    const Session s = session();
    std::cout << "Account:  " << s.me.name << "\nKey:      " << fingerprint(s.me.signing.publicKey)
              << "\nServer:   " << (s.host.empty() ? "from the JID" : safe(s.host)) << ':' << s.port
              << "\nElections: " << electionIds(s).size()
              << "\nThe password is not stored: it is asked when the server is needed.\n";
}

void card() {
    const Session s = session();
    std::cout << "kast:card?jid=" << s.me.name << "&sign=" << toHex(s.me.signing.publicKey)
              << "&enc=" << toHex(s.me.encryption.publicKey) << '\n';
}

void exportAccount(const std::string& file) {
    const Session s = session();
    const std::string one = askPassword("Backup password (12 characters or more): ");
    need(one == askPassword("Repeat it: "), "the passwords differ");
    storage::exportBackup(s.root, file, one);
    std::cout << "Saved " << safe(file) << '\n';
}

void importAccount(const std::string& jid, const std::string& file) {
    need(goodJid(jid), "that is not a usable JID");
    const std::string secret = askPassword("Backup password: ");
    ownerOnly(home());
    storage::importBackup(home() / jid, file, secret);
    need(storage::loadAccount(home() / jid).name == jid, "the backup belongs to another JID");
    std::cout << "Imported. Now run: kast login " << jid << " (with --host and --ca if your server needs them)\n";
}

// ------------------------------------------------------------------ commands: elections

void createElection(const Args& a) {
    const Session s = session();
    Manifest m;
    m.title = value(a, "title", "Election title");
    need(!m.title.empty(), "a title is needed");
    m.admin = {s.me.name, s.me.signing.publicKey};

    Question q;
    q.text = value(a, "question", "Question");
    q.options = list(a, "option", "Option");
    q.limit = number(value(a, "limit", "How many options may a voter pick", "1"), 1, 100);
    m.questions = {q};

    for (auto& c : list(a, "guardian", "Guardian card (from 'kast account card')")) m.guardians.push_back(parseCard(c));
    const int n = int(m.guardians.size());
    need(n > 0, "at least one guardian is needed");
    m.threshold = number(value(a, "threshold", "Guardians needed to decrypt", std::to_string(n / 2 + 1)), 1, n);

    const std::string mode = value(a, "mode", "Joining: approval or automatic", "approval");
    need(mode == "approval" || mode == "automatic", "choose approval or automatic");
    m.join.mode = mode == "approval" ? JoinMode::Approval : JoinMode::Automatic;
    m.join.maxVoters = number(value(a, "max", "Most voters", "100"), 2, 10000);
    m.minBallots = number(value(a, "min-ballots", "Fewest ballots that may be decrypted", "2"), 2, m.join.maxVoters);
    m.join.expires = 0;
    if (m.join.mode == JoinMode::Automatic) {
        m.join.domain = value(a, "domain", "Allowed server domain");
        m.join.expires = std::time(nullptr) + 86400LL * number(value(a, "days", "Days the link works", "7"), 1, 365);
    }
    const std::string code = kc::randomHex(16);
    m.join.codeHash = kc::sha256Hex(code);

    const Blob signature = signManifest(m, s.me.signing.secret);
    const std::string id = electionId(m);
    auto server = connect(s);                       // fail before anything is written
    server->publish(nodeName(id, "manifest"), encode(Signed{encode(m), signature}));

    storage::Store store(s.root, m, signature);
    write(s.root / id / "signature", signature, true);
    write(s.root / id / "code", code, true);
    store.move(State::Configured);
    store.move(State::GuardianRegistration);
    std::cout << "Created election " << id.substr(0, 12) << "\nJoin link (share it with voters only):\n" << makeLink(m, code) << '\n';
}

void listElections() {
    const Session s = session();
    const auto ids = electionIds(s);
    if (ids.empty()) std::cout << "No elections yet.\n";
    for (auto& id : ids) {
        const Manifest m = decodeManifest(read(s.root / id / "manifest"));
        std::cout << id.substr(0, 12) << "  " << (isAdmin(s, m) ? "admin " : "member") << "  " << safe(m.title) << '\n';
    }
}

void showElection(const std::string& id) {
    const Session s = session();
    const Election e = open(s, id);
    std::cout << "Id:        " << e.id << "\nTitle:     " << safe(e.m.title)
              << "\nAdmin:     " << safe(e.m.admin.name) << "  key " << fingerprint(e.m.admin.publicKey) << '\n';
    if (isAdmin(s, e.m)) std::cout << "State:     " << name(e.store->state()) << '\n';
    std::cout << "Guardians: " << e.m.threshold << " of " << e.m.guardians.size() << " needed\n";
    for (auto& g : e.m.guardians) std::cout << "  " << safe(g.name) << "  key " << fingerprint(g.publicKey) << '\n';
    for (auto& q : e.m.questions) {
        std::cout << "Question:  " << safe(q.text) << " (pick up to " << q.limit << ")\n";
        for (auto& o : q.options) std::cout << "  - " << safe(o) << '\n';
    }
}

void showLink(const std::string& id) {
    const Session s = session();
    const Election e = open(s, id);
    needAdmin(s, e.m);
    std::cout << makeLink(e.m, read(s.root / e.id / "code")) << '\n';
}

void joinElection(const std::string& text, bool yes) {
    const Session s = session();
    const JoinLink link = parseLink(text);
    auto server = connect(s);
    const Signed got = decodeSigned(server->fetch(link.admin, nodeName(link.election, "manifest")));
    const Manifest m = decodeManifest(got.body);
    need(matchesLink(link, m, got.signature), "the downloaded election does not match the link");
    std::cout << "Title: " << safe(m.title) << "\nAdmin: " << safe(m.admin.name) << "  key " << fingerprint(m.admin.publicKey) << '\n';
    if (!yes && !confirm("Ask to join?")) return;

    storage::Store store(s.root, m, got.signature);
    if (!fs::exists(s.root / link.election / "signature")) write(s.root / link.election / "signature", got.signature, true);
    server->send(link.admin, encode(makeJoinRequest(link, s.me.name, s.me.signing.publicKey, s.me.signing.secret)));
    std::cout << "Request sent. Later, run: kast elections check " << link.election.substr(0, 12) << '\n';
}

void requests(const std::string& id) {
    const Session s = session();
    { const Election e = open(s, id); needAdmin(s, e.m); }
    receiveRequests(s);
    const Election e = open(s, id);
    const Roster r = e.store->roster();
    std::cout << "Voters (" << r.voters.size() << "):\n";
    for (auto& p : r.voters) std::cout << "  " << safe(p.name) << "  key " << fingerprint(p.publicKey) << '\n';
    std::cout << "Waiting (" << r.pending.size() << "):\n";
    for (auto& p : r.pending) std::cout << "  " << safe(p.name) << "  key " << fingerprint(p.publicKey) << '\n';
}

void decide(const std::string& id, const std::string& jid, bool accept) {
    const Session s = session();
    Election e = open(s, id);
    needAdmin(s, e.m);
    Roster r = e.store->roster();
    if (accept) approve(e.m, r, jid); else reject(r, jid);
    e.store->saveRoster(r);
    std::cout << safe(jid) << (accept ? " approved\n" : " rejected\n");
}

void lockVoters(const std::string& id, bool yes) {
    const Session s = session();
    Election e = open(s, id);
    needAdmin(s, e.m);
    const std::size_t count = e.store->roster().voters.size();
    if (!fs::exists(s.root / e.id / "voters") && count < std::size_t(e.m.minBallots))
        throw std::runtime_error("at least " + std::to_string(e.m.minBallots) + " approved voters are needed, there are "
                                 + std::to_string(count));
    auto server = connect(s);
    Signed list;
    if (fs::exists(s.root / e.id / "voters")) list = e.store->voterList();       // publishing failed before: retry
    else {
        std::cout << count << " voters. Nobody can be added or removed after this.\n";
        if (!yes && !confirm("Lock the voter list?")) return;
        list = e.store->lockVoters(s.me.signing.secret);
    }
    server->publish(nodeName(e.id, "voters"), encode(list));
    std::cout << "Voter list locked and published.\n";
}

void checkList(const std::string& id) {
    const Session s = session();
    const Election e = open(s, id);
    auto server = connect(s);
    const std::vector<Person> voters = openVoterList(e.m, decodeSigned(server->fetch(e.m.admin.name, nodeName(e.id, "voters"))));
    const bool in = std::any_of(voters.begin(), voters.end(), [&](const Person& p) {
        return p.name == s.me.name && p.publicKey == s.me.signing.publicKey; });
    std::cout << voters.size() << " voters on the signed list. You are " << (in ? "ON it.\n" : "NOT on it.\n");
}
}
