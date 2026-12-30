// Throwaway prototype. A shared folder (./net) stands in for the XMPP server.
#include <algorithm>
#include <ctime>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <sstream>
#include <unistd.h>
#include "toy_eg.hpp"
using namespace toy;
namespace fs = std::filesystem;
using std::string; using Nums = std::vector<u64>;
static string me;

// ---- transport: replace these four functions with QXmpp ----
static fs::path msg(const string& e, const string& type, const string& from, const string& to) {
    return fs::path("net") / e / (type + "~" + from + "~" + to);
}
static bool has(const string& e, const string& t, const string& f, const string& to) { return fs::exists(msg(e, t, f, to)); }
static string get(const string& e, const string& t, const string& f, const string& to) {
    std::ifstream in(msg(e, t, f, to)); std::stringstream s; s << in.rdbuf(); return s.str();
}
static void send(const string& e, const string& t, const string& to, const string& body) {
    auto p = msg(e, t, me, to); fs::create_directories(p.parent_path());
    std::ofstream(p.string() + ".tmp") << body; fs::rename(p.string() + ".tmp", p);
}

static string paint(const char* code, const string& s) {
    static const bool tty = isatty(1);
    return tty ? "\033[" + string(code) + "m" + s + "\033[0m" : s;
}
static void header(const string& t) { std::cout << "\n" << paint("1;36", "== " + t + " ==") << "\n\n"; }
static void good(const string& s) { std::cout << paint("32", s) << '\n'; }
static void bad(const string& s) { std::cout << paint("31", s) << '\n'; }
static string ask(const string& q) {
    std::cout << paint("1", q) << ": " << std::flush; string s;
    if (!std::getline(std::cin, s)) std::exit(0);
    return s;
}
static long number(const string& q) { try { return std::stol(ask(q)); } catch (...) { return -1; } }
static int choose(const std::vector<string>& items, const string& zero = "Back") {
    for (std::size_t i = 0; i < items.size(); ++i) std::cout << "  " << i + 1 << ") " << items[i] << '\n';
    std::cout << "  0) " << zero << '\n';
    for (;;) {
        string s = ask(">");
        if (s.empty()) return -1;
        for (std::size_t i = 0; i <= items.size(); ++i) if (s == std::to_string(i)) return int(i);
        bad("Type a number from the list.");
    }
}
static bool yes(const string& q) { std::cout << '\n' << q << '\n'; return choose({"Yes", "No"}, "Back") == 1; }
static bool validJid(const string& j) {   // exactly one @, text on both sides
    auto at = j.find('@');
    return at != string::npos && at > 0 && at + 1 < j.size() && at == j.rfind('@') && j.find_first_of("~/\\ \t") == string::npos;
}
static Nums nums(const string& s) { std::istringstream in(s); Nums v; for (u64 x; in >> x;) v.push_back(x); return v; }
static string str(const Nums& v) { string s; for (u64 x : v) s += std::to_string(x) + " "; return s; }

struct Election {
    string id, admin, title; std::vector<string> options, guardians, voters;
    int k = 0, limit = 1; std::time_t end = 0;
    int guardianId(const string& j) const {
        auto i = std::find(guardians.begin(), guardians.end(), j);
        return i == guardians.end() ? 0 : int(i - guardians.begin()) + 1;
    }
    bool eligible(const string& j) const {
        for (auto& v : voters) if (v == j || (v[0] == '@' && j.substr(j.find('@')) == v)) return true;
        return false;
    }
};
static string pack(const Election& e) {
    std::ostringstream o;
    o << e.title << '\n' << e.k << ' ' << e.limit << ' ' << e.end << '\n';
    for (auto* l : {&e.options, &e.guardians, &e.voters}) { o << l->size() << '\n'; for (auto& x : *l) o << x << '\n'; }
    return o.str();
}
static std::vector<Election> elections() {
    std::vector<Election> all;
    if (!fs::exists("net")) return all;
    for (auto& d : fs::directory_iterator("net"))
        for (auto& f : fs::directory_iterator(d)) {
            string n = f.path().filename().string();
            if (n.rfind("invite~", 0) || n.find(".tmp") != string::npos) continue;
            Election e; e.id = d.path().filename().string(); e.admin = n.substr(7, n.rfind('~') - 7);
            std::istringstream in(get(e.id, "invite", e.admin, "all")); string line;
            std::getline(in, e.title); in >> e.k >> e.limit >> e.end;
            for (auto* l : {&e.options, &e.guardians, &e.voters}) {
                std::size_t c = 0; in >> c; std::getline(in, line);
                while (c-- && std::getline(in, line)) l->push_back(line);
            }
            all.push_back(e);
        }
    return all;
}
static string packBallot(const Ballot& b) {
    Nums v;
    for (std::size_t i = 0; i < b.selections.size(); ++i) {
        auto& c = b.selections[i]; auto& p = b.bits[i];
        v.insert(v.end(), {c.a, c.b, p.c0, p.c1, p.z0, p.z1});
    }
    v.insert(v.end(), {b.sum.c, b.sum.z});
    return str(v);
}
static Ballot unpackBallot(const string& s) {
    Nums v = nums(s); Ballot b;
    if (v.size() < 2 || (v.size() - 2) % 6) return b;
    for (std::size_t i = 0; i + 2 < v.size(); i += 6) {
        b.selections.push_back({v[i], v[i + 1]});
        b.bits.push_back({v[i + 2], v[i + 3], v[i + 4], v[i + 5]});
    }
    b.sum = {v[v.size() - 2], v.back()};
    return b;
}
static bool valid(const Election& e, u64 K, const Ballot& b) {
    return verifyBallot(K, e.options.size() + e.limit, b, e.limit);
}
static u64 key(const Election& e) { return nums(get(e.id, "open", e.admin, "all")).at(0); }
static string status(const Election& e) {
    if (has(e.id, "result", e.admin, "all")) return "results ready";
    if (has(e.id, "record", e.admin, "all")) return "decrypting";
    if (has(e.id, "open", e.admin, "all")) return std::time(nullptr) < e.end ? "open" : "time over, waiting for collector";
    return "key ceremony";
}
// encrypted tally from the published record, checking every proof
static std::vector<Cipher> recordTally(const Election& e, u64& count) {
    std::vector<Cipher> t(e.options.size()); count = 0;
    std::istringstream in(get(e.id, "record", e.admin, "all")); string line;
    while (std::getline(in, line)) {
        Ballot b = unpackBallot(line);
        if (!valid(e, key(e), b)) throw std::runtime_error("bad ballot in record");
        for (std::size_t j = 0; j < t.size(); ++j) t[j] = add(t[j], b.selections[j]);
        ++count;
    }
    return t;
}

// ---- guardian ----
static void guard(const Election& e) {
    const string &id = e.id, &A = e.admin; int gid = e.guardianId(me);
    fs::path secret = fs::path("private") / me / id;
    if (!fs::exists(secret)) {
        if (!yes(e.title + ": join as guardian?")) return;
        Guardian g(gid, e.k);
        fs::create_directories(secret.parent_path()); std::ofstream(secret) << str(g.secrets());
        send(id, "commit", "all", str(g.commitments()));
    }
    Nums saved; { std::ifstream in(secret); for (u64 x; in >> x;) saved.push_back(x); }
    Guardian g(gid, saved);
    for (auto& o : e.guardians) if (!has(id, "commit", o, "all")) return;
    for (auto& o : e.guardians) if (!has(id, "share", me, o)) send(id, "share", o, std::to_string(g.shareFor(e.guardianId(o))));
    for (auto& o : e.guardians) if (!has(id, "share", o, me)) return;
    for (auto& o : e.guardians)
        if (!g.receiveShare(nums(get(id, "share", o, me)).at(0), nums(get(id, "commit", o, "all")))) {
            std::cout << "BAD SHARE from " << o << '\n'; return;
        }
    if (!has(id, "ready", me, A)) send(id, "ready", A, "ok");
    if (!has(id, "record", A, "all")) return;
    u64 count; auto t = recordTally(e, count);
    if (!has(id, "partial", me, A)) {
        if (!yes(e.title + ": record verified, " + std::to_string(count) + " ballots. Decrypt?")) return;
        Nums m; for (auto& c : t) m.push_back(g.partialDecrypt(c.a));
        send(id, "partial", A, str(m));
    }
    if (!has(id, "set", A, me)) return;
    fs::path np = secret.string() + ".nonce";
    if (!has(id, "commitment", me, A)) {
        Nums n, h, r;
        for (auto& c : t) {
            auto x = g.startProof(c.a);
            n.push_back(g.nonce()); h.push_back(commitHash(gid, x)); r.push_back(x.a); r.push_back(x.b);
        }
        std::ofstream(np) << str(n) << '\n' << str(r);
        send(id, "commitment", A, str(h));
    }
    if (has(id, "reveal_now", A, me) && !has(id, "reveal", me, A)) {
        std::ifstream in(np); string n, r; std::getline(in, n); std::getline(in, r); send(id, "reveal", A, r);
    }
    if (has(id, "challenge", A, me) && !has(id, "response", me, A) && fs::exists(np)) {
        std::ifstream in(np); string line; std::getline(in, line);
        Nums n = nums(line), c = nums(get(id, "challenge", A, me)), v;
        std::vector<int> set; for (u64 x : nums(get(id, "set", A, me))) set.push_back(int(x));
        in.close(); fs::remove(np);   // never reuse a nonce
        for (std::size_t j = 0; j < t.size(); ++j) { g.setNonce(n.at(j)); v.push_back(g.respond(c.at(j), lagrange(gid, set))); }
        send(id, "response", A, str(v));
    }
}

// ---- admin / collector ----
static void collect(const Election& e, bool closeNow) {
    const string& id = e.id;
    if (!has(id, "open", me, "all")) {
        std::vector<Nums> c;
        for (auto& g : e.guardians) { if (!has(id, "ready", g, me)) return; c.push_back(nums(get(id, "commit", g, "all"))); }
        send(id, "open", "all", std::to_string(jointKey(c)));
    }
    u64 K = key(e);
    if (!has(id, "record", me, "all")) {
        bool closing = closeNow || std::time(nullptr) >= e.end;
        std::vector<string> waiting; std::set<u64> codes; string record;
        for (auto& f : fs::directory_iterator(fs::path("net") / id)) {
            string n = f.path().filename().string();
            if (n.rfind("ballot~", 0) || n.find(".tmp") != string::npos) continue;
            waiting.push_back(n.substr(7, n.rfind('~') - 7));
        }
        std::sort(waiting.begin(), waiting.end());
        for (auto& v : waiting) {
            Ballot b = unpackBallot(get(id, "ballot", v, me));
            bool ok = e.eligible(v) && valid(e, K, b) && codes.insert(confirmationCode(b)).second;
            // ballots that arrived before the deadline count, even if collected late
            if (ok) record += packBallot(b) + "\n";
            if (!has(id, "receipt", me, v)) send(id, "receipt", v, ok ? "accepted " + std::to_string(confirmationCode(b)) : "rejected");
        }
        if (!closing) return;
        send(id, "record", "all", record);
    }
    if (has(id, "result", me, "all")) return;
    u64 count; auto t = recordTally(e, count);
    std::vector<int> set; Nums ids;
    for (auto& g : e.guardians)
        if (has(id, "partial", g, me) && int(set.size()) < e.k) { set.push_back(e.guardianId(g)); ids.push_back(set.back()); }
    if (int(set.size()) < e.k) return;
    // once chosen, the set stays fixed
    for (int i : set) if (!has(id, "set", me, e.guardians[i - 1])) {
        for (int j : set) send(id, "set", e.guardians[j - 1], str(ids));
        break;
    }
    Nums first = nums(get(id, "set", me, e.guardians[set[0] - 1])); set.assign(first.begin(), first.end());
    auto all = [&](const string& type) { for (int i : set) if (!has(id, type, e.guardians[i - 1], me)) return false; return true; };
    auto tell = [&](const string& type, const string& body) { for (int i : set) if (!has(id, type, me, e.guardians[i - 1])) send(id, type, e.guardians[i - 1], body); };
    if (!all("commitment")) return;
    tell("reveal_now", "go");
    if (!all("reveal")) return;
    Nums M(t.size(), 1), a(t.size(), 1), b(t.size(), 1), c, v(t.size(), 0);
    for (int i : set) {
        const string& g = e.guardians[i - 1];
        Nums p = nums(get(id, "partial", g, me)), r = nums(get(id, "reveal", g, me)), h = nums(get(id, "commitment", g, me));
        for (std::size_t j = 0; j < t.size(); ++j) {
            if (commitHash(i, {r.at(2 * j), r.at(2 * j + 1)}) != h.at(j)) { std::cout << "Bad reveal from " << g << '\n'; return; }
            M[j] = mul(M[j], power(p.at(j), lagrange(i, set)));
            a[j] = mul(a[j], r[2 * j]); b[j] = mul(b[j], r[2 * j + 1]);
        }
    }
    for (std::size_t j = 0; j < t.size(); ++j) c.push_back(decryptChallenge(K, t[j], a[j], b[j], M[j]));
    tell("challenge", str(c));
    if (!all("response")) return;
    for (int i : set) { Nums r = nums(get(id, "response", e.guardians[i - 1], me)); for (std::size_t j = 0; j < t.size(); ++j) v[j] = (v[j] + r.at(j)) % Q; }
    std::ostringstream out;
    for (std::size_t j = 0; j < t.size(); ++j) {
        u64 total = 0, x = 1, target = mul(t[j].b, inverse(M[j]));
        while (total <= count && x != target) { x = mul(x, G); ++total; }
        if (!verifyDecryption(K, t[j], {M[j], c[j], v[j], total})) { std::cout << "Decryption proof failed\n"; return; }
        out << e.options[j] << ": " << total << '\n';
    }
    send(id, "result", "all", out.str());
}
static void advance() {
    for (auto& e : elections()) try {
        if (e.admin == me) collect(e, false);
        if (e.guardianId(me)) guard(e);
    } catch (const std::exception& x) { std::cout << e.title << ": " << x.what() << '\n'; }
}

static void create() {
    header("Create a vote"); Election e; e.title = ask("Title");
    while (e.title.find_first_not_of(" \t") == string::npos) { bad("A title is required."); e.title = ask("Title"); }
    auto list = [](const string& what, std::size_t least, bool jid, bool domain) {
        std::vector<string> v;
        std::cout << '\n' << what << "s, one per line (at least " << least << "):\n";
        for (;;) {
            string s = ask(what + (v.size() < least ? "" : " (empty to finish)"));
            auto from = s.find_first_not_of(" \t");
            s = from == string::npos ? "" : s.substr(from, s.find_last_not_of(" \t") - from + 1);
            if (s.empty()) {
                if (v.size() >= least) return v;
                bad("Add at least " + std::to_string(least - v.size()) + " more.");
                continue;
            }
            bool ok = !jid || validJid(s) || (domain && s.size() > 1 && s[0] == '@' && s.find('@', 1) == string::npos);
            if (!ok) bad(domain ? "Use name@server or @domain." : "Use name@server.");
            else if (std::find(v.begin(), v.end(), s) != v.end()) bad("Already added.");
            else v.push_back(s);
        }
    };
    auto between = [](const string& q, long low, long high) {
        for (;;) {
            long n = number(q + " (" + std::to_string(low) + "-" + std::to_string(high) + ")");
            if (n >= low && n <= high) return n;
            bad("Enter a number from " + std::to_string(low) + " to " + std::to_string(high) + ".");
        }
    };
    e.options = list("Option", 2, false, false);
    e.guardians = list("Guardian JID", 1, true, false);
    e.voters = list("Voter JID or @domain", 1, true, true);
    std::cout << '\n';
    e.k = int(between("Guardians needed to decrypt", 1, long(e.guardians.size())));
    e.limit = int(between("Max selections per voter", 1, long(e.options.size())));
    long minutes = between("Open for how many minutes", 1, 525600);
    e.end = std::time(nullptr) + minutes * 60;
    send("v" + std::to_string(randomQ()), "invite", "all", pack(e));
    good("Created. Waiting for guardians.");
}
static void vote(const Election& e) {
    header(e.title);
    if (status(e) != "open" || has(e.id, "ballot", me, e.admin)) {
        std::cout << (has(e.id, "receipt", e.admin, me) ? "Receipt: " + get(e.id, "receipt", e.admin, me) : has(e.id, "ballot", me, e.admin) ? "Sent, waiting for collector" : "Voting is not open") << '\n';
        if (has(e.id, "result", e.admin, "all")) std::cout << get(e.id, "result", e.admin, "all");
        return;
    }
    for (std::size_t i = 0; i < e.options.size(); ++i) std::cout << "  " << i + 1 << ") " << e.options[i] << '\n';
    std::istringstream in(ask("Choose up to " + std::to_string(e.limit) + " (e.g. 1 3, empty = blank)"));
    std::vector<int> v(e.options.size() + e.limit, 0); int used = 0;
    for (long x; in >> x;) {
        if (x < 1 || x > long(e.options.size()) || v[x - 1] || used == e.limit) { bad("Invalid selection"); return; }
        v[x - 1] = 1; ++used;
    }
    if (!in.eof()) { bad("Invalid selection"); return; }
    for (int i = used; i < e.limit; ++i) v[e.options.size() + i - used] = 1;   // placeholders
    auto enc = encryptSelections(key(e), v);
    std::cout << "Confirmation code: " << confirmationCode(enc.ballot) << '\n';
    std::cout << "\nWhat now?\n";
    int c = choose({"Cast this ballot", "Challenge (check the encryption)"}, "Cancel");
    if (c == 2) {
        bool ok = enc.ballot.selections.size() == v.size();
        for (std::size_t i = 0; ok && i < v.size(); ++i)
            ok = enc.ballot.selections[i].b == mul(power(G, v[i]), power(key(e), enc.nonces[i]));
        std::cout << (ok ? "Encryption matches your choices. " : "MISMATCH! ") << "Ballot discarded, vote again.\n";
    } else if (c == 1 && status(e) == "open") {
        send(e.id, "ballot", e.admin, packBallot(enc.ballot)); good("Sent. Your vote counts once the receipt says accepted.");
    } else bad("Not sent.");
}
static void monitor(const Election& e) {
    header(e.title);
    int ballots = 0, waiting = 0;
    for (auto& f : fs::directory_iterator(fs::path("net") / e.id)) {
        string n = f.path().filename().string();
        if (n.rfind("ballot~", 0) || n.find(".tmp") != string::npos) continue;
        ++ballots; if (!has(e.id, "receipt", e.admin, n.substr(7, n.rfind('~') - 7))) ++waiting;
    }
    std::cout << "Status : " << paint("33", status(e)) << "\nBallots: " << ballots << " (" << waiting << " waiting for collector)\n\nGuardians:\n";
    for (auto& g : e.guardians)
        std::cout << "  " << g << ": " << (has(e.id, "response", g, e.admin) ? "decryption done" : has(e.id, "partial", g, e.admin) ? "partial sent" :
            has(e.id, "ready", g, e.admin) ? "key ready" : has(e.id, "commit", g, "all") ? "joined" : "not yet") << '\n';
    if (has(e.id, "result", e.admin, "all")) std::cout << get(e.id, "result", e.admin, "all");
    else if (e.admin == me && status(e) == "open" && yes("Close voting now?")) collect(e, true);
}

int main() {
    header("KAST prototype (NOT SECURE)");
    std::cout << "Encrypted voting over a local test folder.\n\n";
    do me = ask("Your JID (like name@server)"); while (!validJid(me));
    for (;;) {
        advance();
        header("Main menu - " + me);
        int c = choose({"Available votes", "Create a vote", "Created votes", "Guarded votes"}, "Quit");
        if (c == 0) return 0;
        if (c == -1) continue;   // Enter = refresh
        if (c == 2) { create(); continue; }
        advance();
        std::vector<Election> l;
        std::vector<string> names;
        for (auto& e : elections())
            if (c == 1 ? e.eligible(me) : c == 3 ? e.admin == me : e.guardianId(me) > 0) {
                l.push_back(e);
                names.push_back(e.title + "  " + paint("33", "[" + status(e) + "]"));
            }
        header(c == 1 ? "Available votes" : c == 3 ? "Created votes" : "Guarded votes");
        if (l.empty()) { std::cout << "Nothing here yet.\n"; continue; }
        int n = choose(names);
        if (n < 1) continue;
        try { if (c == 1) vote(l[n - 1]); else monitor(l[n - 1]); }
        catch (const std::exception& x) { bad(x.what()); }
        ask("\nPress Enter to go back");
    }
}
