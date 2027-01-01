// Needs a running XMPP server and two accounts. Settings come from the environment.
#include <QCoreApplication>
#include <cstdlib>
#include <ctime>
#include <iostream>
#include "codec.hpp"
#include "join.hpp"
#include "xmpp.hpp"
using namespace kast::election;
using kast::net::Connection;
using kast::net::Login;
namespace kc = kast::crypto;

static int passed = 0, failed = 0;
static void check(bool ok, const char* name) {
    (ok ? passed : failed)++;
    std::cout << (ok ? "PASS  " : "FAIL  ") << name << std::endl;
}
static std::string env(const char* name, const std::string& other = "") {
    const char* v = std::getenv(name); return v ? v : other;
}
static bool refused(const Login& l) {
    try { Connection c(l); }
    catch (const std::exception& e) { std::cout << "      (" << e.what() << ")\n"; return true; }
    return false;
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    const Login a{env("KAST_A", "alice@localhost"), env("KAST_A_PASS"), env("KAST_HOST", "localhost"), 5222, env("KAST_CA")};
    const Login b{env("KAST_B", "bob@localhost"), env("KAST_B_PASS"), a.host, a.port, a.caFile};
    if (a.password.empty() || b.password.empty()) { std::cout << "set KAST_A_PASS and KAST_B_PASS\n"; return 2; }
    try {
        // good logins first: a later refusal is then caused by the one thing that was changed
        Connection alice(a), bob(b);
        check(true, "both accounts signed in");
        Login bad = a; bad.password += "x";
        check(refused(bad), "wrong password is refused");
        if (!a.caFile.empty()) { Login noCa = a; noCa.caFile.clear(); check(refused(noCa), "untrusted certificate is refused"); }

        // alice: admin and guardian 1. bob: guardian 2 and voter
        auto cb = kc::makeOpenSslBackend();
        auto admin = kc::newSigningKey(), g1 = kc::newSigningKey(), g2 = kc::newSigningKey(), voter = kc::newSigningKey();
        auto e1 = kc::newEncryptionKey(), e2 = kc::newEncryptionKey();
        const std::string code = kc::randomHex(16);
        Manifest m{"net test " + std::to_string(std::time(nullptr)), {a.jid, admin.publicKey},
                   {{a.jid, g1.publicKey, e1.publicKey}, {b.jid, g2.publicKey, e2.publicKey}},
                   {{"Q", {"yes", "no"}, 1}}, 2, 2, {JoinMode::Approval, "", 0, 10, kc::sha256Hex(code)}};
        const std::string node = "kast:" + electionId(m) + ":";
        const kc::Setup s{electionId(m), 2, 2};
        const Blob s1 = cb->newSecret(2), s2 = cb->newSecret(2);

        alice.publish(node + "manifest", encode(Signed{encode(m), signManifest(m, admin.secret)}));
        alice.publish(node + "commitments", encode(signCommitments(m, 1, cb->publicCommitments(s, 1, s1), g1.secret)));
        bob.publish(node + "commitments", encode(signCommitments(m, 2, cb->publicCommitments(s, 2, s2), g2.secret)));

        const JoinLink link = parseLink(makeLink(m, code));
        const Signed got = decodeSigned(bob.fetch(link.admin, "kast:" + link.election + ":manifest"));
        const Manifest seen = decodeManifest(got.body);
        check(matchesLink(link, seen, got.signature), "manifest downloaded and matches the link");

        const std::vector<Signed> c{decodeSigned(bob.fetch(a.jid, node + "commitments")),
                                    decodeSigned(alice.fetch(b.jid, node + "commitments"))};
        check(jointKey(seen, c) == jointKey(m, c), "commitments downloaded and verified");

        const JoinRequest r = makeJoinRequest(link, b.jid, voter.publicKey, voter.secret);
        Signed wire{r.voter.publicKey, r.signature};
        bob.send(a.jid, encode(wire));
        const auto asked = alice.receive(15000);
        const Signed w = decodeSigned(asked.data);
        Roster roster;
        const JoinRequest rebuilt{link.election, {asked.from, w.body}, code, w.signature};
        check(join(m, roster, rebuilt, asked.from, std::time(nullptr)) == JoinResult::Waiting, "join request arrives from bob");

        const Blob share = cb->shareFor(s1, 2);
        alice.send(b.jid, encode(sealShare(m, 1, 2, share, g1.secret)));
        bool opened = false;
        for (int i = 0; i < 20 && !opened; ++i) {          // skips messages left over from earlier runs
            const auto in = bob.receive(15000);
            try { opened = in.from == a.jid && openShare(seen, c, decodeSealedShare(in.data), 2, e2.secret) == share; }
            catch (const std::exception&) {}
        }
        check(opened, "encrypted guardian share sent and opened");

        approve(m, roster, b.jid);
        auto other = kc::newSigningKey();
        roster.voters.push_back({a.jid, other.publicKey});
        alice.publish(node + "voters", encode(signVoterList(m, roster.voters, admin.secret)));
        check(openVoterList(seen, decodeSigned(bob.fetch(a.jid, node + "voters"))).size() == 2, "voter list downloaded and verified");
    }
    catch (const std::exception& e) { std::cout << "FAIL  " << e.what() << std::endl; ++failed; }

    std::cout << '\n' << passed << " passed, " << failed << " failed\n";
    return failed ? 1 : 0;
}
