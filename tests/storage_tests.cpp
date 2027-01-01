#include <fstream>
#include <unistd.h>
#include <iostream>
#include "codec.hpp"
#include "store.hpp"
using namespace kast::election;
using kast::storage::Store;
namespace kc = kast::crypto;
namespace fs = std::filesystem;

static int passed = 0, failed = 0;
static void check(bool ok, const char* name) {
    (ok ? passed : failed)++;
    std::cout << (ok ? "PASS  " : "FAIL  ") << name << '\n';
}
template <class F> static bool throws(F f) { try { f(); } catch (const std::exception&) { return true; } return false; }

int main() {
    auto cb = kc::makeOpenSslBackend();
    auto admin = kc::newSigningKey(), guard = kc::newSigningKey();
    auto box = kc::newEncryptionKey();
    std::vector<kc::SigningKey> vk{kc::newSigningKey(), kc::newSigningKey(), kc::newSigningKey()};
    Manifest m{"vote", {"admin", admin.publicKey}, {{"g", guard.publicKey, box.publicKey}}, {}, {{"Q", {"yes", "no"}, 1}}, 1, 2};
    for (int i = 0; i < 3; ++i) m.voters.push_back({"v" + std::to_string(i), vk[i].publicKey});
    const Blob sig = signManifest(m, admin.secret);

    const kc::Setup s{electionId(m), 1, 1};
    const Blob secret = cb->newSecret(1);
    const std::vector<Signed> c{signCommitments(m, 1, cb->publicCommitments(s, 1, secret), guard.secret)};
    const Ballot b0 = makeBallot(m, c, 0, {{0}}, vk[0].secret), b1 = makeBallot(m, c, 1, {{1}}, vk[1].secret),
                 b2 = makeBallot(m, c, 2, {{1}}, vk[2].secret);

    check(electionId(decodeManifest(encode(m))) == electionId(m), "manifest survives encoding");
    check(encode(decodeBallot(encode(b0))) == encode(b0), "ballot survives encoding");
    check(throws([&] { decodeBallot(encode(b0) + "x"); }), "extra data is rejected");
    check(throws([&] { decodeSigned("999999:a"); }), "false length is rejected");

    char templ[] = "/tmp/kast-test-XXXXXX";
    const fs::path root = mkdtemp(templ);
    check(throws([&] { Store(root, m, Blob(64, 'x')); }), "unsigned manifest is not stored");
    {
        Store st(root, m, sig);
        check(st.state() == State::Created, "new election is CREATED");
        check(throws([&] { st.acceptBallot(c, b0); }), "no ballot before voting opens");
        check(throws([&] { st.move(State::Open); }), "steps cannot be skipped");
        for (State to : {State::Configured, State::GuardianRegistration, State::KeyCeremony, State::KeyReady, State::Open}) st.move(to);
        st.acceptBallot(c, b0); st.acceptBallot(c, b1);
        check(throws([&] { st.acceptBallot(c, makeBallot(m, c, 0, {{1}}, vk[0].secret)); }), "second ballot from a voter is rejected");
        st.saveSecret(secret);
        st.saveProofState("once");
        st.saveShare(sealShare(m, 1, 1, cb->shareFor(secret, 1), guard.secret));
        st.approve(c, st.ballots(), 1, guard.secret);
    }
    // a restart: everything comes from disk
    Store st(root, m, sig);
    const fs::path dir = root / electionId(m);
    check(st.state() == State::Open, "state survives a restart");
    check(st.ballots().size() == 2, "ballots survive a restart");
    check(st.secret() == secret && throws([&] { st.saveSecret("other"); }), "secret survives and is never overwritten");
    check(fs::status(dir / "secret").permissions() == (fs::perms::owner_read | fs::perms::owner_write), "secret is owner-only");
    check(throws([&] { st.approve(c, {b0, b2}, 1, guard.secret); }), "no second record is approved after a restart");
    check(!throws([&] { st.approve(c, {b1, b0}, 1, guard.secret); }), "same record can be approved again");
    check(openShare(m, c, st.share(1), 1, box.secret) == cb->shareFor(secret, 1), "sealed share survives a restart");
    check(throws([&] { st.saveShare(sealShare(m, 1, 1, "x", guard.secret)); }), "a received share is never overwritten");
    check(st.takeProofState() == "once" && throws([&] { st.takeProofState(); }), "proof state is used only once");
    st.move(State::Closed);
    check(throws([&] { st.acceptBallot(c, b2); }), "no ballot after closing");
    check(throws([&] { st.move(State::Open); }), "closed voting cannot reopen");
    st.move(State::Aborted);
    check(throws([&] { st.move(State::TallyPublished); }), "aborted election stays aborted");
    std::ofstream(dir / "manifest") << "broken";
    check(throws([&] { Store again(root, m, sig); }), "changed manifest file is detected");
    fs::remove_all(root);

    std::cout << '\n' << passed << " passed, " << failed << " failed\n";
    return failed ? 1 : 0;
}
