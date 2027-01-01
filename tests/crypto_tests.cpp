#include <iostream>
#include "crypto_backend.hpp"
using namespace kast::crypto;

static int passed = 0, failed = 0;
static void check(bool ok, const char* name) {
    (ok ? passed : failed)++;
    std::cout << (ok ? "PASS  " : "FAIL  ") << name << '\n';
}
template <class F> static bool throws(F f) { try { f(); } catch (const std::exception&) { return true; } return false; }
static Blob flip(Blob s, std::size_t at = 767) { s[at] = s[at] == '1' ? '2' : '1'; return s; }

static auto cb = makeOpenSslBackend();

struct Guardians { Setup s; Blobs secrets, commitments; std::vector<GuardianKeys> keys; };

static Guardians ceremony(int n, int k) {
    Guardians g{{"election-1", n, k}, {}, {}, {}};
    for (int i = 1; i <= n; ++i) {
        g.secrets.push_back(cb->newSecret(k));
        g.commitments.push_back(cb->publicCommitments(g.s, i, g.secrets.back()));
    }
    for (int me = 1; me <= n; ++me) {
        GuardianKeys keys{me, g.secrets[me - 1], {}, g.commitments};
        for (auto& secret : g.secrets) keys.shares.push_back(cb->shareFor(secret, me));
        g.keys.push_back(keys);
    }
    return g;
}

struct Decryption { std::vector<int> set; Blobs commits, partials, reveals, states, responses; };

static Decryption decrypt(const Guardians& g, const Blob& tally, const std::vector<int>& set) {
    Decryption d; d.set = set;
    for (int i : set) {
        ProofStart p = cb->startProof(tally);
        d.states.push_back(p.state); d.reveals.push_back(p.reveal);
        d.commits.push_back(cb->commit(g.s, i, p.reveal));
        d.partials.push_back(cb->partialDecrypt(g.s, g.keys[i - 1], tally));
    }
    for (std::size_t j = 0; j < set.size(); ++j)
        d.responses.push_back(cb->respond(g.s, g.keys[set[j] - 1], d.states[j], tally, set, d.commits, d.partials, d.reveals));
    return d;
}

static bool combine(const Guardians& g, const Blob& tally, const Decryption& d, std::vector<std::size_t>& totals, int& bad) {
    return cb->combine(g.s, g.commitments, tally, d.set, d.commits, d.partials, d.reveals, d.responses, 10, totals, bad);
}

int main() {
    // key ceremony
    Guardians g = ceremony(5, 3);
    bool shares = true;
    for (int me = 1; me <= 5; ++me)
        for (int from = 1; from <= 5; ++from)
            shares = shares && cb->checkShare(g.s, me, from, g.keys[me - 1].shares[from - 1], g.commitments[from - 1]);
    check(shares, "all shares verify");
    check(!cb->checkShare(g.s, 2, 1, g.keys[0].shares[0], g.commitments[0]), "share meant for another guardian is rejected");
    check(!cb->checkCommitments(g.s, 2, g.commitments[0]), "commitments cannot be reused under another id");
    check(!cb->checkCommitments({"election-2", 5, 3}, 1, g.commitments[0]), "commitments cannot be reused in another election");
    check(!cb->checkCommitments(g.s, 1, flip(g.commitments[0])), "tampered commitment is rejected");
    Blobs rogue = g.commitments;
    rogue[4] = g.commitments[0].substr(0, 769) + g.commitments[4].substr(769);
    check(throws([&] { cb->jointKey(g.s, rogue); }), "key the guardian cannot prove it knows is rejected");
    check(throws([&] { cb->jointKey(g.s, Blobs(g.commitments.begin(), g.commitments.end() - 1)); }), "missing guardian is rejected");

    // ballots
    const Blob K = cb->jointKey(g.s, g.commitments), where = "election-1/q1/ballot-a";
    Encrypted e = cb->encrypt(where, K, {1, 0, 0});
    check(cb->verifyBallot(where, K, 3, 1, e.ballot), "valid ballot verifies");
    check(!cb->verifyBallot("election-1/q1/ballot-b", K, 3, 1, e.ballot), "ballot copied to another tag is rejected");
    check(!cb->verifyBallot(where, K, 3, 2, e.ballot), "wrong selection limit is rejected");
    check(!cb->verifyBallot(where, K, 3, 1, cb->encrypt(where, K, {1, 1, 0}).ballot), "too many selections are rejected");
    check(!cb->verifyBallot(where, K, 3, 1, flip(e.ballot)), "tampered ciphertext is rejected");
    check(!cb->verifyBallot(where, K, 3, 1, "12 34"), "malformed ballot is rejected");
    check(throws([&] { cb->encrypt(where, K, {2, 0, 0}); }), "value other than 0 or 1 is rejected");
    check(cb->checkChallenge(K, e, {1, 0, 0}) && !cb->checkChallenge(K, e, {0, 1, 0}), "challenge opens only the real choice");
    check(cb->confirmationCode(where, {e.ballot}) != cb->confirmationCode("other", {e.ballot}), "confirmation code depends on context");

    // tally and decryption
    std::vector<Blobs> ballots;
    for (auto& v : std::vector<std::vector<int>>{{1, 0, 0}, {0, 1, 0}, {1, 0, 0}})
        ballots.push_back({cb->encrypt(where, K, v).ballot});
    const Blob tally = cb->tally(ballots, {3});
    const std::vector<std::size_t> expected{2, 1, 0};
    std::vector<std::size_t> totals; int bad = -1;

    Decryption d = decrypt(g, tally, {1, 2, 3});
    check(combine(g, tally, d, totals, bad) && totals == expected && bad == 0, "3 of 5 decrypts correct totals");
    check(combine(g, tally, decrypt(g, tally, {5, 2, 4}), totals, bad) && totals == expected, "another set of 3 gives the same totals");

    Decryption x = d; x.responses[1] = flip(x.responses[1]);
    check(!combine(g, tally, x, totals, bad) && bad == 2, "bad response names the guardian");
    x = d; x.partials[2] = d.partials[0];
    check(!combine(g, tally, x, totals, bad), "swapped partial decryption is rejected");
    x = d; x.commits[0] = d.commits[1];
    check(!combine(g, tally, x, totals, bad) && bad == 1, "reveal that breaks its commitment is rejected");
    check(throws([&] { cb->respond(g.s, g.keys[0], d.states[1], tally, d.set, d.commits, d.partials, d.reveals); }),
          "guardian refuses a round that does not match its own state");
    check(throws([&] { decrypt(g, tally, {1, 2}); }), "fewer than the threshold is refused");
    Guardians wrong = g; wrong.keys[0].shares[1] = wrong.keys[0].shares[0];
    check(throws([&] { cb->partialDecrypt(wrong.s, wrong.keys[0], tally); }), "guardian refuses a bad stored share");

    Guardians solo = ceremony(1, 1);
    const Blob k1 = cb->jointKey(solo.s, solo.commitments);
    const Blob t1 = cb->tally({{cb->encrypt(where, k1, {0, 1}).ballot}}, {2});
    check(combine(solo, t1, decrypt(solo, t1, {1}), totals, bad) && totals == std::vector<std::size_t>{0, 1}, "1 of 1 works");

    std::cout << '\n' << passed << " passed, " << failed << " failed\n";
    return failed ? 1 : 0;
}
