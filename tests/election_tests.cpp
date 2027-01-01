#include <iostream>
#include "codec.hpp"
#include "join.hpp"
using namespace kast::election;
namespace kc = kast::crypto;

static int passed = 0, failed = 0;
static void check(bool ok, const char* name) {
    (ok ? passed : failed)++;
    std::cout << (ok ? "PASS  " : "FAIL  ") << name << '\n';
}
template <class F> static bool throws(F f) { try { f(); } catch (const std::exception&) { return true; } return false; }

int main() {
    auto cb = kc::makeOpenSslBackend();
    auto admin = kc::newSigningKey();
    std::vector<kc::SigningKey> gk, vk;
    std::vector<kc::EncryptionKey> ek;
    const std::string code = kc::randomHex(16);
    Manifest m{"vote", {"admin@x", admin.publicKey}, {}, {{"Q", {"yes", "no"}, 1}}, 2, 3,
               {JoinMode::Approval, "", 0, 10, kc::sha256Hex(code)}};
    for (int i = 0; i < 3; ++i) { gk.push_back(kc::newSigningKey()); ek.push_back(kc::newEncryptionKey());
        m.guardians.push_back({"g" + std::to_string(i), gk[i].publicKey, ek[i].publicKey}); }
    std::vector<Person> voters;
    for (int i = 0; i < 4; ++i) { vk.push_back(kc::newSigningKey()); voters.push_back({"v" + std::to_string(i) + "@x", vk[i].publicKey}); }

    const Blob signature = signManifest(m, admin.secret);
    check(checkManifest(m, signature), "signed manifest verifies");
    Manifest changed = m; changed.threshold = 1;
    check(!checkManifest(changed, signature), "changed manifest is rejected");

    const kc::Setup s{electionId(m), 3, 2};
    std::vector<Blob> secrets; std::vector<Signed> c; Blobs bodies;
    for (int i = 1; i <= 3; ++i) {
        secrets.push_back(cb->newSecret(2));
        bodies.push_back(cb->publicCommitments(s, i, secrets.back()));
        c.push_back(signCommitments(m, i, bodies.back(), gk[i - 1].secret));
    }

    const Board board{c, signVoterList(m, voters, admin.secret)};

    std::cout << "\n-- attack: collector replaces the election key --\n";
    std::vector<Signed> fake;
    for (int i = 1; i <= 3; ++i)
        fake.push_back(signCommitments(m, i, cb->publicCommitments(s, i, cb->newSecret(2)), admin.secret));
    check(throws([&] { makeBallot(m, {fake, board.voters}, 0, {{0}}, vk[0].secret); }), "voter refuses keys the guardians did not sign");

    std::cout << "\n-- attack: collector picks or adds ballots --\n";
    std::vector<Ballot> record{makeBallot(m, board, 0, {{0}}, vk[0].secret), makeBallot(m, board, 1, {{1}}, vk[1].secret),
                               makeBallot(m, board, 2, {{0}}, vk[2].secret)};
    check(checkBallot(m, board, record[0]), "honest ballot verifies");
    check(throws([&] { checkRecord(m, board, {record[0]}); }), "record with one ballot is refused");
    check(throws([&] { checkRecord(m, board, {record[0], record[0], record[0]}); }), "repeated ballot is refused");
    auto stuffed = record; stuffed.push_back(makeBallot(m, board, 3, {{1}}, admin.secret));
    check(throws([&] { checkRecord(m, board, stuffed); }), "ballot signed by the collector is refused");
    Ballot copy = record[0]; copy.voter = 3;
    copy.signature = makeBallot(m, board, 3, {{1}}, vk[3].secret).signature;
    check(!checkBallot(m, board, copy), "copied ballot is refused");

    auto other = record; other[2] = makeBallot(m, board, 3, {{1}}, vk[3].secret);
    Blob state1, state2, state3;
    std::vector<std::pair<int, Signed>> approvals{{1, approveRecord(m, board, record, 1, gk[0].secret, state1)}};
    check(throws([&] { approvedTally(m, board, record, approvals); }), "one approval is not enough");
    check(throws([&] { approveRecord(m, board, other, 1, gk[0].secret, state1); }), "guardian approves only one record");
    approvals.push_back({2, approveRecord(m, board, record, 2, gk[1].secret, state2)});
    check(throws([&] { approvedTally(m, board, other, approvals); }), "approvals do not carry over to another record");

    auto shorter = voters; shorter.pop_back();
    const Board second_list{c, signVoterList(m, shorter, admin.secret)};
    check(!checkBallot(m, second_list, record[0]), "ballot is tied to one locked voter list");
    check(throws([&] { approveRecord(m, second_list, record, 1, gk[0].secret, state1); }), "guardian refuses a changed voter list");
    check(throws([&] { openVoterList(m, {board.voters.body, second_list.voters.signature}); }), "list not signed by admin is refused");

    std::cout << "\n-- attack: second invite to reuse a guardian secret --\n";
    Manifest second = m; second.guardians[0] = {"intruder", kc::newSigningKey().publicKey, kc::newEncryptionKey().publicKey};
    check(electionId(second) != electionId(m), "second manifest gets another election id");
    check(!cb->checkCommitments({electionId(second), 3, 2}, 2, c[1].body), "first election's data does not work in it");

    std::cout << "\n-- join links --\n";
    const Blob msig = signManifest(m, admin.secret);
    const JoinLink link = parseLink(makeLink(m, code));
    check(matchesLink(link, m, msig), "link matches its election");
    check(!matchesLink(link, second, signManifest(second, admin.secret)), "link rejects another election");
    check(throws([&] { parseLink(makeLink(m, code) + "&x=1"); }), "altered link is rejected");
    auto joiner = kc::newSigningKey();
    const JoinRequest req = makeJoinRequest(link, "new@x", joiner.publicKey, joiner.secret);
    Roster roster;
    check(join(m, roster, req, "new@x", 100) == JoinResult::Waiting && roster.voters.empty(), "approval mode: request waits");
    check(throws([&] { join(m, roster, req, "new@x", 100); }), "same request twice is refused");
    approve(m, roster, "new@x");
    check(roster.voters.size() == 1 && roster.pending.empty(), "admin approves the voter");
    check(decodeRoster(encode(roster)).voters.size() == 1, "roster survives encoding");
    Roster empty;
    check(throws([&] { join(m, empty, req, "other@x", 100); }), "forwarded request from another account is refused");
    JoinRequest wrong = req; wrong.code = kc::randomHex(16);
    check(throws([&] { join(m, empty, wrong, "new@x", 100); }), "wrong code is refused");

    Manifest open = m; open.join = {JoinMode::Automatic, "x", 1000, 3, kc::sha256Hex(code)};
    const JoinLink link2 = parseLink(makeLink(open, code));
    auto ask = [&](Roster& r, const std::string& who, std::int64_t now) {
        auto k = kc::newSigningKey();
        return join(open, r, makeJoinRequest(link2, who, k.publicKey, k.secret), who, now);
    };
    Roster r2;
    check(ask(r2, "a@x", 100) == JoinResult::Joined, "automatic mode: voter joins at once");
    check(throws([&] { ask(r2, "a@x", 100); }), "one account cannot join twice");
    check(throws([&] { ask(r2, "b@evil", 100); }), "other domain is refused");
    check(throws([&] { ask(r2, "b@x", 1001); }), "expired link is refused");
    ask(r2, "b@x", 100); ask(r2, "c@x", 100);
    check(throws([&] { ask(r2, "d@x", 100); }), "full election refuses more voters");
    Manifest unsafe = open; unsafe.join.domain = "";
    check(throws([&] { signManifest(unsafe, admin.secret); }), "automatic mode requires a domain");

    std::cout << "\n-- encrypted shares --\n";
    const Blob plain = cb->shareFor(secrets[0], 2);
    const SealedShare sealed = sealShare(m, 1, 2, plain, gk[0].secret);
    check(openShare(m, c, sealed, 2, ek[1].secret) == plain, "recipient reads the share");
    check(sealed.data.find(plain.substr(0, 64)) == std::string::npos, "share is not visible in the message");
    check(throws([&] { openShare(m, c, sealed, 3, ek[2].secret); }), "another guardian is refused");
    check(throws([&] { openShare(m, c, sealed, 2, ek[2].secret); }), "wrong decryption key fails");
    SealedShare t = sealed; t.data[50] ^= 1;
    check(throws([&] { openShare(m, c, t, 2, ek[1].secret); }), "changed message is rejected");
    t = sealed; t.from = 3; t.signature = sealShare(m, 3, 2, plain, gk[2].secret).signature;
    check(throws([&] { openShare(m, c, t, 2, ek[1].secret); }), "share cannot be passed off as another sender's");
    check(throws([&] { openShare(m, c, sealShare(m, 1, 2, plain, admin.secret), 2, ek[1].secret); }),
          "share signed by the collector is rejected");
    check(throws([&] { openShare(m, c, sealShare(m, 1, 2, cb->shareFor(secrets[0], 3), gk[0].secret), 2, ek[1].secret); }),
          "wrong share from a real guardian is caught");
    check(encode(decodeSealedShare(encode(sealed))) == encode(sealed), "sealed share survives encoding");

    std::cout << "\n-- whole election --\n";
    const Blob tally = approvedTally(m, board, record, approvals);
    std::vector<kc::GuardianKeys> keys;
    for (int me = 1; me <= 3; ++me) {
        kc::GuardianKeys k{me, secrets[me - 1], {}, bodies};
        for (int from = 1; from <= 3; ++from) {
            auto msg = sealShare(m, from, me, cb->shareFor(secrets[from - 1], me), gk[from - 1].secret);
            k.shares.push_back(openShare(m, c, msg, me, ek[me - 1].secret));
        }
        keys.push_back(k);
    }
    const std::vector<int> set{1, 3};
    Blobs states, reveals, commits, partials, responses;
    for (int i : set) {
        auto p = cb->startProof(tally);
        states.push_back(p.state); reveals.push_back(p.reveal);
        commits.push_back(cb->commit(s, i, p.reveal));
        partials.push_back(cb->partialDecrypt(s, keys[i - 1], tally));
    }
    for (std::size_t j = 0; j < set.size(); ++j)
        responses.push_back(cb->respond(s, keys[set[j] - 1], states[j], tally, set, commits, partials, reveals));
    std::vector<std::size_t> totals; int bad = 0;
    check(cb->combine(s, bodies, tally, set, commits, partials, reveals, responses, record.size(), totals, bad)
          && totals == std::vector<std::size_t>{2, 1}, "result is yes 2, no 1");

    std::cout << '\n' << passed << " passed, " << failed << " failed\n";
    return failed ? 1 : 0;
}
