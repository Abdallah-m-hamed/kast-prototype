// The election the players and the scripts share.
#include <algorithm>
#include <stdexcept>
#include "world.hpp"

namespace kast::sim {

using namespace kast::election;
namespace kc = kast::crypto;

World::World() : guardians(GUARDIANS), voters(VOTERS), cb(kc::makeOpenSslBackend()), admin(kc::newSigningKey()) {
    for (auto& g : guardians) { g.key = kc::newSigningKey(); g.box = kc::newEncryptionKey(); g.inbox.resize(GUARDIANS); }
    for (auto& v : voters) v.key = kc::newSigningKey();
    r.board.commitments.resize(GUARDIANS);
}

kc::Setup World::setup() const { return {electionId(r.manifest), GUARDIANS, r.manifest.threshold}; }

// ------------------------------------------------------------------ admin

void World::create(const std::string& title, const Question& q, int threshold) {
    Manifest m{title, {"admin", admin.publicKey}, {}, {q}, threshold, 2,
               {JoinMode::Approval, "", 0, VOTERS, kc::sha256Hex(kc::randomHex(16))}};
    for (int i = 0; i < GUARDIANS; ++i)
        m.guardians.push_back({"guardian-" + std::to_string(i + 1), guardians[i].key.publicKey, guardians[i].box.publicKey});
    r.adminSignature = signManifest(m, admin.secret);
    r.manifest = m;
    created = true;
}

void World::decide(int v, bool accept) {
    voters.at(v).accepted = accept;
    voters.at(v).rejected = !accept;
}

bool World::canLock() const {
    return created && !locked && std::all_of(voters.begin(), voters.end(), [](const Voter& v) { return v.accepted || v.rejected; })
        && std::count_if(voters.begin(), voters.end(), [](const Voter& v) { return v.accepted; }) >= 2;
}

void World::lock() {
    std::vector<Person> list;
    for (int i = 0; i < VOTERS; ++i)
        if (voters[i].accepted) list.push_back({"voter-" + std::to_string(i + 1), voters[i].key.publicKey});
    r.board.voters = signVoterList(r.manifest, list, admin.secret);
    locked = true;
}

bool World::canOpen() const {
    return locked && !opened && std::all_of(guardians.begin(), guardians.end(), [](const Guardian& g) { return g.verified; });
}

void World::open() { jointKey(r.manifest, r.board.commitments); opened = true; }

bool World::canClose() const { return opened && !closed && r.cast.size() >= 2; }

void World::close() { closed = true; }

bool World::canStartDecryption() const {
    return closed && r.decryptors.empty() && approvals.size() == GUARDIANS;
}

void World::startDecryption(const std::vector<int>& ids) {
    tally = approvedTally(r.manifest, r.board, r.cast, approvals);
    r.decryptors = ids;
}

bool World::canPublish() const {
    return !r.decryptors.empty() && !published
        && std::all_of(r.decryptors.begin(), r.decryptors.end(), [&](int id) { return !guardians[id - 1].response.empty(); });
}

void World::publish() {
    r.commits = inOrder(&Guardian::commit); r.partials = inOrder(&Guardian::partial);
    r.reveals = inOrder(&Guardian::reveal); r.responses = inOrder(&Guardian::response);
    Blobs commitments;
    for (auto& g : guardians) commitments.push_back(g.commitments);
    int bad = 0;
    if (!cb->combine(setup(), commitments, tally, r.decryptors, r.commits, r.partials, r.reveals, r.responses,
                     r.cast.size(), r.totals, bad))
        throw std::runtime_error("decryption failed");
    published = true;
}

Blobs World::inOrder(Blob Guardian::*what) const {
    Blobs out;
    for (int id : r.decryptors) out.push_back(guardians[id - 1].*what);
    return out;
}

// ------------------------------------------------------------------ guardian

bool World::canMakeSecret(int id) const { return created && guardians[id - 1].secret.empty(); }

void World::makeSecret(int id) { guardians[id - 1].secret = cb->newSecret(r.manifest.threshold); }

bool World::canPublishCommitments(int id) const { return !guardians[id - 1].secret.empty() && !guardians[id - 1].published; }

void World::publishCommitments(int id) {
    Guardian& g = guardians[id - 1];
    g.commitments = cb->publicCommitments(setup(), id, g.secret);
    r.board.commitments[id - 1] = signCommitments(r.manifest, id, g.commitments, g.key.secret);
    g.published = true;
}

bool World::canSendShares(int id) const {
    return guardians[id - 1].published && !guardians[id - 1].sent
        && std::all_of(guardians.begin(), guardians.end(), [](const Guardian& g) { return g.published; });
}

void World::sendShares(int id) {
    Guardian& g = guardians[id - 1];
    for (int to = 1; to <= GUARDIANS; ++to)
        guardians[to - 1].inbox[id - 1] = sealShare(r.manifest, id, to, cb->shareFor(g.secret, to), g.key.secret);
    g.sent = true;
}

bool World::canVerifyShares(int id) const {
    return !guardians[id - 1].verified
        && std::all_of(guardians.begin(), guardians.end(), [](const Guardian& g) { return g.sent; });
}

void World::verifyShares(int id) {
    Guardian& g = guardians[id - 1];
    g.keys = {id, g.secret, {}, {}};
    for (auto& other : guardians) g.keys.commitments.push_back(other.commitments);
    for (auto& share : g.inbox) g.keys.shares.push_back(openShare(r.manifest, r.board.commitments, share, id, g.box.secret));
    g.verified = true;
}

bool World::canApprove(int id) const { return closed && guardians[id - 1].approved.empty(); }

void World::approve(int id) {
    Guardian& g = guardians[id - 1];
    approvals.push_back({id, approveRecord(r.manifest, r.board, r.cast, id, g.key.secret, g.approved)});
}

bool World::chosen(int id) const { return std::find(r.decryptors.begin(), r.decryptors.end(), id) != r.decryptors.end(); }

bool World::canPartial(int id) const { return chosen(id) && guardians[id - 1].partial.empty(); }

void World::partial(int id) {
    Guardian& g = guardians[id - 1];
    const auto proof = cb->startProof(tally);
    g.proofState = proof.state; g.reveal = proof.reveal;
    g.commit = cb->commit(setup(), id, proof.reveal);
    g.partial = cb->partialDecrypt(setup(), g.keys, tally);
}

// reveals come only after every chosen guardian has committed
bool World::canReveal(int id) const {
    return chosen(id) && !guardians[id - 1].proofState.empty()
        && std::all_of(r.decryptors.begin(), r.decryptors.end(), [&](int i) { return !guardians[i - 1].commit.empty(); })
        && std::find(r.decryptors.begin(), r.decryptors.end(), id) != r.decryptors.end()
        && revealed.count(id) == 0;
}

void World::reveal(int id) { revealed.insert(id); }

bool World::canRespond(int id) const {
    return chosen(id) && revealed.size() == r.decryptors.size() && guardians[id - 1].response.empty();
}

void World::respond(int id) {
    Guardian& g = guardians[id - 1];
    const Blob state = std::move(g.proofState);            // used once
    g.proofState.clear();
    g.response = cb->respond(setup(), g.keys, state, tally, r.decryptors, inOrder(&Guardian::commit),
                             inOrder(&Guardian::partial), inOrder(&Guardian::reveal));
}

// ------------------------------------------------------------------ voter

bool World::canRequest(int v) const { return created && !locked && !voters[v].requested; }

void World::request(int v) { voters[v].requested = true; }

bool World::canPrepare(int v) const { return opened && !closed && voters[v].accepted && !voters[v].voted; }

void World::prepare(int v, const Picks& picks) {
    Voter& voter = voters[v];
    const auto list = openVoterList(r.manifest, r.board.voters);
    std::size_t at = 0;
    while (at < list.size() && list[at].publicKey != voter.key.publicKey) ++at;
    voter.prepared = prepareBallot(r.manifest, r.board, at, picks);
    voter.picks = picks;
    voter.hasPrepared = true;
}

void World::cast(int v) {
    Voter& voter = voters[v];
    signBallot(r.manifest, r.board, voter.prepared.ballot, voter.key.secret);
    if (!checkBallot(r.manifest, r.board, voter.prepared.ballot)) throw std::runtime_error("ballot rejected");
    r.cast.push_back(voter.prepared.ballot);
    voter.code = confirmationCode(r.manifest, voter.prepared.ballot).substr(0, 16);
    voter.prepared = {};
    voter.hasPrepared = false;
    voter.voted = true;
}

bool World::challenge(int v) {
    Voter& voter = voters[v];
    const bool honest = checkOpened(r.manifest, r.board, voter.prepared, voter.picks);
    r.challenged.push_back({voter.prepared, voter.picks});
    voter.prepared = {};
    voter.hasPrepared = false;
    return honest;
}
}
