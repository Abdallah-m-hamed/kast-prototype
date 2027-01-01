// Election rules: no Qt, no networking, no files.
#include <algorithm>
#include <set>
#include <stdexcept>
#include "codec.hpp"

namespace kast::election {

namespace {

const std::unique_ptr<crypto::CryptoBackend> cb = crypto::makeOpenSslBackend();

void need(bool ok, const char* why) {
    if (!ok) throw std::runtime_error(why);
}

// length before every field, so two different inputs never look the same
void add(Blob& out, const Blob& field) { out += std::to_string(field.size()) + ":" + field; }
void add(Blob& out, std::size_t v) { add(out, std::to_string(v)); }

void validManifest(const Manifest& m) {
    need(!m.guardians.empty() && m.guardians.size() <= 100, "bad number of guardians");
    need(m.threshold >= 1 && std::size_t(m.threshold) <= m.guardians.size(), "bad threshold");
    need(m.minBallots >= 2 && std::size_t(m.minBallots) <= m.voters.size(), "bad minimum ballot count");
    for (auto* list : {&m.guardians, &m.voters}) {
        std::set<std::string> names; std::set<Blob> keys;
        for (auto& p : *list)
            need(p.publicKey.size() == 32 && names.insert(p.name).second && keys.insert(p.publicKey).second,
                 "repeated or bad participant");
    }
    std::set<Blob> encryptKeys;
    for (auto& g : m.guardians)
        need(g.encryptKey.size() == 32 && encryptKeys.insert(g.encryptKey).second, "bad guardian encryption key");
    need(m.admin.encryptKey.empty(), "unexpected encryption key");
    for (auto& v : m.voters) need(v.encryptKey.empty(), "unexpected encryption key");
    need(!m.questions.empty(), "no questions");
    for (auto& q : m.questions)
        need(q.options.size() >= 2 && q.limit >= 1 && std::size_t(q.limit) <= q.options.size(), "bad question");
}

// what is signed: election id, message type and body
Blob message(const Manifest& m, const Blob& type, const Blob& body) {
    Blob out; add(out, electionId(m)); add(out, type); add(out, body); return out;
}

crypto::Setup setup(const Manifest& m) { return {electionId(m), int(m.guardians.size()), m.threshold}; }

Blob pageContext(const Manifest& m, std::size_t voter, std::size_t question) {
    Blob out; add(out, electionId(m)); add(out, m.voters.at(voter).publicKey); add(out, question); return out;
}

Blob ballotBody(std::size_t voter, const Blobs& pages) {
    Blob out; add(out, voter); for (auto& p : pages) add(out, p); return out;
}

// election, sender and recipient: a share cannot be moved anywhere else
Blob shareContext(const Manifest& m, int from, int to) {
    Blob out; add(out, electionId(m)); add(out, std::size_t(from)); add(out, std::size_t(to)); return out;
}

Blob shareBody(const SealedShare& s) {
    Blob out; add(out, std::size_t(s.from)); add(out, std::size_t(s.to)); add(out, s.data); return out;
}

bool ballotOk(const Manifest& m, const Blob& key, const Ballot& b) {
    if (b.voter >= m.voters.size() || b.pages.size() != m.questions.size()) return false;
    if (!crypto::verify(m.voters[b.voter].publicKey, message(m, "ballot", ballotBody(b.voter, b.pages)), b.signature))
        return false;
    for (std::size_t q = 0; q < b.pages.size(); ++q) {
        const Question& x = m.questions[q];
        if (!cb->verifyBallot(pageContext(m, b.voter, q), key, x.options.size() + x.limit, x.limit, b.pages[q]))
            return false;
    }
    return true;
}

Blob recordHash(const std::vector<Ballot>& record) {
    std::vector<Blob> all;
    for (auto& b : record) all.push_back(ballotBody(b.voter, b.pages));
    std::sort(all.begin(), all.end());              // order does not matter
    Blob out; for (auto& b : all) add(out, b);
    return crypto::sha256Hex(out);
}
}

std::string electionId(const Manifest& m) { return crypto::sha256Hex(encode(m)); }

Blob signManifest(const Manifest& m, const Blob& adminSecret) {
    validManifest(m);
    return crypto::sign(adminSecret, message(m, "manifest", encode(m)));
}

bool checkManifest(const Manifest& m, const Blob& adminSignature) {
    try {
        validManifest(m);
        return crypto::verify(m.admin.publicKey, message(m, "manifest", encode(m)), adminSignature);
    }
    catch (const std::exception&) { return false; }
}

Signed signCommitments(const Manifest& m, int guardian, const Blob& commitments, const Blob& guardianSecret) {
    need(cb->checkCommitments(setup(m), guardian, commitments), "bad commitments");
    return {commitments, crypto::sign(guardianSecret, message(m, "commitments", commitments))};
}

Blob jointKey(const Manifest& m, const std::vector<Signed>& commitments) {
    validManifest(m);
    need(commitments.size() == m.guardians.size(), "a guardian is missing");
    Blobs bodies;
    for (std::size_t i = 0; i < commitments.size(); ++i) {
        const Signed& c = commitments[i];
        need(crypto::verify(m.guardians[i].publicKey, message(m, "commitments", c.body), c.signature),
             "commitments not signed by the guardian");
        bodies.push_back(c.body);
    }
    return cb->jointKey(setup(m), bodies);
}

SealedShare sealShare(const Manifest& m, int from, int to, const Blob& share, const Blob& senderSecret) {
    validManifest(m);
    const int n = int(m.guardians.size());
    need(from >= 1 && from <= n && to >= 1 && to <= n, "not a guardian");
    SealedShare s{from, to, crypto::seal(m.guardians[to - 1].encryptKey, shareContext(m, from, to), share), ""};
    s.signature = crypto::sign(senderSecret, message(m, "share", shareBody(s)));
    return s;
}

Blob openShare(const Manifest& m, const std::vector<Signed>& commitments, const SealedShare& s, int me,
               const Blob& myDecryptSecret) {
    jointKey(m, commitments);                      // checks every guardian's signature and proofs
    need(s.to == me && me >= 1 && std::size_t(me) <= m.guardians.size(), "share is for another guardian");
    need(s.from >= 1 && std::size_t(s.from) <= m.guardians.size(), "unknown sender");
    need(crypto::verify(m.guardians[s.from - 1].publicKey, message(m, "share", shareBody(s)), s.signature),
         "share not signed by the sender");
    const Blob share = crypto::unseal(myDecryptSecret, shareContext(m, s.from, s.to), s.data);
    need(cb->checkShare(setup(m), me, s.from, share, commitments[s.from - 1].body), "share does not match commitments");
    return share;
}

Ballot makeBallot(const Manifest& m, const std::vector<Signed>& commitments, std::size_t voter,
                  const std::vector<std::vector<std::size_t>>& picks, const Blob& voterSecret) {
    const Blob key = jointKey(m, commitments);
    need(voter < m.voters.size() && picks.size() == m.questions.size(), "bad ballot");
    Ballot b{voter, {}, ""};
    for (std::size_t q = 0; q < picks.size(); ++q) {
        const Question& x = m.questions[q];
        need(picks[q].size() <= std::size_t(x.limit), "too many choices");
        std::vector<int> v(x.options.size() + x.limit, 0);
        for (std::size_t p : picks[q]) { need(p < x.options.size() && !v[p], "bad choice"); v[p] = 1; }
        for (std::size_t i = picks[q].size(); i < std::size_t(x.limit); ++i)
            v[x.options.size() + i - picks[q].size()] = 1;               // placeholders
        b.pages.push_back(cb->encrypt(pageContext(m, voter, q), key, v).ballot);
    }
    b.signature = crypto::sign(voterSecret, message(m, "ballot", ballotBody(voter, b.pages)));
    return b;
}

bool checkBallot(const Manifest& m, const std::vector<Signed>& commitments, const Ballot& b) {
    try { return ballotOk(m, jointKey(m, commitments), b); }
    catch (const std::exception&) { return false; }
}

Blob checkRecord(const Manifest& m, const std::vector<Signed>& commitments, const std::vector<Ballot>& record) {
    const Blob key = jointKey(m, commitments);
    need(record.size() >= std::size_t(m.minBallots), "too few ballots");
    std::set<std::size_t> voters;
    std::vector<Blobs> pages;
    for (auto& b : record) {
        need(voters.insert(b.voter).second, "voter appears twice");
        need(ballotOk(m, key, b), "bad ballot in record");
        pages.push_back(b.pages);
    }
    std::vector<std::size_t> options;
    for (auto& q : m.questions) options.push_back(q.options.size());
    return cb->tally(pages, options);
}

Signed approveRecord(const Manifest& m, const std::vector<Signed>& commitments, const std::vector<Ballot>& record,
                     int guardian, const Blob& guardianSecret, Blob& approved) {
    need(guardian >= 1 && std::size_t(guardian) <= m.guardians.size(), "not a guardian");
    checkRecord(m, commitments, record);
    const Blob h = recordHash(record);
    need(approved.empty() || approved == h, "already approved a different record");
    approved = h;
    return {h, crypto::sign(guardianSecret, message(m, "approval", h))};
}

Blob approvedTally(const Manifest& m, const std::vector<Signed>& commitments, const std::vector<Ballot>& record,
                   const std::vector<std::pair<int, Signed>>& approvals) {
    const Blob t = checkRecord(m, commitments, record), h = recordHash(record);
    std::set<int> who;
    for (auto& [id, a] : approvals)
        if (id >= 1 && std::size_t(id) <= m.guardians.size() && a.body == h
            && crypto::verify(m.guardians[id - 1].publicKey, message(m, "approval", h), a.signature))
            who.insert(id);
    // a majority, so two different records cannot both be approved by honest guardians
    const std::size_t needed = std::max<std::size_t>(m.threshold, m.guardians.size() / 2 + 1);
    need(who.size() >= needed, "not enough approvals for this record");
    return t;
}
}
