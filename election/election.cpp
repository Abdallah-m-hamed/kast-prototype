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

// empty domain: any server
bool inDomain(const std::string& domain, const std::string& name) {
    if (domain.empty()) return true;
    auto at = name.find('@');
    return at != std::string::npos && name.substr(at + 1) == domain;
}

void validManifest(const Manifest& m) {
    need(!m.guardians.empty() && m.guardians.size() <= 100, "bad number of guardians");
    need(m.threshold >= 1 && std::size_t(m.threshold) <= m.guardians.size(), "bad threshold");
    need(m.join.maxVoters >= 2 && m.join.maxVoters <= 10000, "bad maximum number of voters");
    need(m.minBallots >= 2 && m.minBallots <= m.join.maxVoters, "bad minimum ballot count");
    need(m.join.codeHash.size() == 64 && m.join.expires >= 0, "bad join policy");
    need(m.join.mode == JoinMode::Approval || (!m.join.domain.empty() && m.join.expires > 0),
         "automatic joining needs a domain and a deadline");
    for (auto* list : {&m.guardians}) {
        std::set<std::string> names; std::set<Blob> keys;
        for (auto& p : *list)
            need(p.publicKey.size() == 32 && names.insert(p.name).second && keys.insert(p.publicKey).second,
                 "repeated or bad participant");
    }
    std::set<Blob> encryptKeys;
    for (auto& g : m.guardians)
        need(g.encryptKey.size() == 32 && encryptKeys.insert(g.encryptKey).second, "bad guardian encryption key");
    need(m.admin.encryptKey.empty(), "unexpected encryption key");
    need(!m.questions.empty(), "no questions");
    for (auto& q : m.questions)
        need(q.options.size() >= 2 && q.limit >= 1 && std::size_t(q.limit) <= q.options.size(), "bad question");
}

// what is signed: election id, message type and body
Blob message(const Manifest& m, const Blob& type, const Blob& body) {
    Blob out; add(out, electionId(m)); add(out, type); add(out, body); return out;
}

crypto::Setup setup(const Manifest& m) { return {electionId(m), int(m.guardians.size()), m.threshold}; }

Blob pageContext(const Manifest& m, const Person& voter, std::size_t question) {
    Blob out; add(out, electionId(m)); add(out, voter.publicKey); add(out, question); return out;
}

// listHash ties the ballot to one locked voter list
Blob ballotBody(const Blob& listHash, std::size_t voter, const Blobs& pages) {
    Blob out; add(out, listHash); add(out, voter); for (auto& p : pages) add(out, p); return out;
}

// election, sender and recipient: a share cannot be moved anywhere else
Blob shareContext(const Manifest& m, int from, int to) {
    Blob out; add(out, electionId(m)); add(out, std::size_t(from)); add(out, std::size_t(to)); return out;
}

Blob shareBody(const SealedShare& s) {
    Blob out; add(out, std::size_t(s.from)); add(out, std::size_t(s.to)); add(out, s.data); return out;
}

// the chosen options as 0/1, filled with placeholders so the total is always the limit
std::vector<int> values(const Question& x, const std::vector<std::size_t>& picks) {
    need(picks.size() <= std::size_t(x.limit), "too many choices");
    std::vector<int> v(x.options.size() + x.limit, 0);
    for (std::size_t p : picks) { need(p < x.options.size() && !v[p], "bad choice"); v[p] = 1; }
    for (std::size_t i = picks.size(); i < std::size_t(x.limit); ++i)
        v[x.options.size() + i - picks.size()] = 1;
    return v;
}

bool ballotOk(const Manifest& m, const std::vector<Person>& voters, const Blob& listHash, const Blob& key, const Ballot& b) {
    if (b.voter >= voters.size() || b.pages.size() != m.questions.size()) return false;
    const Person& who = voters[b.voter];
    if (!crypto::verify(who.publicKey, message(m, "ballot", ballotBody(listHash, b.voter, b.pages)), b.signature))
        return false;
    for (std::size_t q = 0; q < b.pages.size(); ++q) {
        const Question& x = m.questions[q];
        if (!cb->verifyBallot(pageContext(m, who, q), key, x.options.size() + x.limit, x.limit, b.pages[q]))
            return false;
    }
    return true;
}

Blob recordHash(const Blob& listHash, const std::vector<Ballot>& record) {
    std::vector<Blob> all;
    for (auto& b : record) all.push_back(ballotBody(listHash, b.voter, b.pages));
    std::sort(all.begin(), all.end());              // order does not matter
    Blob out; add(out, listHash); for (auto& b : all) add(out, b);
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

Signed signVoterList(const Manifest& m, const std::vector<Person>& voters, const Blob& adminSecret) {
    const Blob body = encode(voters);
    Signed out{body, crypto::sign(adminSecret, message(m, "voters", body))};
    openVoterList(m, out);                          // never publish a list others would refuse
    return out;
}

std::vector<Person> openVoterList(const Manifest& m, const Signed& list) {
    validManifest(m);
    need(crypto::verify(m.admin.publicKey, message(m, "voters", list.body), list.signature),
         "voter list not signed by the admin");
    const std::vector<Person> voters = decodeVoters(list.body);
    need(voters.size() >= std::size_t(m.minBallots) && voters.size() <= std::size_t(m.join.maxVoters), "bad number of voters");
    std::set<std::string> names; std::set<Blob> keys;
    for (auto& v : voters) {
        need(v.publicKey.size() == 32 && v.encryptKey.empty() && names.insert(v.name).second && keys.insert(v.publicKey).second,
             "repeated or bad voter");
        need(inDomain(m.join.domain, v.name), "voter is outside the allowed domain");
    }
    return voters;
}

Prepared prepareBallot(const Manifest& m, const Board& board, std::size_t voter,
                       const std::vector<std::vector<std::size_t>>& picks) {
    const Blob key = jointKey(m, board.commitments);
    const std::vector<Person> voters = openVoterList(m, board.voters);
    need(voter < voters.size() && picks.size() == m.questions.size(), "bad ballot");
    Prepared out{{voter, {}, ""}, {}};
    for (std::size_t q = 0; q < picks.size(); ++q) {
        auto e = cb->encrypt(pageContext(m, voters[voter], q), key, values(m.questions[q], picks[q]));
        out.ballot.pages.push_back(e.ballot);
        out.openings.push_back(e.opening);
    }
    return out;
}

void signBallot(const Manifest& m, const Board& board, Ballot& b, const Blob& voterSecret) {
    const Blob listHash = crypto::sha256Hex(board.voters.body);
    b.signature = crypto::sign(voterSecret, message(m, "ballot", ballotBody(listHash, b.voter, b.pages)));
}

Ballot makeBallot(const Manifest& m, const Board& board, std::size_t voter,
                  const std::vector<std::vector<std::size_t>>& picks, const Blob& voterSecret) {
    Ballot b = prepareBallot(m, board, voter, picks).ballot;
    signBallot(m, board, b, voterSecret);
    return b;
}

bool checkOpened(const Manifest& m, const Board& board, const Prepared& p,
                 const std::vector<std::vector<std::size_t>>& picks) {
    try {
        const Blob key = jointKey(m, board.commitments);
        const std::vector<Person> voters = openVoterList(m, board.voters);
        const Ballot& b = p.ballot;
        if (b.voter >= voters.size() || b.pages.size() != m.questions.size() || p.openings.size() != b.pages.size()
            || picks.size() != b.pages.size())
            return false;
        for (std::size_t q = 0; q < picks.size(); ++q) {
            const Question& x = m.questions[q];
            if (!cb->verifyBallot(pageContext(m, voters[b.voter], q), key, x.options.size() + x.limit, x.limit, b.pages[q])
                || !cb->checkChallenge(key, {b.pages[q], p.openings[q]}, values(x, picks[q])))
                return false;
        }
        return true;
    }
    catch (const std::exception&) { return false; }
}

Blob confirmationCode(const Manifest& m, const Ballot& b) { return cb->confirmationCode(electionId(m), b.pages); }

bool checkBallot(const Manifest& m, const Board& board, const Ballot& b) {
    try {
        return ballotOk(m, openVoterList(m, board.voters), crypto::sha256Hex(board.voters.body),
                        jointKey(m, board.commitments), b);
    }
    catch (const std::exception&) { return false; }
}

Blob checkRecord(const Manifest& m, const Board& board, const std::vector<Ballot>& record) {
    const Blob key = jointKey(m, board.commitments), listHash = crypto::sha256Hex(board.voters.body);
    const std::vector<Person> list = openVoterList(m, board.voters);
    need(record.size() >= std::size_t(m.minBallots), "too few ballots");
    std::set<std::size_t> voters;
    std::vector<Blobs> pages;
    for (auto& b : record) {
        need(voters.insert(b.voter).second, "voter appears twice");
        need(ballotOk(m, list, listHash, key, b), "bad ballot in record");
        pages.push_back(b.pages);
    }
    std::vector<std::size_t> options;
    for (auto& q : m.questions) options.push_back(q.options.size());
    return cb->tally(pages, options);
}

Signed approveRecord(const Manifest& m, const Board& board, const std::vector<Ballot>& record,
                     int guardian, const Blob& guardianSecret, Blob& approved) {
    need(guardian >= 1 && std::size_t(guardian) <= m.guardians.size(), "not a guardian");
    checkRecord(m, board, record);
    const Blob h = recordHash(crypto::sha256Hex(board.voters.body), record);
    need(approved.empty() || approved == h, "already approved a different record");
    approved = h;
    return {h, crypto::sign(guardianSecret, message(m, "approval", h))};
}

Blob approvedTally(const Manifest& m, const Board& board, const std::vector<Ballot>& record,
                   const std::vector<std::pair<int, Signed>>& approvals) {
    const Blob t = checkRecord(m, board, record), h = recordHash(crypto::sha256Hex(board.voters.body), record);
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
