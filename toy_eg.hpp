// TOY CRYPTO - NOT SECURE. Tiny numbers, weak hash. Only for testing message flow.
#pragma once
#include <cstddef>
#include <cstdint>
#include <map>
#include <random>
#include <set>
#include <stdexcept>
#include <string>
#include <vector>

namespace toy {
using u64 = std::uint64_t;
constexpr u64 P = 2147483579, Q = 1073741789, G = 4;  // P = 2Q + 1

inline u64 mul(u64 a, u64 b, u64 m = P) { return a * b % m; }
inline u64 power(u64 b, u64 e, u64 m = P) {
    u64 r = 1;
    for (b %= m; e; e >>= 1, b = mul(b, b, m))
        if (e & 1) r = mul(r, b, m);
    return r;
}
inline u64 inverse(u64 a, u64 m = P) { return power(a, m - 2, m); }
inline u64 randomQ() {
    static std::random_device rd;
    return std::uniform_int_distribution<u64>(1, Q - 1)(rd);
}
inline u64 hashQ(const std::vector<u64>& values) {  // FNV-1a, NOT cryptographic
    u64 h = 1469598103934665603ULL;
    for (u64 v : values)
        for (int i = 0; i < 8; ++i) h = (h ^ ((v >> (8 * i)) & 0xff)) * 1099511628211ULL;
    return h % Q;
}

// ---------- Stage 1: setup ----------
struct Manifest {
    std::string electionId;
    std::vector<std::string> options;   // each voter picks exactly one
    std::set<std::string> voters;
    int n = 0, k = 0;
    void validate() const {
        if (k < 1 || k > n || options.size() < 2 || voters.empty())
            throw std::invalid_argument("bad manifest");
    }
};

// ---------- Stage 2: key ceremony ----------
class Guardian {
    std::vector<u64> coeffs_;
    u64 keyShare_ = 0, nonce_ = 0;
public:
    const int id;  // 1..n
    Guardian(int id_, int k) : id(id_) {
        for (int i = 0; i < k; ++i) coeffs_.push_back(randomQ());
    }
    Guardian(int id_, std::vector<u64> saved) : coeffs_(std::move(saved)), id(id_) {}
    const std::vector<u64>& secrets() const { return coeffs_; }
    u64 nonce() const { return nonce_; }
    void setNonce(u64 n) { nonce_ = n; }
    std::vector<u64> commitments() const {          // public
        std::vector<u64> c;
        for (u64 a : coeffs_) c.push_back(power(G, a));
        return c;
    }
    u64 shareFor(int other) const {                 // private, one recipient
        u64 y = 0;
        for (auto it = coeffs_.rbegin(); it != coeffs_.rend(); ++it)
            y = (mul(y, other, Q) + *it) % Q;
        return y;
    }
    bool receiveShare(u64 share, const std::vector<u64>& senderCommitments) {
        u64 expected = 1, x = 1;
        for (u64 c : senderCommitments) {
            expected = mul(expected, power(c, x));
            x = mul(x, id, Q);
        }
        if (power(G, share) != expected) return false;  // complain
        keyShare_ = (keyShare_ + share) % Q;
        return true;
    }

    // ---------- Stage 4: decryption rounds (one ciphertext at a time) ----------
    u64 partialDecrypt(u64 A) const { return power(A, keyShare_); }
    struct Reveal { u64 a, b; };
    Reveal startProof(u64 A) {                      // fresh secret every attempt
        nonce_ = randomQ();
        return {power(G, nonce_), power(A, nonce_)};
    }
    u64 respond(u64 challenge, u64 lagrange) {
        if (!nonce_) throw std::logic_error("nonce already used");
        u64 v = (nonce_ + Q - mul(mul(challenge, lagrange, Q), keyShare_, Q)) % Q;
        nonce_ = 0;
        return v;
    }
};
inline u64 commitHash(int id, const Guardian::Reveal& r) { return hashQ({u64(id), r.a, r.b}); }

inline u64 jointKey(const std::vector<std::vector<u64>>& allCommitments) {
    u64 K = 1;
    for (const auto& c : allCommitments) K = mul(K, c.at(0));
    return K;
}

// ---------- Stage 3: voting ----------
struct Cipher { u64 a = 1, b = 1; };
inline Cipher add(const Cipher& x, const Cipher& y) { return {mul(x.a, y.a), mul(x.b, y.b)}; }

struct BitProof { u64 c0, c1, z0, z1; };          // value is 0 or 1
struct SumProof { u64 c, z; };                    // exactly one option chosen
struct Ballot {
    std::vector<Cipher> selections;
    std::vector<BitProof> bits;
    SumProof sum{};
};
struct EncryptedBallot { Ballot ballot; std::vector<u64> nonces; };  // nonces stay on device

inline u64 confirmationCode(const Ballot& b) {
    std::vector<u64> v;
    for (const auto& c : b.selections) { v.push_back(c.a); v.push_back(c.b); }
    return hashQ(v);
}
inline BitProof proveBit(u64 K, const Cipher& c, int bit, u64 r) {
    u64 ch[2], z[2], t0[2], t1[2];
    int fake = 1 - bit;
    ch[fake] = randomQ(); z[fake] = randomQ();
    u64 y = mul(c.b, inverse(power(G, fake)));
    t0[fake] = mul(power(G, z[fake]), power(c.a, ch[fake]));
    t1[fake] = mul(power(K, z[fake]), power(y, ch[fake]));
    u64 u = randomQ();
    t0[bit] = power(G, u); t1[bit] = power(K, u);
    u64 total = hashQ({K, c.a, c.b, t0[0], t1[0], t0[1], t1[1]});
    ch[bit] = (total + Q - ch[fake]) % Q;
    z[bit] = (u + Q - mul(ch[bit], r, Q)) % Q;
    return {ch[0], ch[1], z[0], z[1]};
}
inline bool verifyBit(u64 K, const Cipher& c, const BitProof& p) {
    u64 y1 = mul(c.b, inverse(G));
    u64 h = hashQ({K, c.a, c.b,
                   mul(power(G, p.z0), power(c.a, p.c0)), mul(power(K, p.z0), power(c.b, p.c0)),
                   mul(power(G, p.z1), power(c.a, p.c1)), mul(power(K, p.z1), power(y1, p.c1))});
    return (p.c0 + p.c1) % Q == h;
}
inline EncryptedBallot encryptSelections(u64 K, const std::vector<int>& values) {
    EncryptedBallot e;
    Cipher total;
    u64 rSum = 0;
    for (int bit : values) {
        u64 r = randomQ();
        Cipher c{power(G, r), mul(power(G, bit), power(K, r))};
        e.ballot.selections.push_back(c);
        e.ballot.bits.push_back(proveBit(K, c, bit, r));
        e.nonces.push_back(r);
        total = add(total, c);
        rSum = (rSum + r) % Q;
    }
    u64 u = randomQ();
    u64 ch = hashQ({K, total.a, total.b, power(G, u), power(K, u)});
    e.ballot.sum = {ch, (u + Q - mul(ch, rSum, Q)) % Q};
    return e;
}
inline EncryptedBallot encryptBallot(u64 K, std::size_t options, std::size_t choice) {
    if (choice >= options) throw std::invalid_argument("no such option");
    std::vector<int> v(options, 0);
    v[choice] = 1;
    return encryptSelections(K, v);
}
inline bool verifyBallot(u64 K, std::size_t options, const Ballot& b, u64 limit = 1) {
    if (b.selections.size() != options || b.bits.size() != options) return false;
    Cipher total;
    for (std::size_t i = 0; i < options; ++i) {
        if (!verifyBit(K, b.selections[i], b.bits[i])) return false;
        total = add(total, b.selections[i]);
    }
    u64 y = mul(total.b, inverse(power(G, limit)));
    u64 t0 = mul(power(G, b.sum.z), power(total.a, b.sum.c));
    u64 t1 = mul(power(K, b.sum.z), power(y, b.sum.c));
    return b.sum.c == hashQ({K, total.a, total.b, t0, t1});
}
// Challenge: open the ballot to check the device. A challenged ballot is never cast.
inline bool checkChallenge(u64 K, const EncryptedBallot& e, std::size_t claimed) {
    if (e.nonces.size() != e.ballot.selections.size()) return false;
    for (std::size_t i = 0; i < e.nonces.size(); ++i) {
        const Cipher& c = e.ballot.selections[i];
        if (c.a != power(G, e.nonces[i]) ||
            c.b != mul(power(G, i == claimed), power(K, e.nonces[i]))) return false;
    }
    return true;
}

class BallotBox {                                   // the admin's side
    const Manifest m_;
    const u64 K_;
    bool open_ = true;
    std::map<std::string, Ballot> cast_;            // one per voter
    std::set<u64> codes_;
public:
    BallotBox(Manifest m, u64 K) : m_(std::move(m)), K_(K) { m_.validate(); }
    // `voter` must come from the authenticated sender, never from the message body
    std::string submit(const std::string& voter, const Ballot& b) {
        if (!open_) return "closed";
        if (!m_.voters.count(voter)) return "not eligible";
        if (cast_.count(voter)) return "already voted";
        if (!verifyBallot(K_, m_.options.size(), b)) return "invalid proof";
        if (!codes_.insert(confirmationCode(b)).second) return "copied ballot";
        cast_[voter] = b;
        return "accepted";
    }
    void close() { open_ = false; }
    std::vector<Ballot> ballots() const {
        std::vector<Ballot> v;
        for (const auto& kv : cast_) v.push_back(kv.second);
        return v;
    }
};

// ---------- Stage 4: tally, decrypt, verify ----------
inline std::vector<Cipher> tally(u64 K, std::size_t options, const std::vector<Ballot>& ballots) {
    std::vector<Cipher> t(options);
    for (const auto& b : ballots) {                 // guardians run this check too
        if (!verifyBallot(K, options, b)) throw std::runtime_error("bad ballot in record");
        for (std::size_t i = 0; i < options; ++i) t[i] = add(t[i], b.selections[i]);
    }
    return t;
}
inline u64 lagrange(int id, const std::vector<int>& set) {
    u64 w = 1;
    for (int j : set)
        if (j != id) w = mul(w, mul(j, inverse((Q + j - id) % Q, Q), Q), Q);
    return w;
}
struct Decryption { u64 M, c, v, total; };
inline u64 decryptChallenge(u64 K, const Cipher& t, u64 a, u64 b, u64 M) {
    return hashQ({K, t.a, t.b, a, b, M});
}
inline bool verifyDecryption(u64 K, const Cipher& t, const Decryption& d) {
    u64 a = mul(power(G, d.v), power(K, d.c));
    u64 b = mul(power(t.a, d.v), power(d.M, d.c));
    return d.c == decryptChallenge(K, t, a, b, d.M) && mul(power(G, d.total), d.M) == t.b;
}
// Runs messages 14-18 in memory. Over XMPP, each loop is one round trip.
inline Decryption decrypt(u64 K, const Cipher& t, const std::vector<Guardian*>& gs,
                          int k, u64 maxVotes) {
    std::vector<int> ids;
    std::set<int> unique;
    for (auto* g : gs) { ids.push_back(g->id); unique.insert(g->id); }
    if (int(unique.size()) < k || unique.size() != ids.size())
        throw std::runtime_error("not enough distinct guardians");

    u64 M = 1;
    for (auto* g : gs) M = mul(M, power(g->partialDecrypt(t.a), lagrange(g->id, ids)));

    std::vector<Guardian::Reveal> reveals;
    std::vector<u64> commits;
    for (auto* g : gs) {                            // commit
        reveals.push_back(g->startProof(t.a));
        commits.push_back(commitHash(g->id, reveals.back()));
    }
    u64 a = 1, b = 1;
    for (std::size_t i = 0; i < gs.size(); ++i) {   // reveal
        if (commitHash(gs[i]->id, reveals[i]) != commits[i]) throw std::runtime_error("bad reveal");
        a = mul(a, reveals[i].a);
        b = mul(b, reveals[i].b);
    }
    Decryption d{M, decryptChallenge(K, t, a, b, M), 0, 0};
    for (auto* g : gs) d.v = (d.v + g->respond(d.c, lagrange(g->id, ids))) % Q;  // response

    u64 target = mul(t.b, inverse(M)), x = 1;
    for (; d.total <= maxVotes && x != target; ++d.total) x = mul(x, G);
    if (d.total > maxVotes || !verifyDecryption(K, t, d))
        throw std::runtime_error("decryption failed");
    return d;
}
}  // namespace toy
