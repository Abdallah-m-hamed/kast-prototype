// CryptoBackend on OpenSSL: threshold ElGamal in the RFC 3526 3072-bit group, SHA-256.
#include <openssl/bn.h>
#include <openssl/evp.h>
#include <algorithm>
#include <cstdint>
#include <set>
#include <sstream>
#include <stdexcept>
#include "crypto_backend.hpp"

namespace kast::crypto {

namespace {

constexpr int BYTES = 384;                  // every number is written at this fixed width

void need(bool ok) {
    if (!ok) throw std::runtime_error("cryptographic operation failed or bad data");
}

struct Ctx { BN_CTX* p = BN_CTX_new(); ~Ctx() { BN_CTX_free(p); } };

BN_CTX* ctx() { thread_local Ctx c; need(c.p); return c.p; }

class Num { // owns one BIGNUM; copies share it, so operations always return a new Num
public:
    std::shared_ptr<BIGNUM> n{BN_new(), BN_clear_free};

    Num(unsigned long v = 0) { need(n && BN_set_word(n.get(), v)); }

    BIGNUM* get() const { return n.get(); }

    bool operator==(const Num& o) const { return BN_cmp(get(), o.get()) == 0; }

    Blob bytes() const {
        Blob b(BYTES, '\0');
        need(BN_bn2binpad(get(), reinterpret_cast<unsigned char*>(&b[0]), BYTES) == BYTES);
        return b;
    }

    Blob hex() const {
        static const char* digits = "0123456789ABCDEF";
        Blob out; for (unsigned char c : bytes()) { out += digits[c >> 4]; out += digits[c & 15]; }
        return out;
    }
};

struct Group {
    Num p, q, g{4};
    Group() { need(BN_get_rfc3526_prime_3072(p.get()) && BN_rshift1(q.get(), p.get())); }
};

const Group& G() { static const Group group; return group; }

Num mulP(const Num& a, const Num& b) { Num r; need(BN_mod_mul(r.get(), a.get(), b.get(), G().p.get(), ctx())); return r; }

// constant-time exponentiation, used everywhere so a secret exponent cannot take the fast path
Num powP(const Num& b, const Num& e) {
    Num r; need(BN_mod_exp_mont_consttime(r.get(), b.get(), e.get(), G().p.get(), ctx(), nullptr)); return r;
}

Num invP(const Num& a) { Num r; need(BN_mod_inverse(r.get(), a.get(), G().p.get(), ctx())); return r; }

Num addQ(const Num& a, const Num& b) { Num r; need(BN_mod_add(r.get(), a.get(), b.get(), G().q.get(), ctx())); return r; }

Num subQ(const Num& a, const Num& b) { Num r; need(BN_mod_sub(r.get(), a.get(), b.get(), G().q.get(), ctx())); return r; }

Num mulQ(const Num& a, const Num& b) { Num r; need(BN_mod_mul(r.get(), a.get(), b.get(), G().q.get(), ctx())); return r; }

Num gPow(const Num& e) { return powP(G().g, e); }

Num randomQ() { Num r; need(BN_priv_rand_range(r.get(), G().q.get())); return r; }

using Nums = std::vector<Num>;

Nums nums(const Blob& s) { // strict: fixed width, upper-case hex
    std::istringstream in(s); Nums v;
    for (Blob w; in >> w;) {
        need(w.size() == 2 * BYTES && w.find_first_not_of("0123456789ABCDEF") == Blob::npos);
        Num x; BIGNUM* raw = x.get(); need(BN_hex2bn(&raw, w.c_str())); v.push_back(x);
    }
    return v;
}

Num one(const Blob& s) { Nums v = nums(s); need(v.size() == 1); return v[0]; }

Blob str(const Nums& v) { Blob s; for (auto& x : v) s += x.hex() + " "; return s; }

// received group elements must lie in the prime-order subgroup
bool member(const Num& x) {
    return !BN_is_zero(x.get()) && BN_cmp(x.get(), G().p.get()) < 0 && powP(x, G().q) == Num(1);
}

bool scalar(const Num& x) { return !BN_is_negative(x.get()) && BN_cmp(x.get(), G().q.get()) < 0; }

// hash input with a length before every field, so two different inputs never look the same
class Hash {
    Blob data;
public:
    Hash(const Blob& label, const Blob& context) { add(label); add(context); }

    Hash& add(const Blob& s) {
        std::uint64_t n = s.size();
        for (int i = 7; i >= 0; --i) data += char((n >> (8 * i)) & 0xFF);
        data += s;
        return *this;
    }
    Hash& add(std::size_t v) { return add(std::to_string(v)); }
    Hash& add(const Num& x) { return add(x.bytes()); }

    Num scalarValue() const {                    // 256 bits < q
        unsigned char d[EVP_MAX_MD_SIZE]; unsigned int len = 0;
        need(EVP_Digest(data.data(), data.size(), d, &len, EVP_sha256(), nullptr));
        Num r; need(BN_bin2bn(d, int(len), r.get())); return r;
    }
    Blob hex() const { return scalarValue().hex().substr(2 * BYTES - 64); }
};

void validSetup(const Setup& s) {
    need(!s.context.empty() && s.threshold >= 1 && s.threshold <= s.guardians && s.guardians <= 100);
}

void validId(const Setup& s, int id) { need(id >= 1 && id <= s.guardians); }

void validSet(const Setup& s, const std::vector<int>& set) {
    need(set.size() == std::size_t(s.threshold));
    std::set<int> ids;
    for (int id : set) { validId(s, id); need(ids.insert(id).second); }
}

Num proofOfKnowledge(const Setup& s, int id, std::size_t j, const Num& K, const Num& t) {
    return Hash("schnorr", s.context).add(std::size_t(s.guardians)).add(std::size_t(s.threshold))
        .add(std::size_t(id)).add(j).add(K).add(t).scalarValue();
}

// returns the coefficient commitments after checking their count, group and proofs
Nums openCommitments(const Setup& s, int id, const Blob& text) {
    validSetup(s); validId(s, id);
    Nums v = nums(text);
    const std::size_t k = std::size_t(s.threshold);
    need(v.size() == 3 * k);
    for (std::size_t j = 0; j < k; ++j) {
        const Num &K = v[j], &c = v[k + 2 * j], &z = v[k + 2 * j + 1];
        need(member(K) && scalar(c) && scalar(z));
        Num t = mulP(gPow(z), invP(powP(K, c)));
        need(c == proofOfKnowledge(s, id, j, K, t));
    }
    v.resize(k);
    return v;
}

std::vector<Nums> openAll(const Setup& s, const Blobs& all) {
    validSetup(s);
    need(all.size() == std::size_t(s.guardians));
    std::vector<Nums> v;
    for (std::size_t i = 0; i < all.size(); ++i) v.push_back(openCommitments(s, int(i) + 1, all[i]));
    return v;
}

Num jointOf(const std::vector<Nums>& all) {
    Num K(1);
    for (auto& c : all) K = mulP(K, c.at(0));
    need(!(K == Num(1)));
    return K;
}

// g^(guardian id's polynomial value), from one guardian's commitments
Num sharePublic(const Nums& commitments, int id) {
    Num y(1), x(1);
    for (auto& c : commitments) { y = mulP(y, powP(c, x)); x = mulQ(x, Num(id)); }
    return y;
}

// g^(guardian id's key share), computable by anyone
Num guardianPublic(const std::vector<Nums>& all, int id) {
    Num y(1);
    for (auto& c : all) y = mulP(y, sharePublic(c, id));
    return y;
}

struct Cipher { Num a{1}, b{1}; };

std::vector<Cipher> ciphers(const Blob& s) {
    Nums v = nums(s); std::vector<Cipher> t;
    need(!v.empty() && v.size() % 2 == 0);
    for (std::size_t i = 0; i < v.size(); i += 2) {
        need(member(v[i]) && member(v[i + 1]));
        t.push_back({v[i], v[i + 1]});
    }
    return t;
}

struct Page { std::vector<Cipher> c; std::vector<Nums> bits; Num sumC, sumZ; };   // bits: c0 c1 z0 z1

Page parse(const Blob& s) {
    Nums v = nums(s); Page p; need(v.size() >= 8 && (v.size() - 2) % 6 == 0);
    for (std::size_t i = 0; i + 2 < v.size(); i += 6) {
        p.c.push_back({v[i], v[i + 1]}); p.bits.push_back({v[i + 2], v[i + 3], v[i + 4], v[i + 5]});
    }
    p.sumC = v[v.size() - 2]; p.sumZ = v.back();
    return p;
}

Num bitChallenge(const Blob& context, const Num& K, std::size_t size, std::size_t i, const Cipher& c,
                 const Num (&t0)[2], const Num (&t1)[2]) {
    return Hash("bit", context).add(K).add(size).add(i).add(c.a).add(c.b)
        .add(t0[0]).add(t1[0]).add(t0[1]).add(t1[1]).scalarValue();
}

// binds the limit and every ciphertext of the page
Num sumChallenge(const Blob& context, const Num& K, std::size_t limit, const std::vector<Cipher>& all,
                 const Num& t0, const Num& t1) {
    Hash h("sum", context); h.add(K).add(all.size()).add(limit);
    for (auto& c : all) h.add(c.a).add(c.b);
    return h.add(t0).add(t1).scalarValue();
}

Num lagrange(int id, const std::vector<int>& set) {
    Num w(1);
    for (int j : set) if (j != id) {
        Num diff = subQ(Num(j), Num(id)), inv;
        need(BN_mod_inverse(inv.get(), diff.get(), G().q.get(), ctx()));
        w = mulQ(w, mulQ(Num(j), inv));
    }
    return w;
}

Num evaluate(const Nums& coeffs, int x) {
    Num y;
    for (auto it = coeffs.rbegin(); it != coeffs.rend(); ++it)
        y = addQ(mulQ(y, Num(x)), *it);
    return y;
}

// sum of the received shares, each checked against its sender's commitments
Num keyShare(const Setup& s, const GuardianKeys& g, const std::vector<Nums>& all) {
    validId(s, g.id);
    need(g.shares.size() == all.size());
    Num sum;
    for (std::size_t i = 0; i < all.size(); ++i) {
        Num share = one(g.shares[i]);
        need(scalar(share) && gPow(share) == sharePublic(all[i], g.id));
        sum = addQ(sum, share);
    }
    return sum;
}

Blob commitment(const Setup& s, int id, const Blob& reveal) {
    return Hash("commit", s.context).add(std::size_t(id)).add(reveal).hex();
}

// partials and reveals of the chosen guardians, and the challenge for each option
struct Round { std::vector<Nums> M, R; Nums c; };

Round openRound(const Setup& s, const Num& K, const std::vector<Cipher>& t, const std::vector<int>& set,
                const Blobs& commits, const Blobs& partials, const Blobs& reveals, int& bad) {
    validSet(s, set);
    need(commits.size() == set.size() && partials.size() == set.size() && reveals.size() == set.size());
    Round round;
    for (std::size_t i = 0; i < set.size(); ++i) {
        bad = set[i];
        need(commits[i] == commitment(s, set[i], reveals[i]));
        round.M.push_back(nums(partials[i])); round.R.push_back(nums(reveals[i]));
        need(round.M[i].size() == t.size() && round.R[i].size() == 2 * t.size());
        for (auto& x : round.M[i]) need(member(x));
        for (auto& x : round.R[i]) need(member(x));
    }
    bad = 0;
    for (std::size_t j = 0; j < t.size(); ++j) {
        Hash h("decrypt", s.context); h.add(K).add(j).add(t[j].a).add(t[j].b);
        for (std::size_t i = 0; i < set.size(); ++i)
            h.add(std::size_t(set[i])).add(round.M[i][j]).add(round.R[i][2 * j]).add(round.R[i][2 * j + 1]);
        round.c.push_back(h.scalarValue());
    }
    return round;
}

//=====================================================================================================

class OpenSslBackend : public CryptoBackend {

    // key ceremony

    Blob newSecret(int k) override {
        need(k > 0 && k <= 100);
        Nums v;
        for (int i = 0; i < k; ++i)
            v.push_back(randomQ());
        return str(v);
    }

    Blob publicCommitments(const Setup& s, int id, const Blob& secret) override {
        validSetup(s); validId(s, id);
        Nums a = nums(secret), out, proofs;
        need(a.size() == std::size_t(s.threshold));
        for (std::size_t j = 0; j < a.size(); ++j) {
            need(scalar(a[j]));
            Num K = gPow(a[j]), u = randomQ();
            Num c = proofOfKnowledge(s, id, j, K, gPow(u));
            out.push_back(K);
            proofs.insert(proofs.end(), {c, addQ(u, mulQ(c, a[j]))});
        }
        out.insert(out.end(), proofs.begin(), proofs.end());
        return str(out);
    }

    bool checkCommitments(const Setup& s, int id, const Blob& commitments) override {
        try { openCommitments(s, id, commitments); return true; }
        catch (const std::exception&) { return false; }
    }

    Blob shareFor(const Blob& secret, int other) override {
        Nums coeffs = nums(secret);
        need(!coeffs.empty() && other > 0 && other <= 100);
        for (auto& x : coeffs) need(scalar(x));
        return str({evaluate(coeffs, other)});
    }

    bool checkShare(const Setup& s, int me, int from, const Blob& share, const Blob& commitments) override {
        try {
            validId(s, me);
            Nums c = openCommitments(s, from, commitments);
            Num value = one(share);
            return scalar(value) && gPow(value) == sharePublic(c, me);
        }
        catch (const std::exception&) { return false; }
    }

    Blob jointKey(const Setup& s, const Blobs& commitments) override {
        return str({jointOf(openAll(s, commitments))});
    }

    // voting

    Encrypted encrypt(const Blob& context, const Blob& key, const std::vector<int>& values) override {
        Num K = one(key), rSum;
        need(!context.empty() && member(K) && !(K == Num(1)) && !values.empty());
        std::vector<Cipher> all;
        Cipher total;
        Nums out, opening;
        std::size_t ones = 0;

        for (std::size_t i = 0; i < values.size(); ++i) {
            int bit = values[i];
            need(bit == 0 || bit == 1);
            ones += bit;

            Num r = randomQ(), u = randomQ();
            Cipher c{gPow(r), mulP(gPow(Num(bit)), powP(K, r))};

            int fake = 1 - bit;
            Num ch[2], z[2], t0[2], t1[2];

            ch[fake] = randomQ();
            z[fake] = randomQ();

            Num y = mulP(c.b, invP(gPow(Num(fake))));

            t0[fake] = mulP(gPow(z[fake]), powP(c.a, ch[fake]));
            t1[fake] = mulP(powP(K, z[fake]), powP(y, ch[fake]));
            t0[bit] = gPow(u); t1[bit] = powP(K, u);
            ch[bit] = subQ(bitChallenge(context, K, values.size(), i, c, t0, t1), ch[fake]);
            z[bit] = subQ(u, mulQ(ch[bit], r));

            out.insert(out.end(), {c.a, c.b, ch[0], ch[1], z[0], z[1]});
            opening.push_back(r);
            all.push_back(c);
            total = {mulP(total.a, c.a), mulP(total.b, c.b)};
            rSum = addQ(rSum, r);
        }

        Num u = randomQ();
        Num ch = sumChallenge(context, K, ones, all, gPow(u), powP(K, u));
        out.push_back(ch);
        out.push_back(subQ(u, mulQ(ch, rSum)));

        return {str(out), str(opening)};
    }

    bool verifyBallot(const Blob& context, const Blob& key, std::size_t size, int limit, const Blob& ballot) override {
        try {
            Num K = one(key);
            Page p = parse(ballot);

            if (context.empty() || size == 0 || limit < 0 || std::size_t(limit) > size || !member(K) || K == Num(1) || p.c.size() != size)
                return false;

            Cipher total;

            for (std::size_t i = 0; i < size; ++i) {
                const Cipher& c = p.c[i];
                const Nums& f = p.bits[i];

                if (!member(c.a) || !member(c.b) || !scalar(f[0]) || !scalar(f[1]) || !scalar(f[2]) || !scalar(f[3]))
                    return false;

                Num y1 = mulP(c.b, invP(G().g));
                Num t0[2] = {mulP(gPow(f[2]), powP(c.a, f[0])), mulP(gPow(f[3]), powP(c.a, f[1]))};
                Num t1[2] = {mulP(powP(K, f[2]), powP(c.b, f[0])), mulP(powP(K, f[3]), powP(y1, f[1]))};

                if (!(addQ(f[0], f[1]) == bitChallenge(context, K, size, i, c, t0, t1)))
                    return false;

                total = {mulP(total.a, c.a), mulP(total.b, c.b)};
            }

            if (!scalar(p.sumC) || !scalar(p.sumZ))
                return false;

            Num y = mulP(total.b, invP(gPow(Num(limit))));

            return p.sumC == sumChallenge(context, K, limit, p.c,
                mulP(gPow(p.sumZ), powP(total.a, p.sumC)), mulP(powP(K, p.sumZ), powP(y, p.sumC)));
        }
        catch (const std::exception&) { return false; }
    }

    bool checkChallenge(const Blob& key, const Encrypted& e, const std::vector<int>& values) override {
        try {
            Num K = one(key);
            Page p = parse(e.ballot);
            Nums r = nums(e.opening);

            if (!member(K) || p.c.size() != values.size() || r.size() != values.size())
                return false;

            for (std::size_t i = 0; i < values.size(); ++i) {
                if ((values[i] != 0 && values[i] != 1) || !scalar(r[i]))
                    return false;
                if (!(p.c[i].a == gPow(r[i])) || !(p.c[i].b == mulP(gPow(Num(values[i])), powP(K, r[i]))))
                    return false;
            }
            return true;
        }
        catch (const std::exception&) { return false; }
    }

    Blob confirmationCode(const Blob& context, const Blobs& ballots) override {
        Hash h("code", context); h.add(ballots.size());
        for (auto& b : ballots) {
            Page p = parse(b);
            h.add(p.c.size());
            for (auto& c : p.c) h.add(c.a).add(c.b);
        }
        return h.hex();
    }

    // tally

    Blob tally(const std::vector<Blobs>& ballots, const std::vector<std::size_t>& options) override {
        need(!options.empty());
        std::size_t n = 0; for (auto o : options) { need(o > 0 && o <= 10000 && n <= 100000 - o); n += o; }
        std::vector<Cipher> t(n);
        for (auto& pages : ballots) {
            need(pages.size() == options.size());
            std::size_t j = 0;
            for (std::size_t q = 0; q < options.size(); ++q) {
                Page p = parse(pages[q]);
                need(p.c.size() >= options[q]);
                for (std::size_t o = 0; o < options[q]; ++o, ++j) {
                    need(member(p.c[o].a) && member(p.c[o].b));
                    t[j] = {mulP(t[j].a, p.c[o].a), mulP(t[j].b, p.c[o].b)};
                }
            }
        }
        Nums v; for (auto& c : t) { v.push_back(c.a); v.push_back(c.b); }
        return str(v);
    }

    // decryption

    Blob partialDecrypt(const Setup& s, const GuardianKeys& g, const Blob& tallyText) override {
        Num share = keyShare(s, g, openAll(s, g.commitments));
        Nums m;
        for (auto& c : ciphers(tallyText)) m.push_back(powP(c.a, share));
        return str(m);
    }

    ProofStart startProof(const Blob& tallyText) override {
        Nums u, r;
        for (auto& c : ciphers(tallyText)) {
            u.push_back(randomQ()); r.push_back(gPow(u.back())); r.push_back(powP(c.a, u.back()));
        }
        return {str(u), str(r)};
    }

    Blob commit(const Setup& s, int id, const Blob& reveal) override {
        validSetup(s); validId(s, id);
        return commitment(s, id, reveal);
    }

    Blob respond(const Setup& s, const GuardianKeys& g, const Blob& state, const Blob& tallyText,
                 const std::vector<int>& set, const Blobs& commits, const Blobs& partials, const Blobs& reveals) override {
        auto all = openAll(s, g.commitments);
        auto t = ciphers(tallyText);
        int bad = 0;
        Round round = openRound(s, jointOf(all), t, set, commits, partials, reveals, bad);

        auto at = std::find(set.begin(), set.end(), g.id);
        need(at != set.end());
        const std::size_t me = std::size_t(at - set.begin());
        Num share = keyShare(s, g, all), ws = mulQ(lagrange(g.id, set), share);
        Nums u = nums(state), v;
        need(u.size() == t.size());

        for (std::size_t j = 0; j < t.size(); ++j) {
            // answer only if the round holds this guardian's own values
            need(scalar(u[j]) && round.R[me][2 * j] == gPow(u[j]) && round.R[me][2 * j + 1] == powP(t[j].a, u[j]));
            need(round.M[me][j] == powP(t[j].a, share));
            v.push_back(subQ(u[j], mulQ(round.c[j], ws)));
        }
        return str(v);
    }

    bool combine(const Setup& s, const Blobs& commitments, const Blob& tallyText, const std::vector<int>& set,
                 const Blobs& commits, const Blobs& partials, const Blobs& reveals, const Blobs& responses,
                 std::size_t maxVotes, std::vector<std::size_t>& totals, int& badGuardian) override {
        badGuardian = 0;
        try {
            auto all = openAll(s, commitments);
            auto t = ciphers(tallyText);
            need(maxVotes <= 1000000 && responses.size() == set.size());
            Round round = openRound(s, jointOf(all), t, set, commits, partials, reveals, badGuardian);
            Nums M(t.size(), Num(1));
            for (std::size_t j = 0; j < t.size(); ++j) M[j] = Num(1);    // separate BIGNUMs

            for (std::size_t i = 0; i < set.size(); ++i) {
                badGuardian = set[i];
                Num pub = guardianPublic(all, set[i]), w = lagrange(set[i], set);
                Nums v = nums(responses[i]); need(v.size() == t.size());

                for (std::size_t j = 0; j < t.size(); ++j) {
                    need(scalar(v[j]));
                    Num cw = mulQ(round.c[j], w);
                    need(round.R[i][2 * j] == mulP(gPow(v[j]), powP(pub, cw)));
                    need(round.R[i][2 * j + 1] == mulP(powP(t[j].a, v[j]), powP(round.M[i][j], cw)));
                    M[j] = mulP(M[j], powP(round.M[i][j], w));
                }
            }
            badGuardian = 0;

            std::vector<std::size_t> result;
            for (std::size_t j = 0; j < t.size(); ++j) {
                Num target = mulP(t[j].b, invP(M[j])), x(1);
                std::size_t total = 0;
                while (total <= maxVotes && !(x == target)) { x = mulP(x, G().g); ++total; }
                if (total > maxVotes) return false;
                result.push_back(total);
            }
            totals = std::move(result);
            return true;
        }
        catch (const std::exception&) { return false; }
    }
};
}
std::unique_ptr<CryptoBackend> makeOpenSslBackend() {
    return std::make_unique<OpenSslBackend>();
}
}
