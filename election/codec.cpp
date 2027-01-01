// Text form of the election objects, used for hashing, disk and later the network.
#include <stdexcept>
#include "codec.hpp"

namespace kast::election {

namespace {

void add(Blob& out, const Blob& field) { out += std::to_string(field.size()) + ":" + field; }
void add(Blob& out, std::size_t v) { add(out, std::to_string(v)); }

class Reader {
    const Blob& in; std::size_t at = 0;
public:
    explicit Reader(const Blob& text) : in(text) {
        if (text.size() > 8000000) throw std::runtime_error("message too large");
    }
    Blob field() {
        std::size_t n = 0, digits = 0;
        while (at < in.size() && in[at] >= '0' && in[at] <= '9' && digits < 7) { n = n * 10 + (in[at++] - '0'); ++digits; }
        if (!digits || at >= in.size() || in[at] != ':' || n > in.size() - at - 1) throw std::runtime_error("bad encoding");
        Blob out = in.substr(++at, n); at += n;
        return out;
    }
    std::size_t number(std::size_t most = 100000) {
        const Blob s = field();
        if (s.empty() || s.size() > 7 || s.find_first_not_of("0123456789") != Blob::npos || std::stoul(s) > most)
            throw std::runtime_error("bad number");
        return std::stoul(s);
    }
    void end() const { if (at != in.size()) throw std::runtime_error("extra data"); }
};

// re-encoding must give the same bytes back (rejects forms such as 007)
template <class T> T canonical(T value, const Blob& text) {
    if (encode(value) != text) throw std::runtime_error("not canonical");
    return value;
}
}

Blob encode(const Manifest& m) {
    Blob out;
    add(out, "kast-manifest-3"); add(out, m.title);
    add(out, m.admin.name); add(out, m.admin.publicKey); add(out, m.admin.encryptKey);
    for (auto* list : {&m.guardians}) {
        add(out, list->size());
        for (auto& p : *list) { add(out, p.name); add(out, p.publicKey); add(out, p.encryptKey); }
    }
    add(out, m.questions.size());
    for (auto& q : m.questions) {
        add(out, q.text); add(out, std::size_t(q.limit)); add(out, q.options.size());
        for (auto& o : q.options) add(out, o);
    }
    add(out, std::size_t(m.threshold)); add(out, std::size_t(m.minBallots));
    add(out, std::size_t(m.join.mode)); add(out, m.join.domain); add(out, std::to_string(m.join.expires));
    add(out, std::size_t(m.join.maxVoters)); add(out, m.join.codeHash);
    return out;
}

Blob encode(const Signed& s) { Blob out; add(out, s.body); add(out, s.signature); return out; }

Blob encode(const Ballot& b) {
    Blob out; add(out, b.voter); add(out, b.pages.size());
    for (auto& p : b.pages) add(out, p);
    add(out, b.signature);
    return out;
}

Blob encode(const SealedShare& s) {
    Blob out; add(out, std::size_t(s.from)); add(out, std::size_t(s.to)); add(out, s.data); add(out, s.signature);
    return out;
}

Blob encode(const std::vector<Person>& voters) {
    Blob out; add(out, voters.size());
    for (auto& p : voters) { add(out, p.name); add(out, p.publicKey); add(out, p.encryptKey); }
    return out;
}

Manifest decodeManifest(const Blob& text) {
    Reader in(text); Manifest m;
    if (in.field() != "kast-manifest-3") throw std::runtime_error("unknown manifest version");
    m.title = in.field();
    m.admin.name = in.field(); m.admin.publicKey = in.field(); m.admin.encryptKey = in.field();
    for (auto* list : {&m.guardians}) {
        for (std::size_t n = in.number(); n; --n) { Person p; p.name = in.field(); p.publicKey = in.field(); p.encryptKey = in.field(); list->push_back(p); }
    }
    for (std::size_t n = in.number(1000); n; --n) {
        Question q; q.text = in.field(); q.limit = int(in.number(10000));
        for (std::size_t o = in.number(10000); o; --o) q.options.push_back(in.field());
        m.questions.push_back(q);
    }
    m.threshold = int(in.number()); m.minBallots = int(in.number());
    m.join.mode = JoinMode(in.number(1)); m.join.domain = in.field();
    const Blob when = in.field();
    if (when.empty() || when.size() > 12 || when.find_first_not_of("0123456789") != Blob::npos) throw std::runtime_error("bad time");
    m.join.expires = std::stoll(when);
    m.join.maxVoters = int(in.number()); m.join.codeHash = in.field();
    in.end();
    return canonical(m, text);
}

Signed decodeSigned(const Blob& text) {
    Reader in(text); Signed s; s.body = in.field(); s.signature = in.field(); in.end();
    return canonical(s, text);
}

Ballot decodeBallot(const Blob& text) {
    Reader in(text); Ballot b; b.voter = in.number();
    for (std::size_t n = in.number(1000); n; --n) b.pages.push_back(in.field());
    b.signature = in.field(); in.end();
    return canonical(b, text);
}

SealedShare decodeSealedShare(const Blob& text) {
    Reader in(text); SealedShare s;
    s.from = int(in.number(100)); s.to = int(in.number(100)); s.data = in.field(); s.signature = in.field(); in.end();
    return canonical(s, text);
}

std::vector<Person> decodeVoters(const Blob& text) {
    Reader in(text); std::vector<Person> v;
    for (std::size_t n = in.number(); n; --n) { Person p; p.name = in.field(); p.publicKey = in.field(); p.encryptKey = in.field(); v.push_back(p); }
    in.end();
    return canonical(v, text);
}
}
