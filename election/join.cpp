// Join links and the voter roster.
#include <algorithm>
#include <stdexcept>
#include "codec.hpp"
#include "join.hpp"

namespace kast::election {

namespace {

void need(bool ok, const char* why) {
    if (!ok) throw std::runtime_error(why);
}

bool hex(const std::string& s, std::size_t n) {
    return s.size() == n && s.find_first_not_of("0123456789ABCDEF") == std::string::npos;
}

// one @, and no character that would break the link
bool jid(const std::string& s) {
    auto at = s.find('@');
    return s.size() <= 300 && at != std::string::npos && at > 0 && at + 1 < s.size() && at == s.rfind('@')
        && s.find_first_of("&=?/# \t\r\n") == std::string::npos;
}

Blob requestBody(const JoinRequest& r) {
    Blob out = "kast-join-1";
    for (const Blob* f : {&r.election, &r.voter.name, &r.voter.publicKey, &r.code})
        out += std::to_string(f->size()) + ":" + *f;
    return out;
}

bool listed(const std::vector<Person>& list, const Person& p) {
    return std::any_of(list.begin(), list.end(), [&](const Person& x) { return x.name == p.name || x.publicKey == p.publicKey; });
}
}

bool inDomain(const std::string& domain, const std::string& name) {
    if (domain.empty()) return true;
    auto at = name.find('@');
    return at != std::string::npos && name.substr(at + 1) == domain;
}

std::string makeLink(const Manifest& m, const std::string& code) {
    need(hex(code, 32) && crypto::sha256Hex(code) == m.join.codeHash, "code does not belong to this election");
    need(jid(m.admin.name), "admin name is not a JID");
    return "kast:join?election=" + electionId(m) + "&admin=" + m.admin.name
         + "&key=" + crypto::sha256Hex(m.admin.publicKey) + "&code=" + code;
}

JoinLink parseLink(const std::string& text) {
    need(text.size() < 1000, "link too long");
    std::size_t at = 0;
    auto take = [&](const std::string& prefix, bool last) {
        need(text.compare(at, prefix.size(), prefix) == 0, "not a KAST join link");
        at += prefix.size();
        const std::size_t end = last ? text.size() : text.find('&', at);
        need(end != std::string::npos, "not a KAST join link");
        std::string value = text.substr(at, end - at); at = end;
        return value;
    };
    JoinLink l;
    l.election = take("kast:join?election=", false);
    l.admin = take("&admin=", false);
    l.keyHash = take("&key=", false);
    l.code = take("&code=", true);
    need(hex(l.election, 64) && jid(l.admin) && hex(l.keyHash, 64) && hex(l.code, 32), "bad join link");
    return l;
}

bool matchesLink(const JoinLink& link, const Manifest& m, const Blob& adminSignature) {
    return checkManifest(m, adminSignature) && electionId(m) == link.election && m.admin.name == link.admin
        && crypto::sha256Hex(m.admin.publicKey) == link.keyHash && crypto::sha256Hex(link.code) == m.join.codeHash;
}

JoinRequest makeJoinRequest(const JoinLink& link, const std::string& name, const Blob& publicKey, const Blob& secret) {
    JoinRequest r{link.election, {name, publicKey}, link.code, ""};
    r.signature = crypto::sign(secret, requestBody(r));
    return r;
}

JoinResult join(const Manifest& m, Roster& roster, const JoinRequest& r, const std::string& sender, std::int64_t now) {
    need(r.election == electionId(m), "request is for another election");
    need(crypto::sha256Hex(r.code) == m.join.codeHash, "wrong join code");
    need(jid(r.voter.name) && r.voter.name == sender, "name does not match the sender");
    need(r.voter.publicKey.size() == 32 && r.voter.encryptKey.empty()
         && crypto::verify(r.voter.publicKey, requestBody(r), r.signature), "bad signature");
    need(inDomain(m.join.domain, r.voter.name), "this server domain is not allowed");
    need(m.join.expires == 0 || now <= m.join.expires, "the link has expired");
    need(!listed(roster.voters, r.voter) && !listed(roster.pending, r.voter), "already joined or waiting");

    if (m.join.mode == JoinMode::Automatic) {
        need(roster.voters.size() < std::size_t(m.join.maxVoters), "the election is full");
        roster.voters.push_back(r.voter);
        return JoinResult::Joined;
    }
    need(roster.pending.size() < 1000, "too many waiting requests");
    roster.pending.push_back(r.voter);
    return JoinResult::Waiting;
}

void approve(const Manifest& m, Roster& roster, const std::string& name) {
    auto it = std::find_if(roster.pending.begin(), roster.pending.end(), [&](const Person& p) { return p.name == name; });
    need(it != roster.pending.end(), "no such request");
    need(roster.voters.size() < std::size_t(m.join.maxVoters), "the election is full");
    roster.voters.push_back(*it);
    roster.pending.erase(it);
}

void reject(Roster& roster, const std::string& name) {
    auto it = std::find_if(roster.pending.begin(), roster.pending.end(), [&](const Person& p) { return p.name == name; });
    need(it != roster.pending.end(), "no such request");
    roster.pending.erase(it);
}

Blob encode(const Roster& r) {
    const Blob a = encode(r.voters);
    return std::to_string(a.size()) + ":" + a + encode(r.pending);
}

Roster decodeRoster(const Blob& text) {
    const auto colon = text.find(':');
    need(colon != std::string::npos && colon > 0 && colon < 8 && text.find_first_not_of("0123456789") == colon, "bad roster");
    const std::size_t n = std::stoul(text.substr(0, colon));
    need(n <= text.size() - colon - 1, "bad roster");
    return {decodeVoters(text.substr(colon + 1, n)), decodeVoters(text.substr(colon + 1 + n))};
}

Blob encode(const JoinRequest& r) {
    const Signed fields{r.election + r.code, encode(std::vector<Person>{r.voter})};
    return encode(Signed{encode(fields), r.signature});
}

JoinRequest decodeJoinRequest(const Blob& text) {
    const Signed outer = decodeSigned(text), fields = decodeSigned(outer.body);
    const std::vector<Person> who = decodeVoters(fields.signature);
    need(fields.body.size() == 96 && who.size() == 1, "bad join request");
    return {fields.body.substr(0, 64), who[0], fields.body.substr(64), outer.signature};
}
}
