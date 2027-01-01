#pragma once
#include <string>
#include <vector>
#include "election.hpp"

//=====================================================================================================

namespace kast::election {

// kast:join?election=..&admin=..&key=..&code=..
struct JoinLink { Blob election; std::string admin; Blob keyHash, code; };

std::string makeLink(const Manifest& m, const std::string& code);
JoinLink parseLink(const std::string& text);

// for the voter: is this the election and the admin the link points to?
bool matchesLink(const JoinLink& link, const Manifest& m, const Blob& adminSignature);

// name is the voter's JID. The request carries the code: send it to the admin only.
struct JoinRequest { Blob election; Person voter; Blob code, signature; };

JoinRequest makeJoinRequest(const JoinLink& link, const std::string& name, const Blob& publicKey, const Blob& secret);

struct Roster { std::vector<Person> voters, pending; };

enum class JoinResult { Joined, Waiting };

// sender is the address reported by the XMPP server; throws with the reason when refused
JoinResult join(const Manifest& m, Roster& roster, const JoinRequest& r, const std::string& sender, std::int64_t now);

// admin's decision on a waiting request
void approve(const Manifest& m, Roster& roster, const std::string& name);
void reject(Roster& roster, const std::string& name);

bool inDomain(const std::string& domain, const std::string& jid);

Blob encode(const Roster& r);
Blob encode(const JoinRequest& r);
JoinRequest decodeJoinRequest(const Blob& text);
Roster decodeRoster(const Blob& text);
}
