#pragma once
#include "election.hpp"

//=====================================================================================================

namespace kast::election {

// every field carries its length; decoding throws on anything extra, missing or not canonical
Blob encode(const Manifest& m);
Blob encode(const Signed& s);
Blob encode(const Ballot& b);
Blob encode(const SealedShare& s);
Blob encode(const std::vector<Person>& voters);

Manifest decodeManifest(const Blob& text);
Signed decodeSigned(const Blob& text);
Ballot decodeBallot(const Blob& text);
SealedShare decodeSealedShare(const Blob& text);
std::vector<Person> decodeVoters(const Blob& text);
}
