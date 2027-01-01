#pragma once
#include <string>

//=====================================================================================================

namespace kast::crypto {

struct SigningKey { std::string secret, publicKey; };   // raw Ed25519 keys

SigningKey newSigningKey();

std::string sign(const std::string& secret, const std::string& message);

bool verify(const std::string& publicKey, const std::string& message, const std::string& signature);

std::string sha256Hex(const std::string& data);
}
