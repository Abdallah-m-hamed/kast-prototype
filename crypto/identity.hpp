#pragma once
#include <string>

//=====================================================================================================

namespace kast::crypto {

struct SigningKey { std::string secret, publicKey; };   // raw Ed25519 keys

SigningKey newSigningKey();

std::string sign(const std::string& secret, const std::string& message);

bool verify(const std::string& publicKey, const std::string& message, const std::string& signature);

struct EncryptionKey { std::string secret, publicKey; };   // raw X25519 keys

EncryptionKey newEncryptionKey();

// only the holder of the recipient's secret can read it; context must match to open
std::string seal(const std::string& recipient, const std::string& context, const std::string& plain);

std::string unseal(const std::string& secret, const std::string& context, const std::string& sealed);

// a file locked with a password: scrypt (slow on purpose), then AES-256-GCM
std::string sealWithPassword(const std::string& password, const std::string& plain);

std::string unsealWithPassword(const std::string& password, const std::string& sealed); // throws if wrong or changed

std::string randomHex(std::size_t bytes);

std::string sha256Hex(const std::string& data);
}
