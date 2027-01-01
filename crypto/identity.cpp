// Ed25519 signatures and SHA-256 on OpenSSL.
#include <openssl/evp.h>
#include <memory>
#include <stdexcept>
#include "identity.hpp"

namespace kast::crypto {

namespace {

using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Md = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

void need(bool ok) {
    if (!ok) throw std::runtime_error("signing operation failed or bad data");
}

const unsigned char* bytes(const std::string& s) { return reinterpret_cast<const unsigned char*>(s.data()); }
unsigned char* bytes(std::string& s) { return reinterpret_cast<unsigned char*>(&s[0]); }
}

SigningKey newSigningKey() {
    Key k(EVP_PKEY_Q_keygen(nullptr, nullptr, "ED25519"), EVP_PKEY_free);
    need(k != nullptr);
    SigningKey out{std::string(32, '\0'), std::string(32, '\0')};
    std::size_t n = 32, m = 32;
    need(EVP_PKEY_get_raw_private_key(k.get(), bytes(out.secret), &n) == 1 && n == 32);
    need(EVP_PKEY_get_raw_public_key(k.get(), bytes(out.publicKey), &m) == 1 && m == 32);
    return out;
}

std::string sign(const std::string& secret, const std::string& message) {
    Key k(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, bytes(secret), secret.size()), EVP_PKEY_free);
    Md md(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    std::string out(64, '\0');
    std::size_t n = out.size();
    need(k && md && EVP_DigestSignInit(md.get(), nullptr, nullptr, nullptr, k.get()) == 1);
    need(EVP_DigestSign(md.get(), bytes(out), &n, bytes(message), message.size()) == 1 && n == 64);
    return out;
}

bool verify(const std::string& publicKey, const std::string& message, const std::string& signature) {
    Key k(EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519, nullptr, bytes(publicKey), publicKey.size()), EVP_PKEY_free);
    Md md(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    return k && md && EVP_DigestVerifyInit(md.get(), nullptr, nullptr, nullptr, k.get()) == 1
        && EVP_DigestVerify(md.get(), bytes(signature), signature.size(), bytes(message), message.size()) == 1;
}

std::string sha256Hex(const std::string& data) {
    unsigned char d[EVP_MAX_MD_SIZE]; unsigned int len = 0;
    need(EVP_Digest(data.data(), data.size(), d, &len, EVP_sha256(), nullptr));
    static const char* digits = "0123456789ABCDEF";
    std::string out; for (unsigned i = 0; i < len; ++i) { out += digits[d[i] >> 4]; out += digits[d[i] & 15]; }
    return out;
}
}
