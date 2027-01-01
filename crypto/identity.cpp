// Ed25519 signatures and SHA-256 on OpenSSL.
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>
#include <cstdint>
#include <memory>
#include <stdexcept>
#include "identity.hpp"

namespace kast::crypto {

namespace {

using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Md = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
using PkeyCtx = std::unique_ptr<EVP_PKEY_CTX, decltype(&EVP_PKEY_CTX_free)>;
using Aes = std::unique_ptr<EVP_CIPHER_CTX, decltype(&EVP_CIPHER_CTX_free)>;

void need(bool ok) {
    if (!ok) throw std::runtime_error("signing operation failed or bad data");
}

const unsigned char* bytes(const std::string& s) { return reinterpret_cast<const unsigned char*>(s.data()); }
unsigned char* bytes(std::string& s) { return reinterpret_cast<unsigned char*>(&s[0]); }

// X25519 followed by HKDF-SHA256: one AES-256 key per message
std::string messageKey(const std::string& secret, const std::string& peer, const std::string& info) {
    Key mine(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, bytes(secret), secret.size()), EVP_PKEY_free);
    Key theirs(EVP_PKEY_new_raw_public_key(EVP_PKEY_X25519, nullptr, bytes(peer), peer.size()), EVP_PKEY_free);
    need(mine && theirs);
    PkeyCtx dh(EVP_PKEY_CTX_new(mine.get(), nullptr), EVP_PKEY_CTX_free);
    std::string shared(32, '\0'), key(32, '\0');
    std::size_t n = shared.size(), m = key.size();
    need(dh && EVP_PKEY_derive_init(dh.get()) == 1 && EVP_PKEY_derive_set_peer(dh.get(), theirs.get()) == 1
         && EVP_PKEY_derive(dh.get(), bytes(shared), &n) == 1 && n == 32);
    PkeyCtx kdf(EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, nullptr), EVP_PKEY_CTX_free);
    need(kdf && EVP_PKEY_derive_init(kdf.get()) == 1
         && EVP_PKEY_CTX_set_hkdf_md(kdf.get(), EVP_sha256()) == 1
         && EVP_PKEY_CTX_set1_hkdf_key(kdf.get(), bytes(shared), int(shared.size())) == 1
         && EVP_PKEY_CTX_add1_hkdf_info(kdf.get(), bytes(info), int(info.size())) == 1
         && EVP_PKEY_derive(kdf.get(), bytes(key), &m) == 1 && m == 32);
    OPENSSL_cleanse(&shared[0], shared.size());
    return key;
}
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

EncryptionKey newEncryptionKey() {
    Key k(EVP_PKEY_Q_keygen(nullptr, nullptr, "X25519"), EVP_PKEY_free);
    need(k != nullptr);
    EncryptionKey out{std::string(32, '\0'), std::string(32, '\0')};
    std::size_t n = 32, m = 32;
    need(EVP_PKEY_get_raw_private_key(k.get(), bytes(out.secret), &n) == 1 && n == 32);
    need(EVP_PKEY_get_raw_public_key(k.get(), bytes(out.publicKey), &m) == 1 && m == 32);
    return out;
}

// layout: sender's one-time public key (32), nonce (12), ciphertext, tag (16)
std::string seal(const std::string& recipient, const std::string& context, const std::string& plain) {
    need(!plain.empty() && plain.size() < 1000000);
    EncryptionKey once = newEncryptionKey();
    std::string key = messageKey(once.secret, recipient, once.publicKey + recipient);
    std::string nonce(12, '\0'), out(plain.size(), '\0'), tag(16, '\0');
    need(RAND_bytes(bytes(nonce), 12) == 1);
    Aes c(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n = 0, last = 0;
    need(c && EVP_EncryptInit_ex(c.get(), EVP_aes_256_gcm(), nullptr, bytes(key), bytes(nonce)) == 1
         && EVP_EncryptUpdate(c.get(), nullptr, &n, bytes(context), int(context.size())) == 1
         && EVP_EncryptUpdate(c.get(), bytes(out), &n, bytes(plain), int(plain.size())) == 1
         && EVP_EncryptFinal_ex(c.get(), bytes(out) + n, &last) == 1
         && EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_GET_TAG, 16, bytes(tag)) == 1);
    OPENSSL_cleanse(&key[0], key.size());
    OPENSSL_cleanse(&once.secret[0], once.secret.size());
    return once.publicKey + nonce + out + tag;
}

std::string unseal(const std::string& secret, const std::string& context, const std::string& sealed) {
    need(sealed.size() > 60 && sealed.size() < 1000100);
    Key mine(EVP_PKEY_new_raw_private_key(EVP_PKEY_X25519, nullptr, bytes(secret), secret.size()), EVP_PKEY_free);
    std::string pub(32, '\0');
    std::size_t m = 32;
    need(mine && EVP_PKEY_get_raw_public_key(mine.get(), bytes(pub), &m) == 1 && m == 32);
    const std::string once = sealed.substr(0, 32), nonce = sealed.substr(32, 12), body = sealed.substr(44, sealed.size() - 60);
    std::string tag = sealed.substr(sealed.size() - 16), out(body.size(), '\0');
    std::string key = messageKey(secret, once, once + pub);
    Aes c(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n = 0, last = 0;
    need(c && EVP_DecryptInit_ex(c.get(), EVP_aes_256_gcm(), nullptr, bytes(key), bytes(nonce)) == 1
         && EVP_DecryptUpdate(c.get(), nullptr, &n, bytes(context), int(context.size())) == 1
         && EVP_DecryptUpdate(c.get(), bytes(out), &n, bytes(body), int(body.size())) == 1
         && EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_TAG, 16, bytes(tag)) == 1
         && EVP_DecryptFinal_ex(c.get(), bytes(out) + n, &last) == 1);
    OPENSSL_cleanse(&key[0], key.size());
    return out;
}

namespace {

const std::string backupMagic = "KASTBK1\n";

std::string passwordKey(const std::string& password, const std::string& salt) {
    std::string key(32, '\0');
    need(EVP_PBE_scrypt(password.data(), password.size(), bytes(salt), salt.size(),
                        std::uint64_t(1) << 17, 8, 1, std::uint64_t(256) << 20, bytes(key), key.size()) == 1);
    return key;
}
}

// layout: magic (8), salt (16), nonce (12), ciphertext, tag (16). The first 36 bytes are authenticated.
std::string sealWithPassword(const std::string& password, const std::string& plain) {
    need(password.size() >= 12 && !plain.empty() && plain.size() < 64000000);
    std::string salt(16, '\0'), nonce(12, '\0'), out(plain.size(), '\0'), tag(16, '\0');
    need(RAND_bytes(bytes(salt), 16) == 1 && RAND_bytes(bytes(nonce), 12) == 1);
    const std::string head = backupMagic + salt + nonce;
    std::string key = passwordKey(password, salt);
    Aes c(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n = 0, last = 0;
    need(c && EVP_EncryptInit_ex(c.get(), EVP_aes_256_gcm(), nullptr, bytes(key), bytes(nonce)) == 1
         && EVP_EncryptUpdate(c.get(), nullptr, &n, bytes(head), int(head.size())) == 1
         && EVP_EncryptUpdate(c.get(), bytes(out), &n, bytes(plain), int(plain.size())) == 1
         && EVP_EncryptFinal_ex(c.get(), bytes(out) + n, &last) == 1
         && EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_GET_TAG, 16, bytes(tag)) == 1);
    OPENSSL_cleanse(&key[0], key.size());
    return head + out + tag;
}

std::string unsealWithPassword(const std::string& password, const std::string& sealed) {
    need(sealed.size() > 52 && sealed.size() < 64000100 && sealed.compare(0, 8, backupMagic) == 0);
    const std::string head = sealed.substr(0, 36), salt = sealed.substr(8, 16), nonce = sealed.substr(24, 12),
                      body = sealed.substr(36, sealed.size() - 52);
    std::string tag = sealed.substr(sealed.size() - 16), out(body.size(), '\0');
    std::string key = passwordKey(password, salt);
    Aes c(EVP_CIPHER_CTX_new(), EVP_CIPHER_CTX_free);
    int n = 0, last = 0;
    need(c && EVP_DecryptInit_ex(c.get(), EVP_aes_256_gcm(), nullptr, bytes(key), bytes(nonce)) == 1
         && EVP_DecryptUpdate(c.get(), nullptr, &n, bytes(head), int(head.size())) == 1
         && EVP_DecryptUpdate(c.get(), bytes(out), &n, bytes(body), int(body.size())) == 1
         && EVP_CIPHER_CTX_ctrl(c.get(), EVP_CTRL_GCM_SET_TAG, 16, bytes(tag)) == 1
         && EVP_DecryptFinal_ex(c.get(), bytes(out) + n, &last) == 1);
    OPENSSL_cleanse(&key[0], key.size());
    return out;
}

std::string randomHex(std::size_t count) {
    need(count > 0 && count <= 64);
    std::string raw(count, '\0'), out;
    need(RAND_bytes(bytes(raw), int(count)) == 1);
    static const char* digits = "0123456789ABCDEF";
    for (unsigned char c : raw) { out += digits[c >> 4]; out += digits[c & 15]; }
    return out;
}

std::string sha256Hex(const std::string& data) {
    unsigned char d[EVP_MAX_MD_SIZE]; unsigned int len = 0;
    need(EVP_Digest(data.data(), data.size(), d, &len, EVP_sha256(), nullptr));
    static const char* digits = "0123456789ABCDEF";
    std::string out; for (unsigned i = 0; i < len; ++i) { out += digits[d[i] >> 4]; out += digits[d[i] & 15]; }
    return out;
}
}
