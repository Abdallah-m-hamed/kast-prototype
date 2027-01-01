#pragma once
#include <filesystem>
#include <string>
#include "identity.hpp"

//=====================================================================================================

namespace kast::storage {

// the keys that make up one user
struct Account { std::string name; crypto::SigningKey signing; crypto::EncryptionKey encryption; };

// kept in root/account, never overwritten. Readable by the owner only, not encrypted.
void saveAccount(const std::filesystem::path& root, const Account& a);
Account loadAccount(const std::filesystem::path& root);

// one password-locked file with the account and its elections. One-time proof values are left out.
void exportBackup(const std::filesystem::path& root, const std::filesystem::path& file, const std::string& password);

// restores into root; changes nothing if the file is wrong or would replace different data
void importBackup(const std::filesystem::path& root, const std::filesystem::path& file, const std::string& password);
}
