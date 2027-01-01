#pragma once
#include <filesystem>
#include <string>

//=====================================================================================================

namespace kast::storage {

void need(bool ok, const char* why);

std::string read(const std::filesystem::path& p);

// complete or absent, readable by the owner only. once: fail if the file already exists
void write(const std::filesystem::path& p, const std::string& body, bool once);

void ownerOnly(const std::filesystem::path& d);

void syncDir(const std::filesystem::path& d);            // makes a rename or delete permanent
}
