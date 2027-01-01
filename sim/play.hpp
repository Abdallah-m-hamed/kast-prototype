#pragma once
#include <string>

//=====================================================================================================

namespace kast::sim {

// role: "admin", "guardian" or "voter"; the result is saved to file
void play(const std::string& role, const std::string& file);
}
