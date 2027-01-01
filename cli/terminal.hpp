#pragma once
#include <string>

//=====================================================================================================

namespace kast::cli {

// text from other people is printed without control characters
std::string safe(const std::string& text);

std::string ask(const std::string& prompt);               // throws at end of input
std::string askPassword(const std::string& prompt);       // not echoed
bool confirm(const std::string& prompt);

void restoreTerminalOnSignal();
}
