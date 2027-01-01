#pragma once
#include <string>

//=====================================================================================================

namespace kast::election {

enum class State { Created, Configured, GuardianRegistration, KeyCeremony, KeyReady, Open, Closed,
                   TallyPublished, DecryptionCeremony, ResultsPublished, Verified, Suspended, Aborted, Failed };

bool canMove(State from, State to);
std::string name(State s);
State parseState(const std::string& text);      // throws on an unknown name
}
