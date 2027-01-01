#include <stdexcept>
#include "state.hpp"

namespace kast::election {

namespace {
const char* const names[] = {"CREATED", "CONFIGURED", "GUARDIAN_REGISTRATION", "KEY_CEREMONY", "KEY_READY", "OPEN", "CLOSED",
    "TALLY_PUBLISHED", "DECRYPTION_CEREMONY", "RESULTS_PUBLISHED", "VERIFIED", "SUSPENDED", "ABORTED", "FAILED"};
}

bool canMove(State from, State to) {
    if (from == State::Aborted || from == State::Failed || from == State::Verified) return false;
    if (to == State::Aborted) return from != State::ResultsPublished;
    if (to == State::Failed) return from == State::KeyCeremony || from == State::DecryptionCeremony;
    if (to == State::Suspended) return from == State::Open;
    if (from == State::Suspended) return to == State::Open || to == State::Closed;
    return to <= State::Verified && int(to) == int(from) + 1;      // otherwise one step forward only
}

std::string name(State s) { return names[int(s)]; }

State parseState(const std::string& text) {
    for (int i = 0; i <= int(State::Failed); ++i)
        if (text == names[i]) return State(i);
    throw std::runtime_error("unknown election state");
}
}
