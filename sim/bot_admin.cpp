// The admin played by a script.
#include <iostream>
#include "console.hpp"
#include "world.hpp"

namespace kast::sim {

bool adminBot(World& w) {
    auto say = [](const std::string& what) { std::cout << faint("  [admin script] " + what) << '\n'; };
    if (!w.created) { w.create(EXAMPLE_TITLE, {EXAMPLE_QUESTION, splitOptions(EXAMPLE_OPTIONS), 1}, 2); say("created the election (2 of 3 guardians)"); return true; }
    for (int v = 0; v < VOTERS; ++v)
        if (w.voters[v].requested && !w.voters[v].accepted && !w.voters[v].rejected) {
            w.decide(v, true); say("approved voter-" + std::to_string(v + 1)); return true;
        }
    if (w.canLock()) { w.lock(); say("locked and signed the voter list"); return true; }
    if (w.canOpen()) { w.open(); say("opened voting"); return true; }
    if (w.canClose()) {
        for (auto& v : w.voters) if (v.accepted && !v.voted) return false;     // waits for everybody
        w.close(); say("closed voting"); return true;
    }
    if (w.canStartDecryption()) { w.startDecryption({1, 2}); say("asked guardians 1 and 2 to decrypt"); return true; }
    if (w.canPublish()) { w.publish(); say("combined the parts and published the result"); return true; }
    return false;
}
}
