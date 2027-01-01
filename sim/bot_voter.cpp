// A voter played by a script: votes at random.
#include <iostream>
#include "console.hpp"
#include "world.hpp"

namespace kast::sim {

bool voterBot(World& w, int v) {
    auto say = [&](const char* what) { std::cout << faint("  [voter-" + std::to_string(v + 1) + " script] " + what) << '\n'; return true; };
    if (w.canRequest(v)) { w.request(v); return say("asked to join"); }
    if (w.canPrepare(v)) {
        const std::size_t options = w.r.manifest.questions[0].options.size();
        const std::size_t pick = std::stoul(crypto::randomHex(2), nullptr, 16) % options;
        w.prepare(v, {{pick}});
        w.cast(v);
        return say("cast an encrypted ballot");
    }
    return false;
}
}
