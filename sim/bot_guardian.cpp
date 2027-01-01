// A guardian played by a script.
#include <iostream>
#include "console.hpp"
#include "world.hpp"

namespace kast::sim {

bool guardianBot(World& w, int id) {
    auto say = [&](const char* what) { std::cout << faint("  [guardian-" + std::to_string(id) + " script] " + what) << '\n'; return true; };
    if (w.canMakeSecret(id)) { w.makeSecret(id); return say("made a secret polynomial"); }
    if (w.canPublishCommitments(id)) { w.publishCommitments(id); return say("published commitments and proofs"); }
    if (w.canSendShares(id)) { w.sendShares(id); return say("sent encrypted shares"); }
    if (w.canVerifyShares(id)) { w.verifyShares(id); return say("verified the shares it received"); }
    if (w.canApprove(id)) { w.approve(id); return say("checked the ballots and approved the record"); }
    if (w.canPartial(id)) { w.partial(id); return say("made a partial decryption and committed"); }
    if (w.canReveal(id)) { w.reveal(id); return say("revealed its proof value"); }
    if (w.canRespond(id)) { w.respond(id); return say("sent its proof response"); }
    return false;
}
}
