# KAST election simulation

An ElectionGuard-inspired prototype. It is NOT ElectionGuard and is not compatible with it.
Needs only a C++17 compiler, CMake and OpenSSL 3.

    cmake -S . -B build && cmake --build build
    ./build/kast_sim demo       # full scripted election + verification + cheating attempts
    ./build/kast_sim run        # play the election yourself
    ./build/kast_sim verify     # check election.record
    ctest --test-dir build      # tests

## Play one role
Run `./build/kast_sim` and choose your role on the first screen. Direct commands also work:

    ./build/kast_sim admin       # you run the election
    ./build/kast_sim guardian    # you are guardian-1
    ./build/kast_sim voter       # you are voter-1

The scripts for the other roles are sim/bot_admin.cpp, sim/bot_guardian.cpp and sim/bot_voter.cpp.
Enter 1 (or just press Enter) to do the next step.

## What it shows
Guardian key ceremony (threshold, Schnorr proofs, encrypted shares), encrypted ballots with zero-knowledge
proofs, cast or challenge, confirmation codes, homomorphic tally, threshold decryption with proofs,
and a public record that is verified on its own.

## Differences from ElectionGuard and limits
- Own group (RFC 3526, 3072-bit, g = 4), hashing and encoding; no test against ElectionGuard data.
- Ballots are signed with the voter's key, so voting is not anonymous.
- One program plays every role, so secrets are not separated between people here.
- The verifier trusts the admin and guardian keys written in the record.
- An admin can leave a ballot out before publishing. A voter notices only by looking for their confirmation code.
- Not independently reviewed. Not for real elections.
