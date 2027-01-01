# KAST election simulation

An ElectionGuard-inspired prototype in C++ with OpenSSL. It is NOT ElectionGuard and is not compatible with it.

## Build and run
Needs a C++17 compiler, CMake and OpenSSL 3.

    cmake -S . -B build && cmake --build build
    ./build/kast_sim            # choose a role: admin, guardian or voter
    ./build/kast_sim demo       # full scripted election, verification and cheating attempts
    ./build/kast_sim verify     # check election.record
    ctest --test-dir build      # tests

## Folders
- crypto/   threshold ElGamal, zero-knowledge proofs, signatures, encrypted shares
- election/ manifest, ballots, approvals, encoding
- sim/      the simulation; bot_admin, bot_guardian and bot_voter play the other roles
- tests/    crypto and election tests

## Differences from ElectionGuard and limits
- Own group (RFC 3526, 3072-bit, g = 4), hashing and encoding; not tested against ElectionGuard data.
- Ballots are signed with the voter's key, so voting is not anonymous.
- One program plays every role, so secrets are not separated between people.
- The verifier trusts the admin and guardian keys written in the record.
- A ballot left out before publishing is noticed only by a voter looking for their confirmation code.
- Not independently reviewed. Not for real elections.
