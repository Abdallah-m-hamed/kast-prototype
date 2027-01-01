#pragma once
#include <filesystem>
#include <vector>
#include "election.hpp"
#include "join.hpp"
#include "state.hpp"

//=====================================================================================================

namespace kast::storage {
using crypto::Blob;

// one directory per user and election. Files are readable by the owner only; secrets are NOT encrypted.
class Store {
public:
    Store(const std::filesystem::path& root, const election::Manifest& m, const Blob& adminSignature); // creates or reopens
    election::Manifest manifest() const;

    election::State state() const;
    void move(election::State to);                  // throws if the step is not allowed

    void saveSecret(const Blob& secret);            // write once
    Blob secret() const;

    void saveProofState(const Blob& state);         // write once
    Blob takeProofState();                          // deleted before it is returned: one use only

    // received shares are kept sealed, one per sender
    void saveShare(const election::SealedShare& s);
    election::SealedShare share(int from) const;

    // collector: join requests, kept across restarts; no changes once voting is locked
    election::Roster roster() const;
    void saveRoster(const election::Roster& r);
    election::Signed lockVoters(const Blob& adminSecret);   // signs and stores the final list, write once
    election::Signed voterList() const;

    // stored before it is returned, so a restart cannot approve a second record
    election::Signed approve(const election::Board& board, const std::vector<election::Ballot>& record,
                             int guardian, const Blob& guardianSecret);

    // collector: only while OPEN, one ballot per voter
    void acceptBallot(const std::vector<election::Signed>& commitments, const election::Ballot& b);
    std::vector<election::Ballot> ballots() const;

private:
    std::filesystem::path dir;
};
}
