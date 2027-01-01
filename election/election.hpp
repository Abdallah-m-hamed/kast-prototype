#pragma once
#include <string>
#include <vector>
#include "crypto_backend.hpp"
#include "identity.hpp"

//=====================================================================================================

namespace kast::election {
using crypto::Blob;
using crypto::Blobs;

// publicKey checks signatures; encryptKey is for guardians only
struct Person { std::string name; Blob publicKey; Blob encryptKey{}; };
struct Question { std::string text; std::vector<std::string> options; int limit; };

struct Manifest {
    std::string title;
    Person admin;
    std::vector<Person> guardians, voters;
    std::vector<Question> questions;
    int threshold;
    int minBallots;                       // guardians never decrypt fewer
};

struct Signed { Blob body, signature; };
struct Ballot { std::size_t voter; Blobs pages; Blob signature; };
struct SealedShare { int from, to; Blob data, signature; };

// the id is the hash of the whole manifest: a different manifest is a different election
std::string electionId(const Manifest& m);

Blob signManifest(const Manifest& m, const Blob& adminSecret);
bool checkManifest(const Manifest& m, const Blob& adminSignature);

// guardians are numbered from 1, in manifest order
Signed signCommitments(const Manifest& m, int guardian, const Blob& commitments, const Blob& guardianSecret);

// built only from the guardians' signed commitments, never taken from the collector
Blob jointKey(const Manifest& m, const std::vector<Signed>& commitments);

// a key share for one guardian: encrypted to that guardian and signed by the sender
SealedShare sealShare(const Manifest& m, int from, int to, const Blob& share, const Blob& senderSecret);

// returns the share only if it is from that guardian, for me, unchanged and matches the commitments
Blob openShare(const Manifest& m, const std::vector<Signed>& commitments, const SealedShare& s, int me,
               const Blob& myDecryptSecret);

// picks: for each question, the chosen option indexes
Ballot makeBallot(const Manifest& m, const std::vector<Signed>& commitments, std::size_t voter,
                  const std::vector<std::vector<std::size_t>>& picks, const Blob& voterSecret);

bool checkBallot(const Manifest& m, const std::vector<Signed>& commitments, const Ballot& b);

// checks every ballot, then returns the encrypted tally; throws if the record is not acceptable
Blob checkRecord(const Manifest& m, const std::vector<Signed>& commitments, const std::vector<Ballot>& record);

// approved is the guardian's saved state: it must be stored before the approval is sent
Signed approveRecord(const Manifest& m, const std::vector<Signed>& commitments, const std::vector<Ballot>& record,
                     int guardian, const Blob& guardianSecret, Blob& approved);

// the tally a guardian may decrypt: enough guardians must have approved this same record
Blob approvedTally(const Manifest& m, const std::vector<Signed>& commitments, const std::vector<Ballot>& record,
                   const std::vector<std::pair<int, Signed>>& approvals);
}
