#pragma once
#include <memory>
#include <string>
#include <vector>

//=====================================================================================================

namespace kast::crypto {
using Blob = std::string;
using Blobs = std::vector<Blob>;

// context must be unique per election (use a hash of the manifest). It goes into every proof.
struct Setup { Blob context; int guardians; int threshold; };

// shares and commitments hold one entry per guardian, in id order (ids start at 1)
struct GuardianKeys {   int id;
                        Blob secret;
                        Blobs shares, commitments;
                    };

struct Encrypted { Blob ballot, opening; };          // opening stays on the voter's device

struct ProofStart { Blob state, reveal; };          // state stays with the guardian, use once

//=====================================================================================================

class CryptoBackend {
public:
    virtual ~CryptoBackend() = default;

    // key ceremony

    virtual Blob newSecret(int k) = 0; // private polynomial coefficients, never shared

    virtual Blob publicCommitments(const Setup& s, int id, const Blob& secret) = 0; // commitments plus a Schnorr proof for each coefficient

    virtual bool checkCommitments(const Setup& s, int id, const Blob& commitments) = 0;

    virtual Blob shareFor(const Blob& secret, int other) = 0;

    virtual bool checkShare(const Setup& s, int me, int from, const Blob& share, const Blob& commitments) = 0;

    virtual Blob jointKey(const Setup& s, const Blobs& commitments) = 0; // throws unless every proof verifies

    // voting (context: election, question and the voter's ballot tag)

    virtual Encrypted encrypt(const Blob& context, const Blob& key, const std::vector<int>& values) = 0;

    virtual bool verifyBallot(const Blob& context, const Blob& key, std::size_t size, int limit, const Blob& ballot) = 0;

    virtual bool checkChallenge(const Blob& key, const Encrypted& e, const std::vector<int>& values) = 0;

    virtual Blob confirmationCode(const Blob& context, const Blobs& ballots) = 0;

    // tally (verify every ballot first)

    virtual Blob tally(const std::vector<Blobs>& ballots, const std::vector<std::size_t>& options) = 0;

    // decryption: partialDecrypt + startProof + commit, then reveal, then respond, then combine

    virtual Blob partialDecrypt(const Setup& s, const GuardianKeys& g, const Blob& tally) = 0;

    virtual ProofStart startProof(const Blob& tally) = 0;

    virtual Blob commit(const Setup& s, int id, const Blob& reveal) = 0;

    // the guardian computes the challenge itself; commits, partials and reveals follow the order of set
    virtual Blob respond(const Setup& s, const GuardianKeys& g, const Blob& state, const Blob& tally,
        const std::vector<int>& set, const Blobs& commits, const Blobs& partials, const Blobs& reveals) = 0;

    // false if anything fails; badGuardian is the id at fault, or 0 if no single guardian is
    virtual bool combine(const Setup& s, const Blobs& commitments, const Blob& tally, const std::vector<int>& set,
        const Blobs& commits, const Blobs& partials, const Blobs& reveals, const Blobs& responses,
        std::size_t maxVotes, std::vector<std::size_t>& totals, int& badGuardian) = 0;
};
std::unique_ptr<CryptoBackend> makeOpenSslBackend();
}
