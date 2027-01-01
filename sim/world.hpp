#pragma once
#include <map>
#include <set>
#include <string>
#include <vector>
#include "record.hpp"

//=====================================================================================================

namespace kast::sim {

constexpr int GUARDIANS = 3, VOTERS = 3;

struct Guardian {                      // the private side stays here
    crypto::SigningKey key; crypto::EncryptionKey box;
    Blob secret, commitments, proofState;
    std::vector<election::SealedShare> inbox;          // one from each guardian
    crypto::GuardianKeys keys{};
    bool published = false, sent = false, verified = false;
    Blob approved, commit, reveal, partial, response;
};

struct Voter {
    crypto::SigningKey key;
    bool requested = false, accepted = false, rejected = false, voted = false;
    election::Prepared prepared; Picks picks; bool hasPrepared = false;
    Blob code;                                          // of the cast ballot
};

// one election in memory. Each role acts through these functions; every can..() says if it may act now.
class World {
public:
    World();

    Record r;
    std::vector<Guardian> guardians;
    std::vector<Voter> voters;
    bool created = false, locked = false, opened = false, closed = false, published = false;
    Blob tally;
    std::vector<std::pair<int, election::Signed>> approvals;

    // admin
    void create(const std::string& title, const election::Question& q, int threshold);
    void decide(int v, bool accept);
    bool canLock() const;        void lock();
    bool canOpen() const;        void open();
    bool canClose() const;       void close();
    bool canStartDecryption() const;  void startDecryption(const std::vector<int>& ids);
    bool canPublish() const;     void publish();

    // guardian (id from 1)
    bool canMakeSecret(int id) const;   void makeSecret(int id);
    bool canPublishCommitments(int id) const; void publishCommitments(int id);
    bool canSendShares(int id) const;   void sendShares(int id);
    bool canVerifyShares(int id) const; void verifyShares(int id);
    bool canApprove(int id) const;      void approve(int id);
    bool canPartial(int id) const;      void partial(int id);
    bool canReveal(int id) const;       void reveal(int id);
    bool canRespond(int id) const;      void respond(int id);

    // voter (index from 0)
    bool canRequest(int v) const;  void request(int v);
    bool canPrepare(int v) const;  void prepare(int v, const Picks& picks);
    void cast(int v);
    bool challenge(int v);

private:
    std::unique_ptr<crypto::CryptoBackend> cb;
    crypto::SigningKey admin;
    std::set<int> revealed;                             // guardians whose proof value is public
    crypto::Setup setup() const;
    bool chosen(int id) const;
    Blobs inOrder(Blob Guardian::*what) const;
};

// the scripts that play the other roles: each does one thing and returns true, or false if it must wait
bool adminBot(World& w);
bool guardianBot(World& w, int id);
bool voterBot(World& w, int v);
}
