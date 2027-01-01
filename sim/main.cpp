// A whole election in one program: every role is played here, with no network.
#include <algorithm>
#include <fstream>
#include <iostream>
#include <sstream>
#include <stdexcept>
#include "console.hpp"
#include "play.hpp"
#include "record.hpp"

using namespace kast::election;
using namespace kast::sim;
namespace kc = kast::crypto;

namespace {

void title(const std::string& text) { std::cout << "\n" << heading("=== " + text + " ===") << "\n"; }

// option numbers separated by spaces; an empty line is a blank vote
std::vector<std::size_t> choose(const Question& q) {
    for (;;) {
        std::istringstream in(ask("Your choice (number)"));
        std::vector<std::size_t> picks;
        std::string word;
        bool ok = true;
        while (in >> word) {
            std::size_t n = 0;
            while (n < q.options.size() && word != std::to_string(n + 1)) ++n;
            ok = ok && n < q.options.size() && std::find(picks.begin(), picks.end(), n) == picks.end();
            picks.push_back(n);
        }
        if (ok && picks.size() <= std::size_t(q.limit)) return picks;
        std::cout << "Pick at most " << q.limit << " of the listed numbers, each once.\n";
    }
}

struct Setup {
    std::string title, question;
    std::vector<std::string> options;
    int limit, guardians, threshold, voters;
};

Setup askSetup() {
    title("Election setup");
    Setup s;
    s.title = ask("Title", EXAMPLE_TITLE, true);
    s.question = ask("Question", EXAMPLE_QUESTION, true);
    while (s.options.size() < 2)
        s.options = splitOptions(ask("Options, separated by commas", EXAMPLE_OPTIONS, true));
    s.limit = number("How many options may a voter pick", 1, int(s.options.size()), 1);
    s.guardians = number("Number of guardians", 1, 9, 3);
    s.threshold = number("Guardians needed to decrypt", 1, s.guardians, s.guardians / 2 + 1);
    s.voters = number("Number of voters", 2, 50, 3);
    return s;
}

// how one voter behaves: asked at the keyboard, or scripted for the demo
struct Step { std::vector<std::size_t> picks; bool challenge; };

Record runElection(const Setup& s, const std::vector<std::vector<Step>>& script, const std::vector<int>& chosen) {
    auto cb = kc::makeOpenSslBackend();
    Record r;

    // ---------------------------------------------------------------- keys and manifest
    const auto admin = kc::newSigningKey();
    std::vector<kc::SigningKey> guardianKeys, voterKeys;
    std::vector<kc::EncryptionKey> boxes;
    Manifest& m = r.manifest;
    m = {s.title, {"admin", admin.publicKey}, {}, {{s.question, s.options, s.limit}}, s.threshold, 2,
         {JoinMode::Approval, "", 0, std::max(2, s.voters), kc::sha256Hex(kc::randomHex(16))}};
    for (int i = 0; i < s.guardians; ++i) {
        guardianKeys.push_back(kc::newSigningKey()); boxes.push_back(kc::newEncryptionKey());
        m.guardians.push_back({"guardian-" + std::to_string(i + 1), guardianKeys[i].publicKey, boxes[i].publicKey});
    }
    std::vector<Person> voters;
    for (int i = 0; i < s.voters; ++i) {
        voterKeys.push_back(kc::newSigningKey());
        voters.push_back({"voter-" + std::to_string(i + 1), voterKeys[i].publicKey});
    }
    r.adminSignature = signManifest(m, admin.secret);
    const kc::Setup setup{electionId(m), s.guardians, s.threshold};
    std::cout << "Election id: " << setup.context.substr(0, 16) << "...\n";

    // ---------------------------------------------------------------- key ceremony
    title("Key ceremony");
    std::vector<Blob> secrets;
    Blobs commitments;
    for (int id = 1; id <= s.guardians; ++id) {
        secrets.push_back(cb->newSecret(s.threshold));
        commitments.push_back(cb->publicCommitments(setup, id, secrets.back()));
        r.board.commitments.push_back(signCommitments(m, id, commitments.back(), guardianKeys[id - 1].secret));
        std::cout << "guardian-" << id << " published commitments with Schnorr proofs\n";
    }
    std::vector<kc::GuardianKeys> keys;
    for (int me = 1; me <= s.guardians; ++me) {
        kc::GuardianKeys k{me, secrets[me - 1], {}, commitments};
        for (int from = 1; from <= s.guardians; ++from) {
            const SealedShare sent = sealShare(m, from, me, cb->shareFor(secrets[from - 1], me), guardianKeys[from - 1].secret);
            k.shares.push_back(openShare(m, r.board.commitments, sent, me, boxes[me - 1].secret));
        }
        keys.push_back(k);
        std::cout << "guardian-" << me << " received and verified " << s.guardians << " encrypted shares\n";
    }
    const Blob key = jointKey(m, r.board.commitments);
    std::cout << "Joint election key: " << key.substr(0, 32) << "...\n";
    r.board.voters = signVoterList(m, voters, admin.secret);

    // ---------------------------------------------------------------- voting
    title("Voting");
    for (int v = 0; v < s.voters; ++v) {
        std::size_t step = 0;
        for (bool done = false; !done;) {
            std::cout << "\nvoter-" << v + 1 << ": " << s.question << '\n';
            for (std::size_t o = 0; o < s.options.size(); ++o) std::cout << "  " << o + 1 << ". " << s.options[o] << '\n';
            const Step* planned = script.empty() ? nullptr : &script.at(v).at(step++);
            const Picks picks{planned ? planned->picks : choose(m.questions[0])};
            Prepared p = prepareBallot(m, r.board, v, picks);
            std::cout << "Ballot encrypted. Confirmation code: " << confirmationCode(m, p.ballot).substr(0, 16) << '\n';
            const bool challenge = planned ? planned->challenge
                : number("1 = cast this ballot, 2 = challenge it", 1, 2, 1) == 2;
            if (challenge) {
                const bool honest = checkOpened(m, r.board, p, picks);
                std::cout << "Challenged: opening " << (honest ? "matches your choice" : "DOES NOT match")
                          << ". This ballot is never counted; vote again.\n";
                r.challenged.push_back({p, picks});
            }
            else {
                signBallot(m, r.board, p.ballot, voterKeys[v].secret);
                if (!checkBallot(m, r.board, p.ballot)) throw std::runtime_error("ballot rejected");
                r.cast.push_back(p.ballot);                     // the opening is dropped here
                std::cout << "Cast: proofs verified, ballot accepted.\n";
                done = true;
            }
        }
    }

    // ---------------------------------------------------------------- tally and decryption
    title("Tally");
    std::vector<std::pair<int, Signed>> approvals;
    for (int id = 1; id <= s.guardians; ++id) {
        Blob approved;
        approvals.push_back({id, approveRecord(m, r.board, r.cast, id, guardianKeys[id - 1].secret, approved)});
        std::cout << "guardian-" << id << " checked all ballots and approved the record\n";
    }
    const Blob tally = approvedTally(m, r.board, r.cast, approvals);
    std::cout << r.cast.size() << " encrypted ballots added together (no ballot was decrypted)\n";

    title("Threshold decryption");
    r.decryptors = chosen;
    while (r.decryptors.size() < std::size_t(s.threshold)) {
        const int id = number("Guardian taking part (number)", 1, s.guardians, int(r.decryptors.size()) + 1);
        if (std::find(r.decryptors.begin(), r.decryptors.end(), id) == r.decryptors.end()) r.decryptors.push_back(id);
    }
    Blobs states;
    for (int id : r.decryptors) {
        const auto proof = cb->startProof(tally);
        states.push_back(proof.state); r.reveals.push_back(proof.reveal);
        r.commits.push_back(cb->commit(setup, id, proof.reveal));
        r.partials.push_back(cb->partialDecrypt(setup, keys[id - 1], tally));
        std::cout << "guardian-" << id << " made a partial decryption and committed to its proof\n";
    }
    for (std::size_t j = 0; j < r.decryptors.size(); ++j)
        r.responses.push_back(cb->respond(setup, keys[r.decryptors[j] - 1], states[j], tally, r.decryptors,
                                          r.commits, r.partials, r.reveals));
    int bad = 0;
    if (!cb->combine(setup, commitments, tally, r.decryptors, r.commits, r.partials, r.reveals, r.responses,
                     r.cast.size(), r.totals, bad))
        throw std::runtime_error("decryption failed");

    printResult(r);
    return r;
}

void save(const Record& r, const std::string& file) {
    std::ofstream out(file, std::ios::binary);
    out << encode(r);
    if (!out.flush()) throw std::runtime_error("cannot write " + file);
    std::cout << "\nPublic record saved to " << file << '\n';
}

Record load(const std::string& file) {
    std::ifstream in(file, std::ios::binary);
    if (!in) throw std::runtime_error("cannot read " + file);
    std::ostringstream text; text << in.rdbuf();
    return decode(text.str());
}

void demo(const std::string& file) {
    std::cout << "Demo: 3 guardians (2 needed), 3 voters, one challenged ballot.\n";
    const Setup s{EXAMPLE_TITLE, EXAMPLE_QUESTION, splitOptions(EXAMPLE_OPTIONS), 1, 3, 2, 3};
    const std::vector<std::vector<Step>> script{{{{0}, false}}, {{{1}, true}, {{1}, false}}, {{{0}, false}}};
    const Record r = runElection(s, script, {1, 3});
    save(r, file);

    title("Independent verification of the saved record");
    const Record saved = load(file);
    if (!verify(saved, true)) throw std::runtime_error("verification failed");

    title("Cheating attempts (each must be rejected)");
    Record x = saved; std::swap(x.totals[0], x.totals[1]);
    std::cout << "result changed:            " << (verify(x, false) ? bad("ACCEPTED (bug)") : good("rejected")) << '\n';
    x = saved; x.cast.pop_back();
    std::cout << "one ballot removed:        " << (verify(x, false) ? bad("ACCEPTED (bug)") : good("rejected")) << '\n';
    x = saved; x.cast.push_back(x.cast[0]);
    std::cout << "one ballot counted twice:  " << (verify(x, false) ? bad("ACCEPTED (bug)") : good("rejected")) << '\n';
    x = saved; char& c = x.cast[0].pages[0][100]; c = c == '1' ? '2' : '1';
    std::cout << "encrypted ballot altered:  " << (verify(x, false) ? bad("ACCEPTED (bug)") : good("rejected")) << '\n';
}

// the first screen: shown when kast_sim starts without a command
void start() {
    for (;;) {
        const std::string line = heading("==============================");
        std::cout << "\n" << line << "\n" << heading("   KAST election simulation") << "\n" << line
                  << "\nWhat is your role?\n"
                  << "  " << key("1.") << " Admin     (run the election)\n"
                  << "  " << key("2.") << " Guardian  (help decrypt the result)\n"
                  << "  " << key("3.") << " Voter     (cast a ballot)\n"
                  << "Other\n"
                  << "  " << key("4.") << " Verify a saved election record\n"
                  << "  " << key("5.") << " Watch a full demo\n"
                  << "  " << key("0.") << " Exit\n";
        const std::string pick = ask("Choose");
        try {
            if (pick == "0") return;
            else if (pick == "1") play("admin", "election.record");
            else if (pick == "2") play("guardian", "election.record");
            else if (pick == "3") play("voter", "election.record");
            else if (pick == "4") {
                const Record r = load(ask("File", "election.record"));
                std::cout << (verify(r, true) ? "VALID\n" : "NOT valid\n");
            }
            else if (pick == "5") demo("election.record");
            else std::cout << "Choose a number from the list.\n";
        }
        catch (const std::exception& e) {
            if (!std::cin) throw;                       // end of input: stop
            std::cout << "Error: " << e.what() << '\n';
        }
    }
}
}

int main(int argc, char** argv) {
    const std::string command = argc > 1 ? argv[1] : "";
    const std::string file = argc > 2 ? argv[2] : "election.record";
    try {
        if (command.empty()) start();
        else if (command == "admin" || command == "guardian" || command == "voter") play(command, file);
        else if (command == "demo") demo(file);
        else if (command == "run") {
            const Record r = runElection(askSetup(), {}, {});
            save(r, file);
            std::cout << "Check it with: kast_sim verify " << file << '\n';
        }
        else if (command == "verify") {
            const Record r = load(file);
            const bool ok = verify(r, true);
            std::cout << "Confirmation codes of the counted ballots (a voter looks for their own):\n";
            for (auto& b : r.cast) std::cout << "  " << confirmationCode(r.manifest, b).substr(0, 16) << '\n';
            std::cout << (ok ? "\nThe election record is VALID.\n" : "\nThe election record is NOT valid.\n");
            return ok ? 0 : 1;
        }
        else {
            std::cout << "kast_sim admin|guardian|voter   play one role; scripts play the others\n"
                         "kast_sim demo [file]     a scripted election, then verification and cheating attempts\n"
                         "kast_sim run [file]      an election you play yourself\n"
                         "kast_sim verify [file]   check a saved election record\n";
            return command == "help" ? 0 : 2;
        }
        return 0;
    }
    catch (const std::exception& e) {
        std::cerr << "Error: " << e.what() << '\n';
        return 1;
    }
}
