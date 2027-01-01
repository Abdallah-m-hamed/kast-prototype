// The menus for the role you play. The scripts play everyone else.
#include <algorithm>
#include <fstream>
#include <functional>
#include <sstream>
#include "console.hpp"
#include "play.hpp"
#include "world.hpp"

namespace kast::sim {

using namespace kast::election;

namespace {

struct Action { std::string label; std::function<bool()> when; std::function<void()> run; };

std::vector<std::size_t> choose(const Question& q) {
    for (std::size_t i = 0; i < q.options.size(); ++i) std::cout << "  " << i + 1 << ". " << q.options[i] << '\n';
    for (;;) {
        std::istringstream in(ask("Option number (up to " + std::to_string(q.limit) + ", spaces between)"));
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
        std::cout << "Use the listed numbers, each once.\n";
    }
}

std::vector<Action> adminActions(World& w) {
    std::vector<Action> a;
    a.push_back({"Create the election", [&] { return !w.created; }, [&] {
        const std::string title = ask("Title", EXAMPLE_TITLE, true);
        Question q{ask("Question", EXAMPLE_QUESTION, true), {}, 1};
        while (q.options.size() < 2) {
            q.options = splitOptions(ask("Options, separated by commas", EXAMPLE_OPTIONS, true));
        }
        q.limit = number("How many options may a voter pick", 1, int(q.options.size()), 1);
        w.create(title, q, number("Guardians needed to decrypt (of 3)", 1, GUARDIANS, 2));
    }});
    for (int v = 0; v < VOTERS; ++v) {
        const std::string who = "voter-" + std::to_string(v + 1);
        auto waiting = [&w, v] { return w.voters[v].requested && !w.voters[v].accepted && !w.voters[v].rejected; };
        a.push_back({"Approve " + who, waiting, [&w, v] { w.decide(v, true); }});
        a.push_back({"Reject " + who, [&w, v, waiting] {
            int others = 0;                                   // two voters must remain possible
            for (int i = 0; i < VOTERS; ++i) others += i != v && !w.voters[i].rejected;
            return waiting() && others >= 2; }, [&w, v] { w.decide(v, false); }});
    }
    a.push_back({"Lock the voter list", [&] { return w.canLock(); }, [&] { w.lock(); }});
    a.push_back({"Open voting", [&] { return w.canOpen(); }, [&] { w.open(); }});
    a.push_back({"Close voting", [&] { return w.canClose(); }, [&] { w.close(); }});
    a.push_back({"Start decryption", [&] { return w.canStartDecryption(); }, [&] {
        const int k = w.r.manifest.threshold;
        std::vector<int> ids;
        while (int(ids.size()) < k) {
            const int id = number("Guardian to take part", 1, GUARDIANS, int(ids.size()) + 1);
            if (std::find(ids.begin(), ids.end(), id) == ids.end()) ids.push_back(id);
        }
        w.startDecryption(ids);
    }});
    a.push_back({"Combine the parts and publish the result", [&] { return w.canPublish(); }, [&] { w.publish(); }});
    return a;
}

std::vector<Action> guardianActions(World& w) {          // you are guardian-1
    return {
        {"Make your secret polynomial", [&] { return w.canMakeSecret(1); }, [&] {
            w.makeSecret(1); std::cout << "Done. It is never shown or sent.\n"; }},
        {"Publish your commitments and proofs", [&] { return w.canPublishCommitments(1); }, [&] { w.publishCommitments(1); }},
        {"Send encrypted shares", [&] { return w.canSendShares(1); }, [&] { w.sendShares(1); }},
        {"Verify the shares you received", [&] { return w.canVerifyShares(1); }, [&] {
            w.verifyShares(1); std::cout << "All shares match the published commitments.\n"; }},
        {"Check the ballots and approve the record", [&] { return w.canApprove(1); }, [&] {
            w.approve(1); std::cout << w.r.cast.size() << " ballots verified.\n"; }},
        {"Make your partial decryption and commit", [&] { return w.canPartial(1); }, [&] { w.partial(1); }},
        {"Reveal your proof value", [&] { return w.canReveal(1); }, [&] { w.reveal(1); }},
        {"Compute and send your response", [&] { return w.canRespond(1); }, [&] { w.respond(1); }},
    };
}

std::vector<Action> voterActions(World& w) {             // you are voter-1
    Voter& me = w.voters[0];
    return {
        {"Ask to join the election", [&] { return w.canRequest(0); }, [&] { w.request(0); }},
        {"Fill in and encrypt a ballot", [&] { return w.canPrepare(0) && !me.hasPrepared; }, [&] {
            std::cout << w.r.manifest.questions[0].text << '\n';
            w.prepare(0, {choose(w.r.manifest.questions[0])});
            std::cout << "Encrypted. Confirmation code: "
                      << confirmationCode(w.r.manifest, me.prepared.ballot).substr(0, 16)
                      << "\nNow cast it, or challenge it to test that your device was honest.\n"; }},
        {"Cast this ballot", [&] { return me.hasPrepared; }, [&] {
            w.cast(0); std::cout << "Cast. Keep your confirmation code: " << me.code << '\n'; }},
        {"Challenge this ballot", [&] { return me.hasPrepared; }, [&] {
            std::cout << (w.challenge(0) ? "The opening matches your choice." : "WARNING: it does NOT match.")
                      << " This ballot will not be counted. Fill in a new one.\n"; }},
        {"Check that your ballot was counted", [&] { return w.published && me.voted; }, [&] {
            bool found = false;
            for (auto& b : w.r.cast) found = found || confirmationCode(w.r.manifest, b).substr(0, 16) == me.code;
            std::cout << "Code " << me.code << (found ? " is in the record.\n" : " is MISSING from the record.\n"); }},
    };
}
}

void play(const std::string& role, const std::string& file) {
    World w;
    const bool admin = role == "admin", guardian = role == "guardian", voter = role == "voter";
    std::vector<Action> actions = admin ? adminActions(w) : guardian ? guardianActions(w) : voterActions(w);

    // things every role may look at
    actions.push_back({"Show the election", [&] { return w.created; }, [&] {
        const Manifest& m = w.r.manifest;
        std::cout << m.title << ": " << m.questions[0].text << '\n';
        for (auto& o : m.questions[0].options) std::cout << "  - " << o << '\n';
        std::cout << m.threshold << " of " << GUARDIANS << " guardians needed to decrypt.\n"; }});
    actions.push_back({"Look at a cast ballot", [&] { return !w.r.cast.empty(); }, [&] {
        std::cout << "This is all anyone sees (start of the ciphertext):\n  " << w.r.cast[0].pages[0].substr(0, 96) << "...\n"; }});
    actions.push_back({"Verify the whole election", [&] { return w.published; }, [&] { verify(w.r, true); }});
    actions.push_back({"Try to cheat: swap the result", [&] { return w.published; }, [&] {
        Record x = w.r;
        std::rotate(x.totals.begin(), x.totals.begin() + 1, x.totals.end());
        if (x.totals == w.r.totals) x.totals[0] += 1;
        verify(x, true); }});

    std::cout << "You are the " << role << (guardian ? " (guardian-1)" : voter ? " (voter-1)" : "")
              << ". Scripts play everyone else. Enter 1 to do the next step.\n";
    bool shown = false;
    for (;;) {
        for (bool moved = true; moved;) {                // let the scripts run until they must wait
            moved = !admin && adminBot(w);
            for (int id = guardian ? 2 : 1; id <= GUARDIANS && w.created; ++id) moved = guardianBot(w, id) || moved;
            for (int v = voter ? 1 : 0; v < VOTERS && w.created; ++v) moved = voterBot(w, v) || moved;
        }
        if (w.published && !shown) {
            printResult(w.r);
            std::ofstream out(file, std::ios::binary);
            out << encode(w.r);
            std::cout << (out.flush() ? "Record saved to " : "Could not save ") << file << '\n';
            shown = true;
        }
        std::vector<const Action*> now;
        for (auto& x : actions) if (x.when()) now.push_back(&x);
        std::cout << "\n" << heading("== Your turn ==") << "\n";
        for (std::size_t i = 0; i < now.size(); ++i) std::cout << "  " << key(std::to_string(i + 1) + ".") << " " << now[i]->label << '\n';
        std::cout << "  " << key("0.") << " Back to the role screen\n";
        const int pick = number("Choose", 0, int(now.size()), now.empty() ? 0 : 1);
        if (pick == 0) return;
        try { now[pick - 1]->run(); }
        catch (const std::exception& e) { std::cout << bad("Error: ") << e.what() << '\n'; }
    }
}
}
