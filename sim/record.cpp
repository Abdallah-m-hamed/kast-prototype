// The public election record and its verifier.
#include <algorithm>
#include <iostream>
#include <set>
#include <stdexcept>
#include "codec.hpp"
#include "console.hpp"
#include "record.hpp"

namespace kast::sim {

using namespace kast::election;

namespace {

void need(bool ok) { if (!ok) throw std::runtime_error("damaged record"); }

void put(std::string& out, const std::string& s) { out += std::to_string(s.size()) + ":" + s; }
void put(std::string& out, std::size_t n) { put(out, std::to_string(n)); }
void put(std::string& out, const Blobs& v) { put(out, v.size()); for (auto& s : v) put(out, s); }

struct Reader {
    const std::string& in; std::size_t at = 0;
    std::string text() {
        std::size_t n = 0, digits = 0;
        while (at < in.size() && in[at] >= '0' && in[at] <= '9' && digits < 9) { n = n * 10 + (in[at++] - '0'); ++digits; }
        need(digits && at < in.size() && in[at] == ':' && n <= in.size() - at - 1);
        const std::string out = in.substr(++at, n); at += n;
        return out;
    }
    std::size_t number() {
        const std::string s = text();
        need(!s.empty() && s.size() < 8 && s.find_first_not_of("0123456789") == std::string::npos);
        return std::stoul(s);
    }
    std::size_t count() { const std::size_t n = number(); need(n <= 10000); return n; }
    Blobs blobs() { Blobs v; for (std::size_t n = count(); n; --n) v.push_back(text()); return v; }
};
}

std::string encode(const Record& r) {
    std::string out;
    put(out, "kast-record-1");
    put(out, election::encode(r.manifest)); put(out, r.adminSignature);
    put(out, r.board.commitments.size());
    for (auto& c : r.board.commitments) put(out, election::encode(c));
    put(out, election::encode(r.board.voters));
    put(out, r.cast.size());
    for (auto& b : r.cast) put(out, election::encode(b));
    put(out, r.challenged.size());
    for (auto& c : r.challenged) {
        put(out, c.ballot.ballot.voter); put(out, c.ballot.ballot.pages); put(out, c.ballot.openings);
        put(out, c.picks.size());
        for (auto& q : c.picks) { put(out, q.size()); for (auto p : q) put(out, p); }
    }
    put(out, r.decryptors.size());
    for (int id : r.decryptors) put(out, std::size_t(id));
    put(out, r.commits); put(out, r.partials); put(out, r.reveals); put(out, r.responses);
    put(out, r.totals.size());
    for (auto t : r.totals) put(out, t);
    return out;
}

Record decode(const std::string& text) {
    Reader in{text};
    Record r;
    need(in.text() == "kast-record-1");
    r.manifest = decodeManifest(in.text()); r.adminSignature = in.text();
    for (std::size_t n = in.count(); n; --n) r.board.commitments.push_back(decodeSigned(in.text()));
    r.board.voters = decodeSigned(in.text());
    for (std::size_t n = in.count(); n; --n) r.cast.push_back(decodeBallot(in.text()));
    for (std::size_t n = in.count(); n; --n) {
        Challenged c;
        c.ballot.ballot.voter = in.number(); c.ballot.ballot.pages = in.blobs(); c.ballot.openings = in.blobs();
        for (std::size_t q = in.count(); q; --q) {
            std::vector<std::size_t> picks;
            for (std::size_t p = in.count(); p; --p) picks.push_back(in.number());
            c.picks.push_back(picks);
        }
        r.challenged.push_back(c);
    }
    for (std::size_t n = in.count(); n; --n) r.decryptors.push_back(int(in.number()));
    r.commits = in.blobs(); r.partials = in.blobs(); r.reveals = in.blobs(); r.responses = in.blobs();
    for (std::size_t n = in.count(); n; --n) r.totals.push_back(in.number());
    need(in.at == text.size());
    return r;
}

bool verify(const Record& r, bool print) {
    bool all = true;
    auto step = [&](const char* what, bool ok) {
        if (print) std::cout << (ok ? good("  OK    ") : bad("  FAIL  ")) << what << '\n';
        all = all && ok;
    };
    auto attempt = [&](const char* what, auto check) {
        bool ok = false;
        try { ok = check(); } catch (const std::exception&) {}
        step(what, ok);
    };
    const Manifest& m = r.manifest;

    attempt("manifest is signed by the admin", [&] { return checkManifest(m, r.adminSignature); });
    attempt("guardian proofs, signatures and election key", [&] { return !jointKey(m, r.board.commitments).empty(); });
    attempt("voter list is signed by the admin", [&] { return !openVoterList(m, r.board.voters).empty(); });

    Blob tally;
    attempt("every cast ballot: signature, eligibility, proofs, one per voter", [&] {
        tally = checkRecord(m, r.board, r.cast);
        return true;
    });
    attempt("every challenged ballot opens to the stated choices", [&] {
        return std::all_of(r.challenged.begin(), r.challenged.end(),
                           [&](const Challenged& c) { return checkOpened(m, r.board, c.ballot, c.picks); });
    });
    attempt("no challenged ballot was counted", [&] {
        std::set<Blob> counted;
        for (auto& b : r.cast) counted.insert(confirmationCode(m, b));
        return std::none_of(r.challenged.begin(), r.challenged.end(),
                            [&](const Challenged& c) { return counted.count(confirmationCode(m, c.ballot.ballot)) > 0; });
    });
    attempt("decryption proofs match the published result", [&] {
        auto cb = crypto::makeOpenSslBackend();
        Blobs commitments;
        for (auto& c : r.board.commitments) commitments.push_back(c.body);
        std::vector<std::size_t> totals;
        int bad = 0;
        return !tally.empty()
            && cb->combine({electionId(m), int(m.guardians.size()), m.threshold}, commitments, tally, r.decryptors,
                           r.commits, r.partials, r.reveals, r.responses, r.cast.size(), totals, bad)
            && totals == r.totals;
    });
    return all;
}

void printResult(const Record& r) {
    const auto& options = r.manifest.questions.at(0).options;
    std::cout << "\n" << heading("=== Final result ===") << "\n";
    std::size_t votes = 0, best = 0;
    for (std::size_t o = 0; o < options.size(); ++o) {
        std::cout << "  " << options[o] << ": " << r.totals.at(o) << '\n';
        votes += r.totals.at(o);
        best = std::max(best, r.totals.at(o));
    }
    std::cout << "Ballots counted: " << r.cast.size() << "   Votes for options: " << votes << '\n';
    std::string winners;
    int count = 0;
    for (std::size_t o = 0; o < options.size(); ++o)
        if (best && r.totals.at(o) == best) { winners += (count++ ? ", " : "") + options[o]; }
    std::cout << good(count == 0 ? "No winner: every ballot was blank." : (count == 1 ? "Winner: " : "Tie: ") + winners) << '\n';
}
}
