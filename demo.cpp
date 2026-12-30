#include <iostream>
#include "toy_eg.hpp"

int main() {
    using namespace toy;
    // 1. Setup
    Manifest m{"demo-1", {"yes", "no", "abstain"}, {"ali", "sara", "omar"}, 3, 2};
    m.validate();

    // 2. Key ceremony
    std::vector<Guardian> g;
    for (int i = 1; i <= m.n; ++i) g.emplace_back(i, m.k);
    std::vector<std::vector<u64>> commits;
    for (auto& x : g) commits.push_back(x.commitments());
    for (auto& from : g)
        for (auto& to : g)
            if (!to.receiveShare(from.shareFor(to.id), commits[from.id - 1])) return 1;
    const u64 K = jointKey(commits);

    // 3. Voting
    const auto opts = m.options.size();
    BallotBox box(m, K);
    auto test = encryptBallot(K, opts, 0);
    std::cout << "challenge ok: " << checkChallenge(K, test, 0) << '\n';
    auto ali = encryptBallot(K, opts, 0).ballot;
    std::cout << "ali: " << box.submit("ali", ali) << '\n';
    std::cout << "ali again: " << box.submit("ali", ali) << '\n';
    std::cout << "sara copies ali: " << box.submit("sara", ali) << '\n';
    auto bad = encryptBallot(K, opts, 1).ballot;
    bad.selections[0].b = mul(bad.selections[0].b, G);  // tamper
    std::cout << "tampered: " << box.submit("sara", bad) << '\n';
    std::cout << "eve: " << box.submit("eve", ali) << '\n';
    std::cout << "sara: " << box.submit("sara", encryptBallot(K, opts, 1).ballot) << '\n';
    std::cout << "omar: " << box.submit("omar", encryptBallot(K, opts, 0).ballot) << '\n';
    box.close();
    std::cout << "late: " << box.submit("omar", ali) << '\n';

    // 4. Tally, decrypt, verify
    const auto ballots = box.ballots();
    const auto t = tally(K, opts, ballots);
    for (std::size_t i = 0; i < opts; ++i) {
        auto d = decrypt(K, t[i], {&g[0], &g[2]}, m.k, ballots.size());  // guardian 2 offline
        std::cout << m.options[i] << ": " << d.total
                  << " verified=" << verifyDecryption(K, t[i], d) << '\n';
    }
    try { decrypt(K, t[0], {&g[0]}, m.k, ballots.size()); }
    catch (const std::exception& e) { std::cout << "one guardian: " << e.what() << '\n'; }
}
