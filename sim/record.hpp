#pragma once
#include <string>
#include <vector>
#include "election.hpp"

//=====================================================================================================

namespace kast::sim {
using crypto::Blob;
using crypto::Blobs;
using Picks = std::vector<std::vector<std::size_t>>;      // for each question, the chosen options

struct Challenged { election::Prepared ballot; Picks picks; };

// everything that is published, and nothing secret
struct Record {
    election::Manifest manifest;
    Blob adminSignature;
    election::Board board;
    std::vector<election::Ballot> cast;
    std::vector<Challenged> challenged;
    std::vector<int> decryptors;
    Blobs commits, partials, reveals, responses;
    std::vector<std::size_t> totals;
};

std::string encode(const Record& r);
Record decode(const std::string& text);                   // throws on damaged data

// checks the whole election from the record alone; prints one line per check
bool verify(const Record& r, bool print);

// counts per option, ballots counted and the winner
void printResult(const Record& r);
}
