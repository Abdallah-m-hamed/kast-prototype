#pragma once
#include <cstdlib>
#include <iostream>
#include <stdexcept>
#include <sstream>
#include <string>
#include <vector>
#ifndef _WIN32
#include <unistd.h>
#endif

//=====================================================================================================

namespace kast::sim {

// colors only on a real terminal, and never when NO_COLOR is set
inline std::string paint(const char* code, const std::string& text) {
#ifdef _WIN32
    const bool on = false;
#else
    static const bool on = isatty(STDOUT_FILENO) && !std::getenv("NO_COLOR");
#endif
    return on ? std::string("\033[") + code + "m" + text + "\033[0m" : text;
}
inline std::string heading(const std::string& t) { return paint("1;36", t); }   // bold cyan
inline std::string good(const std::string& t) { return paint("32", t); }        // green
inline std::string bad(const std::string& t) { return paint("1;31", t); }       // bold red
inline std::string key(const std::string& t) { return paint("33", t); }         // yellow
inline std::string faint(const std::string& t) { return paint("90", t); }       // grey

// the vote used as the example, by the prompts and the scripts
const char* const EXAMPLE_TITLE = "The Marvel Studios Awards";
const char* const EXAMPLE_QUESTION = "Who is the best original Avenger?";
const char* const EXAMPLE_OPTIONS = "Iron Man,Captain America,Thor,Hulk,Black Widow,Hawkeye";

// other is used when the line is empty; example marks it as a sample answer
inline std::string ask(const std::string& prompt, const std::string& other = "", bool example = false) {
    std::cout << prompt << (other.empty() ? "" : std::string(" [") + (example ? "example: " : "") + other + "]")
              << ": " << std::flush;
    std::string line;
    if (!std::getline(std::cin, line)) throw std::runtime_error("no more input");
    return line.empty() ? other : line;
}

inline int number(const std::string& prompt, int least, int most, int other) {
    for (;;) {
        const std::string s = ask(prompt, std::to_string(other));
        if (!s.empty() && s.size() < 5 && s.find_first_not_of("0123456789") == std::string::npos) {
            const int n = std::stoi(s);
            if (n >= least && n <= most) return n;
        }
        std::cout << "Enter a number from " << least << " to " << most << ".\n";
    }
}

inline std::vector<std::string> splitOptions(const std::string& line) {
    std::istringstream in(line);
    std::vector<std::string> out;
    for (std::string o; std::getline(in, o, ',');) {
        const auto a = o.find_first_not_of(' '), b = o.find_last_not_of(' ');
        if (a != std::string::npos) out.push_back(o.substr(a, b - a + 1));
    }
    return out;
}
}
