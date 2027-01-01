// Terminal input and output (POSIX).
#include <termios.h>
#include <unistd.h>
#include <csignal>
#include <iostream>
#include <stdexcept>
#include "terminal.hpp"

namespace kast::cli {

namespace {

termios saved;
bool haveSaved = false;

void onSignal(int) {
    if (haveSaved) tcsetattr(STDIN_FILENO, TCSANOW, &saved);
    if (write(STDOUT_FILENO, "\n", 1) < 0) {}
    _exit(130);
}
}

void restoreTerminalOnSignal() {
    haveSaved = tcgetattr(STDIN_FILENO, &saved) == 0;
    std::signal(SIGINT, onSignal);
    std::signal(SIGTERM, onSignal);
}

std::string safe(const std::string& text) {
    std::string out;
    for (std::size_t i = 0; i < text.size(); ++i) {
        const unsigned char c = text[i];
        if (c < 0x20 || c == 0x7F) out += '?';
        else if (c == 0xC2 && i + 1 < text.size() && static_cast<unsigned char>(text[i + 1]) < 0xA0) { out += '?'; ++i; }
        else out += char(c);
    }
    return out;
}

std::string ask(const std::string& prompt) {
    std::cout << prompt << std::flush;
    std::string line;
    if (!std::getline(std::cin, line)) throw std::runtime_error("no more input");
    return line;
}

std::string askPassword(const std::string& prompt) {
    termios old;
    const bool tty = tcgetattr(STDIN_FILENO, &old) == 0;
    if (tty) { termios quiet = old; quiet.c_lflag &= ~tcflag_t(ECHO); tcsetattr(STDIN_FILENO, TCSAFLUSH, &quiet); }
    std::string line;
    try { line = ask(prompt); }
    catch (...) { if (tty) tcsetattr(STDIN_FILENO, TCSAFLUSH, &old); throw; }
    if (tty) { tcsetattr(STDIN_FILENO, TCSAFLUSH, &old); std::cout << '\n'; }
    return line;
}

bool confirm(const std::string& prompt) {
    const std::string a = ask(prompt + " [y/N]: ");
    return a == "y" || a == "Y" || a == "yes";
}
}
