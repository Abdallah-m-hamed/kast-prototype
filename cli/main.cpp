// Parsing, help and menus. Both modes call the same functions in app.cpp.
#include <QCoreApplication>
#include <iostream>
#include <stdexcept>
#include "app.hpp"
#include "terminal.hpp"

using namespace kast::cli;

namespace {

const char* const HELP =
    "Account\n"
    "  kast register <jid> [--host H] [--port P] [--ca FILE]\n"
    "  kast login <jid>    [--host H] [--port P] [--ca FILE]\n"
    "  kast logout | status\n"
    "  kast account card                 public keys, for a guardian to give the admin\n"
    "  kast account export <file>\n"
    "  kast account import <jid> <file>\n"
    "Elections\n"
    "  kast elections create             asks questions, or takes --title --question --option (repeat)\n"
    "                                    --guardian (repeat) --threshold --mode --max --min-ballots\n"
    "                                    --limit --domain --days --yes\n"
    "  kast elections list | show <id> | link <id>\n"
    "  kast elections join <link>\n"
    "  kast elections requests <id>      admin: receive and list join requests\n"
    "  kast elections approve <id> <jid> | reject <id> <jid>\n"
    "  kast elections lock <id>          admin: sign and publish the voter list\n"
    "  kast elections check <id>         voter: am I on the list?\n"
    "Not available yet: key ceremony, voting, tally, results.\n";

Args parse(const std::vector<std::string>& argv) {
    Args a;
    for (std::size_t i = 0; i < argv.size(); ++i) {
        if (argv[i].compare(0, 2, "--") != 0) { a.words.push_back(argv[i]); continue; }
        const std::string name = argv[i].substr(2);
        if (name == "yes") { a.options[name].push_back("1"); continue; }
        static const char* const known[] = {"host", "port", "ca", "title", "question", "option", "guardian", "threshold",
                                            "mode", "max", "min-ballots", "limit", "domain", "days"};
        bool ok = false;
        for (const char* k : known) ok = ok || name == k;
        if (!ok || i + 1 >= argv.size()) throw std::runtime_error("bad option --" + name);
        a.options[name].push_back(argv[++i]);
    }
    return a;
}

void run(const Args& a) {
    const auto& w = a.words;
    auto at = [&](std::size_t i) -> std::string {
        if (i >= w.size()) throw std::runtime_error("missing argument: see 'kast help'");
        return w[i];
    };
    const bool yes = a.options.count("yes") > 0;
    const std::string c = at(0);
    if (c == "help") std::cout << HELP;
    else if (c == "register") registerAccount(a);
    else if (c == "login") login(a);
    else if (c == "logout") logout();
    else if (c == "status") status();
    else if (c == "account") {
        const std::string what = at(1);
        if (what == "card") card();
        else if (what == "export") exportAccount(at(2));
        else if (what == "import") importAccount(at(2), at(3));
        else throw std::runtime_error("unknown account command: see 'kast help'");
    }
    else if (c == "elections") {
        const std::string what = at(1);
        if (what == "create") createElection(a);
        else if (what == "list") listElections();
        else if (what == "show") showElection(at(2));
        else if (what == "link") showLink(at(2));
        else if (what == "join") joinElection(at(2), yes);
        else if (what == "requests") requests(at(2));
        else if (what == "approve") decide(at(2), at(3), true);
        else if (what == "reject") decide(at(2), at(3), false);
        else if (what == "lock") lockVoters(at(2), yes);
        else if (what == "check") checkList(at(2));
        else throw std::runtime_error("unknown elections command: see 'kast help'");
    }
    else throw std::runtime_error("unknown command: see 'kast help'");
}

// a menu entry is a command plus the values it must ask for
struct Entry { const char* label; std::vector<std::string> command; std::vector<const char*> asks; };

void menu(const char* title, const std::vector<Entry>& entries) {
    for (;;) {
        std::cout << "\n== " << title << " ==\n";
        for (std::size_t i = 0; i < entries.size(); ++i) std::cout << "  " << i + 1 << ". " << entries[i].label << '\n';
        std::cout << "  0. Back\n";
        const std::string pick = ask("> ");
        if (pick == "0") return;
        std::size_t n = 0;
        while (n < entries.size() && pick != std::to_string(n + 1)) ++n;
        if (n == entries.size()) { std::cout << "Choose a number from the list.\n"; continue; }
        std::vector<std::string> command = entries[n].command;
        for (const char* q : entries[n].asks) command.push_back(ask(std::string(q) + ": "));
        try { run(parse(command)); }
        catch (const std::exception& e) { std::cout << "Error: " << safe(e.what()) << '\n'; }
    }
}

void interactive() {
    std::cout << "KAST (demo: not for real elections)\n";
    status();
    for (;;) {
        std::cout << "\n== Main menu ==\n  1. Account\n  2. Elections\n  3. Help\n  0. Exit\n";
        const std::string pick = ask("> ");
        if (pick == "0") return;
        if (pick == "3") std::cout << HELP;
        else if (pick == "1")
            menu("Account", {{"Register", {"register"}, {}}, {"Log in", {"login"}, {}}, {"Status", {"status"}, {}},
                             {"Show my card", {"account", "card"}, {}}, {"Export backup", {"account", "export"}, {"File"}},
                             {"Import backup", {"account", "import"}, {"JID", "File"}}, {"Log out", {"logout"}, {}}});
        else if (pick == "2")
            menu("Elections", {{"My elections", {"elections", "list"}, {}}, {"Show", {"elections", "show"}, {"Election id"}},
                               {"Create", {"elections", "create"}, {}}, {"Show join link", {"elections", "link"}, {"Election id"}},
                               {"Join with a link", {"elections", "join"}, {"Link"}},
                               {"Join requests", {"elections", "requests"}, {"Election id"}},
                               {"Approve a voter", {"elections", "approve"}, {"Election id", "Voter JID"}},
                               {"Reject a voter", {"elections", "reject"}, {"Election id", "Voter JID"}},
                               {"Lock voter list", {"elections", "lock"}, {"Election id"}},
                               {"Am I on the list?", {"elections", "check"}, {"Election id"}}});
        else std::cout << "Choose a number from the list.\n";
    }
}
}

int main(int argc, char** argv) {
    QCoreApplication app(argc, argv);
    restoreTerminalOnSignal();
    try {
        const std::vector<std::string> words(argv + 1, argv + argc);
        if (words.empty()) interactive();
        else run(parse(words));
        return 0;
    }
    catch (const std::exception& e) {
        std::cerr << "Error: " << safe(e.what()) << '\n';
        return 1;
    }
}
