#pragma once
#include <map>
#include <string>
#include <vector>

//=====================================================================================================

namespace kast::cli {

// positional words, and --name value options (an option may repeat)
struct Args {
    std::vector<std::string> words;
    std::map<std::string, std::vector<std::string>> options;
    std::string get(const std::string& name, const std::string& other = "") const;
};

// the commands, shared by direct mode and the menus. Each throws on failure.
void registerAccount(const Args& a);
void login(const Args& a);
void logout();
void status();
void card();
void exportAccount(const std::string& file);
void importAccount(const std::string& jid, const std::string& file);

void createElection(const Args& a);                // asks for anything not given as an option
void listElections();
void showElection(const std::string& id);
void showLink(const std::string& id);
void joinElection(const std::string& link, bool yes);
void requests(const std::string& id);
void decide(const std::string& id, const std::string& jid, bool accept);
void lockVoters(const std::string& id, bool yes);
void checkList(const std::string& id);
}
