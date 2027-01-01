#pragma once
#include <memory>
#include <string>

//=====================================================================================================

namespace kast::net {

struct Login {
    std::string jid, password;
    std::string host;               // empty: looked up from the JID's domain
    int port = 5222;
    std::string caFile;             // extra trusted certificate (PEM), for a self-signed test server
};

struct Incoming { std::string from, data; };      // from: bare JID as the server reports it

// One signed-in account. Calls block until done and throw on failure or timeout.
// A QCoreApplication must exist. TLS is required and the certificate is always checked.
class Connection {
public:
    explicit Connection(const Login& login);
    ~Connection();

    // public data on the account's own PEP node, readable by anyone who knows the JID
    void publish(const std::string& node, const std::string& data);
    std::string fetch(const std::string& owner, const std::string& node);

    // direct message. The data is NOT encrypted here: seal secrets first
    void send(const std::string& to, const std::string& data);
    Incoming receive(int timeoutMs);

private:
    struct Impl;
    std::unique_ptr<Impl> d;
};
}
