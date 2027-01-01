// Connection on QXmpp: PubSub (PEP) for public data, direct messages for private data.
#include <QDomElement>
#include <QEventLoop>
#include <QFile>
#include <QSslCertificate>
#include <QTimer>
#include <QXmlStreamWriter>
#include <QXmppClient.h>
#include <QXmppError.h>
#include <QXmppMessage.h>
#include <QXmppPubSubBaseItem.h>
#include <QXmppPubSubManager.h>
#include <QXmppPubSubNodeConfig.h>
#include <QXmppPubSubPublishOptions.h>
#include <QXmppSendResult.h>
#include <deque>
#include <optional>
#include <stdexcept>
#include "xmpp.hpp"

namespace kast::net {

namespace {

constexpr int TIMEOUT = 15000;
constexpr int MOST = 200000;              // largest payload, in base64 characters
const char* const PREFIX = "kast1:";

void need(bool ok, const std::string& why) {
    if (!ok) throw std::runtime_error(why);
}

QString q(const std::string& s) { return QString::fromStdString(s); }

QString bare(const QString& jid) { return jid.section(QLatin1Char('/'), 0, 0); }

QString toText(const std::string& data) { return QString::fromLatin1(QByteArray::fromStdString(data).toBase64()); }

std::string fromText(const QString& text) {
    need(text.size() <= MOST, "payload too large");
    return QByteArray::fromBase64(text.toLatin1()).toStdString();
}

class Item : public QXmppPubSubBaseItem {
public:
    QString value;
    static bool isItem(const QDomElement& e) {
        return QXmppPubSubBaseItem::isItem(e, [](const QDomElement& p) { return p.tagName() == u"kast"; });
    }
protected:
    void parsePayload(const QDomElement& e) override { value = e.text(); }
    void serializePayload(QXmlStreamWriter* w) const override {
        w->writeStartElement(QStringLiteral("kast"));
        w->writeDefaultNamespace(QStringLiteral("urn:kast:1"));
        w->writeCharacters(value);
        w->writeEndElement();
    }
};

// runs the Qt event loop until the task finishes
template <class T> T wait(QXmppTask<T> task) {
    QEventLoop loop;
    std::optional<T> result;
    task.then(&loop, [&](T&& r) { result = std::move(r); loop.quit(); });
    if (!result) { QTimer::singleShot(TIMEOUT, &loop, &QEventLoop::quit); loop.exec(); }
    need(result.has_value(), "the server did not answer");
    return std::move(*result);
}
}

struct Connection::Impl {
    QXmppClient client;
    QXmppPubSubManager* pubsub = nullptr;
    QString jid;
    std::deque<Incoming> inbox;
    QEventLoop* waiting = nullptr;
};

Connection::Connection(const Login& login) : d(std::make_unique<Impl>()) {
    need(!login.jid.empty() && !login.password.empty(), "JID and password are required");
    d->pubsub = d->client.addNewExtension<QXmppPubSubManager>();
    d->jid = q(login.jid);

    QXmppConfiguration c;
    c.setJid(d->jid);
    c.setPassword(q(login.password));
    if (!login.host.empty()) c.setHost(q(login.host));
    c.setPort(login.port);
    c.setStreamSecurityMode(QXmppConfiguration::TLSRequired);
    c.setIgnoreSslErrors(false);
    c.setAutoReconnectionEnabled(false);
    if (!login.caFile.empty()) {
        QFile f(q(login.caFile));
        need(f.open(QIODevice::ReadOnly), "cannot read the certificate file");
        const auto certs = QSslCertificate::fromData(f.readAll());
        need(!certs.isEmpty(), "no certificate in the file");
        c.setCaCertificates(certs);
    }

    QObject::connect(&d->client, &QXmppClient::messageReceived, &d->client, [this](const QXmppMessage& m) {
        const QString body = m.body();
        if (!body.startsWith(QLatin1String(PREFIX)) || body.size() > MOST || d->inbox.size() >= 1000) return;
        d->inbox.push_back({bare(m.from()).toStdString(), fromText(body.mid(6))});
        if (d->waiting) d->waiting->quit();
    });

    QEventLoop loop;
    bool ok = false;
    QString why = QStringLiteral("timed out");
    QObject::connect(&d->client, &QXmppClient::connected, &loop, [&] { ok = true; loop.quit(); });
    QObject::connect(&d->client, &QXmppClient::errorOccurred, &loop, [&](const QXmppError& e) { why = e.description; loop.quit(); });
    QObject::connect(&d->client, &QXmppClient::disconnected, &loop, &QEventLoop::quit);
    d->client.connectToServer(c);
    QTimer::singleShot(TIMEOUT, &loop, &QEventLoop::quit);
    loop.exec();
    need(ok, "could not sign in: " + why.toStdString());
}

Connection::~Connection() { d->client.disconnectFromServer(); }

void Connection::publish(const std::string& node, const std::string& data) {
    Item item;
    item.setId(QStringLiteral("current"));
    item.value = toText(data);
    need(item.value.size() <= MOST, "payload too large");
    QXmppPubSubPublishOptions options;
    options.setAccessModel(QXmppPubSubPublishOptions::Open);
    auto result = wait(d->pubsub->publishItem(bare(d->jid), q(node), item, options));
    if (auto* e = std::get_if<QXmppError>(&result)) need(false, "publish failed: " + e->description.toStdString());
}

std::string Connection::fetch(const std::string& owner, const std::string& node) {
    auto result = wait(d->pubsub->requestItem<Item>(q(owner), q(node), QStringLiteral("current")));
    if (auto* e = std::get_if<QXmppError>(&result)) need(false, "download failed: " + e->description.toStdString());
    return fromText(std::get<Item>(result).value);
}

void Connection::send(const std::string& to, const std::string& data) {
    QXmppMessage m(d->jid, q(to), QLatin1String(PREFIX) + toText(data));
    need(m.body().size() <= MOST, "message too large");
    m.setType(QXmppMessage::Chat);
    auto result = wait(d->client.send(std::move(m)));
    if (auto* e = std::get_if<QXmppError>(&result)) need(false, "send failed: " + e->description.toStdString());
}

Incoming Connection::receive(int timeoutMs) {
    if (d->inbox.empty()) {
        QEventLoop loop;
        d->waiting = &loop;
        QTimer::singleShot(timeoutMs, &loop, &QEventLoop::quit);
        loop.exec();
        d->waiting = nullptr;
    }
    need(!d->inbox.empty(), "no message arrived");
    Incoming out = std::move(d->inbox.front());
    d->inbox.pop_front();
    return out;
}
}
