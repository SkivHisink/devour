#include "client/linux/LinuxSecretServiceRecordStore.h"
#include "client/SecretServiceRecordEnvelope.h"
#include "client/SecretServiceSessionCrypto.h"

#include <QByteArray>
#include <QCoreApplication>
#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QDBusObjectPath>
#include <QDBusVariant>
#include <QDBusVirtualObject>
#include <QDir>
#include <QElapsedTimer>
#include <QFile>
#include <QFileDevice>
#include <QList>
#include <QMap>
#include <QProcess>
#include <QString>
#include <QStringList>
#include <QTemporaryDir>
#include <QVariant>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstdio>
#include <iostream>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using Store = devour::client::linux_secure::LinuxSecretServiceRecordStore;
using Error = devour::client::linux_secure::LinuxSecretServiceRecordError;
namespace crypto = devour::client::secret_service;

constexpr auto Service = "org.freedesktop.secrets";
constexpr auto Root = "/org/freedesktop/secrets";
constexpr auto Session = "/org/freedesktop/secrets/session/public_fixture";
constexpr auto Item = "/org/freedesktop/secrets/collection/public_fixture/item";
constexpr auto ServiceInterface = "org.freedesktop.Secret.Service";
constexpr auto SessionInterface = "org.freedesktop.Secret.Session";
constexpr auto ItemInterface = "org.freedesktop.Secret.Item";
constexpr std::array<std::uint8_t, 16> Record{
    'P', 'U', 'B', 'L', 'I', 'C', 0, 0xff, 0x80, 0x7f, 1, 2, 3, 4, 5, 6};
constexpr std::array<std::uint8_t, 16> Binding{
    'P', 'U', 'B', 'L', 'I', 'C', '-', 'B', 'I', 'N', 'D', 'I', 'N', 'G', 1, 2};

struct WireSecret {
    QDBusObjectPath session;
    QByteArray parameters;
    QByteArray value;
    QString contentType;
};

QDBusArgument& operator<<(QDBusArgument& argument, const WireSecret& value)
{
    argument.beginStructure();
    argument << value.session << value.parameters << value.value << value.contentType;
    argument.endStructure();
    return argument;
}

const QDBusArgument& operator>>(const QDBusArgument& argument, WireSecret& value)
{
    argument.beginStructure();
    argument >> value.session >> value.parameters >> value.value >> value.contentType;
    argument.endStructure();
    return argument;
}

void expect(const bool value, const char* message)
{
    if (!value) throw std::runtime_error(message);
}

QByteArray bytes(const std::span<const std::uint8_t> value)
{
    return {reinterpret_cast<const char*>(value.data()), static_cast<qsizetype>(value.size())};
}

class Provider final : public QDBusVirtualObject {
public:
    explicit Provider(QString mode) : mode_(std::move(mode)) {}

    QString introspect(const QString& path) const override
    {
        if (path == QString::fromLatin1(Root)) {
            return QStringLiteral(
                "<interface name='org.freedesktop.Secret.Service'>"
                "<method name='OpenSession'><arg direction='in' type='s'/>"
                "<arg direction='in' type='v'/><arg direction='out' type='v'/>"
                "<arg direction='out' type='o'/></method>"
                "<method name='SearchItems'><arg direction='in' type='a{ss}'/>"
                "<arg direction='out' type='ao'/><arg direction='out' type='ao'/>"
                "</method></interface>");
        }
        if (path == QString::fromLatin1(Item)) {
            return QStringLiteral(
                "<interface name='org.freedesktop.Secret.Item'>"
                "<method name='GetSecret'><arg direction='in' type='o'/>"
                "<arg direction='out' type='(oayays)'/></method></interface>");
        }
        if (path == QString::fromLatin1(Session)) {
            return QStringLiteral(
                "<interface name='org.freedesktop.Secret.Session'>"
                "<method name='Close'/></interface>");
        }
        return {};
    }

    bool handleMessage(const QDBusMessage& message, const QDBusConnection& connection) override
    {
        try {
            if (message.path() == QString::fromLatin1(Root) &&
                message.interface() == QString::fromLatin1(ServiceInterface)) {
                if (message.member() == QStringLiteral("OpenSession")) {
                    const auto arguments = message.arguments();
                    expect(arguments.size() == 2 &&
                        arguments[0].toString() == QStringLiteral("dh-ietf1024-sha256-aes128-cbc-pkcs7"),
                        "provider accepts only encrypted DH");
                    const auto peer = qvariant_cast<QDBusVariant>(arguments[1]).variant().toByteArray();
                    const std::array<std::uint8_t, 1> privateKey{7};
                    const auto publicKey = crypto::dhPublicKeyForPrivate(privateKey);
                    auto key = crypto::deriveSessionAesKey(privateKey,
                        {reinterpret_cast<const std::uint8_t*>(peer.constData()),
                         static_cast<std::size_t>(peer.size())});
                    expect(publicKey && key, "provider DH fixture failed");
                    key_ = std::move(*key);
                    caller_ = message.service();
                    return connection.send(message.createReply({
                        QVariant::fromValue(QDBusVariant(bytes(*publicKey))),
                        QVariant::fromValue(QDBusObjectPath(QString::fromLatin1(Session)))}));
                }
                if (message.member() == QStringLiteral("SearchItems")) {
                    expect(message.arguments().size() == 1, "provider search arity");
                    const auto attributes = qdbus_cast<QMap<QString, QString>>(message.arguments()[0]);
                    expect(attributes == QMap<QString, QString>{
                        {QStringLiteral("application"), QStringLiteral("com.devour.client")},
                        {QStringLiteral("service"), QStringLiteral("com.devour.test.secret-provider")},
                        {QStringLiteral("account"), QStringLiteral("public-fixture")}},
                        "provider search scope");
                    return connection.send(message.createReply({
                        QVariant::fromValue(QList<QDBusObjectPath>{QDBusObjectPath(QString::fromLatin1(Item))}),
                        QVariant::fromValue(QList<QDBusObjectPath>{})}));
                }
            }
            if (message.path() == QString::fromLatin1(Item) &&
                message.interface() == QString::fromLatin1(ItemInterface) &&
                message.member() == QStringLiteral("GetSecret")) {
                expect(key_ && message.service() == caller_ && message.arguments().size() == 1 &&
                    qvariant_cast<QDBusObjectPath>(message.arguments()[0]).path() == QString::fromLatin1(Session),
                    "provider session binding");
                auto envelope = crypto::serializeRecordEnvelope(Record, Binding, 64);
                expect(envelope.has_value(), "provider envelope fixture failed");
                std::vector<std::uint8_t> plaintext(envelope->bytes().begin(), envelope->bytes().end());
                if (mode_ == QStringLiteral("bad-magic")) plaintext[0] ^= 1U;
                auto encrypted = crypto::encryptSessionSecret(key_->bytes(), plaintext, 320);
                devour::profile::secureWipe(plaintext);
                expect(encrypted.has_value(), "provider encryption fixture failed");
                WireSecret secret{QDBusObjectPath(QString::fromLatin1(Session)),
                    bytes(encrypted->initializationVector), bytes(encrypted->ciphertext.bytes()),
                    mode_ == QStringLiteral("octet-stream") ? QStringLiteral("application/octet-stream")
                                                           : QStringLiteral("text/plain")};
                if (mode_ == QStringLiteral("unknown-mime")) secret.contentType = QStringLiteral("text/html");
                if (mode_ == QStringLiteral("empty-mime")) secret.contentType.clear();
                if (mode_ == QStringLiteral("mime-parameters")) secret.contentType = QStringLiteral("text/plain; charset=utf-8");
                if (mode_ == QStringLiteral("wrong-session"))
                    secret.session = QDBusObjectPath(QStringLiteral("/org/freedesktop/secrets/session/wrong"));
                if (mode_ == QStringLiteral("bad-iv")) secret.parameters.chop(1);
                if (mode_ == QStringLiteral("empty-cipher")) secret.value.clear();
                if (mode_ == QStringLiteral("corrupt-cipher")) {
                    expect(secret.value.size() >= 32, "provider cipher fixture too short");
                    // Flip the last byte of the penultimate CBC block. The
                    // last plaintext padding byte becomes >128, always invalid.
                    const qsizetype at = secret.value.size() - 17;
                    secret.value[at] = static_cast<char>(static_cast<unsigned char>(secret.value[at]) ^ 0x80U);
                }
                return connection.send(message.createReply({QVariant::fromValue(secret)}));
            }
            if (message.path() == QString::fromLatin1(Session) &&
                message.interface() == QString::fromLatin1(SessionInterface) &&
                message.member() == QStringLiteral("Close")) {
                key_.reset();
                return connection.send(message.createReply());
            }
        } catch (const std::exception&) {
            // Only public fixture failures are reported; never serialize args.
            return connection.send(message.createErrorReply(
                QStringLiteral("org.freedesktop.DBus.Error.Failed"), QStringLiteral("public fixture refused")));
        }
        return false;
    }

private:
    QString mode_;
    QString caller_;
    std::optional<devour::profile::SecretBytes> key_;
};

class Child final {
public:
    QProcess process;
    ~Child()
    {
        if (process.state() != QProcess::NotRunning) {
            process.terminate();
            if (!process.waitForFinished(3000)) {
                process.kill();
                process.waitForFinished(3000);
            }
        }
    }
};

QByteArray lineFrom(QProcess& process)
{
    QElapsedTimer deadline;
    deadline.start();
    while (!process.canReadLine() && deadline.elapsed() < 10000) {
        if (process.state() == QProcess::NotRunning) break;
        process.waitForReadyRead(100);
    }
    expect(process.canReadLine(), "private fixture process did not become ready");
    return process.readLine().trimmed();
}

int providerMain(QCoreApplication& application, const QString& mode)
{
    qDBusRegisterMetaType<WireSecret>();
    qDBusRegisterMetaType<QList<QDBusObjectPath>>();
    qDBusRegisterMetaType<QMap<QString, QString>>();
    auto bus = QDBusConnection::sessionBus();
    Provider provider(mode);
    expect(bus.isConnected() && bus.registerVirtualObject(QString::fromLatin1(Root), &provider,
        QDBusConnection::SubPath) && bus.registerService(QString::fromLatin1(Service)),
        "private provider registration failed");
    std::puts("PUBLIC_PROVIDER_READY");
    std::fflush(stdout);
    return application.exec();
}

void exerciseProvider(const QString& mode, const bool accepted)
{
    Child provider;
    provider.process.start(QCoreApplication::applicationFilePath(),
                           {QStringLiteral("--provider"), mode});
    expect(provider.process.waitForStarted(10000) &&
           lineFrom(provider.process) == QByteArrayLiteral("PUBLIC_PROVIDER_READY"),
           "private provider startup failed");
    {
        Store store("com.devour.test.secret-provider", "public-fixture", 64);
        const auto loaded = store.load();
        if (accepted) {
            expect(loaded.error == Error::None && loaded.record.bytes().size() == Record.size() &&
                   std::equal(loaded.record.bytes().begin(), loaded.record.bytes().end(), Record.begin()),
                   "provider binary record was not loaded exactly");
        } else {
            expect(loaded.error == Error::DecodeFailure && loaded.record.bytes().empty(),
                   "provider malformed reply was not refused");
        }
    }
    std::cout << "[PASS] " << mode.toStdString() << '\n';
}

int testMain()
{
    QTemporaryDir temporary(QStringLiteral("/tmp/devour-secret-provider-XXXXXX"));
    expect(temporary.isValid(), "private fixture directory unavailable");
    const auto runtime = temporary.path() + QStringLiteral("/runtime");
    expect(QDir().mkdir(runtime) && QFile::setPermissions(runtime,
        QFileDevice::ReadOwner | QFileDevice::WriteOwner | QFileDevice::ExeOwner),
        "private runtime fixture unavailable");
    expect(qputenv("XDG_RUNTIME_DIR", runtime.toUtf8()) &&
           qputenv("HOME", temporary.path().toUtf8()) &&
           qputenv("XDG_DATA_HOME", (temporary.path() + QStringLiteral("/data")).toUtf8()) &&
           qputenv("XDG_CONFIG_HOME", (temporary.path() + QStringLiteral("/config")).toUtf8()),
           "private fixture environment unavailable");
    const auto address = QStringLiteral("unix:path=") + temporary.path() + QStringLiteral("/bus");
    QFile config(temporary.path() + QStringLiteral("/bus.conf"));
    expect(config.open(QIODevice::WriteOnly | QIODevice::NewOnly), "private bus configuration unavailable");
    // No service directories/includes: a failed fixture can never auto-start
    // the user's real Secret Service or open their application/keyring state.
    const auto xml = (QStringLiteral("<busconfig><type>session</type><listen>") +
        address.toHtmlEscaped() + QStringLiteral("</listen><auth>EXTERNAL</auth>"
        "<policy context='default'><allow user='*'/><allow own='*'/>"
        "<allow send_destination='*'/><allow receive_sender='*'/></policy></busconfig>")).toUtf8();
    expect(config.write(xml) == xml.size(), "private bus configuration write failed");
    config.close();
    Child daemon;
    daemon.process.start(QStringLiteral("dbus-daemon"), {QStringLiteral("--nofork"),
        QStringLiteral("--nopidfile"), QStringLiteral("--print-address=1"),
        QStringLiteral("--config-file=") + config.fileName()});
    expect(daemon.process.waitForStarted(10000), "private bus startup failed");
    const auto actualAddress = lineFrom(daemon.process);
    expect(actualAddress.startsWith(address.toUtf8() + QByteArrayLiteral(",guid=")) &&
           qputenv("DBUS_SESSION_BUS_ADDRESS", actualAddress), "private bus address mismatch");
    exerciseProvider(QStringLiteral("octet-stream"), true);
    exerciseProvider(QStringLiteral("text-plain"), true);
    for (const auto& mode : {QStringLiteral("unknown-mime"), QStringLiteral("empty-mime"),
             QStringLiteral("mime-parameters"), QStringLiteral("wrong-session"),
             QStringLiteral("bad-iv"), QStringLiteral("empty-cipher"),
             QStringLiteral("corrupt-cipher"), QStringLiteral("bad-magic")}) {
        exerciseProvider(mode, false);
    }
    std::cout << "10/10 actual-store private-provider tests passed\n";
    return 0;
}
} // namespace

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    try {
        const auto arguments = application.arguments();
        if (arguments.size() == 3 && arguments[1] == QStringLiteral("--provider"))
            return providerMain(application, arguments[2]);
        expect(arguments.size() == 1, "unexpected fixture argument");
        return testMain();
    } catch (const std::exception& error) {
        std::cerr << "[FAIL] " << error.what() << '\n';
        return 1;
    }
}
