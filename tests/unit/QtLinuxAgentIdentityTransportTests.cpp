// Compile the production private Qt decoder/backend into this test translation
// unit. No public transport API or weaker test factory is added to the product.
#include "agent/linux/QtLinuxSystemBusAgentTransport.cpp"

#include <QCoreApplication>
#include <QDBusConnectionInterface>
#include <QDBusMetaType>
#include <QDBusVirtualObject>
#include <QDir>
#include <QFile>
#include <QProcess>
#include <QTemporaryDir>
#include <QThread>

#include <iostream>
#include <stdexcept>

#include <unistd.h>

struct FixtureExecCommand {
    QString executable{QStringLiteral("/usr/libexec/devour-vpn-agent")};
    QStringList arguments{executable};
    bool ignoreFailure{false};
    qulonglong startedRealtime{0};
    qulonglong startedMonotonic{0};
    qulonglong exitedRealtime{0};
    qulonglong exitedMonotonic{0};
    uint processId{2424};
    int code{0};
    int status{0};
};
using FixtureExecCommands = QList<FixtureExecCommand>;
Q_DECLARE_METATYPE(FixtureExecCommand)
Q_DECLARE_METATYPE(FixtureExecCommands)

QDBusArgument& operator<<(QDBusArgument& argument, const FixtureExecCommand& value)
{
    argument.beginStructure();
    argument << value.executable << value.arguments << value.ignoreFailure <<
        value.startedRealtime << value.startedMonotonic << value.exitedRealtime <<
        value.exitedMonotonic << value.processId << value.code << value.status;
    argument.endStructure();
    return argument;
}

const QDBusArgument& operator>>(const QDBusArgument& argument, FixtureExecCommand& value)
{
    argument.beginStructure();
    argument >> value.executable >> value.arguments >> value.ignoreFailure >>
        value.startedRealtime >> value.startedMonotonic >> value.exitedRealtime >>
        value.exitedMonotonic >> value.processId >> value.code >> value.status;
    argument.endStructure();
    return argument;
}

namespace {
constexpr uint AgentPid = 2424;
const QString ManagerName = QStringLiteral("org.freedesktop.systemd1");
const QString ManagerPath = QStringLiteral("/org/freedesktop/systemd1");
const QString UnitPath = QStringLiteral("/org/freedesktop/systemd1/unit/devour_2dvpn_2dagent_2eservice");

void expect(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

class Child final {
public:
    QProcess process;
    ~Child()
    {
        if (process.state() == QProcess::NotRunning) return;
        process.terminate();
        if (!process.waitForFinished(3000)) {
            process.kill();
            process.waitForFinished(3000);
        }
    }
};

QByteArray lineFrom(QProcess& process)
{
    for (int attempt = 0; attempt < 100; ++attempt) {
        if (process.canReadLine()) return process.readLine().trimmed();
        if (process.state() == QProcess::NotRunning) break;
        process.waitForReadyRead(100);
    }
    throw std::runtime_error("private fixture did not become ready");
}

class FakeSystemd final : public QDBusVirtualObject {
public:
    FakeSystemd(QString mode, QString address, QDBusConnection bus)
        : mode_(std::move(mode)), address_(std::move(address)), bus_(std::move(bus)) {}

    QString introspect(const QString&) const override
    {
        return QStringLiteral("<node/>");
    }

    bool handleMessage(const QDBusMessage& request, const QDBusConnection& connection) override
    {
        if (request.isInteractiveAuthorizationAllowed())
            return connection.send(request.createErrorReply(
                QStringLiteral("org.freedesktop.DBus.Error.AccessDenied"),
                QStringLiteral("interaction not permitted")));
        if (request.path() == ManagerPath &&
            request.interface() == QStringLiteral("org.freedesktop.systemd1.Manager") &&
            request.member() == QStringLiteral("GetUnitByPID")) {
            if (request.arguments().size() != 1 ||
                request.arguments().front().metaType() != QMetaType::fromType<uint>() ||
                request.arguments().front().toUInt() != AgentPid)
                return connection.send(request.createErrorReply(
                    QStringLiteral("org.freedesktop.DBus.Error.InvalidArgs"), QStringLiteral("pid")));
            if (mode_ == QStringLiteral("method-error"))
                return connection.send(request.createErrorReply(
                    QStringLiteral("org.freedesktop.DBus.Error.AccessDenied"), QStringLiteral("denied")));
            if (mode_ == QStringLiteral("malformed-unit"))
                return connection.send(request.createReply(QVariant(QStringLiteral("wrong type"))));
            return connection.send(request.createReply(QVariant::fromValue(QDBusObjectPath(UnitPath))));
        }
        if (request.path() != UnitPath ||
            request.interface() != QStringLiteral("org.freedesktop.DBus.Properties") ||
            request.member() != QStringLiteral("Get") || request.arguments().size() != 2)
            return connection.send(request.createErrorReply(
                QStringLiteral("org.freedesktop.DBus.Error.UnknownMethod"), QStringLiteral("unknown")));
        const auto interface = request.arguments()[0].toString();
        const auto property = request.arguments()[1].toString();
        QVariant value;
        if (interface == QStringLiteral("org.freedesktop.systemd1.Unit") && property == QStringLiteral("Id")) {
            value = mode_ == QStringLiteral("malformed-id") ? QVariant(uint(1))
                : QVariant(QStringLiteral("devour-vpn-agent.service"));
        } else if (interface == QStringLiteral("org.freedesktop.systemd1.Service") &&
            property == QStringLiteral("MainPID")) {
            value = mode_ == QStringLiteral("malformed-mainpid") ? QVariant(QStringLiteral("2424"))
                : QVariant::fromValue(AgentPid);
        } else if (interface == QStringLiteral("org.freedesktop.systemd1.Service") &&
            property == QStringLiteral("ExecStart")) {
            if (mode_ == QStringLiteral("property-error"))
                return connection.send(request.createErrorReply(
                    QStringLiteral("org.freedesktop.DBus.Error.Failed"), QStringLiteral("failed")));
            value = mode_ == QStringLiteral("malformed-execstart") ? QVariant(QStringList{QStringLiteral("wrong")})
                : QVariant::fromValue(FixtureExecCommands{FixtureExecCommand{}});
            if (mode_ == QStringLiteral("owner-changed")) {
                expect(bus_.unregisterService(ManagerName), "old owner could not release name");
                auto replacement = QDBusConnection::connectToBus(address_, QStringLiteral("replacement-systemd"));
                expect(replacement.isConnected() && replacement.registerService(ManagerName),
                    "replacement systemd could not acquire private name");
                std::cout << "OWNER_CHANGED\n" << std::flush;
            }
            if (mode_ == QStringLiteral("owner-lost")) {
                expect(bus_.unregisterService(ManagerName), "systemd could not release private name");
                std::cout << "OWNER_LOST\n" << std::flush;
            }
        } else {
            return connection.send(request.createErrorReply(
                QStringLiteral("org.freedesktop.DBus.Error.UnknownProperty"), QStringLiteral("unknown")));
        }
        if (mode_ == QStringLiteral("unwrapped-property"))
            return connection.send(request.createReply(value));
        return connection.send(request.createReply(QVariant::fromValue(QDBusVariant(value))));
    }

private:
    QString mode_;
    QString address_;
    QDBusConnection bus_;
};

int fixtureMain(QCoreApplication& application, const QString& address, const QString& mode)
{
    expect(geteuid() == 0, "private systemd fixture must run as root");
    qDBusRegisterMetaType<FixtureExecCommand>();
    qDBusRegisterMetaType<FixtureExecCommands>();
    auto bus = QDBusConnection::connectToBus(address, QStringLiteral("fake-systemd"));
    FakeSystemd manager(mode, address, bus);
    expect(bus.isConnected() && bus.registerVirtualObject(ManagerPath, &manager, QDBusConnection::SubPath) &&
        bus.registerService(ManagerName), "private systemd fixture registration failed");
    std::cout << "READY\n" << std::flush;
    return application.exec();
}

void exercise(const QByteArray& address, const QString& mode, bool accepted)
{
    Child fixture;
    fixture.process.start(QCoreApplication::applicationFilePath(),
        {QStringLiteral("--fixture"), QString::fromUtf8(address), mode});
    expect(fixture.process.waitForStarted(5000) && lineFrom(fixture.process) == QByteArrayLiteral("READY"),
        "private systemd fixture startup failed");
    const auto connectionName = QStringLiteral("identity-client-") + mode;
    {
        const auto bus = QDBusConnection::connectToBus(QString::fromUtf8(address), connectionName);
        expect(bus.isConnected(), "private identity client unavailable");
        if (accepted) {
            const auto owner = bus.interface()->serviceOwner(ManagerName);
            expect(owner.isValid(), "private manager has no owner");
            const auto reply = devour::agent::identityCall(bus, owner.value(), ManagerPath,
                QStringLiteral("org.freedesktop.systemd1.Manager"), QStringLiteral("GetUnitByPID"),
                {QVariant::fromValue(AgentPid)});
            expect(reply.type() == QDBusMessage::ReplyMessage && reply.service().isEmpty(),
                "Qt reply did not reproduce service() empty semantics");
            const auto forbidden = devour::agent::identityCall(bus, ManagerName, ManagerPath,
                QStringLiteral("org.freedesktop.systemd1.Manager"), QStringLiteral("GetUnitByPID"),
                {QVariant::fromValue(AgentPid)});
            expect(forbidden.type() == QDBusMessage::ErrorMessage,
                "identity query accepted a mutable well-known destination");
        }
        devour::agent::QtLinuxAgentIdentityBackend backend(bus);
        const auto result = backend.unitByPid(AgentPid);
        if (accepted) {
            expect(result.unit && result.failure == devour::agent::LinuxAgentIdentityFailure::None &&
                result.unit->id == "devour-vpn-agent.service" && result.unit->mainPid == AgentPid &&
                result.unit->execStartPaths == std::vector<std::string>{"/usr/libexec/devour-vpn-agent"},
                "production Qt backend refused valid correlated root-owned metadata");
        } else {
            expect(!result.unit && result.failure == devour::agent::LinuxAgentIdentityFailure::UnitPropertiesUnavailable,
                "production Qt backend accepted malformed or unauthenticated unit metadata");
        }
        if (mode == QStringLiteral("owner-changed"))
            expect(lineFrom(fixture.process) == QByteArrayLiteral("OWNER_CHANGED"),
                "owner-change negative did not actually replace the owner");
        if (mode == QStringLiteral("owner-lost"))
            expect(lineFrom(fixture.process) == QByteArrayLiteral("OWNER_LOST"),
                "owner-loss negative did not actually release the owner");
        expect(!fixture.process.waitForFinished(0),
            "negative fixture exited instead of returning its intended reply");
    }
    QDBusConnection::disconnectFromBus(connectionName);
    std::cout << "[PASS] actual Qt backend " << mode.toStdString() << '\n';
}

int testMain()
{
    expect(geteuid() == 0, "Qt identity transport tests require root private-bus fixtures");
    QTemporaryDir temporary(QStringLiteral("/tmp/devour-qt-identity-XXXXXX"));
    expect(temporary.isValid(), "private identity fixture directory unavailable");
    const auto listen = QStringLiteral("unix:path=") + temporary.path() + QStringLiteral("/bus");
    QFile config(temporary.path() + QStringLiteral("/bus.conf"));
    expect(config.open(QIODevice::WriteOnly | QIODevice::NewOnly), "private bus configuration unavailable");
    // No includes, service directories, or real system/session bus: the fixture
    // cannot activate an agent, contact a server, or read application state.
    const auto xml = (QStringLiteral("<busconfig><type>system</type><listen>") + listen.toHtmlEscaped() +
        QStringLiteral("</listen><auth>EXTERNAL</auth><policy context='default'>"
        "<allow user='*'/><allow own='*'/><allow send_destination='*'/>"
        "<allow receive_sender='*'/></policy></busconfig>")).toUtf8();
    expect(config.write(xml) == xml.size(), "private identity bus configuration write failed");
    config.close();
    Child daemon;
    daemon.process.start(QStringLiteral("dbus-daemon"), {QStringLiteral("--nofork"),
        QStringLiteral("--nopidfile"), QStringLiteral("--print-address=1"),
        QStringLiteral("--config-file=") + config.fileName()});
    expect(daemon.process.waitForStarted(5000), "private identity bus startup failed");
    const auto address = lineFrom(daemon.process);
    expect(address.startsWith(listen.toUtf8() + QByteArrayLiteral(",guid=")), "private bus address mismatch");
    exercise(address, QStringLiteral("valid"), true);
    for (const auto& mode : {QStringLiteral("method-error"), QStringLiteral("malformed-unit"),
             QStringLiteral("malformed-id"), QStringLiteral("malformed-mainpid"),
             QStringLiteral("malformed-execstart"), QStringLiteral("property-error"),
             QStringLiteral("unwrapped-property"), QStringLiteral("owner-changed"),
             QStringLiteral("owner-lost")})
        exercise(address, mode, false);
    std::cout << "10/10 actual Qt identity transport tests passed\n";
    return 0;
}
}

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    try {
        const auto arguments = application.arguments();
        if (arguments.size() == 4 && arguments[1] == QStringLiteral("--fixture"))
            return fixtureMain(application, arguments[2], arguments[3]);
        expect(arguments.size() == 1, "unexpected identity fixture argument");
        if (geteuid() != 0) {
            std::cerr << "NOT EXECUTED: real root-owned D-Bus fixtures require root\n";
            return 77;
        }
        return testMain();
    } catch (const std::exception& error) {
        std::cerr << "[FAIL] " << error.what() << '\n';
        return 1;
    }
}
