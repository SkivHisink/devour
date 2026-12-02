#include "agent/linux/LinuxSystemBusAgentClient.h"

#include <QByteArray>
#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusError>
#include <QDBusMessage>
#include <QDBusObjectPath>
#include <QDBusPendingCall>
#include <QDBusReply>
#include <QDBusVariant>
#include <QDebug>
#include <QMetaType>
#include <QString>
#include <QStringList>
#include <QVariant>

#include <algorithm>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <thread>
#include <utility>
#include <vector>

#if defined(__linux__) && !defined(__ANDROID__)
#include <QProcess>

#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <sys/prctl.h>
#include <unistd.h>
#endif

#ifndef DEVOUR_LINUX_AGENT_EXECUTABLE
#define DEVOUR_LINUX_AGENT_EXECUTABLE ""
#endif

namespace devour::agent {
namespace {

[[nodiscard]] QDBusMessage callDbus(const QDBusConnection& bus,
    const QDBusMessage& request, const std::chrono::milliseconds timeout)
{
    using namespace std::chrono_literals;
    const auto until = (std::min)(LinuxAgentClock::now() + timeout, linuxOwnerReleaseDeadline);
    const auto interrupted = [] {
        return QDBusError(QDBusError::Timeout, QStringLiteral("Linux agent call deadline or owner shutdown"));
    };
    const auto pending = [&] {
        const std::lock_guard lock(linuxAgentDispatchMutex);
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(until - LinuxAgentClock::now());
        if (remaining <= 0ms || linuxAgentCallCancelled())
            return QDBusPendingCall::fromError(interrupted());
        return bus.asyncCall(request, static_cast<int>(remaining.count()));
    }();
    while (!pending.isFinished() && !linuxAgentCallCancelled() && LinuxAgentClock::now() < until)
        std::this_thread::sleep_for(2ms);
    if (linuxAgentCallCancelled() || !pending.isFinished())
        return QDBusMessage::createError(interrupted());
    return pending.reply();
}

[[nodiscard]] QDBusMessage callAgent(const QDBusConnection& bus,
    const QDBusMessage& request, const std::chrono::milliseconds timeout)
{
    const auto deadline = (std::min)(LinuxAgentClock::now() + timeout, linuxOwnerReleaseDeadline);
    auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - LinuxAgentClock::now());
    auto reply = callDbus(bus, request, remaining);
    // Busy is sent before admission. Only this reply permits retransmitting
    // the same frame without risking a duplicate mutation or acknowledgement.
    while (reply.errorName() == QLatin1StringView(LinuxAgentBusyError) && !linuxAgentCallCancelled()) {
        std::this_thread::sleep_until((std::min)(deadline, LinuxAgentClock::now() + LinuxOwnerLossPoll));
        remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - LinuxAgentClock::now());
        if (remaining <= std::chrono::milliseconds::zero()) break;
        reply = callDbus(bus, request, remaining);
    }
    return reply;
}

#if defined(__linux__) && !defined(__ANDROID__)
// pkttyagent registers for its parent process by default. Its fallback mode
// lets a desktop agent keep handling the same session when one is present.
class TerminalPolkitAgent final {
public:
    explicit TerminalPolkitAgent(const bool restore)
    {
        if (!restore) return;
        const int terminal = open("/dev/tty", O_RDWR | O_CLOEXEC | O_NOCTTY);
        if (terminal < 0) return;
        close(terminal);

        int notification[2];
        if (pipe2(notification, O_CLOEXEC) != 0) return;
        const int notifyFd = notification[1];
        const auto parent = getpid();
        process_.setChildProcessModifier([notifyFd, parent] {
            if (fcntl(notifyFd, F_SETFD, 0) < 0 || prctl(PR_SET_PDEATHSIG, SIGTERM) != 0 || getppid() != parent)
                _exit(127);
        });
        process_.setProcessChannelMode(QProcess::ForwardedChannels);
        process_.start(QStringLiteral("/usr/bin/pkttyagent"),
            {QStringLiteral("--fallback"), QStringLiteral("--notify-fd"), QString::number(notifyFd)});
        const bool started = process_.waitForStarted(2000);
        close(notifyFd);
        pollfd registered{notification[0], POLLHUP, 0};
        const bool ready = started && poll(&registered, 1U, 2000) == 1 && (registered.revents & POLLHUP);
        close(notification[0]);
        if (!ready) stop();
    }

    ~TerminalPolkitAgent() { stop(); }

private:
    void stop()
    {
        if (process_.state() == QProcess::NotRunning) return;
        process_.terminate();
        if (process_.waitForFinished(1000)) return;
        process_.kill();
        process_.waitForFinished(1000);
    }

    QProcess process_;
};

constexpr std::chrono::milliseconds IdentityCallTimeout{5000};
constexpr auto SystemdService = "org.freedesktop.systemd1";
constexpr auto SystemdManagerPath = "/org/freedesktop/systemd1";
constexpr auto SystemdManagerInterface = "org.freedesktop.systemd1.Manager";
constexpr auto SystemdUnitInterface = "org.freedesktop.systemd1.Unit";
constexpr auto SystemdServiceInterface = "org.freedesktop.systemd1.Service";

[[nodiscard]] QDBusMessage identityCall(
    const QDBusConnection& bus, const QString& owner, const QString& path,
    const QString& interfaceName, const QString& method,
    const QList<QVariant>& arguments)
{
    if (!owner.startsWith(QLatin1Char(':'))) {
        return QDBusMessage::createError(QDBusError::AccessDenied,
            QStringLiteral("identity_destination_not_unique"));
    }
    // The captured unique destination is authenticated by the bus daemon. Its
    // correlated reply is accepted only while that root-owned systemd name is
    // unchanged. QDBusMessage::service() deliberately returns an empty string
    // for replies, so it cannot be used as a received-sender accessor.
    auto request = QDBusMessage::createMethodCall(owner, path, interfaceName, method);
    request.setArguments(arguments);
    request.setAutoStartService(false);
    request.setInteractiveAuthorizationAllowed(false);
    return callDbus(bus, request, IdentityCallTimeout);
}

[[nodiscard]] QDBusMessage busDaemonCall(const QDBusConnection& bus,
    const QString& method, const QString& name)
{
    // org.freedesktop.DBus is assigned by the bus itself and identifies its
    // credential authority. It does not accept a replacement service owner.
    auto request = QDBusMessage::createMethodCall(QStringLiteral("org.freedesktop.DBus"),
        QStringLiteral("/org/freedesktop/DBus"), QStringLiteral("org.freedesktop.DBus"), method);
    request.setArguments({name});
    request.setAutoStartService(false);
    return callDbus(bus, request, IdentityCallTimeout);
}

[[nodiscard]] std::optional<QVariant> unitProperty(
    const QDBusConnection& bus, const QString& owner, const QString& path,
    const QString& interfaceName, const QString& property)
{
    const auto response = identityCall(bus, owner, path,
        QStringLiteral("org.freedesktop.DBus.Properties"), QStringLiteral("Get"),
        {interfaceName, property});
    if (response.type() != QDBusMessage::ReplyMessage ||
        response.signature() != QStringLiteral("v") || response.arguments().size() != 1 ||
        response.arguments().front().metaType() != QMetaType::fromType<QDBusVariant>()) {
        return std::nullopt;
    }
    return qvariant_cast<QDBusVariant>(response.arguments().front()).variant();
}

[[nodiscard]] std::optional<std::vector<std::string>> execStartPaths(const QVariant& value)
{
    if (value.metaType() != QMetaType::fromType<QDBusArgument>()) {
        return std::nullopt;
    }
    const auto argument = qvariant_cast<QDBusArgument>(value);
    if (argument.currentType() != QDBusArgument::ArrayType ||
        argument.currentSignature() != QStringLiteral("a(sasbttttuii)")) {
        return std::nullopt;
    }
    std::vector<std::string> paths;
    argument.beginArray();
    while (!argument.atEnd()) {
        if (paths.size() >= 2U || argument.currentType() != QDBusArgument::StructureType ||
            argument.currentSignature() != QStringLiteral("(sasbttttuii)")) {
            return std::nullopt;
        }
        QString executable;
        QStringList arguments;
        bool ignoreFailure = false;
        quint64 startedRealtime = 0U;
        quint64 startedMonotonic = 0U;
        quint64 exitedRealtime = 0U;
        quint64 exitedMonotonic = 0U;
        quint32 processId = 0U;
        qint32 code = 0;
        qint32 status = 0;
        argument.beginStructure();
        argument >> executable >> arguments >> ignoreFailure >> startedRealtime >>
            startedMonotonic >> exitedRealtime >> exitedMonotonic >> processId >> code >> status;
        if (!argument.atEnd()) {
            return std::nullopt;
        }
        argument.endStructure();
        paths.push_back(executable.toStdString());
    }
    argument.endArray();
    return paths;
}

class QtLinuxAgentIdentityBackend final : public ILinuxAgentIdentityBackend {
public:
    explicit QtLinuxAgentIdentityBackend(QDBusConnection bus) : bus_(std::move(bus)) {}

    [[nodiscard]] LinuxAgentOwnerResult owner(const std::string& serviceName) override
    {
        if (!bus_.isConnected()) {
            return {.failure = LinuxAgentIdentityFailure::BusUnavailable};
        }
        const QDBusReply<QString> name(busDaemonCall(bus_, QStringLiteral("GetNameOwner"),
            QString::fromStdString(serviceName)));
        if (!name.isValid()) {
            // An unavailable credential or policy query is never service absence.
            return {.failure = name.error().name() ==
                    QStringLiteral("org.freedesktop.DBus.Error.NameHasNoOwner") ||
                    name.error().type() == QDBusError::ServiceUnknown
                ? LinuxAgentIdentityFailure::ServiceAbsent
                : LinuxAgentIdentityFailure::OwnerUnavailable};
        }
        if (name.value().isEmpty()) {
            return {.failure = LinuxAgentIdentityFailure::OwnerUnavailable};
        }
        const QDBusReply<uint> uid(busDaemonCall(bus_, QStringLiteral("GetConnectionUnixUser"), name.value()));
        const QDBusReply<uint> pid(busDaemonCall(bus_, QStringLiteral("GetConnectionUnixProcessID"), name.value()));
        if (!uid.isValid() || !pid.isValid()) {
            return {.failure = LinuxAgentIdentityFailure::OwnerUnavailable};
        }
        return {.owner = LinuxAgentOwner{name.value().toStdString(), uid.value(), pid.value()},
            .failure = LinuxAgentIdentityFailure::None};
    }

    [[nodiscard]] LinuxAgentSystemdUnitResult unitByPid(const std::uint32_t pid) override
    {
        const auto manager = QString::fromLatin1(SystemdService);
        const QDBusReply<QString> managerOwner(busDaemonCall(bus_, QStringLiteral("GetNameOwner"), manager));
        if (!managerOwner.isValid() || managerOwner.value().isEmpty()) {
            return {.failure = LinuxAgentIdentityFailure::SystemdUnavailable};
        }
        const QDBusReply<uint> uid(busDaemonCall(bus_, QStringLiteral("GetConnectionUnixUser"), managerOwner.value()));
        if (!uid.isValid() || uid.value() != 0U) {
            return {.failure = LinuxAgentIdentityFailure::SystemdUnavailable};
        }
        const auto response = identityCall(bus_, managerOwner.value(),
            QString::fromLatin1(SystemdManagerPath), QString::fromLatin1(SystemdManagerInterface),
            QStringLiteral("GetUnitByPID"), {QVariant::fromValue(static_cast<uint>(pid))});
        if (response.type() != QDBusMessage::ReplyMessage ||
            response.signature() != QStringLiteral("o") ||
            response.arguments().size() != 1 || response.arguments().front().metaType() !=
                QMetaType::fromType<QDBusObjectPath>()) {
            return {.failure = LinuxAgentIdentityFailure::UnitPropertiesUnavailable};
        }
        const auto path = qvariant_cast<QDBusObjectPath>(response.arguments().front()).path();
        const auto id = unitProperty(bus_, managerOwner.value(), path,
            QString::fromLatin1(SystemdUnitInterface), QStringLiteral("Id"));
        const auto mainPid = unitProperty(bus_, managerOwner.value(), path,
            QString::fromLatin1(SystemdServiceInterface), QStringLiteral("MainPID"));
        const auto commands = unitProperty(bus_, managerOwner.value(), path,
            QString::fromLatin1(SystemdServiceInterface), QStringLiteral("ExecStart"));
        if (!id || id->metaType() != QMetaType::fromType<QString>() ||
            !mainPid || mainPid->metaType() != QMetaType::fromType<uint>() || !commands) {
            return {.failure = LinuxAgentIdentityFailure::UnitPropertiesUnavailable};
        }
        auto executablePaths = execStartPaths(*commands);
        const QDBusReply<QString> managerAfter(busDaemonCall(bus_, QStringLiteral("GetNameOwner"), manager));
        if (!executablePaths || !managerAfter.isValid() ||
            managerAfter.value() != managerOwner.value()) {
            return {.failure = LinuxAgentIdentityFailure::UnitPropertiesUnavailable};
        }
        const QDBusReply<uint> managerUidAfter(busDaemonCall(bus_, QStringLiteral("GetConnectionUnixUser"), managerAfter.value()));
        if (!managerUidAfter.isValid() || managerUidAfter.value() != 0U) {
            return {.failure = LinuxAgentIdentityFailure::UnitPropertiesUnavailable};
        }
        return {.unit = LinuxAgentSystemdUnit{id->value<QString>().toStdString(),
                    mainPid->value<uint>(), std::move(*executablePaths)},
            .failure = LinuxAgentIdentityFailure::None};
    }

    [[nodiscard]] LinuxAgentExecutableHashResult executableHash(
        const std::string& installedPath) override
    {
        return trustedLinuxAgentExecutableSha256(installedPath);
    }

private:
    QDBusConnection bus_;
};
#endif

class QtLinuxSystemBusAgentTransport final : public ILinuxSystemBusAgentTransport {
public:
    explicit QtLinuxSystemBusAgentTransport(std::string expectedExecutablePath)
        : expectedExecutablePath_(std::move(expectedExecutablePath)) {}

    [[nodiscard]] bool connected() const noexcept override
    {
        return QDBusConnection::systemBus().isConnected();
    }

    [[nodiscard]] bool activateNetworkRestore(const std::chrono::milliseconds timeout) override
    {
        auto request = QDBusMessage::createMethodCall(QStringLiteral("org.freedesktop.DBus"),
            QStringLiteral("/org/freedesktop/DBus"), QStringLiteral("org.freedesktop.DBus"),
            QStringLiteral("StartServiceByName"));
        request.setArguments({QString::fromLatin1(LinuxNetworkRestoreService), QVariant::fromValue(0U)});
        request.setAutoStartService(false);
        request.setInteractiveAuthorizationAllowed(false);
        const QDBusReply<uint> reply(callDbus(QDBusConnection::systemBus(), request, timeout));
        return reply.isValid() && (reply.value() == 1U || reply.value() == 2U);
    }

    [[nodiscard]] LinuxAgentIdentityResult resolvePeer(const std::string& serviceName) override
    {
#if defined(__linux__) && !defined(__ANDROID__)
        QtLinuxAgentIdentityBackend backend(QDBusConnection::systemBus());
        auto result = verifyLinuxAgentIdentity(serviceName, expectedExecutablePath_, backend);
#else
        static_cast<void>(serviceName);
        LinuxAgentIdentityResult result{.failure = LinuxAgentIdentityFailure::UnsupportedPlatform};
#endif
        if (!result.peer) {
            identityRejected(result.failure);
        }
        return result;
    }

    void identityRejected(const LinuxAgentIdentityFailure failure) override
    {
        qWarning().noquote() << "Devour system-bus agent identity refused:"
            << QString::fromLatin1(linuxAgentIdentityFailureCode(failure).data());
    }

    [[nodiscard]] std::optional<LocalAgentWireBytes> invoke(
        const LinuxSystemBusPeerIdentity& peer,
        const std::string& objectPath,
        const std::string& interfaceName,
        const std::string& method,
        const LocalAgentWireBytes& frame,
        const std::chrono::milliseconds timeout) override
    {
        if (frame.empty() || frame.size() > MaximumAgentRequestBytes ||
            frame.size() >
                static_cast<std::size_t>(
                    (std::numeric_limits<qsizetype>::max)()) ||
            timeout <= std::chrono::milliseconds::zero() ||
            timeout.count() >
                (std::numeric_limits<int>::max)()) {
            return std::nullopt;
        }
        auto request = QDBusMessage::createMethodCall(
            QString::fromStdString(peer.uniqueOwner),
            QString::fromStdString(objectPath),
            QString::fromStdString(interfaceName),
            QString::fromStdString(method));
        request.setAutoStartService(false);
        const bool restore = interfaceName == LinuxNetworkRestoreService && method == LinuxNetworkRestoreMethod;
        request.setInteractiveAuthorizationAllowed(restore);
#if defined(__linux__) && !defined(__ANDROID__)
        const TerminalPolkitAgent terminalAgent(restore);
#endif
        QByteArray payload(
            reinterpret_cast<const char*>(frame.data()),
            static_cast<qsizetype>(frame.size()));
        request.setArguments({payload});
        const auto message = callAgent(QDBusConnection::systemBus(), request, timeout);
        request.setArguments({});
        payload.fill('\0');
        const QDBusReply<QByteArray> reply(message);
        if (!reply.isValid() || reply.value().isEmpty() ||
            reply.value().size() >
                static_cast<qsizetype>(MaximumAgentRequestBytes)) {
            if (!reply.isValid()) {
                qWarning().noquote()
                    << "Devour system-bus agent call failed:"
                    << QString::fromStdString(method)
                    << reply.error().name() << reply.error().message();
            }
            return std::nullopt;
        }
        QByteArray response = reply.value();
        LocalAgentWireBytes result(
            reinterpret_cast<const std::uint8_t*>(response.constData()),
            reinterpret_cast<const std::uint8_t*>(response.constData()) +
                response.size());
        response.fill('\0');
        return result;
    }
private:
    std::string expectedExecutablePath_;
};

} // namespace

std::shared_ptr<ILinuxSystemBusAgentTransport> makeQtLinuxSystemBusAgentTransport(
    std::string expectedExecutablePath)
{
    if (expectedExecutablePath.empty()) {
        expectedExecutablePath = DEVOUR_LINUX_AGENT_EXECUTABLE;
    }
    return std::make_shared<QtLinuxSystemBusAgentTransport>(std::move(expectedExecutablePath));
}

} // namespace devour::agent
