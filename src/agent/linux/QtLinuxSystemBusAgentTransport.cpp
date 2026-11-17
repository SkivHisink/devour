#include "agent/linux/LinuxSystemBusAgentClient.h"

#include <QByteArray>
#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusError>
#include <QDBusInterface>
#include <QDBusMessage>
#include <QDBusObjectPath>
#include <QDBusReply>
#include <QDBusVariant>
#include <QDebug>
#include <QMetaType>
#include <QString>
#include <QStringList>
#include <QVariant>

#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#ifndef DEVOUR_LINUX_AGENT_EXECUTABLE
#define DEVOUR_LINUX_AGENT_EXECUTABLE ""
#endif

namespace devour::agent {
namespace {

#if defined(__linux__) && !defined(__ANDROID__)
constexpr int IdentityCallTimeoutMilliseconds = 5000;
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
    return bus.call(request, QDBus::Block, IdentityCallTimeoutMilliseconds);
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
        auto* const busInterface = bus_.interface();
        if (!bus_.isConnected() || busInterface == nullptr) {
            return {.failure = LinuxAgentIdentityFailure::BusUnavailable};
        }
        const auto name = busInterface->serviceOwner(QString::fromStdString(serviceName));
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
        const auto uid = busInterface->serviceUid(name.value());
        const auto pid = busInterface->servicePid(name.value());
        if (!uid.isValid() || !pid.isValid()) {
            return {.failure = LinuxAgentIdentityFailure::OwnerUnavailable};
        }
        return {.owner = LinuxAgentOwner{name.value().toStdString(), uid.value(), pid.value()},
            .failure = LinuxAgentIdentityFailure::None};
    }

    [[nodiscard]] LinuxAgentSystemdUnitResult unitByPid(const std::uint32_t pid) override
    {
        auto* const busInterface = bus_.interface();
        if (busInterface == nullptr) {
            return {.failure = LinuxAgentIdentityFailure::SystemdUnavailable};
        }
        const auto managerOwner = busInterface->serviceOwner(QString::fromLatin1(SystemdService));
        if (!managerOwner.isValid() || managerOwner.value().isEmpty()) {
            return {.failure = LinuxAgentIdentityFailure::SystemdUnavailable};
        }
        const auto uid = busInterface->serviceUid(managerOwner.value());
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
        const auto managerAfter = busInterface->serviceOwner(QString::fromLatin1(SystemdService));
        if (!executablePaths || !managerAfter.isValid() ||
            managerAfter.value() != managerOwner.value()) {
            return {.failure = LinuxAgentIdentityFailure::UnitPropertiesUnavailable};
        }
        const auto managerUidAfter = busInterface->serviceUid(managerAfter.value());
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
        QDBusInterface endpoint(
            QString::fromStdString(peer.uniqueOwner),
            QString::fromStdString(objectPath),
            QString::fromStdString(interfaceName),
            QDBusConnection::systemBus());
        if (!endpoint.isValid()) {
            return std::nullopt;
        }
        endpoint.setInteractiveAuthorizationAllowed(false);
        endpoint.setTimeout(static_cast<int>(timeout.count()));
        QByteArray payload(
            reinterpret_cast<const char*>(frame.data()),
            static_cast<qsizetype>(frame.size()));
        const QDBusMessage message = endpoint.call(
            QDBus::Block,
            QString::fromStdString(method),
            payload);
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
