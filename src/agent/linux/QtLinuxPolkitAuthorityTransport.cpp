#include "agent/linux/LinuxPolkitAuthorizer.h"

#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusError>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QDBusObjectPath>
#include <QDBusReply>
#include <QDebug>
#include <QMap>
#include <QString>
#include <QUuid>
#include <QVariant>
#include <QVariantMap>

#include <cstdint>
#include <memory>

namespace devour::agent::qt_polkit_detail {

struct Subject {
    QString kind;
    QVariantMap details;
};

struct AuthorizationResult {
    bool authorized{false};
    bool challenge{false};
    QMap<QString, QString> details;
};

QDBusArgument& operator<<(QDBusArgument& argument, const Subject& subject)
{
    argument.beginStructure();
    argument << subject.kind << subject.details;
    argument.endStructure();
    return argument;
}

const QDBusArgument& operator>>(
    const QDBusArgument& argument,
    Subject& subject)
{
    argument.beginStructure();
    argument >> subject.kind >> subject.details;
    argument.endStructure();
    return argument;
}

QDBusArgument& operator<<(
    QDBusArgument& argument,
    const AuthorizationResult& result)
{
    argument.beginStructure();
    argument << result.authorized << result.challenge << result.details;
    argument.endStructure();
    return argument;
}

const QDBusArgument& operator>>(
    const QDBusArgument& argument,
    AuthorizationResult& result)
{
    argument.beginStructure();
    argument >> result.authorized >> result.challenge >> result.details;
    argument.endStructure();
    return argument;
}

} // namespace devour::agent::qt_polkit_detail

Q_DECLARE_METATYPE(devour::agent::qt_polkit_detail::Subject)
Q_DECLARE_METATYPE(devour::agent::qt_polkit_detail::AuthorizationResult)

namespace devour::agent {
namespace {

constexpr auto PolkitService = "org.freedesktop.PolicyKit1";
constexpr auto PolkitPath = "/org/freedesktop/PolicyKit1/Authority";
constexpr auto PolkitInterface = "org.freedesktop.PolicyKit1.Authority";
constexpr auto CheckAuthorizationMethod = "CheckAuthorization";
constexpr auto SystemBusNameSubject = "system-bus-name";
constexpr auto SystemBusNameDetail = "name";
constexpr int PolkitCallTimeoutMilliseconds = 5000;
constexpr std::uint32_t AllowUserInteractionFlag = 1U;
constexpr int LogindCallTimeoutMilliseconds = 1000;
constexpr auto LogindService = "org.freedesktop.login1";
constexpr auto LogindPath = "/org/freedesktop/login1";
constexpr auto LogindManager = "org.freedesktop.login1.Manager";
constexpr auto LogindSession = "org.freedesktop.login1.Session";
constexpr auto LogindUser = "org.freedesktop.login1.User";

[[nodiscard]] bool isKnownActionId(const std::string& actionId) noexcept
{
    return actionId == "app.devour.client.agent.stage-profile" ||
        actionId == "app.devour.client.agent.connect" ||
        actionId == "app.devour.client.agent.disconnect" ||
        actionId == "app.devour.client.agent.manage-other-owner" ||
        actionId == LinuxNetworkRestoreActionId || actionId == LinuxNetworkRestoreInteractiveActionId;
}

[[nodiscard]] QDBusMessage logindCall(const QDBusConnection& bus, const QString& destination,
    const QString& path, const QString& interface, const QString& method, const QList<QVariant>& args)
{
    auto request = QDBusMessage::createMethodCall(destination, path, interface, method);
    request.setArguments(args);
    request.setAutoStartService(false);
    return bus.call(request, QDBus::Block, LogindCallTimeoutMilliseconds);
}

[[nodiscard]] QDBusMessage busDaemonCall(const QDBusConnection& bus, const QString& method, const QString& name)
{
    return logindCall(bus, QStringLiteral("org.freedesktop.DBus"), QStringLiteral("/org/freedesktop/DBus"),
        QStringLiteral("org.freedesktop.DBus"), method, {name});
}

[[nodiscard]] QDBusReply<QVariantMap> logindProperties(const QDBusConnection& bus, const QString& owner,
    const QString& path, const QString& interface)
{
    return logindCall(bus, owner, path, QStringLiteral("org.freedesktop.DBus.Properties"),
        QStringLiteral("GetAll"), {interface});
}

[[nodiscard]] std::optional<QDBusArgument> readStructure(const QVariant& value, const QString& signature)
{
    if (value.metaType() != QMetaType::fromType<QDBusArgument>()) return std::nullopt;
    auto argument = qvariant_cast<QDBusArgument>(value);
    if (argument.currentSignature() != signature) return std::nullopt;
    return argument;
}

[[nodiscard]] std::optional<LinuxRestoreSession> restoreSessionForSender(
    const QDBusConnection& bus, const QString& sender)
{
    const QDBusReply<QVariantMap> credentials(busDaemonCall(bus, QStringLiteral("GetConnectionCredentials"), sender));
    if (!credentials.isValid()) return std::nullopt;
    const auto uid = credentials.value().value(QStringLiteral("UnixUserID"));
    const auto pid = credentials.value().value(QStringLiteral("ProcessID"));
    if (uid.metaType() != QMetaType::fromType<uint>() || pid.metaType() != QMetaType::fromType<uint>() ||
        pid.value<uint>() == 0U) return std::nullopt;

    const auto logind = QString::fromLatin1(LogindService);
    const QDBusReply<QString> owner(busDaemonCall(bus, QStringLiteral("GetNameOwner"), logind));
    if (!owner.isValid() || !isCanonicalLinuxUniqueSender(owner.value().toStdString())) return std::nullopt;
    const QDBusReply<uint> logindUid(busDaemonCall(bus, QStringLiteral("GetConnectionUnixUser"), owner.value()));
    if (!logindUid.isValid() || logindUid.value() != 0U) return std::nullopt;

    const auto objectByPid = [&](const QString& method) -> QDBusReply<QDBusObjectPath> {
        return logindCall(bus, owner.value(), QString::fromLatin1(LogindPath),
            QString::fromLatin1(LogindManager), method, {pid});
    };
    const auto session = objectByPid(QStringLiteral("GetSessionByPID"));
    LinuxRestoreSession result{.senderUid = uid.value<uint>()};
    QString sessionPath;
    if (session.isValid()) {
        sessionPath = session.value().path();
    } else if (session.error().name() == QStringLiteral("org.freedesktop.login1.NoSessionForPID")) {
        // Desktop launchers may start apps in their systemd user manager,
        // outside the display's session scope. Use the display of the logind
        // user identified by the PID, never the display of an unrelated UID.
        // A process with a session (including SSH) never takes this path.
        const auto user = objectByPid(QStringLiteral("GetUserByPID"));
        if (user.isValid()) {
            if (!user.value().path().startsWith(QStringLiteral("/org/freedesktop/login1/user/"))) return std::nullopt;
            const auto properties = logindProperties(bus, owner.value(), user.value().path(), QString::fromLatin1(LogindUser));
            if (!properties.isValid()) return std::nullopt;
            const auto logindUserUid = properties.value().value(QStringLiteral("UID"));
            if (logindUserUid.metaType() != QMetaType::fromType<uint>()) return std::nullopt;
            if (logindUserUid.value<uint>() != result.senderUid) {
                result.sessionUid = logindUserUid.value<uint>();
                return result;
            }
            const auto display = readStructure(properties.value().value(QStringLiteral("Display")), QStringLiteral("(so)"));
            if (!display) return std::nullopt;
            QString id;
            QDBusObjectPath path;
            display->beginStructure();
            *display >> id >> path;
            display->endStructure();
            if (!id.isEmpty()) sessionPath = path.path();
        } else if (user.error().name() != QStringLiteral("org.freedesktop.login1.NoUserForPID")) {
            return std::nullopt;
        }
    } else {
        return std::nullopt;
    }

    if (!sessionPath.isEmpty()) {
        if (!sessionPath.startsWith(QStringLiteral("/org/freedesktop/login1/session/"))) return std::nullopt;
        const auto reply = logindProperties(bus, owner.value(), sessionPath, QString::fromLatin1(LogindSession));
        if (!reply.isValid()) return std::nullopt;
        const auto properties = reply.value();
        const auto user = readStructure(properties.value(QStringLiteral("User")), QStringLiteral("(uo)"));
        const auto seat = readStructure(properties.value(QStringLiteral("Seat")), QStringLiteral("(so)"));
        const auto active = properties.value(QStringLiteral("Active"));
        const auto remote = properties.value(QStringLiteral("Remote"));
        if (!user || !seat || active.metaType() != QMetaType::fromType<bool>() ||
            remote.metaType() != QMetaType::fromType<bool>()) return std::nullopt;
        uint ownerUid = 0U;
        QDBusObjectPath userPath;
        user->beginStructure();
        *user >> ownerUid >> userPath;
        user->endStructure();
        QString seatName;
        QDBusObjectPath seatPath;
        seat->beginStructure();
        *seat >> seatName >> seatPath;
        seat->endStructure();
        result.sessionUid = ownerUid;
        result.activeLocal = active.value<bool>() && !remote.value<bool>() && !seatName.isEmpty() &&
            seatPath.path().startsWith(QStringLiteral("/org/freedesktop/login1/seat/"));
    }

    const QDBusReply<QString> current(busDaemonCall(bus, QStringLiteral("GetNameOwner"), logind));
    const QDBusReply<uint> livePid(busDaemonCall(bus, QStringLiteral("GetConnectionUnixProcessID"), sender));
    if (!current.isValid() || current.value() != owner.value() || !livePid.isValid() ||
        livePid.value() != pid.value<uint>()) return std::nullopt;
    return result;
}

void registerPolkitMetaTypes()
{
    static const bool registered = [] {
        qDBusRegisterMetaType<qt_polkit_detail::Subject>();
        qDBusRegisterMetaType<qt_polkit_detail::AuthorizationResult>();
        qDBusRegisterMetaType<QMap<QString, QString>>();
        return true;
    }();
    static_cast<void>(registered);
}

class QtLinuxPolkitAuthorityTransport final
    : public ILinuxPolkitAuthorityTransport {
public:
    [[nodiscard]] std::optional<std::uint32_t> senderUid(const std::string& uniqueSender) override
    {
        const auto bus = QDBusConnection::systemBus();
        if (!bus.isConnected() || !isCanonicalLinuxUniqueSender(uniqueSender)) return std::nullopt;
        const QDBusReply<uint> uid(busDaemonCall(bus, QStringLiteral("GetConnectionUnixUser"),
            QString::fromStdString(uniqueSender)));
        return uid.isValid() ? std::optional<std::uint32_t>{uid.value()} : std::nullopt;
    }

    [[nodiscard]] std::optional<LinuxRestoreSession> restoreSession(const std::string& uniqueSender) override
    {
        const auto bus = QDBusConnection::systemBus();
        if (!bus.isConnected() || !isCanonicalLinuxUniqueSender(uniqueSender)) return std::nullopt;
        return restoreSessionForSender(bus, QString::fromStdString(uniqueSender));
    }

    [[nodiscard]] LinuxPolkitAuthorityResult checkAuthorization(
        const std::string& uniqueSender,
        const std::string& actionId,
        const bool allowUserInteraction) override
    {
        if (!isCanonicalLinuxUniqueSender(uniqueSender) ||
            !isKnownActionId(actionId)) {
            return LinuxPolkitAuthorityResult::Denied;
        }

        registerPolkitMetaTypes();
        const QDBusConnection bus = QDBusConnection::systemBus();
        if (!bus.isConnected()) {
            return LinuxPolkitAuthorityResult::Unavailable;
        }
        auto request = QDBusMessage::createMethodCall(
            QString::fromLatin1(PolkitService),
            QString::fromLatin1(PolkitPath),
            QString::fromLatin1(PolkitInterface),
            QString::fromLatin1(CheckAuthorizationMethod));
        request.setInteractiveAuthorizationAllowed(false);

        const qt_polkit_detail::Subject subject{
            .kind = QString::fromLatin1(SystemBusNameSubject),
            .details = {{
                QString::fromLatin1(SystemBusNameDetail),
                QString::fromStdString(uniqueSender),
            }},
        };
        const std::uint32_t flags = allowUserInteraction
            ? AllowUserInteractionFlag
            : 0U;
        const auto cancellationId = allowUserInteraction ? QUuid::createUuid().toString(QUuid::WithoutBraces) : QString{};
        const int timeout = allowUserInteraction ? static_cast<int>(std::chrono::milliseconds(
            LinuxNetworkRestoreAuthenticationWait).count()) : PolkitCallTimeoutMilliseconds;
        request.setArguments({
            QVariant::fromValue(subject),
            QString::fromStdString(actionId),
            QVariant::fromValue(QMap<QString, QString>{}),
            flags,
            cancellationId,
        });
        const QDBusReply<qt_polkit_detail::AuthorizationResult> reply(
            bus.call(request, QDBus::Block, timeout));
        if (!reply.isValid()) {
            if (!cancellationId.isEmpty()) {
                auto cancel = QDBusMessage::createMethodCall(QString::fromLatin1(PolkitService),
                    QString::fromLatin1(PolkitPath), QString::fromLatin1(PolkitInterface),
                    QStringLiteral("CancelCheckAuthorization"));
                cancel.setArguments({cancellationId});
                static_cast<void>(bus.call(cancel, QDBus::NoBlock));
            }
            qWarning().noquote()
                << "Devour PolicyKit CheckAuthorization failed:"
                << reply.error().name() << reply.error().message();
            return LinuxPolkitAuthorityResult::Unavailable;
        }
        const auto result = reply.value();
        if (result.authorized && result.challenge) {
            return LinuxPolkitAuthorityResult::Unavailable;
        }
        if (result.details.contains(QStringLiteral("polkit.dismissed")) ||
            (actionId == LinuxNetworkRestoreInteractiveActionId &&
                result.details.contains(QStringLiteral("polkit.temporary_authorization_id")))) {
            return LinuxPolkitAuthorityResult::Denied;
        }
        if (result.authorized) {
            return LinuxPolkitAuthorityResult::Authorized;
        }
        if (result.challenge) {
            return LinuxPolkitAuthorityResult::Challenge;
        }
        return LinuxPolkitAuthorityResult::Denied;
    }
};

} // namespace

std::shared_ptr<ILinuxPolkitAuthorityTransport>
makeQtLinuxPolkitAuthorityTransport()
{
    return std::make_shared<QtLinuxPolkitAuthorityTransport>();
}

} // namespace devour::agent
