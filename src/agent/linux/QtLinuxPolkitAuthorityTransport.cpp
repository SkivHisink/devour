#include "agent/linux/LinuxPolkitAuthorizer.h"

#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusError>
#include <QDBusInterface>
#include <QDBusMetaType>
#include <QDBusReply>
#include <QDebug>
#include <QMap>
#include <QString>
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

[[nodiscard]] bool isKnownActionId(const std::string& actionId) noexcept
{
    return actionId == "app.devour.client.agent.stage-profile" ||
        actionId == "app.devour.client.agent.connect" ||
        actionId == "app.devour.client.agent.disconnect";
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
        QDBusInterface authority(
            QString::fromLatin1(PolkitService),
            QString::fromLatin1(PolkitPath),
            QString::fromLatin1(PolkitInterface),
            bus);
        if (!authority.isValid()) {
            return LinuxPolkitAuthorityResult::Unavailable;
        }
        authority.setInteractiveAuthorizationAllowed(false);
        authority.setTimeout(PolkitCallTimeoutMilliseconds);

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
        const QVariantList arguments{
            QVariant::fromValue(subject),
            QString::fromStdString(actionId),
            QVariant::fromValue(QMap<QString, QString>{}),
            flags,
            QString{},
        };
        const QDBusReply<qt_polkit_detail::AuthorizationResult> reply(
            authority.callWithArgumentList(
                QDBus::Block,
                QString::fromLatin1(CheckAuthorizationMethod),
                arguments));
        if (!reply.isValid()) {
            qWarning().noquote()
                << "Devour PolicyKit CheckAuthorization failed:"
                << reply.error().name() << reply.error().message();
            return LinuxPolkitAuthorityResult::Unavailable;
        }
        const auto result = reply.value();
        if (result.authorized && result.challenge) {
            return LinuxPolkitAuthorityResult::Unavailable;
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
