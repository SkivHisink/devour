#include "agent/linux/QtLinuxResolvedDnsApi.h"
#include "agent/linux/QtLinuxResolvedConnection.h"

#include <QByteArray>
#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusInterface>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QDBusObjectPath>
#include <QDBusReply>
#include <QElapsedTimer>
#include <QHostAddress>
#include <QList>
#include <QNetworkAddressEntry>
#include <QNetworkInterface>
#include <QString>
#include <QStringList>
#include <QThread>
#include <QVariant>
#include <QVariantMap>

#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <memory>
#include <optional>
#include <ranges>
#include <utility>

namespace devour::agent::qt_resolved_detail {

struct DnsServer {
    std::int32_t family{0};
    QByteArray address;

    [[nodiscard]] bool operator==(const DnsServer&) const noexcept = default;
};

struct Domain {
    QString name;
    bool routingOnly{false};

    [[nodiscard]] bool operator==(const Domain&) const noexcept = default;
};

using DnsServers = QList<DnsServer>;
using Domains = QList<Domain>;

QDBusArgument& operator<<(QDBusArgument& argument, const DnsServer& server)
{
    argument.beginStructure();
    argument << server.family << server.address;
    argument.endStructure();
    return argument;
}

const QDBusArgument& operator>>(
    const QDBusArgument& argument, DnsServer& server)
{
    argument.beginStructure();
    argument >> server.family >> server.address;
    argument.endStructure();
    return argument;
}

QDBusArgument& operator<<(QDBusArgument& argument, const Domain& domain)
{
    argument.beginStructure();
    argument << domain.name << domain.routingOnly;
    argument.endStructure();
    return argument;
}

const QDBusArgument& operator>>(
    const QDBusArgument& argument, Domain& domain)
{
    argument.beginStructure();
    argument >> domain.name >> domain.routingOnly;
    argument.endStructure();
    return argument;
}

} // namespace devour::agent::qt_resolved_detail

Q_DECLARE_METATYPE(devour::agent::qt_resolved_detail::DnsServer)
Q_DECLARE_METATYPE(devour::agent::qt_resolved_detail::Domain)
Q_DECLARE_METATYPE(devour::agent::qt_resolved_detail::DnsServers)
Q_DECLARE_METATYPE(devour::agent::qt_resolved_detail::Domains)

namespace devour::agent {
namespace {

constexpr auto ResolvedService = "org.freedesktop.resolve1";
constexpr auto ResolvedManagerPath = "/org/freedesktop/resolve1";
constexpr auto ResolvedManagerInterface =
    "org.freedesktop.resolve1.Manager";
constexpr auto ResolvedLinkInterface = "org.freedesktop.resolve1.Link";
constexpr auto PropertiesInterface = "org.freedesktop.DBus.Properties";
constexpr int ResolvedCallTimeoutMilliseconds = 5000;
constexpr std::int32_t LinuxAddressFamilyIpv4 = 2;
constexpr std::int32_t LinuxAddressFamilyIpv6 = 10;

void registerResolvedMetaTypes()
{
    static const bool registered = [] {
        qDBusRegisterMetaType<qt_resolved_detail::DnsServer>();
        qDBusRegisterMetaType<qt_resolved_detail::Domain>();
        qDBusRegisterMetaType<qt_resolved_detail::DnsServers>();
        qDBusRegisterMetaType<qt_resolved_detail::Domains>();
        return true;
    }();
    static_cast<void>(registered);
}

[[nodiscard]] bool hasDefaultRoute(
    const LinuxWireGuardNetworkPlan& plan) noexcept
{
    return std::ranges::any_of(
        plan.routes,
        [](const WireGuardIpPrefix& route) {
            return route.prefixLength == 0U;
        });
}

[[nodiscard]] qt_resolved_detail::DnsServers expectedServers(
    const LinuxWireGuardNetworkPlan& plan)
{
    qt_resolved_detail::DnsServers result;
    result.reserve(static_cast<qsizetype>(plan.dnsServers.size()));
    for (const auto& server : plan.dnsServers) {
        const std::int32_t family =
            server.family == WireGuardAddressFamily::Ipv4
            ? LinuxAddressFamilyIpv4
            : LinuxAddressFamilyIpv6;
        const qsizetype length =
            server.family == WireGuardAddressFamily::Ipv4 ? 4 : 16;
        result.push_back({
            .family = family,
            .address = QByteArray(
                reinterpret_cast<const char*>(server.bytes.data()),
                length),
        });
    }
    return result;
}

[[nodiscard]] qt_resolved_detail::Domains expectedDomains(
    const LinuxWireGuardNetworkPlan& plan)
{
    if (!hasDefaultRoute(plan)) {
        return {};
    }
    return {{.name = QStringLiteral("."), .routingOnly = true}};
}

[[nodiscard]] std::optional<unsigned int> interfaceIndex(
    const LinuxWireGuardNetworkPlan& plan)
{
    const int nativeIndex = QNetworkInterface::interfaceIndexFromName(
        QString::fromStdString(plan.interfaceName));
    return nativeIndex <= 0
        ? std::nullopt
        : std::optional(static_cast<unsigned int>(nativeIndex));
}

[[nodiscard]] std::unique_ptr<QDBusInterface> manager(
    const QDBusConnection& bus)
{
    auto result = std::make_unique<QDBusInterface>(
        QString::fromLatin1(ResolvedService),
        QString::fromLatin1(ResolvedManagerPath),
        QString::fromLatin1(ResolvedManagerInterface), bus);
    result->setInteractiveAuthorizationAllowed(false);
    result->setTimeout(ResolvedCallTimeoutMilliseconds);
    return result;
}

[[nodiscard]] bool callManager(
    QDBusInterface& resolved,
    const char* method,
    const QVariantList& arguments)
{
    const QDBusReply<void> reply(resolved.callWithArgumentList(
        QDBus::Block, QString::fromLatin1(method), arguments));
    return reply.isValid();
}

class QtLinuxResolvedDnsApi final : public ILinuxDnsConfigurationApi {
public:
    [[nodiscard]] bool apply(
        const LinuxWireGuardNetworkPlan& plan) override
    {
        if (!isValidLinuxWireGuardNetworkPlan(plan)) {
            return false;
        }
        registerResolvedMetaTypes();
        const auto index = interfaceIndex(plan);
        const QtLinuxResolvedConnection access;
        if (!index.has_value() || !access.connected()) {
            return false;
        }
        const auto& bus = access.connection();
        auto resolved = manager(bus);
        if (!resolved->isValid()) {
            return false;
        }
        const auto servers = expectedServers(plan);
        const auto domains = expectedDomains(plan);
        const std::int32_t signedIndex = static_cast<std::int32_t>(*index);
        if (!callManager(
                *resolved, "SetLinkDNS",
                {signedIndex, QVariant::fromValue(servers)}) ||
            !callManager(
                *resolved, "SetLinkDomains",
                {signedIndex, QVariant::fromValue(domains)}) ||
            !callManager(
                *resolved, "SetLinkDefaultRoute",
                {signedIndex, hasDefaultRoute(plan)})) {
            (void)callManager(*resolved, "RevertLink", {signedIndex});
            return false;
        }
        return observe(plan);
    }

    [[nodiscard]] bool observe(
        const LinuxWireGuardNetworkPlan& plan) override
    {
        if (!isValidLinuxWireGuardNetworkPlan(plan)) {
            return false;
        }
        registerResolvedMetaTypes();
        const auto index = interfaceIndex(plan);
        const QtLinuxResolvedConnection access;
        if (!index.has_value() || !access.connected()) {
            return false;
        }
        const auto& bus = access.connection();
        auto resolved = manager(bus);
        if (!resolved->isValid()) {
            return false;
        }
        const QDBusReply<QDBusObjectPath> linkReply(
            resolved->call(
                QDBus::Block, QStringLiteral("GetLink"),
                static_cast<std::int32_t>(*index)));
        if (!linkReply.isValid()) {
            return false;
        }
        QDBusInterface properties(
            QString::fromLatin1(ResolvedService), linkReply.value().path(),
            QString::fromLatin1(PropertiesInterface), bus);
        properties.setInteractiveAuthorizationAllowed(false);
        properties.setTimeout(ResolvedCallTimeoutMilliseconds);
        const QDBusReply<QVariantMap> reply(properties.call(
            QDBus::Block, QStringLiteral("GetAll"),
            QString::fromLatin1(ResolvedLinkInterface)));
        if (!reply.isValid()) {
            return false;
        }
        const QVariantMap values = reply.value();
        const auto dns = qdbus_cast<qt_resolved_detail::DnsServers>(
            values.value(QStringLiteral("DNS")));
        const auto domains = qdbus_cast<qt_resolved_detail::Domains>(
            values.value(QStringLiteral("Domains")));
        const QVariant defaultRoute =
            values.value(QStringLiteral("DefaultRoute"));
        return dns == expectedServers(plan) &&
            domains == expectedDomains(plan) && defaultRoute.isValid() &&
            defaultRoute.toBool() == hasDefaultRoute(plan);
    }

    [[nodiscard]] bool remove(
        const LinuxWireGuardNetworkPlan& plan) override
    {
        if (!isValidLinuxWireGuardNetworkPlan(plan)) {
            return false;
        }
        const auto index = interfaceIndex(plan);
        if (!index.has_value()) {
            return true;
        }
        const QtLinuxResolvedConnection access;
        if (!access.connected()) {
            return false;
        }
        const auto& bus = access.connection();
        auto resolved = manager(bus);
        return resolved->isValid() && callManager(
            *resolved, "RevertLink",
            {static_cast<std::int32_t>(*index)});
    }
};

constexpr int HysteriaPerCallTimeoutMilliseconds = 1000;
constexpr qint64 HysteriaApplyTimeoutMilliseconds = 6000;
constexpr qint64 HysteriaReadTimeoutMilliseconds = 2000;

struct HysteriaInterfaceIdentity {
    int index{0};
    QStringList addresses;

    [[nodiscard]] bool operator==(const HysteriaInterfaceIdentity&) const = default;
};

[[nodiscard]] std::optional<HysteriaInterfaceIdentity> hysteriaInterface(
    const bool requireUsable)
{
    const auto name = QStringLiteral("DevourHy2");
    const auto interface = QNetworkInterface::interfaceFromName(name);
    const auto flags = interface.flags();
    if (!interface.isValid() || interface.index() <= 0 || interface.name() != name ||
        QNetworkInterface::interfaceNameFromIndex(interface.index()) != name ||
        QNetworkInterface::interfaceIndexFromName(name) != interface.index() ||
        flags.testFlag(QNetworkInterface::IsLoopBack) ||
        (requireUsable && (!flags.testFlag(QNetworkInterface::IsUp) ||
                           !flags.testFlag(QNetworkInterface::IsRunning)))) {
        return std::nullopt;
    }
    const auto addresses = interface.addressEntries();
    if (addresses.size() > 32) {
        return std::nullopt;
    }
    HysteriaInterfaceIdentity result{.index = interface.index(), .addresses = {}};
    for (const auto& entry : addresses) {
        result.addresses.push_back(entry.ip().toString() + QStringLiteral("/") +
            entry.netmask().toString() + QStringLiteral("/") + entry.broadcast().toString());
    }
    result.addresses.sort();
    return result;
}

[[nodiscard]] qt_resolved_detail::DnsServers hysteriaServers()
{
    qt_resolved_detail::DnsServers result;
    for (const auto& server : linuxHysteria2DnsServers()) {
        const bool ipv4 = server.family == WireGuardAddressFamily::Ipv4;
        result.push_back({
            .family = ipv4 ? LinuxAddressFamilyIpv4 : LinuxAddressFamilyIpv6,
            .address = QByteArray(reinterpret_cast<const char*>(server.bytes.data()), ipv4 ? 4 : 16),
        });
    }
    return result;
}

[[nodiscard]] QDBusMessage hysteriaBoundedCall(
    const QDBusConnection& bus, QDBusMessage message,
    const QElapsedTimer& timer, const qint64 budget)
{
    const auto remaining = budget - timer.elapsed();
    if (remaining <= 0) {
        return {};
    }
    // Do not permit an implicit daemon startup or an interactive privilege
    // prompt from a synchronous privileged-agent health/cleanup operation.
    message.setAutoStartService(false);
    message.setInteractiveAuthorizationAllowed(false);
    return bus.call(message, QDBus::Block, static_cast<int>(
        std::min<qint64>(remaining, HysteriaPerCallTimeoutMilliseconds)));
}

struct HysteriaResolvedLink {
    QString owner;
    QString path;
};

// Calls go to the owner's unique name. A reply naming any other sender is
// refused; Qt may leave the sender empty on a reply, which the unique
// destination already pins.
[[nodiscard]] bool hysteriaReplyFromOwner(const QDBusMessage& reply, const QString& owner)
{
    return reply.service().isEmpty() || reply.service() == owner;
}

[[nodiscard]] std::optional<HysteriaResolvedLink> hysteriaResolvedLink(
    const QDBusConnection& bus, const int index,
    const QElapsedTimer& timer, const qint64 budget, const bool waitForNewLink = false)
{
    // Pin every call to one resolved instance by addressing its current
    // unique bus name. Qt does not report a unique sender for the reply to a
    // call addressed to the well-known name, so ask the bus for the owner.
    auto ownerQuery = QDBusMessage::createMethodCall(
        QStringLiteral("org.freedesktop.DBus"), QStringLiteral("/org/freedesktop/DBus"),
        QStringLiteral("org.freedesktop.DBus"), QStringLiteral("GetNameOwner"));
    ownerQuery.setArguments({QString::fromLatin1(ResolvedService)});
    const auto ownerReply = hysteriaBoundedCall(bus, std::move(ownerQuery), timer, budget);
    const QString owner = ownerReply.type() == QDBusMessage::ReplyMessage &&
            ownerReply.signature() == QStringLiteral("s") && ownerReply.arguments().size() == 1
        ? ownerReply.arguments().constFirst().toString() : QString{};
    if (!owner.startsWith(QLatin1Char(':')) || owner.size() > 64) {
        std::fprintf(stderr, "Devour Hysteria resolved owner unavailable: type=%d\n",
            static_cast<int>(ownerReply.type()));
        return std::nullopt;
    }
    QDBusMessage reply;
    for (;;) {
        auto message = QDBusMessage::createMethodCall(
            owner, QString::fromLatin1(ResolvedManagerPath),
            QString::fromLatin1(ResolvedManagerInterface), QStringLiteral("GetLink"));
        message.setArguments({QVariant::fromValue(static_cast<qint32>(index))});
        reply = hysteriaBoundedCall(bus, std::move(message), timer, budget);
        // The engine creates its TUN moments before apply; resolved learns
        // the link from netlink asynchronously. Within the apply budget, wait
        // only for that exact "unknown link" answer, never for other errors.
        if (!waitForNewLink || reply.type() != QDBusMessage::ErrorMessage ||
            reply.errorName() != QStringLiteral("org.freedesktop.resolve1.NoSuchLink") ||
            timer.elapsed() + 100 >= budget) {
            break;
        }
        QThread::msleep(100);
    }
    if (reply.type() == QDBusMessage::ErrorMessage) {
        std::fprintf(stderr, "Devour Hysteria resolved GetLink refused: %s\n",
            qPrintable(reply.errorName().left(96)));
    }
    if (reply.type() != QDBusMessage::ReplyMessage || reply.signature() != QStringLiteral("o") ||
        reply.arguments().size() != 1 || !hysteriaReplyFromOwner(reply, owner)) {
        return std::nullopt;
    }
    const QDBusReply<QDBusObjectPath> decoded(reply);
    // systemd's sd_bus_path_encode() escapes a leading digit as "_3<digit>"
    // and keeps the remaining digits: link 3 is ".../link/_33", 10 "_310".
    const auto expectedPath = QStringLiteral("/org/freedesktop/resolve1/link/_3") + QString::number(index);
    if (index <= 0 || !decoded.isValid() || decoded.value().path() != expectedPath) {
        std::fprintf(stderr, "Devour Hysteria resolved link path mismatch: index=%d path=%s\n",
            index, decoded.isValid() ? qPrintable(decoded.value().path().left(64)) : "invalid");
        return std::nullopt;
    }
    return HysteriaResolvedLink{.owner = owner, .path = expectedPath};
}

[[nodiscard]] bool hysteriaSameInterface(
    const HysteriaInterfaceIdentity& expected, const bool requireUsable)
{
    const auto current = hysteriaInterface(requireUsable);
    return current && *current == expected;
}

[[nodiscard]] bool hysteriaManagerMutation(
    const QDBusConnection& bus, const HysteriaResolvedLink& link,
    const HysteriaInterfaceIdentity& interface, const bool requireUsable,
    const char* method, const QVariantList& arguments,
    const QElapsedTimer& timer, const qint64 budget)
{
    if (!hysteriaSameInterface(interface, requireUsable)) {
        return false;
    }
    auto message = QDBusMessage::createMethodCall(link.owner,
        QString::fromLatin1(ResolvedManagerPath), QString::fromLatin1(ResolvedManagerInterface),
        QString::fromLatin1(method));
    message.setArguments(arguments);
    const auto reply = hysteriaBoundedCall(bus, std::move(message), timer, budget);
    if (reply.type() == QDBusMessage::ErrorMessage) {
        // A D-Bus error name is a fixed identifier, never request data.
        std::fprintf(stderr, "Devour Hysteria resolved %s refused: %s\n",
            method, qPrintable(reply.errorName().left(96)));
    }
    return reply.type() == QDBusMessage::ReplyMessage && reply.signature().isEmpty() &&
        reply.arguments().isEmpty() && hysteriaReplyFromOwner(reply, link.owner) &&
        hysteriaSameInterface(interface, requireUsable) && timer.elapsed() < budget;
}

[[nodiscard]] bool hysteriaDnsMatches(const QVariant& value)
{
    if (value.metaType() != QMetaType::fromType<QDBusArgument>()) {
        return false;
    }
    const auto argument = qvariant_cast<QDBusArgument>(value);
    if (argument.currentType() != QDBusArgument::ArrayType ||
        argument.currentSignature() != QStringLiteral("a(iay)")) {
        return false;
    }
    argument.beginArray();
    for (const auto& expected : hysteriaServers()) {
        if (argument.atEnd() || argument.currentType() != QDBusArgument::StructureType ||
            argument.currentSignature() != QStringLiteral("(iay)")) {
            return false;
        }
        qint32 family = 0;
        QByteArray address;
        argument.beginStructure();
        argument >> family >> address;
        if (!argument.atEnd() || family != expected.family || address != expected.address) {
            return false;
        }
        argument.endStructure();
    }
    const bool complete = argument.atEnd();
    argument.endArray();
    return complete;
}

[[nodiscard]] bool hysteriaDomainsMatch(const QVariant& value)
{
    if (value.metaType() != QMetaType::fromType<QDBusArgument>()) {
        return false;
    }
    const auto argument = qvariant_cast<QDBusArgument>(value);
    if (argument.currentType() != QDBusArgument::ArrayType ||
        argument.currentSignature() != QStringLiteral("a(sb)")) {
        return false;
    }
    argument.beginArray();
    if (argument.atEnd() || argument.currentType() != QDBusArgument::StructureType ||
        argument.currentSignature() != QStringLiteral("(sb)")) {
        return false;
    }
    QString name;
    bool routingOnly = false;
    argument.beginStructure();
    argument >> name >> routingOnly;
    if (!argument.atEnd() || name != QStringLiteral(".") || !routingOnly) {
        return false;
    }
    argument.endStructure();
    const bool complete = argument.atEnd();
    argument.endArray();
    return complete;
}

[[nodiscard]] bool hysteriaObserveLink(
    const QDBusConnection& bus, const HysteriaResolvedLink& link,
    const HysteriaInterfaceIdentity& interface,
    const QElapsedTimer& timer, const qint64 budget)
{
    if (!hysteriaSameInterface(interface, true)) {
        return false;
    }
    auto message = QDBusMessage::createMethodCall(link.owner, link.path,
        QString::fromLatin1(PropertiesInterface), QStringLiteral("GetAll"));
    message.setArguments({QString::fromLatin1(ResolvedLinkInterface)});
    const auto reply = hysteriaBoundedCall(bus, std::move(message), timer, budget);
    if (reply.type() != QDBusMessage::ReplyMessage ||
        reply.signature() != QStringLiteral("a{sv}") || reply.arguments().size() != 1 ||
        !hysteriaReplyFromOwner(reply, link.owner)) {
        return false;
    }
    const QDBusReply<QVariantMap> decoded(reply);
    if (!decoded.isValid()) {
        return false;
    }
    const auto values = decoded.value();
    const auto defaultRoute = values.value(QStringLiteral("DefaultRoute"));
    return hysteriaDnsMatches(values.value(QStringLiteral("DNS"))) &&
        hysteriaDomainsMatch(values.value(QStringLiteral("Domains"))) &&
        defaultRoute.metaType() == QMetaType::fromType<bool>() && defaultRoute.toBool() &&
        hysteriaSameInterface(interface, true) && timer.elapsed() < budget;
}

class QtLinuxHysteria2DnsApi final : public ILinuxHysteria2DnsApi {
public:
    [[nodiscard]] bool apply(const LinuxUserspaceTunnelPlan& plan) override
    {
        try {
            if (!isValidLinuxHysteria2NetworkPlan(plan)) {
                return false;
            }
            QElapsedTimer timer;
            timer.start();
            registerResolvedMetaTypes();
            const auto interface = hysteriaInterface(true);
            const QtLinuxResolvedConnection access;
            // Fixed substep numbers only (stderr reaches the agent journal).
            const auto failed = [](const unsigned step) {
                std::fprintf(stderr, "Devour Hysteria DNS apply failed: substep=%u\n", step);
                return false;
            };
            if (!interface) return failed(1U);
            if (!access.connected()) return failed(2U);
            const auto& bus = access.connection();
            const auto link = hysteriaResolvedLink(
                bus, interface->index, timer, HysteriaApplyTimeoutMilliseconds, true);
            if (!link) return failed(3U);
            const auto index = static_cast<qint32>(interface->index);
            const qt_resolved_detail::Domains domains{{.name = QStringLiteral("."), .routingOnly = true}};
            if (!hysteriaManagerMutation(bus, *link, *interface, true, "SetLinkDNS",
                    {index, QVariant::fromValue(hysteriaServers())}, timer, HysteriaApplyTimeoutMilliseconds))
                return failed(4U);
            if (!hysteriaManagerMutation(bus, *link, *interface, true, "SetLinkDomains",
                    {index, QVariant::fromValue(domains)}, timer, HysteriaApplyTimeoutMilliseconds))
                return failed(5U);
            if (!hysteriaManagerMutation(bus, *link, *interface, true, "SetLinkDefaultRoute",
                    {index, true}, timer, HysteriaApplyTimeoutMilliseconds))
                return failed(6U);
            if (!hysteriaObserveLink(bus, *link, *interface, timer, HysteriaApplyTimeoutMilliseconds))
                return failed(7U);
            return true;
        } catch (...) {
            return false;
        }
    }

    [[nodiscard]] bool observe(const LinuxUserspaceTunnelPlan& plan) override
    {
        try {
            if (!isValidLinuxHysteria2NetworkPlan(plan)) {
                return false;
            }
            QElapsedTimer timer;
            timer.start();
            const auto interface = hysteriaInterface(true);
            const QtLinuxResolvedConnection access;
            if (!interface || !access.connected()) {
                return false;
            }
            const auto& bus = access.connection();
            const auto link = hysteriaResolvedLink(bus, interface->index, timer, HysteriaReadTimeoutMilliseconds);
            return link && hysteriaObserveLink(bus, *link, *interface, timer, HysteriaReadTimeoutMilliseconds);
        } catch (...) {
            return false;
        }
    }

    [[nodiscard]] bool remove(const LinuxUserspaceTunnelPlan& plan) override
    {
        try {
            if (!isValidLinuxHysteria2NetworkPlan(plan)) {
                return false;
            }
            QElapsedTimer timer;
            timer.start();
            const auto interface = hysteriaInterface(false);
            if (!interface) {
                // A down interface still needs cleanup; only a missing exact
                // interface is already clean. Never retarget a foreign link.
                return QNetworkInterface::interfaceIndexFromName(QStringLiteral("DevourHy2")) == 0;
            }
            const QtLinuxResolvedConnection access;
            if (!access.connected()) {
                return false;
            }
            const auto& bus = access.connection();
            const auto link = hysteriaResolvedLink(bus, interface->index, timer, HysteriaReadTimeoutMilliseconds);
            return link && hysteriaManagerMutation(bus, *link, *interface, false, "RevertLink",
                {static_cast<qint32>(interface->index)}, timer, HysteriaReadTimeoutMilliseconds);
        } catch (...) {
            return false;
        }
    }
};

} // namespace

std::shared_ptr<ILinuxDnsConfigurationApi>
makeQtLinuxResolvedDnsApi()
{
    return std::make_shared<QtLinuxResolvedDnsApi>();
}

std::shared_ptr<ILinuxHysteria2DnsApi> makeQtLinuxHysteria2DnsApi()
{
    return std::make_shared<QtLinuxHysteria2DnsApi>();
}

} // namespace devour::agent
