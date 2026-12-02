#include "agent/linux/QtLinuxResolvedDnsApi.h"
#include "agent/linux/QtLinuxResolvedConnection.h"
#include "agent/linux/LinuxTunnelInterfaceApi.h"
#include "agent/linux/LinuxRouteNetlinkApi.h"
#include "agent/linux/LinuxNetworkOwnershipFile.h"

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

struct DnsServerEx {
    std::int32_t family{};
    QByteArray address;
    std::uint16_t port{};
    QString serverName;

    bool operator==(const DnsServerEx&) const noexcept = default;
};

struct Domain {
    QString name;
    bool routingOnly{false};

    [[nodiscard]] bool operator==(const Domain&) const noexcept = default;
};

using DnsServers = QList<DnsServer>;
using Domains = QList<Domain>;
using DnsServersEx = QList<DnsServerEx>;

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

QDBusArgument& operator<<(QDBusArgument& argument, const DnsServerEx& server)
{
    argument.beginStructure();
    argument << server.family << server.address << server.port << server.serverName;
    argument.endStructure();
    return argument;
}

const QDBusArgument& operator>>(const QDBusArgument& argument, DnsServerEx& server)
{
    argument.beginStructure();
    argument >> server.family >> server.address >> server.port >> server.serverName;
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
Q_DECLARE_METATYPE(devour::agent::qt_resolved_detail::DnsServersEx)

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
        qDBusRegisterMetaType<qt_resolved_detail::DnsServerEx>();
        qDBusRegisterMetaType<qt_resolved_detail::DnsServersEx>();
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

[[nodiscard]] bool noOwnedTunnelDns(const std::string_view name)
{
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(2);
    const auto links = inspectLinuxTunnelLinks(deadline);
    if (!links) return false;
    const auto link = std::ranges::find(*links, name, &LinuxOwnedLink::name);
    // A staged link cannot have Devour DNS settings. Link retirement checks
    // for independent resolved settings before deleting the device itself.
    return link == links->end() || !link->owned() || !hasLinuxTunnelLinkReceipt(*link, deadline);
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

[[nodiscard]] bool callOwnedLink(QDBusInterface& resolved, const LinuxOwnedLink& link,
    const char* method, const QVariantList& arguments)
{
    return findLinuxOwnedTunnelLink(link.name) == std::optional(link) &&
        callManager(resolved, method, arguments);
}

[[nodiscard]] std::string dnsReceipt(const LinuxOwnedLink& link, const std::string& value)
{
    const auto prefix = linux_ownership_detail::receiptNameForLink("dns-applied", link.alias);
    return prefix.empty() ? std::string{} : prefix + '-' + value;
}

[[nodiscard]] std::string pendingDnsReceipt(const std::string& receipt)
{
    return receipt.empty() ? std::string{} : receipt + "-pending";
}

template <typename Server>
[[nodiscard]] std::string dnsServerReceiptValue(const Server& server)
{
    return std::to_string(server.family) + '-' + server.address.toHex().toStdString();
}

const qt_resolved_detail::Domain RootRoutingDomain{QStringLiteral("."), true};

[[nodiscard]] QDBusMessage getResolvedLinkProperties(const QString& destination, const QString& path)
{
    auto message = QDBusMessage::createMethodCall(destination, path,
        QString::fromLatin1(PropertiesInterface), QStringLiteral("GetAll"));
    message.setArguments({QString::fromLatin1(ResolvedLinkInterface)});
    message.setAutoStartService(false);
    message.setInteractiveAuthorizationAllowed(false);
    return message;
}

template <typename Values, typename Mutate, typename ReceiptValue>
[[nodiscard]] bool addResolvedValues(const LinuxOwnedLink& link, const char* property, const char* method, const Values& before,
    const Values& added, Mutate mutate, ReceiptValue receiptValue)
{
    auto combined = before;
    std::vector<std::string> receipts;
    for (const auto& value : added) {
        if (combined.contains(value)) continue;
        combined.push_back(value);
        receipts.push_back(dnsReceipt(link, receiptValue(value)));
    }
    if (receipts.empty()) return true;
    using namespace linux_ownership_detail;
    const auto prepare = [&] {
        return std::ranges::all_of(receipts, [&](const auto& receipt) {
            return recordIntent(pendingDnsReceipt(receipt), true);
        });
    };
    // A failed reply or promotion can follow a successful SetLink call.
    // Recovery consumes either receipt only after verifying withdrawal.
    return mutate(property, method, before, combined, prepare) && std::ranges::all_of(receipts, [&](const auto& receipt) {
        return finalizeReceipt(pendingDnsReceipt(receipt), receipt);
    });
}

template <typename Mutate>
[[nodiscard]] bool applyResolvedContribution(const LinuxOwnedLink& link, const QVariantMap& values,
    const qt_resolved_detail::DnsServers& servers, const qt_resolved_detail::Domains& domains, Mutate mutate)
{
    using namespace qt_resolved_detail;
    const auto dns = values.value(QStringLiteral("DNS"));
    const auto dnsEx = values.value(QStringLiteral("DNSEx"));
    const auto previousDomains = values.value(QStringLiteral("Domains"));
    if (!dns.isValid() || !previousDomains.isValid()) return false;
    const auto serverValue = [](const auto& server) { return dnsServerReceiptValue(server); };
    const auto applyServers = [&] {
        if (!dnsEx.isValid())
            return addResolvedValues(link, "DNS", "SetLinkDNS", qdbus_cast<DnsServers>(dns), servers, mutate, serverValue);
        DnsServersEx added;
        for (const auto& item : servers) added.push_back({item.family, item.address, 0U, {}});
        return addResolvedValues(link, "DNSEx", "SetLinkDNSEx", qdbus_cast<DnsServersEx>(dnsEx), added, mutate, serverValue);
    };
    // The routing-only root provides catch-all DNS routing for full tunnels.
    // SetLinkDefaultRoute would replace resolved's existing/manual or automatic policy.
    return applyServers() && addResolvedValues(link, "Domains", "SetLinkDomains", qdbus_cast<Domains>(previousDomains),
        domains, mutate, [](const auto&) { return "root"; });
}

template <typename Values>
[[nodiscard]] bool resolvedPropertyMatches(const QDBusReply<QVariantMap>& snapshot, const char* property,
    const Values& expected)
{
    if (!snapshot.isValid()) return false;
    const auto value = snapshot.value().value(QString::fromLatin1(property));
    return value.isValid() && qdbus_cast<Values>(value) == expected;
}

[[nodiscard]] bool resolvedContributionObserved(const QVariantMap& values,
    const qt_resolved_detail::DnsServers& servers, const qt_resolved_detail::Domains& domains)
{
    using namespace qt_resolved_detail;
    const auto dnsEx = values.value(QStringLiteral("DNSEx"));
    const auto dns = values.value(QStringLiteral("DNS"));
    const auto hasServers = [&] {
        if (dnsEx.isValid()) {
            const auto live = qdbus_cast<DnsServersEx>(dnsEx);
            return std::ranges::all_of(servers, [&](const auto& server) {
                return live.contains(DnsServerEx{server.family, server.address, 0U, {}});
            });
        }
        const auto live = qdbus_cast<DnsServers>(dns);
        return dns.isValid() && std::ranges::all_of(servers, [&](const auto& server) {
            return live.contains(server);
        });
    };
    const auto domainProperty = values.value(QStringLiteral("Domains"));
    const auto liveDomains = qdbus_cast<Domains>(domainProperty);
    return hasServers() && domainProperty.isValid() &&
        std::ranges::all_of(domains, [&](const auto& domain) { return liveDomains.contains(domain); });
}

class QtLinuxResolvedDnsApi final : public ILinuxDnsConfigurationApi {
public:
    [[nodiscard]] bool apply(
        const LinuxWireGuardNetworkPlan& plan) override
    {
        if (!isValidLinuxWireGuardNetworkPlan(plan)) {
            return false;
        }
        // Split plans have no DNS routing domains. A resolver installed
        // there with DefaultRoute=false would never be selected.
        if (!hasDefaultRoute(plan)) return true;
        registerResolvedMetaTypes();
        const auto link = findLinuxOwnedTunnelLink(plan.interfaceName);
        const QtLinuxResolvedConnection access;
        if (!link || !access.connected()) {
            return false;
        }
        const auto& bus = access.connection();
        auto resolved = manager(bus);
        if (!resolved->isValid()) {
            return false;
        }
        const LinuxRetirementLinkPolicy policy{link->index, {}, plan.dnsServers, hasDefaultRoute(plan)};
        const auto servers = expectedServers(plan);
        const auto domains = expectedDomains(plan);
        const std::int32_t signedIndex = static_cast<std::int32_t>(link->index);
        const QDBusReply<QDBusObjectPath> linkReply(
            resolved->call(QDBus::Block, QStringLiteral("GetLink"), signedIndex));
        if (!linkReply.isValid()) return false;
        const auto snapshot = [&] {
            return QDBusReply<QVariantMap>(bus.call(
                getResolvedLinkProperties(QString::fromLatin1(ResolvedService), linkReply.value().path()),
                QDBus::Block, ResolvedCallTimeoutMilliseconds));
        };
        const auto previous = snapshot();
        if (!previous.isValid() || !applyResolvedContribution(*link, previous.value(), servers, domains,
                [&](const char* property, const char* method, const auto& expected, const auto& desired, const auto& prepare) {
                    return resolvedPropertyMatches(snapshot(), property, expected) &&
                        findLinuxOwnedTunnelLink(link->name) == link && prepare() &&
                        callOwnedLink(*resolved, *link, method, {signedIndex, QVariant::fromValue(desired)});
                })) {
            (void)revertLinuxRestoreLinkDns(*link, &policy, std::chrono::steady_clock::now() + std::chrono::seconds(2));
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
        if (!hasDefaultRoute(plan)) return true;
        registerResolvedMetaTypes();
        const auto link = findLinuxOwnedTunnelLink(plan.interfaceName);
        const QtLinuxResolvedConnection access;
        if (!link || !access.connected()) {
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
                static_cast<std::int32_t>(link->index)));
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
        return findLinuxOwnedTunnelLink(plan.interfaceName) == link &&
            resolvedContributionObserved(reply.value(), expectedServers(plan), expectedDomains(plan));
    }

    [[nodiscard]] bool remove(
        const LinuxWireGuardNetworkPlan& plan) override
    {
        if (!isValidLinuxWireGuardNetworkPlan(plan)) {
            return false;
        }
        const auto link = findLinuxOwnedTunnelLink(plan.interfaceName);
        if (!link) return noOwnedTunnelDns(plan.interfaceName);
        const LinuxRetirementLinkPolicy policy{link->index, {}, plan.dnsServers, hasDefaultRoute(plan)};
        return revertLinuxRestoreLinkDns(*link, &policy, std::chrono::steady_clock::now() + std::chrono::seconds(2));
    }
};

constexpr int HysteriaPerCallTimeoutMilliseconds = 1000;
constexpr qint64 HysteriaApplyTimeoutMilliseconds = 6000;
constexpr qint64 HysteriaReadTimeoutMilliseconds = 2000;

struct HysteriaInterfaceIdentity {
    int index{0};
    QStringList addresses;
    LinuxOwnedLink link;

    [[nodiscard]] bool operator==(const HysteriaInterfaceIdentity&) const = default;
};

[[nodiscard]] std::optional<HysteriaInterfaceIdentity> hysteriaInterface(
    const bool requireUsable)
{
    const auto name = QStringLiteral("DevourHy2");
    const auto owned = findLinuxOwnedTunnelLink("DevourHy2");
    if (!owned) return std::nullopt;
    const auto interface = QNetworkInterface::interfaceFromName(name);
    const auto flags = interface.flags();
    if (!interface.isValid() || interface.index() != static_cast<int>(owned->index) || interface.name() != name ||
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
    HysteriaInterfaceIdentity result{.index = interface.index(), .addresses = {}, .link = *owned};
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
    return resolvedContributionObserved(decoded.value(), hysteriaServers(), {RootRoutingDomain}) &&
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
            const qt_resolved_detail::Domains domains{RootRoutingDomain};
            const auto snapshot = [&] {
                return QDBusReply<QVariantMap>(hysteriaBoundedCall(bus,
                    getResolvedLinkProperties(link->owner, link->path), timer, HysteriaApplyTimeoutMilliseconds));
            };
            const auto previous = snapshot();
            if (!previous.isValid() || !applyResolvedContribution(interface->link, previous.value(),
                    hysteriaServers(), domains,
                    [&](const char* property, const char* method, const auto& expected, const auto& desired, const auto& prepare) {
                        return resolvedPropertyMatches(snapshot(), property, expected) &&
                            hysteriaSameInterface(*interface, true) && prepare() &&
                            hysteriaManagerMutation(bus, *link, *interface, true, method,
                                {index, QVariant::fromValue(desired)}, timer, HysteriaApplyTimeoutMilliseconds);
                    })) return failed(4U);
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
            const auto link = findLinuxOwnedTunnelLink(plan.interfaceName);
            if (!link) return noOwnedTunnelDns(plan.interfaceName);
            const auto servers = linuxHysteria2DnsServers();
            const LinuxRetirementLinkPolicy policy{link->index, {}, {servers.begin(), servers.end()}, true};
            return revertLinuxRestoreLinkDns(*link, &policy,
                std::chrono::steady_clock::now() + std::chrono::seconds(2));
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

namespace {

template <typename Servers, typename Applied>
void subtractDevourDns(Servers& servers, qt_resolved_detail::Domains& domains, Applied applied)
{
    using Server = typename Servers::value_type;
    servers.removeIf([&](const auto& server) {
        if constexpr (std::is_same_v<Server, qt_resolved_detail::DnsServerEx>)
            if (server.port || !server.serverName.isEmpty()) return false;
        return applied(dnsServerReceiptValue(server));
    });
    if (applied("root")) domains.removeOne(RootRoutingDomain);
}

[[nodiscard]] bool hasIndependentResolvedModes(const QVariantMap& values)
{
    // Match the unmanaged link defaults exposed by resolved. DNSSEC and
    // DNSOverTLS can also report inherited policy, so retain a link if the
    // effective mode differs from the default and cannot be attributed.
    const std::pair<const char*, const char*> defaults[] = {
        {"DNSSEC", "no"}, {"DNSOverTLS", "no"}, {"LLMNR", "yes"}, {"MulticastDNS", "no"},
    };
    return std::ranges::any_of(defaults, [&](const auto& item) {
        const auto mode = values.value(QString::fromLatin1(item.first)).toString();
        return !mode.isEmpty() && mode != QString::fromLatin1(item.second) && mode != QStringLiteral("default");
    }) || !qdbus_cast<QStringList>(values.value(QStringLiteral("DNSSECNegativeTrustAnchors"))).isEmpty();
}

[[nodiscard]] std::optional<bool> hasRuntimeDnsSetting(const std::string& path, const QByteArray& key)
{
    using linux_ownership_detail::ReceiptDescriptor;
    const ReceiptDescriptor file(open(path.c_str(), O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK));
    if (file.get() < 0) return errno == ENOENT ? std::optional(false) : std::nullopt;
    struct stat info {};
    if (fstat(file.get(), &info) != 0 || !S_ISREG(info.st_mode) || (info.st_mode & 0022U) != 0U ||
        info.st_size < 0 || info.st_size > 64 * 1024) return std::nullopt;
    QByteArray contents(static_cast<qsizetype>(info.st_size), Qt::Uninitialized);
    if (pread(file.get(), contents.data(), static_cast<std::size_t>(contents.size()), 0) != info.st_size)
        return std::nullopt;
    return std::ranges::any_of(contents.split('\n'), [&](const auto& line) { return line.startsWith(key); });
}

[[nodiscard]] std::optional<bool> hasExplicitDnsDefaultRoute(const unsigned index)
{
    // Resolve1 exposes the effective boolean. A false value can also be an
    // independent setting. The per-link runtime records distinguish the two.
    const auto id = std::to_string(index);
    const auto resolved = hasRuntimeDnsSetting("/run/systemd/resolve/netif/" + id, "DEFAULT_ROUTE=");
    const auto networkd = hasRuntimeDnsSetting("/run/systemd/netif/links/" + id, "DNS_DEFAULT_ROUTE=");
    if (resolved.value_or(false) || networkd.value_or(false)) return true;
    return resolved && networkd ? std::optional(false) : std::nullopt;
}

[[nodiscard]] std::optional<bool> hasIndependentResolvedState(const QVariantMap& values, const unsigned index)
{
    using namespace qt_resolved_detail;
    const auto dns = values.value(QStringLiteral("DNS"));
    const auto dnsEx = values.value(QStringLiteral("DNSEx"));
    const auto domains = values.value(QStringLiteral("Domains"));
    const auto defaultRoute = values.value(QStringLiteral("DefaultRoute"));
    if (!dns.isValid() || !domains.isValid() || defaultRoute.metaType() != QMetaType::fromType<bool>())
        return std::nullopt;
    const bool servers = dnsEx.isValid() ? !qdbus_cast<DnsServersEx>(dnsEx).isEmpty()
                                        : !qdbus_cast<DnsServers>(dns).isEmpty();
    if (servers || !qdbus_cast<Domains>(domains).isEmpty() || defaultRoute.toBool() ||
        hasIndependentResolvedModes(values)) return true;
    return hasExplicitDnsDefaultRoute(index);
}

} // namespace

bool revertLinuxRestoreLinkDns(const LinuxOwnedLink& link, const LinuxRetirementLinkPolicy*,
    const std::chrono::steady_clock::time_point deadline, bool* retained)
{
    if (retained) *retained = false;
    if (!hasLinuxTunnelLinkReceipt(link, deadline)) return false;
    const auto observe = [&] { return inspectLinuxTunnelLinks(deadline); };
    const auto links = observe();
    if (!links) return false;
    if (std::ranges::find(*links, link) == links->end()) return true;
    const QtLinuxResolvedConnection access;
    if (!access.connected()) return false;
    const auto& bus = access.connection();
    const auto call = [&](QDBusMessage message) {
        const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(deadline - std::chrono::steady_clock::now());
        if (remaining.count() <= 0) return QDBusMessage::createError(QDBusError::Timeout, QString());
        message.setInteractiveAuthorizationAllowed(false);
        return bus.call(message, QDBus::Block, static_cast<int>(remaining.count()));
    };
    auto owner = QDBusMessage::createMethodCall(QStringLiteral("org.freedesktop.DBus"),
        QStringLiteral("/org/freedesktop/DBus"), QStringLiteral("org.freedesktop.DBus"), QStringLiteral("GetNameOwner"));
    owner.setArguments({QString::fromLatin1(ResolvedService)});
    const auto retainExplicitDefault = [&] {
        const auto configured = hasExplicitDnsDefaultRoute(link.index);
        if (!configured) return false;
        if (retained) *retained = *configured;
        return true;
    };
    const auto resolved = call(owner);
    if (resolved.errorName() == QStringLiteral("org.freedesktop.DBus.Error.NameHasNoOwner"))
        return retainExplicitDefault();
    const QDBusReply<QString> uniqueName(resolved);
    if (!uniqueName.isValid() || !uniqueName.value().startsWith(':')) return false;
    const auto managerCall = [&](const QString& method, const QVariantList& arguments) {
        auto message = QDBusMessage::createMethodCall(uniqueName.value(), QString::fromLatin1(ResolvedManagerPath),
            QString::fromLatin1(ResolvedManagerInterface), method);
        message.setArguments(arguments);
        return call(message);
    };
    const auto index = static_cast<std::int32_t>(link.index);
    const auto resolvedLink = managerCall(QStringLiteral("GetLink"), {index});
    if (resolvedLink.errorName() == QStringLiteral("org.freedesktop.resolve1.NoSuchLink"))
        return retainExplicitDefault();
    const QDBusReply<QDBusObjectPath> path(resolvedLink);
    if (!path.isValid()) return false;
    auto properties = QDBusMessage::createMethodCall(uniqueName.value(), path.value().path(),
        QString::fromLatin1(PropertiesInterface), QStringLiteral("GetAll"));
    properties.setArguments({QString::fromLatin1(ResolvedLinkInterface)});
    const QDBusReply<QVariantMap> reply(call(properties));
    if (!reply.isValid()) return false;
    registerResolvedMetaTypes();
    const auto values = reply.value();
    const auto dnsProperty = values.value(QStringLiteral("DNS"));
    const auto dnsExProperty = values.value(QStringLiteral("DNSEx"));
    const auto domainProperty = values.value(QStringLiteral("Domains"));
    if (!dnsProperty.isValid() || !domainProperty.isValid()) return false;
    const auto receiptPrefix = dnsReceipt(link, {});
    const auto receipts = link.owned() ? linux_ownership_detail::listReceipts(receiptPrefix)
                                     : std::optional(std::vector<std::string>{});
    if (!receipts) return false;
    const auto possiblyApplied = [&](const auto& value) {
        const auto receipt = dnsReceipt(link, value);
        return std::ranges::find(*receipts, receipt) != receipts->end() ||
            std::ranges::find(*receipts, pendingDnsReceipt(receipt)) != receipts->end();
    };
    const auto readDomains = [&](const QVariantMap& snapshot) {
        return qdbus_cast<qt_resolved_detail::Domains>(snapshot.value(QStringLiteral("Domains")));
    };
    auto domains = readDomains(values);
    const auto originalDomains = domains;
    const auto dns = qdbus_cast<qt_resolved_detail::DnsServers>(dnsProperty);
    const auto change = [&](const QString& method, const QVariant& value, auto unchanged) {
        const auto current = observe();
        if (!current) return false;
        if (std::ranges::find(*current, link) == current->end()) return true;
        const QDBusReply<QVariantMap> fresh(call(properties));
        if (!fresh.isValid() || !unchanged(fresh.value())) return false;
        const auto result = managerCall(method, {index, value});
        return result.type() == QDBusMessage::ReplyMessage ||
            result.errorName() == QStringLiteral("org.freedesktop.resolve1.NoSuchLink");
    };
    bool changed = false;
    const auto withdraw = [&](auto original, const QString& property, const QString& method) {
        using Servers = decltype(original);
        auto remaining = original;
        subtractDevourDns(remaining, domains, possiblyApplied);
        bool complete = true;
        if (original != remaining) {
            changed = true;
            complete &= change(method, QVariant::fromValue(remaining), [&](const QVariantMap& fresh) {
                return fresh.value(property).isValid() && qdbus_cast<Servers>(fresh.value(property)) == original;
            });
        }
        if (domains != originalDomains) {
            changed = true;
            complete &= change(QStringLiteral("SetLinkDomains"), QVariant::fromValue(domains),
                [&](const QVariantMap& fresh) {
                    return fresh.value(QStringLiteral("Domains")).isValid() && readDomains(fresh) == originalDomains;
                });
        }
        return complete;
    };
    const bool withdrawn = dnsExProperty.isValid()
        ? withdraw(qdbus_cast<qt_resolved_detail::DnsServersEx>(dnsExProperty),
            QStringLiteral("DNSEx"), QStringLiteral("SetLinkDNSEx"))
        : withdraw(dns, QStringLiteral("DNS"), QStringLiteral("SetLinkDNS"));
    if (!withdrawn) return false;

    auto after = values;
    if (changed) {
        const QDBusReply<QVariantMap> refreshed(call(properties));
        if (!refreshed.isValid()) return false;
        after = refreshed.value();
        const auto stillApplied = [&](auto servers) {
            const auto originalServers = servers;
            auto domainsAfter = readDomains(after);
            const auto originalDomainsAfter = domainsAfter;
            subtractDevourDns(servers, domainsAfter, possiblyApplied);
            return servers != originalServers || domainsAfter != originalDomainsAfter;
        };
        const auto dnsExAfter = after.value(QStringLiteral("DNSEx"));
        if (dnsExAfter.isValid() ? stillApplied(qdbus_cast<qt_resolved_detail::DnsServersEx>(dnsExAfter))
            : stillApplied(qdbus_cast<qt_resolved_detail::DnsServers>(after.value(QStringLiteral("DNS"))))) return false;
    }
    const auto independent = hasIndependentResolvedState(after, link.index);
    if (!independent) return false;
    if (retained) *retained = *independent;
    return std::ranges::all_of(*receipts, linux_ownership_detail::forgetReceipt);
}

} // namespace devour::agent
