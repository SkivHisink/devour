#include "agent/linux/QtLinuxTunnelRouteApi.h"
#include "agent/linux/QtLinuxResolvedConnection.h"

#include <QAbstractSocket>
#include <QByteArray>
#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusMessage>
#include <QDBusObjectPath>
#include <QDBusReply>
#include <QElapsedTimer>
#include <QHostAddress>
#include <QNetworkAddressEntry>
#include <QNetworkInterface>
#include <QString>
#include <QVariant>
#include <QVariantMap>

#include <algorithm>
#include <atomic>
#include <cstdint>
#include <cstdio>
#include <limits>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::size_t MaximumRouteAddresses = 8U;
constexpr qsizetype MaximumInterfaceAddresses = 32;
constexpr int PerCallTimeoutMilliseconds = 1000;
constexpr qint64 TotalTimeoutMilliseconds = 2000;
constexpr qint32 LinuxAddressFamilyIpv4 = 2;
constexpr qint32 LinuxAddressFamilyIpv6 = 10;

[[nodiscard]] bool validInterfaceName(const std::string_view name) noexcept
{
    return !name.empty() && name.size() <= 15U &&
        std::ranges::all_of(name, [](const char value) {
            return (value >= 'a' && value <= 'z') ||
                (value >= 'A' && value <= 'Z') ||
                (value >= '0' && value <= '9') ||
                value == '_' || value == '-' || value == '.';
        });
}

[[nodiscard]] bool usableInterface(const QNetworkInterface& interface)
{
    const auto flags = interface.flags();
    return interface.isValid() && interface.index() > 0 &&
        flags.testFlag(QNetworkInterface::IsUp) &&
        flags.testFlag(QNetworkInterface::IsRunning) &&
        !flags.testFlag(QNetworkInterface::IsLoopBack) &&
        validInterfaceName(interface.name().toStdString());
}

[[nodiscard]] bool usableAddress(const QHostAddress& address)
{
    if (address.isNull() || address.isLoopback() || address.isMulticast() ||
        address.isBroadcast() || address.isLinkLocal() || !address.scopeId().isEmpty()) {
        return false;
    }
    if (address.protocol() == QAbstractSocket::IPv4Protocol) {
        bool valid = false;
        const auto numeric = address.toIPv4Address(&valid);
        const auto first = numeric >> 24U;
        return valid && first > 0U && first < 224U;
    }
    if (address.protocol() != QAbstractSocket::IPv6Protocol) {
        return false;
    }
    const auto bytes = address.toIPv6Address();
    bool firstTenZero = true;
    for (int index = 0; index < 10; ++index) {
        firstTenZero = firstTenZero && bytes[index] == 0U;
    }
    // Exclude unspecified, IPv4-compatible and mapped forms: they would
    // change address-family interpretation at the eventual socket bind.
    return !(firstTenZero &&
        ((bytes[10] == 0U && bytes[11] == 0U) ||
         (bytes[10] == 0xffU && bytes[11] == 0xffU)));
}

struct InterfaceSnapshot {
    QString name;
    std::vector<std::string> sourceAddresses;
    std::vector<std::string> addressIdentity;

    [[nodiscard]] bool operator==(const InterfaceSnapshot&) const = default;
};

[[nodiscard]] std::optional<InterfaceSnapshot> snapshotInterface(
    const int index, unsigned int* reason = nullptr)
{
    const auto fail = [reason](const unsigned int value) -> std::optional<InterfaceSnapshot> {
        if (reason) *reason = value;
        return std::nullopt;
    };
    const auto interface = QNetworkInterface::interfaceFromIndex(index);
    if (!interface.isValid() || interface.index() != index ||
        QNetworkInterface::interfaceIndexFromName(interface.name()) != index) {
        return fail(1U);
    }
    if (!usableInterface(interface)) {
        return fail(2U);
    }
    const auto entries = interface.addressEntries();
    if (entries.isEmpty() || entries.size() > MaximumInterfaceAddresses) {
        return fail(3U);
    }
    InterfaceSnapshot result{.name = interface.name(), .sourceAddresses = {}, .addressIdentity = {}};
    for (const auto& entry : entries) {
        const auto address = entry.ip();
        // Include every address in the race check, even a link-local address
        // that cannot be exported as a source for control-plane transport.
        result.addressIdentity.push_back((address.toString() + QStringLiteral("/") +
            entry.netmask().toString() + QStringLiteral("/") +
            entry.broadcast().toString()).toStdString());
        if (!usableAddress(address) || address == entry.broadcast()) {
            continue;
        }
        const auto encoded = address.toString().toLower().toStdString();
        if (result.sourceAddresses.size() >= MaximumRouteAddresses ||
            std::ranges::find(result.sourceAddresses, encoded) != result.sourceAddresses.end()) {
            return fail(4U);
        }
        result.sourceAddresses.push_back(encoded);
    }
    if (result.sourceAddresses.empty()) {
        return fail(5U);
    }
    std::ranges::sort(result.sourceAddresses);
    std::ranges::sort(result.addressIdentity);
    return result;
}

[[nodiscard]] std::optional<QHostAddress> decodeDnsAddress(
    const qint32 family, const QByteArray& bytes)
{
    if (family == LinuxAddressFamilyIpv4 && bytes.size() == 4) {
        quint32 value = 0U;
        for (const char byte : bytes) {
            value = (value << 8U) | static_cast<quint32>(static_cast<unsigned char>(byte));
        }
        return QHostAddress(value);
    }
    if (family == LinuxAddressFamilyIpv6 && bytes.size() == 16) {
        return QHostAddress(reinterpret_cast<const quint8*>(bytes.constData()));
    }
    return std::nullopt;
}

[[nodiscard]] std::optional<std::vector<std::string>> decodeLinkDns(
    const QVariant& value)
{
    if (value.metaType() != QMetaType::fromType<QDBusArgument>()) {
        return std::nullopt;
    }
    const auto argument = qvariant_cast<QDBusArgument>(value);
    if (argument.currentType() != QDBusArgument::ArrayType ||
        argument.currentSignature() != QStringLiteral("a(iay)")) {
        return std::nullopt;
    }
    std::vector<std::string> result;
    argument.beginArray();
    while (!argument.atEnd()) {
        if (result.size() >= MaximumRouteAddresses ||
            argument.currentType() != QDBusArgument::StructureType ||
            argument.currentSignature() != QStringLiteral("(iay)")) {
            return std::nullopt;
        }
        qint32 family = 0;
        QByteArray bytes;
        argument.beginStructure();
        argument >> family >> bytes;
        if (!argument.atEnd()) {
            return std::nullopt;
        }
        argument.endStructure();
        const auto address = decodeDnsAddress(family, bytes);
        if (!address || !usableAddress(*address)) {
            return std::nullopt;
        }
        const auto encoded = address->toString().toLower().toStdString();
        if (std::ranges::find(result, encoded) != result.end()) {
            return std::nullopt;
        }
        result.push_back(encoded);
    }
    argument.endArray();
    if (result.empty()) {
        return std::nullopt;
    }
    std::ranges::sort(result);
    return result;
}

// Fixed substep numbers only, printed when the failing substep changes.
std::atomic<unsigned int> lastObserveFailure{0U};

[[nodiscard]] std::optional<LinuxTunnelRouteSnapshot> observeFailed(const unsigned int substep)
{
    if (lastObserveFailure.exchange(substep) != substep) {
        std::fprintf(stderr, "Devour Linux tunnel route observe failed: substep=%u\n", substep);
    }
    return std::nullopt;
}

[[nodiscard]] QDBusMessage boundedCall(
    const QDBusConnection& bus, QDBusMessage message, const QElapsedTimer& timer)
{
    const auto remaining = TotalTimeoutMilliseconds - timer.elapsed();
    if (remaining <= 0) {
        return {};
    }
    message.setAutoStartService(false);
    message.setInteractiveAuthorizationAllowed(false);
    return bus.call(message, QDBus::Block, static_cast<int>(
        std::min<qint64>(remaining, PerCallTimeoutMilliseconds)));
}

class QtLinuxTunnelRouteApi final : public ILinuxTunnelRouteApi {
public:
    [[nodiscard]] std::optional<std::uint64_t> interfaceIndex(
        const std::string_view name) const noexcept override
    {
        try {
            if (!validInterfaceName(name)) {
                return std::nullopt;
            }
            const auto expected = QString::fromLatin1(name.data(), static_cast<qsizetype>(name.size()));
            const auto interface = QNetworkInterface::interfaceFromName(expected);
            if (!usableInterface(interface) || interface.name() != expected ||
                QNetworkInterface::interfaceNameFromIndex(interface.index()) != expected) {
                return std::nullopt;
            }
            return static_cast<std::uint64_t>(interface.index());
        } catch (...) {
            return std::nullopt;
        }
    }

    [[nodiscard]] std::optional<LinuxTunnelRouteSnapshot> observe(
        const std::uint64_t interfaceId) noexcept override
    {
        try {
            if (interfaceId == 0U ||
                interfaceId > static_cast<std::uint64_t>((std::numeric_limits<int>::max)())) {
                return std::nullopt;
            }
            QElapsedTimer timer;
            timer.start();
            const int index = static_cast<int>(interfaceId);
            unsigned int snapshotReason = 0U;
            const auto before = snapshotInterface(index, &snapshotReason);
            if (!before) {
                // 11..15: which interface check refused (see snapshotInterface).
                return observeFailed(10U + snapshotReason);
            }
            const QtLinuxResolvedConnection access;
            if (!access.connected()) {
                return observeFailed(2U);
            }
            const auto& bus = access.connection();
            // Raw messages avoid the implicit introspection calls and default
            // timeouts of QDBusInterface construction. Both reads go to one
            // resolved instance, addressed by its current unique bus name:
            // a daemon restart cannot mix two owners' snapshots. (Qt does not
            // report a unique sender for a reply to the well-known name.)
            auto getOwner = QDBusMessage::createMethodCall(
                QStringLiteral("org.freedesktop.DBus"), QStringLiteral("/org/freedesktop/DBus"),
                QStringLiteral("org.freedesktop.DBus"), QStringLiteral("GetNameOwner"));
            getOwner.setArguments({QStringLiteral("org.freedesktop.resolve1")});
            const auto ownerMessage = boundedCall(bus, std::move(getOwner), timer);
            const QString owner = ownerMessage.type() == QDBusMessage::ReplyMessage &&
                    ownerMessage.signature() == QStringLiteral("s") && ownerMessage.arguments().size() == 1
                ? ownerMessage.arguments().constFirst().toString() : QString{};
            if (!owner.startsWith(QLatin1Char(':')) || owner.size() > 64) {
                return observeFailed(3U);
            }
            const auto fromOwner = [&owner](const QDBusMessage& reply) {
                return reply.service().isEmpty() || reply.service() == owner;
            };
            auto getLink = QDBusMessage::createMethodCall(
                owner, QStringLiteral("/org/freedesktop/resolve1"),
                QStringLiteral("org.freedesktop.resolve1.Manager"), QStringLiteral("GetLink"));
            getLink.setArguments({QVariant::fromValue(static_cast<qint32>(index))});
            const auto linkMessage = boundedCall(bus, std::move(getLink), timer);
            if (linkMessage.type() != QDBusMessage::ReplyMessage ||
                linkMessage.signature() != QStringLiteral("o") ||
                linkMessage.arguments().size() != 1 || !fromOwner(linkMessage)) {
                return observeFailed(4U);
            }
            const QDBusReply<QDBusObjectPath> linkReply(linkMessage);
            // sd_bus_path_encode() escapes the leading digit: link 3 is "_33".
            const auto expectedPath = QStringLiteral("/org/freedesktop/resolve1/link/_3") +
                QString::number(index);
            if (!linkReply.isValid() || linkReply.value().path() != expectedPath) {
                return observeFailed(5U);
            }
            auto getProperties = QDBusMessage::createMethodCall(owner, expectedPath,
                QStringLiteral("org.freedesktop.DBus.Properties"), QStringLiteral("GetAll"));
            getProperties.setArguments({QStringLiteral("org.freedesktop.resolve1.Link")});
            const auto propertiesMessage = boundedCall(bus, std::move(getProperties), timer);
            if (propertiesMessage.type() != QDBusMessage::ReplyMessage ||
                propertiesMessage.signature() != QStringLiteral("a{sv}") ||
                propertiesMessage.arguments().size() != 1 ||
                !fromOwner(propertiesMessage)) {
                return observeFailed(6U);
            }
            const QDBusReply<QVariantMap> propertiesReply(propertiesMessage);
            if (!propertiesReply.isValid()) {
                return observeFailed(7U);
            }
            const auto values = propertiesReply.value();
            const auto found = values.constFind(QStringLiteral("DNS"));
            if (found == values.cend()) {
                return observeFailed(8U);
            }
            const auto dns = decodeLinkDns(*found);
            if (!dns) {
                return observeFailed(9U);
            }
            const auto after = snapshotInterface(index);
            if (!after || *before != *after ||
                timer.elapsed() >= TotalTimeoutMilliseconds) {
                return observeFailed(10U);
            }
            lastObserveFailure.store(0U);
            return LinuxTunnelRouteSnapshot{
                .interfaceId = interfaceId,
                .sourceAddresses = after->sourceAddresses,
                .dnsServers = *dns,
            };
        } catch (...) {
            return std::nullopt;
        }
    }
};

} // namespace

std::shared_ptr<ILinuxTunnelRouteApi> makeQtLinuxTunnelRouteApi()
{
    return std::make_shared<QtLinuxTunnelRouteApi>();
}

} // namespace devour::agent
