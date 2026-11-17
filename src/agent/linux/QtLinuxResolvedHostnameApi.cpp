#include "agent/linux/QtLinuxResolvedHostnameApi.h"

#include <QByteArray>
#include <QDBusArgument>
#include <QDBusConnection>
#include <QDBusInterface>
#include <QDBusMessage>
#include <QDBusMetaType>
#include <QList>
#include <QString>
#include <QVariant>

#include <algorithm>
#include <cstdint>
#include <memory>
#include <optional>
#include <ranges>
#include <string_view>
#include <vector>

namespace devour::agent::qt_resolved_hostname_detail {

struct ResolvedAddress {
    std::int32_t interfaceIndex{0};
    std::int32_t family{0};
    QByteArray address;
};

using ResolvedAddresses = QList<ResolvedAddress>;

QDBusArgument& operator<<(
    QDBusArgument& argument, const ResolvedAddress& address)
{
    argument.beginStructure();
    argument << address.interfaceIndex << address.family << address.address;
    argument.endStructure();
    return argument;
}

const QDBusArgument& operator>>(
    const QDBusArgument& argument, ResolvedAddress& address)
{
    argument.beginStructure();
    argument >> address.interfaceIndex >> address.family >> address.address;
    argument.endStructure();
    return argument;
}

} // namespace devour::agent::qt_resolved_hostname_detail

Q_DECLARE_METATYPE(
    devour::agent::qt_resolved_hostname_detail::ResolvedAddress)
Q_DECLARE_METATYPE(
    devour::agent::qt_resolved_hostname_detail::ResolvedAddresses)

namespace devour::agent {
namespace {

constexpr auto ResolvedService = "org.freedesktop.resolve1";
constexpr auto ResolvedManagerPath = "/org/freedesktop/resolve1";
constexpr auto ResolvedManagerInterface =
    "org.freedesktop.resolve1.Manager";
constexpr int ResolvedCallTimeoutMilliseconds = 5000;
constexpr std::int32_t LinuxAddressFamilyUnspecified = 0;
constexpr std::int32_t LinuxAddressFamilyIpv4 = 2;
constexpr std::int32_t LinuxAddressFamilyIpv6 = 10;
constexpr std::int32_t AnyInterfaceIndex = 0;
constexpr quint64 DefaultResolveFlags = 0U;

void registerResolvedHostnameMetaTypes()
{
    static const bool registered = [] {
        qDBusRegisterMetaType<
            qt_resolved_hostname_detail::ResolvedAddress>();
        qDBusRegisterMetaType<
            qt_resolved_hostname_detail::ResolvedAddresses>();
        return true;
    }();
    static_cast<void>(registered);
}

[[nodiscard]] std::optional<WireGuardIpAddress> toAddress(
    const qt_resolved_hostname_detail::ResolvedAddress& resolved) noexcept
{
    const qsizetype expectedLength =
        resolved.family == LinuxAddressFamilyIpv4 ? 4 : 16;
    if ((resolved.family != LinuxAddressFamilyIpv4 &&
         resolved.family != LinuxAddressFamilyIpv6) ||
        resolved.address.size() != expectedLength) {
        return std::nullopt;
    }
    WireGuardIpAddress result{
        .family = resolved.family == LinuxAddressFamilyIpv4
            ? WireGuardAddressFamily::Ipv4
            : WireGuardAddressFamily::Ipv6,
    };
    std::ranges::transform(
        resolved.address, result.bytes.begin(), [](const char byte) {
            return static_cast<std::uint8_t>(
                static_cast<unsigned char>(byte));
        });
    return isValidWireGuardEndpointAddress(result)
        ? std::optional(result)
        : std::nullopt;
}

class QtLinuxResolvedHostnameApi final :
    public ILinuxXrayHostnameResolutionApi {
public:
    std::optional<std::vector<WireGuardIpAddress>> resolveFresh(
        const std::string_view hostname) noexcept override
    {
        try {
            if (!isCanonicalWireGuardEndpointHostname(hostname)) {
                return std::nullopt;
            }
            registerResolvedHostnameMetaTypes();
            const QDBusConnection bus = QDBusConnection::systemBus();
            if (!bus.isConnected()) {
                return std::nullopt;
            }
            QDBusInterface resolved(
                QString::fromLatin1(ResolvedService),
                QString::fromLatin1(ResolvedManagerPath),
                QString::fromLatin1(ResolvedManagerInterface), bus);
            resolved.setInteractiveAuthorizationAllowed(false);
            resolved.setTimeout(ResolvedCallTimeoutMilliseconds);
            if (!resolved.isValid()) {
                return std::nullopt;
            }
            const QVariantList arguments{
                AnyInterfaceIndex,
                QString::fromUtf8(hostname.data(),
                                  static_cast<qsizetype>(hostname.size())),
                LinuxAddressFamilyUnspecified,
                DefaultResolveFlags,
            };
            const QDBusMessage reply = resolved.callWithArgumentList(
                QDBus::Block, QStringLiteral("ResolveHostname"), arguments);
            if (reply.type() != QDBusMessage::ReplyMessage ||
                reply.arguments().size() != 3) {
                return std::nullopt;
            }
            const auto resolvedAddresses =
                qdbus_cast<qt_resolved_hostname_detail::ResolvedAddresses>(
                    reply.arguments().front());
            if (resolvedAddresses.empty() ||
                resolvedAddresses.size() >
                    static_cast<qsizetype>(
                        MaximumLinuxXrayEndpointAddresses)) {
                return std::nullopt;
            }
            std::vector<WireGuardIpAddress> result;
            result.reserve(static_cast<std::size_t>(resolvedAddresses.size()));
            for (const auto& resolvedAddress : resolvedAddresses) {
                const auto address = toAddress(resolvedAddress);
                if (!address.has_value() ||
                    std::ranges::find(result, *address) != result.end()) {
                    return std::nullopt;
                }
                result.push_back(*address);
            }
            return result;
        } catch (...) {
            return std::nullopt;
        }
    }
};

} // namespace

std::shared_ptr<ILinuxXrayHostnameResolutionApi>
makeQtLinuxResolvedHostnameApi()
{
    return std::make_shared<QtLinuxResolvedHostnameApi>();
}

} // namespace devour::agent
