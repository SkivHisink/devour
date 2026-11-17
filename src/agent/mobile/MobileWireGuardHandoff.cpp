#include "agent/mobile/MobileWireGuardHandoff.h"

#include <algorithm>
#include <array>
#include <limits>
#include <ranges>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::agent::mobile {
namespace {

constexpr std::string_view Magic{"RBMH0001"};
constexpr std::uint8_t PresharedKeyFlag = 1U << 0U;
constexpr std::uint8_t KnownFlags = PresharedKeyFlag;

constexpr std::size_t TotalSizeOffset = 8U;
constexpr std::size_t ConfigurationVersionOffset = 10U;
constexpr std::size_t FlagsOffset = 11U;
constexpr std::size_t ListenPortOffset = 12U;
constexpr std::size_t MtuOffset = 14U;
constexpr std::size_t EndpointPortOffset = 16U;
constexpr std::size_t KeepaliveOffset = 18U;
constexpr std::size_t InterfaceAddressCountOffset = 20U;
constexpr std::size_t DnsServerCountOffset = 21U;
constexpr std::size_t AllowedNetworkCountOffset = 22U;
constexpr std::size_t EndpointFamilyOffset = 23U;
constexpr std::size_t ReservedOffset = 24U;
constexpr std::size_t PrivateKeyOffset = 26U;
constexpr std::size_t PublicKeyOffset = 58U;
constexpr std::size_t PresharedKeyOffset = 90U;
constexpr std::size_t EndpointAddressOffset = 122U;
static_assert(
    EndpointAddressOffset + 16U == MobileWireGuardHandoffHeaderSize);
static_assert(MaximumMobileWireGuardHandoffBytes <=
              (std::numeric_limits<std::uint16_t>::max)());

[[nodiscard]] bool knownConfigurationVersion(
    const std::uint32_t version) noexcept
{
    return version == WireGuardConfigurationVersionV1 ||
        version == WireGuardConfigurationVersionV2;
}

[[nodiscard]] bool knownFamily(
    const WireGuardAddressFamily family) noexcept
{
    return family == WireGuardAddressFamily::Ipv4 ||
        family == WireGuardAddressFamily::Ipv6;
}

[[nodiscard]] std::size_t addressBytes(
    const WireGuardAddressFamily family) noexcept
{
    return family == WireGuardAddressFamily::Ipv4 ? 4U : 16U;
}

[[nodiscard]] std::uint8_t maximumPrefix(
    const WireGuardAddressFamily family) noexcept
{
    return family == WireGuardAddressFamily::Ipv4 ? 32U : 128U;
}

[[nodiscard]] bool allZero(
    const std::span<const std::uint8_t> bytes) noexcept
{
    return std::ranges::all_of(
        bytes, [](const std::uint8_t byte) { return byte == 0U; });
}

class WipeVectorOnExit final {
public:
    explicit WipeVectorOnExit(
        std::vector<std::uint8_t>& bytes) noexcept
        : bytes_(bytes)
    {
    }

    WipeVectorOnExit(const WipeVectorOnExit&) = delete;
    WipeVectorOnExit& operator=(const WipeVectorOnExit&) = delete;

    ~WipeVectorOnExit()
    {
        profile::secureWipe(bytes_);
    }

private:
    std::vector<std::uint8_t>& bytes_;
};

[[nodiscard]] bool canonicalAddressStorage(
    const WireGuardIpAddress& address) noexcept
{
    return knownFamily(address.family) &&
        (address.family == WireGuardAddressFamily::Ipv6 ||
         allZero(std::span(address.bytes).subspan(4U)));
}

[[nodiscard]] bool canonicalNetwork(
    const WireGuardIpPrefix& prefix) noexcept
{
    if (!canonicalAddressStorage(prefix.address) ||
        prefix.prefixLength > maximumPrefix(prefix.address.family)) {
        return false;
    }
    const std::size_t count = addressBytes(prefix.address.family);
    const std::size_t fullBytes = prefix.prefixLength / 8U;
    const std::uint8_t remainingBits = prefix.prefixLength % 8U;
    if (remainingBits != 0U) {
        const auto hostMask = static_cast<std::uint8_t>(
            (1U << (8U - remainingBits)) - 1U);
        if ((prefix.address.bytes[fullBytes] & hostMask) != 0U) {
            return false;
        }
    }
    const std::size_t firstHostByte =
        fullBytes + (remainingBits == 0U ? 0U : 1U);
    return allZero(std::span(prefix.address.bytes)
                       .subspan(firstHostByte, count - firstHostByte));
}

template <typename T>
[[nodiscard]] bool uniqueValues(const std::vector<T>& values) noexcept
{
    for (std::size_t left = 0U; left < values.size(); ++left) {
        for (std::size_t right = left + 1U; right < values.size(); ++right) {
            if (values[left] == values[right]) {
                return false;
            }
        }
    }
    return true;
}

[[nodiscard]] bool validAllowedNetwork(
    const WireGuardIpPrefix& prefix) noexcept
{
    if (!canonicalNetwork(prefix)) {
        return false;
    }
    if (prefix.prefixLength == 0U) {
        return true;
    }
    if (prefix.address.family == WireGuardAddressFamily::Ipv4) {
        return prefix.address.bytes[0] != 127U &&
            prefix.address.bytes[0] < 224U;
    }
    return prefix.address.bytes[0] != 0xffU;
}

[[nodiscard]] bool validConfiguration(
    const WireGuardConfiguration& configuration) noexcept
{
    try {
        const auto& interface = configuration.interfaceConfiguration;
        const auto& peer = configuration.peer;
        if (!knownConfigurationVersion(configuration.version) ||
            interface.privateKey.size() != WireGuardKeyBytes ||
            allZero(interface.privateKey.bytes()) || interface.mtu < 1280U ||
            interface.mtu > 9000U || interface.addresses.empty() ||
            interface.addresses.size() > MaximumWireGuardInterfaceAddresses ||
            interface.dnsServers.empty() ||
            interface.dnsServers.size() > MaximumWireGuardDnsServers ||
            (peer.presharedKey.has_value() &&
             (peer.presharedKey->size() != WireGuardKeyBytes ||
              allZero(peer.presharedKey->bytes()))) ||
            allZero(peer.publicKey) || peer.endpoint.port == 0U ||
            !canonicalAddressStorage(peer.endpoint.address) ||
            !isValidWireGuardEndpointAddress(peer.endpoint.address) ||
            peer.allowedNetworks.empty() ||
            peer.allowedNetworks.size() > MaximumMobileWireGuardAllowedNetworks ||
            !wireGuardConfigurationHasDefaultRoute(
                configuration, WireGuardAddressFamily::Ipv4) ||
            !wireGuardConfigurationHasDefaultRoute(
                configuration, WireGuardAddressFamily::Ipv6)) {
            return false;
        }
        if (!uniqueValues(interface.addresses) ||
            !uniqueValues(interface.dnsServers) ||
            !uniqueValues(peer.allowedNetworks)) {
            return false;
        }
        for (const auto& prefix : interface.addresses) {
            if (!canonicalAddressStorage(prefix.address) ||
                prefix.prefixLength > maximumPrefix(prefix.address.family) ||
                !isValidWireGuardUnicastAddress(prefix.address)) {
                return false;
            }
        }
        for (const auto& server : interface.dnsServers) {
            if (!canonicalAddressStorage(server) ||
                !isValidWireGuardUnicastAddress(server)) {
                return false;
            }
        }
        return std::ranges::all_of(
            peer.allowedNetworks, validAllowedNetwork);
    } catch (...) {
        return false;
    }
}

void appendU16(
    std::vector<std::uint8_t>& output, const std::uint16_t value)
{
    output.push_back(static_cast<std::uint8_t>(value & 0xffU));
    output.push_back(static_cast<std::uint8_t>((value >> 8U) & 0xffU));
}

void appendAddress(
    std::vector<std::uint8_t>& output,
    const WireGuardIpAddress& address)
{
    output.push_back(static_cast<std::uint8_t>(address.family));
    output.insert(output.end(), address.bytes.begin(), address.bytes.end());
}

void appendPrefix(
    std::vector<std::uint8_t>& output,
    const WireGuardIpPrefix& prefix)
{
    output.push_back(static_cast<std::uint8_t>(prefix.address.family));
    output.push_back(prefix.prefixLength);
    output.insert(
        output.end(), prefix.address.bytes.begin(), prefix.address.bytes.end());
}

[[nodiscard]] std::uint16_t readU16(
    const std::span<const std::uint8_t> bytes,
    const std::size_t offset) noexcept
{
    return static_cast<std::uint16_t>(bytes[offset]) |
        static_cast<std::uint16_t>(
               static_cast<std::uint16_t>(bytes[offset + 1U]) << 8U);
}

[[nodiscard]] bool readAddress(
    const std::span<const std::uint8_t> payload,
    std::size_t& offset,
    WireGuardIpAddress& address) noexcept
{
    if (payload.size() - offset < MobileWireGuardAddressSize) {
        return false;
    }
    address.family = static_cast<WireGuardAddressFamily>(payload[offset]);
    ++offset;
    std::ranges::copy(
        payload.subspan(offset, address.bytes.size()), address.bytes.begin());
    offset += address.bytes.size();
    return canonicalAddressStorage(address);
}

[[nodiscard]] bool readPrefix(
    const std::span<const std::uint8_t> payload,
    std::size_t& offset,
    WireGuardIpPrefix& prefix) noexcept
{
    if (payload.size() - offset < MobileWireGuardPrefixSize) {
        return false;
    }
    prefix.address.family =
        static_cast<WireGuardAddressFamily>(payload[offset]);
    prefix.prefixLength = payload[offset + 1U];
    offset += 2U;
    std::ranges::copy(
        payload.subspan(offset, prefix.address.bytes.size()),
        prefix.address.bytes.begin());
    offset += prefix.address.bytes.size();
    return canonicalAddressStorage(prefix.address) &&
        prefix.prefixLength <= maximumPrefix(prefix.address.family);
}

} // namespace

MobileWireGuardHandoffEncoding encodeMobileWireGuardHandoff(
    const WireGuardConfiguration& configuration) noexcept
{
    try {
        if (configuration.peer.endpointHostname.has_value()) {
            return {.error =
                        MobileWireGuardHandoffError::UnresolvedEndpoint};
        }
        if (!validConfiguration(configuration)) {
            return {.error =
                        MobileWireGuardHandoffError::InvalidConfiguration};
        }

        const auto& interface = configuration.interfaceConfiguration;
        const auto& peer = configuration.peer;
        const std::size_t totalSize = MobileWireGuardHandoffHeaderSize +
            interface.addresses.size() * MobileWireGuardPrefixSize +
            interface.dnsServers.size() * MobileWireGuardAddressSize +
            peer.allowedNetworks.size() * MobileWireGuardPrefixSize;
        if (totalSize > MaximumMobileWireGuardHandoffBytes) {
            return {.error = MobileWireGuardHandoffError::TooLarge};
        }

        std::vector<std::uint8_t> payload;
        const WipeVectorOnExit wipePayload(payload);
        payload.reserve(totalSize);
        payload.insert(payload.end(), Magic.begin(), Magic.end());
        appendU16(payload, static_cast<std::uint16_t>(totalSize));
        payload.push_back(static_cast<std::uint8_t>(configuration.version));
        payload.push_back(
            peer.presharedKey.has_value() ? PresharedKeyFlag : 0U);
        appendU16(payload, interface.listenPort);
        appendU16(payload, interface.mtu);
        appendU16(payload, peer.endpoint.port);
        appendU16(payload, peer.persistentKeepaliveSeconds);
        payload.push_back(static_cast<std::uint8_t>(
            interface.addresses.size()));
        payload.push_back(static_cast<std::uint8_t>(
            interface.dnsServers.size()));
        payload.push_back(static_cast<std::uint8_t>(
            peer.allowedNetworks.size()));
        payload.push_back(static_cast<std::uint8_t>(
            peer.endpoint.address.family));
        appendU16(payload, 0U);
        payload.insert(
            payload.end(),
            interface.privateKey.bytes().begin(),
            interface.privateKey.bytes().end());
        payload.insert(
            payload.end(), peer.publicKey.begin(), peer.publicKey.end());
        if (peer.presharedKey.has_value()) {
            payload.insert(
                payload.end(),
                peer.presharedKey->bytes().begin(),
                peer.presharedKey->bytes().end());
        } else {
            payload.insert(payload.end(), WireGuardKeyBytes, 0U);
        }
        payload.insert(
            payload.end(),
            peer.endpoint.address.bytes.begin(),
            peer.endpoint.address.bytes.end());
        for (const auto& prefix : interface.addresses) {
            appendPrefix(payload, prefix);
        }
        for (const auto& server : interface.dnsServers) {
            appendAddress(payload, server);
        }
        for (const auto& prefix : peer.allowedNetworks) {
            appendPrefix(payload, prefix);
        }
        if (payload.size() != totalSize) {
            return {.error = MobileWireGuardHandoffError::Malformed};
        }
        return {
            .payload = profile::SecretBytes(std::move(payload)),
            .error = MobileWireGuardHandoffError::None,
        };
    } catch (...) {
        return {.error = MobileWireGuardHandoffError::Malformed};
    }
}

MobileWireGuardHandoffDecoding decodeMobileWireGuardHandoff(
    const std::span<const std::uint8_t> payload) noexcept
{
    try {
        if (payload.empty()) {
            return {.error = MobileWireGuardHandoffError::Empty};
        }
        if (payload.size() > MaximumMobileWireGuardHandoffBytes) {
            return {.error = MobileWireGuardHandoffError::TooLarge};
        }
        if (payload.size() < MobileWireGuardHandoffHeaderSize ||
            !std::ranges::equal(Magic, payload.first(Magic.size())) ||
            readU16(payload, TotalSizeOffset) != payload.size()) {
            return {.error = MobileWireGuardHandoffError::Malformed};
        }

        const std::uint32_t version = payload[ConfigurationVersionOffset];
        if (!knownConfigurationVersion(version)) {
            return {.error =
                        MobileWireGuardHandoffError::UnsupportedVersion};
        }
        const std::uint8_t flags = payload[FlagsOffset];
        const std::size_t addressCount =
            payload[InterfaceAddressCountOffset];
        const std::size_t dnsCount = payload[DnsServerCountOffset];
        const std::size_t allowedCount = payload[AllowedNetworkCountOffset];
        if ((flags & static_cast<std::uint8_t>(~KnownFlags)) != 0U ||
            payload[ReservedOffset] != 0U ||
            payload[ReservedOffset + 1U] != 0U || addressCount == 0U ||
            addressCount > MaximumWireGuardInterfaceAddresses ||
            dnsCount == 0U || dnsCount > MaximumWireGuardDnsServers ||
            allowedCount == 0U ||
            allowedCount > MaximumMobileWireGuardAllowedNetworks) {
            return {.error = MobileWireGuardHandoffError::Malformed};
        }
        const std::size_t expectedSize = MobileWireGuardHandoffHeaderSize +
            addressCount * MobileWireGuardPrefixSize +
            dnsCount * MobileWireGuardAddressSize +
            allowedCount * MobileWireGuardPrefixSize;
        if (payload.size() != expectedSize) {
            return {.error = MobileWireGuardHandoffError::Malformed};
        }

        const bool hasPresharedKey = (flags & PresharedKeyFlag) != 0U;
        const auto privateKey =
            payload.subspan(PrivateKeyOffset, WireGuardKeyBytes);
        const auto publicKey =
            payload.subspan(PublicKeyOffset, WireGuardKeyBytes);
        const auto presharedKey =
            payload.subspan(PresharedKeyOffset, WireGuardKeyBytes);
        if (allZero(privateKey) || allZero(publicKey) ||
            (hasPresharedKey ? allZero(presharedKey)
                             : !allZero(presharedKey))) {
            return {.error =
                        MobileWireGuardHandoffError::InvalidConfiguration};
        }

        WireGuardConfiguration configuration;
        configuration.version = version;
        configuration.interfaceConfiguration.privateKey =
            profile::SecretBytes(std::vector<std::uint8_t>(
                privateKey.begin(), privateKey.end()));
        configuration.interfaceConfiguration.listenPort =
            readU16(payload, ListenPortOffset);
        configuration.interfaceConfiguration.mtu =
            readU16(payload, MtuOffset);
        std::ranges::copy(
            publicKey, configuration.peer.publicKey.begin());
        if (hasPresharedKey) {
            configuration.peer.presharedKey.emplace(
                std::vector<std::uint8_t>(
                    presharedKey.begin(), presharedKey.end()));
        }
        configuration.peer.endpoint.port =
            readU16(payload, EndpointPortOffset);
        configuration.peer.persistentKeepaliveSeconds =
            readU16(payload, KeepaliveOffset);
        configuration.peer.endpoint.address.family =
            static_cast<WireGuardAddressFamily>(payload[EndpointFamilyOffset]);
        std::ranges::copy(
            payload.subspan(EndpointAddressOffset, 16U),
            configuration.peer.endpoint.address.bytes.begin());
        if (!canonicalAddressStorage(configuration.peer.endpoint.address)) {
            return {.error =
                        MobileWireGuardHandoffError::InvalidConfiguration};
        }

        std::size_t offset = MobileWireGuardHandoffHeaderSize;
        configuration.interfaceConfiguration.addresses.reserve(addressCount);
        for (std::size_t index = 0U; index < addressCount; ++index) {
            WireGuardIpPrefix prefix;
            if (!readPrefix(payload, offset, prefix)) {
                return {.error =
                            MobileWireGuardHandoffError::InvalidConfiguration};
            }
            configuration.interfaceConfiguration.addresses.push_back(prefix);
        }
        configuration.interfaceConfiguration.dnsServers.reserve(dnsCount);
        for (std::size_t index = 0U; index < dnsCount; ++index) {
            WireGuardIpAddress address;
            if (!readAddress(payload, offset, address)) {
                return {.error =
                            MobileWireGuardHandoffError::InvalidConfiguration};
            }
            configuration.interfaceConfiguration.dnsServers.push_back(address);
        }
        configuration.peer.allowedNetworks.reserve(allowedCount);
        for (std::size_t index = 0U; index < allowedCount; ++index) {
            WireGuardIpPrefix prefix;
            if (!readPrefix(payload, offset, prefix)) {
                return {.error =
                            MobileWireGuardHandoffError::InvalidConfiguration};
            }
            configuration.peer.allowedNetworks.push_back(prefix);
        }
        if (offset != payload.size() || !validConfiguration(configuration)) {
            return {.error =
                        MobileWireGuardHandoffError::InvalidConfiguration};
        }
        return {
            .configuration = std::move(configuration),
            .error = MobileWireGuardHandoffError::None,
        };
    } catch (...) {
        return {.error = MobileWireGuardHandoffError::Malformed};
    }
}

std::string_view mobileWireGuardHandoffErrorCode(
    const MobileWireGuardHandoffError error) noexcept
{
    switch (error) {
    case MobileWireGuardHandoffError::None:
        return "none";
    case MobileWireGuardHandoffError::Empty:
        return "empty";
    case MobileWireGuardHandoffError::TooLarge:
        return "too_large";
    case MobileWireGuardHandoffError::Malformed:
        return "malformed";
    case MobileWireGuardHandoffError::UnsupportedVersion:
        return "unsupported_version";
    case MobileWireGuardHandoffError::UnresolvedEndpoint:
        return "unresolved_endpoint";
    case MobileWireGuardHandoffError::InvalidConfiguration:
        return "invalid_configuration";
    }
    return "unknown";
}

} // namespace devour::agent::mobile
