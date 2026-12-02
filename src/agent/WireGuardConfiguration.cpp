#include "agent/WireGuardConfiguration.h"

#include <algorithm>
#include <array>
#include <limits>
#include <span>
#include <string>
#include <utility>

namespace devour::agent {
namespace {

class CborReader final {
public:
    explicit CborReader(
        const std::span<const std::uint8_t> bytes) noexcept
        : bytes_(bytes)
    {
    }

    [[nodiscard]] bool readArray(
        const std::size_t expected) noexcept
    {
        std::uint64_t length = 0U;
        return readHead(4U, length) && length == expected;
    }

    [[nodiscard]] bool readArrayLength(
        const std::size_t minimum,
        const std::size_t maximum,
        std::size_t& length) noexcept
    {
        std::uint64_t value = 0U;
        if (!readHead(4U, value) || value < minimum || value > maximum) {
            return false;
        }
        length = static_cast<std::size_t>(value);
        return true;
    }

    [[nodiscard]] bool readUnsigned(
        const std::uint64_t maximum, std::uint64_t& value) noexcept
    {
        return readHead(0U, value) && value <= maximum;
    }

    [[nodiscard]] bool readBytes(
        const std::size_t expected,
        std::span<const std::uint8_t>& value) noexcept
    {
        std::uint64_t length = 0U;
        if (!readHead(2U, length) || length != expected ||
            length > bytes_.size() - offset_) {
            return false;
        }
        value = bytes_.subspan(offset_, static_cast<std::size_t>(length));
        offset_ += static_cast<std::size_t>(length);
        return true;
    }

    [[nodiscard]] bool readText(
        const std::size_t minimum,
        const std::size_t maximum,
        std::string& value)
    {
        std::uint64_t length = 0U;
        if (!readHead(3U, length) || length < minimum || length > maximum ||
            length > bytes_.size() - offset_) {
            return false;
        }
        value.assign(reinterpret_cast<const char*>(bytes_.data() + offset_),
                     static_cast<std::size_t>(length));
        offset_ += static_cast<std::size_t>(length);
        return true;
    }

    [[nodiscard]] bool readNull() noexcept
    {
        if (offset_ >= bytes_.size() || bytes_[offset_] != 0xf6U) {
            return false;
        }
        ++offset_;
        return true;
    }

    [[nodiscard]] bool nextIsNull() const noexcept
    {
        return offset_ < bytes_.size() && bytes_[offset_] == 0xf6U;
    }

    [[nodiscard]] bool complete() const noexcept
    {
        return offset_ == bytes_.size();
    }

private:
    [[nodiscard]] bool readHead(
        const std::uint8_t expectedMajor, std::uint64_t& value) noexcept
    {
        if (offset_ >= bytes_.size()) {
            return false;
        }
        const std::uint8_t initial = bytes_[offset_++];
        if ((initial >> 5U) != expectedMajor) {
            return false;
        }
        const std::uint8_t additional = initial & 0x1fU;
        if (additional < 24U) {
            value = additional;
            return true;
        }

        std::size_t width = 0U;
        std::uint64_t minimum = 0U;
        switch (additional) {
        case 24U:
            width = 1U;
            minimum = 24U;
            break;
        case 25U:
            width = 2U;
            minimum = 256U;
            break;
        case 26U:
            width = 4U;
            minimum = 65536U;
            break;
        case 27U:
            width = 8U;
            minimum = static_cast<std::uint64_t>(
                          (std::numeric_limits<std::uint32_t>::max)()) +
                      1U;
            break;
        default:
            return false;
        }
        if (width > bytes_.size() - offset_) {
            return false;
        }
        value = 0U;
        for (std::size_t index = 0U; index < width; ++index) {
            value = (value << 8U) | bytes_[offset_++];
        }
        return value >= minimum;
    }

    std::span<const std::uint8_t> bytes_;
    std::size_t offset_{0U};
};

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
        bytes, [](const std::uint8_t value) { return value == 0U; });
}

[[nodiscard]] bool validUnicastAddress(
    const WireGuardIpAddress& value) noexcept
{
    const auto bytes = std::span(value.bytes).first(addressBytes(value.family));
    if (allZero(bytes)) {
        return false;
    }
    if (value.family == WireGuardAddressFamily::Ipv4) {
        return value.bytes[0] != 127U && value.bytes[0] < 224U;
    }
    const bool loopback = std::ranges::all_of(bytes.first(15U),
                                              [](const std::uint8_t byte) {
                                                  return byte == 0U;
                                              }) &&
                          value.bytes[15] == 1U;
    const bool multicast = value.bytes[0] == 0xffU;
    return !loopback && !multicast;
}

[[nodiscard]] bool validEndpointAddress(
    const WireGuardIpAddress& value) noexcept
{
    if (!validUnicastAddress(value)) {
        return false;
    }
    if (value.family == WireGuardAddressFamily::Ipv4) {
        return !(value.bytes[0] == 169U &&
                 value.bytes[1] == 254U);
    }
    const bool linkLocal =
        value.bytes[0] == 0xfeU &&
        (value.bytes[1] & 0xc0U) == 0x80U;
    const bool ipv4Mapped =
        std::ranges::all_of(
            value.bytes.begin(),
            value.bytes.begin() + 10,
            [](const std::uint8_t byte) {
                return byte == 0U;
            }) &&
        value.bytes[10] == 0xffU &&
        value.bytes[11] == 0xffU;
    return !linkLocal && !ipv4Mapped;
}

[[nodiscard]] bool canonicalHostname(
    const std::string_view value) noexcept
{
    if (value.size() < 3U ||
        value.size() > MaximumWireGuardEndpointHostnameBytes ||
        value.front() == '.' || value.back() == '.' ||
        value.find('.') == std::string_view::npos) {
        return false;
    }
    std::size_t labelBytes = 0U;
    bool labelStarted = false;
    bool alphabeticObserved = false;
    char previous = '\0';
    for (const char character : value) {
        if (character == '.') {
            if (!labelStarted || previous == '-' || labelBytes > 63U) {
                return false;
            }
            labelBytes = 0U;
            labelStarted = false;
            previous = character;
            continue;
        }
        if (!((character >= 'a' && character <= 'z') ||
              (character >= '0' && character <= '9') ||
              (character == '-' && labelStarted))) {
            return false;
        }
        alphabeticObserved =
            alphabeticObserved || (character >= 'a' && character <= 'z');
        ++labelBytes;
        if (labelBytes > 63U) {
            return false;
        }
        labelStarted = true;
        previous = character;
    }
    return labelStarted && previous != '-' && alphabeticObserved;
}

[[nodiscard]] bool isCanonicalNetwork(
    const WireGuardIpPrefix& value) noexcept
{
    const std::size_t count = addressBytes(value.address.family);
    const std::uint8_t maximum = maximumPrefix(value.address.family);
    if (value.prefixLength > maximum) {
        return false;
    }
    const std::size_t fullBytes = value.prefixLength / 8U;
    const std::uint8_t remainingBits = value.prefixLength % 8U;
    if (remainingBits != 0U) {
        const std::uint8_t hostMask =
            static_cast<std::uint8_t>((1U << (8U - remainingBits)) - 1U);
        if ((value.address.bytes[fullBytes] & hostMask) != 0U) {
            return false;
        }
    }
    const std::size_t firstHostByte =
        fullBytes + (remainingBits == 0U ? 0U : 1U);
    return std::ranges::all_of(
        std::span(value.address.bytes)
            .subspan(firstHostByte, count - firstHostByte),
        [](const std::uint8_t byte) { return byte == 0U; });
}

[[nodiscard]] bool validAllowedNetwork(
    const WireGuardIpPrefix& value) noexcept
{
    if (!isCanonicalNetwork(value)) {
        return false;
    }
    if (value.prefixLength == 0U) {
        return true;
    }
    // The exhaustive LAN complement also contains the multicast tails that
    // are implicit in /0. Only the managed exact complement admits these.
    if ((value.address.family == WireGuardAddressFamily::Ipv4 && value.prefixLength == 3U &&
            value.address.bytes[0] == 224U) ||
        (value.address.family == WireGuardAddressFamily::Ipv6 && value.prefixLength == 8U &&
            value.address.bytes[0] == 255U)) return true;
    if (value.address.family == WireGuardAddressFamily::Ipv4) {
        return value.address.bytes[0] != 127U && value.address.bytes[0] < 224U;
    }
    return value.address.bytes[0] != 0xffU;
}

[[nodiscard]] bool readFamily(
    CborReader& reader, WireGuardAddressFamily& family) noexcept
{
    std::uint64_t value = 0U;
    if (!reader.readUnsigned(6U, value) || (value != 4U && value != 6U)) {
        return false;
    }
    family = static_cast<WireGuardAddressFamily>(value);
    return true;
}

[[nodiscard]] bool readAddress(
    CborReader& reader, WireGuardIpAddress& address) noexcept
{
    if (!readFamily(reader, address.family)) {
        return false;
    }
    std::span<const std::uint8_t> bytes;
    if (!reader.readBytes(addressBytes(address.family), bytes)) {
        return false;
    }
    std::ranges::copy(bytes, address.bytes.begin());
    return true;
}

[[nodiscard]] bool readPrefix(
    CborReader& reader, WireGuardIpPrefix& prefix) noexcept
{
    if (!reader.readArray(3U) || !readAddress(reader, prefix.address)) {
        return false;
    }
    std::uint64_t length = 0U;
    if (!reader.readUnsigned(maximumPrefix(prefix.address.family), length)) {
        return false;
    }
    prefix.prefixLength = static_cast<std::uint8_t>(length);
    return true;
}

template <typename T>
[[nodiscard]] bool contains(
    const std::vector<T>& values, const T& value) noexcept
{
    return std::ranges::find(values, value) != values.end();
}

[[nodiscard]] bool readKey(
    CborReader& reader, profile::SecretBytes& key) noexcept
{
    std::span<const std::uint8_t> bytes;
    if (!reader.readBytes(WireGuardKeyBytes, bytes) || allZero(bytes)) {
        return false;
    }
    key = profile::SecretBytes(
        std::vector<std::uint8_t>(bytes.begin(), bytes.end()));
    return true;
}

[[nodiscard]] bool readPublicKey(
    CborReader& reader,
    std::array<std::uint8_t, WireGuardKeyBytes>& key) noexcept
{
    std::span<const std::uint8_t> bytes;
    if (!reader.readBytes(WireGuardKeyBytes, bytes) || allZero(bytes)) {
        return false;
    }
    std::ranges::copy(bytes, key.begin());
    return true;
}

[[nodiscard]] WireGuardConfigurationResult parseWireGuardConfigurationImpl(
    const profile::SecretBytes& encoded,
    const std::optional<std::uint32_t> requiredVersion,
    const WireGuardReservedPolicy reservedPolicy = WireGuardReservedPolicy::Refuse) noexcept
{
    if (encoded.size() == 0U) {
        return {.error = WireGuardConfigurationError::Empty};
    }
    if (encoded.size() > MaximumWireGuardConfigurationBytes) {
        return {.error = WireGuardConfigurationError::TooLarge};
    }

    try {
        CborReader reader(encoded.bytes());
        WireGuardConfiguration configuration;
        std::size_t fields = 0U;
        if (!reader.readArrayLength(3U, 5U, fields)) {
            return {.error = WireGuardConfigurationError::Malformed};
        }
        std::uint64_t version = 0U;
        if (!reader.readUnsigned((std::numeric_limits<std::uint32_t>::max)(),
                                 version)) {
            return {.error = WireGuardConfigurationError::Malformed};
        }
        if ((version != WireGuardConfigurationVersionV1 &&
             version != WireGuardConfigurationVersionV2) ||
            (requiredVersion.has_value() && version != *requiredVersion)) {
            return {.error = WireGuardConfigurationError::UnsupportedVersion};
        }
        configuration.version = static_cast<std::uint32_t>(version);

        if (!reader.readArray(5U) ||
            !readKey(reader, configuration.interfaceConfiguration.privateKey)) {
            return {.error = WireGuardConfigurationError::InvalidPrivateKey};
        }
        std::uint64_t listenPort = 0U;
        if (!reader.readUnsigned(65535U, listenPort)) {
            return {.error = WireGuardConfigurationError::Malformed};
        }
        configuration.interfaceConfiguration.listenPort =
            static_cast<std::uint16_t>(listenPort);

        // Interface addresses.
        std::size_t addressCount = 0U;
        if (!reader.readArrayLength(
                1U, MaximumWireGuardInterfaceAddresses, addressCount)) {
            return {.error =
                        WireGuardConfigurationError::InvalidInterfaceAddress};
        }
        configuration.interfaceConfiguration.addresses.reserve(addressCount);
        for (std::size_t index = 0U; index < addressCount; ++index) {
            WireGuardIpPrefix prefix;
            if (!readPrefix(reader, prefix) ||
                !validUnicastAddress(prefix.address)) {
                return {
                    .error =
                        WireGuardConfigurationError::InvalidInterfaceAddress};
            }
            if (contains(configuration.interfaceConfiguration.addresses,
                         prefix)) {
                return {.error = WireGuardConfigurationError::DuplicateValue};
            }
            configuration.interfaceConfiguration.addresses.push_back(prefix);
        }

        // DNS servers.
        std::size_t dnsCount = 0U;
        if (!reader.readArrayLength(1U, MaximumWireGuardDnsServers, dnsCount)) {
            return {.error = WireGuardConfigurationError::InvalidDnsServer};
        }
        configuration.interfaceConfiguration.dnsServers.reserve(dnsCount);
        for (std::size_t index = 0U; index < dnsCount; ++index) {
            WireGuardIpAddress address;
            if (!reader.readArray(2U) || !readAddress(reader, address) ||
                !validUnicastAddress(address)) {
                return {.error = WireGuardConfigurationError::InvalidDnsServer};
            }
            if (contains(configuration.interfaceConfiguration.dnsServers,
                         address)) {
                return {.error = WireGuardConfigurationError::DuplicateValue};
            }
            configuration.interfaceConfiguration.dnsServers.push_back(address);
        }

        std::uint64_t mtu = 0U;
        if (!reader.readUnsigned(9000U, mtu) || mtu < 576U) {
            return {.error = WireGuardConfigurationError::InvalidMtu};
        }
        configuration.interfaceConfiguration.mtu =
            static_cast<std::uint16_t>(mtu);

        std::size_t peerFields = 0U;
        if (!reader.readArrayLength(5U, 6U, peerFields) ||
            !readPublicKey(reader, configuration.peer.publicKey)) {
            return {.error = WireGuardConfigurationError::InvalidPublicKey};
        }
        if (reader.nextIsNull()) {
            if (!reader.readNull()) {
                return {.error = WireGuardConfigurationError::Malformed};
            }
        } else {
            profile::SecretBytes presharedKey;
            if (!readKey(reader, presharedKey)) {
                return {.error =
                            WireGuardConfigurationError::InvalidPresharedKey};
            }
            configuration.peer.presharedKey.emplace(std::move(presharedKey));
        }

        std::uint64_t endpointPort = 0U;
        if (version == WireGuardConfigurationVersionV1) {
            if (!reader.readArray(3U) ||
                !readAddress(reader, configuration.peer.endpoint.address) ||
                !reader.readUnsigned(65535U, endpointPort) ||
                endpointPort == 0U ||
                !validEndpointAddress(configuration.peer.endpoint.address)) {
                return {.error = WireGuardConfigurationError::InvalidEndpoint};
            }
        } else {
            std::string hostname;
            if (!reader.readArray(2U) ||
                !reader.readText(
                    1U, MaximumWireGuardEndpointHostnameBytes, hostname) ||
                !canonicalHostname(hostname) ||
                !reader.readUnsigned(65535U, endpointPort) ||
                endpointPort == 0U) {
                return {.error = WireGuardConfigurationError::InvalidEndpoint};
            }
            configuration.peer.endpointHostname.emplace(std::move(hostname));
        }
        configuration.peer.endpoint.port =
            static_cast<std::uint16_t>(endpointPort);

        std::size_t allowedCount = 0U;
        if (!reader.readArrayLength(
                1U, MaximumWireGuardAllowedNetworks, allowedCount)) {
            return {.error =
                        WireGuardConfigurationError::InvalidAllowedNetwork};
        }
        configuration.peer.allowedNetworks.reserve(allowedCount);
        for (std::size_t index = 0U; index < allowedCount; ++index) {
            WireGuardIpPrefix prefix;
            if (!readPrefix(reader, prefix) || !validAllowedNetwork(prefix)) {
                return {.error =
                            WireGuardConfigurationError::InvalidAllowedNetwork};
            }
            if (contains(configuration.peer.allowedNetworks, prefix)) {
                return {.error = WireGuardConfigurationError::DuplicateValue};
            }
            configuration.peer.allowedNetworks.push_back(prefix);
        }

        std::uint64_t keepalive = 0U;
        if (!reader.readUnsigned(65535U, keepalive)) {
            return {.error = WireGuardConfigurationError::InvalidKeepalive};
        }
        configuration.peer.persistentKeepaliveSeconds =
            static_cast<std::uint16_t>(keepalive);
        if (peerFields == 6U) {
            std::span<const std::uint8_t> bytes;
            if (reservedPolicy != WireGuardReservedPolicy::Allow || !reader.readBytes(3U, bytes))
                return {.error = WireGuardConfigurationError::InvalidReserved};
            auto& reserved = configuration.peer.reserved.emplace();
            std::ranges::copy(bytes, reserved.begin());
        }
        if (fields >= 4U) {
            std::size_t members = 0U;
            if (!reader.readArrayLength(1U, MaximumWireGuardLocalNetworkMembers, members))
                return {.error = WireGuardConfigurationError::InvalidAllowedNetwork};
            for (std::size_t index = 0U; index < members; ++index) {
                WireGuardIpAddress address;
                if (!reader.readArray(2U) || !readAddress(reader, address) ||
                    address.family != WireGuardAddressFamily::Ipv4 || !validUnicastAddress(address) ||
                    !wireGuardIpPrefixIsLocalLan({.address = address, .prefixLength = 32U}))
                    return {.error = WireGuardConfigurationError::InvalidAllowedNetwork};
                if (contains(configuration.localNetworkMemberAddresses, address))
                    return {.error = WireGuardConfigurationError::DuplicateValue};
                configuration.localNetworkMemberAddresses.push_back(address);
            }
        }
        if (fields == 5U) {
            OwnWireGuardLocalNetwork own;
            if (!reader.readArray(2U) || !reader.readArray(2U) || !readAddress(reader, own.controlAddress) ||
                own.controlAddress.family != WireGuardAddressFamily::Ipv4 ||
                !validUnicastAddress(own.controlAddress) ||
                !wireGuardIpPrefixIsLocalLan({.address = own.controlAddress, .prefixLength = 32U}) ||
                !contains(configuration.localNetworkMemberAddresses, own.controlAddress))
                return {.error = WireGuardConfigurationError::InvalidAllowedNetwork};
            if (reader.nextIsNull()) {
                if (!reader.readNull() || configuration.localNetworkMemberAddresses.size() != 1U)
                    return {.error = WireGuardConfigurationError::InvalidAllowedNetwork};
            } else {
                std::uint64_t expiry = 0U;
                if (!reader.readUnsigned((std::numeric_limits<std::uint64_t>::max)(), expiry) || expiry == 0U)
                    return {.error = WireGuardConfigurationError::InvalidAllowedNetwork};
                own.rosterExpiresAtUnixSeconds = expiry;
            }
            configuration.ownLocalNetwork = own;
        }
        if (!reader.complete()) return {.error = WireGuardConfigurationError::Malformed};

        return {
            .configuration = std::move(configuration),
            .error = WireGuardConfigurationError::None,
        };
    } catch (...) {
        return {.error = WireGuardConfigurationError::Malformed};
    }
}

} // namespace

WireGuardConfigurationResult parseWireGuardConfiguration(
    const profile::SecretBytes& encoded) noexcept
{
    return parseWireGuardConfiguration(encoded, WireGuardReservedPolicy::Refuse);
}

WireGuardConfigurationResult parseWireGuardConfiguration(
    const profile::SecretBytes& encoded, const WireGuardReservedPolicy reservedPolicy) noexcept
{
    return parseWireGuardConfigurationImpl(encoded, std::nullopt, reservedPolicy);
}

WireGuardConfigurationResult parseWireGuardConfigurationV1(
    const profile::SecretBytes& encoded) noexcept
{
    return parseWireGuardConfigurationImpl(encoded,
                                           WireGuardConfigurationVersionV1);
}

WireGuardConfigurationResult parseWireGuardConfigurationV2(
    const profile::SecretBytes& encoded) noexcept
{
    return parseWireGuardConfigurationImpl(encoded,
                                           WireGuardConfigurationVersionV2);
}

std::string_view wireGuardConfigurationErrorCode(
    const WireGuardConfigurationError error) noexcept
{
    switch (error) {
    case WireGuardConfigurationError::None:
        return "none";
    case WireGuardConfigurationError::Empty:
        return "empty";
    case WireGuardConfigurationError::TooLarge:
        return "too_large";
    case WireGuardConfigurationError::Malformed:
        return "malformed";
    case WireGuardConfigurationError::UnsupportedVersion:
        return "unsupported_version";
    case WireGuardConfigurationError::InvalidPrivateKey:
        return "invalid_private_key";
    case WireGuardConfigurationError::InvalidPublicKey:
        return "invalid_public_key";
    case WireGuardConfigurationError::InvalidPresharedKey:
        return "invalid_preshared_key";
    case WireGuardConfigurationError::InvalidInterfaceAddress:
        return "invalid_interface_address";
    case WireGuardConfigurationError::InvalidDnsServer:
        return "invalid_dns_server";
    case WireGuardConfigurationError::InvalidMtu:
        return "invalid_mtu";
    case WireGuardConfigurationError::InvalidEndpoint:
        return "invalid_endpoint";
    case WireGuardConfigurationError::InvalidAllowedNetwork:
        return "invalid_allowed_network";
    case WireGuardConfigurationError::InvalidKeepalive:
        return "invalid_keepalive";
    case WireGuardConfigurationError::DuplicateValue:
        return "duplicate_value";
    case WireGuardConfigurationError::InvalidReserved:
        return "invalid_reserved";
    }
    return "unknown";
}

bool isCanonicalWireGuardEndpointHostname(
    const std::string_view hostname) noexcept
{
    return canonicalHostname(hostname);
}

bool isValidWireGuardUnicastAddress(
    const WireGuardIpAddress& address) noexcept
{
    return validUnicastAddress(address);
}

bool isValidWireGuardEndpointAddress(
    const WireGuardIpAddress& address) noexcept
{
    return validEndpointAddress(address);
}

bool wireGuardConfigurationHasDefaultRoute(
    const WireGuardConfiguration& configuration,
    const WireGuardAddressFamily family) noexcept
{
    return std::ranges::any_of(configuration.peer.allowedNetworks,
                               [family](const WireGuardIpPrefix& prefix) {
                                   return prefix.address.family == family &&
                                          prefix.prefixLength == 0U;
                               });
}

std::span<const WireGuardIpPrefix> wireGuardLanAllowedNetworks() noexcept
{
    static constexpr auto networks = [] {
        const auto v4 = [](const std::uint8_t first, const std::uint8_t second, const std::uint8_t length) {
            return WireGuardIpPrefix{.address = {.family = WireGuardAddressFamily::Ipv4,
                .bytes = {first, second}}, .prefixLength = length};
        };
        const auto v6 = [](const std::uint8_t first, const std::uint8_t second, const std::uint8_t length) {
            return WireGuardIpPrefix{.address = {.family = WireGuardAddressFamily::Ipv6,
                .bytes = {first, second}}, .prefixLength = length};
        };
        return std::array{
            v4(0U,0U,5U), v4(8U,0U,7U), v4(11U,0U,8U), v4(12U,0U,6U),
            v4(16U,0U,4U), v4(32U,0U,3U), v4(64U,0U,2U), v4(128U,0U,3U),
            v4(160U,0U,5U), v4(168U,0U,6U), v4(172U,0U,12U), v4(172U,32U,11U),
            v4(172U,64U,10U), v4(172U,128U,9U), v4(173U,0U,8U), v4(174U,0U,7U),
            v4(176U,0U,4U), v4(192U,0U,9U), v4(192U,128U,11U), v4(192U,160U,13U),
            v4(192U,169U,16U), v4(192U,170U,15U), v4(192U,172U,14U), v4(192U,176U,12U),
            v4(192U,192U,10U), v4(193U,0U,8U), v4(194U,0U,7U), v4(196U,0U,6U),
            v4(200U,0U,5U), v4(208U,0U,4U), v4(224U,0U,3U),
            v6(0U,0U,1U), v6(128U,0U,2U), v6(192U,0U,3U), v6(224U,0U,4U),
            v6(240U,0U,5U), v6(248U,0U,6U), v6(254U,0U,9U), v6(254U,192U,10U), v6(255U,0U,8U),
        };
    }();
    return networks;
}

bool wireGuardAllowedNetworksExcludeLan(const std::span<const WireGuardIpPrefix> networks,
    const std::span<const WireGuardIpAddress> dnsServers,
    const std::span<const WireGuardIpAddress> localNetworkMembers) noexcept
{
    const auto expected = wireGuardLanAllowedNetworks();
    const auto host = [](const auto& address) {
        return WireGuardIpPrefix{.address = address,
            .prefixLength = static_cast<std::uint8_t>(address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U)};
    };
    std::size_t exceptions = 0U;
    for (std::size_t index = 0U; index < dnsServers.size(); ++index) {
        const auto prefix = host(dnsServers[index]);
        if (!wireGuardIpPrefixIsLocalLan(prefix)) continue;
        // A resolver is a narrowly derived tunnel exception, never an
        // arbitrary split-route authority. Duplicate DNS cannot add routes.
        if (std::ranges::find(dnsServers.first(index), dnsServers[index]) != dnsServers.first(index).end()) continue;
        if (std::ranges::count(networks, prefix) != 1) return false;
        ++exceptions;
    }
    if (localNetworkMembers.size() > MaximumWireGuardLocalNetworkMembers) return false;
    for (std::size_t index = 0U; index < localNetworkMembers.size(); ++index) {
        const auto& address = localNetworkMembers[index];
        const auto prefix = host(address);
        if (address.family != WireGuardAddressFamily::Ipv4 ||
            !isValidWireGuardUnicastAddress(address) || !wireGuardIpPrefixIsLocalLan(prefix) ||
            std::ranges::find(localNetworkMembers.first(index), address) != localNetworkMembers.first(index).end())
            return false;
        if (std::ranges::count(networks, prefix) != 1) return false;
        if (std::ranges::find(dnsServers, address) == dnsServers.end()) ++exceptions;
    }
    return networks.size() == expected.size() + exceptions && std::ranges::all_of(expected, [&](const auto& value) {
        return std::ranges::count(networks, value) == 1;
    });
}

bool wireGuardValidatedRoutesExcludeLan(const std::span<const WireGuardIpPrefix> networks,
    const std::span<const WireGuardIpAddress> dnsServers) noexcept
{
    std::array<WireGuardIpAddress, MaximumWireGuardLocalNetworkMembers> members{};
    std::size_t count = 0U;
    for (const auto& prefix : networks) {
        if (prefix.address.family != WireGuardAddressFamily::Ipv4 || prefix.prefixLength != 32U ||
            !wireGuardIpPrefixIsLocalLan(prefix) ||
            std::ranges::find(dnsServers, prefix.address) != dnsServers.end()) continue;
        if (count == members.size()) return false;
        members[count++] = prefix.address;
    }
    return wireGuardAllowedNetworksExcludeLan(networks, dnsServers, std::span(members).first(count));
}

bool wireGuardIpPrefixIsLocalLan(const WireGuardIpPrefix& prefix) noexcept
{
    if (!isCanonicalNetwork(prefix)) return false;
    const auto& bytes = prefix.address.bytes;
    if (prefix.address.family == WireGuardAddressFamily::Ipv4) {
        return (prefix.prefixLength >= 8U && bytes[0] == 10U) ||
            (prefix.prefixLength >= 12U && bytes[0] == 172U && (bytes[1] & 0xf0U) == 16U) ||
            (prefix.prefixLength >= 16U && bytes[0] == 192U && bytes[1] == 168U);
    }
    return prefix.address.family == WireGuardAddressFamily::Ipv6 &&
        ((prefix.prefixLength >= 7U && (bytes[0] & 0xfeU) == 0xfcU) ||
        (prefix.prefixLength >= 10U && bytes[0] == 0xfeU && (bytes[1] & 0xc0U) == 0x80U));
}

bool isValidSavedWireGuardConfiguration(const WireGuardConfiguration& value) noexcept
{
    return (value.version == WireGuardConfigurationVersionV1 ||
            value.version == WireGuardConfigurationVersionV2) &&
        !value.ownLocalNetwork && value.localNetworkMemberAddresses.empty() && !value.peer.reserved &&
        value.interfaceConfiguration.listenPort == 0U &&
        value.interfaceConfiguration.mtu >= 1280U && value.interfaceConfiguration.mtu <= 9000U &&
        value.peer.allowedNetworks.size() == 2U &&
        wireGuardConfigurationHasDefaultRoute(value, WireGuardAddressFamily::Ipv4) &&
        wireGuardConfigurationHasDefaultRoute(value, WireGuardAddressFamily::Ipv6);
}

bool isValidLocalWireGuardConfiguration(const WireGuardConfiguration& value) noexcept
{
    const auto& interface = value.interfaceConfiguration;
    const auto& peer = value.peer;
    if (value.version != WireGuardConfigurationVersionV1 || interface.listenPort != 0U ||
        interface.privateKey.size() != WireGuardKeyBytes || interface.addresses.size() != 1U ||
        interface.addresses.front().address.family != WireGuardAddressFamily::Ipv4 ||
        interface.addresses.front().prefixLength != 32U ||
        !validUnicastAddress(interface.addresses.front().address) ||
        !wireGuardIpPrefixIsLocalLan(interface.addresses.front()) ||
        interface.mtu < 1280U || interface.mtu > 9000U ||
        interface.dnsServers.empty() || interface.dnsServers.size() > MaximumWireGuardDnsServers ||
        peer.reserved || peer.endpointHostname || peer.endpoint.address.family != WireGuardAddressFamily::Ipv4 ||
        !validEndpointAddress(peer.endpoint.address) || peer.endpoint.port == 0U ||
        peer.endpoint.address.bytes[0] == 0U ||
        (peer.endpoint.address.bytes[0] == 100U && (peer.endpoint.address.bytes[1] & 0xc0U) == 64U) ||
        wireGuardIpPrefixIsLocalLan({.address = peer.endpoint.address, .prefixLength = 32U}) ||
        allZero(interface.privateKey.bytes()) || allZero(peer.publicKey) ||
        (peer.presharedKey && (peer.presharedKey->size() != WireGuardKeyBytes || allZero(peer.presharedKey->bytes()))) ||
        value.localNetworkMemberAddresses.size() > MaximumWireGuardLocalNetworkMembers ||
        peer.allowedNetworks.size() > MaximumWireGuardAllowedNetworks) return false;
    if (!value.ownLocalNetwork) return false;
    if (value.ownLocalNetwork) {
        const auto& own = *value.ownLocalNetwork;
        if (own.controlAddress.family != WireGuardAddressFamily::Ipv4 ||
            !validUnicastAddress(own.controlAddress) ||
            !wireGuardIpPrefixIsLocalLan({.address = own.controlAddress, .prefixLength = 32U}) ||
            std::ranges::count(value.localNetworkMemberAddresses, own.controlAddress) != 1 ||
            (own.rosterExpiresAtUnixSeconds && *own.rosterExpiresAtUnixSeconds == 0U) ||
            (!own.rosterExpiresAtUnixSeconds && value.localNetworkMemberAddresses.size() != 1U)) return false;
    }
    for (std::size_t index = 0U; index < interface.dnsServers.size(); ++index) {
        if (!validUnicastAddress(interface.dnsServers[index]) ||
            std::ranges::find(std::span(interface.dnsServers).first(index), interface.dnsServers[index]) !=
                std::span(interface.dnsServers).first(index).end()) return false;
    }
    for (std::size_t index = 0U; index < value.localNetworkMemberAddresses.size(); ++index) {
        const auto& address = value.localNetworkMemberAddresses[index];
        const WireGuardIpPrefix route{.address = address, .prefixLength = 32U};
        if (address.family != WireGuardAddressFamily::Ipv4 || !validUnicastAddress(address) ||
            !wireGuardIpPrefixIsLocalLan(route) || address == interface.addresses.front().address ||
            std::ranges::find(std::span(value.localNetworkMemberAddresses).first(index), address) !=
                std::span(value.localNetworkMemberAddresses).first(index).end() ||
            std::ranges::count(peer.allowedNetworks, route) != 1) return false;
    }
    const bool full = wireGuardConfigurationHasDefaultRoute(value, WireGuardAddressFamily::Ipv4) &&
        wireGuardConfigurationHasDefaultRoute(value, WireGuardAddressFamily::Ipv6) &&
        peer.allowedNetworks.size() == 2U + value.localNetworkMemberAddresses.size() &&
        std::ranges::all_of(peer.allowedNetworks, [&](const auto& route) {
            return (route.prefixLength == 0U && allZero(route.address.bytes)) ||
                (route.prefixLength == 32U && std::ranges::find(value.localNetworkMemberAddresses, route.address) !=
                    value.localNetworkMemberAddresses.end());
        });
    return full || wireGuardAllowedNetworksExcludeLan(peer.allowedNetworks,
        interface.dnsServers, value.localNetworkMemberAddresses);
}

} // namespace devour::agent
