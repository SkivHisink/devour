#include "agent/TypedProtocolConfigurations.h"

#include <algorithm>
#include <array>
#include <limits>
#include <ranges>
#include <span>
#include <string>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

class CborReader final {
public:
    explicit CborReader(const std::span<const std::uint8_t> bytes) noexcept
        : bytes_(bytes)
    {
    }

    [[nodiscard]] bool readArray(const std::size_t expected) noexcept
    {
        std::size_t length = 0U;
        return readArrayLength(expected, expected, length);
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
        const std::uint64_t maximum,
        std::uint64_t& value) noexcept
    {
        return readHead(0U, value) && value <= maximum;
    }

    [[nodiscard]] bool readText(
        const std::size_t minimum,
        const std::size_t maximum,
        std::string& value)
    {
        std::span<const std::uint8_t> bytes;
        if (!readPayload(3U, minimum, maximum, bytes)) {
            return false;
        }
        value.assign(
            reinterpret_cast<const char*>(bytes.data()), bytes.size());
        return true;
    }

    [[nodiscard]] bool readBytes(
        const std::size_t minimum,
        const std::size_t maximum,
        std::vector<std::uint8_t>& value)
    {
        std::span<const std::uint8_t> bytes;
        if (!readPayload(2U, minimum, maximum, bytes)) {
            return false;
        }
        value.assign(bytes.begin(), bytes.end());
        return true;
    }

    [[nodiscard]] bool readSecretBytes(
        const std::size_t maximum,
        profile::SecretBytes& value)
    {
        std::span<const std::uint8_t> bytes;
        if (!readPayload(2U, 0U, maximum, bytes)) {
            return false;
        }
        value = profile::SecretBytes(
            std::vector<std::uint8_t>(bytes.begin(), bytes.end()));
        return true;
    }

    template <std::size_t Size>
    [[nodiscard]] bool readFixedBytes(std::array<std::uint8_t, Size>& value)
    {
        std::span<const std::uint8_t> bytes;
        if (!readPayload(2U, Size, Size, bytes)) {
            return false;
        }
        std::ranges::copy(bytes, value.begin());
        return true;
    }

    [[nodiscard]] bool readBoolean(bool& value) noexcept
    {
        if (offset_ >= bytes_.size() ||
            (bytes_[offset_] != 0xf4U && bytes_[offset_] != 0xf5U)) {
            return false;
        }
        value = bytes_[offset_++] == 0xf5U;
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
    [[nodiscard]] bool readPayload(
        const std::uint8_t major,
        const std::size_t minimum,
        const std::size_t maximum,
        std::span<const std::uint8_t>& value) noexcept
    {
        std::uint64_t length = 0U;
        if (!readHead(major, length) || length < minimum || length > maximum ||
            length > bytes_.size() - offset_) {
            return false;
        }
        value = bytes_.subspan(offset_, static_cast<std::size_t>(length));
        offset_ += static_cast<std::size_t>(length);
        return true;
    }

    [[nodiscard]] bool readHead(
        const std::uint8_t expectedMajor,
        std::uint64_t& value) noexcept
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

class XrayCborWriter final {
public:
    XrayCborWriter()
    {
        // Validated v2 fields total less than 4096 bytes, avoiding credential
        // copies into abandoned vector allocations during encoding.
        bytes_.reserve(4096U);
    }

    ~XrayCborWriter()
    {
        profile::secureWipe(bytes_);
    }

    void head(const std::uint8_t major, const std::uint64_t value)
    {
        if (value < 24U) {
            bytes_.push_back(static_cast<std::uint8_t>((major << 5U) | value));
            return;
        }
        const unsigned width = value <= 0xffU ? 1U : value <= 0xffffU ? 2U :
            value <= 0xffffffffU ? 4U : 8U;
        const unsigned additional = width == 1U ? 24U : width == 2U ? 25U :
            width == 4U ? 26U : 27U;
        bytes_.push_back(static_cast<std::uint8_t>((major << 5U) | additional));
        for (unsigned remaining = width; remaining != 0U; --remaining) {
            bytes_.push_back(static_cast<std::uint8_t>(
                value >> ((remaining - 1U) * 8U)));
        }
    }

    void bytes(const std::span<const std::uint8_t> value)
    {
        head(2U, value.size());
        bytes_.insert(bytes_.end(), value.begin(), value.end());
    }

    void text(const std::string_view value)
    {
        head(3U, value.size());
        bytes_.insert(bytes_.end(), value.begin(), value.end());
    }

    void boolean(const bool value)
    {
        bytes_.push_back(value ? 0xf5U : 0xf4U);
    }

    void null() { bytes_.push_back(0xf6U); }

    [[nodiscard]] profile::SecretBytes take()
    {
        return profile::SecretBytes(std::move(bytes_));
    }

private:
    std::vector<std::uint8_t> bytes_;
};

[[nodiscard]] bool allZero(const std::span<const std::uint8_t> bytes) noexcept
{
    return std::ranges::all_of(
        bytes, [](const std::uint8_t byte) { return byte == 0U; });
}

[[nodiscard]] bool canonicalAsciiIdentifier(
    const std::string_view value,
    const std::size_t maximum) noexcept
{
    if (value.empty() || value.size() > maximum) {
        return false;
    }
    return std::ranges::all_of(value, [](const char character) {
        return (character >= 'a' && character <= 'z') ||
            (character >= 'A' && character <= 'Z') ||
            (character >= '0' && character <= '9') || character == '_' ||
            character == '-' || character == '.' || character == '@';
    });
}

[[nodiscard]] bool validUuidBytes(
    const std::array<std::uint8_t, 16U>& value) noexcept
{
    const std::uint8_t version = value[6] >> 4U;
    return !allZero(value) && version >= 1U && version <= 8U &&
        (value[8] & 0xc0U) == 0x80U;
}

[[nodiscard]] bool readEndpoint(
    CborReader& reader,
    ProtocolEndpoint& endpoint) noexcept
{
    std::size_t length = 0U;
    if (!reader.readArrayLength(2U, 3U, length)) {
        return false;
    }
    std::uint64_t port = 0U;
    if (length == 2U) {
        std::string hostname;
        if (!reader.readText(3U, MaximumWireGuardEndpointHostnameBytes,
                             hostname) ||
            !reader.readUnsigned(65535U, port) || port == 0U ||
            !isCanonicalWireGuardEndpointHostname(hostname)) {
            return false;
        }
        endpoint.hostname = std::move(hostname);
        endpoint.address.port = static_cast<std::uint16_t>(port);
        return true;
    }

    std::uint64_t family = 0U;
    std::vector<std::uint8_t> address;
    if (!reader.readUnsigned(6U, family) ||
        (family != 4U && family != 6U) ||
        !reader.readBytes(family == 4U ? 4U : 16U,
                          family == 4U ? 4U : 16U, address) ||
        !reader.readUnsigned(65535U, port) || port == 0U) {
        return false;
    }
    endpoint.address.address.family = family == 4U
        ? WireGuardAddressFamily::Ipv4
        : WireGuardAddressFamily::Ipv6;
    std::ranges::copy(address, endpoint.address.address.bytes.begin());
    endpoint.address.port = static_cast<std::uint16_t>(port);
    return isValidWireGuardEndpointAddress(endpoint.address.address);
}

[[nodiscard]] bool validMtu(const std::uint64_t mtu) noexcept
{
    return mtu >= 1280U && mtu <= 9000U;
}

[[nodiscard]] bool validEndpoint(const ProtocolEndpoint& endpoint) noexcept
{
    const auto& address = endpoint.address.address;
    return endpoint.address.port != 0U &&
        (endpoint.hostname
             ? isCanonicalWireGuardEndpointHostname(*endpoint.hostname) &&
                 address.family == WireGuardAddressFamily::Ipv4 && allZero(address.bytes)
             : (address.family == WireGuardAddressFamily::Ipv4 ||
                address.family == WireGuardAddressFamily::Ipv6) &&
                 (address.family != WireGuardAddressFamily::Ipv4 ||
                  allZero(std::span(address.bytes).subspan(4U))) &&
                 isValidWireGuardEndpointAddress(address));
}

void writeEndpoint(XrayCborWriter& writer, const ProtocolEndpoint& endpoint)
{
    if (endpoint.hostname) {
        writer.head(4U, 2U);
        writer.text(*endpoint.hostname);
    } else {
        writer.head(4U, 3U);
        writer.head(0U, static_cast<std::uint8_t>(endpoint.address.address.family));
        writer.bytes(std::span(endpoint.address.address.bytes).first(
            endpoint.address.address.family == WireGuardAddressFamily::Ipv4 ? 4U : 16U));
    }
    writer.head(0U, endpoint.address.port);
}

[[nodiscard]] bool printableUtf8(const std::span<const std::uint8_t> bytes) noexcept
{
    for (std::size_t index = 0U; index < bytes.size();) {
        const auto first = bytes[index++];
        std::uint32_t point = first, minimum = 0U;
        std::size_t remaining = 0U;
        if (first >= 0xc2U && first <= 0xdfU) {
            point = first & 0x1fU; minimum = 0x80U; remaining = 1U;
        } else if (first >= 0xe0U && first <= 0xefU) {
            point = first & 0x0fU; minimum = 0x800U; remaining = 2U;
        } else if (first >= 0xf0U && first <= 0xf4U) {
            point = first & 0x07U; minimum = 0x10000U; remaining = 3U;
        } else if (first >= 0x80U) {
            return false;
        }
        if (remaining > bytes.size() - index) return false;
        while (remaining-- != 0U) {
            const auto next = bytes[index++];
            if ((next & 0xc0U) != 0x80U) return false;
            point = (point << 6U) | (next & 0x3fU);
        }
        if (point < minimum || point > 0x10ffffU ||
            (point >= 0xd800U && point <= 0xdfffU) || point < 0x20U ||
            (point >= 0x7fU && point <= 0x9fU) ||
            point == 0x200eU || point == 0x200fU ||
            (point >= 0x2028U && point <= 0x202eU) ||
            (point >= 0x2066U && point <= 0x2069U) || point == 0xfeffU) return false;
    }
    return true;
}

[[nodiscard]] bool validShadowsocksPassword(
    const XrayRealityConfiguration& configuration) noexcept
{
    const auto method = configuration.shadowsocksMethod;
    const auto bytes = configuration.password.bytes();
    if (method < XrayShadowsocksMethod::Aes128Gcm ||
        method > XrayShadowsocksMethod::Blake3Chacha20Poly13052022 ||
        bytes.empty() || bytes.size() > 1024U) return false;
    if (method <= XrayShadowsocksMethod::Chacha20IetfPoly1305) return printableUtf8(bytes);

    // Validate canonical padded standard Base64 without decoding secret material.
    // SIP022 AES permits an identity chain; ChaCha20 permits exactly one key.
    const std::size_t keyBytes = method == XrayShadowsocksMethod::Blake3Aes128Gcm2022 ? 16U : 32U;
    const std::size_t keyChars = ((keyBytes + 2U) / 3U) * 4U;
    const std::size_t padding = keyBytes == 16U ? 2U : 1U;
    const auto sextet = [](const std::uint8_t value) -> int {
        if (value >= 'A' && value <= 'Z') return value - 'A';
        if (value >= 'a' && value <= 'z') return value - 'a' + 26;
        if (value >= '0' && value <= '9') return value - '0' + 52;
        if (value == '+') return 62;
        if (value == '/') return 63;
        return -1;
    };
    std::size_t offset = 0U;
    while (offset < bytes.size()) {
        if (bytes.size() - offset < keyChars) return false;
        for (std::size_t index = 0U; index < keyChars - padding; ++index) {
            if (sextet(bytes[offset + index]) < 0) return false;
        }
        for (std::size_t index = keyChars - padding; index < keyChars; ++index) {
            if (bytes[offset + index] != '=') return false;
        }
        const auto tail = sextet(bytes[offset + keyChars - padding - 1U]);
        if ((tail & (keyBytes == 16U ? 0x0f : 0x03)) != 0) return false;
        offset += keyChars;
        if (offset == bytes.size()) return true;
        if (method == XrayShadowsocksMethod::Blake3Chacha20Poly13052022 ||
            bytes[offset++] != ':' || offset == bytes.size()) return false;
    }
    return false;
}

[[nodiscard]] bool hasPemEnvelope(
    const std::span<const std::uint8_t> value,
    const std::span<const std::string_view> labels) noexcept
{
    if (value.empty() || value.size() > 32U * 1024U ||
        std::ranges::find(value, std::uint8_t{0U}) != value.end() ||
        std::ranges::find(value, static_cast<std::uint8_t>('<')) !=
            value.end() ||
        std::ranges::find(value, static_cast<std::uint8_t>('>')) !=
            value.end()) {
        return false;
    }
    const std::string_view text(
        reinterpret_cast<const char*>(value.data()), value.size());
    for (const std::string_view label : labels) {
        const std::string begin = "-----BEGIN " + std::string(label) + "-----";
        const std::string end = "-----END " + std::string(label) + "-----";
        const std::size_t endPosition = text.find(end);
        const std::size_t lastNonWhitespace =
            text.find_last_not_of("\r\n \t");
        if (text.starts_with(begin) &&
            endPosition != std::string_view::npos &&
            lastNonWhitespace != std::string_view::npos &&
            endPosition + end.size() == lastNonWhitespace + 1U) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] bool validOpenVpnControlKey(
    const profile::SecretBytes& value) noexcept
{
    std::string_view text(reinterpret_cast<const char*>(value.bytes().data()), value.size());
    bool begun = false, ended = false;
    std::size_t digits = 0U;
    while (!text.empty()) {
        const auto newline = text.find('\n');
        auto line = text.substr(0U, newline);
        text = newline == std::string_view::npos ? std::string_view{} : text.substr(newline + 1U);
        const auto begin = line.find_first_not_of(" \t\r");
        if (begin == std::string_view::npos) continue;
        line = line.substr(begin, line.find_last_not_of(" \t\r") - begin + 1U);
        if (line.starts_with('#')) continue;
        if (!begun) {
            if (line != "-----BEGIN OpenVPN Static key V1-----") return false;
            begun = true;
        } else if (line == "-----END OpenVPN Static key V1-----") {
            if (ended) return false;
            ended = true;
        } else {
            if (ended || line.size() > 128U) return false;
            for (const char character : line) {
                if (!((character >= '0' && character <= '9') ||
                      (character >= 'a' && character <= 'f') ||
                      (character >= 'A' && character <= 'F'))) return false;
                ++digits;
            }
        }
    }
    return begun && ended && digits == 512U;
}

template <typename Result>
[[nodiscard]] Result preflight(
    const profile::SecretBytes& encoded) noexcept
{
    if (encoded.size() == 0U) {
        return {.error = TypedProtocolConfigurationError::Empty};
    }
    if (encoded.size() > MaximumTypedProtocolConfigurationBytes) {
        return {.error = TypedProtocolConfigurationError::TooLarge};
    }
    return {};
}

} // namespace

bool isValidXrayEntryConfiguration(
    const XrayRealityConfiguration& configuration) noexcept
{
    const auto& endpoint = configuration.endpoint;
    if (!validEndpoint(endpoint) || !validMtu(configuration.mtu)) {
        return false;
    }
    if (configuration.entryProtocol == XrayEntryProtocol::VlessReality) {
        return validUuidBytes(configuration.userId) &&
            !allZero(configuration.realityPublicKey) &&
            isCanonicalWireGuardEndpointHostname(configuration.serverName) &&
            configuration.shortIdBytes <= configuration.shortId.size() &&
            allZero(std::span(configuration.shortId).subspan(configuration.shortIdBytes)) &&
            configuration.fingerprint >= XrayRealityFingerprint::Chrome &&
            configuration.fingerprint <= XrayRealityFingerprint::Randomized &&
            (configuration.flow == XrayRealityFlow::None ||
             configuration.flow == XrayRealityFlow::Vision ||
             configuration.flow == XrayRealityFlow::VisionUdp443) &&
            configuration.network == XrayStreamNetwork::Tcp &&
            configuration.tls && configuration.password.size() == 0U &&
            configuration.vmessSecurity == XrayVmessSecurity::Auto &&
            configuration.shadowsocksMethod == XrayShadowsocksMethod::Aes128Gcm &&
            configuration.websocketHost.empty() &&
            configuration.websocketPath.empty();
    }
    if (configuration.entryProtocol != XrayEntryProtocol::Vmess &&
        configuration.entryProtocol != XrayEntryProtocol::Trojan &&
        configuration.entryProtocol != XrayEntryProtocol::Shadowsocks &&
        configuration.entryProtocol != XrayEntryProtocol::VlessTls) {
        return false;
    }
    if (!allZero(configuration.realityPublicKey) ||
        !allZero(configuration.shortId) || configuration.shortIdBytes != 0U ||
        configuration.fingerprint != XrayRealityFingerprint::Chrome ||
        (configuration.entryProtocol == XrayEntryProtocol::VlessTls
             ? (configuration.flow != XrayRealityFlow::None &&
                configuration.flow != XrayRealityFlow::Vision &&
                configuration.flow != XrayRealityFlow::VisionUdp443)
             : configuration.flow != XrayRealityFlow::Vision) ||
        (configuration.entryProtocol != XrayEntryProtocol::Shadowsocks &&
         configuration.shadowsocksMethod != XrayShadowsocksMethod::Aes128Gcm) ||
        (configuration.tls
             ? !isCanonicalWireGuardEndpointHostname(configuration.serverName)
             : !configuration.serverName.empty())) {
        return false;
    }
    if (configuration.network == XrayStreamNetwork::Tcp) {
        if (!configuration.websocketHost.empty() ||
            !configuration.websocketPath.empty()) {
            return false;
        }
    } else if (configuration.network == XrayStreamNetwork::WebSocket) {
        if ((!configuration.websocketHost.empty() &&
             !isCanonicalWireGuardEndpointHostname(configuration.websocketHost)) ||
            (!configuration.tls && endpoint.hostname &&
             configuration.websocketHost.empty()) ||
            configuration.websocketPath.empty() ||
            configuration.websocketPath.size() > 2048U ||
            configuration.websocketPath.front() != '/' ||
            !std::ranges::all_of(configuration.websocketPath, [](const char value) {
                return value >= 0x20 && value <= 0x7e &&
                    value != '#' && value != '?';
            })) {
            return false;
        }
        const auto isHexDigit = [](const char value) {
            return (value >= '0' && value <= '9') ||
                (value >= 'a' && value <= 'f') ||
                (value >= 'A' && value <= 'F');
        };
        const auto& path = configuration.websocketPath;
        for (std::size_t index = 0U; index < path.size(); ++index) {
            if (path[index] != '%') continue;
            if (path.size() - index < 3U || !isHexDigit(path[index + 1U]) ||
                !isHexDigit(path[index + 2U])) {
                return false;
            }
            index += 2U;
        }
    } else {
        return false;
    }
    if (configuration.entryProtocol == XrayEntryProtocol::Shadowsocks) {
        return !configuration.tls && configuration.serverName.empty() &&
            configuration.network == XrayStreamNetwork::Tcp &&
            allZero(configuration.userId) &&
            configuration.vmessSecurity == XrayVmessSecurity::Auto &&
            validShadowsocksPassword(configuration);
    }
    if (configuration.entryProtocol == XrayEntryProtocol::VlessTls) {
        return configuration.tls && validUuidBytes(configuration.userId) &&
            configuration.password.size() == 0U &&
            configuration.vmessSecurity == XrayVmessSecurity::Auto &&
            (configuration.network == XrayStreamNetwork::Tcp ||
             configuration.flow == XrayRealityFlow::None);
    }
    if (configuration.entryProtocol == XrayEntryProtocol::Vmess) {
        return validUuidBytes(configuration.userId) &&
            configuration.password.size() == 0U &&
            configuration.vmessSecurity >= XrayVmessSecurity::Auto &&
            configuration.vmessSecurity <= XrayVmessSecurity::Chacha20Poly1305;
    }
    return configuration.tls && allZero(configuration.userId) &&
        configuration.vmessSecurity == XrayVmessSecurity::Auto &&
        configuration.password.size() >= 1U &&
        configuration.password.size() <= 1024U &&
        std::ranges::all_of(configuration.password.bytes(), [](const std::uint8_t value) {
            return value >= 0x20U && value <= 0x7eU;
        });
}

profile::SecretBytes encodeXrayEntryConfiguration(
    const XrayRealityConfiguration& configuration)
{
    if (!isValidXrayEntryConfiguration(configuration)) {
        return {};
    }
    XrayCborWriter writer;
    const bool extended = configuration.entryProtocol != XrayEntryProtocol::Vmess &&
        configuration.entryProtocol != XrayEntryProtocol::Trojan;
    writer.head(4U, extended ? 17U : configuration.excludeLan ? 13U : 12U);
    writer.head(0U, extended ? XrayExtendedEntryConfigurationVersion : XrayEntryConfigurationVersion);
    writer.head(0U, static_cast<std::uint8_t>(configuration.entryProtocol));
    writeEndpoint(writer, configuration.endpoint);
    writer.bytes(configuration.entryProtocol == XrayEntryProtocol::Vmess ||
                 configuration.entryProtocol == XrayEntryProtocol::VlessTls ||
                 configuration.entryProtocol == XrayEntryProtocol::VlessReality
        ? std::span<const std::uint8_t>(configuration.userId)
        : std::span<const std::uint8_t>{});
    writer.bytes(configuration.password.bytes());
    writer.text(configuration.serverName);
    writer.head(0U, static_cast<std::uint8_t>(configuration.network));
    writer.boolean(configuration.tls);
    writer.head(0U, configuration.entryProtocol == XrayEntryProtocol::Vmess
        ? static_cast<std::uint8_t>(configuration.vmessSecurity)
        : configuration.entryProtocol == XrayEntryProtocol::Shadowsocks
            ? static_cast<std::uint8_t>(configuration.shadowsocksMethod) : 0U);
    writer.text(configuration.websocketHost);
    writer.text(configuration.websocketPath);
    writer.head(0U, configuration.mtu);
    if (extended) {
        writer.boolean(configuration.excludeLan);
        writer.head(0U, static_cast<std::uint8_t>(configuration.flow));
        writer.bytes(configuration.entryProtocol == XrayEntryProtocol::VlessReality
            ? std::span<const std::uint8_t>(configuration.realityPublicKey)
            : std::span<const std::uint8_t>{});
        writer.bytes(std::span(configuration.shortId).first(configuration.shortIdBytes));
        writer.head(0U, static_cast<std::uint8_t>(configuration.fingerprint));
    } else if (configuration.excludeLan) {
        writer.boolean(true);
    }
    return writer.take();
}

bool isValidHysteria2Configuration(const Hysteria2Configuration& configuration) noexcept
{
    return validEndpoint(configuration.endpoint) && validMtu(configuration.mtu) &&
        (configuration.rawAuth ? configuration.user.empty()
                               : canonicalAsciiIdentifier(configuration.user, 128U)) &&
        configuration.password.size() >= 1U && configuration.password.size() <= 256U &&
        std::ranges::all_of(configuration.password.bytes(), [](const std::uint8_t byte) {
            return byte >= 0x20U && byte <= 0x7eU;
        }) && isCanonicalWireGuardEndpointHostname(configuration.serverName) &&
        ((configuration.tlsMode == Hysteria2TlsMode::SystemTrust &&
          !configuration.certificateSha256) ||
         (configuration.tlsMode == Hysteria2TlsMode::PinnedSelfSigned &&
          configuration.certificateSha256 && !allZero(*configuration.certificateSha256)));
}

profile::SecretBytes encodeHysteria2Configuration(const Hysteria2Configuration& configuration)
{
    if (!isValidHysteria2Configuration(configuration)) return {};
    XrayCborWriter writer;
    writer.head(4U, configuration.rawAuth ? 10U : 9U);
    writer.head(0U, configuration.rawAuth ? Hysteria2RawAuthConfigurationVersion : Hysteria2ConfigurationVersion);
    writeEndpoint(writer, configuration.endpoint);
    writer.text(configuration.user);
    writer.bytes(configuration.password.bytes());
    writer.text(configuration.serverName);
    writer.head(0U, static_cast<std::uint8_t>(configuration.tlsMode));
    if (configuration.certificateSha256) writer.bytes(*configuration.certificateSha256);
    else writer.null();
    writer.head(0U, configuration.mtu);
    writer.boolean(configuration.excludeLan);
    if (configuration.rawAuth) writer.boolean(true);
    return writer.take();
}

bool isValidAmneziaWireGuardObfuscation(
    const AmneziaWireGuardObfuscation& obfuscation) noexcept
{
    if (obfuscation.version != AmneziaWireGuardConfigurationVersionV1 &&
        obfuscation.version != AmneziaWireGuardConfigurationVersionV2) {
        return false;
    }
    const bool validBounds = obfuscation.junkPacketCount <= 128U &&
        obfuscation.junkPacketMinimumSize <= 1280U &&
        obfuscation.junkPacketMaximumSize <= 1280U &&
        obfuscation.junkPacketMinimumSize <=
            obfuscation.junkPacketMaximumSize &&
        obfuscation.initiationPadding <= 1132U &&
        obfuscation.responsePadding <= 1188U &&
        obfuscation.cookiePadding <= 1216U &&
        obfuscation.dataPadding <= 1280U &&
        (obfuscation.version == AmneziaWireGuardConfigurationVersionV2 ||
         (obfuscation.cookiePadding == 0U &&
          obfuscation.dataPadding == 0U));
    std::array<std::uint32_t, 4U> headers = obfuscation.messageHeaders;
    std::ranges::sort(headers);
    return validBounds && headers.front() != 0U &&
        std::ranges::adjacent_find(headers) == headers.end();
}

AmneziaWireGuardConfigurationResult parseAmneziaWireGuardConfiguration(
    const profile::SecretBytes& encoded) noexcept
{
    auto initial = preflight<AmneziaWireGuardConfigurationResult>(encoded);
    if (initial.error != TypedProtocolConfigurationError::None) {
        return initial;
    }
    try {
        CborReader reader(encoded.bytes());
        std::uint64_t version = 0U;
        std::vector<std::uint8_t> wireGuardBytes;
        if (!reader.readArray(3U) ||
            !reader.readUnsigned(
                (std::numeric_limits<std::uint32_t>::max)(), version) ||
            version == 0U ||
            !reader.readBytes(1U, MaximumWireGuardConfigurationBytes,
                              wireGuardBytes) ||
            !reader.readArray(11U)) {
            return {.error = TypedProtocolConfigurationError::Malformed};
        }
        AmneziaWireGuardObfuscation obfuscation{
            .version = static_cast<std::uint32_t>(version),
        };
        std::array<std::uint64_t, 11U> values{};
        for (std::uint64_t& value : values) {
            if (!reader.readUnsigned(
                    (std::numeric_limits<std::uint32_t>::max)(), value)) {
                return {.error = TypedProtocolConfigurationError::Malformed};
            }
        }
        if (!reader.complete()) {
            return {.error = TypedProtocolConfigurationError::Malformed};
        }
        if (version != AmneziaWireGuardConfigurationVersionV1 &&
            version != AmneziaWireGuardConfigurationVersionV2) {
            return {
                .error = TypedProtocolConfigurationError::UnsupportedVersion,
            };
        }
        obfuscation.junkPacketCount = static_cast<std::uint32_t>(values[0]);
        obfuscation.junkPacketMinimumSize =
            static_cast<std::uint32_t>(values[1]);
        obfuscation.junkPacketMaximumSize =
            static_cast<std::uint32_t>(values[2]);
        obfuscation.initiationPadding =
            static_cast<std::uint32_t>(values[3]);
        obfuscation.responsePadding =
            static_cast<std::uint32_t>(values[4]);
        obfuscation.cookiePadding = static_cast<std::uint32_t>(values[5]);
        obfuscation.dataPadding = static_cast<std::uint32_t>(values[6]);
        for (std::size_t index = 0U; index < 4U; ++index) {
            obfuscation.messageHeaders[index] =
                static_cast<std::uint32_t>(values[7U + index]);
        }

        if (!isValidAmneziaWireGuardObfuscation(obfuscation)) {
            return {
                .error = TypedProtocolConfigurationError::InvalidObfuscation,
            };
        }

        auto wireGuard = parseWireGuardConfiguration(
            profile::SecretBytes(std::move(wireGuardBytes)));
        if (!wireGuard.parsed()) {
            return {
                .error = TypedProtocolConfigurationError::InvalidCredential,
            };
        }
        return {
            .configuration = AmneziaWireGuardConfiguration{
                .wireGuard = std::move(*wireGuard.configuration),
                .obfuscation = std::move(obfuscation),
            },
        };
    } catch (...) {
        return {.error = TypedProtocolConfigurationError::Malformed};
    }
}

XrayRealityConfigurationResult parseXrayRealityConfiguration(
    const profile::SecretBytes& encoded) noexcept
{
    auto initial = preflight<XrayRealityConfigurationResult>(encoded);
    if (initial.error != TypedProtocolConfigurationError::None) {
        return initial;
    }
    try {
        CborReader reader(encoded.bytes());
        std::uint64_t version = 0U;
        XrayRealityConfiguration configuration;
        std::size_t fields = 0U;
        if (!reader.readArrayLength(9U, 17U, fields) ||
            !reader.readUnsigned(255U, version)) {
            return {.error = TypedProtocolConfigurationError::Malformed};
        }
        if (version != XrayRealityConfigurationVersion &&
            version != XrayEntryConfigurationVersion &&
            version != XrayExtendedEntryConfigurationVersion) {
            return {.error = TypedProtocolConfigurationError::UnsupportedVersion};
        }
        if (version == XrayEntryConfigurationVersion || version == XrayExtendedEntryConfigurationVersion) {
            const bool extended = version == XrayExtendedEntryConfigurationVersion;
            std::uint64_t protocol = 0U;
            std::uint64_t network = 0U;
            std::uint64_t cipher = 0U;
            std::uint64_t mtu = 0U;
            std::vector<std::uint8_t> uuid;
            if ((extended ? fields != 17U : (fields != 12U && fields != 13U)) ||
                !reader.readUnsigned(5U, protocol) ||
                (extended ? (protocol != 1U && protocol != 4U && protocol != 5U)
                          : (protocol != 2U && protocol != 3U)) ||
                !readEndpoint(reader, configuration.endpoint) ||
                !reader.readBytes(0U, 16U, uuid) ||
                !reader.readSecretBytes(1024U, configuration.password) ||
                !reader.readText(0U, MaximumWireGuardEndpointHostnameBytes,
                                 configuration.serverName) ||
                !reader.readUnsigned(2U, network) || network == 0U ||
                !reader.readBoolean(configuration.tls) ||
                !reader.readUnsigned(extended ? 6U : 3U, cipher) ||
                !reader.readText(0U, MaximumWireGuardEndpointHostnameBytes,
                                 configuration.websocketHost) ||
                !reader.readText(0U, 2048U, configuration.websocketPath) ||
                !reader.readUnsigned(9000U, mtu) ||
                ((extended || fields == 13U) && !reader.readBoolean(configuration.excludeLan))) {
                return {.error = TypedProtocolConfigurationError::Malformed};
            }
            configuration.entryProtocol = static_cast<XrayEntryProtocol>(protocol);
            configuration.network = static_cast<XrayStreamNetwork>(network);
            configuration.mtu = static_cast<std::uint16_t>(mtu);
            if (extended) {
                std::uint64_t flow = 0U, fingerprint = 0U;
                std::vector<std::uint8_t> publicKey, shortId;
                if (!reader.readUnsigned(2U, flow) ||
                    !reader.readBytes(0U, 32U, publicKey) ||
                    !reader.readBytes(0U, 8U, shortId) ||
                    !reader.readUnsigned(6U, fingerprint) || fingerprint == 0U ||
                    (protocol == 1U ? publicKey.size() != 32U
                                    : (!publicKey.empty() || !shortId.empty()))) {
                    return {.error = TypedProtocolConfigurationError::Malformed};
                }
                configuration.flow = static_cast<XrayRealityFlow>(flow);
                configuration.fingerprint = static_cast<XrayRealityFingerprint>(fingerprint);
                std::ranges::copy(publicKey, configuration.realityPublicKey.begin());
                std::ranges::copy(shortId, configuration.shortId.begin());
                configuration.shortIdBytes = shortId.size();
            }
            if (!reader.complete()) return {.error = TypedProtocolConfigurationError::Malformed};
            if (configuration.entryProtocol == XrayEntryProtocol::Vmess ||
                configuration.entryProtocol == XrayEntryProtocol::VlessTls ||
                configuration.entryProtocol == XrayEntryProtocol::VlessReality) {
                if (uuid.size() != configuration.userId.size() ||
                    (protocol == 2U ? cipher == 0U : cipher != 0U) ||
                    configuration.password.size() != 0U) {
                    return {.error = TypedProtocolConfigurationError::InvalidCredential};
                }
                std::ranges::copy(uuid, configuration.userId.begin());
                if (protocol == 2U) configuration.vmessSecurity = static_cast<XrayVmessSecurity>(cipher);
            } else if (configuration.entryProtocol == XrayEntryProtocol::Shadowsocks) {
                if (!uuid.empty() || cipher == 0U) {
                    return {.error = TypedProtocolConfigurationError::InvalidCredential};
                }
                configuration.shadowsocksMethod = static_cast<XrayShadowsocksMethod>(cipher);
            } else if (!uuid.empty() || cipher != 0U) {
                return {.error = TypedProtocolConfigurationError::InvalidCredential};
            }
            if (!isValidXrayEntryConfiguration(configuration)) {
                return {.error = TypedProtocolConfigurationError::InvalidPolicy};
            }
            return {.configuration = std::move(configuration)};
        }
        std::vector<std::uint8_t> shortId;
        std::uint64_t fingerprint = 0U;
        std::uint64_t flow = 0U;
        std::uint64_t mtu = 0U;
        if ((fields != 9U && fields != 10U) ||
            !readEndpoint(reader, configuration.endpoint) ||
            !reader.readFixedBytes(configuration.userId) ||
            !reader.readFixedBytes(configuration.realityPublicKey) ||
            !reader.readText(3U, MaximumWireGuardEndpointHostnameBytes,
                             configuration.serverName) ||
            !reader.readBytes(4U, 8U, shortId) ||
            !reader.readUnsigned(6U, fingerprint) || fingerprint == 0U ||
            !reader.readUnsigned(2U, flow) || flow == 0U ||
            !reader.readUnsigned(9000U, mtu) ||
            (fields == 10U && !reader.readBoolean(configuration.excludeLan)) || !reader.complete()) {
            return {.error = TypedProtocolConfigurationError::Malformed};
        }
        if (!validUuidBytes(configuration.userId) ||
            allZero(configuration.realityPublicKey)) {
            return {
                .error = TypedProtocolConfigurationError::InvalidCredential,
            };
        }
        if (!isCanonicalWireGuardEndpointHostname(configuration.serverName) ||
            !validMtu(mtu)) {
            return {.error = TypedProtocolConfigurationError::InvalidPolicy};
        }
        std::ranges::copy(shortId, configuration.shortId.begin());
        configuration.shortIdBytes = shortId.size();
        configuration.fingerprint =
            static_cast<XrayRealityFingerprint>(fingerprint);
        configuration.flow = static_cast<XrayRealityFlow>(flow);
        configuration.mtu = static_cast<std::uint16_t>(mtu);
        return {.configuration = std::move(configuration)};
    } catch (...) {
        return {.error = TypedProtocolConfigurationError::Malformed};
    }
}

Hysteria2ConfigurationResult parseHysteria2Configuration(
    const profile::SecretBytes& encoded) noexcept
{
    auto initial = preflight<Hysteria2ConfigurationResult>(encoded);
    if (initial.error != TypedProtocolConfigurationError::None) {
        return initial;
    }
    try {
        CborReader reader(encoded.bytes());
        std::uint64_t version = 0U;
        Hysteria2Configuration configuration;
        std::uint64_t tlsMode = 0U;
        std::uint64_t mtu = 0U;
        std::size_t fields = 0U;
        if (!reader.readArrayLength(9U, 10U, fields) || !reader.readUnsigned(255U, version) ||
            !((version == Hysteria2ConfigurationVersion && fields == 9U) ||
              (version == Hysteria2RawAuthConfigurationVersion && fields == 10U)) ||
            !readEndpoint(reader, configuration.endpoint) ||
            !reader.readText(version == Hysteria2ConfigurationVersion ? 1U : 0U, 128U, configuration.user) ||
            !reader.readSecretBytes(256U, configuration.password) ||
            !reader.readText(3U, MaximumWireGuardEndpointHostnameBytes,
                             configuration.serverName) ||
            !reader.readUnsigned(2U, tlsMode) || tlsMode == 0U) {
            return {.error = version > 1U
                    ? TypedProtocolConfigurationError::UnsupportedVersion
                    : TypedProtocolConfigurationError::Malformed};
        }
        if (reader.nextIsNull()) {
            if (!reader.readNull()) {
                return {.error = TypedProtocolConfigurationError::Malformed};
            }
        } else {
            std::array<std::uint8_t, 32U> pin{};
            if (!reader.readFixedBytes(pin) || allZero(pin)) {
                return {
                    .error = TypedProtocolConfigurationError::InvalidTlsIdentity,
                };
            }
            configuration.certificateSha256 = pin;
        }
        if (!reader.readUnsigned(9000U, mtu) ||
            !reader.readBoolean(configuration.excludeLan) ||
            (version == Hysteria2RawAuthConfigurationVersion &&
             (!reader.readBoolean(configuration.rawAuth) || !configuration.rawAuth)) ||
            !reader.complete()) {
            return {.error = TypedProtocolConfigurationError::Malformed};
        }
        configuration.tlsMode = static_cast<Hysteria2TlsMode>(tlsMode);
        configuration.mtu = static_cast<std::uint16_t>(mtu);
        const bool validPassword = std::ranges::all_of(
            configuration.password.bytes(),
            [](const std::uint8_t byte) {
                return byte >= 0x20U && byte <= 0x7eU;
            });
        if ((configuration.rawAuth ? !configuration.user.empty()
                                  : !canonicalAsciiIdentifier(configuration.user, 128U)) ||
            !validPassword || configuration.password.size() == 0U) {
            return {
                .error = TypedProtocolConfigurationError::InvalidCredential,
            };
        }
        if (!isCanonicalWireGuardEndpointHostname(configuration.serverName) ||
            !validMtu(mtu) ||
            (configuration.tlsMode == Hysteria2TlsMode::SystemTrust &&
             configuration.certificateSha256.has_value()) ||
            (configuration.tlsMode == Hysteria2TlsMode::PinnedSelfSigned &&
             !configuration.certificateSha256.has_value())) {
            return {
                .error = TypedProtocolConfigurationError::InvalidTlsIdentity,
            };
        }
        return {.configuration = std::move(configuration)};
    } catch (...) {
        return {.error = TypedProtocolConfigurationError::Malformed};
    }
}

OpenVpnConfigurationResult parseOpenVpnConfiguration(
    const profile::SecretBytes& encoded) noexcept
{
    auto initial = preflight<OpenVpnConfigurationResult>(encoded);
    if (initial.error != TypedProtocolConfigurationError::None) {
        return initial;
    }
    try {
        CborReader reader(encoded.bytes());
        std::uint64_t version = 0U;
        std::uint64_t transport = 0U;
        std::uint64_t mtu = 0U;
        std::size_t fields = 0U;
        OpenVpnConfiguration configuration;
        std::vector<std::uint8_t> ca;
        std::vector<std::uint8_t> certificate;
        std::vector<std::uint8_t> privateKey;
        std::vector<std::uint8_t> password;
        if (!reader.readArrayLength(10U, 13U, fields) ||
            !reader.readUnsigned(255U, version) ||
            !((version == OpenVpnConfigurationVersionV1 && fields == 10U) ||
              (version == OpenVpnConfigurationVersion && fields == 13U)) ||
            !readEndpoint(reader, configuration.endpoint) ||
            !reader.readUnsigned(2U, transport) || transport == 0U ||
            !reader.readBytes(64U, 32U * 1024U, ca) ||
            !reader.readBytes(64U, 32U * 1024U, certificate) ||
            !reader.readBytes(64U, 32U * 1024U, privateKey)) {
            return {.error = version > OpenVpnConfigurationVersion
                    ? TypedProtocolConfigurationError::UnsupportedVersion
                    : TypedProtocolConfigurationError::Malformed};
        }
        if (reader.nextIsNull()) {
            if (!reader.readNull()) {
                return {.error = TypedProtocolConfigurationError::Malformed};
            }
        } else {
            std::string username;
            if (!reader.readText(1U, 128U, username)) {
                return {.error = TypedProtocolConfigurationError::Malformed};
            }
            configuration.username = std::move(username);
        }
        if (reader.nextIsNull()) {
            if (!reader.readNull()) {
                return {.error = TypedProtocolConfigurationError::Malformed};
            }
        } else if (!reader.readBytes(1U, 256U, password)) {
            return {.error = TypedProtocolConfigurationError::Malformed};
        } else {
            configuration.password.emplace(std::move(password));
        }
        if (!reader.readText(1U, MaximumWireGuardEndpointHostnameBytes,
                             configuration.serverName) ||
            !reader.readUnsigned(9000U, mtu)) {
            return {.error = TypedProtocolConfigurationError::Malformed};
        }
        if (version == OpenVpnConfigurationVersion) {
            auto readControlKey = [&reader](std::optional<profile::SecretBytes>& target) {
                if (reader.nextIsNull()) return reader.readNull();
                std::vector<std::uint8_t> bytes;
                if (!reader.readBytes(64U, 8192U, bytes)) return false;
                target.emplace(std::move(bytes));
                return true;
            };
            std::uint64_t direction = 0U;
            if (!readControlKey(configuration.tlsAuthKey) ||
                !readControlKey(configuration.tlsCryptKey)) {
                return {.error = TypedProtocolConfigurationError::Malformed};
            }
            if (reader.nextIsNull()) {
                if (!reader.readNull()) return {.error = TypedProtocolConfigurationError::Malformed};
            } else {
                if (!reader.readUnsigned(1U, direction)) {
                    return {.error = TypedProtocolConfigurationError::Malformed};
                }
                configuration.tlsAuthDirection = static_cast<std::uint8_t>(direction);
            }
            if ((configuration.tlsAuthKey && configuration.tlsCryptKey) ||
                (configuration.tlsAuthKey.has_value() != configuration.tlsAuthDirection.has_value()) ||
                (configuration.tlsAuthDirection && *configuration.tlsAuthDirection != 1U) ||
                (configuration.tlsAuthKey && !validOpenVpnControlKey(*configuration.tlsAuthKey)) ||
                (configuration.tlsCryptKey && !validOpenVpnControlKey(*configuration.tlsCryptKey))) {
                return {.error = TypedProtocolConfigurationError::InvalidCredential};
            }
        }
        if (!reader.complete()) {
            return {.error = TypedProtocolConfigurationError::Malformed};
        }

        static constexpr std::array CertificateLabels{
            std::string_view{"CERTIFICATE"},
        };
        static constexpr std::array PrivateKeyLabels{
            std::string_view{"PRIVATE KEY"},
            std::string_view{"RSA PRIVATE KEY"},
            std::string_view{"EC PRIVATE KEY"},
        };
        if (!hasPemEnvelope(ca, CertificateLabels) ||
            !hasPemEnvelope(certificate, CertificateLabels) ||
            !hasPemEnvelope(privateKey, PrivateKeyLabels) ||
            std::search(
                privateKey.begin(), privateKey.end(),
                reinterpret_cast<const std::uint8_t*>("ENCRYPTED"),
                reinterpret_cast<const std::uint8_t*>("ENCRYPTED") + 9U) !=
                privateKey.end()) {
            return {
                .error = TypedProtocolConfigurationError::InvalidCredential,
            };
        }
        if (configuration.username.has_value() !=
                configuration.password.has_value() ||
            (configuration.username &&
             !canonicalAsciiIdentifier(*configuration.username, 128U)) ||
            (configuration.password &&
             !std::ranges::all_of(
                 configuration.password->bytes(),
                 [](const std::uint8_t byte) {
                     return byte >= 0x20U && byte <= 0x7eU;
                 }))) {
            return {
                .error = TypedProtocolConfigurationError::InvalidCredential,
            };
        }
        const bool safeServerName = configuration.serverName.find('@') == std::string::npos &&
            canonicalAsciiIdentifier(configuration.serverName, MaximumWireGuardEndpointHostnameBytes);
        if (!(version == OpenVpnConfigurationVersionV1
                ? isCanonicalWireGuardEndpointHostname(configuration.serverName)
                : safeServerName) ||
            !validMtu(mtu)) {
            return {.error = TypedProtocolConfigurationError::InvalidPolicy};
        }
        configuration.transport = static_cast<OpenVpnTransport>(transport);
        configuration.caCertificatePem = profile::SecretBytes(std::move(ca));
        configuration.clientCertificatePem =
            profile::SecretBytes(std::move(certificate));
        configuration.clientPrivateKeyPem =
            profile::SecretBytes(std::move(privateKey));
        configuration.mtu = static_cast<std::uint16_t>(mtu);
        return {.configuration = std::move(configuration)};
    } catch (...) {
        return {.error = TypedProtocolConfigurationError::Malformed};
    }
}

std::string_view typedProtocolConfigurationErrorCode(
    const TypedProtocolConfigurationError error) noexcept
{
    switch (error) {
    case TypedProtocolConfigurationError::None:
        return "none";
    case TypedProtocolConfigurationError::Empty:
        return "empty";
    case TypedProtocolConfigurationError::TooLarge:
        return "too_large";
    case TypedProtocolConfigurationError::Malformed:
        return "malformed";
    case TypedProtocolConfigurationError::UnsupportedVersion:
        return "unsupported_version";
    case TypedProtocolConfigurationError::InvalidEndpoint:
        return "invalid_endpoint";
    case TypedProtocolConfigurationError::InvalidCredential:
        return "invalid_credential";
    case TypedProtocolConfigurationError::InvalidTlsIdentity:
        return "invalid_tls_identity";
    case TypedProtocolConfigurationError::InvalidObfuscation:
        return "invalid_obfuscation";
    case TypedProtocolConfigurationError::InvalidPolicy:
        return "invalid_policy";
    }
    return "unknown";
}

} // namespace devour::agent
