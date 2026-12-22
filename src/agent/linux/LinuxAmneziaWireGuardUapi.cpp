#include "agent/linux/LinuxAmneziaWireGuardUapi.h"

#include <array>
#include <charconv>
#include <span>
#include <stdexcept>
#include <string_view>
#include <vector>

namespace devour::agent {
namespace {

void append(std::vector<std::uint8_t>& output,
            const std::string_view value)
{
    output.insert(output.end(), value.begin(), value.end());
}

void appendUnsigned(std::vector<std::uint8_t>& output,
                    const std::uint64_t value,
                    const int base = 10)
{
    std::array<char, 32U> buffer{};
    const auto converted = std::to_chars(
        buffer.data(), buffer.data() + buffer.size(), value, base);
    if (converted.ec != std::errc{}) {
        throw std::runtime_error("unable to render AmneziaWG UAPI number");
    }
    output.insert(output.end(), buffer.data(), converted.ptr);
}

void appendHex(std::vector<std::uint8_t>& output,
               const std::span<const std::uint8_t> bytes)
{
    static constexpr std::string_view Digits = "0123456789abcdef";
    for (const std::uint8_t byte : bytes) {
        output.push_back(static_cast<std::uint8_t>(Digits[byte >> 4U]));
        output.push_back(static_cast<std::uint8_t>(Digits[byte & 0x0fU]));
    }
}

void appendIpAddress(std::vector<std::uint8_t>& output,
                     const WireGuardIpAddress& address)
{
    if (address.family == WireGuardAddressFamily::Ipv4) {
        for (std::size_t index = 0U; index < 4U; ++index) {
            if (index != 0U) {
                output.push_back('.');
            }
            appendUnsigned(output, address.bytes[index]);
        }
        return;
    }

    for (std::size_t group = 0U; group < 8U; ++group) {
        if (group != 0U) {
            output.push_back(':');
        }
        const std::uint16_t value = static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(address.bytes[group * 2U]) << 8U) |
            address.bytes[group * 2U + 1U]);
        appendUnsigned(output, value, 16);
    }
}

void appendPrefix(std::vector<std::uint8_t>& output,
                  const WireGuardIpPrefix& prefix)
{
    appendIpAddress(output, prefix.address);
    output.push_back('/');
    appendUnsigned(output, prefix.prefixLength);
}

void appendEndpoint(std::vector<std::uint8_t>& output,
                    const WireGuardEndpoint& endpoint)
{
    if (endpoint.address.family == WireGuardAddressFamily::Ipv6) {
        output.push_back('[');
        appendIpAddress(output, endpoint.address);
        output.push_back(']');
    } else {
        appendIpAddress(output, endpoint.address);
    }
    output.push_back(':');
    appendUnsigned(output, endpoint.port);
}

void appendNumberLine(std::vector<std::uint8_t>& output,
                      const std::string_view name,
                      const std::uint64_t value)
{
    append(output, name);
    output.push_back('=');
    appendUnsigned(output, value);
    output.push_back('\n');
}

void appendKeyLine(std::vector<std::uint8_t>& output,
                   const std::string_view name,
                   const std::span<const std::uint8_t> key)
{
    if (key.size() != WireGuardKeyBytes) {
        throw std::invalid_argument("invalid AmneziaWG UAPI key length");
    }
    append(output, name);
    output.push_back('=');
    appendHex(output, key);
    output.push_back('\n');
}

} // namespace

profile::SecretBytes renderLinuxAmneziaWireGuardUapiSet(
    const AmneziaWireGuardConfiguration& configuration,
    const WireGuardEndpoint& resolvedEndpoint,
    const std::uint32_t firewallMark)
{
    const auto version = configuration.obfuscation.version;
    if ((version != AmneziaWireGuardConfigurationVersionV1 &&
         version != AmneziaWireGuardConfigurationVersionV2) ||
        !isValidWireGuardEndpointAddress(resolvedEndpoint.address) ||
        resolvedEndpoint.port == 0U || firewallMark == 0U) {
        throw std::invalid_argument("invalid AmneziaWG UAPI configuration");
    }

    const auto& interface =
        configuration.wireGuard.interfaceConfiguration;
    const auto& peer = configuration.wireGuard.peer;
    const auto& obfuscation = configuration.obfuscation;
    std::vector<std::uint8_t> output;
    output.reserve(2048U);

    append(output, "set=1\n");
    appendKeyLine(output, "private_key", interface.privateKey.bytes());
    if (interface.listenPort != 0U) {
        appendNumberLine(output, "listen_port", interface.listenPort);
    }
    appendNumberLine(output, "fwmark", firewallMark);
    append(output, "replace_peers=true\n");
    appendNumberLine(output, "jc", obfuscation.junkPacketCount);
    appendNumberLine(output, "jmin", obfuscation.junkPacketMinimumSize);
    appendNumberLine(output, "jmax", obfuscation.junkPacketMaximumSize);
    appendNumberLine(output, "s1", obfuscation.initiationPadding);
    appendNumberLine(output, "s2", obfuscation.responsePadding);
    if (version == AmneziaWireGuardConfigurationVersionV2) {
        appendNumberLine(output, "s3", obfuscation.cookiePadding);
        appendNumberLine(output, "s4", obfuscation.dataPadding);
    }
    for (std::size_t index = 0U;
         index < obfuscation.messageHeaders.size(); ++index) {
        output.push_back('h');
        appendUnsigned(output, index + 1U);
        output.push_back('=');
        appendUnsigned(output, obfuscation.messageHeaders[index]);
        output.push_back('\n');
    }

    appendKeyLine(output, "public_key", peer.publicKey);
    if (peer.presharedKey) {
        appendKeyLine(output, "preshared_key",
                      peer.presharedKey->bytes());
    }
    append(output, "endpoint=");
    appendEndpoint(output, resolvedEndpoint);
    output.push_back('\n');
    if (peer.persistentKeepaliveSeconds != 0U) {
        appendNumberLine(output, "persistent_keepalive_interval",
                         peer.persistentKeepaliveSeconds);
    }
    append(output, "replace_allowed_ips=true\n");
    for (const auto& allowed : peer.allowedNetworks) {
        append(output, "allowed_ip=");
        appendPrefix(output, allowed);
        output.push_back('\n');
    }
    output.push_back('\n');
    return profile::SecretBytes(std::move(output));
}

profile::SecretBytes renderLinuxAmneziaWireGuardUapiKeepalive(
    const std::array<std::uint8_t, WireGuardKeyBytes>& peerKey, const std::uint16_t interval)
{
    std::vector<std::uint8_t> output;
    append(output, "set=1\n");
    appendKeyLine(output, "public_key", peerKey);
    append(output, "update_only=true\n");
    appendNumberLine(output, "persistent_keepalive_interval", interval);
    output.push_back('\n');
    return profile::SecretBytes(std::move(output));
}

profile::SecretBytes renderLinuxAmneziaWireGuardUapiClear()
{
    std::vector<std::uint8_t> output;
    output.reserve(128U);
    append(output, "set=1\nprivate_key=");
    output.insert(output.end(), WireGuardKeyBytes * 2U, '0');
    append(output, "\nreplace_peers=true\n\n");
    return profile::SecretBytes(std::move(output));
}

} // namespace devour::agent
