#include "agent/AmneziaWireGuardQuickConfig.h"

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
    const auto converted =
        std::to_chars(buffer.data(), buffer.data() + buffer.size(),
                      value, base);
    if (converted.ec != std::errc{}) {
        throw std::runtime_error("unable to render numeric VPN field");
    }
    output.insert(output.end(), buffer.data(), converted.ptr);
}

void appendBase64(std::vector<std::uint8_t>& output,
                  const std::span<const std::uint8_t> input)
{
    static constexpr std::string_view Alphabet =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (std::size_t offset = 0U; offset < input.size(); offset += 3U) {
        const std::uint32_t first = input[offset];
        const std::uint32_t second = offset + 1U < input.size()
            ? input[offset + 1U]
            : 0U;
        const std::uint32_t third = offset + 2U < input.size()
            ? input[offset + 2U]
            : 0U;
        const std::uint32_t block =
            (first << 16U) | (second << 8U) | third;
        output.push_back(static_cast<std::uint8_t>(
            Alphabet[(block >> 18U) & 0x3fU]));
        output.push_back(static_cast<std::uint8_t>(
            Alphabet[(block >> 12U) & 0x3fU]));
        output.push_back(offset + 1U < input.size()
            ? static_cast<std::uint8_t>(
                  Alphabet[(block >> 6U) & 0x3fU])
            : static_cast<std::uint8_t>('='));
        output.push_back(offset + 2U < input.size()
            ? static_cast<std::uint8_t>(Alphabet[block & 0x3fU])
            : static_cast<std::uint8_t>('='));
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

template <typename Range, typename Render>
void appendList(std::vector<std::uint8_t>& output,
                const Range& values,
                Render render)
{
    for (std::size_t index = 0U; index < values.size(); ++index) {
        if (index != 0U) {
            append(output, ", ");
        }
        render(output, values[index]);
    }
}

void appendEndpoint(std::vector<std::uint8_t>& output,
                    const WireGuardPeerConfiguration& peer)
{
    if (peer.endpointHostname) {
        append(output, *peer.endpointHostname);
    } else if (peer.endpoint.address.family ==
               WireGuardAddressFamily::Ipv6) {
        output.push_back('[');
        appendIpAddress(output, peer.endpoint.address);
        output.push_back(']');
    } else {
        appendIpAddress(output, peer.endpoint.address);
    }
    output.push_back(':');
    appendUnsigned(output, peer.endpoint.port);
}

void appendNumberLine(std::vector<std::uint8_t>& output,
                      const std::string_view name,
                      const std::uint64_t value)
{
    append(output, name);
    append(output, " = ");
    appendUnsigned(output, value);
    output.push_back('\n');
}

} // namespace

profile::SecretBytes renderAmneziaWireGuardQuickConfig(
    const AmneziaWireGuardConfiguration& configuration)
{
    const WireGuardInterfaceConfiguration& interface =
        configuration.wireGuard.interfaceConfiguration;
    const WireGuardPeerConfiguration& peer =
        configuration.wireGuard.peer;
    std::vector<std::uint8_t> output;
    output.reserve(2048U);

    append(output, "[Interface]\nPrivateKey = ");
    appendBase64(output, interface.privateKey.bytes());
    append(output, "\nAddress = ");
    appendList(output, interface.addresses, appendPrefix);
    output.push_back('\n');
    if (!interface.dnsServers.empty()) {
        append(output, "DNS = ");
        appendList(output, interface.dnsServers, appendIpAddress);
        output.push_back('\n');
    }
    if (interface.listenPort != 0U) {
        appendNumberLine(output, "ListenPort", interface.listenPort);
    }
    appendNumberLine(output, "MTU", interface.mtu);

    const AmneziaWireGuardObfuscation& obfuscation =
        configuration.obfuscation;
    appendNumberLine(output, "Jc", obfuscation.junkPacketCount);
    appendNumberLine(output, "Jmin", obfuscation.junkPacketMinimumSize);
    appendNumberLine(output, "Jmax", obfuscation.junkPacketMaximumSize);
    appendNumberLine(output, "S1", obfuscation.initiationPadding);
    appendNumberLine(output, "S2", obfuscation.responsePadding);
    if (obfuscation.version ==
        AmneziaWireGuardConfigurationVersionV2) {
        appendNumberLine(output, "S3", obfuscation.cookiePadding);
        appendNumberLine(output, "S4", obfuscation.dataPadding);
    }
    for (std::size_t index = 0U;
         index < obfuscation.messageHeaders.size(); ++index) {
        output.push_back('H');
        appendUnsigned(output, index + 1U);
        append(output, " = ");
        appendUnsigned(output, obfuscation.messageHeaders[index]);
        output.push_back('\n');
    }

    append(output, "\n[Peer]\nPublicKey = ");
    appendBase64(output, peer.publicKey);
    output.push_back('\n');
    if (peer.presharedKey) {
        append(output, "PresharedKey = ");
        appendBase64(output, peer.presharedKey->bytes());
        output.push_back('\n');
    }
    append(output, "AllowedIPs = ");
    appendList(output, peer.allowedNetworks, appendPrefix);
    append(output, "\nEndpoint = ");
    appendEndpoint(output, peer);
    output.push_back('\n');
    if (peer.persistentKeepaliveSeconds != 0U) {
        appendNumberLine(
            output, "PersistentKeepalive",
            peer.persistentKeepaliveSeconds);
    }
    return profile::SecretBytes(std::move(output));
}

} // namespace devour::agent
