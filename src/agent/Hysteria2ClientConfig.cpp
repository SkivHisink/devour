#include "agent/Hysteria2ClientConfig.h"
#ifdef _WIN32
#include "agent/windows/WindowsUserspaceRuntimeSupport.h"
#endif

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
        throw std::runtime_error("unable to render Hysteria numeric field");
    }
    output.insert(output.end(), buffer.data(), converted.ptr);
}

void appendIp(std::vector<std::uint8_t>& output,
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

    // A full, uncompressed representation is deliberately used. It is
    // canonical for this renderer and avoids implementing ambiguous ::
    // compression at a security boundary.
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

void appendEndpoint(std::vector<std::uint8_t>& output,
                    const WireGuardEndpoint& endpoint)
{
    if (endpoint.address.family == WireGuardAddressFamily::Ipv6) {
        output.push_back('[');
        appendIp(output, endpoint.address);
        output.push_back(']');
    } else {
        appendIp(output, endpoint.address);
    }
    output.push_back(':');
    appendUnsigned(output, endpoint.port);
}

void appendYamlQuoted(std::vector<std::uint8_t>& output,
                      const std::span<const std::uint8_t> value)
{
    static constexpr std::string_view Hex = "0123456789abcdef";
    output.push_back('"');
    for (const std::uint8_t byte : value) {
        switch (byte) {
        case '"':
            append(output, "\\\"");
            break;
        case '\\':
            append(output, "\\\\");
            break;
        default:
            if (byte >= 0x20U && byte <= 0x7eU) {
                output.push_back(byte);
            } else {
                append(output, "\\x");
                output.push_back(Hex[(byte >> 4U) & 0x0fU]);
                output.push_back(Hex[byte & 0x0fU]);
            }
            break;
        }
    }
    output.push_back('"');
}

void appendYamlQuoted(std::vector<std::uint8_t>& output,
                      const std::string_view value)
{
    appendYamlQuoted(
        output,
        std::span(
            reinterpret_cast<const std::uint8_t*>(value.data()),
            value.size()));
}

void appendPin(std::vector<std::uint8_t>& output,
               const std::array<std::uint8_t, 32U>& pin)
{
    static constexpr std::string_view Hex = "0123456789abcdef";
    for (const std::uint8_t byte : pin) {
        output.push_back(Hex[(byte >> 4U) & 0x0fU]);
        output.push_back(Hex[byte & 0x0fU]);
    }
}

#ifndef _WIN32
void appendExcludedPrefix(std::vector<std::uint8_t>& output,
                          const std::string_view prefix)
{
    append(output, "      - ");
    appendYamlQuoted(output, prefix);
    output.push_back('\n');
}
#endif

void appendConnection(std::vector<std::uint8_t>& output,
                      const Hysteria2Configuration& configuration)
{
    if (configuration.endpoint.hostname.has_value() ||
        !isValidWireGuardEndpointAddress(
            configuration.endpoint.address.address) ||
        configuration.endpoint.address.port == 0U ||
        !isValidHysteria2Configuration(configuration)) {
        throw std::invalid_argument("invalid Hysteria client configuration");
    }

    // Connect by the already authenticated literal endpoint. DNS is not
    // needed before the kill switch is active; TLS identity remains the SNI.
    append(output, "server: ");
    appendEndpoint(output, configuration.endpoint.address);
    append(output, "\nauth: \"");
    if (!configuration.rawAuth) {
        append(output, configuration.user);
        output.push_back(':');
    }
    for (const std::uint8_t byte : configuration.password.bytes()) {
        if (byte == '"') {
            append(output, "\\\"");
        } else if (byte == '\\') {
            append(output, "\\\\");
        } else if (byte >= 0x20U && byte <= 0x7eU) {
            output.push_back(byte);
        } else {
            throw std::invalid_argument(
                "Hysteria password is not a printable protocol credential");
        }
    }
    append(output, "\"\ntls:\n  sni: ");
    appendYamlQuoted(output, configuration.serverName);
    output.push_back('\n');
    // Our own pinned servers: the pin is the identity and the name is a decoy
    // that DPI drops for QUIC to RU addresses (28.10: www.microsoft.com,
    // google.com, yandex.ru time out; no SNI passes). The engine connects
    // without SNI first and sends the name only when the server rejects TLS
    // for its absence. Imported links (key-pool sources) keep their exact SNI.
    if (configuration.tlsMode == Hysteria2TlsMode::PinnedSelfSigned &&
        configuration.serviceIssued && !configuration.rawAuth) {
        append(output, "  devourDeferSni: true\n");
    }
    if (configuration.tlsMode == Hysteria2TlsMode::PinnedSelfSigned) {
        if (!configuration.certificateSha256.has_value()) {
            throw std::invalid_argument("missing Hysteria certificate pin");
        }
        append(output, "  insecure: true\n  pinSHA256: ");
        appendPin(output, *configuration.certificateSha256);
        output.push_back('\n');
    }

    append(output, "quic:\n  keepAlivePeriod: 10s\n");
}

} // namespace

profile::SecretBytes renderHysteria2ClientYaml(
    const Hysteria2Configuration& configuration)
{
#ifdef _WIN32
    (void)configuration;
    throw std::invalid_argument("Windows Hysteria requires the agent-managed configuration renderer");
#else
    std::vector<std::uint8_t> output;
    output.reserve(1536U);
    appendConnection(output, configuration);
    append(output, "tun:\n  name: ");
    appendYamlQuoted(output, Hysteria2TunnelInterfaceName);
    // RHY2L002 uses its separately pinned upstream engine. Private options
    // require a matching engine build; do not silently send unsupported ones.
    append(output, "\n  mtu: ");
    appendUnsigned(output, configuration.mtu == 0U ? 1500U : configuration.mtu);
    append(output,
           "\n  timeout: 5m\n"
           "  skipWindowsFirewall: false\n"
           "  address:\n"
           "    ipv4: 100.100.100.101/30\n"
           "    ipv6: 2001::ffff:ffff:ffff:fff1/126\n"
           "  route:\n"
           "    strict: true\n"
           "    ipv4: [\"0.0.0.0/0\"]\n"
           "    ipv6: [\"::/0\"]\n"
           "    ipv4Exclude:\n");

    if (configuration.excludeLan) {
        appendExcludedPrefix(output, "10.0.0.0/8");
        appendExcludedPrefix(output, "172.16.0.0/12");
        appendExcludedPrefix(output, "192.168.0.0/16");
        appendExcludedPrefix(output, "169.254.0.0/16");
    }
    if (configuration.endpoint.address.address.family ==
        WireGuardAddressFamily::Ipv4) {
        append(output, "      - \"");
        appendIp(output, configuration.endpoint.address.address);
        append(output, "/32\"\n");
    }

    append(output, "    ipv6Exclude:\n");
    if (configuration.excludeLan) {
        appendExcludedPrefix(output, "fc00::/7");
        appendExcludedPrefix(output, "fe80::/10");
    }
    if (configuration.endpoint.address.address.family ==
        WireGuardAddressFamily::Ipv6) {
        append(output, "      - \"");
        appendIp(output, configuration.endpoint.address.address);
        append(output, "/128\"\n");
    }

    return profile::SecretBytes(std::move(output));
#endif
}

#ifdef _WIN32
profile::SecretBytes renderWindowsManagedHysteria2ClientYaml(
    const Hysteria2Configuration& configuration,
    const WindowsUserspaceSlotIdentity& slot,
    const WindowsUserspaceProxyRenderView proxy)
{
    const auto& expected = windowsUserspaceSlotIdentity(
        ProtocolEngineKind::Hysteria2, slot.slot);
    if (slot.engine != ProtocolEngineKind::Hysteria2 ||
        slot.tunName != expected.tunName || slot.adapterGuid != expected.adapterGuid ||
        slot.ipv4Address != expected.ipv4Address || slot.ipv6Address != expected.ipv6Address ||
        slot.endpointLeaseKey != expected.endpointLeaseKey ||
        !isValidWindowsUserspaceProxyRenderView(proxy)) {
        throw std::invalid_argument("invalid managed Hysteria slot or proxy");
    }
    std::vector<std::uint8_t> output;
    output.reserve(1536U);
    appendConnection(output, configuration);
    append(output, "tun:\n  name: ");
    appendYamlQuoted(output, slot.tunName);
    // Default to IPv4 egress even for IPv6 entry endpoints/imported links.
    // The private engine policy refuses IPv6 before NAT/local TCP accept;
    // fixed sink addresses, agent-owned routes and WFP stay authoritative.
    append(output, "\n  devourIPv4Only: true\n  mtu: ");
    appendUnsigned(output, configuration.mtu == 0U ? 1500U : configuration.mtu);
    append(output, "\n  timeout: 5m\n  skipWindowsFirewall: true\n  address:\n    ipv4: ");
    appendIp(output, slot.ipv4Address.address);
    output.push_back('/');
    appendUnsigned(output, slot.ipv4Address.prefixLength);
    append(output, "\n    ipv6: ");
    appendIp(output, slot.ipv6Address.address);
    output.push_back('/');
    appendUnsigned(output, slot.ipv6Address.prefixLength);
    // An absent route object is the vendored engine's AutoRoute=false path.
    // Empty route lists are insufficient: their object would enable routing.
    append(output, "\nhttp:\n  listen: \"127.0.0.1:");
    appendUnsigned(output, proxy.port);
    append(output, "\"\n  username: ");
    appendYamlQuoted(output, proxy.username);
    append(output, "\n  password: ");
    appendYamlQuoted(output, proxy.password);
    output.push_back('\n');
    return profile::SecretBytes(std::move(output));
}
#endif

} // namespace devour::agent
