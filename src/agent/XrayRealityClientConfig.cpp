#include "agent/XrayRealityClientConfig.h"
#include "agent/LocalAgentContract.h"

#include <algorithm>
#include <array>
#include <charconv>
#include <span>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <vector>

namespace devour::agent {
namespace {

constexpr char HexDigits[] = "0123456789abcdef";
constexpr char Base64UrlAlphabet[] =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

void append(std::vector<std::uint8_t>& output,
            const std::string_view value)
{
    output.insert(output.end(), value.begin(), value.end());
}

void appendJsonStringContents(std::vector<std::uint8_t>& output, const std::string_view value)
{
    for (const unsigned char byte : value) {
        if (byte < 0x20U) {
            throw std::invalid_argument("control byte in Xray JSON string");
        }
        if (byte == '"' || byte == '\\') {
            output.push_back('\\');
        }
        output.push_back(byte);
    }
}

void appendJsonString(std::vector<std::uint8_t>& output, const std::string_view value)
{
    output.push_back('"');
    appendJsonStringContents(output, value);
    output.push_back('"');
}

void appendUnsigned(std::vector<std::uint8_t>& output,
                    const std::uint64_t value)
{
    std::array<char, 24U> encoded{};
    const auto result = std::to_chars(
        encoded.data(), encoded.data() + encoded.size(), value);
    if (result.ec != std::errc{}) {
        throw std::invalid_argument("Xray integer could not be rendered");
    }
    output.insert(output.end(), encoded.data(), result.ptr);
}

void appendHexByte(std::vector<std::uint8_t>& output,
                   const std::uint8_t byte)
{
    output.push_back(HexDigits[byte >> 4U]);
    output.push_back(HexDigits[byte & 0x0fU]);
}

void appendUuid(std::vector<std::uint8_t>& output,
                const std::array<std::uint8_t, 16U>& value)
{
    output.push_back('"');
    for (std::size_t index = 0U; index < value.size(); ++index) {
        appendHexByte(output, value[index]);
        if (index == 3U || index == 5U || index == 7U || index == 9U) {
            output.push_back('-');
        }
    }
    output.push_back('"');
}

void appendBase64Url(std::vector<std::uint8_t>& output,
                     const std::span<const std::uint8_t> value)
{
    output.push_back('"');
    std::size_t offset = 0U;
    while (offset + 3U <= value.size()) {
        const std::uint32_t block =
            (static_cast<std::uint32_t>(value[offset]) << 16U) |
            (static_cast<std::uint32_t>(value[offset + 1U]) << 8U) |
            value[offset + 2U];
        output.push_back(Base64UrlAlphabet[(block >> 18U) & 0x3fU]);
        output.push_back(Base64UrlAlphabet[(block >> 12U) & 0x3fU]);
        output.push_back(Base64UrlAlphabet[(block >> 6U) & 0x3fU]);
        output.push_back(Base64UrlAlphabet[block & 0x3fU]);
        offset += 3U;
    }
    const std::size_t remaining = value.size() - offset;
    if (remaining == 1U) {
        const std::uint32_t block =
            static_cast<std::uint32_t>(value[offset]) << 16U;
        output.push_back(Base64UrlAlphabet[(block >> 18U) & 0x3fU]);
        output.push_back(Base64UrlAlphabet[(block >> 12U) & 0x3fU]);
    } else if (remaining == 2U) {
        const std::uint32_t block =
            (static_cast<std::uint32_t>(value[offset]) << 16U) |
            (static_cast<std::uint32_t>(value[offset + 1U]) << 8U);
        output.push_back(Base64UrlAlphabet[(block >> 18U) & 0x3fU]);
        output.push_back(Base64UrlAlphabet[(block >> 12U) & 0x3fU]);
        output.push_back(Base64UrlAlphabet[(block >> 6U) & 0x3fU]);
    }
    output.push_back('"');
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
    if (address.family != WireGuardAddressFamily::Ipv6) {
        throw std::invalid_argument("invalid Xray endpoint family");
    }
    for (std::size_t group = 0U; group < 8U; ++group) {
        if (group != 0U) {
            output.push_back(':');
        }
        const std::uint16_t value = static_cast<std::uint16_t>(
            (static_cast<std::uint16_t>(address.bytes[group * 2U]) << 8U) |
            address.bytes[(group * 2U) + 1U]);
        std::array<char, 4U> encoded{};
        const auto result = std::to_chars(
            encoded.data(), encoded.data() + encoded.size(), value, 16);
        if (result.ec != std::errc{}) {
            throw std::invalid_argument("Xray IPv6 group could not be rendered");
        }
        output.insert(output.end(), encoded.data(), result.ptr);
    }
}

#ifdef _WIN32
void appendWireGuardOutbound(std::vector<std::uint8_t>& output, const WireGuardConfiguration& configuration,
                             const AmneziaWireGuardObfuscation* const obfuscation)
{
    const auto& interface = configuration.interfaceConfiguration;
    const auto& peer = configuration.peer;
    append(output, "\"protocol\":\"wireguard\",\"settings\":{\"noKernelTun\":true,\"secretKey\":");
    appendBase64Url(output, interface.privateKey.bytes());
    append(output, ",\"address\":[");
    bool first = true;
    for (const auto& prefix : interface.addresses) {
        if (!first) output.push_back(',');
        first = false;
        // Xray's internal network stack accepts host addresses only.
        output.push_back('"');
        appendIp(output, prefix.address);
        output.push_back('"');
    }
    append(output, "],\"mtu\":");
    appendUnsigned(output, interface.mtu);
    if (obfuscation) {
        const auto& obfs = *obfuscation;
        const std::array values{obfs.junkPacketCount, obfs.junkPacketMinimumSize, obfs.junkPacketMaximumSize,
            obfs.initiationPadding, obfs.responsePadding, obfs.cookiePadding, obfs.dataPadding,
            obfs.messageHeaders[0], obfs.messageHeaders[1], obfs.messageHeaders[2], obfs.messageHeaders[3]};
        append(output, ",\"amneziaObfuscation\":[");
        for (std::size_t i = 0; i < values.size(); ++i) {
            if (i != 0U) output.push_back(',');
            appendUnsigned(output, values[i]);
        }
        output.push_back(']');
    }
    if (peer.reserved) {
        append(output, ",\"reserved\":[");
        for (std::size_t index = 0; index < peer.reserved->size(); ++index) {
            if (index != 0U) output.push_back(',');
            appendUnsigned(output, (*peer.reserved)[index]);
        }
        output.push_back(']');
    }
    append(output, ",\"peers\":[{\"publicKey\":");
    appendBase64Url(output, peer.publicKey);
    if (peer.presharedKey) {
        append(output, ",\"preSharedKey\":");
        appendBase64Url(output, peer.presharedKey->bytes());
    }
    append(output, ",\"endpoint\":\"");
    const bool ipv6 = peer.endpoint.address.family == WireGuardAddressFamily::Ipv6;
    if (ipv6) output.push_back('[');
    appendIp(output, peer.endpoint.address);
    if (ipv6) output.push_back(']');
    output.push_back(':');
    appendUnsigned(output, peer.endpoint.port);
    append(output, "\",\"keepAlive\":");
    appendUnsigned(output, peer.persistentKeepaliveSeconds);
    append(output, ",\"allowedIPs\":[");
    first = true;
    for (const auto& prefix : peer.allowedNetworks) {
        if (!first) output.push_back(',');
        first = false;
        output.push_back('"');
        appendIp(output, prefix.address);
        output.push_back('/');
        appendUnsigned(output, prefix.prefixLength);
        output.push_back('"');
    }
    append(output, "]}]},\"streamSettings\":{");
}

void appendHysteria2Outbound(std::vector<std::uint8_t>& output, const Hysteria2Configuration& configuration)
{
    append(output, "\"protocol\":\"hysteria\",\"settings\":{\"version\":2,\"address\":\"");
    appendIp(output, configuration.endpoint.address.address);
    append(output, "\",\"port\":");
    appendUnsigned(output, configuration.endpoint.address.port);
    append(output, "},\"streamSettings\":{\"network\":\"hysteria\",\"security\":\"tls\",\"tlsSettings\":{\"serverName\":");
    appendJsonString(output, configuration.serverName);
    append(output, "},\"hysteriaSettings\":{\"version\":2,\"auth\":\"");
    if (!configuration.rawAuth) {
        appendJsonStringContents(output, configuration.user);
        output.push_back(':');
    }
    const auto password = configuration.password.bytes();
    appendJsonStringContents(output, {reinterpret_cast<const char*>(password.data()), password.size()});
    output.push_back('"');
    if (configuration.tlsMode == Hysteria2TlsMode::PinnedSelfSigned) {
        append(output, ",\"devourLeafPinSha256\":\"");
        for (const auto byte : *configuration.certificateSha256) appendHexByte(output, byte);
        output.push_back('"');
        if (configuration.serviceIssued && !configuration.rawAuth) append(output, ",\"devourDeferSni\":true");
    }
    append(output, "},\"finalmask\":{\"quicParams\":{\"keepAlivePeriod\":10}}");
}

[[nodiscard]] bool isValidWireGuardOutbound(const WireGuardConfiguration& configuration)
{
    const auto& interface = configuration.interfaceConfiguration;
    const auto& peer = configuration.peer;
    const auto keyValid = [](const std::span<const std::uint8_t> key) {
        return key.size() == WireGuardKeyBytes && std::ranges::any_of(key, [](const auto byte) { return byte != 0U; });
    };
    return !peer.endpointHostname && isValidWireGuardEndpointAddress(peer.endpoint.address) && peer.endpoint.port != 0U &&
        keyValid(interface.privateKey.bytes()) && keyValid(peer.publicKey) &&
        (!peer.presharedKey || keyValid(peer.presharedKey->bytes())) &&
        !interface.addresses.empty() && interface.addresses.size() <= MaximumWireGuardInterfaceAddresses &&
        std::ranges::all_of(interface.addresses, [](const auto& prefix) {
            return isValidWireGuardUnicastAddress(prefix.address);
        }) && !interface.dnsServers.empty() && interface.dnsServers.size() <= MaximumWireGuardDnsServers &&
        std::ranges::all_of(interface.dnsServers, isValidWireGuardUnicastAddress) &&
        !peer.allowedNetworks.empty() && peer.allowedNetworks.size() <= MaximumWireGuardAllowedNetworks;
}

void appendWireGuardDns(std::vector<std::uint8_t>& output, const WireGuardConfiguration& configuration)
{
    append(output, "\"dns\":{\"servers\":[");
    bool first = true;
    for (const auto& server : configuration.interfaceConfiguration.dnsServers) {
        if (!first) output.push_back(',');
        first = false;
        append(output, "{\"address\":\"");
        appendIp(output, server);
        append(output, "\",\"domains\":[\"regexp:.*\"]}");
    }
    append(output, "],\"tag\":\"devour-dns\",\"disableFallback\":true},\n");
}
#endif

[[nodiscard]] std::string_view fingerprintName(
    const XrayRealityFingerprint value)
{
    switch (value) {
    case XrayRealityFingerprint::Chrome:
        return "chrome";
    case XrayRealityFingerprint::Firefox:
        return "firefox";
    case XrayRealityFingerprint::Safari:
        return "safari";
    case XrayRealityFingerprint::Edge:
        return "edge";
    case XrayRealityFingerprint::Android:
        return "android";
    case XrayRealityFingerprint::Randomized:
        return "randomized";
    }
    throw std::invalid_argument("invalid Xray fingerprint");
}

[[nodiscard]] std::string_view flowName(const XrayRealityFlow value)
{
    switch (value) {
    case XrayRealityFlow::None:
        return "";
    case XrayRealityFlow::Vision:
        return "xtls-rprx-vision";
    case XrayRealityFlow::VisionUdp443:
        return "xtls-rprx-vision-udp443";
    }
    throw std::invalid_argument("invalid Xray flow");
}

[[nodiscard]] std::string_view vmessSecurityName(const XrayVmessSecurity value)
{
    switch (value) {
    case XrayVmessSecurity::Auto:
        return "auto";
    case XrayVmessSecurity::Aes128Gcm:
        return "aes-128-gcm";
    case XrayVmessSecurity::Chacha20Poly1305:
        return "chacha20-poly1305";
    }
    throw std::invalid_argument("invalid Xray VMess security");
}

void appendOutboundSettings(std::vector<std::uint8_t>& output,
                            const XrayRealityConfiguration& configuration)
{
    if (configuration.entryProtocol == XrayEntryProtocol::Shadowsocks) {
        static constexpr std::array<std::string_view, 6U> methods{
            "aes-128-gcm", "aes-256-gcm", "chacha20-ietf-poly1305",
            "2022-blake3-aes-128-gcm", "2022-blake3-aes-256-gcm",
            "2022-blake3-chacha20-poly1305"};
        append(output, "\"protocol\":\"shadowsocks\",\"settings\":{\"servers\":[{\"address\":\"");
        appendIp(output, configuration.endpoint.address.address);
        append(output, "\",\"port\":");
        appendUnsigned(output, configuration.endpoint.address.port);
        append(output, ",\"method\":");
        appendJsonString(output, methods.at(static_cast<std::size_t>(configuration.shadowsocksMethod) - 1U));
        append(output, ",\"password\":");
        const auto password = configuration.password.bytes();
        appendJsonString(output, std::string_view(
            reinterpret_cast<const char*>(password.data()), password.size()));
        // Native TCP/UDP share one entry. Never enable UDP-over-TCP or accept
        // plugin/proxy redirection settings from a profile or share link.
        append(output, ",\"uot\":false}]}");
        return;
    }
    if (configuration.entryProtocol == XrayEntryProtocol::Trojan) {
        append(output, "\"protocol\":\"trojan\",\"settings\":{\"servers\":[{\"address\":\"");
        appendIp(output, configuration.endpoint.address.address);
        append(output, "\",\"port\":");
        appendUnsigned(output, configuration.endpoint.address.port);
        append(output, ",\"password\":");
        const auto password = configuration.password.bytes();
        appendJsonString(output, std::string_view(
            reinterpret_cast<const char*>(password.data()), password.size()));
        append(output, "}]}");
        return;
    }

    append(output, configuration.entryProtocol == XrayEntryProtocol::Vmess
        ? "\"protocol\":\"vmess\",\"settings\":{\"vnext\":[{\"address\":\""
        : "\"protocol\":\"vless\",\"settings\":{\"vnext\":[{\"address\":\"");
    appendIp(output, configuration.endpoint.address.address);
    append(output, "\",\"port\":");
    appendUnsigned(output, configuration.endpoint.address.port);
    append(output, ",\"users\":[{\"id\":");
    appendUuid(output, configuration.userId);
    if (configuration.entryProtocol == XrayEntryProtocol::Vmess) {
        append(output, ",\"security\":");
        appendJsonString(output, vmessSecurityName(configuration.vmessSecurity));
    } else {
        append(output, ",\"encryption\":\"none\",\"flow\":");
        appendJsonString(output, flowName(configuration.flow));
    }
    append(output, "}]}]}");
}

void appendStreamSettings(std::vector<std::uint8_t>& output,
                          const XrayRealityConfiguration& configuration)
{
    if (configuration.entryProtocol == XrayEntryProtocol::VlessReality) {
        append(output,
               ",\"streamSettings\":{\"network\":\"tcp\","
               "\"security\":\"reality\",\"realitySettings\":{\"show\":false,"
               "\"fingerprint\":");
        appendJsonString(output, fingerprintName(configuration.fingerprint));
        append(output, ",\"serverName\":");
        appendJsonString(output, configuration.serverName);
        append(output, ",\"publicKey\":");
        appendBase64Url(output, configuration.realityPublicKey);
        append(output, ",\"shortId\":\"");
        for (std::size_t index = 0U; index < configuration.shortIdBytes; ++index) {
            appendHexByte(output, configuration.shortId[index]);
        }
        append(output, "\"}");
        return;
    }

    append(output, ",\"streamSettings\":{\"network\":");
    appendJsonString(output, configuration.network == XrayStreamNetwork::WebSocket
        ? "ws" : "tcp");
    append(output, ",\"security\":");
    appendJsonString(output, configuration.tls ? "tls" : "none");
    if (configuration.tls) {
        append(output, ",\"tlsSettings\":{\"serverName\":");
        appendJsonString(output, configuration.serverName);
        append(output, ",\"allowInsecure\":false}");
    }
    if (configuration.network == XrayStreamNetwork::WebSocket) {
        append(output, ",\"wsSettings\":{\"path\":");
        appendJsonString(output, configuration.websocketPath);
        if (!configuration.websocketHost.empty()) {
            append(output, ",\"host\":");
            appendJsonString(output, configuration.websocketHost);
        }
        append(output, "}");
    }
}

struct PrivateProxyRenderView {
    std::uint16_t port;
    std::string_view username;
    std::span<const std::uint8_t> password;
};

struct RenderBufferWiper {
    std::vector<std::uint8_t>& bytes;

    ~RenderBufferWiper() noexcept
    {
        profile::secureWipe(bytes);
    }
};

void appendInverseRoutingRules(std::vector<std::uint8_t>& output,
                              const SplitTunnelPolicy& policy)
{
    if (!policy.domains.empty()) {
        append(output, "{\"type\":\"field\",\"inboundTag\":[\"devour-tun\"],\"domain\":[");
        bool first = true;
        for (const auto& domain : policy.domains) {
            if (!first) output.push_back(',');
            first = false;
            // Xray's domain: matcher includes the apex and label-boundary
            // subdomains, unlike its plain substring matcher.
            appendJsonString(output, std::string("domain:") + domain);
        }
        append(output, "],\"outboundTag\":\"devour-reality\"},");
    }
    if (!policy.prefixes.empty() || !policy.ipv6Prefixes.empty()) {
        append(output, "{\"type\":\"field\",\"inboundTag\":[\"devour-tun\"],\"ip\":[");
        bool first = true;
        const auto appendPrefix = [&](const WireGuardIpAddress& address, const std::uint8_t length) {
            if (!first) output.push_back(',');
            first = false;
            output.push_back('"');
            appendIp(output, address);
            output.push_back('/');
            appendUnsigned(output, length);
            output.push_back('"');
        };
        for (const auto& prefix : policy.prefixes) {
            WireGuardIpAddress address;
            address.family = WireGuardAddressFamily::Ipv4;
            for (std::size_t index = 0U; index < 4U; ++index) {
                address.bytes[index] = static_cast<std::uint8_t>(prefix.address >> (24U - index * 8U));
            }
            appendPrefix(address, prefix.length);
        }
        for (const auto& prefix : policy.ipv6Prefixes) {
            WireGuardIpAddress address;
            address.family = WireGuardAddressFamily::Ipv6;
            address.bytes = prefix.address;
            appendPrefix(address, prefix.length);
        }
        append(output, "],\"outboundTag\":\"devour-reality\"},");
    }
}

std::string_view routingOutboundTag(const RoutingRuleAction action) noexcept
{
    switch (action) {
    case RoutingRuleAction::Direct: return "devour-direct";
    case RoutingRuleAction::Block: return "devour-block";
    case RoutingRuleAction::Proxy: break;
    }
    return "devour-reality";
}

// Reserve before credentials are written. The renderer escapes quotes and
// backslashes and refuses control bytes.
std::size_t deviceRoutingRulesBound(const SplitTunnelPolicy& policy) noexcept
{
    std::size_t bound = 1024U;
    const auto matcherBytes = [](const std::string_view matcher) {
        return matcher.size() + static_cast<std::size_t>(std::ranges::count_if(matcher,
            [](const char byte) { return byte == '"' || byte == '\\'; })) + 3U;
    };
    for (const auto& rule : policy.routingRules) {
        bound += 512U;
        for (const auto& matcher : rule.domains) bound += matcherBytes(matcher);
        for (const auto& matcher : rule.ips) bound += matcherBytes(matcher);
    }
    return bound;
}

void appendApplicationRoutingRule(std::vector<std::uint8_t>& output,
                                  const SplitTunnelPolicy& policy,
                                  const std::string_view routingSnapshotPath);

// Rules mode: DNS always uses the entry (no plaintext leak, no poisoned answer
// steering a routeOnly destination), then user rules in order, first match
// wins. One user rule may produce a domain and an IP Xray rule (Xray ANDs the
// fields of one rule; ours ORs its matchers). ruleTag u<N> lets the traffic
// journal name the rule that matched.
void appendDeviceRoutingRules(std::vector<std::uint8_t>& output,
                              const SplitTunnelPolicy& policy, const bool managed, const bool allowLan,
                              const std::span<const std::string> onLink)
{
    append(output, "{\"type\":\"field\",\"ruleTag\":\"dns\",\"inboundTag\":[\"devour-tun\"],"
                   "\"port\":\"53\",\"outboundTag\":\"devour-reality\"},");
    if (policy.applicationsMode != SplitTunnelMode::Off)
        appendApplicationRoutingRule(output, policy, {});
    std::uint64_t index = 0U;
    for (const auto& rule : policy.routingRules) {
        ++index;
        const auto emit = [&](const std::string_view field, const std::vector<std::string>& matchers) {
            if (matchers.empty()) return;
            append(output, "{\"type\":\"field\",\"ruleTag\":\"u");
            appendUnsigned(output, index);
            append(output, "\",\"inboundTag\":[\"devour-tun\"],\"");
            append(output, field);
            append(output, "\":[");
            bool first = true;
            for (const auto& matcher : matchers) {
                if (!first) output.push_back(',');
                first = false;
                appendJsonString(output, matcher);
            }
            append(output, "],\"outboundTag\":");
            appendJsonString(output, routingOutboundTag(rule.action));
            if (rule.network == RoutingRuleNetwork::Tcp) append(output, ",\"network\":\"tcp\"");
            if (rule.network == RoutingRuleNetwork::Udp) append(output, ",\"network\":\"udp\"");
            append(output, "},");
        };
        emit("domain", rule.domains);
        emit("ip", rule.ips);
    }
    if (managed) {
        // Explicit user rules above take precedence over LAN access.
        append(output, "{\"type\":\"field\",\"ruleTag\":\"lan\",\"inboundTag\":[\"devour-tun\"],"
            "\"ip\":[\"10.0.0.0/8\",\"172.16.0.0/12\",\"192.168.0.0/16\",\"169.254.0.0/16\","
            "\"224.0.0.0/4\",\"255.255.255.255/32\",\"fc00::/7\",\"fe80::/10\",\"ff00::/8\"");
        for (const auto& prefix : onLink) {
            output.push_back(',');
            appendJsonString(output, prefix);
        }
        append(output, "],\"outboundTag\":");
        appendJsonString(output, allowLan ? "devour-direct" : "devour-reality");
        append(output, "},");
    }
    append(output, "{\"type\":\"field\",\"ruleTag\":\"final\",\"inboundTag\":[\"devour-tun\"],\"outboundTag\":");
    appendJsonString(output, routingOutboundTag(policy.routingFinal));
    append(output, "}");
}

void appendApplicationRoutingRule(std::vector<std::uint8_t>& output,
                                  const SplitTunnelPolicy& policy,
                                  const std::string_view routingSnapshotPath)
{
    const bool inverse = policy.applicationsMode == SplitTunnelMode::Include;
    // An empty exclusion set cannot emit a rule that matches every TUN flow.
    if (!inverse && policy.executables.empty()) return;
    append(output, "{\"type\":\"field\",\"inboundTag\":[\"devour-tun\"],");
    if (policy.routingRulesEnabled) append(output, "\"ruleTag\":\"split\",");
    append(output, "\"process\":[");
    bool first = true;
    for (const auto& executable : policy.executables) {
        if (!first) output.push_back(',');
        first = false;
        appendJsonString(output, executable);
    }
    // This selector is provided by our pinned engine patch. Failed or
    // ambiguous process discovery must never give a selected program a
    // physical-direct fallback. Keep it in the same rule as the paths so
    // identity is looked up exactly once for this routing decision.
    if (inverse && policy.routingRulesEnabled) {
        // Only a known unlisted executable bypasses destination routing.
        // A selected or unresolved image continues through the user rules.
        if (!first) output.push_back(',');
        appendJsonString(output, "devour-unlisted/");
    } else if (inverse) {
        if (!first) output.push_back(',');
        appendJsonString(output, "unresolved/");
        output.push_back(',');
        appendJsonString(output, std::string("devour-policy/") + std::string(routingSnapshotPath));
    }
    append(output, "],\"outboundTag\":");
    appendJsonString(output, inverse && !policy.routingRulesEnabled ? "devour-reality" : "devour-direct");
    append(output, "},");
}

[[nodiscard]] bool validEntryProbeUrl(const std::string_view url) noexcept
{
    constexpr std::string_view Scheme = "https://";
    if (url.size() <= Scheme.size() || url.size() > 256U || !url.starts_with(Scheme)) {
        return false;
    }
    for (const unsigned char character : url) {
        if (character <= 0x20U || character >= 0x7fU || character == '"' || character == '\\') {
            return false;
        }
    }
    return true;
}

// Closes the document. The observatory, when asked
// for, probes only the entry outbound; it never adds a listener or a route.
void appendDocumentTail(std::vector<std::uint8_t>& output,
                        const std::string_view entryProbeUrl)
{
    if (!entryProbeUrl.empty()) {
        append(output, ",\n\"observatory\":{\"subjectSelector\":[\"devour-reality\"],\"probeURL\":");
        appendJsonString(output, entryProbeUrl);
        append(output, ",\"probeInterval\":");
        appendJsonString(output, XrayEntryProbeInterval);
        append(output, ",\"enableConcurrency\":false}");
    }
    append(output, "\n}\n");
}

void appendRoutingConfig(std::vector<std::uint8_t>& output, const SplitTunnelPolicy* const policy,
    const std::string_view snapshot, const bool managed, const bool allowLan,
    const std::span<const std::string> onLink, const bool alternateReadiness = false)
{
    const bool rules = policy && policy->routingRulesEnabled;
    const bool inverse = policy && policy->mode == SplitTunnelMode::Include;
    const bool applications = policy && policy->applicationsMode != SplitTunnelMode::Off;
    append(output, "{\"domainStrategy\":");
    appendJsonString(output, managed || rules ? "AsIs" : "IPIfNonMatch");
    if (rules) append(output, ",\"devourBounded\":true");
    append(output, ",\"rules\":[");
    if (alternateReadiness) {
        append(output, "{\"type\":\"field\",\"inboundTag\":[\"devour-readiness\"],"
                       "\"outboundTag\":\"devour-readiness-tls\"},");
    }
    if (rules) {
        if (managed) {
            append(output, "{\"type\":\"field\",\"inboundTag\":[\"devour-reserve-probe\"],"
                           "\"outboundTag\":\"devour-reality\"},"
                           "{\"type\":\"field\",\"inboundTag\":[\"devour-dns\"],"
                           "\"outboundTag\":\"devour-reality\"},");
        }
        appendDeviceRoutingRules(output, *policy, managed, allowLan, onLink);
    } else {
        if (inverse) appendInverseRoutingRules(output, *policy);
        if (applications) appendApplicationRoutingRule(output, *policy, snapshot);
        if (inverse && applications) {
            append(output, "{\"type\":\"field\",\"inboundTag\":[\"devour-reserve-probe\"],"
                           "\"outboundTag\":\"devour-reality\"},"
                           "{\"type\":\"field\",\"inboundTag\":[\"devour-tun\"],"
                           "\"outboundTag\":\"devour-direct\"}");
        } else {
            append(output, "{\"type\":\"field\",\"inboundTag\":[\"devour-tun\"");
            if (managed) append(output, ",\"devour-reserve-probe\"");
            append(output, "],\"outboundTag\":\"devour-reality\"}");
        }
        if (managed) append(output, ",{\"type\":\"field\",\"inboundTag\":[\"devour-dns\"],"
                                    "\"outboundTag\":\"devour-reality\"}");
    }
    append(output, "]}");
}

template<typename Configuration>
profile::SecretBytes renderClientJson(
    const Configuration& configuration,
    const std::string_view tunnelInterface,
    const std::string_view outboundInterface,
    const std::optional<std::uint32_t> outboundSocketMark,
    const PrivateProxyRenderView* const privateProxy,
    const SplitTunnelPolicy* const splitTunnel = nullptr,
    const std::string_view routingSnapshotPath = {},
    const std::uint64_t physicalOutboundLuid = 0U,
    const std::string_view entryProbeUrl = {},
    const AmneziaWireGuardObfuscation* const obfuscation = nullptr,
    const bool allowLan = false, const std::span<const std::string> onLink = {},
    const std::string_view readinessProbeSocket = {})
{
    constexpr bool wireGuard = std::is_same_v<Configuration, WireGuardConfiguration>;
    constexpr bool hysteria = std::is_same_v<Configuration, Hysteria2Configuration>;
    const bool alternateReadiness = !readinessProbeSocket.empty();
    const auto mtu = [&] {
        if constexpr (wireGuard) return configuration.interfaceConfiguration.mtu;
        else if constexpr (hysteria) return static_cast<std::uint16_t>(configuration.mtu == 0U ? 1500U : configuration.mtu);
        else return configuration.mtu;
    }();
    const bool validEntry = [&] {
        if constexpr (wireGuard) {
            return privateProxy != nullptr && physicalOutboundLuid != 0U && isValidWireGuardOutbound(configuration) &&
                (!obfuscation || (!configuration.peer.reserved && isValidAmneziaWireGuardObfuscation(*obfuscation)));
        } else if constexpr (hysteria) {
            return privateProxy != nullptr && physicalOutboundLuid != 0U && !configuration.endpoint.hostname &&
                isValidHysteria2Configuration(configuration);
        } else {
            return !configuration.endpoint.hostname &&
                isValidWireGuardEndpointAddress(configuration.endpoint.address.address) &&
                configuration.endpoint.address.port != 0U && isValidXrayEntryConfiguration(configuration);
        }
    }();
    if ((!entryProbeUrl.empty() && (privateProxy != nullptr || !validEntryProbeUrl(entryProbeUrl))) ||
        !validEntry || mtu < 1280U || mtu > 9000U ||
        tunnelInterface.empty() || tunnelInterface.size() > 15U ||
        outboundInterface.empty() || outboundInterface.size() > 512U ||
        (outboundSocketMark.has_value() && *outboundSocketMark == 0U) ||
        (splitTunnel != nullptr && (!isValidSplitTunnelPolicy(*splitTunnel) ||
            (privateProxy == nullptr && !splitTunnel->routingRulesEnabled)))) {
        throw std::invalid_argument("invalid Xray entry client policy");
    }
    const bool rules = splitTunnel != nullptr && splitTunnel->routingRulesEnabled;
    const bool liveRules = privateProxy != nullptr && physicalOutboundLuid != 0U;
    // A physical-direct outbound must be pinned to the verified interface:
    // the Windows LUID selector, or on Linux the socket mark that keeps it out
    // of the tunnel's policy route.
    if (rules && (privateProxy != nullptr ? physicalOutboundLuid == 0U : !outboundSocketMark.has_value())) {
        throw std::invalid_argument("missing Xray direct-outbound binding for routing rules");
    }

    std::vector<std::uint8_t> output;
    const RenderBufferWiper wipeOutput{output};
    // Reserve before appending credentials: the bounded password, WebSocket
    // path and interface fit here even when every JSON character is escaped.
    // This prevents credential-bearing allocations from being abandoned on
    // growth. The guard wipes partial JSON on exceptions; success transfers
    // the allocation to SecretBytes, which owns its eventual wipe.
    const bool inverse = splitTunnel != nullptr && splitTunnel->mode == SplitTunnelMode::Include;
    const bool applications = splitTunnel != nullptr && splitTunnel->applicationsMode != SplitTunnelMode::Off;
    const bool inverseApplications = applications && inverse;
    if (applications && physicalOutboundLuid == 0U) {
        throw std::invalid_argument("missing Xray physical interface identity");
    }
    if (inverseApplications && !rules && routingSnapshotPath.empty()) {
        throw std::invalid_argument("missing Xray application routing snapshot");
    }
    // The private selector is interpreted only by the Windows engine patch.
    // A per-socket LUID lookup cannot be redirected by reusing an alias for a
    // virtual adapter after the service's initial physical-interface proof.
    const std::string outboundBinding = physicalOutboundLuid == 0U
        ? std::string(outboundInterface)
        : "devour-luid/" + std::to_string(physicalOutboundLuid) + "/" + std::string(outboundInterface);
    // Include has up to 256 bounded selectors. Reserve the pipe's full bound
    // before copying any credentials, preventing a secret-bearing reallocation.
    output.reserve((applications ? 1024U * 1024U : inverse ? 128U * 1024U : 12U * 1024U) +
                   (rules ? deviceRoutingRulesBound(*splitTunnel) + onLink.size() * 96U : 0U) +
                   (entryProbeUrl.empty() ? 0U : 2048U));
    append(output, privateProxy != nullptr
        ? "{\n\"log\":{\"loglevel\":\"info\",\"access\":\"none\",\"dnsLog\":false},\n"
        : "{\n\"log\":{\"loglevel\":\"info\"},\n");
    if (privateProxy != nullptr) {
        // Any engine-side domain lookup (including an application Freedom
        // destination) uses the proxy. Numeric resolver and entry addresses
        // avoid a bootstrap lookup through Windows' physical DNS servers.
        if constexpr (wireGuard) {
            appendWireGuardDns(output, configuration);
        } else {
            append(output, "\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"domains\":[\"regexp:.*\"]}],\"tag\":\"devour-dns\","
                           "\"disableFallback\":true},\n");
        }
    }
    append(output,
           "\"inbounds\":[{\"tag\":\"devour-tun\",\"protocol\":\"tun\","
           "\"settings\":{\"name\":");
    appendJsonString(output, tunnelInterface);
    append(output, ",\"MTU\":");
    appendUnsigned(output, mtu);
    if (inverse || rules || liveRules) {
        append(output, "},\"sniffing\":{\"enabled\":true,\"destOverride\":[\"http\",\"tls\",\"quic\"],\"routeOnly\":true");
    }
    if (privateProxy != nullptr) {
        append(output,
               "}},{\"tag\":\"devour-reserve-probe\",\"listen\":\"127.0.0.1\",\"port\":");
        appendUnsigned(output, privateProxy->port);
        append(output, ",\"protocol\":\"http\",\"settings\":{\"accounts\":[{\"user\":");
        appendJsonString(output, privateProxy->username);
        append(output, ",\"pass\":");
        appendJsonString(output, std::string_view(
            reinterpret_cast<const char*>(privateProxy->password.data()),
            privateProxy->password.size()));
        append(output, "}],\"allowTransparent\":false");
    }
    if (alternateReadiness) {
        append(output, "}},{\"tag\":\"devour-readiness\",\"listen\":");
        appendJsonString(output, readinessProbeSocket);
        append(output, ",\"protocol\":\"http\",\"settings\":{\"allowTransparent\":false");
    }
    append(output,
           "}}],\n\"outbounds\":[{\"tag\":\"devour-reality\",");
    if constexpr (wireGuard) {
        appendWireGuardOutbound(output, configuration, obfuscation);
    } else if constexpr (hysteria) {
        appendHysteria2Outbound(output, configuration);
    } else {
        appendOutboundSettings(output, configuration);
        appendStreamSettings(output, configuration);
    }
    append(output, wireGuard ? "\"sockopt\":{\"interface\":" : ",\"sockopt\":{\"interface\":");
    appendJsonString(output, outboundBinding);
    if (outboundSocketMark.has_value()) {
        append(output, ",\"mark\":");
        appendUnsigned(output, *outboundSocketMark);
    }
    append(output, "}},\"mux\":{\"enabled\":false}}");
    if (alternateReadiness) {
        // Xray's chained outbound applies TLS inside the authenticated entry.
        // A fixed destination keeps the private socket out of split routing.
        append(output, ",{\"tag\":\"devour-readiness-tls\",\"protocol\":\"freedom\","
                       "\"settings\":{\"redirect\":\"cp.cloudflare.com:443\"},"
                       "\"proxySettings\":{\"tag\":\"devour-reality\"},"
                       "\"streamSettings\":{\"security\":\"tls\",\"tlsSettings\":{"
                       "\"serverName\":\"cp.cloudflare.com\",\"alpn\":[\"http/1.1\"]}}}");
    }
    if (applications || rules || liveRules) {
        append(output, ",{\"tag\":\"devour-direct\",\"protocol\":\"freedom\",\"settings\":{\"domainStrategy\":\"ForceIP\"},"
                       "\"streamSettings\":{\"sockopt\":{\"interface\":");
        appendJsonString(output, outboundBinding);
        if (outboundSocketMark.has_value()) {
            append(output, ",\"mark\":");
            appendUnsigned(output, *outboundSocketMark);
        }
        append(output, "}}}");
    }
    if (rules || liveRules) append(output, ",{\"tag\":\"devour-block\",\"protocol\":\"blackhole\",\"settings\":{}}");
    append(output, "],\n\"routing\":");
    appendRoutingConfig(output, splitTunnel, routingSnapshotPath, privateProxy != nullptr,
                        allowLan, onLink, alternateReadiness);
    appendDocumentTail(output, entryProbeUrl);
    return profile::SecretBytes(std::move(output));
}

} // namespace

profile::SecretBytes renderXrayRealityClientJsonForPlatform(
    const XrayRealityConfiguration& configuration,
    const std::string_view tunnelInterface,
    const std::string_view outboundInterface,
    const std::optional<std::uint32_t> outboundSocketMark,
    const SplitTunnelPolicy* const routingRules,
    const std::string_view entryProbeUrl,
    const std::string_view readinessProbeSocket)
{
    // Only a rules-mode policy is accepted here; legacy selectors stay Windows.
    if (routingRules != nullptr && !routingRules->routingRulesEnabled) {
        throw std::invalid_argument("unsupported Xray platform split policy");
    }
    return renderClientJson(configuration, tunnelInterface, outboundInterface,
                            outboundSocketMark, nullptr, routingRules, {}, 0U,
                            entryProbeUrl, nullptr, false, {}, readinessProbeSocket);
}

#ifdef _WIN32
namespace {

template<typename Configuration>
profile::SecretBytes renderWindowsClientJson(
    const Configuration& configuration,
    const WindowsUserspaceSlotIdentity& slot,
    const std::string_view physicalOutboundInterface,
    const WindowsUserspaceProxyRenderView proxy,
    const SplitTunnelPolicy* const splitTunnel,
    const std::string_view routingSnapshotPath,
    const std::uint64_t physicalOutboundLuid, const WindowsXrayLanRouting lan,
    const AmneziaWireGuardObfuscation* obfuscation = nullptr)
{
    const auto& expected = windowsUserspaceSlotIdentity(ProtocolEngineKind::XrayReality, slot.slot);
    const auto lowerHex = [](const auto bytes) {
        for (const auto value : bytes) {
            if (!((value >= '0' && value <= '9') || (value >= 'a' && value <= 'f'))) {
                return false;
            }
        }
        return true;
    };
    if (slot.engine != ProtocolEngineKind::XrayReality ||
        slot.tunName != expected.tunName || slot.adapterGuid != expected.adapterGuid ||
        slot.ipv4Address != expected.ipv4Address || slot.ipv6Address != expected.ipv6Address ||
        slot.endpointLeaseKey != expected.endpointLeaseKey ||
        proxy.port == 0U || proxy.username.size() != 32U ||
        proxy.password.size() != 64U || !lowerHex(proxy.username) || !lowerHex(proxy.password)) {
        throw std::invalid_argument("invalid private Xray runtime render policy");
    }
    const PrivateProxyRenderView view{proxy.port, proxy.username, proxy.password};
    return renderClientJson(configuration, slot.tunName, physicalOutboundInterface,
                            std::nullopt, &view, splitTunnel, routingSnapshotPath, physicalOutboundLuid, {}, obfuscation,
                            lan.allowed, lan.onLink);
}

} // namespace

std::vector<std::uint8_t> renderWindowsManagedXrayRoutingJson(const SplitTunnelPolicy& policy,
    const std::string_view routingSnapshotPath, const WindowsXrayLanRouting lan)
{
    if (!isValidSplitTunnelPolicy(policy) ||
        (policy.applicationsMode == SplitTunnelMode::Include && !policy.routingRulesEnabled && routingSnapshotPath.empty())) {
        throw std::invalid_argument("invalid Xray live routing policy");
    }
    std::vector<std::uint8_t> output;
    if (policy.routingRulesEnabled)
        output.reserve(deviceRoutingRulesBound(policy) + lan.onLink.size() * 96U);
    appendRoutingConfig(output, &policy, routingSnapshotPath, true, lan.allowed, lan.onLink);
    return output;
}

profile::SecretBytes renderWindowsManagedXrayRealityClientJson(
    const XrayRealityConfiguration& configuration,
    const WindowsUserspaceSlotIdentity& slot,
    const std::string_view physicalOutboundInterface,
    const WindowsUserspaceProxyRenderView proxy,
    const SplitTunnelPolicy* const splitTunnel,
    const std::string_view routingSnapshotPath,
    const std::uint64_t physicalOutboundLuid, const WindowsXrayLanRouting lan)
{
    return renderWindowsClientJson(configuration, slot, physicalOutboundInterface, proxy,
        splitTunnel, routingSnapshotPath, physicalOutboundLuid, lan);
}

profile::SecretBytes renderWindowsManagedXrayRealityClientJson(
    const WireGuardConfiguration& configuration,
    const WindowsUserspaceSlotIdentity& slot,
    const std::string_view physicalOutboundInterface,
    const WindowsUserspaceProxyRenderView proxy,
    const SplitTunnelPolicy* const splitTunnel,
    const std::string_view routingSnapshotPath,
    const std::uint64_t physicalOutboundLuid, const WindowsXrayLanRouting lan)
{
    return renderWindowsClientJson(configuration, slot, physicalOutboundInterface, proxy,
        splitTunnel, routingSnapshotPath, physicalOutboundLuid, lan);
}

profile::SecretBytes renderWindowsManagedXrayRealityClientJson(
    const Hysteria2Configuration& configuration, const WindowsUserspaceSlotIdentity& slot,
    const std::string_view physicalOutboundInterface, const WindowsUserspaceProxyRenderView proxy,
    const SplitTunnelPolicy* const splitTunnel, const std::string_view routingSnapshotPath,
    const std::uint64_t physicalOutboundLuid, const WindowsXrayLanRouting lan)
{
    return renderWindowsClientJson(configuration, slot, physicalOutboundInterface, proxy,
        splitTunnel, routingSnapshotPath, physicalOutboundLuid, lan);
}

profile::SecretBytes renderWindowsManagedXrayRealityClientJson(
    const AmneziaWireGuardConfiguration& configuration, const WindowsUserspaceSlotIdentity& slot,
    const std::string_view physicalOutboundInterface, const WindowsUserspaceProxyRenderView proxy,
    const SplitTunnelPolicy* const splitTunnel, const std::string_view routingSnapshotPath,
    const std::uint64_t physicalOutboundLuid, const WindowsXrayLanRouting lan)
{
    return renderWindowsClientJson(configuration.wireGuard, slot, physicalOutboundInterface, proxy,
        splitTunnel, routingSnapshotPath, physicalOutboundLuid, lan, &configuration.obfuscation);
}
#endif

profile::SecretBytes renderXrayRealityClientJson(
    const XrayRealityConfiguration& configuration,
    const std::string_view outboundInterface)
{
    return renderXrayRealityClientJsonForPlatform(
        configuration, XrayRealityTunnelInterfaceName, outboundInterface,
        std::nullopt);
}

} // namespace devour::agent
