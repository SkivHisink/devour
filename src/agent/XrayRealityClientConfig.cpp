#include "agent/XrayRealityClientConfig.h"
#include "agent/LocalAgentContract.h"

#include <array>
#include <charconv>
#include <span>
#include <stdexcept>
#include <string>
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

void appendJsonString(std::vector<std::uint8_t>& output,
                      const std::string_view value)
{
    output.push_back('"');
    for (const unsigned char byte : value) {
        if (byte < 0x20U) {
            throw std::invalid_argument("control byte in Xray JSON string");
        }
        if (byte == '"' || byte == '\\') {
            output.push_back('\\');
        }
        output.push_back(byte);
    }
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

// Upper bound of appendDeviceRoutingRules output, reserved before any
// credential is written (every byte may become a \uXXXX escape).
std::size_t deviceRoutingRulesBound(const SplitTunnelPolicy& policy) noexcept
{
    std::size_t bound = 1024U;
    for (const auto& rule : policy.routingRules) {
        bound += 512U;
        for (const auto& matcher : rule.domains) bound += matcher.size() * 6U + 8U;
        for (const auto& matcher : rule.ips) bound += matcher.size() * 6U + 8U;
    }
    return bound;
}

// Rules mode: DNS always uses the entry (no plaintext leak, no poisoned answer
// steering a routeOnly destination), then user rules in order, first match
// wins. One user rule may produce a domain and an IP Xray rule (Xray ANDs the
// fields of one rule; ours ORs its matchers). ruleTag u<N> lets the traffic
// journal name the rule that matched.
void appendDeviceRoutingRules(std::vector<std::uint8_t>& output,
                              const SplitTunnelPolicy& policy)
{
    append(output, "{\"type\":\"field\",\"ruleTag\":\"dns\",\"inboundTag\":[\"devour-tun\"],"
                   "\"port\":\"53\",\"outboundTag\":\"devour-reality\"},");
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
            append(output, "},");
        };
        emit("domain", rule.domains);
        emit("ip", rule.ips);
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
    append(output, "{\"type\":\"field\",\"inboundTag\":[\"devour-tun\"],\"process\":[");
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
    if (inverse) {
        if (!first) output.push_back(',');
        appendJsonString(output, "unresolved/");
        output.push_back(',');
        appendJsonString(output, std::string("devour-policy/") + std::string(routingSnapshotPath));
    }
    append(output, "],\"outboundTag\":");
    appendJsonString(output, inverse ? "devour-reality" : "devour-direct");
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

// Closes the routing object and the document. The observatory, when asked
// for, probes only the entry outbound; it never adds a listener or a route.
void appendDocumentTail(std::vector<std::uint8_t>& output,
                        const std::string_view entryProbeUrl)
{
    append(output, "]}");
    if (!entryProbeUrl.empty()) {
        append(output, ",\n\"observatory\":{\"subjectSelector\":[\"devour-reality\"],\"probeURL\":");
        appendJsonString(output, entryProbeUrl);
        append(output, ",\"probeInterval\":");
        appendJsonString(output, XrayEntryProbeInterval);
        append(output, ",\"enableConcurrency\":false}");
    }
    append(output, "\n}\n");
}

profile::SecretBytes renderClientJson(
    const XrayRealityConfiguration& configuration,
    const std::string_view tunnelInterface,
    const std::string_view outboundInterface,
    const std::optional<std::uint32_t> outboundSocketMark,
    const PrivateProxyRenderView* const privateProxy,
    const SplitTunnelPolicy* const splitTunnel = nullptr,
    const std::string_view routingSnapshotPath = {},
    const std::uint64_t physicalOutboundLuid = 0U,
    const std::string_view entryProbeUrl = {})
{
    if ((!entryProbeUrl.empty() && (privateProxy != nullptr || !validEntryProbeUrl(entryProbeUrl))) ||
        configuration.endpoint.hostname.has_value() ||
        !isValidWireGuardEndpointAddress(
            configuration.endpoint.address.address) ||
        configuration.endpoint.address.port == 0U ||
        !isValidXrayEntryConfiguration(configuration) ||
        configuration.mtu < 1280U || configuration.mtu > 9000U ||
        tunnelInterface.empty() || tunnelInterface.size() > 15U ||
        outboundInterface.empty() || outboundInterface.size() > 512U ||
        (outboundSocketMark.has_value() && *outboundSocketMark == 0U) ||
        (splitTunnel != nullptr && (!isValidSplitTunnelPolicy(*splitTunnel) ||
            (privateProxy == nullptr && !splitTunnel->routingRulesEnabled)))) {
        throw std::invalid_argument("invalid Xray entry client policy");
    }
    const bool rules = splitTunnel != nullptr && splitTunnel->routingRulesEnabled;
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
    if (inverseApplications && routingSnapshotPath.empty()) {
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
                   (rules ? deviceRoutingRulesBound(*splitTunnel) : 0U) +
                   (entryProbeUrl.empty() ? 0U : 2048U));
    append(output, privateProxy != nullptr
        ? "{\n\"log\":{\"loglevel\":\"info\",\"access\":\"none\",\"dnsLog\":false},\n"
        : "{\n\"log\":{\"loglevel\":\"info\"},\n");
    if (privateProxy != nullptr) {
        // Any engine-side domain lookup (including an application Freedom
        // destination) uses the proxy. Numeric resolver and entry addresses
        // avoid a bootstrap lookup through Windows' physical DNS servers.
        append(output, "\"dns\":{\"servers\":[{\"address\":\"1.1.1.1\",\"domains\":[\"regexp:.*\"]}],\"tag\":\"devour-dns\","
                       "\"disableFallback\":true},\n");
    }
    append(output,
           "\"inbounds\":[{\"tag\":\"devour-tun\",\"protocol\":\"tun\","
           "\"settings\":{\"name\":");
    appendJsonString(output, tunnelInterface);
    append(output, ",\"MTU\":");
    appendUnsigned(output, configuration.mtu);
    if (inverse || rules) {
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
    append(output,
           "}}],\n\"outbounds\":[{\"tag\":\"devour-reality\",");
    appendOutboundSettings(output, configuration);
    appendStreamSettings(output, configuration);
    append(output, ",\"sockopt\":{\"interface\":");
    appendJsonString(output, outboundBinding);
    if (outboundSocketMark.has_value()) {
        append(output, ",\"mark\":");
        appendUnsigned(output, *outboundSocketMark);
    }
    append(output, "}},\"mux\":{\"enabled\":false}}");
    if (applications || rules) {
        append(output, ",{\"tag\":\"devour-direct\",\"protocol\":\"freedom\",\"settings\":{\"domainStrategy\":\"ForceIP\"},"
                       "\"streamSettings\":{\"sockopt\":{\"interface\":");
        appendJsonString(output, outboundBinding);
        if (outboundSocketMark.has_value()) {
            append(output, ",\"mark\":");
            appendUnsigned(output, *outboundSocketMark);
        }
        append(output, "}}}");
    }
    if (rules) append(output, ",{\"tag\":\"devour-block\",\"protocol\":\"blackhole\",\"settings\":{}}");
    append(output, "],\n\"routing\":{\"domainStrategy\":");
    appendJsonString(output, privateProxy != nullptr || rules ? "AsIs" : "IPIfNonMatch");
    append(output, ",\"rules\":[");
    if (rules) {
        if (privateProxy != nullptr) {
            append(output, "{\"type\":\"field\",\"inboundTag\":[\"devour-reserve-probe\"],\"outboundTag\":\"devour-reality\"},"
                           "{\"type\":\"field\",\"inboundTag\":[\"devour-dns\"],\"outboundTag\":\"devour-reality\"},");
        }
        appendDeviceRoutingRules(output, *splitTunnel);
        appendDocumentTail(output, entryProbeUrl);
        return profile::SecretBytes(std::move(output));
    }
    if (inverse) appendInverseRoutingRules(output, *splitTunnel);
    if (applications) appendApplicationRoutingRule(output, *splitTunnel, routingSnapshotPath);
    if (inverseApplications) {
        // A reserve health proof is always an entry proof, independent of
        // destination and application selectors.
        append(output, "{\"type\":\"field\",\"inboundTag\":[\"devour-reserve-probe\"],"
                       "\"outboundTag\":\"devour-reality\"},"
                       "{\"type\":\"field\",\"inboundTag\":[\"devour-tun\"],"
                       "\"outboundTag\":\"devour-direct\"},"
                       "{\"type\":\"field\",\"inboundTag\":[\"devour-dns\"],\"outboundTag\":\"devour-reality\"}]}\n}\n");
        return profile::SecretBytes(std::move(output));
    }
    // Only included destination routes enter the TUN. Preserve the entry
    // fallback for DNS answers without inspectable SNI and for private probes;
    // a freedom fallback here would leak selected encrypted traffic.
    append(output, "{\"type\":\"field\",\"inboundTag\":[\"devour-tun\"");
    if (privateProxy != nullptr) {
        append(output, ",\"devour-reserve-probe\"");
    }
    append(output, "],\"outboundTag\":\"devour-reality\"}");
    if (privateProxy != nullptr) append(output,
        ",{\"type\":\"field\",\"inboundTag\":[\"devour-dns\"],\"outboundTag\":\"devour-reality\"}");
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
    const std::string_view entryProbeUrl)
{
    // Only a rules-mode policy is accepted here; legacy selectors stay Windows.
    if (routingRules != nullptr && !routingRules->routingRulesEnabled) {
        throw std::invalid_argument("unsupported Xray platform split policy");
    }
    return renderClientJson(configuration, tunnelInterface, outboundInterface,
                            outboundSocketMark, nullptr, routingRules, {}, 0U,
                            entryProbeUrl);
}

#ifdef _WIN32
profile::SecretBytes renderWindowsManagedXrayRealityClientJson(
    const XrayRealityConfiguration& configuration,
    const WindowsUserspaceSlotIdentity& slot,
    const std::string_view physicalOutboundInterface,
    const WindowsUserspaceProxyRenderView proxy,
    const SplitTunnelPolicy* const splitTunnel,
    const std::string_view routingSnapshotPath,
    const std::uint64_t physicalOutboundLuid)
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
                            std::nullopt, &view, splitTunnel, routingSnapshotPath, physicalOutboundLuid);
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
