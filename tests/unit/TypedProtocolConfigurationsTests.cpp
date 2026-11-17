#include "agent/ProtocolConfiguration.h"
#include "agent/TypedProtocolConfigurations.h"

#include <array>
#include <algorithm>
#include <cstdint>
#include <functional>
#include <iostream>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using devour::agent::AgentProfileCandidate;
using devour::agent::ProtocolConfigurationError;
using devour::agent::TypedProtocolConfigurationError;
using devour::profile::CandidateTransport;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void appendHead(
    std::vector<std::uint8_t>& output,
    const std::uint8_t major,
    const std::uint64_t value)
{
    if (value < 24U) {
        output.push_back(static_cast<std::uint8_t>((major << 5U) | value));
        return;
    }
    if (value <= 0xffU) {
        output.push_back(static_cast<std::uint8_t>((major << 5U) | 24U));
        output.push_back(static_cast<std::uint8_t>(value));
        return;
    }
    if (value <= 0xffffU) {
        output.push_back(static_cast<std::uint8_t>((major << 5U) | 25U));
        output.push_back(static_cast<std::uint8_t>(value >> 8U));
        output.push_back(static_cast<std::uint8_t>(value));
        return;
    }
    output.push_back(static_cast<std::uint8_t>((major << 5U) | 26U));
    for (int shift = 24; shift >= 0; shift -= 8) {
        output.push_back(static_cast<std::uint8_t>(value >> shift));
    }
}

void appendArray(std::vector<std::uint8_t>& output, const std::size_t size)
{
    appendHead(output, 4U, size);
}

void appendUnsigned(
    std::vector<std::uint8_t>& output, const std::uint64_t value)
{
    appendHead(output, 0U, value);
}

void appendBytes(
    std::vector<std::uint8_t>& output,
    const std::span<const std::uint8_t> value)
{
    appendHead(output, 2U, value.size());
    output.insert(output.end(), value.begin(), value.end());
}

void appendText(
    std::vector<std::uint8_t>& output, const std::string_view value)
{
    appendHead(output, 3U, value.size());
    output.insert(output.end(), value.begin(), value.end());
}

void appendEndpoint(std::vector<std::uint8_t>& output)
{
    appendArray(output, 3U);
    appendUnsigned(output, 4U);
    constexpr std::array address{203U, 0U, 113U, 10U};
    const std::array<std::uint8_t, 4U> bytes{
        static_cast<std::uint8_t>(address[0]),
        static_cast<std::uint8_t>(address[1]),
        static_cast<std::uint8_t>(address[2]),
        static_cast<std::uint8_t>(address[3]),
    };
    appendBytes(output, bytes);
    appendUnsigned(output, 443U);
}

[[nodiscard]] std::vector<std::uint8_t> hexBytes(
    const std::string_view value)
{
    const auto nibble = [](const char character) -> std::uint8_t {
        if (character >= '0' && character <= '9') {
            return static_cast<std::uint8_t>(character - '0');
        }
        if (character >= 'a' && character <= 'f') {
            return static_cast<std::uint8_t>(character - 'a' + 10);
        }
        throw std::runtime_error("invalid test hex");
    };
    expect(value.size() % 2U == 0U, "odd test hex");
    std::vector<std::uint8_t> output;
    output.reserve(value.size() / 2U);
    for (std::size_t index = 0U; index < value.size(); index += 2U) {
        output.push_back(static_cast<std::uint8_t>(
            (nibble(value[index]) << 4U) | nibble(value[index + 1U])));
    }
    return output;
}

[[nodiscard]] std::vector<std::uint8_t> wireGuardConfiguration()
{
    return hexBytes(
        "8302855820111111111111111111111111111111111111111111111111111111111111111100818304440a42000218208282044401010101820444080808081905008558202222222222222222222222222222222222222222222222222222222222222222f6827577672d656e782d30312e6578616d706c652e6e657419ca6c82830444000000000083065000000000000000000000000000000000001819");
}

[[nodiscard]] std::vector<std::uint8_t> amneziaConfiguration(
    const std::uint64_t version = 2U,
    const std::uint64_t s3 = 0U,
    const std::uint64_t s4 = 0U,
    const bool duplicateHeader = false)
{
    std::vector<std::uint8_t> output;
    appendArray(output, 3U);
    appendUnsigned(output, version);
    const auto wireGuard = wireGuardConfiguration();
    appendBytes(output, wireGuard);
    appendArray(output, 11U);
    for (const auto value : std::array<std::uint64_t, 11U>{
             5U, 40U, 1000U, 128U, 128U, s3, s4,
             4136342092U, 1554590791U, 384387082U,
             duplicateHeader ? 384387082U : 3318813352U,
         }) {
        appendUnsigned(output, value);
    }
    return output;
}

[[nodiscard]] std::vector<std::uint8_t> xrayConfiguration(
    const bool invalidUuid = false,
    const std::size_t shortIdBytes = 4U)
{
    std::vector<std::uint8_t> output;
    appendArray(output, 9U);
    appendUnsigned(output, 1U);
    appendEndpoint(output);
    std::array<std::uint8_t, 16U> uuid{};
    uuid.fill(0x11U);
    uuid[6] = invalidUuid ? 0x01U : 0x41U;
    uuid[8] = 0x81U;
    appendBytes(output, uuid);
    std::array<std::uint8_t, 32U> publicKey{};
    publicKey.fill(0x22U);
    appendBytes(output, publicKey);
    appendText(output, "www.microsoft.com");
    std::vector<std::uint8_t> shortId(shortIdBytes, 0x33U);
    appendBytes(output, shortId);
    appendUnsigned(output, 1U);
    appendUnsigned(output, 1U);
    appendUnsigned(output, 1500U);
    return output;
}

struct XrayEntryFields {
    std::uint64_t version{2U};
    std::uint64_t protocol{2U};
    std::vector<std::uint8_t> uuid{
        hexBytes("11111111111141118111111111111111")};
    std::string password;
    std::string serverName{"entry.example.net"};
    std::uint64_t network{1U};
    bool tls{true};
    std::uint64_t cipher{1U};
    std::string websocketHost;
    std::string websocketPath;
    std::uint64_t mtu{1500U};
    bool hostnameEndpoint{false};
    bool extendedEnvelope{false};
    bool excludeLan{false};
    std::uint64_t flow{1U};
    std::vector<std::uint8_t> realityPublicKey;
    std::vector<std::uint8_t> shortId;
    std::uint64_t fingerprint{1U};
};

[[nodiscard]] XrayEntryFields trojanFields()
{
    XrayEntryFields fields;
    fields.protocol = 3U;
    fields.uuid.clear();
    fields.password = "synthetic-test-password";
    fields.cipher = 0U;
    return fields;
}

// Independent wire fixture: malformed fields must reach the parser without
// being rejected by the production encoder first.
[[nodiscard]] std::vector<std::uint8_t> xrayEntryConfiguration(
    const XrayEntryFields& fields)
{
    std::vector<std::uint8_t> output;
    appendArray(output, fields.extendedEnvelope ? 17U : 12U);
    appendUnsigned(output, fields.version);
    appendUnsigned(output, fields.protocol);
    if (fields.hostnameEndpoint) {
        appendArray(output, 2U);
        appendText(output, "entry.example.net");
        appendUnsigned(output, 443U);
    } else {
        appendEndpoint(output);
    }
    appendBytes(output, fields.uuid);
    appendBytes(output, std::span(
        reinterpret_cast<const std::uint8_t*>(fields.password.data()),
        fields.password.size()));
    appendText(output, fields.serverName);
    appendUnsigned(output, fields.network);
    output.push_back(fields.tls ? 0xf5U : 0xf4U);
    appendUnsigned(output, fields.cipher);
    appendText(output, fields.websocketHost);
    appendText(output, fields.websocketPath);
    appendUnsigned(output, fields.mtu);
    if (fields.extendedEnvelope) {
        output.push_back(fields.excludeLan ? 0xf5U : 0xf4U);
        appendUnsigned(output, fields.flow);
        appendBytes(output, fields.realityPublicKey);
        appendBytes(output, fields.shortId);
        appendUnsigned(output, fields.fingerprint);
    }
    return output;
}

[[nodiscard]] XrayEntryFields shadowsocksFields(const std::uint64_t method = 1U)
{
    XrayEntryFields fields;
    fields.version = 3U;
    fields.protocol = 4U;
    fields.extendedEnvelope = true;
    fields.uuid.clear();
    fields.serverName.clear();
    fields.tls = false;
    fields.cipher = method;
    fields.password = method <= 3U ? "synthetic-\"password\\value"
        : method == 4U ? "AAAAAAAAAAAAAAAAAAAAAA=="
                       : "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
    return fields;
}

[[nodiscard]] XrayEntryFields vlessFields(const bool reality = false)
{
    XrayEntryFields fields;
    fields.version = 3U;
    fields.protocol = reality ? 1U : 5U;
    fields.extendedEnvelope = true;
    fields.cipher = 0U;
    fields.flow = 0U;
    if (reality) fields.realityPublicKey.assign(32U, 0x22U);
    return fields;
}

[[nodiscard]] std::vector<std::uint8_t> hysteriaConfiguration(
    const bool includePin = true,
    const bool excludeLan = false)
{
    std::vector<std::uint8_t> output;
    appendArray(output, 9U);
    appendUnsigned(output, 1U);
    appendEndpoint(output);
    appendText(output, "u123456@hy2");
    constexpr std::string_view password = "secret-token";
    appendBytes(output, std::span(
        reinterpret_cast<const std::uint8_t*>(password.data()),
        password.size()));
    appendText(output, "www.microsoft.com");
    appendUnsigned(output, 2U);
    if (includePin) {
        std::array<std::uint8_t, 32U> pin{};
        pin.fill(0x44U);
        appendBytes(output, pin);
    } else {
        output.push_back(0xf6U);
    }
    appendUnsigned(output, 1500U);
    output.push_back(excludeLan ? 0xf5U : 0xf4U);
    return output;
}

[[nodiscard]] std::vector<std::uint8_t> openVpnConfiguration(
    const bool rawConfiguration = false,
    const std::uint64_t transport = 1U,
    const bool encryptedPrivateKey = false)
{
    std::vector<std::uint8_t> output;
    appendArray(output, 10U);
    appendUnsigned(output, 1U);
    appendEndpoint(output);
    appendUnsigned(output, transport);
    const std::string certificate = rawConfiguration
        ? "client\nremote vpn.example.net 443\nscript-security 2\n"
        : "-----BEGIN CERTIFICATE-----\n"
          "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n"
          "-----END CERTIFICATE-----\n";
    const std::string privateKey = rawConfiguration
        ? certificate
        : encryptedPrivateKey
        ? "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
          "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n"
          "-----END ENCRYPTED PRIVATE KEY-----\n"
        : "-----BEGIN PRIVATE KEY-----\n"
          "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n"
          "-----END PRIVATE KEY-----\n";
    const auto asBytes = [](const std::string& value) {
        return std::span(
            reinterpret_cast<const std::uint8_t*>(value.data()),
            value.size());
    };
    appendBytes(output, asBytes(certificate));
    appendBytes(output, asBytes(certificate));
    appendBytes(output, asBytes(privateKey));
    output.push_back(0xf6U);
    output.push_back(0xf6U);
    appendText(output, "vpn.example.net");
    appendUnsigned(output, 1500U);
    return output;
}

[[nodiscard]] AgentProfileCandidate candidate(
    std::string protocol,
    const CandidateTransport transport)
{
    return {
        .id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        .entryCode = "enx_01",
        .faultDomain = "enx/rack-a",
        .protocol = std::move(protocol),
        .priority = 100U,
        .transport = transport,
        .envelopeVersion = 1U,
        .recipientKeyId = "x25519-test",
    };
}

void allTypedConfigurationsParse()
{
    expect(devour::agent::parseAmneziaWireGuardConfiguration(
               SecretBytes(amneziaConfiguration())).parsed(),
           "valid AmneziaWG configuration was rejected");
    expect(devour::agent::parseXrayRealityConfiguration(
               SecretBytes(xrayConfiguration())).parsed(),
           "valid Xray/Reality configuration was rejected");
    expect(devour::agent::parseHysteria2Configuration(
               SecretBytes(hysteriaConfiguration())).parsed(),
           "valid Hysteria2 configuration was rejected");
    expect(devour::agent::parseOpenVpnConfiguration(
               SecretBytes(openVpnConfiguration())).parsed(),
           "valid OpenVPN configuration was rejected");
}

void unifiedPolicyAcceptsAllFiveEngines()
{
    const auto wireGuard = devour::agent::validateProtocolConfiguration(
        candidate("wg_adaptive", CandidateTransport::Udp),
        SecretBytes(wireGuardConfiguration()));
    const auto amnezia = devour::agent::validateProtocolConfiguration(
        candidate("amneziawg", CandidateTransport::Udp),
        SecretBytes(amneziaConfiguration()));
    const auto xray = devour::agent::validateProtocolConfiguration(
        candidate("xray_client", CandidateTransport::TcpTls),
        SecretBytes(xrayConfiguration()));
    const auto hysteria = devour::agent::validateProtocolConfiguration(
        candidate("hysteria2", CandidateTransport::UdpQuic),
        SecretBytes(hysteriaConfiguration()));
    const auto openVpn = devour::agent::validateProtocolConfiguration(
        candidate("openvpn", CandidateTransport::Udp),
        SecretBytes(openVpnConfiguration()));
    expect(wireGuard.validated() && wireGuard.wireGuard.has_value(),
           "WireGuard policy path changed");
    expect(amnezia.validated() && amnezia.amneziaWireGuard.has_value(),
           "AmneziaWG policy path is unavailable");
    expect(xray.validated() && xray.xrayReality.has_value(),
           "Xray/Reality policy path is unavailable");
    expect(hysteria.validated() && hysteria.hysteria2.has_value(),
           "Hysteria2 policy path is unavailable");
    expect(openVpn.validated() && openVpn.openVpn.has_value(),
           "OpenVPN policy path is unavailable");
}

void transportMatrixRejectsCrossProtocolConfusion()
{
    expect(devour::agent::validateProtocolConfiguration(
               candidate("amneziawg", CandidateTransport::UdpQuic),
               SecretBytes(amneziaConfiguration())).error ==
               ProtocolConfigurationError::UnsupportedTransport,
           "AmneziaWG accepted QUIC transport");
    expect(devour::agent::validateProtocolConfiguration(
               candidate("xray_client", CandidateTransport::Tcp),
               SecretBytes(xrayConfiguration())).error ==
               ProtocolConfigurationError::UnsupportedTransport,
           "Reality accepted unauthenticated TCP transport");
    expect(devour::agent::validateProtocolConfiguration(
               candidate("hysteria2", CandidateTransport::Udp),
               SecretBytes(hysteriaConfiguration())).error ==
               ProtocolConfigurationError::UnsupportedTransport,
           "Hysteria2 accepted non-QUIC transport");
    expect(devour::agent::validateProtocolConfiguration(
               candidate("openvpn", CandidateTransport::TcpTls),
               SecretBytes(openVpnConfiguration(false, 1U))).error ==
               ProtocolConfigurationError::PolicyRejected,
           "OpenVPN candidate/config transport mismatch was accepted");
}

void amneziaVersionAndObfuscationAreBound()
{
    expect(devour::agent::parseAmneziaWireGuardConfiguration(
               SecretBytes(amneziaConfiguration(3U, 0U, 0U))).error ==
               TypedProtocolConfigurationError::UnsupportedVersion,
           "AWG accepted an unknown configuration version");
    expect(devour::agent::parseAmneziaWireGuardConfiguration(
               SecretBytes(amneziaConfiguration(1U, 16U, 8U))).error ==
               TypedProtocolConfigurationError::InvalidObfuscation,
           "AWG v1 accepted AWG v2 S3/S4 fields");
    expect(devour::agent::parseAmneziaWireGuardConfiguration(
               SecretBytes(amneziaConfiguration(2U, 0U, 0U, true))).error ==
               TypedProtocolConfigurationError::InvalidObfuscation,
           "AWG accepted duplicate packet headers");
}

void realityIdentityIsStrict()
{
    expect(devour::agent::parseXrayRealityConfiguration(
               SecretBytes(xrayConfiguration(true))).error ==
               TypedProtocolConfigurationError::InvalidCredential,
           "Reality accepted an invalid UUID variant/version");
    expect(devour::agent::parseXrayRealityConfiguration(
               SecretBytes(xrayConfiguration(false, 3U))).error ==
               TypedProtocolConfigurationError::Malformed,
           "Reality accepted a non-server short ID size");
}

void xrayEntryWireFormatRoundTrips()
{
    for (const bool trojan : {false, true}) {
        for (const bool websocket : {false, true}) {
            for (const bool tls : {false, true}) {
                if (trojan && !tls) continue;
                for (const bool hostname : {false, true}) {
                    auto fields = trojan ? trojanFields() : XrayEntryFields{};
                    fields.tls = tls;
                    fields.hostnameEndpoint = hostname;
                    if (!tls) fields.serverName.clear();
                    if (websocket) {
                        fields.network = 2U;
                        fields.websocketHost = "front.example.net";
                        fields.websocketPath = "/ws";
                    }
                    const auto wire = xrayEntryConfiguration(fields);
                    const auto parsed = devour::agent::parseXrayRealityConfiguration(
                        SecretBytes(wire));
                    expect(parsed.parsed(), "valid Xray v2 combination rejected");
                    const auto& configuration = *parsed.configuration;
                    expect(configuration.entryProtocol == (trojan
                               ? devour::agent::XrayEntryProtocol::Trojan
                               : devour::agent::XrayEntryProtocol::Vmess) &&
                               configuration.tls == tls &&
                               configuration.endpoint.hostname.has_value() == hostname,
                           "Xray v2 discriminator, endpoint or TLS changed");
                    const auto encoded = devour::agent::encodeXrayEntryConfiguration(
                        configuration);
                    expect(std::vector<std::uint8_t>(
                               encoded.bytes().begin(), encoded.bytes().end()) == wire,
                           "Xray v2 encoder differs from independent wire contract");
                    expect(devour::agent::validateProtocolConfiguration(
                               candidate(trojan ? "trojan" : "vmess", tls
                                   ? CandidateTransport::TcpTls : CandidateTransport::Tcp),
                               encoded).validated(),
                           "valid Xray v2 candidate rejected");
                }
            }
        }
    }
    for (const auto cipher : {1U, 2U, 3U}) {
        XrayEntryFields fields;
        fields.cipher = cipher;
        const auto parsed = devour::agent::parseXrayRealityConfiguration(
            SecretBytes(xrayEntryConfiguration(fields)));
        expect(parsed.parsed() &&
                   static_cast<unsigned>(parsed.configuration->vmessSecurity) == cipher,
               "VMess encrypted payload cipher did not survive decoding");
    }
}

void xrayEntryRejectsInvalidWirePolicies()
{
    using Mutation = std::function<void(XrayEntryFields&)>;
    const std::vector<std::pair<std::string, Mutation>> invalidVmess{
        {"unknown version", [](auto& f) { f.version = 3U; }},
        {"legacy protocol in v2", [](auto& f) { f.protocol = 1U; }},
        {"unknown protocol", [](auto& f) { f.protocol = 4U; }},
        {"missing UUID", [](auto& f) { f.uuid.clear(); }},
        {"short UUID", [](auto& f) { f.uuid.pop_back(); }},
        {"UUID variant", [](auto& f) { f.uuid[8] = 0U; }},
        {"UUID version", [](auto& f) { f.uuid[6] = 0U; }},
        {"VMess password", [](auto& f) { f.password = "unexpected"; }},
        {"missing TLS SNI", [](auto& f) { f.serverName.clear(); }},
        {"noncanonical TLS SNI", [](auto& f) { f.serverName = "Entry.example.net"; }},
        {"plaintext with TLS SNI", [](auto& f) { f.tls = false; }},
        {"unknown transport", [](auto& f) { f.network = 3U; }},
        {"unencrypted cipher", [](auto& f) { f.cipher = 0U; }},
        {"unknown cipher", [](auto& f) { f.cipher = 4U; }},
        {"low MTU", [](auto& f) { f.mtu = 1279U; }},
        {"high MTU", [](auto& f) { f.mtu = 9001U; }},
        {"TCP with WS path", [](auto& f) { f.websocketPath = "/ws"; }},
        {"TCP with WS host", [](auto& f) { f.websocketHost = "front.example.net"; }},
        {"WS missing path", [](auto& f) { f.network = 2U; }},
        {"WS relative path", [](auto& f) { f.network = 2U; f.websocketPath = "ws"; }},
        {"WS path fragment", [](auto& f) { f.network = 2U; f.websocketPath = "/ws#fragment"; }},
        {"WS early-data query", [](auto& f) { f.network = 2U; f.websocketPath = "/ws?ed=2048"; }},
        {"WS incomplete escape", [](auto& f) { f.network = 2U; f.websocketPath = "/bad%"; }},
        {"WS short escape", [](auto& f) { f.network = 2U; f.websocketPath = "/bad%2"; }},
        {"WS invalid escape", [](auto& f) { f.network = 2U; f.websocketPath = "/bad%QQ"; }},
        {"WS path control", [](auto& f) { f.network = 2U; f.websocketPath = "/ws\r\n"; }},
        {"WS path DEL", [](auto& f) { f.network = 2U; f.websocketPath = "/ws\x7f"; }},
        {"WS path Unicode", [](auto& f) { f.network = 2U; f.websocketPath = "/\xc3\xa9"; }},
        {"WS oversized path", [](auto& f) { f.network = 2U; f.websocketPath.assign(2049U, '/'); }},
        {"WS invalid host", [](auto& f) { f.network = 2U; f.websocketPath = "/"; f.websocketHost = "127.0.0.1"; }},
    };
    for (const auto& [name, mutate] : invalidVmess) {
        XrayEntryFields fields;
        mutate(fields);
        expect(!devour::agent::parseXrayRealityConfiguration(
                   SecretBytes(xrayEntryConfiguration(fields))).parsed(),
               "Xray v2 accepted " + name);
    }
    const std::vector<std::pair<std::string, Mutation>> invalidTrojan{
        {"missing password", [](auto& f) { f.password.clear(); }},
        {"oversized password", [](auto& f) { f.password.assign(1025U, 'a'); }},
        {"password NUL", [](auto& f) { f.password.push_back('\0'); }},
        {"password DEL", [](auto& f) { f.password.push_back('\x7f'); }},
        {"password Unicode", [](auto& f) { f.password = "\xc3\xa9"; }},
        {"unexpected UUID", [](auto& f) { f.uuid.assign(16U, 0U); }},
        {"unexpected cipher", [](auto& f) { f.cipher = 1U; }},
        {"without TLS", [](auto& f) { f.tls = false; f.serverName.clear(); }},
    };
    for (const auto& [name, mutate] : invalidTrojan) {
        auto fields = trojanFields();
        mutate(fields);
        expect(!devour::agent::parseXrayRealityConfiguration(
                   SecretBytes(xrayEntryConfiguration(fields))).parsed(),
               "Trojan accepted " + name);
    }
    auto boundaries = trojanFields();
    boundaries.password.assign(1024U, '~');
    boundaries.network = 2U;
    boundaries.websocketPath.assign(2048U, '/');
    boundaries.mtu = 9000U;
    expect(devour::agent::parseXrayRealityConfiguration(
               SecretBytes(xrayEntryConfiguration(boundaries))).parsed(),
           "valid maximum Xray v2 field lengths rejected");
}

void xrayWebSocketPathAndHostAreBound()
{
    for (const bool hostname : {false, true}) {
        for (const bool tls : {false, true}) {
            for (const bool explicitHost : {false, true}) {
                XrayEntryFields fields;
                fields.hostnameEndpoint = hostname;
                fields.tls = tls;
                if (!tls) fields.serverName.clear();
                fields.network = 2U;
                fields.websocketPath = "/path%20value";
                if (explicitHost) fields.websocketHost = "front.example.net";
                const bool valid = tls || !hostname || explicitHost;
                const auto wire = xrayEntryConfiguration(fields);
                expect(devour::agent::parseXrayRealityConfiguration(
                           SecretBytes(wire)).parsed() == valid,
                       "CBOR WebSocket Host policy or valid escape changed");

                fields.websocketHost = "front.example.net";
                auto direct = devour::agent::parseXrayRealityConfiguration(
                    SecretBytes(xrayEntryConfiguration(fields)));
                expect(direct.parsed(), "direct WebSocket Host test seed invalid");
                if (!explicitHost) direct.configuration->websocketHost.clear();
                expect(devour::agent::isValidXrayEntryConfiguration(
                           *direct.configuration) == valid &&
                           (devour::agent::encodeXrayEntryConfiguration(
                               *direct.configuration).size() != 0U) == valid,
                       "direct WebSocket Host policy differs from CBOR boundary");
            }
        }
    }
}

void xrayEntryRejectsMalformedCbor()
{
    const auto wire = xrayEntryConfiguration(trojanFields());
    for (std::size_t size = 0U; size < wire.size(); ++size) {
        expect(!devour::agent::parseXrayRealityConfiguration(SecretBytes(
                   std::vector<std::uint8_t>(wire.begin(), wire.begin() + size))).parsed(),
               "truncated Xray v2 CBOR accepted");
    }
    auto malformed = wire;
    malformed.push_back(0U);
    expect(!devour::agent::parseXrayRealityConfiguration(SecretBytes(malformed)).parsed(),
           "Xray v2 accepted trailing data");
    for (const auto head : std::array<std::uint8_t, 4U>{0x89U, 0x8bU, 0x8dU, 0x9fU}) {
        malformed = wire;
        malformed[0] = head;
        expect(!devour::agent::parseXrayRealityConfiguration(SecretBytes(malformed)).parsed(),
               "Xray v2 accepted wrong or indefinite array length");
    }
    malformed = wire;
    malformed.insert(malformed.begin() + 1, 0x18U);
    expect(!devour::agent::parseXrayRealityConfiguration(SecretBytes(malformed)).parsed(),
           "Xray v2 accepted noncanonical integer encoding");
}

void xrayEntryProtocolAndTransportAreBound()
{
    const std::array<std::string, 3U> protocols{"xray_client", "vmess", "trojan"};
    const std::array<std::vector<std::uint8_t>, 3U> configurations{
        xrayConfiguration(), xrayEntryConfiguration(XrayEntryFields{}),
        xrayEntryConfiguration(trojanFields()),
    };
    for (std::size_t code = 0U; code < protocols.size(); ++code) {
        for (std::size_t wire = 0U; wire < configurations.size(); ++wire) {
            const auto result = devour::agent::validateProtocolConfiguration(
                candidate(protocols[code], CandidateTransport::TcpTls),
                SecretBytes(configurations[wire]));
            expect(code == wire ? result.validated() :
                       result.error == ProtocolConfigurationError::PolicyRejected,
                   "Xray candidate protocol was not bound to decoded discriminator");
        }
    }
    XrayEntryFields plaintext;
    plaintext.tls = false;
    plaintext.serverName.clear();
    expect(devour::agent::validateProtocolConfiguration(
               candidate("vmess", CandidateTransport::TcpTls),
               SecretBytes(xrayEntryConfiguration(plaintext))).error ==
               ProtocolConfigurationError::PolicyRejected,
           "VMess plaintext configuration accepted as TLS candidate");
    expect(devour::agent::validateProtocolConfiguration(
               candidate("vmess", CandidateTransport::Tcp),
               SecretBytes(configurations[1])).error == ProtocolConfigurationError::PolicyRejected,
           "VMess TLS configuration accepted as plaintext candidate");
    const auto legacy = devour::agent::parseXrayRealityConfiguration(
        SecretBytes(configurations[0]));
    expect(legacy.parsed() && legacy.configuration->entryProtocol ==
               devour::agent::XrayEntryProtocol::VlessReality &&
               devour::agent::isValidXrayEntryConfiguration(*legacy.configuration) &&
               devour::agent::parseXrayRealityConfiguration(
                   devour::agent::encodeXrayEntryConfiguration(*legacy.configuration)).parsed(),
           "legacy VLESS v1 stopped being readable or could not migrate to strict v3");
}

void xrayEntryDirectConfigurationsAreValidated()
{
    using Configuration = devour::agent::XrayRealityConfiguration;
    using Mutation = std::function<void(Configuration&)>;
    const std::vector<std::pair<std::string, Mutation>> invalid{
        {"Reality key", [](auto& c) { c.realityPublicKey[0] = 1U; }},
        {"Reality short ID", [](auto& c) { c.shortId[0] = 1U; }},
        {"Reality short ID count", [](auto& c) { c.shortIdBytes = 1U; }},
        {"Reality fingerprint", [](auto& c) { c.fingerprint = devour::agent::XrayRealityFingerprint::Firefox; }},
        {"Reality flow", [](auto& c) { c.flow = devour::agent::XrayRealityFlow::VisionUdp443; }},
        {"zero port", [](auto& c) { c.endpoint.address.port = 0U; }},
        {"unknown address family", [](auto& c) { c.endpoint.address.address.family = static_cast<devour::agent::WireGuardAddressFamily>(5U); }},
        {"ambiguous hostname and IP", [](auto& c) { c.endpoint.hostname = "entry.example.net"; }},
        {"IPv4 hidden bytes", [](auto& c) { c.endpoint.address.address.bytes[15] = 1U; }},
        {"loopback endpoint", [](auto& c) { c.endpoint.address.address.bytes[0] = 127U; }},
        {"unknown protocol", [](auto& c) { c.entryProtocol = static_cast<devour::agent::XrayEntryProtocol>(255U); }},
        {"unknown stream", [](auto& c) { c.network = static_cast<devour::agent::XrayStreamNetwork>(255U); }},
        {"WS incomplete escape", [](auto& c) { c.network = devour::agent::XrayStreamNetwork::WebSocket; c.websocketPath = "/bad%"; }},
        {"WS short escape", [](auto& c) { c.network = devour::agent::XrayStreamNetwork::WebSocket; c.websocketPath = "/bad%2"; }},
        {"WS invalid escape", [](auto& c) { c.network = devour::agent::XrayStreamNetwork::WebSocket; c.websocketPath = "/bad%QQ"; }},
    };
    for (const auto& [name, mutate] : invalid) {
        auto parsed = devour::agent::parseXrayRealityConfiguration(
            SecretBytes(xrayEntryConfiguration(XrayEntryFields{})));
        expect(parsed.parsed(), "direct validation seed invalid");
        mutate(*parsed.configuration);
        expect(!devour::agent::isValidXrayEntryConfiguration(*parsed.configuration) &&
                   devour::agent::encodeXrayEntryConfiguration(*parsed.configuration).size() == 0U,
               "direct Xray configuration accepted " + name);
    }
    auto trojan = devour::agent::parseXrayRealityConfiguration(
        SecretBytes(xrayEntryConfiguration(trojanFields())));
    expect(trojan.parsed(), "direct Trojan validation seed invalid");
    trojan.configuration->vmessSecurity = devour::agent::XrayVmessSecurity::Aes128Gcm;
    expect(!devour::agent::isValidXrayEntryConfiguration(*trojan.configuration) &&
               devour::agent::encodeXrayEntryConfiguration(*trojan.configuration).size() == 0U,
           "Trojan accepted noncanonical dormant VMess cipher");
}

void extendedXrayWireFormatAndEntryTransportRoundTrip()
{
    using namespace devour::agent;
    const auto check = [](const XrayEntryFields& fields, const std::string& protocol,
                          const CandidateTransport transport) {
        const auto wire = xrayEntryConfiguration(fields);
        const auto parsed = parseXrayRealityConfiguration(SecretBytes(wire));
        expect(parsed.parsed(), "valid extended Xray entry was rejected");
        const auto& configuration = *parsed.configuration;
        expect(static_cast<std::uint64_t>(configuration.entryProtocol) == fields.protocol &&
                   configuration.excludeLan == fields.excludeLan &&
                   static_cast<std::uint64_t>(configuration.flow) == fields.flow &&
                   configuration.shortIdBytes == fields.shortId.size() &&
                   configuration.endpoint.hostname.has_value() == fields.hostnameEndpoint &&
                   std::string(configuration.password.bytes().begin(),
                               configuration.password.bytes().end()) == fields.password,
               "extended Xray entry lost its discriminator, credentials or policy");
        const auto encoded = encodeXrayEntryConfiguration(configuration);
        expect(std::ranges::equal(encoded.bytes(), wire),
               "extended Xray encoder differs from independent 17-field v3 contract");
        expect(validateProtocolConfiguration(candidate(protocol, transport), encoded).validated(),
               "valid extended Xray entry did not cross the agent policy boundary");
    };
    for (const auto method : {1U, 2U, 3U, 4U, 5U, 6U}) {
        for (const bool hostname : {false, true}) {
            for (const bool lan : {false, true}) {
                auto fields = shadowsocksFields(method);
                fields.hostnameEndpoint = hostname;
                fields.excludeLan = lan;
                check(fields, "shadowsocks", CandidateTransport::Tcp);
                check(fields, "shadowsocks", CandidateTransport::Udp);
            }
        }
    }
    for (const auto method : {1U, 2U, 3U}) {
        auto fields = shadowsocksFields(method);
        fields.password = "escaped-\"\\: " "\xc3\xa9\xf0\x9f\x94\x92";
        check(fields, "shadowsocks", CandidateTransport::Tcp);
        fields.password.assign(1024U, '~');
        check(fields, "shadowsocks", CandidateTransport::Udp);
    }
    for (const auto method : {4U, 5U}) {
        auto fields = shadowsocksFields(method);
        fields.password += ":" + fields.password + ":" + fields.password;
        check(fields, "shadowsocks", CandidateTransport::Udp);
    }
    for (const auto method : {4U, 5U, 6U}) {
        auto fields = shadowsocksFields(method);
        // Both symbols belong to standard Base64 and must remain unmodified.
        fields.password[0] = '+';
        fields.password[1] = '/';
        check(fields, "shadowsocks", CandidateTransport::Tcp);
    }
    for (const bool hostname : {false, true}) {
        for (const auto flow : {0U, 1U, 2U}) {
            auto fields = vlessFields();
            fields.hostnameEndpoint = hostname;
            fields.flow = flow;
            check(fields, "vless_tls", CandidateTransport::TcpTls);
        }
        auto websocket = vlessFields();
        websocket.hostnameEndpoint = hostname;
        websocket.network = 2U;
        websocket.websocketPath = "/vpn%20socket";
        websocket.websocketHost = "front.example.net";
        check(websocket, "vless_tls", CandidateTransport::TcpTls);
    }
    for (std::size_t shortIdBytes = 0U; shortIdBytes <= 8U; ++shortIdBytes) {
        for (const auto flow : {0U, 1U, 2U}) {
            auto fields = vlessFields(true);
            fields.shortId.assign(shortIdBytes, 0x33U);
            fields.flow = flow;
            fields.fingerprint = 6U;
            check(fields, "xray_client", CandidateTransport::TcpTls);
        }
    }
    auto legacy = parseXrayRealityConfiguration(SecretBytes(xrayConfiguration()));
    auto migrated = vlessFields(true);
    migrated.serverName = "www.microsoft.com";
    migrated.flow = 1U;
    migrated.shortId.assign(4U, 0x33U);
    expect(legacy.parsed() && std::ranges::equal(
               encodeXrayEntryConfiguration(*legacy.configuration).bytes(),
               xrayEntryConfiguration(migrated)),
           "reading a v1 Reality profile changed its credentials during v3 encoding");
}

void extendedXrayRejectsMalformedAndDormantFields()
{
    using namespace devour::agent;
    using Mutation = std::function<void(XrayEntryFields&)>;
    const std::vector<std::pair<std::string, Mutation>> invalidShadowsocks{
        {"unknown version", [](auto& f) { f.version = 4U; }},
        {"v2 envelope with extended fields", [](auto& f) { f.version = 2U; }},
        {"VMess in extended envelope", [](auto& f) { f.protocol = 2U; }},
        {"Trojan in extended envelope", [](auto& f) { f.protocol = 3U; }},
        {"unknown entry", [](auto& f) { f.protocol = 6U; }},
        {"empty password", [](auto& f) { f.password.clear(); }},
        {"oversized password", [](auto& f) { f.password.assign(1025U, 'x'); }},
        {"unexpected UUID", [](auto& f) { f.uuid.assign(16U, 0x11U); }},
        {"TLS stream", [](auto& f) { f.tls = true; f.serverName = "entry.example.net"; }},
        {"dormant TLS identity", [](auto& f) { f.serverName = "entry.example.net"; }},
        {"WebSocket transport", [](auto& f) { f.network = 2U; f.websocketPath = "/"; }},
        {"dormant WebSocket Host", [](auto& f) { f.websocketHost = "front.example.net"; }},
        {"dormant WebSocket path", [](auto& f) { f.websocketPath = "/"; }},
        {"unknown stream", [](auto& f) { f.network = 3U; }},
        {"missing method", [](auto& f) { f.cipher = 0U; }},
        {"unknown method", [](auto& f) { f.cipher = 7U; }},
        {"dormant flow", [](auto& f) { f.flow = 0U; }},
        {"unknown flow", [](auto& f) { f.flow = 3U; }},
        {"dormant Reality key", [](auto& f) { f.realityPublicKey.assign(32U, 0x22U); }},
        {"dormant short ID", [](auto& f) { f.shortId.assign(1U, 0x33U); }},
        {"dormant fingerprint", [](auto& f) { f.fingerprint = 2U; }},
        {"missing fingerprint", [](auto& f) { f.fingerprint = 0U; }},
        {"unknown fingerprint", [](auto& f) { f.fingerprint = 7U; }},
        {"low MTU", [](auto& f) { f.mtu = 1279U; }},
        {"high MTU", [](auto& f) { f.mtu = 9001U; }},
    };
    for (const auto& [name, mutate] : invalidShadowsocks) {
        auto fields = shadowsocksFields();
        mutate(fields);
        expect(!parseXrayRealityConfiguration(SecretBytes(xrayEntryConfiguration(fields))).parsed(),
               "extended Shadowsocks accepted " + name);
    }
    const std::array<std::string, 13U> invalidUtf8{
        std::string("bad\0value", 9U), "bad\r\nvalue", "\x7f", "\x80", "\xc0\xaf",
        "\xc2", "\xe2\x82", "\xed\xa0\x80", "\xf4\x90\x80\x80", "\xc2\x85",
        "\xe2\x80\xae", "\xe2\x81\xa6", "\xef\xbb\xbf",
    };
    for (const auto method : {1U, 2U, 3U}) {
        for (const auto& password : invalidUtf8) {
            auto fields = shadowsocksFields(method);
            fields.password = password;
            expect(!parseXrayRealityConfiguration(SecretBytes(xrayEntryConfiguration(fields))).parsed(),
                   "AEAD Shadowsocks accepted malformed UTF-8 or a credential control character");
        }
    }
    const std::vector<std::pair<std::string, Mutation>> invalidVless{
        {"empty UUID", [](auto& f) { f.uuid.clear(); }},
        {"invalid UUID variant", [](auto& f) { f.uuid[8] = 0U; }},
        {"password", [](auto& f) { f.password = "foreign-password"; }},
        {"payload cipher", [](auto& f) { f.cipher = 1U; }},
        {"plaintext TLS entry", [](auto& f) { f.tls = false; f.serverName.clear(); }},
        {"missing TLS identity", [](auto& f) { f.serverName.clear(); }},
        {"uppercase TLS identity", [](auto& f) { f.serverName = "Entry.example.net"; }},
        {"WebSocket Vision", [](auto& f) { f.network = 2U; f.websocketPath = "/"; f.flow = 1U; }},
        {"WebSocket UDP443 Vision", [](auto& f) { f.network = 2U; f.websocketPath = "/"; f.flow = 2U; }},
        {"Reality key", [](auto& f) { f.realityPublicKey.assign(32U, 0x22U); }},
        {"Reality short ID", [](auto& f) { f.shortId.assign(1U, 0x33U); }},
        {"Reality fingerprint", [](auto& f) { f.fingerprint = 2U; }},
    };
    for (const auto& [name, mutate] : invalidVless) {
        auto fields = vlessFields();
        mutate(fields);
        expect(!parseXrayRealityConfiguration(SecretBytes(xrayEntryConfiguration(fields))).parsed(),
               "VLESS TLS accepted " + name);
    }
    for (const auto& fields : {shadowsocksFields(), vlessFields(), vlessFields(true)}) {
        const auto wire = xrayEntryConfiguration(fields);
        for (std::size_t size = 0U; size < wire.size(); ++size) {
            expect(!parseXrayRealityConfiguration(SecretBytes(std::vector<std::uint8_t>(
                       wire.begin(), wire.begin() + size))).parsed(),
                   "extended Xray accepted a truncated envelope");
        }
        auto malformed = wire;
        malformed.push_back(0U);
        expect(!parseXrayRealityConfiguration(SecretBytes(malformed)).parsed(),
               "extended Xray accepted unsigned trailing bytes");
        for (const auto head : std::array<std::uint8_t, 4U>{0x90U, 0x92U, 0x8cU, 0x9fU}) {
            malformed = wire;
            malformed[0] = head;
            expect(!parseXrayRealityConfiguration(SecretBytes(malformed)).parsed(),
                   "extended Xray accepted a wrong or indefinite array length");
        }
        for (const auto offset : {1U, 2U}) {
            malformed = wire;
            malformed.insert(malformed.begin() + offset, 0x18U);
            expect(!parseXrayRealityConfiguration(SecretBytes(malformed)).parsed(),
                   "extended Xray accepted a noncanonical version or discriminator integer");
        }
    }
    for (const auto& fields : {shadowsocksFields(), vlessFields()}) {
        auto malformed = xrayEntryConfiguration(fields);
        // The five tail fields are excludeLan, flow, empty key, empty SID and fingerprint.
        malformed[malformed.size() - 5U] = 0U;
        expect(!parseXrayRealityConfiguration(SecretBytes(malformed)).parsed(),
               "extended Xray accepted an integer as its signed LAN boolean");
    }
    auto malformed = xrayConfiguration(false, 0U);
    expect(!parseXrayRealityConfiguration(SecretBytes(malformed)).parsed(),
           "legacy Reality v1 accepted an extended empty short ID");
    malformed = xrayConfiguration();
    malformed[malformed.size() - 4U] = 0U;
    expect(!parseXrayRealityConfiguration(SecretBytes(malformed)).parsed(),
           "legacy Reality v1 accepted flow None reserved for v3");
}

void shadowsocks2022RequiresCanonicalMethodSpecificKeys()
{
    using namespace devour::agent;
    for (const auto method : {4U, 5U, 6U}) {
        const auto seed = shadowsocksFields(method);
        std::vector<std::string> badPasswords{
            "password", seed.password.substr(0U, seed.password.size() - 1U),
            seed.password + "=", seed.password + ":", ":" + seed.password,
            seed.password + "::" + seed.password,
            method == 4U ? shadowsocksFields(5U).password : shadowsocksFields(4U).password,
        };
        auto bad = seed.password;
        bad[0] = '-'; badPasswords.push_back(bad);
        bad[0] = '_'; badPasswords.push_back(bad);
        bad[0] = ' '; badPasswords.push_back(bad);
        bad = seed.password;
        bad[1] = '='; badPasswords.push_back(bad);
        bad = seed.password;
        bad[bad.size() - (method == 4U ? 3U : 2U)] = 'B';
        badPasswords.push_back(bad); // Correct length/alphabet, but nonzero unused pad bits.
        if (method == 6U) badPasswords.push_back(seed.password + ":" + seed.password);
        for (const auto& password : badPasswords) {
            auto fields = seed;
            fields.password = password;
            expect(!parseXrayRealityConfiguration(SecretBytes(xrayEntryConfiguration(fields))).parsed(),
                   "Shadowsocks 2022 accepted an invalid key, chain or noncanonical Base64 encoding");
            auto direct = parseXrayRealityConfiguration(SecretBytes(xrayEntryConfiguration(seed)));
            expect(direct.parsed(), "Shadowsocks 2022 validation seed invalid");
            direct.configuration->password = SecretBytes(
                std::vector<std::uint8_t>(password.begin(), password.end()));
            expect(!isValidXrayEntryConfiguration(*direct.configuration) &&
                       encodeXrayEntryConfiguration(*direct.configuration).size() == 0U,
                   "direct Shadowsocks 2022 validation differs from encoded credential policy");
        }
    }
}

void extendedXrayCandidateProtocolAndTransportAreBound()
{
    using namespace devour::agent;
    const std::array<std::string, 5U> protocols{
        "xray_client", "vmess", "trojan", "shadowsocks", "vless_tls"};
    const std::array<std::vector<std::uint8_t>, 5U> configurations{
        xrayConfiguration(), xrayEntryConfiguration(XrayEntryFields{}),
        xrayEntryConfiguration(trojanFields()), xrayEntryConfiguration(shadowsocksFields()),
        xrayEntryConfiguration(vlessFields()),
    };
    for (std::size_t code = 0U; code < protocols.size(); ++code) {
        for (std::size_t wire = 0U; wire < configurations.size(); ++wire) {
            const auto transport = code == 3U ? CandidateTransport::Tcp : CandidateTransport::TcpTls;
            expect(validateProtocolConfiguration(candidate(protocols[code], transport),
                       SecretBytes(configurations[wire])).validated() == (code == wire),
                   "candidate protocol was confused with a foreign Xray typed entry");
        }
    }
    for (const auto transport : {CandidateTransport::TcpTls, CandidateTransport::UdpQuic}) {
        expect(!validateProtocolConfiguration(candidate("shadowsocks", transport),
                   SecretBytes(configurations[3])).validated(),
               "Shadowsocks was admitted as TLS or QUIC");
    }
    for (const auto transport : {CandidateTransport::Tcp, CandidateTransport::Udp,
                                CandidateTransport::UdpQuic}) {
        expect(!validateProtocolConfiguration(candidate("vless_tls", transport),
                   SecretBytes(configurations[4])).validated(),
               "VLESS TLS accepted a non-TLS candidate transport");
    }
}

void hysteriaRawAuthHasExplicitVersionAndNoManagedUsername()
{
    using namespace devour::agent;
    const auto oldWire = hysteriaConfiguration();
    auto legacy = parseHysteria2Configuration(SecretBytes(oldWire));
    expect(legacy.parsed() && !legacy.configuration->rawAuth &&
               std::ranges::equal(encodeHysteria2Configuration(*legacy.configuration).bytes(), oldWire),
           "legacy HY2 user:password configuration changed during encoding");
    auto raw = std::move(*legacy.configuration);
    raw.rawAuth = true;
    raw.user.clear();
    const std::string auth = "user:complete:auth@value\"\\";
    raw.password = SecretBytes(std::vector<std::uint8_t>(auth.begin(), auth.end()));
    auto rawWire = encodeHysteria2Configuration(raw);
    std::vector<std::uint8_t> expectedRaw;
    appendArray(expectedRaw, 10U);
    appendUnsigned(expectedRaw, 2U);
    appendEndpoint(expectedRaw);
    appendText(expectedRaw, "");
    appendBytes(expectedRaw, std::span(
        reinterpret_cast<const std::uint8_t*>(auth.data()), auth.size()));
    appendText(expectedRaw, "www.microsoft.com");
    appendUnsigned(expectedRaw, 2U);
    std::array<std::uint8_t, 32U> pin{};
    pin.fill(0x44U);
    appendBytes(expectedRaw, pin);
    appendUnsigned(expectedRaw, 1500U);
    expectedRaw.push_back(0xf4U);
    expectedRaw.push_back(0xf5U);
    expect(rawWire.size() > 2U && rawWire.bytes()[0] == 0x8aU &&
               rawWire.bytes()[1] == 2U && rawWire.bytes().back() == 0xf5U &&
               std::ranges::equal(rawWire.bytes(), expectedRaw),
           "HY2 raw auth was not encoded as explicit ten-field version two");
    auto parsed = parseHysteria2Configuration(rawWire);
    expect(parsed.parsed() && parsed.configuration->rawAuth && parsed.configuration->user.empty() &&
               std::ranges::equal(parsed.configuration->password.bytes(), auth) &&
               validateProtocolConfiguration(candidate("hysteria2", CandidateTransport::UdpQuic),
                   rawWire).validated() &&
               std::ranges::equal(encodeHysteria2Configuration(*parsed.configuration).bytes(), rawWire.bytes()),
           "HY2 raw auth was altered, rejected or lost its explicit wire discriminator");
    for (std::size_t size = 0U; size < rawWire.size(); ++size) {
        expect(!parseHysteria2Configuration(SecretBytes(std::vector<std::uint8_t>(
                   rawWire.bytes().begin(), rawWire.bytes().begin() + size))).parsed(),
               "HY2 raw auth accepted truncated CBOR");
    }
    std::vector<std::uint8_t> malformed(rawWire.bytes().begin(), rawWire.bytes().end());
    malformed.push_back(0U);
    expect(!parseHysteria2Configuration(SecretBytes(malformed)).parsed(),
           "HY2 raw auth accepted trailing data");
    for (const auto flag : {0xf4U, 1U}) {
        malformed.assign(rawWire.bytes().begin(), rawWire.bytes().end());
        malformed.back() = static_cast<std::uint8_t>(flag);
        expect(!parseHysteria2Configuration(SecretBytes(malformed)).parsed(),
               "HY2 raw-auth marker accepted false or an integer");
    }
    malformed.assign(rawWire.bytes().begin(), rawWire.bytes().end());
    malformed[1] = 1U;
    expect(!parseHysteria2Configuration(SecretBytes(malformed)).parsed(),
           "HY2 raw credential was admitted as a legacy user:password configuration");
    malformed = oldWire;
    malformed[1] = 2U;
    expect(!parseHysteria2Configuration(SecretBytes(malformed)).parsed(),
           "HY2 version two accepted a missing explicit raw-auth marker");
    malformed = oldWire;
    malformed[0] = 0x8aU; malformed[1] = 2U; malformed.push_back(0xf5U);
    expect(!parseHysteria2Configuration(SecretBytes(malformed)).parsed(),
           "HY2 raw auth silently discarded an existing managed username");
    raw.tlsMode = Hysteria2TlsMode::SystemTrust;
    raw.certificateSha256.reset();
    raw.password = SecretBytes(std::vector<std::uint8_t>(256U, '~'));
    const auto systemTrustWire = encodeHysteria2Configuration(raw);
    auto systemTrust = parseHysteria2Configuration(systemTrustWire);
    expect(systemTrust.parsed() && systemTrust.configuration->rawAuth &&
               systemTrust.configuration->tlsMode == Hysteria2TlsMode::SystemTrust &&
               !systemTrust.configuration->certificateSha256 &&
               systemTrust.configuration->password.size() == 256U,
           "HY2 raw auth with system TLS trust or its maximum credential was changed");
    raw.user = "dormant-user";
    expect(!isValidHysteria2Configuration(raw) && encodeHysteria2Configuration(raw).size() == 0U,
           "direct HY2 raw auth accepted an ambiguous username");
}

void hysteriaRequiresPinnedTlsAndExactMode()
{
    expect(devour::agent::parseHysteria2Configuration(
               SecretBytes(hysteriaConfiguration(false))).error ==
               TypedProtocolConfigurationError::InvalidTlsIdentity,
           "Hysteria2 accepted insecure TLS without a certificate pin");
    expect(devour::agent::validateProtocolConfiguration(
               candidate("hy2_adaptive_lan", CandidateTransport::UdpQuic),
               SecretBytes(hysteriaConfiguration(true, false))).error ==
               ProtocolConfigurationError::PolicyRejected,
           "Hysteria2 LAN mode did not bind the exclusion policy");
    expect(devour::agent::validateProtocolConfiguration(
               candidate("hy2_adaptive_lan", CandidateTransport::UdpQuic),
               SecretBytes(hysteriaConfiguration(true, true))).validated(),
           "valid Hysteria2 LAN mode was rejected");
    for (const std::string protocol : {"hysteria2", "hy2_client", "hy2_adaptive", "hy2_xray"})
        expect(devour::agent::validateProtocolConfiguration(candidate(protocol,CandidateTransport::UdpQuic),
            SecretBytes(hysteriaConfiguration(true,true))).validated(),
            "signed key LAN policy rejected on an existing Hysteria protocol");
}

void xrayLanExtensionPreservesLegacyAndRejectsMalformedFlags()
{
    for (const bool modern : {false,true}) {
        auto encoded = modern ? xrayEntryConfiguration(XrayEntryFields{}) : xrayConfiguration();
        const auto old = devour::agent::parseXrayRealityConfiguration(SecretBytes(encoded));
        expect(old.parsed() && !old.configuration->excludeLan,"legacy Xray acquired LAN policy");
        ++encoded.front(); encoded.push_back(0xf5U);
        auto parsed = devour::agent::parseXrayRealityConfiguration(SecretBytes(encoded));
        expect(parsed.parsed() && parsed.configuration->excludeLan,"signed Xray LAN flag was ignored or rejected");
        const auto protocol = modern ? "vmess" : "xray_client";
        expect(devour::agent::validateProtocolConfiguration(candidate(protocol,CandidateTransport::TcpTls),
            SecretBytes(encoded)).validated(),"signed Xray LAN profile failed unified policy");
        if (modern) {
            const auto roundtrip = devour::agent::encodeXrayEntryConfiguration(*parsed.configuration);
            expect(std::ranges::equal(roundtrip.bytes(),encoded),"Xray LAN encoder lost signed flag");
        }
        encoded.back() = 1U;
        expect(!devour::agent::parseXrayRealityConfiguration(SecretBytes(encoded)).parsed(),
            "integer impersonated a signed Xray LAN boolean");
        encoded.back() = 0xf5U; encoded.push_back(0U);
        expect(!devour::agent::parseXrayRealityConfiguration(SecretBytes(encoded)).parsed(),
            "Xray LAN extension accepted trailing unsigned data");
    }
}

void openVpnRejectsRawProfiles()
{
    expect(!devour::agent::parseOpenVpnConfiguration(
                SecretBytes(openVpnConfiguration(true))).parsed(),
           "raw OpenVPN directives crossed the typed configuration boundary");
    expect(!devour::agent::parseOpenVpnConfiguration(
                SecretBytes(openVpnConfiguration(false, 1U, true))).parsed(),
           "OpenVPN accepted an encrypted key without a typed passphrase");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"typed configurations", allTypedConfigurationsParse},
        {"signed Xray LAN extension", xrayLanExtensionPreservesLegacyAndRejectsMalformedFlags},
        {"unified five-engine policy", unifiedPolicyAcceptsAllFiveEngines},
        {"transport matrix", transportMatrixRejectsCrossProtocolConfusion},
        {"AmneziaWG bounds", amneziaVersionAndObfuscationAreBound},
        {"Reality identity", realityIdentityIsStrict},
        {"Xray entry v2 wire contract", xrayEntryWireFormatRoundTrips},
        {"Xray entry v2 policy", xrayEntryRejectsInvalidWirePolicies},
        {"Xray WebSocket path and Host", xrayWebSocketPathAndHostAreBound},
        {"Xray entry malformed CBOR", xrayEntryRejectsMalformedCbor},
        {"Xray entry candidate binding", xrayEntryProtocolAndTransportAreBound},
        {"Xray direct configuration policy", xrayEntryDirectConfigurationsAreValidated},
        {"extended Xray v3 wire and transport contract", extendedXrayWireFormatAndEntryTransportRoundTrip},
        {"extended Xray malformed and dormant fields", extendedXrayRejectsMalformedAndDormantFields},
        {"Shadowsocks 2022 canonical method-specific keys", shadowsocks2022RequiresCanonicalMethodSpecificKeys},
        {"extended Xray candidate binding", extendedXrayCandidateProtocolAndTransportAreBound},
        {"Hysteria2 explicit raw auth", hysteriaRawAuthHasExplicitVersionAndNoManagedUsername},
        {"Hysteria2 TLS and mode", hysteriaRequiresPinnedTlsAndExactMode},
        {"OpenVPN typed-only boundary", openVpnRejectsRawProfiles},
    };

    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
