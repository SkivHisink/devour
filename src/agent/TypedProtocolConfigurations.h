#pragma once

#include "agent/WireGuardConfiguration.h"
#include "profile/SecretBytes.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

inline constexpr std::uint32_t AmneziaWireGuardConfigurationVersionV1 = 1U;
inline constexpr std::uint32_t AmneziaWireGuardConfigurationVersionV2 = 2U;
inline constexpr std::uint32_t XrayRealityConfigurationVersion = 1U;
inline constexpr std::uint32_t XrayEntryConfigurationVersion = 2U;
inline constexpr std::uint32_t XrayExtendedEntryConfigurationVersion = 3U;
inline constexpr std::uint32_t Hysteria2ConfigurationVersion = 1U;
inline constexpr std::uint32_t Hysteria2RawAuthConfigurationVersion = 2U;
inline constexpr std::uint32_t OpenVpnConfigurationVersionV1 = 1U;
inline constexpr std::uint32_t OpenVpnConfigurationVersion = 2U;
inline constexpr std::size_t MaximumTypedProtocolConfigurationBytes =
    128U * 1024U;

struct ProtocolEndpoint {
    WireGuardEndpoint address;
    std::optional<std::string> hostname;
};

struct AmneziaWireGuardObfuscation {
    std::uint32_t version{AmneziaWireGuardConfigurationVersionV1};
    std::uint32_t junkPacketCount{0U};
    std::uint32_t junkPacketMinimumSize{0U};
    std::uint32_t junkPacketMaximumSize{0U};
    std::uint32_t initiationPadding{0U};
    std::uint32_t responsePadding{0U};
    std::uint32_t cookiePadding{0U};
    std::uint32_t dataPadding{0U};
    std::array<std::uint32_t, 4U> messageHeaders{};
};

struct AmneziaWireGuardConfiguration {
    WireGuardConfiguration wireGuard;
    AmneziaWireGuardObfuscation obfuscation;
};

// Shared by the typed-CBOR boundary and native/mobile binary handoffs so every
// AmneziaWG engine receives the same fail-closed bounds for Jc/Jmin/Jmax,
// S1-S4 and H1-H4.
[[nodiscard]] bool isValidAmneziaWireGuardObfuscation(
    const AmneziaWireGuardObfuscation& obfuscation) noexcept;

enum class XrayRealityFingerprint : std::uint8_t {
    Chrome = 1U,
    Firefox = 2U,
    Safari = 3U,
    Edge = 4U,
    Android = 5U,
    Randomized = 6U,
};

enum class XrayRealityFlow : std::uint8_t {
    None = 0U,
    Vision = 1U,
    VisionUdp443 = 2U,
};

enum class XrayEntryProtocol : std::uint8_t {
    VlessReality = 1U,
    Vmess = 2U,
    Trojan = 3U,
    Shadowsocks = 4U,
    VlessTls = 5U,
};

enum class XrayStreamNetwork : std::uint8_t {
    Tcp = 1U,
    WebSocket = 2U,
};

enum class XrayVmessSecurity : std::uint8_t {
    Auto = 1U,
    Aes128Gcm = 2U,
    Chacha20Poly1305 = 3U,
};

enum class XrayShadowsocksMethod : std::uint8_t {
    Aes128Gcm = 1U,
    Aes256Gcm = 2U,
    Chacha20IetfPoly1305 = 3U,
    Blake3Aes128Gcm2022 = 4U,
    Blake3Aes256Gcm2022 = 5U,
    Blake3Chacha20Poly13052022 = 6U,
};

struct XrayRealityConfiguration {
    ProtocolEndpoint endpoint;
    std::array<std::uint8_t, 16U> userId{};
    std::array<std::uint8_t, 32U> realityPublicKey{};
    std::string serverName;
    std::array<std::uint8_t, 8U> shortId{};
    std::size_t shortIdBytes{0U};
    XrayRealityFingerprint fingerprint{XrayRealityFingerprint::Chrome};
    XrayRealityFlow flow{XrayRealityFlow::Vision};
    std::uint16_t mtu{0U};
    XrayEntryProtocol entryProtocol{XrayEntryProtocol::VlessReality};
    XrayStreamNetwork network{XrayStreamNetwork::Tcp};
    bool tls{true};
    XrayVmessSecurity vmessSecurity{XrayVmessSecurity::Auto};
    profile::SecretBytes password;
    std::string websocketHost;
    std::string websocketPath;
    bool excludeLan{false};
    XrayShadowsocksMethod shadowsocksMethod{XrayShadowsocksMethod::Aes128Gcm};
};

// Shared validation for the typed boundary and the fixed runtime renderer.
[[nodiscard]] bool isValidXrayEntryConfiguration(
    const XrayRealityConfiguration& configuration) noexcept;

// Preserve VMess/Trojan v2; other entries use the strict v3 envelope.
[[nodiscard]] profile::SecretBytes encodeXrayEntryConfiguration(
    const XrayRealityConfiguration& configuration);

enum class Hysteria2TlsMode : std::uint8_t {
    SystemTrust = 1U,
    PinnedSelfSigned = 2U,
};

struct Hysteria2Configuration {
    ProtocolEndpoint endpoint;
    std::string user;
    profile::SecretBytes password;
    std::string serverName;
    Hysteria2TlsMode tlsMode{Hysteria2TlsMode::SystemTrust};
    std::optional<std::array<std::uint8_t, 32U>> certificateSha256;
    std::uint16_t mtu{0U};
    bool excludeLan{false};
    // Local/share generic auth is already the complete credential. Version one
    // managed profiles retain their original user:password interpretation.
    bool rawAuth{false};
    // Never encoded: the agent sets it from the staged candidate. True only
    // for a service-issued profile, false for a local key-pool source.
    bool serviceIssued{false};
};

[[nodiscard]] bool isValidHysteria2Configuration(
    const Hysteria2Configuration& configuration) noexcept;

[[nodiscard]] profile::SecretBytes encodeHysteria2Configuration(
    const Hysteria2Configuration& configuration);

enum class OpenVpnTransport : std::uint8_t {
    Udp = 1U,
    TcpTls = 2U,
};

enum class OpenVpnDataChannelMode : std::uint8_t {
    AeadOnly = 1U,
    LegacyAes256CbcSha1 = 2U,
};

// Local user-import compatibility is deliberately absent from managed CBOR.
// It never disables CA-chain or server key-usage/EKU certificate verification.
struct OpenVpnLocalImportPolicy {
    OpenVpnDataChannelMode dataChannel{OpenVpnDataChannelMode::AeadOnly};
    bool caAndServerEkuOnly{false};
    std::optional<std::uint16_t> linkMtu;
    std::optional<std::array<std::uint16_t, 2U>> keepaliveSeconds;
    // Ordered, bounded choices including the primary endpoint. Runtime must
    // resolve/select each under its shared connection-attempt deadline.
    std::vector<ProtocolEndpoint> remoteEndpoints;
};

struct OpenVpnConfiguration {
    ProtocolEndpoint endpoint;
    OpenVpnTransport transport{OpenVpnTransport::Udp};
    profile::SecretBytes caCertificatePem;
    profile::SecretBytes clientCertificatePem;
    profile::SecretBytes clientPrivateKeyPem;
    std::optional<std::string> username;
    std::optional<profile::SecretBytes> password;
    std::string serverName;
    std::uint16_t mtu{0U};
    // Managed version two adds control-channel keys to the original ten
    // fields. Local imports also populate these fields after strict parsing.
    std::optional<profile::SecretBytes> tlsAuthKey;
    std::optional<profile::SecretBytes> tlsCryptKey;
    std::optional<std::uint8_t> tlsAuthDirection;
    std::optional<OpenVpnLocalImportPolicy> localImportPolicy;
};

enum class TypedProtocolConfigurationError {
    None,
    Empty,
    TooLarge,
    Malformed,
    UnsupportedVersion,
    InvalidEndpoint,
    InvalidCredential,
    InvalidTlsIdentity,
    InvalidObfuscation,
    InvalidPolicy,
};

template <typename Configuration>
struct TypedProtocolConfigurationResult {
    std::optional<Configuration> configuration{};
    TypedProtocolConfigurationError error{
        TypedProtocolConfigurationError::None};

    [[nodiscard]] bool parsed() const noexcept
    {
        return configuration.has_value() &&
            error == TypedProtocolConfigurationError::None;
    }
};

using AmneziaWireGuardConfigurationResult =
    TypedProtocolConfigurationResult<AmneziaWireGuardConfiguration>;
using XrayRealityConfigurationResult =
    TypedProtocolConfigurationResult<XrayRealityConfiguration>;
using Hysteria2ConfigurationResult =
    TypedProtocolConfigurationResult<Hysteria2Configuration>;
using OpenVpnConfigurationResult =
    TypedProtocolConfigurationResult<OpenVpnConfiguration>;

[[nodiscard]] AmneziaWireGuardConfigurationResult
parseAmneziaWireGuardConfiguration(
    const profile::SecretBytes& encoded) noexcept;

[[nodiscard]] XrayRealityConfigurationResult
parseXrayRealityConfiguration(
    const profile::SecretBytes& encoded) noexcept;

[[nodiscard]] Hysteria2ConfigurationResult
parseHysteria2Configuration(
    const profile::SecretBytes& encoded) noexcept;

[[nodiscard]] OpenVpnConfigurationResult
parseOpenVpnConfiguration(
    const profile::SecretBytes& encoded) noexcept;

[[nodiscard]] std::string_view typedProtocolConfigurationErrorCode(
    TypedProtocolConfigurationError error) noexcept;

} // namespace devour::agent
