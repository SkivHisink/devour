#pragma once

#include "profile/SecretBytes.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

inline constexpr std::uint32_t WireGuardConfigurationVersionV1 = 1U;
inline constexpr std::uint32_t WireGuardConfigurationVersionV2 = 2U;
inline constexpr std::uint32_t WireGuardConfigurationVersion =
    WireGuardConfigurationVersionV2;
inline constexpr std::size_t MaximumWireGuardConfigurationBytes = 16384U;
inline constexpr std::size_t WireGuardKeyBytes = 32U;
inline constexpr std::size_t MaximumWireGuardInterfaceAddresses = 8U;
inline constexpr std::size_t MaximumWireGuardDnsServers = 4U;
inline constexpr std::size_t MaximumWireGuardAllowedNetworks = 80U;
inline constexpr std::size_t MaximumWireGuardLocalNetworkMembers = 32U;
inline constexpr std::uint64_t MaximumOwnLocalNetworkLeaseSeconds = 60U;
inline constexpr std::size_t MaximumWireGuardEndpointHostnameBytes = 253U;
// The persistent WireGuard slot namespace stays compatible with previous
// installations. Additional protocol identities do not allocate WG slots.
inline constexpr std::size_t MaximumWireGuardAdapterSlots = 8U;

// Upper bound on tunnel legs held at once, shared by
// network policy that tracks them and the endpoint resolver that must avoid
// every one of them. It must not exceed what the leak guard can protect: a leg
// the guard cannot describe would carry traffic with no filter of its own.
// Four WireGuard handover slots plus AWG, Hysteria2, Xray, managed OpenVPN
// and the independent OpenVPN LAN adapter must all be excluded from underlay
// route selection. Ten keeps nine native identities plus bootstrap bounded.
inline constexpr std::size_t MaximumWireGuardTunnelLegs = 16U;
static_assert(MaximumWireGuardAdapterSlots <= MaximumWireGuardTunnelLegs);

// Distinct adapter identity for one tunnel slot, derived from the build-time
// pin. Slot 0 keeps the pin unchanged. Only the last byte is mixed, which is a
// node byte carrying no version or variant meaning and occupies the same
// position in the canonical and the Windows-native GUID layout — so the rule
// is the same whichever representation a caller holds, and the agent and the
// client cannot drift apart on which adapters are ours.
[[nodiscard]] constexpr std::array<std::uint8_t, 16> wireGuardTunnelSlotGuid(
    const std::array<std::uint8_t, 16>& pinned,
    const std::size_t slot) noexcept
{
    auto guid = pinned;
    guid.back() = static_cast<std::uint8_t>(
        guid.back() ^ static_cast<std::uint8_t>(slot & 0xffU));
    return guid;
}

enum class WireGuardAddressFamily : std::uint8_t {
    Ipv4 = 4U,
    Ipv6 = 6U,
};

struct WireGuardIpAddress {
    WireGuardAddressFamily family{WireGuardAddressFamily::Ipv4};
    std::array<std::uint8_t, 16> bytes{};

    [[nodiscard]] bool operator==(const WireGuardIpAddress&) const noexcept =
        default;
};

struct WireGuardIpPrefix {
    WireGuardIpAddress address;
    std::uint8_t prefixLength{0U};

    [[nodiscard]] bool operator==(const WireGuardIpPrefix&) const noexcept =
        default;
};

struct WireGuardEndpoint {
    WireGuardIpAddress address;
    std::uint16_t port{0U};

    [[nodiscard]] bool operator==(const WireGuardEndpoint&) const noexcept =
        default;
};

struct WireGuardInterfaceConfiguration {
    profile::SecretBytes privateKey;
    std::uint16_t listenPort{0U};
    std::vector<WireGuardIpPrefix> addresses;
    std::vector<WireGuardIpAddress> dnsServers;
    std::uint16_t mtu{0U};
};

struct WireGuardPeerConfiguration {
    std::array<std::uint8_t, WireGuardKeyBytes> publicKey{};
    std::optional<profile::SecretBytes> presharedKey;
    WireGuardEndpoint endpoint;
    // Present only between parsing a v2 credential and resolving it for one
    // activation attempt. It is cleared before WireGuardNT/WFP/network-policy
    // boundaries receive the configuration.
    std::optional<std::string> endpointHostname;
    std::vector<WireGuardIpPrefix> allowedNetworks;
    std::uint16_t persistentKeepaliveSeconds{0U};
    // Optional authenticated packet-header bytes. Only the Xray outbound
    // consumes them; the native configuration readers refuse the extension.
    std::optional<std::array<std::uint8_t, 3U>> reserved;
};

// Own-source routing authority is distinct from the authenticated operator
// roster. The control-only bootstrap has no lease; any peer routes require a
// bounded absolute lease which the privileged session anchors to boot time.
struct OwnWireGuardLocalNetwork {
    WireGuardIpAddress controlAddress;
    std::optional<std::uint64_t> rosterExpiresAtUnixSeconds;

    [[nodiscard]] bool operator==(const OwnWireGuardLocalNetwork&) const noexcept = default;
};

struct WireGuardConfiguration {
    std::uint32_t version{WireGuardConfigurationVersionV1};
    WireGuardInterfaceConfiguration interfaceConfiguration;
    WireGuardPeerConfiguration peer;
    // Authenticated operator roster, scoped to this candidate's entry. The
    // optional fourth CBOR field grants exact IPv4 /32 routes only.
    std::vector<WireGuardIpAddress> localNetworkMemberAddresses;
    // Optional fifth CBOR field: [[IPv4 family, control bytes], expiry|null].
    std::optional<OwnWireGuardLocalNetwork> ownLocalNetwork;

    WireGuardConfiguration() = default;
    WireGuardConfiguration(const WireGuardConfiguration&) = delete;
    WireGuardConfiguration& operator=(const WireGuardConfiguration&) = delete;
    WireGuardConfiguration(WireGuardConfiguration&&) noexcept = default;
    WireGuardConfiguration& operator=(WireGuardConfiguration&&) noexcept =
        default;
};

enum class WireGuardConfigurationError {
    None,
    Empty,
    TooLarge,
    Malformed,
    UnsupportedVersion,
    InvalidPrivateKey,
    InvalidPublicKey,
    InvalidPresharedKey,
    InvalidInterfaceAddress,
    InvalidDnsServer,
    InvalidMtu,
    InvalidEndpoint,
    InvalidAllowedNetwork,
    InvalidKeepalive,
    DuplicateValue,
    InvalidReserved,
};

enum class WireGuardReservedPolicy { Refuse, Allow };

struct WireGuardConfigurationResult {
    std::optional<WireGuardConfiguration> configuration{};
    WireGuardConfigurationError error{WireGuardConfigurationError::None};

    [[nodiscard]] bool parsed() const noexcept
    {
        return configuration.has_value() &&
               error == WireGuardConfigurationError::None;
    }
};

[[nodiscard]] WireGuardConfigurationResult parseWireGuardConfiguration(
    const profile::SecretBytes& encoded) noexcept;

[[nodiscard]] WireGuardConfigurationResult parseWireGuardConfiguration(
    const profile::SecretBytes& encoded,
    WireGuardReservedPolicy reservedPolicy) noexcept;

[[nodiscard]] WireGuardConfigurationResult parseWireGuardConfigurationV1(
    const profile::SecretBytes& encoded) noexcept;

[[nodiscard]] WireGuardConfigurationResult parseWireGuardConfigurationV2(
    const profile::SecretBytes& encoded) noexcept;

[[nodiscard]] std::string_view wireGuardConfigurationErrorCode(
    WireGuardConfigurationError error) noexcept;

[[nodiscard]] bool isCanonicalWireGuardEndpointHostname(
    std::string_view hostname) noexcept;

[[nodiscard]] bool isValidWireGuardUnicastAddress(
    const WireGuardIpAddress& address) noexcept;

[[nodiscard]] bool isValidWireGuardEndpointAddress(
    const WireGuardIpAddress& address) noexcept;

[[nodiscard]] bool wireGuardConfigurationHasDefaultRoute(
    const WireGuardConfiguration& configuration,
    WireGuardAddressFamily family) noexcept;

// The managed LAN policy is the exact dual-stack default complement of
// RFC1918, IPv6 ULA and IPv6 link-local. Arbitrary split routes are not LAN.
[[nodiscard]] std::span<const WireGuardIpPrefix> wireGuardLanAllowedNetworks() noexcept;
[[nodiscard]] bool wireGuardAllowedNetworksExcludeLan(
    std::span<const WireGuardIpPrefix> networks,
    std::span<const WireGuardIpAddress> dnsServers = {},
    std::span<const WireGuardIpAddress> localNetworkMembers = {}) noexcept;
// Native plans already passed protocol validation and persist exact routes.
// Recover the LAN choice from that immutable route set without new journal
// authority; only bounded private IPv4 host exceptions are recognized.
[[nodiscard]] bool wireGuardValidatedRoutesExcludeLan(
    std::span<const WireGuardIpPrefix> networks,
    std::span<const WireGuardIpAddress> dnsServers = {}) noexcept;
[[nodiscard]] bool wireGuardIpPrefixIsLocalLan(const WireGuardIpPrefix& prefix) noexcept;

// Additional local-consent admission policy. Exact default or managed LAN
// routes plus bounded private member /32s only; no hostname or split policy.
[[nodiscard]] bool isValidLocalWireGuardConfiguration(
    const WireGuardConfiguration& configuration) noexcept;

// Additional saved-key admission policy, after typed parsing/validation.
// Own-server full tunnels carry no operator roster or own-network authority.
[[nodiscard]] bool isValidSavedWireGuardConfiguration(
    const WireGuardConfiguration& configuration) noexcept;

} // namespace devour::agent
