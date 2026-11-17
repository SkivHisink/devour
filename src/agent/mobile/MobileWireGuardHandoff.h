#pragma once

#include "agent/WireGuardConfiguration.h"
#include "profile/SecretBytes.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace devour::agent::mobile {

inline constexpr std::size_t MobileWireGuardHandoffHeaderSize = 138U;
inline constexpr std::size_t MobileWireGuardPrefixSize = 18U;
inline constexpr std::size_t MobileWireGuardAddressSize = 17U;
// RBMH0001 is also consumed by the pinned Java/JNI/Go mobile engines. Its
// reviewed 32-route bound is independent of the desktop configuration limit.
inline constexpr std::size_t MaximumMobileWireGuardAllowedNetworks = 32U;
inline constexpr std::size_t MaximumMobileWireGuardHandoffBytes =
    MobileWireGuardHandoffHeaderSize +
    MaximumWireGuardInterfaceAddresses * MobileWireGuardPrefixSize +
    MaximumWireGuardDnsServers * MobileWireGuardAddressSize +
    MaximumMobileWireGuardAllowedNetworks * MobileWireGuardPrefixSize;

enum class MobileWireGuardHandoffError {
    None,
    Empty,
    TooLarge,
    Malformed,
    UnsupportedVersion,
    UnresolvedEndpoint,
    InvalidConfiguration,
};

struct MobileWireGuardHandoffEncoding {
    std::optional<profile::SecretBytes> payload;
    MobileWireGuardHandoffError error{MobileWireGuardHandoffError::None};

    [[nodiscard]] bool encoded() const noexcept
    {
        return payload.has_value() &&
            error == MobileWireGuardHandoffError::None;
    }
};

struct MobileWireGuardHandoffDecoding {
    std::optional<WireGuardConfiguration> configuration;
    MobileWireGuardHandoffError error{MobileWireGuardHandoffError::None};

    [[nodiscard]] bool decoded() const noexcept
    {
        return configuration.has_value() &&
            error == MobileWireGuardHandoffError::None;
    }
};

// RBMH0001 is the portable C++ -> Java/Swift data-plane handoff. It contains
// one already decrypted, policy-valid WireGuard configuration and no profile,
// device, candidate, hostname or error-text metadata. The endpoint must have
// been resolved before encoding so a platform backend never logs or re-resolves
// the signed hostname. The returned SecretBytes payload is wiped on destruction.
[[nodiscard]] MobileWireGuardHandoffEncoding encodeMobileWireGuardHandoff(
    const WireGuardConfiguration& configuration) noexcept;

[[nodiscard]] MobileWireGuardHandoffDecoding decodeMobileWireGuardHandoff(
    std::span<const std::uint8_t> payload) noexcept;

[[nodiscard]] std::string_view mobileWireGuardHandoffErrorCode(
    MobileWireGuardHandoffError error) noexcept;

} // namespace devour::agent::mobile
