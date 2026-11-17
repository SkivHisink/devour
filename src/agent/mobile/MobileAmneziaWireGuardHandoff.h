#pragma once

#include "agent/TypedProtocolConfigurations.h"
#include "agent/mobile/MobileWireGuardHandoff.h"
#include "profile/SecretBytes.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string_view>

namespace devour::agent::mobile {

inline constexpr std::size_t MobileAmneziaWireGuardHandoffHeaderSize = 64U;
inline constexpr std::size_t MaximumMobileAmneziaWireGuardHandoffBytes =
    MobileAmneziaWireGuardHandoffHeaderSize +
    MaximumMobileWireGuardHandoffBytes;

enum class MobileAmneziaWireGuardHandoffError {
    None,
    Empty,
    TooLarge,
    Malformed,
    UnsupportedVersion,
    UnresolvedEndpoint,
    InvalidWireGuardConfiguration,
    InvalidObfuscation,
};

struct MobileAmneziaWireGuardHandoffEncoding {
    std::optional<profile::SecretBytes> payload;
    MobileAmneziaWireGuardHandoffError error{
        MobileAmneziaWireGuardHandoffError::None};

    [[nodiscard]] bool encoded() const noexcept
    {
        return payload.has_value() &&
            error == MobileAmneziaWireGuardHandoffError::None;
    }
};

struct MobileAmneziaWireGuardHandoffDecoding {
    std::optional<AmneziaWireGuardConfiguration> configuration;
    MobileAmneziaWireGuardHandoffError error{
        MobileAmneziaWireGuardHandoffError::None};

    [[nodiscard]] bool decoded() const noexcept
    {
        return configuration.has_value() &&
            error == MobileAmneziaWireGuardHandoffError::None;
    }
};

// RBMA0001 is the strict mobile AmneziaWG handoff. It wraps one already
// resolved RBMH0001 WireGuard payload and binds every supported AmneziaWG
// obfuscation parameter (Jc/Jmin/Jmax, S1-S4 and H1-H4) in fixed-width
// little-endian fields. Native backends must consume this binary contract and
// must never reinterpret an ordinary WireGuard handoff as AmneziaWG.
[[nodiscard]] MobileAmneziaWireGuardHandoffEncoding
encodeMobileAmneziaWireGuardHandoff(
    const AmneziaWireGuardConfiguration& configuration) noexcept;

[[nodiscard]] MobileAmneziaWireGuardHandoffDecoding
decodeMobileAmneziaWireGuardHandoff(
    std::span<const std::uint8_t> payload) noexcept;

[[nodiscard]] std::string_view mobileAmneziaWireGuardHandoffErrorCode(
    MobileAmneziaWireGuardHandoffError error) noexcept;

} // namespace devour::agent::mobile
