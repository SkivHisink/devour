#pragma once

#include "agent/LocalAgentContract.h"
#include "agent/ProfileValidityLease.h"
#include "agent/ProtocolDescriptor.h"
#include "agent/TypedProtocolConfigurations.h"
#include "agent/WireGuardConfiguration.h"
#include "profile/SecretBytes.h"

#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent::mobile {

// Exact executable codes supported by the packaged five-engine mobile codec.
// Keep capabilities and the offline capability regression on this same list.
[[nodiscard]] std::vector<std::string> mobileRuntimeProtocolCodes();

inline constexpr std::size_t MobileProtocolHandoffHeaderSize = 40U;
inline constexpr std::size_t MobileProtocolValidityHandoffHeaderSize = 256U;
inline constexpr std::size_t MaximumMobileProtocolCodeBytes = 32U;
inline constexpr std::size_t MaximumMobileProtocolHandoffBytes =
    MobileProtocolValidityHandoffHeaderSize + MaximumMobileProtocolCodeBytes +
    MaximumTypedProtocolConfigurationBytes;

enum class MobileProtocolPayloadKind : std::uint8_t {
    WireGuardBinary = 1U,
    TypedCbor = 2U,
    AmneziaWireGuardBinary = 3U,
};

enum class MobileProtocolHandoffError {
    None,
    Empty,
    TooLarge,
    Malformed,
    UnsupportedVersion,
    UnsupportedProtocol,
    UnsupportedTransport,
    InvalidEndpoint,
    InvalidConfiguration,
};

struct MobileProtocolHandoff {
    std::string protocol;
    ProtocolEngineKind engine{ProtocolEngineKind::WireGuard};
    profile::CandidateTransport transport{
        profile::CandidateTransport::Udp};
    MobileProtocolPayloadKind payloadKind{
        MobileProtocolPayloadKind::WireGuardBinary};
    WireGuardEndpoint resolvedEndpoint;
    // Native enforcement metadata, not a re-stageable signed request. The
    // decoded bootSessionId is the raw protected anchor boot identity; the
    // issuer's HMAC proof was already verified by ProfileValidityLease.
    std::optional<AgentProfileValidity> validity;
    std::optional<ProfileValidityClockSample> validityAnchor;
    std::string profileBinding;
    std::uint64_t manifestVersion{0U};
    profile::SecretBytes engineConfiguration;
};

struct MobileProtocolHandoffEncoding {
    std::optional<profile::SecretBytes> payload;
    MobileProtocolHandoffError error{MobileProtocolHandoffError::None};

    [[nodiscard]] bool encoded() const noexcept
    {
        return payload.has_value() &&
            error == MobileProtocolHandoffError::None;
    }
};

struct MobileProtocolHandoffDecoding {
    std::optional<MobileProtocolHandoff> handoff;
    MobileProtocolHandoffError error{MobileProtocolHandoffError::None};

    [[nodiscard]] bool decoded() const noexcept
    {
        return handoff.has_value() &&
            error == MobileProtocolHandoffError::None;
    }
};

// RBPH0001 (legacy) / RBPH0002 (signed validity) is the portable app ->
// packet-tunnel protocol envelope. RBPH0002 adds seven uint64 signed fields,
// anchor wall/elapsed uint64 values, and an exact 64-byte boot digest after
// the legacy 40-byte header, followed by the profile/device binding digest
// and manifest version plus the signed elapsed sample. The signed opaque
// issuance proof is verified upstream and is not reinterpreted as OS boot ID.
// The native receiver enforces the same lease and durably pre-arms it.
// Authentication comes from the protected, one-use OS handoff after HPKE
// validation, not from this structural codec. Each envelope binds
// one strictly validated engine payload to its exact executable protocol,
// transport, and already prepared numeric underlay endpoint. WireGuard uses
// RBMH0001, AmneziaWG uses the distinct RBMA0001 contract, and the remaining
// engines currently receive their original strict typed-CBOR credential. The
// payload-kind split prevents a native backend from confusing WG and AWG.
// SecretBytes ownership is consumed and wiped on every path.
[[nodiscard]] MobileProtocolHandoffEncoding encodeMobileProtocolHandoff(
    const AgentProfileCandidate& candidate,
    MobileProtocolPayloadKind payloadKind,
    const WireGuardEndpoint& resolvedEndpoint,
    profile::SecretBytes engineConfiguration,
    std::optional<AgentProfileValidity> validity = std::nullopt,
    std::optional<ProfileValidityClockSample> validityAnchor = std::nullopt,
    std::string_view profileBinding = {}, std::uint64_t manifestVersion = 0U) noexcept;

[[nodiscard]] MobileProtocolHandoffDecoding decodeMobileProtocolHandoff(
    std::span<const std::uint8_t> payload) noexcept;

[[nodiscard]] std::string_view mobileProtocolHandoffErrorCode(
    MobileProtocolHandoffError error) noexcept;

} // namespace devour::agent::mobile
