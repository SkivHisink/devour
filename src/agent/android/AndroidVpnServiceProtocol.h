#pragma once

#include <cstddef>
#include <cstdint>
#include <array>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace devour::agent::android_vpn::protocol {

inline constexpr std::size_t ResponseEnvelopeSize = 20U;
inline constexpr std::size_t LegacyOwnedResponseEnvelopeSize = 164U;
inline constexpr std::size_t OwnedResponseEnvelopeSize = 208U;
inline constexpr std::size_t MaximumPreparedPlanBytes = 524288U;
inline constexpr std::size_t MaximumPreparedPlanCandidates = 40U;

enum class Status : std::uint8_t {
    None = 0U,
    ConsentRequired = 1U,
    ConsentPending = 2U,
    ConsentDenied = 3U,
    ActivityUnavailable = 4U,
    EngineUnavailable = 5U,
    ServiceUnavailable = 6U,
    InvalidRequest = 7U,
    SystemFailure = 8U,
    DeadlineEnforcementUnavailable = 9U,
    ProfileValidityRejected = 10U,
};

enum class State : std::uint8_t {
    Unavailable = 0U,
    ConsentRequired = 1U,
    ConsentPending = 2U,
    Ready = 3U,
    Starting = 4U,
    Active = 5U,
    Stopping = 6U,
    Revoked = 7U,
    Failed = 8U,
};

struct Snapshot {
    Status status{Status::ServiceUnavailable};
    State state{State::Unavailable};
    bool consentPrepared{false};
    bool foregroundService{false};
    bool tunOwned{false};
    bool packetEngineRunning{false};
    std::uint64_t generation{0U};

    [[nodiscard]] bool operator==(const Snapshot&) const noexcept = default;
};

// Private same-UID Binder observation. This does not authorize a new profile:
// callers must match every identity field to their accepted signed plan.
struct OwnedSnapshot {
    Snapshot snapshot;
    std::string profileBinding;
    std::uint64_t manifestVersion{0U};
    std::array<std::uint8_t, 32U> candidateDigest{};
    std::uint64_t epoch{0U};
    std::uint64_t rxBytes{0U};
    std::uint64_t txBytes{0U};
    bool statisticsAvailable{false};
    std::uint8_t counterProvenance{0U};
    // Service-owned transport, independently authenticated and probed before
    // Ready. A list of cold fallback candidates is never a warm reserve.
    std::uint8_t standbyState{0U}; // 0 unavailable, 1 preparing, 2 ready
    bool standbyHandshakeReady{false};
    bool standbyEgressVerified{false};
    std::uint8_t standbyReason{0U};
    std::array<std::uint8_t, 32U> standbyCandidateDigest{};
    std::uint64_t userStopEpoch{0U};
};

[[nodiscard]] std::optional<OwnedSnapshot> decodeOwnedResponse(
    std::span<const std::uint8_t> encoded);
[[nodiscard]] std::vector<std::uint8_t> encodeOwnedResponse(
    const OwnedSnapshot& snapshot);

// The service boundary never transports exception text or an arbitrary
// payload. A response is exactly one fixed-size, little-endian RBVS0001
// snapshot. Invalid state/flag combinations cannot be encoded and are rejected
// on decode, so JNI lookup/call failures and malformed Java responses fail
// closed instead of becoming a reported VPN connection.
[[nodiscard]] std::vector<std::uint8_t> encodeResponse(
    const Snapshot& snapshot);

[[nodiscard]] std::optional<Snapshot> decodeResponse(
    std::span<const std::uint8_t> encoded);

[[nodiscard]] bool isValidSnapshot(const Snapshot& snapshot) noexcept;

} // namespace devour::agent::android_vpn::protocol
