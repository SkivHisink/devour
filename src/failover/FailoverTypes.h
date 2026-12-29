#pragma once

#include "agent/EgressProofKind.h"
#include "agent/NameRulesDnsState.h"
#include "traffic/TrafficCounterIdentity.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>

namespace devour::failover {

enum class ConnectionState {
    Disconnected,
    Selecting,
    Connecting,
    Online,
    Degraded,
    Switching,
    CoolingDown,
    OfflineProtected,
};

// With more than one tunnel in flight a single flat enum cannot describe the
// system: `Online + StandbyPreparing + OldDraining` is a combination, not a
// state. Protection and per-path progress are therefore tracked separately.
// `ConnectionState` above remains the flattened value presented to the UI.
enum class ProtectionState {
    // No blocking policy is known to be installed. Never report a protected
    // status from here.
    Unprotected,
    // Leak-blocking policy is installed and at least one path carries traffic.
    Protected,
    // Policy is installed, so nothing leaks, but the connection is not the
    // working one that was asked for: a path failed, the pool lost redundancy,
    // a switch is in flight, or no path carries traffic at all.
    DegradedProtected,
    // Ownership of the firewall/route state could not be established. Fail
    // closed: this is not a protected status.
    InvariantUnknown,
};

// Lifecycle of one tunnel instance inside the pool.
enum class PathState {
    // Instance created; handshake and health not yet complete.
    Preparing,
    // Healthy and eligible to carry traffic, but not carrying it yet.
    Ready,
    // Currently assigned traffic.
    Active,
    // No longer assigned new flows; existing flows are allowed to finish.
    Draining,
    // Terminal failure; resources still need reclaiming.
    Failed,
    // Resources released.
    Stopped,
};

enum class StandbyState {
    Unsupported,
    Unavailable,
    Preparing,
    Ready,
    Promoting,
    Failed,
};

enum class StandbyUnavailableReason {
    None,
    AgentUnsupported,
    InsufficientCapacity,
    ActiveCandidateUnknown,
    ActiveFaultDomainMissing,
    NoEligibleCandidate,
    NoDifferentEntry,
    NoDifferentFaultDomain,
    ActiveAwgStandbyUnsupported,
    CandidateInCooldown,
    PrepareFailed,
    StandbyUnhealthy,
    PromotionFailed,
    AgentUnanswered,
};

struct Candidate {
    std::string id;
    std::string entryCode;
    std::string protocol;
    // Signed server order, ordinal minus one. Smaller values run first.
    int priority{0};
    // Optional for legacy and single-tunnel contexts. A warm-standby selector
    // must require both active and reserve candidates to have non-empty,
    // different domains before it prepares the reserve.
    std::string faultDomain;
};

struct FailoverPolicy {
    std::size_t failureThreshold{2};
    std::chrono::seconds connectGrace{30};
    std::chrono::seconds candidateCooldown{300};
    std::chrono::seconds minimumDwell{60};
    std::size_t maxAutomaticSwitches{6};
    std::chrono::minutes switchWindow{15};
    std::chrono::seconds postOnlineRxStallTimeout{60};
    std::size_t postOnlineRxStallMinGrowthSamples{3U};
    std::uint64_t postOnlineRxStallMinTxBytes{2048U};
    std::uint64_t postOnlineRxStallMinTxDelta{256U};
    std::chrono::seconds postOnlineRxStallMaxSampleGap{5};
    std::chrono::seconds postOnlineRxStallMaxDemandGap{10};
    bool preemptToPrimary{false};
};

struct HealthSnapshot {
    bool engineHealthy{false};
    bool nativeAuthenticated{false};
    bool rxObserved{false};
    bool dnsHealthy{false};
    bool egressProbeHealthy{false};
    bool hardFailure{false};
    // Whether being online also needs received data (rxObserved): true for
    // the WireGuard family, whose handshake response is that data; false for
    // an engine whose authenticated connection is the proof (Hysteria2).
    bool receiveRequired{true};
    // The active tunnel's traffic since it came up, for display.
    std::uint64_t rxBytes{0U};
    std::uint64_t txBytes{0U};
    // Explicit native provenance and a held-instance epoch. Legacy health,
    // interface/process traffic and missing epochs cannot prove peer liveness.
    traffic::TrafficCounterIdentity counterIdentity{};
    // Missing telemetry is neither positive readiness nor a failed tunnel.
    // The transport supplies its own bounded observation grace.
    bool telemetryAvailable{true};
    // Optional native/probe evidence. A missing statistics read is unknown,
    // and handshake age alone is not an established path's liveness verdict.
    bool peerStatisticsAvailable{true};
    // 0 unknown, 1 missing, 2 fresh, 3 stale, 4 future native timestamp.
    std::uint8_t handshakeAgeBucket{0U};
    // A fresh, bound successful egress proof for this path.
    bool probeFresh{false};
    std::optional<std::uint32_t> probeAgeMilliseconds;
    std::uint32_t lastProofError{0U};
    agent::EgressProofKind proofKind{agent::EgressProofKind::None};
    // A fixed native category, never an engine's stderr or configuration.
    // Consumers must allowlist categories before presenting a reason.
    std::string errorCode;
    // Empty without fresh authoritative operator egress evidence.
    std::string actualExitRegion;
    // The running service did not answer in time. Says nothing about the path.
    bool serviceBusy{false};

    // Entry authentication establishes Online. Xray can prove it with strict
    // owned private-proxy success; failed DNS/HTTPS never invalidates it.
    [[nodiscard]] bool isOnline() const noexcept
    {
        return telemetryAvailable && !hardFailure && engineHealthy &&
            nativeAuthenticated && (rxObserved || !receiveRequired);
    }

    // Whether the diagnostic DNS/egress checks currently pass.
    [[nodiscard]] bool egressVerified() const noexcept
    {
        return dnsHealthy && egressProbeHealthy;
    }

    [[nodiscard]] static HealthSnapshot online() noexcept
    {
        return {
            .engineHealthy = true,
            .nativeAuthenticated = true,
            .rxObserved = true,
            .dnsHealthy = true,
            .egressProbeHealthy = true,
            .hardFailure = false,
        };
    }

    [[nodiscard]] static HealthSnapshot softFailure() noexcept
    {
        return {};
    }

    [[nodiscard]] static HealthSnapshot hardFailureSample() noexcept
    {
        return {
            .engineHealthy = false,
            .nativeAuthenticated = false,
            .rxObserved = false,
            .dnsHealthy = false,
            .egressProbeHealthy = false,
            .hardFailure = true,
        };
    }

    // An actually completed failed diagnostic, distinct from missing or stale
    // proof. Internal controller state only; the IPC layout is unchanged.
    bool egressCheckFailed{false};
    // Resolver policy state is informational and independent of tunnel health.
    agent::LocalAgentNameRulesDnsState nameRulesDnsState{agent::LocalAgentNameRulesDnsState::Unavailable};
};

[[nodiscard]] const char* connectionStateName(ConnectionState state) noexcept;

[[nodiscard]] const char* protectionStateName(ProtectionState state) noexcept;

[[nodiscard]] const char* pathStateName(PathState state) noexcept;

} // namespace devour::failover
