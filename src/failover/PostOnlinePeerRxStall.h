#pragma once

#include "failover/Clock.h"
#include "failover/FailoverTypes.h"

#include <optional>

namespace devour::failover {

enum class PeerRxStallEvidence { None, SustainedDemand, FailedProbe };

// A failed active-path probe can corroborate recent transmit demand and
// peer silence before the last successful handshake expires.
class PostOnlinePeerRxStall final {
public:
    [[nodiscard]] PeerRxStallEvidence observe(
        const FailoverPolicy& policy, std::uint64_t generation,
        std::uint64_t ownedHandle, bool handleMatches,
        const HealthSnapshot& snapshot, MonotonicTimePoint now,
        bool failedActiveProbeWithReadyReserve = false,
        bool activeProbeInconclusive = false) noexcept;
    void reset() noexcept;

private:
    struct Window {
        std::uint64_t generation{0U};
        std::uint64_t handle{0U};
        traffic::TrafficCounterIdentity identity{};
        std::uint64_t rx{0U};
        std::uint64_t tx{0U};
        MonotonicTimePoint sampledAt{};
        std::optional<MonotonicTimePoint> demandSince;
        std::optional<MonotonicTimePoint> lastDemandAt;
        std::optional<MonotonicTimePoint> probeFailureSince;
        std::optional<MonotonicTimePoint> probeDemandAt;
        std::optional<MonotonicTimePoint> inconclusiveDemandAt;
        std::uint64_t qualifiedBytes{0U};
        std::size_t qualifiedSamples{0U};
        bool slowRequiresBaseline{false};
        bool freshHandshake{false};
    };
    std::optional<Window> window_;
};

} // namespace devour::failover
