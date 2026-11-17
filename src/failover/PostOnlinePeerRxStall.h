#pragma once

#include "failover/Clock.h"
#include "failover/FailoverTypes.h"

#include <optional>

namespace devour::failover {

// Counter evidence is separate from native readiness. Fresh authenticated
// native peer evidence dominates payload silence, including probe traffic.
class PostOnlinePeerRxStall final {
public:
    [[nodiscard]] bool observe(
        const FailoverPolicy& policy, std::uint64_t generation,
        std::uint64_t ownedHandle, bool handleMatches,
        const HealthSnapshot& snapshot, MonotonicTimePoint now) noexcept;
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
        std::uint64_t qualifiedBytes{0U};
        std::size_t qualifiedSamples{0U};
    };
    std::optional<Window> window_;
};

} // namespace devour::failover
