#include "failover/PostOnlinePeerRxStall.h"

#include <limits>
#include <type_traits>

namespace devour::failover {
namespace {

using Tick = MonotonicTimePoint::duration::rep;
using UnsignedTick = std::make_unsigned_t<Tick>;
static_assert(std::is_integral_v<Tick> && sizeof(Tick) <= sizeof(std::uint64_t));

// Subtract unsigned tick representations only after ordering them. This also
// handles the full signed clock range without signed subtraction overflow.
UnsignedTick elapsed(const MonotonicTimePoint later, const MonotonicTimePoint earlier) noexcept
{
    return static_cast<UnsignedTick>(later.time_since_epoch().count()) -
        static_cast<UnsignedTick>(earlier.time_since_epoch().count());
}

UnsignedTick ticks(const std::chrono::seconds duration) noexcept
{
    return static_cast<UnsignedTick>(
        std::chrono::duration_cast<MonotonicTimePoint::duration>(duration).count());
}

bool validPolicy(const FailoverPolicy& policy) noexcept
{
    return policy.postOnlineRxStallTimeout > std::chrono::seconds::zero() &&
        policy.postOnlineRxStallTimeout <= std::chrono::hours(24) &&
        policy.postOnlineRxStallMaxSampleGap > std::chrono::seconds::zero() &&
        policy.postOnlineRxStallMaxSampleGap <= std::chrono::hours(1) &&
        policy.postOnlineRxStallMaxDemandGap > policy.postOnlineRxStallMaxSampleGap &&
        policy.postOnlineRxStallMaxDemandGap <= std::chrono::hours(1) &&
        policy.postOnlineRxStallMinGrowthSamples >= 2U &&
        policy.postOnlineRxStallMinTxBytes != 0U &&
        policy.postOnlineRxStallMinTxDelta != 0U;
}

} // namespace

void PostOnlinePeerRxStall::reset() noexcept { window_.reset(); }

bool PostOnlinePeerRxStall::observe(
    const FailoverPolicy& policy, const std::uint64_t generation,
    const std::uint64_t ownedHandle, const bool handleMatches,
    const HealthSnapshot& snapshot, const MonotonicTimePoint now) noexcept
{
    if (!validPolicy(policy) || generation == 0U || ownedHandle == 0U ||
        !handleMatches || !snapshot.isOnline() || !snapshot.rxObserved ||
        !snapshot.peerStatisticsAvailable || !snapshot.counterIdentity.isPeer() ||
        (snapshot.nativeAuthenticated && snapshot.handshakeAgeBucket == 2U)) {
        reset();
        return false;
    }
    const auto baseline = [&] {
        window_ = Window{.generation = generation, .handle = ownedHandle,
            .identity = snapshot.counterIdentity, .rx = snapshot.rxBytes,
            .tx = snapshot.txBytes, .sampledAt = now};
    };
    if (!window_ || window_->generation != generation || window_->handle != ownedHandle ||
        window_->identity != snapshot.counterIdentity || now <= window_->sampledAt ||
        elapsed(now, window_->sampledAt) > ticks(policy.postOnlineRxStallMaxSampleGap) ||
        snapshot.rxBytes < window_->rx || snapshot.txBytes < window_->tx) {
        baseline();
        return false;
    }
    auto& window = *window_;
    const auto previousSample = window.sampledAt;
    const auto delta = snapshot.txBytes - window.tx;
    const bool received = snapshot.rxBytes > window.rx;
    window.rx = snapshot.rxBytes;
    window.tx = snapshot.txBytes;
    window.sampledAt = now;
    const auto clearDemand = [&] {
        window.demandSince.reset(); window.lastDemandAt.reset();
        window.qualifiedBytes = 0U; window.qualifiedSamples = 0U;
    };
    if (received) {
        clearDemand();
        return false;
    }
    if (window.lastDemandAt &&
        elapsed(now, *window.lastDemandAt) >= ticks(policy.postOnlineRxStallMaxDemandGap)) {
        clearDemand();
    }
    if (delta < policy.postOnlineRxStallMinTxDelta) return false;
    if (!window.demandSince) window.demandSince = previousSample;
    window.lastDemandAt = now;
    const auto maximumBytes = (std::numeric_limits<std::uint64_t>::max)();
    window.qualifiedBytes = delta > maximumBytes - window.qualifiedBytes
        ? maximumBytes : window.qualifiedBytes + delta;
    if (window.qualifiedSamples != (std::numeric_limits<std::size_t>::max)())
        ++window.qualifiedSamples;
    return elapsed(now, *window.demandSince) >= ticks(policy.postOnlineRxStallTimeout) &&
        window.qualifiedBytes >= policy.postOnlineRxStallMinTxBytes &&
        window.qualifiedSamples >= policy.postOnlineRxStallMinGrowthSamples;
}

} // namespace devour::failover
