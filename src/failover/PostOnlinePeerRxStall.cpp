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

PeerRxStallEvidence PostOnlinePeerRxStall::observe(
    const FailoverPolicy& policy, const std::uint64_t generation,
    const std::uint64_t ownedHandle, const bool handleMatches,
    const HealthSnapshot& snapshot, const MonotonicTimePoint now,
    const bool failedActiveProbeWithReadyReserve, const bool activeProbeInconclusive) noexcept
{
    if (!validPolicy(policy) || generation == 0U || ownedHandle == 0U ||
        !handleMatches || !snapshot.isOnline() || !snapshot.rxObserved ||
        !snapshot.peerStatisticsAvailable || !snapshot.counterIdentity.isPeer()) {
        reset();
        return PeerRxStallEvidence::None;
    }
    const bool freshHandshake = snapshot.nativeAuthenticated && snapshot.handshakeAgeBucket == 2U;
    const auto baseline = [&] {
        window_ = Window{.generation = generation, .handle = ownedHandle,
            .identity = snapshot.counterIdentity, .rx = snapshot.rxBytes,
            .tx = snapshot.txBytes, .sampledAt = now, .slowRequiresBaseline = freshHandshake,
            .freshHandshake = freshHandshake};
    };
    if (!window_ || window_->generation != generation || window_->handle != ownedHandle ||
        window_->identity != snapshot.counterIdentity || now <= window_->sampledAt ||
        elapsed(now, window_->sampledAt) > ticks(policy.postOnlineRxStallMaxSampleGap) ||
        snapshot.rxBytes < window_->rx || snapshot.txBytes < window_->tx) {
        baseline();
        return PeerRxStallEvidence::None;
    }
    auto& window = *window_;
    const auto previousSample = window.sampledAt;
    const auto delta = snapshot.txBytes - window.tx;
    const bool received = snapshot.rxBytes > window.rx;
    const bool newHandshake = freshHandshake && !window.freshHandshake;
    window.freshHandshake = freshHandshake;
    window.rx = snapshot.rxBytes;
    window.tx = snapshot.txBytes;
    window.sampledAt = now;
    if (freshHandshake) window.slowRequiresBaseline = true;
    const auto clearDemand = [&] {
        window.demandSince.reset(); window.lastDemandAt.reset();
        window.qualifiedBytes = 0U; window.qualifiedSamples = 0U;
    };
    if (received) {
        clearDemand();
        window.slowRequiresBaseline = freshHandshake;
        window.probeFailureSince.reset();
        window.probeDemandAt.reset();
        window.inconclusiveDemandAt.reset();
        return PeerRxStallEvidence::None;
    }
    if (!activeProbeInconclusive || newHandshake) {
        window.inconclusiveDemandAt.reset();
    } else {
        // A peer can be owned with no usable routed probe. Give qualified
        // payload TX time to receive a reply, even when traffic is sparse.
        // Idle peers and control-sized packets do not start this window.
        if (!window.inconclusiveDemandAt && delta >= policy.postOnlineRxStallMinTxDelta)
            window.inconclusiveDemandAt = now;
        if (window.inconclusiveDemandAt &&
            elapsed(now, *window.inconclusiveDemandAt) >= ticks(std::chrono::seconds(4)))
            return PeerRxStallEvidence::SustainedDemand;
    }
    if (failedActiveProbeWithReadyReserve) {
        if (!window.probeFailureSince || elapsed(now, previousSample) > ticks(std::chrono::seconds(3))) {
            window.probeFailureSince = now;
            window.probeDemandAt.reset();
        } else if (delta != 0U && (!window.probeDemandAt ||
            elapsed(now, *window.probeDemandAt) > ticks(std::chrono::seconds(5)))) {
            window.probeDemandAt = now;
        }
        // A cached failed probe and TX from before the verdict could be a
        // recovered transient. Observe further demand, then give the same
        // peer time to answer. Authenticated control packets advance RX too.
        if (window.probeDemandAt &&
            elapsed(now, *window.probeDemandAt) >= ticks(std::chrono::seconds(1)) &&
            elapsed(now, *window.probeDemandAt) <= ticks(std::chrono::seconds(5)) &&
            elapsed(now, *window.probeFailureSince) >= ticks(std::chrono::seconds(2))) {
            return PeerRxStallEvidence::FailedProbe;
        }
    } else {
        window.probeFailureSince.reset();
        window.probeDemandAt.reset();
    }
    if (window.slowRequiresBaseline) {
        clearDemand();
        window.slowRequiresBaseline = freshHandshake;
        return PeerRxStallEvidence::None;
    }
    if (window.lastDemandAt &&
        elapsed(now, *window.lastDemandAt) >= ticks(policy.postOnlineRxStallMaxDemandGap)) {
        clearDemand();
    }
    if (delta < policy.postOnlineRxStallMinTxDelta) return PeerRxStallEvidence::None;
    if (!window.demandSince) window.demandSince = previousSample;
    window.lastDemandAt = now;
    const auto maximumBytes = (std::numeric_limits<std::uint64_t>::max)();
    window.qualifiedBytes = delta > maximumBytes - window.qualifiedBytes
        ? maximumBytes : window.qualifiedBytes + delta;
    if (window.qualifiedSamples != (std::numeric_limits<std::size_t>::max)())
        ++window.qualifiedSamples;
    return elapsed(now, *window.demandSince) >= ticks(policy.postOnlineRxStallTimeout) &&
        window.qualifiedBytes >= policy.postOnlineRxStallMinTxBytes &&
        window.qualifiedSamples >= policy.postOnlineRxStallMinGrowthSamples
        ? PeerRxStallEvidence::SustainedDemand : PeerRxStallEvidence::None;
}

} // namespace devour::failover
