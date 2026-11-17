#include "agent/common/FakeMultiTunnelAgent.h"

#include <algorithm>
#include <utility>

namespace devour::agent {

using failover::HealthSnapshot;
using failover::InvalidTunnelHandle;
using failover::PathState;
using failover::TunnelAgentCapabilities;
using failover::TunnelDescriptor;
using failover::TunnelHandle;
using failover::TunnelPromotionResult;
using failover::TunnelPrepareResult;

void FakeMultiTunnelAgent::reset()
{
    killSwitchEnabled_ = false;
    maximumConcurrentTunnels_ = 2U;
    nextHandle_ = 1U;
    instances_.clear();
    scriptedHealth_.clear();
    scriptedPrepareFailures_.clear();
    scriptedStandbyPrepareFailures_.clear();
    standbySupport_ = {
        .supported = true,
        .reason = failover::StandbyUnavailableReason::None,
    };
    scriptedPromotionResult_.reset();
    scriptedDropStandbyFailures_.clear();
    events_.clear();
}

void FakeMultiTunnelAgent::setMaximumConcurrentTunnels(
    const std::size_t maximum)
{
    maximumConcurrentTunnels_ = maximum;
}

void FakeMultiTunnelAgent::scriptHealth(
    const std::string& candidateId,
    HealthSnapshot snapshot)
{
    scriptedHealth_[candidateId] = snapshot;
}

void FakeMultiTunnelAgent::scriptPrepareFailures(
    const std::string& candidateId,
    std::vector<std::string> errorCodes)
{
    scriptedPrepareFailures_[candidateId] =
        std::deque<std::string>(errorCodes.begin(), errorCodes.end());
}

void FakeMultiTunnelAgent::scriptStandbyPrepareFailures(
    const std::string& candidateId,
    std::vector<std::string> errorCodes)
{
    scriptedStandbyPrepareFailures_[candidateId] =
        std::deque<std::string>(
            errorCodes.begin(),
            errorCodes.end());
}

void FakeMultiTunnelAgent::setStandbySupport(
    failover::StandbySupportStatus status)
{
    standbySupport_ = status;
}

void FakeMultiTunnelAgent::scriptPromotionResult(
    TunnelPromotionResult result)
{
    scriptedPromotionResult_ = std::move(result);
}

void FakeMultiTunnelAgent::scriptDropStandbyFailures(
    std::vector<std::string> errorCodes)
{
    scriptedDropStandbyFailures_ =
        std::deque<std::string>(
            errorCodes.begin(),
            errorCodes.end());
}

TunnelAgentCapabilities FakeMultiTunnelAgent::capabilities() const
{
    return {
        .supportsWarmStandby = true,
        .supportsDrain = true,
        .supportsStableInnerIdentity = false,
        .maximumConcurrentTunnels = maximumConcurrentTunnels_,
        .supportsMakeBeforeBreak = true,
    };
}

const FakeMultiTunnelAgent::Instance* FakeMultiTunnelAgent::find(
    const TunnelHandle handle) const
{
    const auto match = std::find_if(
        instances_.begin(),
        instances_.end(),
        [handle](const Instance& instance) {
            return instance.handle == handle;
        });

    return match == instances_.end() ? nullptr : &*match;
}

FakeMultiTunnelAgent::Instance* FakeMultiTunnelAgent::find(
    const TunnelHandle handle)
{
    const auto match = std::find_if(
        instances_.begin(),
        instances_.end(),
        [handle](const Instance& instance) {
            return instance.handle == handle;
        });

    return match == instances_.end() ? nullptr : &*match;
}

TunnelPrepareResult FakeMultiTunnelAgent::prepare(
    const failover::Candidate& candidate)
{
    const auto scripted = scriptedPrepareFailures_.find(candidate.id);
    if (scripted != scriptedPrepareFailures_.end() &&
        !scripted->second.empty()) {
        const std::string errorCode = scripted->second.front();
        scripted->second.pop_front();
        events_.push_back("prepare-failed:" + candidate.id);
        return TunnelPrepareResult::failure(errorCode);
    }

    if (instances_.size() >= maximumConcurrentTunnels_) {
        events_.push_back("prepare-rejected:" + candidate.id);
        return TunnelPrepareResult::failure("tunnel_limit_reached");
    }

    const TunnelHandle handle = nextHandle_++;
    instances_.push_back({
        .handle = handle,
        .candidateId = candidate.id,
        .state = PathState::Ready,
    });

    events_.push_back("prepare:" + candidate.id);
    return TunnelPrepareResult::success(handle);
}

failover::StandbySupportStatus FakeMultiTunnelAgent::standbySupport(
    const failover::Candidate& activeCandidate) const
{
    if (standbySupport_.supported &&
        !activeCandidate.faultDomain.empty() &&
        activeCandidate.protocol != "wg_adaptive" &&
        activeCandidate.protocol != "wireguard" &&
        activeCandidate.protocol != "WireGuard") {
        return {
            .supported = false,
            .reason = failover::StandbyUnavailableReason::
                ActiveAwgStandbyUnsupported,
        };
    }
    return standbySupport_;
}

TunnelPrepareResult FakeMultiTunnelAgent::prepareStandby(
    const failover::Candidate& candidate)
{
    const auto scripted =
        scriptedStandbyPrepareFailures_.find(candidate.id);
    if (scripted != scriptedStandbyPrepareFailures_.end() &&
        !scripted->second.empty()) {
        const std::string errorCode = scripted->second.front();
        scripted->second.pop_front();
        events_.push_back("prepare-standby-failed:" + candidate.id);
        return TunnelPrepareResult::failure(errorCode);
    }

    if (instances_.size() >= maximumConcurrentTunnels_) {
        events_.push_back("prepare-standby-rejected:" + candidate.id);
        return TunnelPrepareResult::failure("tunnel_limit_reached");
    }

    const TunnelHandle handle = nextHandle_++;
    instances_.push_back({
        .handle = handle,
        .candidateId = candidate.id,
        .state = PathState::Preparing,
    });

    events_.push_back("prepare-standby:" + candidate.id);
    return TunnelPrepareResult::success(handle);
}

TunnelPromotionResult FakeMultiTunnelAgent::promoteStandby(
    const TunnelHandle expectedActiveHandle,
    const TunnelHandle reserveHandle)
{
    if (scriptedPromotionResult_.has_value()) {
        events_.push_back("promote-scripted");
        return *scriptedPromotionResult_;
    }

    Instance* const active = find(expectedActiveHandle);
    Instance* const reserve = find(reserveHandle);
    if (active == nullptr || reserve == nullptr ||
        active->state != PathState::Active ||
        reserve->state == PathState::Stopped ||
        reserve->state == PathState::Failed) {
        events_.push_back("promote-failed");
        return {
            .promoted = false,
            .errorCode = "promotion_failed",
            .oldActiveRetained = active != nullptr &&
                active->state == PathState::Active,
            .protectedTerminal = false,
        };
    }

    const std::string activeId = active->candidateId;
    const std::string reserveId = reserve->candidateId;
    reserve->state = PathState::Active;
    instances_.erase(
        std::remove_if(
            instances_.begin(),
            instances_.end(),
            [expectedActiveHandle](const Instance& instance) {
                return instance.handle == expectedActiveHandle;
            }),
        instances_.end());
    events_.push_back("promote:" + reserveId);
    events_.push_back("destroy:" + activeId);
    return {
        .promoted = true,
        .errorCode = {},
        .oldActiveRetained = false,
        .protectedTerminal = false,
    };
}

bool FakeMultiTunnelAgent::activate(const TunnelHandle handle)
{
    Instance* const target = find(handle);
    if (target == nullptr || target->state != PathState::Ready) {
        return false;
    }

    // Exactly one instance receives new flows. The previous active path stays
    // alive at Ready until the caller drains it, which is what makes the
    // handover break-free.
    for (Instance& instance : instances_) {
        if (instance.state == PathState::Active) {
            instance.state = PathState::Ready;
        }
    }

    target->state = PathState::Active;
    events_.push_back("activate:" + target->candidateId);
    return true;
}

void FakeMultiTunnelAgent::drain(const TunnelHandle handle)
{
    Instance* const target = find(handle);
    if (target == nullptr || target->state == PathState::Stopped) {
        return;
    }

    target->state = PathState::Draining;
    events_.push_back("drain:" + target->candidateId);
}

void FakeMultiTunnelAgent::destroy(const TunnelHandle handle)
{
    const auto match = std::find_if(
        instances_.begin(),
        instances_.end(),
        [handle](const Instance& instance) {
            return instance.handle == handle;
        });

    if (match == instances_.end()) {
        return;
    }

    events_.push_back("destroy:" + match->candidateId);
    instances_.erase(match);
}

bool FakeMultiTunnelAgent::dropStandby(const TunnelHandle handle)
{
    const auto match = std::find_if(
        instances_.begin(),
        instances_.end(),
        [handle](const Instance& instance) {
            return instance.handle == handle;
        });

    if (match == instances_.end() ||
        match->state == PathState::Active) {
        return false;
    }

    if (!scriptedDropStandbyFailures_.empty()) {
        const std::string errorCode =
            scriptedDropStandbyFailures_.front();
        scriptedDropStandbyFailures_.pop_front();
        events_.push_back(
            "drop-standby-failed:" + match->candidateId + ":" +
            errorCode);
        return false;
    }

    events_.push_back("drop-standby:" + match->candidateId);
    instances_.erase(match);
    return true;
}

HealthSnapshot FakeMultiTunnelAgent::health(const TunnelHandle handle)
{
    const Instance* const target = find(handle);
    if (target == nullptr) {
        return HealthSnapshot::hardFailureSample();
    }

    const auto scripted = scriptedHealth_.find(target->candidateId);
    if (scripted != scriptedHealth_.end()) {
        return scripted->second;
    }

    return HealthSnapshot::online();
}

PathState FakeMultiTunnelAgent::pathState(const TunnelHandle handle) const
{
    const Instance* const target = find(handle);
    return target == nullptr ? PathState::Stopped : target->state;
}

std::vector<TunnelDescriptor> FakeMultiTunnelAgent::tunnels() const
{
    std::vector<TunnelDescriptor> descriptors;
    descriptors.reserve(instances_.size());

    for (const Instance& instance : instances_) {
        descriptors.push_back({
            .handle = instance.handle,
            .candidateId = instance.candidateId,
            .state = instance.state,
        });
    }

    return descriptors;
}

std::optional<TunnelHandle> FakeMultiTunnelAgent::activeTunnel() const
{
    for (const Instance& instance : instances_) {
        if (instance.state == PathState::Active) {
            return instance.handle;
        }
    }

    return std::nullopt;
}

void FakeMultiTunnelAgent::enableKillSwitch()
{
    killSwitchEnabled_ = true;
    events_.emplace_back("kill-switch:on");
}

void FakeMultiTunnelAgent::disableKillSwitch()
{
    killSwitchEnabled_ = false;
    events_.emplace_back("kill-switch:off");
}

bool FakeMultiTunnelAgent::isKillSwitchEnabled() const
{
    return killSwitchEnabled_;
}

const std::vector<std::string>& FakeMultiTunnelAgent::events() const
{
    return events_;
}

std::size_t FakeMultiTunnelAgent::liveTunnelCount() const
{
    return instances_.size();
}

} // namespace devour::agent
