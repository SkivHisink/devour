#include "failover/SingleTunnelAgentAdapter.h"

namespace devour::failover {

SingleTunnelAgentAdapter::SingleTunnelAgentAdapter(
    IVpnAgent& agent) noexcept
    : agent_(agent)
{
}

TunnelAgentCapabilities SingleTunnelAgentAdapter::capabilities() const
{
    return {
        .supportsWarmStandby = false,
        .supportsDrain = false,
        .supportsStableInnerIdentity = false,
        .maximumConcurrentTunnels = 1U,
    };
}

TunnelPrepareResult SingleTunnelAgentAdapter::prepare(
    const Candidate& candidate)
{
    if (instance_.has_value() &&
        instance_->state != PathState::Stopped &&
        instance_->state != PathState::Failed) {
        // Refusing is deliberate. Connecting here would tear the existing
        // tunnel down inside a call whose contract says it must not.
        return TunnelPrepareResult::failure(
            "concurrent_tunnels_unsupported");
    }

    const AgentConnectResult result = agent_.connect(candidate);
    if (!result.connected) {
        // A failed connect can leave partial backend state behind, so the
        // teardown that the caller used to perform explicitly happens here.
        agent_.disconnect();
        instance_.reset();
        return TunnelPrepareResult::failure(
            result.errorCode.empty() ? "connect_failed" : result.errorCode);
    }

    const TunnelHandle handle = nextHandle_++;
    instance_ = Instance{
        .handle = handle,
        .candidateId = candidate.id,
        // The underlying agent already moved traffic, so reporting `Ready`
        // would misrepresent what happened.
        .state = PathState::Active,
    };

    return TunnelPrepareResult::success(handle);
}

bool SingleTunnelAgentAdapter::activate(const TunnelHandle handle)
{
    if (!instance_.has_value() || instance_->handle != handle) {
        return false;
    }

    return instance_->state == PathState::Active;
}

void SingleTunnelAgentAdapter::drain(const TunnelHandle handle)
{
    // No drain support: the backend cannot keep a replaced tunnel serving
    // existing flows. Callers must consult capabilities() rather than assume
    // this had an effect.
    (void)handle;
}

void SingleTunnelAgentAdapter::destroy(const TunnelHandle handle)
{
    if (!instance_.has_value() || instance_->handle != handle) {
        return;
    }

    agent_.disconnect();
    instance_->state = PathState::Stopped;
    instance_.reset();
}

HealthSnapshot SingleTunnelAgentAdapter::health(const TunnelHandle handle)
{
    if (!instance_.has_value() || instance_->handle != handle) {
        return HealthSnapshot::hardFailureSample();
    }

    return agent_.health();
}

PathState SingleTunnelAgentAdapter::pathState(
    const TunnelHandle handle) const
{
    if (!instance_.has_value() || instance_->handle != handle) {
        return PathState::Stopped;
    }

    return instance_->state;
}

std::vector<TunnelDescriptor> SingleTunnelAgentAdapter::tunnels() const
{
    if (!instance_.has_value()) {
        return {};
    }

    return {
        TunnelDescriptor{
            .handle = instance_->handle,
            .candidateId = instance_->candidateId,
            .state = instance_->state,
        },
    };
}

std::optional<TunnelHandle>
SingleTunnelAgentAdapter::activeTunnel() const
{
    if (!instance_.has_value() ||
        instance_->state != PathState::Active) {
        return std::nullopt;
    }

    return instance_->handle;
}

void SingleTunnelAgentAdapter::enableKillSwitch()
{
    agent_.enableKillSwitch();
}

bool SingleTunnelAgentAdapter::adoptServiceOwnedCleanup(const bool retainPrimary, const bool protectedState)
{
    if (!agent_.adoptServiceOwnedCleanup(retainPrimary, protectedState)) return false;
    if (!retainPrimary) instance_.reset();
    return true;
}

void SingleTunnelAgentAdapter::disableKillSwitch()
{
    agent_.disableKillSwitch();
}

bool SingleTunnelAgentAdapter::isKillSwitchEnabled() const
{
    return agent_.isKillSwitchEnabled();
}

} // namespace devour::failover
