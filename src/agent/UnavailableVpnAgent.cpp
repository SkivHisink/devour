#include "agent/UnavailableVpnAgent.h"

namespace devour::agent {

void UnavailableVpnAgent::enableKillSwitch()
{
    // There is no native enforcement surface. Never remember an intent as if
    // the operating system had actually installed a leak-prevention policy.
}

void UnavailableVpnAgent::disableKillSwitch()
{
}

bool UnavailableVpnAgent::isKillSwitchEnabled() const
{
    return false;
}

failover::AgentConnectResult UnavailableVpnAgent::connect(
    const failover::Candidate&)
{
    return failover::AgentConnectResult::failure(
        "platform-runtime-unavailable");
}

void UnavailableVpnAgent::disconnect()
{
}

failover::HealthSnapshot UnavailableVpnAgent::health()
{
    return failover::HealthSnapshot::hardFailureSample();
}

} // namespace devour::agent
