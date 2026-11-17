#include "agent/UnavailableVpnAgent.h"

#include <iostream>
#include <stdexcept>
#include <string>

namespace {

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void unavailableAgentNeverClaimsProtection()
{
    devour::agent::UnavailableVpnAgent agent;
    agent.enableKillSwitch();
    expect(
        !agent.isKillSwitchEnabled(),
        "unavailable agent claimed a kill switch it cannot install");

    const devour::failover::Candidate candidate{
        .id = "unavailable-candidate",
        .entryCode = "NONE",
        .protocol = "wg_adaptive",
        .priority = 0,
    };
    const auto result = agent.connect(candidate);
    expect(!result.connected, "unavailable agent reported a connection");
    expect(
        result.errorCode == "platform-runtime-unavailable",
        "unavailable agent returned the wrong typed failure");

    const auto health = agent.health();
    expect(health.hardFailure, "unavailable agent health did not fail hard");
    expect(!health.isOnline(), "unavailable agent health reported online");

    agent.disconnect();
    agent.disableKillSwitch();
    expect(
        !agent.isKillSwitchEnabled(),
        "unavailable agent changed protection state after disconnect");
}

} // namespace

int main()
{
    try {
        unavailableAgentNeverClaimsProtection();
    } catch (const std::exception& error) {
        std::cerr << "UnavailableVpnAgentTests failed: " << error.what()
                  << '\n';
        return 1;
    }

    std::cout << "UnavailableVpnAgentTests passed\n";
    return 0;
}
