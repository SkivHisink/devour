#pragma once

#include "failover/IVpnAgent.h"

namespace devour::agent {

// Fail-closed application placeholder used when no platform VPN runtime has
// been composed. Unlike FakeVpnAgent, it can never report a connection,
// protection, or healthy traffic and is safe to retain in non-demo shells.
class UnavailableVpnAgent final : public failover::IVpnAgent {
public:
    void enableKillSwitch() override;
    void disableKillSwitch() override;
    [[nodiscard]] bool isKillSwitchEnabled() const override;

    [[nodiscard]] failover::AgentConnectResult connect(
        const failover::Candidate& candidate) override;
    void disconnect() override;
    [[nodiscard]] failover::HealthSnapshot health() override;
};

} // namespace devour::agent
