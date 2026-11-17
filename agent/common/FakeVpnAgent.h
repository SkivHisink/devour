#pragma once

#include "failover/IVpnAgent.h"

#include <deque>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace devour::agent {

class FakeVpnAgent final : public failover::IVpnAgent {
public:
    void reset();

    void scriptConnectResults(
        const std::string& candidateId,
        std::vector<failover::AgentConnectResult> results);

    void enableKillSwitch() override;
    void disableKillSwitch() override;
    [[nodiscard]] bool isKillSwitchEnabled() const override;

    [[nodiscard]] failover::AgentConnectResult connect(
        const failover::Candidate& candidate) override;
    void disconnect() override;
    [[nodiscard]] failover::HealthSnapshot health() override;

    [[nodiscard]] const std::optional<std::string>& connectedCandidateId() const;
    [[nodiscard]] const std::vector<std::string>& events() const;

private:
    bool killSwitchEnabled_{false};
    std::optional<std::string> connectedCandidateId_;
    std::unordered_map<
        std::string,
        std::deque<failover::AgentConnectResult>>
        scriptedResults_;
    std::vector<std::string> events_;
};

} // namespace devour::agent
