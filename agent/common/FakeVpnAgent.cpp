#include "agent/common/FakeVpnAgent.h"

#include <utility>

namespace devour::agent {

void FakeVpnAgent::reset()
{
    killSwitchEnabled_ = false;
    connectedCandidateId_.reset();
    scriptedResults_.clear();
    events_.clear();
}

void FakeVpnAgent::scriptConnectResults(
    const std::string& candidateId,
    std::vector<failover::AgentConnectResult> results)
{
    auto& queue = scriptedResults_[candidateId];
    queue.clear();

    for (failover::AgentConnectResult& result : results) {
        queue.push_back(std::move(result));
    }
}

void FakeVpnAgent::enableKillSwitch()
{
    killSwitchEnabled_ = true;
    events_.emplace_back("kill-switch:on");
}

void FakeVpnAgent::disableKillSwitch()
{
    killSwitchEnabled_ = false;
    events_.emplace_back("kill-switch:off");
}

bool FakeVpnAgent::isKillSwitchEnabled() const
{
    return killSwitchEnabled_;
}

failover::AgentConnectResult FakeVpnAgent::connect(
    const failover::Candidate& candidate)
{
    events_.push_back("connect:" + candidate.id);

    failover::AgentConnectResult result = failover::AgentConnectResult::success();
    const auto scripted = scriptedResults_.find(candidate.id);

    if (scripted != scriptedResults_.end() && !scripted->second.empty()) {
        result = std::move(scripted->second.front());
        scripted->second.pop_front();
    }

    if (result.connected) {
        connectedCandidateId_ = candidate.id;
    } else {
        connectedCandidateId_.reset();
    }

    return result;
}

void FakeVpnAgent::disconnect()
{
    events_.push_back(
        "disconnect:"
        + connectedCandidateId_.value_or(std::string{"none"}));
    connectedCandidateId_.reset();
}

failover::HealthSnapshot FakeVpnAgent::health()
{
    return connectedCandidateId_.has_value()
        ? failover::HealthSnapshot::online()
        : failover::HealthSnapshot::hardFailureSample();
}

const std::optional<std::string>& FakeVpnAgent::connectedCandidateId() const
{
    return connectedCandidateId_;
}

const std::vector<std::string>& FakeVpnAgent::events() const
{
    return events_;
}

} // namespace devour::agent
