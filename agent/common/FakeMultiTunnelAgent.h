#pragma once

#include "failover/IMultiTunnelAgent.h"

#include <cstddef>
#include <deque>
#include <optional>
#include <string>
#include <unordered_map>
#include <vector>

namespace devour::agent {

// Deterministic multi-tunnel agent for controller tests.
//
// Unlike `FakeVpnAgent` this one can hold several tunnels open at once, so it
// can exercise make-before-break: prepare a standby, activate it, then drain
// and destroy the previous path. Every lifecycle call is recorded so tests can
// assert ORDER, which is the part that determines whether a handover leaks.
class FakeMultiTunnelAgent final : public failover::IMultiTunnelAgent {
public:
    void reset();

    void setMaximumConcurrentTunnels(std::size_t maximum);

    // Health returned for a candidate once it has been prepared. Defaults to a
    // fully online sample.
    void scriptHealth(
        const std::string& candidateId,
        failover::HealthSnapshot snapshot);

    // Prepare failures, consumed in order, per candidate.
    void scriptPrepareFailures(
        const std::string& candidateId,
        std::vector<std::string> errorCodes);
    void scriptStandbyPrepareFailures(
        const std::string& candidateId,
        std::vector<std::string> errorCodes);
    void setStandbySupport(
        failover::StandbySupportStatus status);
    void scriptPromotionResult(
        failover::TunnelPromotionResult result);
    void scriptDropStandbyFailures(std::vector<std::string> errorCodes);

    [[nodiscard]] failover::TunnelAgentCapabilities
    capabilities() const override;

    [[nodiscard]] failover::TunnelPrepareResult prepare(
        const failover::Candidate& candidate) override;
    [[nodiscard]] failover::StandbySupportStatus standbySupport(
        const failover::Candidate& activeCandidate) const override;
    [[nodiscard]] failover::TunnelPrepareResult prepareStandby(
        const failover::Candidate& candidate) override;
    [[nodiscard]] failover::TunnelPromotionResult promoteStandby(
        failover::TunnelHandle expectedActiveHandle,
        failover::TunnelHandle reserveHandle) override;
    [[nodiscard]] bool activate(failover::TunnelHandle handle) override;
    void drain(failover::TunnelHandle handle) override;
    void destroy(failover::TunnelHandle handle) override;
    [[nodiscard]] bool dropStandby(
        failover::TunnelHandle handle) override;

    [[nodiscard]] failover::HealthSnapshot health(
        failover::TunnelHandle handle) override;
    [[nodiscard]] failover::PathState pathState(
        failover::TunnelHandle handle) const override;
    [[nodiscard]] std::vector<failover::TunnelDescriptor>
    tunnels() const override;
    [[nodiscard]] std::optional<failover::TunnelHandle>
    activeTunnel() const override;

    void enableKillSwitch() override;
    void disableKillSwitch() override;
    [[nodiscard]] bool isKillSwitchEnabled() const override;

    [[nodiscard]] const std::vector<std::string>& events() const;
    [[nodiscard]] std::size_t liveTunnelCount() const;

private:
    struct Instance {
        failover::TunnelHandle handle{failover::InvalidTunnelHandle};
        std::string candidateId;
        failover::PathState state{failover::PathState::Preparing};
    };

    [[nodiscard]] const Instance* find(
        failover::TunnelHandle handle) const;
    [[nodiscard]] Instance* find(failover::TunnelHandle handle);

    bool killSwitchEnabled_{false};
    std::size_t maximumConcurrentTunnels_{2U};
    failover::TunnelHandle nextHandle_{1U};
    std::vector<Instance> instances_;
    std::unordered_map<std::string, failover::HealthSnapshot>
        scriptedHealth_;
    std::unordered_map<std::string, std::deque<std::string>>
        scriptedPrepareFailures_;
    std::unordered_map<std::string, std::deque<std::string>>
        scriptedStandbyPrepareFailures_;
    failover::StandbySupportStatus standbySupport_{
        .supported = true,
        .reason = failover::StandbyUnavailableReason::None,
    };
    std::optional<failover::TunnelPromotionResult>
        scriptedPromotionResult_;
    std::deque<std::string> scriptedDropStandbyFailures_;
    std::vector<std::string> events_;
};

} // namespace devour::agent
