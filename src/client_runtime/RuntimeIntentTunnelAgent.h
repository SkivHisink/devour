#pragma once

#include "failover/IMultiTunnelAgent.h"
#include "client_runtime/OperationLedger.h"

#include <functional>
#include <memory>
#include <string_view>

namespace devour::client_runtime {

// A4's native fence around the existing runtime agent. The owner supplies an
// immutable operation/ticket capture for each boundary; this class never creates
// Start authority. Revoked desired intent may admit explicit cleanup, but both
// a durable cleanup permit and current A3 ownership are required.
class RuntimeIntentTunnelAgent final : public failover::IMultiTunnelAgent {
public:
    using Completion = std::function<bool(RuntimeNativeOutcome outcome)>;
    using Check = std::function<bool()>;
    struct Permit {
        Completion completion;
        Check current;
        [[nodiscard]] explicit operator bool() const noexcept
        {
            return static_cast<bool>(completion) && static_cast<bool>(current);
        }
    };
    using Begin = std::function<Permit(
        std::string_view boundary, const failover::Candidate* candidate,
        bool cleanup)>;
    // Synchronously invoke at most once under the runtime owner's mutation
    // ticket, returning false if ownership was revoked before or during work.
    // Production supplies A3 ticket.run; the default is for isolated tests.
    using Run = std::function<bool(const std::function<void()>& mutation)>;

    explicit RuntimeIntentTunnelAgent(
        std::unique_ptr<failover::IMultiTunnelAgent> inner, Begin begin,
        Run run = {});

    [[nodiscard]] failover::TunnelAgentCapabilities capabilities() const override;
    [[nodiscard]] failover::CandidatePreference candidatePreference(
        const failover::Candidate& candidate) const override;
    [[nodiscard]] failover::TunnelPrepareResult prepare(
        const failover::Candidate& candidate) override;
    [[nodiscard]] failover::TunnelPrepareResult prepareForRecovery(
        const failover::Candidate& candidate) override;
    [[nodiscard]] failover::StandbySupportStatus standbySupport(
        const failover::Candidate& candidate) const override;
    [[nodiscard]] failover::ServiceStandbyDiscovery discoverServiceStandby() override;
    [[nodiscard]] failover::TunnelPrepareResult prepareStandby(
        const failover::Candidate& candidate) override;
    [[nodiscard]] failover::TunnelPromotionResult promoteStandby(
        failover::TunnelHandle expectedActiveHandle,
        failover::TunnelHandle reserveHandle) override;
    [[nodiscard]] bool activate(failover::TunnelHandle handle) override;
    // Decline the local shortcut: its contract forbids callbacks, while the
    // durable before/after boundary requires callbacks. activate() is fenced.
    [[nodiscard]] std::optional<bool> tryActivateLocally(
        failover::TunnelHandle handle) override;
    void drain(failover::TunnelHandle handle) override;
    void destroy(failover::TunnelHandle handle) override;
    [[nodiscard]] bool destroyForRecovery(failover::TunnelHandle handle) override;
    [[nodiscard]] bool dropStandby(failover::TunnelHandle handle) override;
    [[nodiscard]] failover::HealthSnapshot health(
        failover::TunnelHandle handle) override;
    void requestStandbyEgressProof(failover::TunnelHandle handle) override;
    [[nodiscard]] failover::PathState pathState(
        failover::TunnelHandle handle) const override;
    [[nodiscard]] std::vector<failover::TunnelDescriptor> tunnels() const override;
    [[nodiscard]] std::optional<failover::TunnelHandle> activeTunnel() const override;
    void enableKillSwitch() override;
    void disableKillSwitch() override;
    [[nodiscard]] bool isKillSwitchEnabled() const override;
    [[nodiscard]] bool adoptServiceOwnedCleanup(
        bool retainPrimary, bool protectedState) override;

private:
    [[nodiscard]] bool destroyGuarded(failover::TunnelHandle handle, bool recovery);
    [[nodiscard]] Permit begin(
        std::string_view boundary, const failover::Candidate* candidate,
        bool cleanup) const noexcept;
    [[nodiscard]] static bool complete(
        const Permit& permit, RuntimeNativeOutcome outcome) noexcept;
    [[nodiscard]] bool run(
        const Permit& permit, const std::function<void()>& mutation) const;
    [[nodiscard]] std::optional<failover::Candidate> candidateForHandle(
        failover::TunnelHandle handle) const noexcept;
    using Prepare = failover::TunnelPrepareResult (failover::IMultiTunnelAgent::*)(const failover::Candidate&);
    [[nodiscard]] failover::TunnelPrepareResult prepareGuarded(
        const failover::Candidate& candidate, std::string_view boundary, Prepare prepare);

    std::unique_ptr<failover::IMultiTunnelAgent> inner_;
    Begin begin_;
    Run run_;
};

} // namespace devour::client_runtime
