#pragma once

#include "agent/LocalAgentContract.h"
#include "client/ClientRuntime.h"
#include "failover/IMultiTunnelAgent.h"
#include "failover/IVpnAgent.h"

#include <optional>
#include <atomic>
#include <chrono>
#include <functional>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace devour::agent {

struct LocalAgentVpnProfileBinding {
    std::string profileId;
    std::string deviceId;
    std::uint64_t manifestVersion{0U};

    [[nodiscard]] bool operator==(
        const LocalAgentVpnProfileBinding&)
        const noexcept = default;
};

// Control that is independent of the serial tunnel view. Cancel must reach
// the same client that owns Connect's cancellation key.
class ILocalAgentSessionControl {
public:
    virtual ~ILocalAgentSessionControl() = default;
    virtual void cancelPendingConnect() noexcept = 0;
    // Called while the serial bridge is quiescent. Retire only a pending
    // Connect that is outside the newly published eligibility scope.
    virtual void retireExcludedPendingConnect(const std::unordered_set<std::string>&) {}
    virtual void retryRetiredConnectCleanup() {}
    // Only an explicit request may replace this baseline. Legacy controls
    // have no reconnect admission state to update.
    virtual void setReconnectAuthority(std::optional<protection::Generation>) noexcept {}
    [[nodiscard]] virtual bool advanceProfile(const LocalAgentVpnProfileBinding&) noexcept { return false; }
    // Local native-attempt lifetime: only an accepted Connect advances it.
    // Read-only adoption, including the same selection after presentation
    // cleanup, must preserve its original unavailable-health deadline.
    [[nodiscard]] virtual std::uint64_t acceptedConnectSequence() const noexcept { return 0U; }
    [[nodiscard]] virtual std::uint64_t activeConnectSequence(failover::TunnelHandle) const noexcept { return 0U; }
    [[nodiscard]] virtual bool activeSplitPolicyCurrent(failover::TunnelHandle) const { return false; }
    [[nodiscard]] virtual bool adoptServiceSession(const LocalAgentSessionResult&,
        const std::vector<failover::Candidate>& candidates) = 0;
    // Optional authenticated service lifetime, independent of the GUI's
    // reconnect authority. An absent prefix is not evidence of a new session.
    [[nodiscard]] virtual bool adoptServiceSession(const LocalAgentSessionResult& result,
        const std::vector<failover::Candidate>& candidates,
        std::optional<protection::Generation>)
    { return adoptServiceSession(result, candidates); }
    // A fresh authenticated owner-release receipt is stronger than a generic
    // status observation. Legacy bridges remain conservative by default.
    [[nodiscard]] virtual bool adoptExplicitOwnerRelease(const ProtectionSnapshot&)
    {
        return false;
    }
    // A confirmed cleanup-only receipt retires pending local handles while
    // retaining the service's owned protection for the replacement request.
    [[nodiscard]] virtual bool adoptProtectedDisconnect(const ProtectionSnapshot&) { return false; }
};

class LocalAgentVpnAgent final
    : public failover::IVpnAgent,
      public failover::IMultiTunnelAgent,
      public ILocalAgentSessionControl {
public:
    LocalAgentVpnAgent(
        LocalAgentVpnProfileBinding profile,
        ILocalAgentClient& client,
        client::IRequestIdGenerator& operationIds,
        std::function<std::chrono::steady_clock::time_point()> healthClock = {});

    void enableKillSwitch() override;
    void disableKillSwitch() override;
    [[nodiscard]] bool
    isKillSwitchEnabled() const override;

    [[nodiscard]] failover::AgentConnectResult connect(
        const failover::Candidate& candidate) override;
    void disconnect() override;
    [[nodiscard]] failover::HealthSnapshot health() override;
    [[nodiscard]] bool adoptServiceOwnedCleanup(bool retainPrimary, bool protectedState) override;
    // Adopt only an authenticated status for this exact profile and a known
    // candidate. This performs no native connect, disconnect or health call.
    [[nodiscard]] bool adoptServiceSession(const LocalAgentSessionResult&,
        const std::vector<failover::Candidate>& candidates) override;
    [[nodiscard]] bool adoptServiceSession(const LocalAgentSessionResult&,
        const std::vector<failover::Candidate>& candidates,
        std::optional<protection::Generation>) override;
    [[nodiscard]] bool adoptExplicitOwnerRelease(const ProtectionSnapshot&) override;
    [[nodiscard]] bool adoptProtectedDisconnect(const ProtectionSnapshot&) override;
    void cancelPendingConnect() noexcept override;
    void retireExcludedPendingConnect(const std::unordered_set<std::string>&) override;
    void retryRetiredConnectCleanup() override;
    void setReconnectAuthority(std::optional<protection::Generation> authority) noexcept override;
    [[nodiscard]] bool advanceProfile(const LocalAgentVpnProfileBinding&) noexcept override;
    [[nodiscard]] std::uint64_t acceptedConnectSequence() const noexcept override
    { return acceptedConnectSequence_.load(); }
    [[nodiscard]] std::uint64_t activeConnectSequence(failover::TunnelHandle handle) const noexcept override;
    [[nodiscard]] bool activeSplitPolicyMatches(failover::TunnelHandle handle, const SplitTunnelPolicy& policy) const noexcept;
    [[nodiscard]] bool lastAcceptedConnectUsedBoundPolicy() const noexcept
    { return lastAcceptedConnectUsedBoundPolicy_; }
    // Local snapshot only. Connect/Prepare transmit this value atomically;
    // changing it cannot mutate the policy of an already admitted operation.
    [[nodiscard]] bool setConnectionSplitTunnelPolicy(SplitTunnelPolicy policy);

    [[nodiscard]] failover::TunnelAgentCapabilities
    capabilities() const override;
    [[nodiscard]] failover::CandidatePreference candidatePreference(
        const failover::Candidate& candidate) const override;
    [[nodiscard]] failover::CandidatePreference candidatePreference(
        const failover::Candidate& candidate, bool applicationPolicyActive) const;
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
    [[nodiscard]] bool activate(
        failover::TunnelHandle handle) override;
    [[nodiscard]] std::optional<bool> tryActivateLocally(
        failover::TunnelHandle handle) override
    { return activate(handle); }
    void drain(failover::TunnelHandle handle) override;
    void destroy(failover::TunnelHandle handle) override;
    [[nodiscard]] bool destroyForRecovery(failover::TunnelHandle handle) override;
    [[nodiscard]] bool dropStandby(
        failover::TunnelHandle handle) override;
    [[nodiscard]] failover::HealthSnapshot health(
        failover::TunnelHandle handle) override;
    void requestStandbyEgressProof(failover::TunnelHandle handle) override;
    [[nodiscard]] failover::PathState pathState(
        failover::TunnelHandle handle) const override;
    [[nodiscard]] std::vector<failover::TunnelDescriptor>
    tunnels() const override;
    [[nodiscard]] std::optional<failover::TunnelHandle>
    activeTunnel() const override;

    [[nodiscard]] const LocalAgentSessionResult&
    lastSessionResult() const noexcept;

private:
    [[nodiscard]] std::string_view applicationProtocolError(std::string_view protocol) const noexcept;
    enum class Role {
        Active,
        Reserve,
        Retired,
    };

    struct Instance {
        failover::TunnelHandle handle{failover::InvalidTunnelHandle};
        Role role{Role::Reserve};
        std::string candidateId;
        std::string protocol;
        failover::PathState state{failover::PathState::Preparing};
        std::optional<LocalAgentTunnelIdentity> identity;
        std::optional<LocalAgentSessionSelection> selection;
        std::optional<SplitTunnelPolicy> appliedSplitPolicy;
        std::uint64_t connectSequence{0U};
    };

    struct PendingConnect {
        LocalAgentSessionSelection selection;
        std::string idempotencyKey;
        SplitTunnelPolicy splitPolicy;
        std::optional<protection::Generation> reconnectAuthority;
    };

    struct PendingStandbyPrepare {
        failover::TunnelHandle handle{failover::InvalidTunnelHandle};
        failover::Candidate candidate;
        LocalAgentSessionSelection selection;
        std::string idempotencyKey;
        SplitTunnelPolicy splitPolicy;
    };

    struct PendingRecoveryDisconnect {
        ProtectionMutation mutation;
        std::string idempotencyKey;
    };

    struct PendingStandbyDrop {
        failover::TunnelHandle handle{failover::InvalidTunnelHandle};
        LocalAgentTunnelIdentity reserve;
        std::string idempotencyKey;
    };

    struct PendingStandbyPromotion {
        failover::TunnelHandle activeHandle{failover::InvalidTunnelHandle};
        failover::TunnelHandle reserveHandle{failover::InvalidTunnelHandle};
        LocalAgentTunnelIdentity active;
        LocalAgentTunnelIdentity reserve;
        std::string idempotencyKey;
    };

    [[nodiscard]] std::string nextIdempotencyKey(
        const char* prefix);
    [[nodiscard]] LocalAgentSessionSelection selectionFor(
        const failover::Candidate& candidate) const;
    [[nodiscard]] bool resolvePendingConnect();
    [[nodiscard]] bool resolvePendingDisconnect();
    [[nodiscard]] bool matchesRecoverySelection(const LocalAgentSessionSelection&) const noexcept;
    void retryStaleRecoveryDisconnect(const ProtectionSnapshot& authority,
        const protection::Generation& requestAuthority);
    void resolveRecoveryDisconnect();
    [[nodiscard]] bool resolvePendingReleaseProtection();
    [[nodiscard]] bool resolvePendingStandbyPrepare(bool dropFailedPrepare = true);
    void preservePendingStandbyPrepareRole();
    [[nodiscard]] bool resolvePendingStandbyDrop();
    void settleDroppedPromotion(const LocalAgentTunnelIdentity& dropped, const LocalAgentStandbyStatus& status);
    [[nodiscard]] bool resolvePendingStandbyPromotion();
    [[nodiscard]] bool hasStandbyStopDebt() const noexcept;
    void disconnect(bool requireInactiveSession);
    void reconcileStoppedStandby();
    void applyObservedState(
        const LocalAgentSessionResult& result);
    void applyStandbyStatus(
        const LocalAgentStandbyStatus& status);
    [[nodiscard]] failover::AgentConnectResult
    connectResult(
        const LocalAgentSessionResult& result,
        const LocalAgentSessionSelection& expected, const SplitTunnelPolicy& sentPolicy);
    [[nodiscard]] LocalAgentStandbyCapabilities
    standbyCapabilities() const;
    [[nodiscard]] Instance* findInstance(failover::TunnelHandle handle);
    [[nodiscard]] const Instance* findInstance(
        failover::TunnelHandle handle) const;
    [[nodiscard]] failover::TunnelHandle assignHandle();
    [[nodiscard]] bool reconcileStandbyReadOnly();
    [[nodiscard]] failover::HealthSnapshot mapHealth(
        const LocalAgentHealthSnapshot& snapshot,
        const std::string* protocol) const;
    struct UnavailableHealthObservation {
        LocalAgentSessionSelection selection;
        std::chrono::steady_clock::time_point since;
        bool transportUnavailable{false};
        // Every read since then met the same running service without a reply.
        bool serviceBusy{true};
        // The service stayed unreachable for the whole grace.
        bool outageExpired{false};
    };
    [[nodiscard]] failover::HealthSnapshot unavailableHealth(
        const LocalAgentSessionSelection& selection,
        std::chrono::steady_clock::time_point sampleStarted,
        std::optional<UnavailableHealthObservation>& observation,
        bool transportUnavailable, bool unanswered);

    LocalAgentVpnProfileBinding profile_;
    ILocalAgentClient& client_;
    client::IRequestIdGenerator& operationIds_;
    std::function<std::chrono::steady_clock::time_point()> healthClock_;
    std::atomic<std::uint64_t> acceptedConnectSequence_{0U};
    bool lastAcceptedConnectUsedBoundPolicy_{false};
    std::optional<UnavailableHealthObservation> activeHealthUnavailable_;
    // The service process that last answered a health read.
    std::uint64_t answeringServiceProcess_{0U};
    std::optional<protection::Generation> observedServiceGeneration_;
    std::optional<UnavailableHealthObservation> reserveHealthUnavailable_;
    bool protectionEnabled_{false};
    bool stopCleanupPending_{false};
    bool retiredConnectCleanupPending_{false};
    std::optional<std::string> activeCandidateId_;
    // Protocol of each candidate this agent was asked to connect, so health
    // knows what readiness means for the active one.
    std::unordered_map<std::string, std::string> candidateProtocols_;
    SplitTunnelPolicy connectionSplitPolicy_;
    std::optional<LocalAgentCapabilities> applicationSplitCapabilities_;
    std::optional<protection::Generation> reconnectAuthority_;
    std::optional<PendingConnect> pendingConnect_;
    std::optional<std::string> pendingDisconnectKey_;
    std::optional<LocalAgentSessionSelection> recoveryCleanupSelection_;
    std::optional<PendingRecoveryDisconnect> pendingRecoveryDisconnect_;
    std::optional<std::string> pendingReleaseProtectionKey_;
    std::optional<PendingStandbyPrepare> pendingStandbyPrepare_;
    std::optional<PendingStandbyDrop> pendingStandbyDrop_;
    std::optional<PendingStandbyPromotion> pendingStandbyPromotion_;
    std::optional<Instance> active_;
    std::optional<Instance> reserve_;
    bool serviceStandbyDiscoveryPending_{false};
    std::vector<Instance> retired_;
    failover::TunnelHandle nextHandle_{1U};
    std::string lastStandbyError_;
    mutable std::optional<LocalAgentStandbyCapabilities>
        standbyCapabilitiesCache_;
    mutable std::chrono::steady_clock::time_point standbyCapabilitiesExpires_;
    mutable std::chrono::steady_clock::time_point standbyCapabilitiesRetryAt_;
    mutable unsigned standbyCapabilitiesRetryAttempt_{0U};
    mutable LocalAgentError standbyCapabilitiesError_{LocalAgentError::None};
    LocalAgentSessionResult lastResult_{
        .error = LocalAgentError::Unavailable};
};

} // namespace devour::agent
