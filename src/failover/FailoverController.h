#pragma once

#include "failover/Clock.h"
#include "failover/FailoverStateStore.h"
#include "failover/FailoverTypes.h"
#include "failover/IMultiTunnelAgent.h"
#include "failover/IVpnAgent.h"
#include "failover/PostOnlinePeerRxStall.h"

#include <cstdint>
#include <functional>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace devour::failover {

class FailoverController {
public:
    // Tunnel attempts one user action (connect/retry) may make before the
    // connection has been online: the first and two replacements, on other
    // entries where the plan has them. More than that held the user's
    // internet for minutes; the policy's switch budget governs only failover
    // once the connection has been online.
    static constexpr std::size_t InitialConnectAttemptLimit = 3U;

    FailoverController(
        std::vector<Candidate> candidates,
        FailoverPolicy policy,
        IMultiTunnelAgent& agent,
        const IClock& clock);
    FailoverController(
        std::vector<Candidate> candidates,
        FailoverPolicy policy,
        IMultiTunnelAgent& agent,
        const IClock& clock,
        FailoverStateContext stateContext,
        IFailoverStateStore& stateStore,
        const IFailoverSessionTimeSource& sessionTimeSource);

    // Consulted immediately before every tunnel attempt: the user's connect
    // and retry, automatic switches and network-change reconnects alike.
    // Returning false ends the request the way a terminal failure does - no
    // further attempt, protection released - until the next connect()/retry().
    using AttemptGate = std::function<bool()>;
    void setAttemptGate(AttemptGate gate);

    // A signed-policy restriction vetoes new prepares, activations and reserve
    // promotions while observing an existing healthy path. A failed path is
    // cleaned up and asks the agent to release Normal-mode protection; Strict
    // protection remains a native agent policy. Exceptions veto new attempts.
    using ProtectedAttemptVeto = std::function<bool()>;
    void setProtectedAttemptVeto(ProtectedAttemptVeto veto);

    // A source-authority transition may require an already installed guard to
    // survive a refused in-flight attempt. This never installs protection or
    // grants a retry/route; explicit disconnect still releases it. Defaults to
    // false so signed-policy and foreign-VPN refusals keep their old behavior.
    using RetainProtectionOnRefusal = std::function<bool()>;
    void setRetainProtectionOnRefusal(RetainProtectionOnRefusal predicate);

    // Asked again right after every blocking agent call of a request: true
    // abandons the request on the spot (tunnel torn down, protection
    // released) instead of continuing with activation, health or the next
    // candidate.
    using CancelProbe = std::function<bool()>;
    void setCancelProbe(CancelProbe probe);
    // The service owns teardown after an explicit desktop Stop. Abandon
    // obsolete work without issuing automatic cleanup or setting protection.
    void setServiceOwnerStopProbe(CancelProbe probe);

    // Called when the controller enters Selecting, Connecting, Switching or
    // Online, or starts Preparing a reserve, before the blocking work of that phase
    // starts, so a UI can show it (and offer cancel) while the work runs.
    using StateObserver = std::function<void()>;
    void setStateObserver(StateObserver observer);

    // An authenticated service observation may retire an established path
    // while its health read is running. Returning true means that observation
    // reconciled the path; do not turn the obsolete sample into a failover.
    using HealthDecisionInterceptor = std::function<bool(const HealthSnapshot&)>;
    void setHealthDecisionInterceptor(HealthDecisionInterceptor interceptor);

    // The service can invalidate the original Start while native work yields.
    // A handled decision may be owner Stop or a transient supersession.
    // Unwind without teardown/release against a possibly newer service session.
    using RecoveryDecisionInterceptor = std::function<bool()>;
    void setRecoveryDecisionInterceptor(RecoveryDecisionInterceptor interceptor);
    void retireAutomaticRecovery() noexcept
    {
        reconnectOnNetworkAvailable_ = false;
        nextAutomaticRecovery_.reset();
    }
    // A replacement signed profile can change candidate IDs while the user
    // still owns the same connection request.
    void inheritRecoveryHistory(const FailoverController& previous);
    void resumeAutomaticRecovery();
    void restoreLastGoodCandidate(std::string_view candidateId) noexcept;

    // A UI queues optional reserve maintenance after publishing primary
    // readiness. The queued work must retain its request/profile fences and
    // return these exact active-instance tokens before it may do agent work.
    // Without a scheduler, standalone callers maintain reserves after the
    // primary-ready notification returns.
    using StandbyWorkObserver = std::function<void(std::uint64_t, TunnelHandle, bool)>;
    void setStandbyWorkObserver(StandbyWorkObserver observer);
    void runDeferredStandbyWork(std::uint64_t generation, TunnelHandle handle,
        bool requireEgressProof = false);

    // Explicit connect/retry starts a new request and successful-switch window,
    // clearing candidate cooldowns. Background recovery starts bounded passes
    // only after backoff and retains successful-switch history. An established
    // request without a payload can probe one cooling entry per pass when no
    // ordinary candidate is available.
    void connect();
    void disconnect();
    // Replacement cleanup has no authority to release the current guard.
    // The resulting Disconnected state permits changing candidate constraints.
    void disconnectProtected();
    // Arm before an IPC mutation: a lost successful cleanup reply must not
    // allow the old controller's terminal-failure path to release its guard.
    void retainProtectionForReconnect() noexcept
    {
        if (!retainProtectionOnFailure_) retainedReconnectOriginGeneration_ = activeGeneration_;
        retainProtectionOnFailure_ = true;
    }
    [[nodiscard]] bool adoptProtectedDisconnect(bool protectedState);
    void retry();
    void waitForNetwork();
    // For a controller that replaces another while the agent still holds
    // protection (the old tunnel is gone, its block is not): shows that as
    // OfflineProtected instead of an unprotected Disconnected, so the next
    // disconnect() really releases it. Never reconnects on its own.
    void adoptRetainedProtection();
    // Called only after the authenticated backend has adopted SessionStatus.
    // Reads its owned instance without connecting, activating or releasing it.
    [[nodiscard]] bool adoptServiceOwnedSession();
    // An authenticated platform service already changed its active route.
    // Reconcile presentation without connecting, activating, or destroying it.
    [[nodiscard]] bool refreshServiceOwnedSession(std::string_view candidateId,
        bool recovering = false);
    [[nodiscard]] bool canDisconnect() const;
    [[nodiscard]] bool adoptServiceOwnedCleanup(bool retainPrimary, bool protectedState);
    void onNetworkChanged();
    void onNetworkChanged(std::string networkScopeId);
    void onNetworkUnavailable();
    void onHealthSample(const HealthSnapshot& snapshot);
    void pollHealth();

    // Installs a hard, session-local eligibility constraint. It can only be
    // changed while fully disconnected so a UI preference can never mutate an
    // active failover scope underneath the controller. Every id must name a
    // candidate in this signed plan; an empty/unknown constraint is rejected.
    [[nodiscard]] bool setEligibleCandidateIds(
        std::unordered_set<std::string> candidateIds);
    [[nodiscard]] bool clearEligibleCandidateIds();
    // Install a scope computed from the signed plan for the next selection.
    // The working tunnel can stay active even if it is outside this scope.
    // An empty set prevents selection; nullopt allows the whole signed plan.
    void setRecoveryCandidateConstraint(std::optional<std::unordered_set<std::string>> candidateIds);
    // Live updates keep a settled Online/Degraded tunnel eligible. They can
    // also adjust a pending offline recovery before its next selection.
    // No selection may be in flight. nullopt widens to the whole signed plan.
    // Later failover and recovery then honour the new scope at once.
    [[nodiscard]] bool setEligibleCandidateIdsKeepingActive(
        std::optional<std::unordered_set<std::string>> candidateIds);
    void refreshConnectedPlan(std::vector<Candidate>, const FailoverPolicy&, std::uint64_t manifestVersion,
        std::optional<std::unordered_set<std::string>> eligible,
        std::optional<std::unordered_set<std::string>> standbyEligible);
    [[nodiscard]] std::size_t eligibleCandidateCount() const noexcept;
    [[nodiscard]] bool setStandbyEligibleCandidateIds(
        std::unordered_set<std::string> candidateIds);
    [[nodiscard]] bool clearStandbyEligibleCandidateIds();
    [[nodiscard]] std::size_t
    standbyEligibleCandidateCount() const noexcept;

    [[nodiscard]] ConnectionState state() const noexcept;

    // Whether the user's traffic is actually contained right now. Derived from
    // the agent rather than from `state_`, because a flattened connection state
    // cannot distinguish "no traffic because we blocked it" from "no traffic
    // because nothing is installed".
    [[nodiscard]] ProtectionState protectionState() const;

    // Every tunnel instance the agent owns, including ones this controller did
    // not create. Reported as-is: the pool view must not be reconstructed from
    // controller bookkeeping, or a leaked instance would stay invisible.
    [[nodiscard]] std::vector<TunnelDescriptor> paths() const;

    [[nodiscard]] const Candidate* activeCandidate() const noexcept;
    // A refreshed signed manifest can keep the live session's original lease
    // when the exact active route is still published. Reordering and adding
    // optional candidates alone do not retire the working path.
    [[nodiscard]] bool activeCandidateStillPublished(
        const std::vector<Candidate>& replacement) const noexcept;
    [[nodiscard]] const Candidate* lastGoodCandidate() const noexcept;
    // Progress of the current request, for the UI: the candidate the latest
    // attempt is for, the one that failed before it (none once online), and
    // which attempt of how many this is.
    [[nodiscard]] const Candidate* attemptCandidate() const noexcept;
    [[nodiscard]] const Candidate* failedCandidate() const noexcept;
    [[nodiscard]] std::size_t requestAttempts() const noexcept;
    [[nodiscard]] std::size_t requestAttemptLimit() const noexcept;
    // The most recent health sample pollHealth() took, for diagnostics (the
    // UI's check-site hint); empty before the first one.
    [[nodiscard]] const HealthSnapshot& lastHealthSample() const noexcept;
    [[nodiscard]] StandbyState standbyState() const noexcept;
    [[nodiscard]] std::optional<std::uint32_t> standbyProofAgeMilliseconds() const noexcept;
    [[nodiscard]] agent::EgressProofKind standbyProofKind() const noexcept
    { return standbyCleanupDebt_ ? agent::EgressProofKind::None : standbyProofKind_; }
    [[nodiscard]] bool standbyEgressVerified() const noexcept;
    [[nodiscard]] std::uint32_t standbyLastProofError() const noexcept { return standbyLastProofError_; }
    [[nodiscard]] bool confirmedEgressRecoveryPending() const noexcept
    { return egressFailureConfirmed_ || promotedProofDeadline_.has_value(); }
    void onForeignVpnDetected();
    void clearForeignFullTunnelError();
    [[nodiscard]] bool egressOptimizationInProgress() const noexcept
    { return egressOptimizationInProgress_; }
    [[nodiscard]] StandbyUnavailableReason
    standbyUnavailableReason() const noexcept;
    [[nodiscard]] const std::string& standbyErrorCode() const noexcept;
    [[nodiscard]] const Candidate* standbyCandidate() const noexcept;
    [[nodiscard]] std::optional<TunnelHandle>
    standbyTunnelHandle() const noexcept;
    [[nodiscard]] std::optional<TunnelHandle> activeTunnelHandle() const noexcept { return activeTunnelHandle_; }
    [[nodiscard]] std::uint64_t activeGeneration() const noexcept;
    [[nodiscard]] std::size_t consecutiveFailures() const noexcept;
    [[nodiscard]] std::size_t automaticSwitchesInWindow() const noexcept;
    [[nodiscard]] bool persistenceHealthy() const noexcept;
    [[nodiscard]] bool automaticRecoveryPending() const noexcept;
    [[nodiscard]] std::optional<std::chrono::milliseconds> automaticRecoveryRemaining() const noexcept;
    [[nodiscard]] bool recoveringEstablishedConnection() const;
    [[nodiscard]] const std::string& lastErrorCode() const noexcept;

    // What started the last automatic switch, and how many have started
    // in this run, so the UI can log each switch once with its trigger.
    enum class SwitchReason : std::uint8_t {
        None,
        PeerRxStall,
        HardFailure,
        NativeUnauthenticated,
        ConsecutiveFailures,
        PromotedPathTimeout,
        ConfirmedProbeFailure,
        CorroboratedPeerSilence,
        PreferredPrimaryRecovered,
    };
    [[nodiscard]] SwitchReason lastSwitchReason() const noexcept { return lastSwitchReason_; }
    [[nodiscard]] std::uint64_t switchSequence() const noexcept { return switchSequence_; }
    struct SwitchHealthInputs {
        std::uint8_t handshakeAgeBucket{0U};
        // 0 unknown, 1 unchanged, 2 growing, 3 changed epoch/counter reset.
        std::uint8_t peerRxDelta{0U};
        // 0 unknown, 1 fresh success, 2 unconfirmed failure,
        // 3 confirmed failure, 4 successful but not fresh.
        std::uint8_t probeState{0U};
        bool peerStatisticsAvailable{false};
        bool engineHealthy{false};
        bool nativeAuthenticated{false};
        bool hardFailure{false};
        std::uint8_t decision{0U};
    };
    [[nodiscard]] const SwitchHealthInputs& lastSwitchHealthInputs() const noexcept
    { return lastSwitchHealthInputs_; }

private:
    bool retainProtectionOnFailure_{false};
    std::uint64_t retainedReconnectOriginGeneration_{0U};
    SwitchReason pendingSwitchReason_{SwitchReason::None};
    SwitchReason lastSwitchReason_{SwitchReason::None};
    std::uint64_t switchSequence_{0U};
    SwitchHealthInputs currentSwitchHealthInputs_{};
    SwitchHealthInputs lastSwitchHealthInputs_{};
    enum class SwitchDecision : std::uint8_t {
        Promote = 1U, ColdSwitch, ThresholdHold, DwellHold, BudgetBlocked,
        VetoBlocked, ProbePending, RetainLive, StatisticsUnknown, ReserveUnavailable,
        EgressProofHold, PromotionCommitted, PromotionFailed, ColdCandidate,
        PromoteWithNativeEvidence, PromotedEgressVerified, PromotedEgressFailed, RepeatedEgressFailure,
    };
    void recordSwitchDecision(SwitchDecision decision, bool startsSwitch = false,
        std::optional<std::size_t> target = std::nullopt,
        std::chrono::milliseconds duration = {}) noexcept;
    std::optional<MonotonicTimePoint> egressFailureSince_;
    std::optional<MonotonicTimePoint> softFailureSince_;
    std::optional<TunnelHandle> egressRefreshRequestedFor_;
    bool egressFailureConfirmed_{false};
    struct EgressFailureEpisode {
        std::string entryCode;
        MonotonicTimePoint observedAt;
        std::uint32_t proofError;
        bool dnsHealthy;
        std::optional<MonotonicTimePoint> holdUntil;
    };
    std::optional<EgressFailureEpisode> repeatedEgressFailure_;
    std::optional<MonotonicTimePoint> promotedProofDeadline_;
    struct SwitchDecisionLog {
        SwitchDecision decision;
        SwitchReason reason;
        std::optional<std::size_t> from;
        std::optional<std::size_t> to;
        std::uint64_t generation;
        MonotonicTimePoint at;
    };
    std::optional<SwitchDecisionLog> lastSwitchDecisionLog_;
    struct ActiveHealthEvaluation {
        bool online{false};
        bool statisticsUnknown{false};
        bool confirmedEgressOutage{false};
        bool ownershipLost{false};
        bool peerTrafficProgress{false};
    };
    [[nodiscard]] ActiveHealthEvaluation evaluateActiveHealth(
        const HealthSnapshot& snapshot, MonotonicTimePoint now);
    struct ActivePeerObservation {
        std::uint64_t generation{0U};
        TunnelHandle handle{InvalidTunnelHandle};
        traffic::TrafficCounterIdentity identity{};
        std::uint64_t rxBytes{0U};
        std::uint64_t txBytes{0U};
        MonotonicTimePoint sampledAt{};
        std::optional<MonotonicTimePoint> rxProgressAt;
    };
    std::optional<ActivePeerObservation> activePeerObservation_;
    bool activeGenerationEstablished_{false};
    // Successful promotion includes strict reserve authentication. Native
    // identity/ownership, rather than public probe success, retains that path.
    bool promotedPeerAuthenticated_{false};

    struct CandidateRuntime {
        Candidate candidate;
        std::optional<MonotonicTimePoint> cooldownUntil;
        std::optional<MonotonicTimePoint> standbyCooldownUntil;
        std::optional<MonotonicTimePoint> lastOfflineProbeAt;
        bool retired{false};
    };

    // Bring up `candidate` and make it the traffic destination. Wraps the
    // prepare/activate pair so callers keep a single "connect" step.
    [[nodiscard]] AgentConnectResult establishTunnel(
        const Candidate& candidate, bool recovering);

    enum class AutomaticStopReason : std::uint8_t {
        None, ColdSwitch, BudgetExhausted, PolicyVeto, ForeignVpn,
        NetworkUnavailable, NetworkChanged, CandidateExhaustion, Replacement, Cancelled,
    };
    void recordAutomaticStop(AutomaticStopReason reason) const noexcept;
    void disconnectProtected(AutomaticStopReason reason);
    void tearDownActiveTunnel(AutomaticStopReason reason = AutomaticStopReason::None,
        bool recovering = false);
    [[nodiscard]] bool tearDownStandbyTunnel();

    [[nodiscard]] HealthSnapshot activeTunnelHealth();
    [[nodiscard]] bool canPrepareReplacementBeforeBreak(
        const Candidate& candidate) const;

    enum class AttemptOutcome {
        Connected,
        // Nothing (more) to try; the caller decides how to settle.
        Exhausted,
        // The attempt gate or the per-request budget ended the request; the
        // terminal failure has already been carried out.
        Stopped,
    };

    // Starts the user's request (connect/retry) or resumes it after a network
    // change. Only a user request resets the attempt budget.
    void beginRequest(bool userRequested);
    void settleSupersededRecovery();
    void resetAttemptPass();
    [[nodiscard]] bool protectedAttemptVetoed() const noexcept;
    void finishProtectedAttemptVeto(bool observeRetainedActive = false);
    [[nodiscard]] bool retainProtectionOnRefusal() const noexcept;
    [[nodiscard]] bool cancelRequested() const;
    [[nodiscard]] bool serviceOwnerStopRequested() const;
    void enterBusyState(ConnectionState state);
    [[nodiscard]] bool attemptPermitted();
    [[nodiscard]] std::size_t attemptBudget() const noexcept;
    [[nodiscard]] AttemptOutcome attemptAvailableCandidate(
        bool settleIfExhausted, bool probeCoolingEntry = false);
    [[nodiscard]] std::optional<std::size_t> selectCoolingRecoveryCandidate() const;
    [[nodiscard]] std::vector<std::optional<CandidatePreference>>
    eligibleCandidatePreferences() const;
    [[nodiscard]] std::optional<std::size_t> selectCandidate(
        const std::vector<bool>& attempted) const;
    [[nodiscard]] bool markCandidateCoolingDown(
        std::size_t candidateIndex);
    void coolDownFailedEntry(std::size_t candidateIndex);
    [[nodiscard]] bool failedEntryCoolingDown(std::size_t candidateIndex, MonotonicTimePoint now) const;
    void rememberFailedEntry(std::string_view entryCode, std::string_view faultDomain, MonotonicTimePoint until);
    void forgetLastGoodIf(std::size_t candidateIndex) noexcept;
    [[nodiscard]] bool clearCandidateCooldowns();
    void pruneSwitchBudget();
    void rememberAutomaticSwitch(MonotonicTimePoint now);
    [[nodiscard]] bool retainHealthyCurrentPathAfterFailedReplacement(
        std::size_t candidateIndex);
    void enterOfflineProtected();
    void finishTerminalFailure(AutomaticStopReason reason = AutomaticStopReason::CandidateExhaustion);
    void finishForeignVpnConflict(std::string errorCode);
    void handlePersistenceFailure();
    void scheduleAutomaticRecovery();
    void resetNetworkScopedRuntime();
    void clearActiveSampleRuntime() noexcept;
    void markActiveGenerationStarted() noexcept;
    void clearStandbyRuntime(
        StandbyState state,
        StandbyUnavailableReason reason,
        std::string errorCode = {});
    void sustainStandbyPool(bool requireEgressProof = false);
    void requestStandbyMaintenance(bool requireEgressProof = false);
    void publishPrimaryReadyAndMaintainStandby();
    [[nodiscard]] std::optional<std::size_t>
    selectStandbyCandidate(bool forPreemption = false);
    [[nodiscard]] bool observeStandbyHealth(bool requireEgressProof = false);
    [[nodiscard]] bool reconciledStandbyCandidateEligible();
    [[nodiscard]] bool standbyHealthReady(
        const HealthSnapshot& snapshot) const noexcept;
    void markStandbyCoolingDown(std::size_t candidateIndex);
    [[nodiscard]] bool maybePromoteReadyStandby(
        StandbyUnavailableReason triggerReason, bool knownDeadPeer = false,
        bool requireEgressProof = false, bool allowNativeFallback = false);
    [[nodiscard]] bool readyStandbyAvailable() const noexcept;
    [[nodiscard]] PeerRxStallEvidence observePostOnlinePeerRx(
        const HealthSnapshot& snapshot,
        MonotonicTimePoint now);
    [[nodiscard]] bool restorePersistentState();
    [[nodiscard]] bool restoreHints();
    [[nodiscard]] bool persistState();
    [[nodiscard]] bool persistHints();
    [[nodiscard]] std::optional<FailoverSessionTimePoint>
    currentSessionTime() const noexcept;
    [[nodiscard]] std::optional<std::size_t> candidateIndexById(
        std::string_view candidateId) const noexcept;

    std::vector<CandidateRuntime> candidates_;
    struct FailedEntry {
        std::string entryCode;
        std::string faultDomain;
        MonotonicTimePoint until;
    };
    std::vector<FailedEntry> failedEntries_;
    FailoverPolicy policy_;
    IMultiTunnelAgent& agent_;
    const IClock& clock_;

    // Handle of the tunnel currently carrying traffic. Single-valued for now:
    // warm standby arrives with the path-pool slice.
    std::optional<TunnelHandle> activeTunnelHandle_;
    std::optional<TunnelHandle> standbyTunnelHandle_;

    ConnectionState state_{ConnectionState::Disconnected};
    std::optional<std::size_t> activeCandidateIndex_;
    std::optional<std::size_t> standbyCandidateIndex_;
    MonotonicTimePoint activeSince_{};
    std::uint64_t activeGeneration_{0U};
    std::size_t consecutiveFailures_{0};
    std::vector<MonotonicTimePoint> automaticSwitches_;
    // Error-only replies from older agents can authorize a rate-limited
    // optimization when the reserve independently proves its egress.
    std::optional<MonotonicTimePoint> nextEgressPromotionAllowedAt_;
    bool egressOptimizationInProgress_{false};
    std::optional<std::size_t> lastGoodCandidateIndex_;

    std::optional<FailoverStateContext> stateContext_;
    IFailoverStateStore* stateStore_{nullptr};
    const IFailoverSessionTimeSource*
        sessionTimeSource_{nullptr};
    std::uint64_t stateRevision_{0U};
    std::optional<FailoverSessionTimePoint>
        lastObservedSessionTime_;
    bool persistenceHealthy_{true};
    bool networkAvailable_{true};
    bool reconnectOnNetworkAvailable_{false};
    std::optional<MonotonicTimePoint> nextAutomaticRecovery_;
    std::optional<MonotonicTimePoint> recoveryWorkStartedAt_;
    std::chrono::seconds automaticRecoveryDelay_{3};
    std::string lastErrorCode_;
    std::optional<std::unordered_set<std::string>>
        eligibleCandidateIds_;
    std::optional<std::unordered_set<std::string>>
        standbyEligibleCandidateIds_;
    StandbyState standbyState_{StandbyState::Unsupported};
    StandbyUnavailableReason standbyUnavailableReason_{
        StandbyUnavailableReason::AgentUnsupported};
    std::string standbyErrorCode_;
    std::optional<MonotonicTimePoint> standbyPrepareStartedAt_;
    std::optional<MonotonicTimePoint> standbyProofObservedAt_;
    agent::EgressProofKind standbyProofKind_{agent::EgressProofKind::None};
    bool standbyEgressVerified_{false};
    std::uint32_t standbyLastProofError_{0U};
    bool standbyNativeFallbackReady_{false};
    std::optional<MonotonicTimePoint> nextStandbyPrepareAllowedAt_;
    bool standbyCleanupDebt_{false};
    AttemptGate attemptGate_;
    ProtectedAttemptVeto protectedAttemptVeto_;
    RetainProtectionOnRefusal retainProtectionOnRefusal_;
    CancelProbe cancelProbe_;
    CancelProbe serviceOwnerStopProbe_;
    StateObserver stateObserver_;
    HealthDecisionInterceptor healthDecisionInterceptor_;
    RecoveryDecisionInterceptor recoveryDecisionInterceptor_;
    StandbyWorkObserver standbyWorkObserver_;
    // Tunnel attempts since the last user request or the last healthy
    // sample. Deliberately not network scoped: our own adapter appearing and
    // disappearing must not turn one press of Start into an endless loop.
    std::size_t requestAttempts_{0U};
    // Whether the current request has been online. Until then the initial
    // attempt limit applies and each attempt prefers an entry not yet tried.
    bool requestReachedOnline_{false};
    std::optional<std::size_t> attemptCandidateIndex_;
    std::optional<std::size_t> failedCandidateIndex_;
    HealthSnapshot lastHealthSample_{};
    PostOnlinePeerRxStall peerRxStall_;
    std::unordered_set<std::string> requestEntries_;
    std::unordered_set<std::string> requestProtocols_;
    std::optional<std::string> lastOnlineCandidateId_;
};

} // namespace devour::failover
