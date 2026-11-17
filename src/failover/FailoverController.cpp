#include "failover/FailoverController.h"

#include "agent/ProtocolDescriptor.h"
#include "diagnostics/DiagnosticLog.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_set>
#include <utility>
#if defined(__ANDROID__)
#include <android/log.h>
#define DEVOUR_FAILOVER_TRACE(level, ...) __android_log_print(ANDROID_LOG_##level, "DevourVpn", __VA_ARGS__)
#else
#include <cstdio>
// Desktop: the same fixed connect/refusal lines on stderr (CLI output,
// Linux journal); never profile, endpoint or credential values.
#define DEVOUR_FAILOVER_TRACE(level, ...) \
    (std::fprintf(stderr, __VA_ARGS__), std::fputc('\n', stderr))
#endif

namespace devour::failover {

namespace {

constexpr auto StandbyPrepareTimeout = std::chrono::seconds(30);
constexpr auto StandbyPrepareBackoff = std::chrono::seconds(30);
constexpr auto EgressPromotionInterval = std::chrono::seconds(60);
constexpr char ProtectedAttemptVetoError[] = "protected_attempt_vetoed";
constexpr char ProtectedReplacementVetoError[] = "protected_replacement_vetoed";

[[nodiscard]] bool foreignVpnFailure(const std::string_view code) noexcept
{
    return code == "foreign_vpn_full_tunnel" ||
        code == "foreign_vpn_transport_unsupported" ||
        code == "foreign_vpn_transport_untrusted" ||
        code == "foreign_vpn_inventory_unavailable";
}

// These are shared machine/session failures, never evidence that an entry or
// protocol is unhealthy. Trying more candidates cannot repair them.
[[nodiscard]] bool machineFailure(const std::string_view code) noexcept
{
    return code == "machine_busy" || code == "cleanup_required" ||
        code == "clock_untrusted" || code == "recovery_required" ||
        code == "recovery_failure" || code == "cleanup_failure" ||
        code == "journal_failure" || code == "profile_expired" ||
        code == "profile_not_yet_valid" || code == "profile_unavailable" ||
        code == "profile_not_applied" || code == "selection_mismatch" ||
        code == "protocol_version_mismatch" || code == "stop_cleanup_pending" ||
        code == "unavailable" || code == "authentication_required" ||
        code.starts_with("protection_") || foreignVpnFailure(code) ||
        code == "mobile_consent_required" || code == "mobile_consent_pending" ||
        code == "mobile_consent_denied" || code == "mobile_consent_revoked" ||
        code == "mobile_platform_unavailable" ||
        code == "mobile_platform_generation_stale" || code == "mobile_platform_inconsistent" ||
        code == "mobile_deadline_enforcement_unavailable" ||
        code == "mobile_profile_validity_rejected" ||
        code == "mobile_tunnel_busy" || code == "mobile_already_starting" ||
        code == "mobile_activation_profile_unavailable" ||
        code == "mobile_activation_recovery_rejected" ||
        code == "mobile_activation_credential_unavailable" ||
        code == "mobile_activation_credential_mismatch" ||
        code == "mobile_activation_profile_expired" ||
        code == "mobile_activation_profile_not_yet_valid" ||
        code == "mobile_activation_clock_untrusted";
}

[[nodiscard]] const char* logToken(const std::string& value) noexcept
{
    const bool safe = !value.empty() && value.size() <= 96U &&
        std::ranges::all_of(value, [](const char character) {
            return (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9') || character == '_' || character == '-';
        });
    return safe ? value.c_str() : "unclassified";
}

[[nodiscard]] bool connectivityFailure(const std::string_view code) noexcept
{
    return code == "unreachable" || code == "network_unavailable" ||
        code == "connect_deadline_exceeded" || code == "handshake_timeout" ||
        code == "no_handshake" || code == "connection_timeout" ||
        code == "endpoint_resolution_failure" || code == "peer_rx_stalled" ||
        code == "mobile_connect_deadline_exceeded" ||
        code == "mobile_activation_endpoint_preparation_unavailable" ||
        code == "egress_probe_failed";
}

void validatePolicy(const FailoverPolicy& policy)
{
    if (policy.failureThreshold == 0) {
        throw std::invalid_argument("failureThreshold must be greater than zero");
    }
    if (policy.maxAutomaticSwitches == 0) {
        throw std::invalid_argument("maxAutomaticSwitches must be greater than zero");
    }
    if (policy.connectGrace < std::chrono::seconds::zero()
        || policy.candidateCooldown < std::chrono::seconds::zero()
        || policy.minimumDwell < std::chrono::seconds::zero()
        || policy.switchWindow <= std::chrono::minutes::zero()) {
        throw std::invalid_argument("failover durations must be non-negative");
    }
}

[[nodiscard]] bool sameStandbyProtocol(
    const std::string& first, const std::string& second) noexcept
{
    const auto descriptor = [](const std::string& protocol) {
        return agent::findProtocolDescriptor(
            protocol == "wireguard" || protocol == "WireGuard"
                ? std::string_view{"wg_adaptive"} : std::string_view{protocol});
    };
    const auto* firstDescriptor = descriptor(first);
    const auto* secondDescriptor = descriptor(second);
    return first == second ||
        (firstDescriptor != nullptr && secondDescriptor != nullptr &&
            firstDescriptor->engine == secondDescriptor->engine);
}

} // namespace

const char* connectionStateName(const ConnectionState state) noexcept
{
    switch (state) {
    case ConnectionState::Disconnected:
        return "Disconnected";
    case ConnectionState::Selecting:
        return "Selecting";
    case ConnectionState::Connecting:
        return "Connecting";
    case ConnectionState::Online:
        return "Online";
    case ConnectionState::Degraded:
        return "Degraded";
    case ConnectionState::Switching:
        return "Switching";
    case ConnectionState::CoolingDown:
        return "CoolingDown";
    case ConnectionState::OfflineProtected:
        return "OfflineProtected";
    }

    return "Unknown";
}

const char* protectionStateName(const ProtectionState state) noexcept
{
    switch (state) {
    case ProtectionState::Unprotected:
        return "Unprotected";
    case ProtectionState::Protected:
        return "Protected";
    case ProtectionState::DegradedProtected:
        return "DegradedProtected";
    case ProtectionState::InvariantUnknown:
        return "InvariantUnknown";
    }

    return "Unknown";
}

const char* pathStateName(const PathState state) noexcept
{
    switch (state) {
    case PathState::Preparing:
        return "Preparing";
    case PathState::Ready:
        return "Ready";
    case PathState::Active:
        return "Active";
    case PathState::Draining:
        return "Draining";
    case PathState::Failed:
        return "Failed";
    case PathState::Stopped:
        return "Stopped";
    }

    return "Unknown";
}

FailoverController::FailoverController(
    std::vector<Candidate> candidates,
    FailoverPolicy policy,
    IMultiTunnelAgent& agent,
    const IClock& clock)
    : policy_(policy)
    , agent_(agent)
    , clock_(clock)
{
    validatePolicy(policy_);

    std::unordered_set<std::string> candidateIds;
    candidates_.reserve(candidates.size());

    for (Candidate& candidate : candidates) {
        if (candidate.id.empty() || candidate.entryCode.empty() || candidate.protocol.empty()) {
            throw std::invalid_argument("candidate identity fields must not be empty");
        }
        if (!candidateIds.insert(candidate.id).second) {
            throw std::invalid_argument("candidate IDs must be unique");
        }

        candidates_.push_back({
            .candidate = std::move(candidate),
            .cooldownUntil = std::nullopt,
        });
    }

    std::stable_sort(
        candidates_.begin(),
        candidates_.end(),
        [](const CandidateRuntime& left, const CandidateRuntime& right) {
            // The signed issuer publishes ordinal - 1: zero is first.
            return left.candidate.priority < right.candidate.priority;
        });
}

FailoverController::FailoverController(
    std::vector<Candidate> candidates,
    FailoverPolicy policy,
    IMultiTunnelAgent& agent,
    const IClock& clock,
    FailoverStateContext stateContext,
    IFailoverStateStore& stateStore,
    const IFailoverSessionTimeSource& sessionTimeSource)
    : FailoverController(
          std::move(candidates),
          policy,
          agent,
          clock)
{
    if (!isValidFailoverStateContext(stateContext) ||
        candidates_.size() > MaximumPersistedCandidates ||
        policy_.maxAutomaticSwitches >
            MaximumPersistedSwitches ||
        policy_.candidateCooldown >
            std::chrono::seconds(
                MaximumPersistedDurationSeconds) ||
        policy_.switchWindow >
            std::chrono::duration_cast<std::chrono::minutes>(
                std::chrono::seconds(
                    MaximumPersistedDurationSeconds))) {
        throw std::invalid_argument(
            "invalid persistent failover-state context");
    }

    stateContext_ = std::move(stateContext);
    stateStore_ = &stateStore;
    sessionTimeSource_ = &sessionTimeSource;
    try {
        if (!restorePersistentState()) handlePersistenceFailure();
    } catch (...) {
        handlePersistenceFailure();
    }
}

void FailoverController::setAttemptGate(AttemptGate gate)
{
    attemptGate_ = std::move(gate);
}

void FailoverController::setProtectedAttemptVeto(ProtectedAttemptVeto veto)
{
    protectedAttemptVeto_ = std::move(veto);
}
void FailoverController::setRetainProtectionOnRefusal(RetainProtectionOnRefusal predicate)
{
    retainProtectionOnRefusal_=std::move(predicate);
}
bool FailoverController::retainProtectionOnRefusal() const noexcept
{
    try {return retainProtectionOnRefusal_ && retainProtectionOnRefusal_();}
    catch (...) {return true;}
}

bool FailoverController::protectedAttemptVetoed() const noexcept
{
    try {
        return protectedAttemptVeto_ && protectedAttemptVeto_();
    } catch (...) {
        return true;
    }
}

void FailoverController::setCancelProbe(CancelProbe probe)
{
    cancelProbe_ = std::move(probe);
}

void FailoverController::setStateObserver(StateObserver observer)
{
    stateObserver_ = std::move(observer);
}

void FailoverController::setHealthDecisionInterceptor(HealthDecisionInterceptor interceptor)
{
    healthDecisionInterceptor_ = std::move(interceptor);
}

void FailoverController::setRecoveryDecisionInterceptor(RecoveryDecisionInterceptor interceptor)
{
    recoveryDecisionInterceptor_ = std::move(interceptor);
}

void FailoverController::setStandbyWorkObserver(StandbyWorkObserver observer)
{
    standbyWorkObserver_ = std::move(observer);
}

void FailoverController::runDeferredStandbyWork(const std::uint64_t generation,
    const TunnelHandle handle, const bool requireEgressProof)
{
    if (generation != activeGeneration_ || activeTunnelHandle_ != handle ||
        (state_ != ConnectionState::Online && state_ != ConnectionState::Degraded) ||
        cancelRequested() || agent_.activeTunnel() != handle) return;
    sustainStandbyPool(requireEgressProof);
}

void FailoverController::requestStandbyMaintenance(const bool requireEgressProof)
{
    if (!activeTunnelHandle_ || !activeCandidateIndex_ || cancelRequested()) return;
    if (standbyWorkObserver_) {
        standbyWorkObserver_(activeGeneration_, *activeTunnelHandle_, requireEgressProof);
    } else {
        sustainStandbyPool(requireEgressProof);
    }
}

void FailoverController::publishPrimaryReadyAndMaintainStandby()
{
    const bool becameOnline = state_ != ConnectionState::Online;
    state_ = ConnectionState::Online;
    const auto generation = activeGeneration_;
    const auto handle = activeTunnelHandle_;
    if (becameOnline && stateObserver_) stateObserver_();
    // A direct notification can stop or replace the request. Publish first,
    // then verify that optional work still belongs to the same live entry.
    if (generation != activeGeneration_ || handle != activeTunnelHandle_ ||
        state_ != ConnectionState::Online) return;
    if (cancelRequested()) {
        finishTerminalFailure();
        return;
    }
    requestStandbyMaintenance();
}

bool FailoverController::cancelRequested() const
{
    return cancelProbe_ && cancelProbe_();
}

void FailoverController::enterBusyState(const ConnectionState state)
{
    state_ = state;
    if (stateObserver_) {
        stateObserver_();
    }
}

void FailoverController::connect()
{
    if (state_ != ConnectionState::Disconnected
        && state_ != ConnectionState::OfflineProtected) {
        DEVOUR_FAILOVER_TRACE(WARN, "code=464 event=connect_refused reason_code=1 reason=state_not_startable state=%u",
            static_cast<unsigned>(state_));
        return;
    }

    beginRequest(true);
}

void FailoverController::beginRequest(const bool userRequested)
{
    if (!userRequested && recoveryDecisionInterceptor_ && recoveryDecisionInterceptor_()) return;
    if (protectedAttemptVetoed()) {
        finishProtectedAttemptVeto();
        return;
    }
    reconnectOnNetworkAvailable_ = true;
    if (userRequested) {
        const bool hadSwitches = !automaticSwitches_.empty();
        automaticSwitches_.clear();
        nextEgressPromotionAllowedAt_.reset();
        lastOnlineCandidateId_.reset();
        if (hadSwitches) (void)persistState();
        nextAutomaticRecovery_.reset();
        automaticRecoveryDelay_ = std::chrono::seconds(3);
        lastErrorCode_.clear();
        requestAttempts_ = 0U;
        requestReachedOnline_ = false;
        requestEntries_.clear();
        requestProtocols_.clear();
        attemptCandidateIndex_.reset();
        failedCandidateIndex_.reset();
    }
    // A vetoed request must not leave the user behind the block: ask before
    // protection is requested, and release whatever an earlier attempt of
    // this request still holds.
    if (attemptGate_ && !attemptGate_()) {
        DEVOUR_FAILOVER_TRACE(WARN, "code=463 event=connect_refused reason_code=1 reason=attempt_gate_refused");
        finishTerminalFailure();
        return;
    }
    // Busy from here on: shown before the first blocking call.
    enterBusyState(ConnectionState::Selecting);
    if (protectedAttemptVetoed()) {
        finishProtectedAttemptVeto();
        return;
    }
    if (!agent_.isKillSwitchEnabled()) {
        agent_.enableKillSwitch();
    }

    if (!networkAvailable_ || cancelRequested()) {
        DEVOUR_FAILOVER_TRACE(WARN, "code=463 event=connect_refused reason_code=%u reason=%s",
            !networkAvailable_ ? 2U : 3U, !networkAvailable_ ? "network_unavailable" : "cancelled");
        finishTerminalFailure();
        return;
    }

    // The user pressing Start or Retry is the signal that the cause of the
    // earlier failures (another VPN, a dead network) may be gone: try the
    // plan again instead of refusing at once. Automatic reconnects keep the
    // cooldowns.
    if (userRequested && !clearCandidateCooldowns()) {
        handlePersistenceFailure();
        return;
    }

    consecutiveFailures_ = 0;
    (void)attemptAvailableCandidate(true);
}

bool FailoverController::clearCandidateCooldowns()
{
    bool cleared = false;
    for (CandidateRuntime& runtime : candidates_) {
        if (runtime.cooldownUntil.has_value()) {
            runtime.cooldownUntil.reset();
            runtime.connectivityRecoveryProbeEligible = false;
            cleared = true;
        }
        if (runtime.standbyCooldownUntil.has_value()) {
            runtime.standbyCooldownUntil.reset();
            cleared = true;
        }
    }
    return !cleared || persistState();
}

void FailoverController::disconnect()
{
    retainProtectionOnFailure_ = false;
    reconnectOnNetworkAvailable_ = false;
    nextAutomaticRecovery_.reset();
    automaticRecoveryDelay_ = std::chrono::seconds(3);
    if (state_ == ConnectionState::Disconnected &&
        !canDisconnect()) {
        return;
    }

    reconnectOnNetworkAvailable_ = false;
    const bool hadActiveHandle = activeTunnelHandle_.has_value();
    (void)tearDownStandbyTunnel();
    tearDownActiveTunnel();
    // A restarted controller may have no local candidate but still has an
    // authenticated backend instance. Stop must release that instance too.
    if (!hadActiveHandle) {
        for (const auto& path : agent_.tunnels()) {
            if (path.state != PathState::Stopped) agent_.destroy(path.handle);
        }
    }
    agent_.disableKillSwitch();

    activeCandidateIndex_.reset();
    consecutiveFailures_ = 0;
    clearActiveSampleRuntime();
    state_ = agent_.isKillSwitchEnabled()
        ? ConnectionState::OfflineProtected
        : ConnectionState::Disconnected;
}

void FailoverController::disconnectProtected()
{
    retainProtectionForReconnect();
    reconnectOnNetworkAvailable_ = false;
    nextAutomaticRecovery_.reset();
    automaticRecoveryDelay_ = std::chrono::seconds(3);
    const bool hadActiveHandle = activeTunnelHandle_.has_value();
    const bool standbyClean = tearDownStandbyTunnel();
    tearDownActiveTunnel();
    if (!hadActiveHandle) {
        for (const auto& path : agent_.tunnels()) {
            if (path.state != PathState::Stopped) agent_.destroy(path.handle);
        }
    }
    activeCandidateIndex_.reset();
    consecutiveFailures_ = 0U;
    clearActiveSampleRuntime();
    const auto remaining = agent_.tunnels();
    const bool clean = standbyClean && !standbyCleanupDebt_ && !agent_.activeTunnel() &&
        std::ranges::none_of(remaining, [](const auto& path) { return path.state != PathState::Stopped; });
    state_ = clean ? ConnectionState::Disconnected : ConnectionState::OfflineProtected;
    if (!clean) lastErrorCode_ = "reconnect_cleanup_required";
}

bool FailoverController::adoptProtectedDisconnect(const bool protectedState)
{
    if (!adoptServiceOwnedCleanup(false, protectedState)) return false;
    retainProtectionForReconnect();
    state_ = ConnectionState::Disconnected;
    return true;
}

void FailoverController::retry()
{
    if (state_ != ConnectionState::OfflineProtected
        && state_ != ConnectionState::CoolingDown
        && state_ != ConnectionState::Disconnected) {
        return;
    }

    beginRequest(true);
}

void FailoverController::adoptRetainedProtection()
{
    if (state_ == ConnectionState::Disconnected &&
        agent_.isKillSwitchEnabled()) {
        state_ = ConnectionState::OfflineProtected;
    }
}

bool FailoverController::canDisconnect() const
{
    return activeTunnelHandle_.has_value() || standbyTunnelHandle_.has_value() ||
        standbyCleanupDebt_ || agent_.isKillSwitchEnabled() ||
        std::ranges::any_of(agent_.tunnels(), [](const auto& path) {
            return path.handle != InvalidTunnelHandle && path.state != PathState::Stopped;
        });
}

bool FailoverController::adoptServiceOwnedSession()
{
    if (state_ != ConnectionState::Disconnected &&
        state_ != ConnectionState::OfflineProtected) return false;
    const auto active = agent_.activeTunnel();
    if (!active || *active == InvalidTunnelHandle) return false;
    const auto paths = agent_.tunnels();
    const auto path = std::ranges::find(paths, *active, &TunnelDescriptor::handle);
    if (path == paths.end() || path->state != PathState::Active) return false;
    const auto index = candidateIndexById(path->candidateId);
    // Even a withdrawn candidate remains stoppable through canDisconnect().
    if (!index) return false;
    activeTunnelHandle_ = *active;
    activeCandidateIndex_ = *index;
    attemptCandidateIndex_ = *index;
    markActiveGenerationStarted();
    activeSince_ = clock_.now();
    reconnectOnNetworkAvailable_ = true;
    nextAutomaticRecovery_.reset();
    consecutiveFailures_ = 0U;
    lastErrorCode_.clear();
    state_ = ConnectionState::Connecting;
    return true;
}

bool FailoverController::refreshServiceOwnedSession(const std::string_view candidateId,
    const bool recovering)
{
    const auto index = candidateIndexById(std::string(candidateId));
    if (!index || (eligibleCandidateIds_ &&
        !eligibleCandidateIds_->contains(candidates_[*index].candidate.id))) return false;
    const auto active = agent_.activeTunnel();
    if (!active || *active == InvalidTunnelHandle) return false;
    const auto paths = agent_.tunnels();
    const auto owned = std::ranges::find(paths, *active, &TunnelDescriptor::handle);
    if (owned == paths.end() || owned->state != PathState::Active ||
        owned->candidateId != candidateId) return false;
    if (activeCandidateIndex_ == index && activeTunnelHandle_ == active) {
        // The independent service keeps this exact route owner while its
        // transport recovers behind the blocked system TUN. Reconcile only
        // presentation, preserving its generation, counters and attempt budget.
        if (recovering && state_ != ConnectionState::Connecting) {
            state_ = ConnectionState::Connecting;
            consecutiveFailures_ = 0U;
            peerRxStall_.reset();
            lastErrorCode_.clear();
        }
        return true;
    }
    if (activeGeneration_ == (std::numeric_limits<std::uint64_t>::max)()) return false;
    activeTunnelHandle_ = *active;
    activeCandidateIndex_ = *index;
    attemptCandidateIndex_ = *index;
    markActiveGenerationStarted();
    activeSince_ = clock_.now();
    reconnectOnNetworkAvailable_ = true;
    nextAutomaticRecovery_.reset();
    consecutiveFailures_ = 0U;
    lastErrorCode_.clear();
    state_ = ConnectionState::Connecting;
    return true;
}

bool FailoverController::adoptServiceOwnedCleanup(const bool retainPrimary, const bool protectedState)
{
    if (retainPrimary && activeGeneration_ == (std::numeric_limits<std::uint64_t>::max)()) return false;
    if (!agent_.adoptServiceOwnedCleanup(retainPrimary, protectedState)) return false;
    // Retaining a path is not a fresh user request. Preserve only the intent
    // that already belonged to this exact active path; never revive a Stop.
    reconnectOnNetworkAvailable_ = reconnectOnNetworkAvailable_ &&
        retainPrimary && activeCandidateIndex_.has_value() && activeTunnelHandle_.has_value();
    nextAutomaticRecovery_.reset();
    clearStandbyRuntime(StandbyState::Unsupported, StandbyUnavailableReason::AgentUnsupported);
    consecutiveFailures_ = 0U;
    lastHealthSample_ = {};
    if (retainPrimary && activeCandidateIndex_ && activeTunnelHandle_) {
        ++activeGeneration_;
        peerRxStall_.reset();
        activeSince_ = clock_.now();
        state_ = ConnectionState::Connecting;
    } else {
        if (!retainPrimary) activeTunnelHandle_.reset();
        activeCandidateIndex_.reset(); clearActiveSampleRuntime();
        state_ = protectedState ? ConnectionState::OfflineProtected : ConnectionState::Disconnected;
    }
    return true;
}

void FailoverController::waitForNetwork()
{
    networkAvailable_ = false;
    reconnectOnNetworkAvailable_ = true;
    (void)tearDownStandbyTunnel();
    tearDownActiveTunnel();
    activeCandidateIndex_.reset();
    consecutiveFailures_ = 0U;
    clearActiveSampleRuntime();
    if (agent_.isKillSwitchEnabled()) {
        state_ = ConnectionState::OfflineProtected;
    } else {
        state_ = ConnectionState::Disconnected;
    }
    lastErrorCode_ = "network_unavailable";
    if (recoveryDecisionInterceptor_ && recoveryDecisionInterceptor_()) return;
    scheduleAutomaticRecovery();
}

void FailoverController::onNetworkChanged()
{
    const bool shouldReconnect = reconnectOnNetworkAvailable_;
    networkAvailable_ = true;
    (void)tearDownStandbyTunnel();
    if (activeTunnelHandle_) {
        tearDownActiveTunnel();
        activeCandidateIndex_.reset();
        state_ = agent_.isKillSwitchEnabled()
            ? ConnectionState::OfflineProtected : ConnectionState::Disconnected;
    }
    resetNetworkScopedRuntime();
    nextAutomaticRecovery_.reset();
    automaticRecoveryDelay_ = std::chrono::seconds(3);

    if ((state_ == ConnectionState::OfflineProtected ||
         state_ == ConnectionState::Disconnected) &&
        shouldReconnect) {
        beginRequest(false);
    }
}

void FailoverController::onNetworkChanged(std::string networkScopeId)
{
    if (!isValidNetworkScopeId(networkScopeId)) {
        handlePersistenceFailure();
        return;
    }
    if (stateStore_ == nullptr || !stateContext_.has_value()) {
        onNetworkChanged();
        return;
    }
    const bool wasAvailable = networkAvailable_;
    networkAvailable_ = true;
    if (networkScopeId == stateContext_->networkScopeId) {
        if (!wasAvailable &&
            (state_ == ConnectionState::OfflineProtected ||
             state_ == ConnectionState::Disconnected) &&
            reconnectOnNetworkAvailable_) {
            nextAutomaticRecovery_.reset();
            beginRequest(false);
        }
        return;
    }

    // Normal-mode network loss releases protection and becomes Disconnected,
    // but keeps the user's reconnect intent. A new underlay can satisfy it
    // immediately; an explicit Stop has already cleared that intent.
    const bool shouldReconnect = reconnectOnNetworkAvailable_;
    if (activeCandidateIndex_.has_value()) {
        (void)tearDownStandbyTunnel();
        tearDownActiveTunnel();
    }
    activeCandidateIndex_.reset();
    clearActiveSampleRuntime();
    state_ = (shouldReconnect || agent_.isKillSwitchEnabled())
        ? ConnectionState::OfflineProtected
        : ConnectionState::Disconnected;

    stateContext_->networkScopeId = std::move(networkScopeId);
    resetNetworkScopedRuntime();
    nextAutomaticRecovery_.reset();
    automaticRecoveryDelay_ = std::chrono::seconds(3);
    stateRevision_ = 0U;
    lastObservedSessionTime_.reset();
    persistenceHealthy_ = true;
    if (!restorePersistentState()) {
        handlePersistenceFailure();
    }

    // A new underlay restores the network-scoped cooldowns and switch
    // window, but not the request's attempt budget.
    if (shouldReconnect && state_ == ConnectionState::OfflineProtected) {
        beginRequest(false);
    }
}

void FailoverController::onNetworkUnavailable()
{
    networkAvailable_ = false;
    const bool shouldProtect =
        state_ != ConnectionState::Disconnected;
    if (activeCandidateIndex_.has_value()) {
        (void)tearDownStandbyTunnel();
        tearDownActiveTunnel();
    }
    activeCandidateIndex_.reset();
    consecutiveFailures_ = 0U;
    clearActiveSampleRuntime();
    // Internet loss is not a reason to install or retain a Normal-mode block.
    // Strict mode remains an explicit decision enforced by the agent.
    if (shouldProtect && !retainProtectionOnFailure_) agent_.disableKillSwitch();
    state_ = agent_.isKillSwitchEnabled()
        ? ConnectionState::OfflineProtected : ConnectionState::Disconnected;
    if (!foreignVpnFailure(lastErrorCode_) &&
        lastErrorCode_ != "mobile_consent_denied" &&
        lastErrorCode_ != "mobile_consent_revoked") {
        lastErrorCode_ = "network_unavailable";
    }
    if (recoveryDecisionInterceptor_ && recoveryDecisionInterceptor_()) return;
    if (reconnectOnNetworkAvailable_) scheduleAutomaticRecovery();
}

void FailoverController::onHealthSample(const HealthSnapshot& snapshot)
{
    if (!activeCandidateIndex_.has_value()
        || (state_ != ConnectionState::Connecting &&
            state_ != ConnectionState::Online &&
            state_ != ConnectionState::Degraded)) {
        return;
    }
    // Retain the latest raw observation even when unknown telemetry holds the
    // established path. Presentation must not reuse an older country proof.
    lastHealthSample_ = snapshot;
    if (healthDecisionInterceptor_ && healthDecisionInterceptor_(snapshot)) return;
    if (foreignVpnFailure(snapshot.errorCode)) {
        finishForeignVpnConflict(snapshot.errorCode);
        return;
    }
    if (snapshot.hardFailure && snapshot.errorCode.starts_with("mobile_") &&
        machineFailure(snapshot.errorCode)) {
        lastErrorCode_ = snapshot.errorCode;
        // A system-wide refusal observed after activation is still not a
        // failed candidate. Consent withdrawal ends automatic recovery until
        // another user Connect; recoverable platform gates keep bounded retry.
        if (snapshot.errorCode == "mobile_consent_denied" ||
            snapshot.errorCode == "mobile_consent_revoked") {
            finishForeignVpnConflict(snapshot.errorCode);
        } else {
            finishTerminalFailure();
        }
        return;
    }
    const auto now = clock_.now();
    const auto liveness = evaluateActiveHealth(snapshot, now);
    const bool nativeFailure = snapshot.hardFailure || liveness.ownershipLost;
    if (!snapshot.telemetryAvailable && !nativeFailure && !liveness.confirmedEgressOutage) {
        peerRxStall_.reset();
        pendingSwitchReason_ = SwitchReason::None;
        recordSwitchDecision(SwitchDecision::StatisticsUnknown);
        return;
    }
    if (liveness.statisticsUnknown && !nativeFailure && !liveness.confirmedEgressOutage) {
        peerRxStall_.reset();
        pendingSwitchReason_ = SwitchReason::None;
        if (liveness.online) {
            if (activeGeneration_ != retainedReconnectOriginGeneration_) retainProtectionOnFailure_ = false;
            consecutiveFailures_ = 0U;
            publishPrimaryReadyAndMaintainStandby();
        }
        recordSwitchDecision(SwitchDecision::StatisticsUnknown);
        return;
    }

    if (snapshot.hardFailure && (snapshot.errorCode == "engine_exited" ||
            connectivityFailure(snapshot.errorCode))) {
        lastErrorCode_ = snapshot.errorCode;
    }
    const bool peerRxStalled = detectsPostOnlinePeerRxStall(snapshot, now);
    const auto failureReason = peerRxStalled ? SwitchReason::PeerRxStall
        : nativeFailure ? SwitchReason::HardFailure
        : !snapshot.nativeAuthenticated ? SwitchReason::NativeUnauthenticated
        : SwitchReason::ConsecutiveFailures;
    pendingSwitchReason_ = failureReason;
    if (liveness.confirmedEgressOutage && !peerRxStalled) {
        // A failed check is diagnostic. Retain the established owned entry;
        // only independent reserve egress proof permits an optimization.
        consecutiveFailures_ = 0U;
        state_ = ConnectionState::Online;
        lastErrorCode_.clear();
        pendingSwitchReason_ = SwitchReason::ConfirmedProbeFailure;
        if (maybePromoteReadyStandby(
                StandbyUnavailableReason::StandbyUnhealthy, false, true)) {
            return;
        }
        if (standbyCleanupDebt_ || !standbyTunnelHandle_) requestStandbyMaintenance(true);
        pendingSwitchReason_ = SwitchReason::None;
        return;
    }
    if (peerRxStalled) {
        activeGenerationEstablished_ = false;
        activePeerObservation_.reset();
    }
    if (readyStandbyAvailable() &&
        (peerRxStalled || nativeFailure) &&
        maybePromoteReadyStandby(
            StandbyUnavailableReason::StandbyUnhealthy, peerRxStalled)) {
        return;
    }
    if (!peerRxStalled && liveness.online) {
        if (activeGeneration_ != retainedReconnectOriginGeneration_) retainProtectionOnFailure_ = false;
        if (!snapshot.nativeAuthenticated || snapshot.handshakeAgeBucket == 3U) {
            recordSwitchDecision(SwitchDecision::RetainLive);
        }
        if (lastOnlineCandidateId_ &&
            *lastOnlineCandidateId_ != candidates_[*activeCandidateIndex_].candidate.id) {
            automaticSwitches_.push_back(now);
            (void)persistState();
        }
        lastOnlineCandidateId_ = candidates_[*activeCandidateIndex_].candidate.id;
        nextAutomaticRecovery_.reset();
        automaticRecoveryDelay_ = std::chrono::seconds(3);
        lastErrorCode_.clear();
        consecutiveFailures_ = 0;
        requestAttempts_ = 0U;
        requestReachedOnline_ = true;
        requestEntries_.clear();
        requestProtocols_.clear();
        failedCandidateIndex_.reset();
        if (lastGoodCandidateIndex_ != activeCandidateIndex_) {
            lastGoodCandidateIndex_ = activeCandidateIndex_;
            if (!persistState()) {
                handlePersistenceFailure();
                return;
            }
        }
        publishPrimaryReadyAndMaintainStandby();
        return;
    }

    if (!peerRxStalled && !nativeFailure &&
        state_ == ConnectionState::Connecting &&
        now - activeSince_ < policy_.connectGrace) {
        consecutiveFailures_ = 0;
        recordSwitchDecision(SwitchDecision::ProbePending);
        return;
    }

    if (peerRxStalled || nativeFailure) {
        consecutiveFailures_ = policy_.failureThreshold;
    } else {
        ++consecutiveFailures_;
    }

    if (state_ != ConnectionState::Connecting) {
        state_ = ConnectionState::Degraded;
    }

    if (consecutiveFailures_ < policy_.failureThreshold) {
        recordSwitchDecision(SwitchDecision::ThresholdHold);
        return;
    }

    if (protectedAttemptVetoed()) {
        recordSwitchDecision(SwitchDecision::VetoBlocked);
        finishProtectedAttemptVeto();
        return;
    }

    if (!peerRxStalled && !nativeFailure &&
        state_ != ConnectionState::Connecting &&
        now - activeSince_ < policy_.minimumDwell) {
        recordSwitchDecision(SwitchDecision::DwellHold);
        return;
    }

    if (readyStandbyAvailable() &&
        maybePromoteReadyStandby(
            StandbyUnavailableReason::StandbyUnhealthy, peerRxStalled)) {
        return;
    }

    pruneSwitchBudget();
    if (automaticSwitches_.size() >= policy_.maxAutomaticSwitches) {
        recordSwitchDecision(SwitchDecision::BudgetBlocked);
        const std::size_t failedCandidate = *activeCandidateIndex_;
        tearDownActiveTunnel();
        forgetLastGoodIf(failedCandidate);
        failedCandidateIndex_ = failedCandidate;
        if (!markCandidateCoolingDown(failedCandidate)) {
            handlePersistenceFailure();
            return;
        }
        activeCandidateIndex_.reset();
        finishTerminalFailure();
        return;
    }

    const std::size_t previousCandidate = *activeCandidateIndex_;
    failedCandidateIndex_ = previousCandidate;
    lastSwitchReason_ = pendingSwitchReason_;
    ++switchSequence_;
    recordSwitchDecision(SwitchDecision::ColdSwitch, true);
    enterBusyState(ConnectionState::Switching);
    // A generic make-before-break backend may keep the current path during
    // the attempt, but establishTunnel() checks the active/target pair before
    // preparing anything concurrently. Unsupported targets fall back to
    // break-before-make inside that call.
    const bool keepCurrentPath =
        !peerRxStalled && !liveness.ownershipLost &&
        agent_.capabilities().supportsMakeBeforeBreak;
    if (!keepCurrentPath) {
        tearDownActiveTunnel();
        activeCandidateIndex_.reset();
    }
    candidates_[previousCandidate].cooldownUntil =
        clock_.now() + policy_.candidateCooldown;
    candidates_[previousCandidate].connectivityRecoveryProbeEligible =
        peerRxStalled || connectivityFailure(lastErrorCode_);
    // A last-good path that just failed is no longer the one to start with.
    // (A warm-standby retain below restores it if it is still healthy.)
    forgetLastGoodIf(previousCandidate);
    consecutiveFailures_ = 0;
    if (!persistState()) {
        handlePersistenceFailure();
        return;
    }

    if (attemptAvailableCandidate(false) != AttemptOutcome::Exhausted) {
        return;
    }
    if (keepCurrentPath && activeCandidateIndex_.has_value() &&
        activeTunnelHandle_.has_value() && activeTunnelHealth().isOnline()) {
        if (!retainHealthyCurrentPathAfterFailedReplacement(previousCandidate)) {
            handlePersistenceFailure();
            return;
        }
        state_ = ConnectionState::Online;
        consecutiveFailures_ = 0;
        return;
    }
    activeCandidateIndex_.reset();
    finishTerminalFailure();
}

void FailoverController::pollHealth()
{
    if (!activeCandidateIndex_ && automaticRecoveryPending() &&
        !cancelRequested() &&
        clock_.now() >= *nextAutomaticRecovery_) {
        nextAutomaticRecovery_.reset();
        if (protectedAttemptVetoed() || (attemptGate_ && !attemptGate_())) {
            reconnectOnNetworkAvailable_ = false;
            return;
        }
        // One bounded pass per backoff interval. Never erase the successful
        // switch window or refill an exhausted pass in response to our own
        // adapter events.
        requestAttempts_ = 0U;
        requestEntries_.clear();
        requestProtocols_.clear();
        if (!selectCandidate(std::vector<bool>(candidates_.size(), false))) {
            std::optional<std::size_t> oldest;
            for (std::size_t index = 0U; index < candidates_.size(); ++index) {
                const auto& runtime = candidates_[index];
                if (!runtime.cooldownUntil || !runtime.connectivityRecoveryProbeEligible || (eligibleCandidateIds_ &&
                    !eligibleCandidateIds_->contains(runtime.candidate.id))) continue;
                if (!oldest || *runtime.cooldownUntil < *candidates_[*oldest].cooldownUntil)
                    oldest = index;
            }
            // A missed NLM event must not leave all paths unusable for the
            // five-minute advisory cooldown. Probe one allowlisted network
            // failure after backoff; all other cooldowns remain intact.
            if (oldest) {
                candidates_[*oldest].cooldownUntil.reset();
                candidates_[*oldest].connectivityRecoveryProbeEligible = false;
                (void)persistState();
            }
        }
        // A dropped NLM event must not make an observed outage permanent.
        // The bounded native attempt is the next reachability observation.
        networkAvailable_ = true;
        beginRequest(false);
    }
    // A cancel queued before or during the sample wins over acting on it:
    // the caller stops the request as soon as this returns.
    if (!activeCandidateIndex_.has_value() || cancelRequested()) {
        return;
    }
    const HealthSnapshot sample = activeTunnelHealth();
    lastHealthSample_ = sample;
    if (cancelRequested()) {
        return;
    }
    onHealthSample(sample);
}

bool FailoverController::setEligibleCandidateIds(
    std::unordered_set<std::string> candidateIds)
{
    if (state_ != ConnectionState::Disconnected ||
        candidateIds.empty()) {
        return false;
    }
    for (const std::string& id : candidateIds) {
        if (id.empty() ||
            std::ranges::none_of(
                candidates_,
                [&id](const CandidateRuntime& candidate) {
                    return candidate.candidate.id == id;
                })) {
            return false;
        }
    }
    eligibleCandidateIds_ = std::move(candidateIds);
    return true;
}

bool FailoverController::clearEligibleCandidateIds()
{
    if (state_ != ConnectionState::Disconnected) {
        return false;
    }
    eligibleCandidateIds_.reset();
    return true;
}

bool FailoverController::setEligibleCandidateIdsKeepingActive(
    std::optional<std::unordered_set<std::string>> candidateIds)
{
    if ((state_ != ConnectionState::Online &&
         state_ != ConnectionState::Degraded) ||
        !activeCandidateIndex_ ||
        *activeCandidateIndex_ >= candidates_.size()) {
        return false;
    }
    if (candidateIds) {
        if (candidateIds->empty() ||
            !candidateIds->contains(
                candidates_[*activeCandidateIndex_].candidate.id)) {
            return false;
        }
        for (const std::string& id : *candidateIds) {
            if (id.empty() ||
                std::ranges::none_of(
                    candidates_,
                    [&id](const CandidateRuntime& candidate) {
                        return candidate.candidate.id == id;
                    })) {
                return false;
            }
        }
    }
    eligibleCandidateIds_ = std::move(candidateIds);
    return true;
}

std::size_t FailoverController::eligibleCandidateCount() const noexcept
{
    return eligibleCandidateIds_.has_value()
        ? eligibleCandidateIds_->size()
        : candidates_.size();
}

bool FailoverController::setStandbyEligibleCandidateIds(
    std::unordered_set<std::string> candidateIds)
{
    for (const std::string& id : candidateIds) {
        if (id.empty() ||
            std::ranges::none_of(
                candidates_,
                [&id](const CandidateRuntime& candidate) {
                    return candidate.candidate.id == id;
                })) {
            return false;
        }
    }
    standbyEligibleCandidateIds_ = std::move(candidateIds);
    if (standbyTunnelHandle_.has_value()) {
        const bool stillEligible =
            standbyCandidateIndex_.has_value() &&
            standbyEligibleCandidateIds_->contains(
                candidates_[*standbyCandidateIndex_].candidate.id);
        if (!stillEligible) {
            (void)tearDownStandbyTunnel();
        }
    }
    requestStandbyMaintenance();
    return true;
}

bool FailoverController::clearStandbyEligibleCandidateIds()
{
    standbyEligibleCandidateIds_.reset();
    requestStandbyMaintenance();
    return true;
}

std::size_t FailoverController::standbyEligibleCandidateCount()
    const noexcept
{
    return standbyEligibleCandidateIds_.has_value()
        ? standbyEligibleCandidateIds_->size()
        : candidates_.size();
}

ConnectionState FailoverController::state() const noexcept
{
    return state_;
}

ProtectionState FailoverController::protectionState() const
{
    // Blocking policy is what makes any protected claim true. Without it the
    // answer is Unprotected no matter how healthy a tunnel looks, because
    // nothing stops traffic the moment that tunnel stops carrying it.
    if (!agent_.isKillSwitchEnabled()) {
        return ProtectionState::Unprotected;
    }

    // Policy installed while the controller believes it owns nothing. Someone
    // else put it there, or teardown did not finish. Fail closed.
    if (state_ == ConnectionState::Disconnected) {
        return ProtectionState::InvariantUnknown;
    }

    if (!activeTunnelHandle_.has_value()) {
        // Nothing carries traffic and the block keeps it that way. Contained,
        // but not the working connection the user asked for.
        return ProtectionState::DegradedProtected;
    }

    // The controller and the agent must agree on which instance owns traffic.
    // A split view means the routing invariant is unverified, and an
    // unverified invariant is never reported as protected.
    if (agent_.activeTunnel() != activeTunnelHandle_) {
        return ProtectionState::InvariantUnknown;
    }

    if (state_ == ConnectionState::Online &&
        agent_.pathState(*activeTunnelHandle_) == PathState::Active) {
        return ProtectionState::Protected;
    }

    return ProtectionState::DegradedProtected;
}

std::vector<TunnelDescriptor> FailoverController::paths() const
{
    return agent_.tunnels();
}

const Candidate* FailoverController::activeCandidate() const noexcept
{
    if (!activeCandidateIndex_.has_value()) {
        return nullptr;
    }

    return &candidates_[*activeCandidateIndex_].candidate;
}

const Candidate* FailoverController::attemptCandidate() const noexcept
{
    const auto index = activeCandidateIndex_.has_value()
        ? activeCandidateIndex_ : attemptCandidateIndex_;
    return index.has_value() ? &candidates_[*index].candidate : nullptr;
}

const Candidate* FailoverController::failedCandidate() const noexcept
{
    return failedCandidateIndex_.has_value()
        ? &candidates_[*failedCandidateIndex_].candidate
        : nullptr;
}

const HealthSnapshot& FailoverController::lastHealthSample() const noexcept
{
    return lastHealthSample_;
}

StandbyState FailoverController::standbyState() const noexcept
{
    return standbyState_;
}

StandbyUnavailableReason FailoverController::standbyUnavailableReason()
    const noexcept
{
    return standbyUnavailableReason_;
}

const std::string& FailoverController::standbyErrorCode() const noexcept
{
    return standbyErrorCode_;
}

const Candidate* FailoverController::standbyCandidate() const noexcept
{
    if (!standbyCandidateIndex_.has_value()) {
        return nullptr;
    }
    return &candidates_[*standbyCandidateIndex_].candidate;
}

std::optional<TunnelHandle> FailoverController::standbyTunnelHandle()
    const noexcept
{
    return standbyTunnelHandle_;
}

std::uint64_t FailoverController::activeGeneration() const noexcept
{
    return activeGeneration_;
}

std::size_t FailoverController::requestAttempts() const noexcept
{
    return requestAttempts_;
}

std::size_t FailoverController::requestAttemptLimit() const noexcept
{
    return (std::min)(attemptBudget(), eligibleCandidateCount());
}

const Candidate* FailoverController::lastGoodCandidate() const noexcept
{
    if (!lastGoodCandidateIndex_.has_value()) {
        return nullptr;
    }
    return &candidates_[*lastGoodCandidateIndex_].candidate;
}

std::size_t FailoverController::consecutiveFailures() const noexcept
{
    return consecutiveFailures_;
}

std::size_t FailoverController::automaticSwitchesInWindow() const noexcept
{
    const auto windowStart = clock_.now() - policy_.switchWindow;
    return static_cast<std::size_t>(std::count_if(
        automaticSwitches_.begin(),
        automaticSwitches_.end(),
        [windowStart](const MonotonicTimePoint timestamp) {
            return timestamp >= windowStart;
        }));
}

bool FailoverController::persistenceHealthy() const noexcept
{
    return persistenceHealthy_;
}

bool FailoverController::automaticRecoveryPending() const noexcept
{
    return reconnectOnNetworkAvailable_ && nextAutomaticRecovery_.has_value();
}

const std::string& FailoverController::lastErrorCode() const noexcept
{
    return lastErrorCode_;
}

bool FailoverController::activeCandidateStillPublished(
    const std::vector<Candidate>& replacement) const noexcept
{
    const auto* active = activeCandidate();
    if (!active || (state_ != ConnectionState::Connecting &&
        state_ != ConnectionState::Online && state_ != ConnectionState::Degraded))
        return false;
    return std::ranges::any_of(replacement, [active](const auto& candidate) {
        return candidate.id == active->id && candidate.entryCode == active->entryCode &&
            candidate.protocol == active->protocol && candidate.faultDomain == active->faultDomain;
    });
}

AgentConnectResult FailoverController::establishTunnel(
    const Candidate& candidate)
{
    if (protectedAttemptVetoed()) {
        return AgentConnectResult::failure(ProtectedAttemptVetoError);
    }
    (void)tearDownStandbyTunnel();
    const std::optional<TunnelHandle> previous = activeTunnelHandle_;
    // First-primary admission has no old path to preserve. Warm-standby
    // discovery is optional and starts only after primary entry readiness.
    const TunnelAgentCapabilities capabilities = previous
        ? agent_.capabilities() : TunnelAgentCapabilities{};
    if (previous && cancelRequested()) return AgentConnectResult::failure("cancelled");
    const bool makeBeforeBreak =
        capabilities.supportsMakeBeforeBreak && previous.has_value() &&
        canPrepareReplacementBeforeBreak(candidate);

    // A backend without generic make-before-break cannot activate a second
    // concurrent prepare, so the existing tunnel has to go first. This is
    // the break in break-before-make; a failed attempt loses the active path.
    if (!makeBeforeBreak) {
        tearDownActiveTunnel();
    }

    if (recoveryDecisionInterceptor_ && recoveryDecisionInterceptor_())
        return AgentConnectResult::failure("service_request_retired");

    if (protectedAttemptVetoed()) {
        return AgentConnectResult::failure(
            makeBeforeBreak ? ProtectedReplacementVetoError
                            : ProtectedAttemptVetoError);
    }
    const TunnelPrepareResult prepared = agent_.prepare(candidate);
    if (!prepared.prepared()) {
        // Under make-before-break the previous tunnel is still up and still
        // carrying traffic. Leave it alone: a failed replacement must not
        // cost the user their working connection.
        if (protectedAttemptVetoed() && makeBeforeBreak) {
            return AgentConnectResult::failure(ProtectedReplacementVetoError);
        }
        return AgentConnectResult::failure(
            prepared.errorCode.empty() ? "prepare_failed"
                                       : prepared.errorCode);
    }
    if (cancelRequested()) {
        // Never activated: the caller abandons the request.
        agent_.destroy(prepared.handle);
        return AgentConnectResult::failure("cancelled");
    }

    if (protectedAttemptVetoed()) {
        agent_.destroy(prepared.handle);
        return AgentConnectResult::failure(
            makeBeforeBreak ? ProtectedReplacementVetoError
                            : ProtectedAttemptVetoError);
    }
    if (!agent_.activate(prepared.handle)) {
        agent_.destroy(prepared.handle);
        return AgentConnectResult::failure("activate_failed");
    }

    activeTunnelHandle_ = prepared.handle;
    markActiveGenerationStarted();

    if (makeBeforeBreak) {
        // Traffic already moved. Let the old path finish the flows it still
        // holds before releasing it.
        if (capabilities.supportsDrain) {
            agent_.drain(*previous);
        }
        agent_.destroy(*previous);
    }

    if (protectedAttemptVetoed()) {
        return AgentConnectResult::failure(ProtectedAttemptVetoError);
    }
    return AgentConnectResult::success();
}

void FailoverController::tearDownActiveTunnel()
{
    if (!activeTunnelHandle_.has_value()) {
        return;
    }

    agent_.destroy(*activeTunnelHandle_);
    activeTunnelHandle_.reset();
    clearActiveSampleRuntime();
}

bool FailoverController::tearDownStandbyTunnel()
{
    if (!standbyTunnelHandle_.has_value()) {
        return !standbyCleanupDebt_;
    }

    const TunnelHandle handle = *standbyTunnelHandle_;
    const bool dropped = agent_.dropStandby(handle);
    if (dropped) {
        standbyCleanupDebt_ = false;
        clearStandbyRuntime(
            StandbyState::Unavailable,
            StandbyUnavailableReason::NoEligibleCandidate);
        return true;
    }

    standbyState_ = StandbyState::Failed;
    standbyUnavailableReason_ =
        StandbyUnavailableReason::StandbyUnhealthy;
    standbyErrorCode_ = "standby_drop_failed";
    standbyCleanupDebt_ = true;
    standbyPrepareStartedAt_.reset();
    nextStandbyPrepareAllowedAt_ =
        clock_.now() + StandbyPrepareBackoff;
    return false;
}

HealthSnapshot FailoverController::activeTunnelHealth()
{
    if (!activeTunnelHandle_.has_value()) {
        return HealthSnapshot::hardFailureSample();
    }

    return agent_.health(*activeTunnelHandle_);
}

bool FailoverController::canPrepareReplacementBeforeBreak(
    const Candidate& candidate) const
{
    if (!activeCandidateIndex_.has_value()) {
        return true;
    }

    const Candidate& active =
        candidates_[*activeCandidateIndex_].candidate;
    if (!agent_.standbySupport(candidate).supported) {
        return false;
    }

    // Legacy fake/single-host tests predate signed fault domains. Keep their
    // generic make-before-break behavior, but enforce the field boundary once
    // signed domains are present.
    if (active.faultDomain.empty() || candidate.faultDomain.empty()) {
        return true;
    }

    return active.entryCode != candidate.entryCode &&
        active.faultDomain != candidate.faultDomain;
}

void FailoverController::clearActiveSampleRuntime() noexcept
{
    lastHealthSample_ = {};
    peerRxStall_.reset();
    activePeerObservation_.reset();
    activeGenerationEstablished_ = false;
    promotedPeerAuthenticated_ = false;
}

FailoverController::ActiveHealthEvaluation FailoverController::evaluateActiveHealth(
    const HealthSnapshot& snapshot, const MonotonicTimePoint now)
{
    currentSwitchHealthInputs_ = {
        .handshakeAgeBucket = snapshot.handshakeAgeBucket,
        .probeState = static_cast<std::uint8_t>(
            snapshot.egressCheckFailed || snapshot.errorCode == "egress_probe_failed" ? 3U :
            snapshot.probeFresh && snapshot.egressVerified() ? 1U :
            !snapshot.telemetryAvailable ? 0U : snapshot.egressVerified() ? 4U : 2U),
        .peerStatisticsAvailable = snapshot.peerStatisticsAvailable,
        .engineHealthy = snapshot.engineHealthy,
        .nativeAuthenticated = snapshot.nativeAuthenticated,
        .hardFailure = snapshot.hardFailure,
    };
    ActiveHealthEvaluation result{.online = snapshot.isOnline()};
    const auto actual = agent_.activeTunnel();
    const bool owned = activeTunnelHandle_ && actual && *actual == *activeTunnelHandle_;
    const bool diagnosticFailure = snapshot.egressCheckFailed ||
        snapshot.errorCode == "egress_probe_failed";
    result.ownershipLost = !owned;
    if (owned && requestReachedOnline_ && activeGenerationEstablished_ &&
        diagnosticFailure && !snapshot.hardFailure && !snapshot.telemetryAvailable) {
        // A 0.4.3 diagnostic error omits native fields. Retain only this
        // established owned generation; never synthesize new authentication.
        result.online = true;
        result.confirmedEgressOutage = true;
        return result;
    }
    if (!owned || snapshot.hardFailure ||
        (snapshot.telemetryAvailable && !snapshot.engineHealthy)) {
        activeGenerationEstablished_ = false;
        activePeerObservation_.reset();
        promotedPeerAuthenticated_ = false;
        result.online = false;
        return result;
    }
    // A transport observation gap carries no engine verdict. Preserve the
    // established generation so a later unavailable native read stays unknown.
    if (!snapshot.telemetryAvailable) {
        result.online = activeGenerationEstablished_;
        result.statisticsUnknown = activeGenerationEstablished_;
        result.confirmedEgressOutage = diagnosticFailure && result.online;
        return result;
    }
    if (activePeerObservation_ && snapshot.counterIdentity.isPeer() &&
        activePeerObservation_->identity != snapshot.counterIdentity && !result.online) {
        // A new native peer epoch cannot inherit an old peer's authentication.
        activeGenerationEstablished_ = false;
        activePeerObservation_.reset();
        promotedPeerAuthenticated_ = false;
    }
    if (!snapshot.peerStatisticsAvailable) {
        if (result.online) activeGenerationEstablished_ = true;
        result.statisticsUnknown = activeGenerationEstablished_;
        result.online = result.online || activeGenerationEstablished_;
        result.confirmedEgressOutage = diagnosticFailure && result.online;
        return result;
    }
    const auto& protocol = candidates_[*activeCandidateIndex_].candidate.protocol;
    const auto* descriptor = agent::findProtocolDescriptor(
        protocol == "wireguard" || protocol == "WireGuard" ? "wg_adaptive" : protocol);
    const bool wireGuard = descriptor &&
        (descriptor->engine == agent::ProtocolEngineKind::WireGuard ||
            descriptor->engine == agent::ProtocolEngineKind::AmneziaWireGuard);
    if (!wireGuard) {
        if (result.online) activeGenerationEstablished_ = true;
        result.confirmedEgressOutage = diagnosticFailure && result.online && requestReachedOnline_;
        return result;
    }

    const bool samePeer = activePeerObservation_ &&
        activePeerObservation_->generation == activeGeneration_ &&
        activePeerObservation_->handle == *activeTunnelHandle_ &&
        activePeerObservation_->identity == snapshot.counterIdentity &&
        snapshot.counterIdentity.isPeer();
    if (samePeer) {
        auto& previous = *activePeerObservation_;
        const bool reset = snapshot.rxBytes < previous.rxBytes ||
            snapshot.txBytes < previous.txBytes || now < previous.sampledAt;
        const bool growing = !reset && snapshot.rxBytes > previous.rxBytes;
        currentSwitchHealthInputs_.peerRxDelta = reset ? 3U : growing ? 2U : 1U;
        if (reset) previous.rxProgressAt.reset();
        else if (growing && now - previous.sampledAt <= policy_.postOnlineRxStallMaxSampleGap)
            previous.rxProgressAt = now;
        previous.rxBytes = snapshot.rxBytes;
        previous.txBytes = snapshot.txBytes;
        previous.sampledAt = now;
    } else if (snapshot.counterIdentity.isPeer()) {
        if (activePeerObservation_) {
            currentSwitchHealthInputs_.peerRxDelta = 3U;
            // A recreated native peer must authenticate its own epoch. Neither
            // previous traffic nor a previous generation's proof can grant it.
            if (!result.online) activeGenerationEstablished_ = false;
        }
        if (result.online || promotedPeerAuthenticated_) {
            activePeerObservation_ = ActivePeerObservation{
                .generation = activeGeneration_, .handle = *activeTunnelHandle_,
                .identity = snapshot.counterIdentity, .rxBytes = snapshot.rxBytes,
                .txBytes = snapshot.txBytes, .sampledAt = now,
                .rxProgressAt = result.online && snapshot.rxObserved
                    ? std::optional<MonotonicTimePoint>{now} : std::nullopt,
            };
        }
    }
    const bool currentPeer = activePeerObservation_ &&
        activePeerObservation_->generation == activeGeneration_ &&
        activePeerObservation_->handle == *activeTunnelHandle_ &&
        activePeerObservation_->identity == snapshot.counterIdentity &&
        snapshot.counterIdentity.isPeer();
    // A stale timestamp alone is unknown, not entry death. Keep an established
    // same-peer path; the native demand/response detector remains independent.
    // A promoted peer already authenticated natively before route commitment.
    if (!result.online && currentPeer &&
        (activeGenerationEstablished_ ||
            (promotedPeerAuthenticated_ && snapshot.nativeAuthenticated))) {
        result.online = true;
    }
    if (result.online) {
        activeGenerationEstablished_ = true;
        promotedPeerAuthenticated_ = false;
    }
    result.confirmedEgressOutage = diagnosticFailure && result.online && requestReachedOnline_;
    return result;
}

void FailoverController::recordSwitchDecision(
    const SwitchDecision decision, const bool startsSwitch) noexcept
{
    currentSwitchHealthInputs_.decision = static_cast<std::uint8_t>(decision);
    if (startsSwitch) lastSwitchHealthInputs_ = currentSwitchHealthInputs_;
    const auto& health = currentSwitchHealthInputs_;
    diagnostics::record(diagnostics::Event::RouteSwitchDecision, {
        {diagnostics::Field::Operation, static_cast<std::uint64_t>(pendingSwitchReason_)},
        {diagnostics::Field::SwitchDecision, health.decision},
        {diagnostics::Field::HandshakeAgeBucket, health.handshakeAgeBucket},
        {diagnostics::Field::PeerRxDelta, health.peerRxDelta},
        {diagnostics::Field::ProbeState, health.probeState},
        {diagnostics::Field::PeerStatisticsAvailable, health.peerStatisticsAvailable ? 1U : 0U},
        {diagnostics::Field::EngineHealthy, health.engineHealthy ? 1U : 0U},
        {diagnostics::Field::NativeAuthenticated, health.nativeAuthenticated ? 1U : 0U},
        {diagnostics::Field::HardFailure, health.hardFailure ? 1U : 0U},
        {diagnostics::Field::Count, consecutiveFailures_},
        {diagnostics::Field::Ready, readyStandbyAvailable() ? 1U : 0U},
    });
}

void FailoverController::markActiveGenerationStarted() noexcept
{
    ++activeGeneration_;
    clearActiveSampleRuntime();
}

void FailoverController::clearStandbyRuntime(
    const StandbyState state,
    const StandbyUnavailableReason reason,
    std::string errorCode)
{
    standbyTunnelHandle_.reset();
    standbyCandidateIndex_.reset();
    standbyPrepareStartedAt_.reset();
    standbyCleanupDebt_ = false;
    standbyState_ = state;
    standbyUnavailableReason_ = reason;
    standbyErrorCode_ = std::move(errorCode);
}

bool FailoverController::standbyHealthReady(
    const HealthSnapshot& snapshot) const noexcept
{
    return snapshot.telemetryAvailable && !snapshot.hardFailure &&
        snapshot.engineHealthy &&
        snapshot.nativeAuthenticated;
}

bool FailoverController::readyStandbyAvailable() const noexcept
{
    return standbyState_ == StandbyState::Ready &&
        standbyTunnelHandle_.has_value() &&
        standbyCandidateIndex_.has_value();
}

void FailoverController::markStandbyCoolingDown(
    const std::size_t candidateIndex)
{
    candidates_[candidateIndex].standbyCooldownUntil =
        clock_.now() + policy_.candidateCooldown;
}

std::optional<std::size_t> FailoverController::selectStandbyCandidate()
{
    if (!activeCandidateIndex_.has_value()) {
        standbyUnavailableReason_ =
            StandbyUnavailableReason::ActiveCandidateUnknown;
        return std::nullopt;
    }

    const Candidate& active =
        candidates_[*activeCandidateIndex_].candidate;
    const auto generation = activeGeneration_;
    const auto handle = activeTunnelHandle_;
    if (active.faultDomain.empty()) {
        standbyUnavailableReason_ =
            StandbyUnavailableReason::ActiveFaultDomainMissing;
        return std::nullopt;
    }

    const auto now = clock_.now();
    bool sawRouteEligible = false;
    bool sawDifferentEntry = false;
    bool sawDifferentDomain = false;
    bool sawCooldown = false;
    std::optional<StandbyUnavailableReason> unsupportedReason;
    std::optional<std::size_t> lastFailedStandby;
    for (std::size_t index = 0U; index < candidates_.size(); ++index) {
        const auto cooldown = candidates_[index].standbyCooldownUntil;
        if (cooldown && now < *cooldown &&
            (!lastFailedStandby ||
                *candidates_[*lastFailedStandby].standbyCooldownUntil < *cooldown)) {
            lastFailedStandby = index;
        }
    }

    // Prefer a different server after reserve failure, even when the failed
    // server still offers another protocol. This is only a preference: if no
    // other entry is eligible, its unaffected protocol remains a fallback.
    // Derive it from the existing cooldown so user/network resets and expiry
    // clear it together with the failure that prompted it.
    std::optional<std::size_t> failedEntryFallback;
    for (const bool requireSameProtocol : {true, false}) {
        for (std::size_t index = 0; index < candidates_.size(); ++index) {
            if (index == *activeCandidateIndex_) {
                if (standbyEligibleCandidateIds_.has_value() &&
                    standbyEligibleCandidateIds_->contains(
                        candidates_[index].candidate.id)) {
                    sawRouteEligible = true;
                }
                continue;
            }

            const Candidate& candidate = candidates_[index].candidate;
            if (standbyEligibleCandidateIds_.has_value() &&
                !standbyEligibleCandidateIds_->contains(candidate.id)) {
                continue;
            }
            sawRouteEligible = true;

            if (candidate.entryCode == active.entryCode) {
                continue;
            }
            sawDifferentEntry = true;

            if (candidate.faultDomain.empty() ||
                candidate.faultDomain == active.faultDomain) {
                continue;
            }
            sawDifferentDomain = true;

            if (sameStandbyProtocol(active.protocol, candidate.protocol) !=
                requireSameProtocol) {
                continue;
            }

            const auto support = agent_.standbySupport(candidate);
            if (activeGeneration_ != generation || activeTunnelHandle_ != handle ||
                cancelRequested()) return std::nullopt;
            if (!support.supported) {
                if (!unsupportedReason.has_value()) {
                    unsupportedReason = support.reason;
                }
                continue;
            }

            const auto cooldownUntil =
                candidates_[index].cooldownUntil;
            if (cooldownUntil.has_value() && now < *cooldownUntil) {
                sawCooldown = true;
                continue;
            }
            const auto standbyCooldownUntil =
                candidates_[index].standbyCooldownUntil;
            if (standbyCooldownUntil.has_value() &&
                now < *standbyCooldownUntil) {
                sawCooldown = true;
                continue;
            }
            if (lastFailedStandby && candidate.entryCode ==
                    candidates_[*lastFailedStandby].candidate.entryCode) {
                if (!failedEntryFallback) failedEntryFallback = index;
                continue;
            }

            standbyUnavailableReason_ = StandbyUnavailableReason::None;
            return index;
        }
    }
    if (failedEntryFallback) {
        standbyUnavailableReason_ = StandbyUnavailableReason::None;
        return failedEntryFallback;
    }

    if (!sawRouteEligible) {
        standbyUnavailableReason_ =
            StandbyUnavailableReason::NoEligibleCandidate;
    } else if (!sawDifferentEntry) {
        standbyUnavailableReason_ =
            StandbyUnavailableReason::NoDifferentEntry;
    } else if (!sawDifferentDomain) {
        standbyUnavailableReason_ =
            StandbyUnavailableReason::NoDifferentFaultDomain;
    } else if (sawCooldown) {
        standbyUnavailableReason_ =
            StandbyUnavailableReason::CandidateInCooldown;
    } else if (unsupportedReason.has_value()) {
        standbyUnavailableReason_ = *unsupportedReason;
    } else {
        standbyUnavailableReason_ =
            StandbyUnavailableReason::NoEligibleCandidate;
    }
    return std::nullopt;
}

bool FailoverController::observeStandbyHealth(const bool requireEgressProof)
{
    // A failed drop owns the reserve until cleanup is confirmed. Health must
    // neither revive that reserve nor retry cleanup on every diagnostic sample;
    // sustainStandbyPool owns the bounded retry deadline for this debt.
    if (standbyCleanupDebt_ || !standbyTunnelHandle_.has_value()) {
        return false;
    }

    const auto now = clock_.now();
    if (!requireEgressProof && standbyPrepareStartedAt_.has_value() &&
        now - *standbyPrepareStartedAt_ > StandbyPrepareTimeout) {
        if (standbyCandidateIndex_.has_value()) {
            markStandbyCoolingDown(*standbyCandidateIndex_);
        }
        (void)tearDownStandbyTunnel();
        standbyState_ = StandbyState::Unavailable;
        standbyUnavailableReason_ =
            StandbyUnavailableReason::PrepareFailed;
        standbyErrorCode_ = "standby_prepare_timeout";
        nextStandbyPrepareAllowedAt_ = now + StandbyPrepareBackoff;
        return false;
    }

    const auto active = activeTunnelHandle_;
    const auto reserve = standbyTunnelHandle_;
    const auto generation = activeGeneration_;
    const PathState path = agent_.pathState(*reserve);
    if (active != activeTunnelHandle_ || reserve != standbyTunnelHandle_ ||
        generation != activeGeneration_) return false;
    if (cancelRequested()) {
        finishTerminalFailure();
        return false;
    }
    const HealthSnapshot snapshot = agent_.health(*reserve);
    if (active != activeTunnelHandle_ || reserve != standbyTunnelHandle_ ||
        generation != activeGeneration_) return false;
    if (foreignVpnFailure(snapshot.errorCode)) {
        finishForeignVpnConflict(snapshot.errorCode);
        return false;
    }
    if (cancelRequested()) {
        finishTerminalFailure();
        return false;
    }
    if (!snapshot.telemetryAvailable && !snapshot.hardFailure &&
        path != PathState::Failed && path != PathState::Stopped) {
        // Do not turn a lost read into readiness, promotion or cleanup. A
        // previously Ready reserve is rechecked before any actual promotion.
        return false;
    }
    if (path == PathState::Failed || path == PathState::Stopped || snapshot.hardFailure) {
        if (standbyCandidateIndex_.has_value()) {
            markStandbyCoolingDown(*standbyCandidateIndex_);
        }
        (void)tearDownStandbyTunnel();
        standbyState_ = StandbyState::Unavailable;
        standbyUnavailableReason_ =
            StandbyUnavailableReason::StandbyUnhealthy;
        standbyErrorCode_ = "standby_unhealthy";
        nextStandbyPrepareAllowedAt_ = now + StandbyPrepareBackoff;
        return false;
    }

    if (requireEgressProof && (!standbyHealthReady(snapshot) ||
            !snapshot.probeFresh || !snapshot.egressVerified())) {
        // A common diagnostic outage cannot retire a live reserve. Native
        // failures above still release its slot for bounded replenishment.
        return false;
    }

    if (standbyHealthReady(snapshot)) {
        standbyState_ = StandbyState::Ready;
        standbyPrepareStartedAt_.reset();
        standbyUnavailableReason_ = StandbyUnavailableReason::None;
        standbyErrorCode_.clear();
        return true;
    }

    if (!standbyPrepareStartedAt_) standbyPrepareStartedAt_ = now;
    standbyState_ = StandbyState::Preparing;
    standbyUnavailableReason_ = StandbyUnavailableReason::None;
    standbyErrorCode_.clear();
    return false;
}

void FailoverController::sustainStandbyPool(const bool requireEgressProof)
{
    if (!activeCandidateIndex_.has_value() ||
        !activeTunnelHandle_.has_value() ||
        state_ == ConnectionState::Disconnected ||
        state_ == ConnectionState::OfflineProtected) {
        return;
    }

    const auto generation = activeGeneration_;
    const auto active = activeTunnelHandle_;
    const auto activeCandidate = activeCandidateIndex_;
    const auto samePrimary = [&] {
        return generation == activeGeneration_ && active == activeTunnelHandle_ &&
            activeCandidate == activeCandidateIndex_ &&
            agent_.activeTunnel() == active &&
            state_ != ConnectionState::Disconnected && state_ != ConnectionState::OfflineProtected;
    };
    const auto continueWork = [&] {
        if (!samePrimary()) return false;
        if (!cancelRequested()) return true;
        finishTerminalFailure();
        return false;
    };
    if (!continueWork()) return;

    const auto now = clock_.now();
    if (standbyCleanupDebt_) {
        // An asynchronous prepare may fail after returning its handle, and
        // its first drop can still be busy. Keep ownership of that handle,
        // but retry cleanup at the same bounded rate as reserve preparation.
        // A failed drop must never permanently disable the reserve pool, nor
        // permit a replacement before the agent confirms the old slot clean.
        if (nextStandbyPrepareAllowedAt_.has_value() &&
            now < *nextStandbyPrepareAllowedAt_) {
            return;
        }
        if (!tearDownStandbyTunnel()) {
            standbyState_ = StandbyState::Unavailable;
            return;
        }
        if (!continueWork()) return;
    }

    if (protectedAttemptVetoed()) {
        // Existing health observation/cleanup is safe; starting a reserve is
        // a new engine operation and remains vetoed even beside a healthy VPN.
        if (standbyTunnelHandle_.has_value()) {
            (void)observeStandbyHealth(requireEgressProof);
        }
        return;
    }

    TunnelAgentCapabilities capabilities;
    try {
        capabilities = agent_.capabilities();
    } catch (...) {
        if (!continueWork()) return;
        if (!standbyTunnelHandle_) {
            clearStandbyRuntime(StandbyState::Unavailable,
                StandbyUnavailableReason::AgentUnsupported, "standby_capability_unavailable");
        }
        return;
    }
    if (!continueWork()) return;
    if (!capabilities.supportsWarmStandby ||
        capabilities.maximumConcurrentTunnels < 2U) {
        if (standbyTunnelHandle_.has_value() &&
            !tearDownStandbyTunnel()) {
            return;
        }
        clearStandbyRuntime(
            StandbyState::Unsupported,
            StandbyUnavailableReason::AgentUnsupported);
        return;
    }

    if (standbyTunnelHandle_.has_value()) {
        (void)observeStandbyHealth(requireEgressProof);
        return;
    }

    if (nextStandbyPrepareAllowedAt_.has_value() &&
        now < *nextStandbyPrepareAllowedAt_) {
        standbyState_ = StandbyState::Unavailable;
        standbyUnavailableReason_ =
            StandbyUnavailableReason::CandidateInCooldown;
        return;
    }

    const std::optional<std::size_t> candidateIndex =
        selectStandbyCandidate();
    if (!continueWork()) return;
    if (!candidateIndex.has_value()) {
        clearStandbyRuntime(
            StandbyState::Unavailable,
            standbyUnavailableReason_);
        return;
    }

    if (protectedAttemptVetoed()) {
        return;
    }
    standbyCandidateIndex_ = *candidateIndex;
    standbyPrepareStartedAt_ = now;
    standbyState_ = StandbyState::Preparing;
    standbyUnavailableReason_ = StandbyUnavailableReason::None;
    standbyErrorCode_.clear();
    const auto activeWhenPreparing = activeTunnelHandle_;
    const auto candidateWhenPreparing = activeCandidateIndex_;
    if (stateObserver_) stateObserver_();
    if (activeGeneration_ != generation || activeTunnelHandle_ != activeWhenPreparing ||
        activeCandidateIndex_ != candidateWhenPreparing ||
        state_ == ConnectionState::Disconnected ||
        state_ == ConnectionState::OfflineProtected) {
        // A direct observer may stop or replace the active request. Never
        // continue its stale reserve work after returning from that callback.
        if (!standbyTunnelHandle_) {
            clearStandbyRuntime(
                StandbyState::Unavailable,
                StandbyUnavailableReason::NoEligibleCandidate);
        }
        return;
    }
    if (cancelRequested()) {
        clearStandbyRuntime(
            StandbyState::Unavailable,
            StandbyUnavailableReason::NoEligibleCandidate);
        finishTerminalFailure();
        return;
    }
    if (protectedAttemptVetoed()) {
        clearStandbyRuntime(
            StandbyState::Unavailable,
            StandbyUnavailableReason::NoEligibleCandidate,
            ProtectedAttemptVetoError);
        return;
    }
    const TunnelPrepareResult prepared =
        agent_.prepareStandby(
            candidates_[*candidateIndex].candidate);
    if (!samePrimary()) {
        // Retire only this stale reserve. Never mutate or release the primary
        // belonging to a newer generation that won during the agent call.
        if (prepared.handle != InvalidTunnelHandle &&
            activeTunnelHandle_ != prepared.handle && agent_.activeTunnel() != prepared.handle) {
            (void)agent_.dropStandby(prepared.handle);
        }
        return;
    }
    const bool awaitingConfirmation = prepared.awaitingConfirmation &&
        prepared.handle != InvalidTunnelHandle;
    if (!prepared.prepared() && !awaitingConfirmation) {
        if (cancelRequested()) {
            clearStandbyRuntime(
                StandbyState::Unavailable,
                StandbyUnavailableReason::NoEligibleCandidate);
            finishTerminalFailure();
            return;
        }
        if (foreignVpnFailure(prepared.errorCode)) {
            finishForeignVpnConflict(prepared.errorCode);
            return;
        }
        markStandbyCoolingDown(*candidateIndex);
        clearStandbyRuntime(
            StandbyState::Unavailable,
            StandbyUnavailableReason::PrepareFailed,
            prepared.errorCode.empty()
                ? "standby_prepare_failed"
                : prepared.errorCode);
        nextStandbyPrepareAllowedAt_ = now + StandbyPrepareBackoff;
        return;
    }

    standbyTunnelHandle_ = prepared.handle;
    // An ambiguous reply can still own a reserve, and reconciliation may
    // discover the original candidate while a different one was requested.
    // Keep its handle and bind health/promotion to that actual candidate.
    standbyCandidateIndex_ = prepared.candidateId.empty()
        ? candidateIndex : candidateIndexById(prepared.candidateId);
    const bool reconciledCandidateEligible = [&] {
        if (!standbyCandidateIndex_ || !activeCandidateIndex_ ||
            *standbyCandidateIndex_ == *activeCandidateIndex_) return false;
        const auto& reserve = candidates_[*standbyCandidateIndex_].candidate;
        const auto& active = candidates_[*activeCandidateIndex_].candidate;
        // Standby has its own route scope, which can intentionally allow
        // protocols outside the active-only pin. Reconciliation must still
        // obey the current scope and the selector's diversity/pair rules.
        return (!standbyEligibleCandidateIds_ ||
                standbyEligibleCandidateIds_->contains(reserve.id)) &&
            reserve.entryCode != active.entryCode &&
            !active.faultDomain.empty() && !reserve.faultDomain.empty() &&
            reserve.faultDomain != active.faultDomain &&
            agent_.standbySupport(reserve).supported;
    }();
    if (!continueWork()) return;
    if (!reconciledCandidateEligible) {
        (void)tearDownStandbyTunnel();
        standbyState_ = StandbyState::Unavailable;
        standbyUnavailableReason_ = StandbyUnavailableReason::NoEligibleCandidate;
        standbyErrorCode_ = "standby_selection_mismatch";
        nextStandbyPrepareAllowedAt_ = now + StandbyPrepareBackoff;
        return;
    }
    // Missing transport confirmation is Unknown, rather than a prepare
    // failure or a reason to cool the candidate. The normal prepare timer
    // starts once a confirmed health observation becomes available.
    if (awaitingConfirmation) standbyPrepareStartedAt_.reset();
    else standbyPrepareStartedAt_ = now;
    standbyState_ = StandbyState::Preparing;
    standbyUnavailableReason_ = StandbyUnavailableReason::None;
    standbyErrorCode_.clear();
    if (cancelRequested()) {
        finishTerminalFailure();
        return;
    }
    if (protectedAttemptVetoed()) {
        if (tearDownStandbyTunnel()) {
            clearStandbyRuntime(
                StandbyState::Unavailable,
                StandbyUnavailableReason::NoEligibleCandidate,
                ProtectedAttemptVetoError);
        }
        return;
    }
    (void)observeStandbyHealth(requireEgressProof);
}

bool FailoverController::detectsPostOnlinePeerRxStall(
    const HealthSnapshot& snapshot,
    const MonotonicTimePoint now)
{
    if (!activeTunnelHandle_ || !activeCandidateIndex_ || !snapshot.peerStatisticsAvailable) {
        peerRxStall_.reset();
        return false;
    }
    const auto actual = agent_.activeTunnel();
    auto observed = snapshot;
    if (activeGenerationEstablished_ && activePeerObservation_ &&
        activePeerObservation_->generation == activeGeneration_ &&
        activePeerObservation_->handle == *activeTunnelHandle_ &&
        activePeerObservation_->identity == snapshot.counterIdentity &&
        snapshot.counterIdentity.isPeer() && snapshot.engineHealthy && !snapshot.hardFailure) {
        // The detector must continue through an old handshake. Otherwise the
        // native age bit resets its no-RX window before 60s of demand elapse.
        observed.nativeAuthenticated = true;
        observed.rxObserved = true;
    }
    return peerRxStall_.observe(policy_, activeGeneration_, *activeTunnelHandle_,
        actual && *actual == *activeTunnelHandle_, observed, now);
}

bool FailoverController::maybePromoteReadyStandby(
    const StandbyUnavailableReason triggerReason, const bool knownDeadPeer,
    const bool requireEgressProof)
{
    if ((!requireEgressProof && !readyStandbyAvailable()) ||
        !standbyTunnelHandle_.has_value() || !standbyCandidateIndex_.has_value() ||
        !activeTunnelHandle_.has_value() ||
        !activeCandidateIndex_.has_value()) {
        return false;
    }
    // A machine-wide refusal observed on the reserve ends the whole request.
    // Tell the active-health caller that it has already been handled.
    if (!observeStandbyHealth(requireEgressProof)) {
        if (!requireEgressProof) recordSwitchDecision(SwitchDecision::ReserveUnavailable);
        return !activeCandidateIndex_.has_value();
    }

    if (protectedAttemptVetoed()) {
        // An optimization never turns a policy veto into failure of the
        // established active entry. New work is simply refused.
        if (requireEgressProof) return false;
        recordSwitchDecision(SwitchDecision::VetoBlocked);
        finishProtectedAttemptVeto();
        return true;
    }
    const auto now = clock_.now();
    if (requireEgressProof && nextEgressPromotionAllowedAt_ &&
        now < *nextEgressPromotionAllowedAt_) return false;
    if (!requireEgressProof) pruneSwitchBudget();
    if (!requireEgressProof && automaticSwitches_.size() >= policy_.maxAutomaticSwitches) {
        recordSwitchDecision(SwitchDecision::BudgetBlocked);
        const auto failed = *activeCandidateIndex_;
        failedCandidateIndex_ = failed;
        forgetLastGoodIf(failed);
        if (!markCandidateCoolingDown(failed)) persistenceHealthy_ = false;
        finishTerminalFailure();
        return true;
    }
    const std::size_t oldCandidate = *activeCandidateIndex_;
    const TunnelHandle oldActive = *activeTunnelHandle_;
    const TunnelHandle reserve = *standbyTunnelHandle_;
    const std::size_t reserveCandidate = *standbyCandidateIndex_;

    lastSwitchReason_ = pendingSwitchReason_;
    ++switchSequence_;
    recordSwitchDecision(SwitchDecision::Promote, true);
    if (requireEgressProof) {
        nextEgressPromotionAllowedAt_ = now + EgressPromotionInterval;
    } else {
        enterBusyState(ConnectionState::Switching);
    }
    if (!requireEgressProof && protectedAttemptVetoed()) {
        recordSwitchDecision(SwitchDecision::VetoBlocked);
        finishProtectedAttemptVeto();
        return true;
    }
    egressOptimizationInProgress_ = requireEgressProof;
    const TunnelPromotionResult result = agent_.promoteStandby(oldActive, reserve);
    egressOptimizationInProgress_ = false;

    if (foreignVpnFailure(result.errorCode)) {
        if (result.protectedTerminal) {
            // The backend has already disposed both instances.
            activeTunnelHandle_.reset();
            standbyTunnelHandle_.reset();
            clearStandbyRuntime(StandbyState::Failed, triggerReason, result.errorCode);
        }
        finishForeignVpnConflict(result.errorCode);
        return true;
    }

    if (result.promoted && !result.protectedTerminal) {
        activeTunnelHandle_ = reserve;
        activeCandidateIndex_ = reserveCandidate;
        standbyTunnelHandle_.reset();
        standbyCandidateIndex_.reset();
        standbyPrepareStartedAt_.reset();
        standbyState_ = StandbyState::Unavailable;
        standbyUnavailableReason_ =
            StandbyUnavailableReason::NoEligibleCandidate;
        standbyErrorCode_.clear();
        if (protectedAttemptVetoed()) {
            forgetLastGoodIf(oldCandidate);
            finishProtectedAttemptVeto(requireEgressProof);
            return true;
        }
        markActiveGenerationStarted();
        promotedPeerAuthenticated_ = true;
        activeGenerationEstablished_ = true;
        activeSince_ = clock_.now();
        if (requireEgressProof) {
            // The reserve's owned native readiness survives route commitment.
            // Its egress proof chooses the optimization, never native liveness.
            failedCandidateIndex_.reset();
            lastOnlineCandidateId_ = candidates_[reserveCandidate].candidate.id;
            lastGoodCandidateIndex_ = reserveCandidate;
        } else {
            failedCandidateIndex_ = oldCandidate;
            candidates_[oldCandidate].cooldownUntil =
                clock_.now() + policy_.candidateCooldown;
            forgetLastGoodIf(oldCandidate);
        }
        lastErrorCode_.clear();
        consecutiveFailures_ = 0U;
        requestAttempts_ = 0U;
        requestReachedOnline_ = true;
        if (!requireEgressProof && lastOnlineCandidateId_ &&
            *lastOnlineCandidateId_ != candidates_[reserveCandidate].candidate.id) {
            automaticSwitches_.push_back(clock_.now());
            lastOnlineCandidateId_ = candidates_[reserveCandidate].candidate.id;
        }
        if (!persistState()) {
            handlePersistenceFailure();
            return true;
        }
        // The agent validated native readiness and the committed route/guard.
        // A missing public DNS/HTTPS proof cannot retire the promoted entry.
        state_ = ConnectionState::Online;
        const auto sample = activeTunnelHealth();
        lastHealthSample_ = sample;
        if (cancelRequested()) {
            finishTerminalFailure();
            return true;
        }
        onHealthSample(sample);
        return true;
    }

    if (result.protectedTerminal) {
        activeTunnelHandle_.reset();
        activeCandidateIndex_.reset();
        standbyTunnelHandle_.reset();
        standbyCandidateIndex_.reset();
        clearActiveSampleRuntime();
        standbyState_ = StandbyState::Failed;
        standbyUnavailableReason_ = triggerReason;
        standbyErrorCode_ = result.errorCode.empty()
            ? "standby_promotion_protected_terminal"
            : result.errorCode;
        lastErrorCode_ = standbyErrorCode_;
        finishTerminalFailure();
        return true;
    }

    if (!requireEgressProof && protectedAttemptVetoed()) {
        finishProtectedAttemptVeto();
        return true;
    }
    if (standbyCandidateIndex_.has_value()) {
        markStandbyCoolingDown(*standbyCandidateIndex_);
    }
    const bool reserveClean = tearDownStandbyTunnel();
    standbyState_ = StandbyState::Failed;
    standbyUnavailableReason_ =
        StandbyUnavailableReason::PromotionFailed;
    standbyErrorCode_ = result.errorCode.empty()
        ? "standby_promotion_failed"
        : result.errorCode;
    standbyPrepareStartedAt_.reset();
    nextStandbyPrepareAllowedAt_ =
        clock_.now() + StandbyPrepareBackoff;

    if (result.oldActiveRetained) {
        if (!reserveClean) {
            standbyCleanupDebt_ = true;
        }
        // Rollback proves restored configuration, not peer liveness. A new
        // active health sample must satisfy the normal readiness contract
        // before the controller can return to Online or clear failures.
        state_ = requireEgressProof ? ConnectionState::Online : ConnectionState::Degraded;
        consecutiveFailures_ = requireEgressProof ? 0U :
            (std::max)(consecutiveFailures_, std::size_t{1U});
        peerRxStall_.reset();
        // A rollback restores configuration, not this known-dead peer's
        // liveness. Continue into protected break-before-make on this event.
        return !knownDeadPeer;
    }

    activeTunnelHandle_.reset();
    activeCandidateIndex_.reset();
    clearActiveSampleRuntime();
    lastErrorCode_ = standbyErrorCode_;
    finishTerminalFailure();
    return true;
}

std::size_t FailoverController::attemptBudget() const noexcept
{
    // Once online: the first attempt plus as many replacements as one switch
    // window allows. Unlike that window, it survives network-scope changes.
    const std::size_t policyBudget = policy_.maxAutomaticSwitches + 1U;
    if (requestReachedOnline_) {
        return policyBudget;
    }
    // Never online yet: give up quickly and give the internet back.
    return (std::min)(policyBudget, InitialConnectAttemptLimit);
}

bool FailoverController::attemptPermitted()
{
    if (requestAttempts_ >= attemptBudget()) {
        return false;
    }
    return !attemptGate_ || attemptGate_();
}

FailoverController::AttemptOutcome
FailoverController::attemptAvailableCandidate(
    const bool settleIfExhausted)
{
    std::vector<bool> attempted(candidates_.size(), false);

    while (true) {
        // Check before selection as well: an empty/cooling plan under policy
        // restriction must not turn exhaustion into a guard release.
        if (protectedAttemptVetoed()) {
            finishProtectedAttemptVeto();
            return AttemptOutcome::Stopped;
        }
        state_ = ConnectionState::Selecting;
        const std::optional<std::size_t> candidateIndex = selectCandidate(attempted);

        if (!candidateIndex.has_value()) {
            DEVOUR_FAILOVER_TRACE(WARN, "code=462 event=connect_refused reason_code=1 reason=no_available_candidate total=%zu eligible=%zu attempts=%zu",
                candidates_.size(), eligibleCandidateCount(), requestAttempts_);
            if (settleIfExhausted) {
                finishTerminalFailure();
            }
            return AttemptOutcome::Exhausted;
        }

        // Asked before every attempt, also between the candidates of one
        // pass: a cancel or another VPN noticed while the previous attempt
        // ran must stop this one from starting.
        if (!attemptPermitted()) {
            DEVOUR_FAILOVER_TRACE(WARN, "code=463 event=connect_refused reason_code=4 reason=attempt_not_permitted attempts=%zu limit=%zu",
                requestAttempts_, attemptBudget());
            finishTerminalFailure();
            return AttemptOutcome::Stopped;
        }

        attempted[*candidateIndex] = true;
        ++requestAttempts_;
        requestEntries_.insert(candidates_[*candidateIndex].candidate.entryCode);
        const auto& protocol = candidates_[*candidateIndex].candidate.protocol;
        requestProtocols_.insert(protocol);
        attemptCandidateIndex_ = *candidateIndex;
        const auto& selectedCandidate = candidates_[*candidateIndex].candidate;
        DEVOUR_FAILOVER_TRACE(INFO, "code=460 event=connect_select candidate=%zu entry=%s protocol=%s attempt=%zu eligible=%zu",
            *candidateIndex, logToken(selectedCandidate.entryCode), logToken(selectedCandidate.protocol),
            requestAttempts_, eligibleCandidateCount());
        enterBusyState(ConnectionState::Connecting);

        const AgentConnectResult result =
            establishTunnel(candidates_[*candidateIndex].candidate);

        if (result.errorCode == "service_request_retired" ||
            (recoveryDecisionInterceptor_ && recoveryDecisionInterceptor_()))
            return AttemptOutcome::Stopped;

        // Cancelled while the attempt ran: whatever it brought up goes with
        // the request, before activation or the next candidate.
        if (cancelRequested()) {
            finishTerminalFailure();
            return AttemptOutcome::Stopped;
        }

        if (result.errorCode == ProtectedReplacementVetoError) {
            finishProtectedAttemptVeto(true);
            return AttemptOutcome::Stopped;
        }
        if (result.errorCode == ProtectedAttemptVetoError ||
            protectedAttemptVetoed()) {
            finishProtectedAttemptVeto();
            return AttemptOutcome::Stopped;
        }

        if (result.connected) {
            lastErrorCode_.clear();
            activeCandidateIndex_ = *candidateIndex;
            activeSince_ = clock_.now();
            consecutiveFailures_ = 0;
            return AttemptOutcome::Connected;
        }

        lastErrorCode_ = result.errorCode;
        DEVOUR_FAILOVER_TRACE(WARN, "code=461 event=connect_failed candidate=%zu reason_code=%u reason=%s",
            *candidateIndex, machineFailure(result.errorCode) ? 1U : 2U, logToken(result.errorCode));
        if (machineFailure(result.errorCode)) {
            if (foreignVpnFailure(result.errorCode) ||
                result.errorCode == "mobile_consent_denied" ||
                result.errorCode == "mobile_consent_revoked") {
                finishForeignVpnConflict(result.errorCode);
                return AttemptOutcome::Stopped;
            }
            // This is one machine-wide refusal, not N failed entries. Keep
            // the path history and allow a bounded retry after recovery.
            if (activeCandidateIndex_ && activeTunnelHandle_ &&
                activeTunnelHealth().isOnline()) {
                state_ = ConnectionState::Online;
            } else {
                finishTerminalFailure();
            }
            return AttemptOutcome::Stopped;
        }

        if (!activeCandidateIndex_.has_value()) {
            tearDownActiveTunnel();
        }
        forgetLastGoodIf(*candidateIndex);
        failedCandidateIndex_ = *candidateIndex;
        if (!markCandidateCoolingDown(*candidateIndex)) {
            handlePersistenceFailure();
            return AttemptOutcome::Exhausted;
        }
        state_ = ConnectionState::CoolingDown;
    }
}

std::optional<std::size_t> FailoverController::selectCandidate(
    const std::vector<bool>& attempted) const
{
    const auto now = clock_.now();

    const auto isAvailable =
        [&](const std::size_t index) {
            if (attempted[index]) {
                return false;
            }
            if (eligibleCandidateIds_.has_value() &&
                !eligibleCandidateIds_->contains(
                    candidates_[index].candidate.id)) {
                return false;
            }
            const auto cooldownUntil =
                candidates_[index].cooldownUntil;
            return !cooldownUntil.has_value() ||
                now >= *cooldownUntil;
        };

    // With only a few attempts before the connection has been online, spend
    // them on different entries (fault domains) before another protocol of an
    // entry that already failed.
    const auto freshEntry =
        [&](const std::size_t index) {
            return requestReachedOnline_ ||
                !requestEntries_.contains(
                    candidates_[index].candidate.entryCode);
        };
    const auto transportFamily = [](const std::string& protocol) -> std::string_view {
        const auto* descriptor = agent::findProtocolDescriptor(
            protocol == "wireguard" || protocol == "WireGuard" ? "wg_adaptive" : protocol);
        if (!descriptor) return {};
        switch (descriptor->engine) {
        case agent::ProtocolEngineKind::WireGuard:
        case agent::ProtocolEngineKind::AmneziaWireGuard:
        case agent::ProtocolEngineKind::Hysteria2: return "udp";
        case agent::ProtocolEngineKind::XrayReality: return "tcp";
        // OpenVPN's exact UDP/TCP configuration is opaque to this plan.
        case agent::ProtocolEngineKind::OpenVpn: return {};
        }
        return {};
    };
    const auto freshProtocol = [&](const std::size_t index) {
        if (requestProtocols_.empty()) return true;
        const auto& protocol = candidates_[index].candidate.protocol;
        const auto family = transportFamily(protocol);
        return !family.empty() && std::ranges::none_of(requestProtocols_,
            [&](const auto& tried) { return transportFamily(tried) == family; });
    };
    // First cover an independent entry with a different transport family,
    // then other independent entries, before repeating an already tried entry.
    for (const int tier : {0, 1, 2, 3}) {
        const auto preferred = [&](const std::size_t index) {
            return tier == 0 ? freshEntry(index) && freshProtocol(index)
                : tier == 1 ? freshProtocol(index)
                : tier == 2 ? freshEntry(index) : true;
        };
        if (lastGoodCandidateIndex_.has_value() &&
            isAvailable(*lastGoodCandidateIndex_) &&
            preferred(*lastGoodCandidateIndex_)) {
            return lastGoodCandidateIndex_;
        }

        for (std::size_t index = 0; index < candidates_.size(); ++index) {
            if (isAvailable(index) &&
                preferred(index)) {
                return index;
            }
        }
    }

    return std::nullopt;
}

void FailoverController::forgetLastGoodIf(
    const std::size_t candidateIndex) noexcept
{
    // Last-good is preferred over the manifest's priority order on the next
    // start. Only a path that reached Online earns that (onHealthSample); one
    // that has since failed - deadline, hard failure, refused connect - loses
    // it, so the next Start begins at the manifest's priority again. The
    // caller persists the change.
    if (lastGoodCandidateIndex_ == candidateIndex) {
        lastGoodCandidateIndex_.reset();
    }
}

bool FailoverController::markCandidateCoolingDown(
    const std::size_t candidateIndex)
{
    candidates_[candidateIndex].cooldownUntil = clock_.now() + policy_.candidateCooldown;
    candidates_[candidateIndex].connectivityRecoveryProbeEligible = connectivityFailure(lastErrorCode_);
    return persistState();
}

void FailoverController::pruneSwitchBudget()
{
    const auto windowStart = clock_.now() - policy_.switchWindow;
    std::erase_if(
        automaticSwitches_,
        [windowStart](const MonotonicTimePoint timestamp) {
            return timestamp < windowStart;
        });
}

bool FailoverController::retainHealthyCurrentPathAfterFailedReplacement(
    const std::size_t candidateIndex)
{
    candidates_[candidateIndex].cooldownUntil.reset();
    lastGoodCandidateIndex_ = candidateIndex;
    return persistState();
}

void FailoverController::enterOfflineProtected()
{
    // With warm standby the previous tunnel is deliberately kept up across a
    // switch attempt. If every candidate failed, it must not survive into
    // OfflineProtected, which promises that no tunnel is carrying traffic.
    tearDownActiveTunnel();
    activeCandidateIndex_.reset();
    state_ = ConnectionState::OfflineProtected;
}

void FailoverController::finishProtectedAttemptVeto(
    const bool observeRetainedActive)
{
    nextAutomaticRecovery_.reset();
    reconnectOnNetworkAvailable_ = false;
    // A prepare aborted before activation may have retained the old path.
    // Re-observe it: the earlier state/sample cannot prove that it is online.
    if (observeRetainedActive && activeCandidateIndex_.has_value() &&
        activeTunnelHandle_.has_value()) {
        const auto sample = activeTunnelHealth();
        lastHealthSample_ = sample;
        if (sample.isOnline() &&
            retainHealthyCurrentPathAfterFailedReplacement(
                *activeCandidateIndex_)) {
            state_ = ConnectionState::Online;
            consecutiveFailures_ = 0U;
            return;
        }
    }
    if (activeCandidateIndex_.has_value()) {
        const auto failedCandidate = *activeCandidateIndex_;
        failedCandidateIndex_ = failedCandidate;
        forgetLastGoodIf(failedCandidate);
        if (!markCandidateCoolingDown(failedCandidate)) {
            persistenceHealthy_ = false;
        }
    }
    (void)tearDownStandbyTunnel();
    tearDownActiveTunnel();
    activeCandidateIndex_.reset();
    consecutiveFailures_ = 0U;
    // Retain the live protected-reconnect guard and the separate own-source
    // transition guard. Neither predicate installs protection or retry intent.
    if (!retainProtectionOnFailure_ && !retainProtectionOnRefusal() &&
        agent_.isKillSwitchEnabled()) agent_.disableKillSwitch();
    state_ = agent_.isKillSwitchEnabled()
        ? ConnectionState::OfflineProtected
        : ConnectionState::Disconnected;
}

void FailoverController::finishTerminalFailure()
{
    if (protectedAttemptVetoed()) {
        finishProtectedAttemptVeto();
        return;
    }
    (void)tearDownStandbyTunnel();
    tearDownActiveTunnel();
    activeCandidateIndex_.reset();
    consecutiveFailures_ = 0U;
    const bool retainGuard = retainProtectionOnRefusal();
    if (!retainProtectionOnFailure_ && !retainGuard) agent_.disableKillSwitch();
    state_ = agent_.isKillSwitchEnabled()
        ? ConnectionState::OfflineProtected
        : ConnectionState::Disconnected;
    if (!retainGuard && !cancelRequested() && (!attemptGate_ || attemptGate_())) {
        scheduleAutomaticRecovery();
    } else {
        reconnectOnNetworkAvailable_ = false;
        nextAutomaticRecovery_.reset();
    }
}

void FailoverController::finishForeignVpnConflict(std::string errorCode)
{
    // Candidate switches cannot change a foreign machine-wide route/policy.
    // Leave path history intact and require a new explicit Connect/Retry once
    // the user has resolved the conflict, including after network events.
    lastErrorCode_ = std::move(errorCode);
    reconnectOnNetworkAvailable_ = false;
    nextAutomaticRecovery_.reset();
    automaticRecoveryDelay_ = std::chrono::seconds(3);
    (void)tearDownStandbyTunnel();
    tearDownActiveTunnel();
    activeCandidateIndex_.reset();
    consecutiveFailures_ = 0U;
    if (!retainProtectionOnFailure_) agent_.disableKillSwitch();
    state_ = agent_.isKillSwitchEnabled()
        ? ConnectionState::OfflineProtected
        : ConnectionState::Disconnected;
}

void FailoverController::handlePersistenceFailure()
{
    // Last-good and cooldown data are advisory. Preserve authenticated agent
    // ownership and the live path; do not turn a cache failure into an outage.
    persistenceHealthy_ = false;
}

void FailoverController::scheduleAutomaticRecovery()
{
    if (!reconnectOnNetworkAvailable_ || candidates_.empty() || protectedAttemptVetoed()) return;
    nextAutomaticRecovery_ = clock_.now() + automaticRecoveryDelay_;
    automaticRecoveryDelay_ = (std::min)(automaticRecoveryDelay_ * 2,
        std::chrono::seconds(30));
}

void FailoverController::resetNetworkScopedRuntime()
{
    for (CandidateRuntime& runtime : candidates_) {
        runtime.cooldownUntil.reset();
        runtime.connectivityRecoveryProbeEligible = false;
        runtime.standbyCooldownUntil.reset();
    }
    automaticSwitches_.clear();
    lastGoodCandidateIndex_.reset();
    consecutiveFailures_ = 0U;
    clearActiveSampleRuntime();
}

bool FailoverController::restorePersistentState()
{
    try {
        return restoreHints();
    } catch (...) {
        return false;
    }
}

bool FailoverController::restoreHints()
{
    if (stateStore_ == nullptr) {
        return true;
    }
    if (!stateContext_.has_value() ||
        sessionTimeSource_ == nullptr) {
        return false;
    }

    const auto timeNow = currentSessionTime();
    if (!timeNow.has_value()) {
        return false;
    }

    const FailoverStateLoadResult loaded =
        stateStore_->load(*stateContext_);
    if (loaded.status == FailoverStateLoadStatus::NotFound) {
        if (loaded.revision != 0U || loaded.state.has_value()) {
            return false;
        }
        stateRevision_ = 0U;
        lastObservedSessionTime_ = timeNow;
        persistenceHealthy_ = true;
        return true;
    }
    if (loaded.status != FailoverStateLoadStatus::Loaded ||
        loaded.revision == 0U || !loaded.state.has_value() ||
        !isStructurallyValidPersistedFailoverState(*loaded.state)) {
        return false;
    }
    if (timeNow->sessionAnchorId !=
            loaded.state->writtenAt.sessionAnchorId ||
        timeNow->monotonicMilliseconds <
            loaded.state->writtenAt.monotonicMilliseconds) {
        // A new Windows logon (or an elapsed-clock reset) invalidates hints,
        // not the signed profile. Retain the CAS revision to replace only the
        // authenticated record we just loaded on the next successful write.
        resetNetworkScopedRuntime();
        stateRevision_ = loaded.revision;
        lastObservedSessionTime_ = timeNow;
        persistenceHealthy_ = true;
        return true;
    }

    const std::uint64_t elapsedMilliseconds =
        timeNow->monotonicMilliseconds -
        loaded.state->writtenAt.monotonicMilliseconds;
    const std::uint64_t elapsed =
        elapsedMilliseconds / 1'000U;
    const auto maximumCooldown =
        static_cast<std::uint64_t>(policy_.candidateCooldown.count());
    const auto switchWindowSeconds =
        static_cast<std::uint64_t>(
            std::chrono::duration_cast<std::chrono::seconds>(
                policy_.switchWindow)
                .count());

    std::vector<std::pair<std::size_t, std::uint64_t>>
        restoredCooldowns;
    restoredCooldowns.reserve(
        loaded.state->candidateCooldowns.size());
    for (const auto& cooldown :
         loaded.state->candidateCooldowns) {
        const auto index =
            candidateIndexById(cooldown.candidateId);
        if (!index.has_value() ||
            cooldown.remainingSeconds > maximumCooldown) {
            return false;
        }
        if (cooldown.remainingSeconds > elapsed) {
            restoredCooldowns.emplace_back(
                *index,
                cooldown.remainingSeconds - elapsed);
        }
    }

    std::vector<std::uint64_t> restoredSwitchAges;
    restoredSwitchAges.reserve(
        loaded.state->automaticSwitchAgesSeconds.size());
    for (const std::uint64_t storedAge :
         loaded.state->automaticSwitchAgesSeconds) {
        if (storedAge >
            (std::numeric_limits<std::uint64_t>::max)() -
                elapsed) {
            return false;
        }
        const std::uint64_t age = storedAge + elapsed;
        if (age <= switchWindowSeconds) {
            restoredSwitchAges.push_back(age);
        }
    }
    if (restoredSwitchAges.size() >
        policy_.maxAutomaticSwitches) {
        return false;
    }

    std::optional<std::size_t> restoredLastGood;
    if (loaded.state->lastGoodCandidateId.has_value()) {
        restoredLastGood = candidateIndexById(
            *loaded.state->lastGoodCandidateId);
        if (!restoredLastGood.has_value()) {
            return false;
        }
    }

    resetNetworkScopedRuntime();
    const MonotonicTimePoint monotonicNow = clock_.now();
    for (const auto& [index, remaining] :
         restoredCooldowns) {
        candidates_[index].cooldownUntil =
            monotonicNow + std::chrono::seconds(remaining);
    }
    for (const std::uint64_t age : restoredSwitchAges) {
        automaticSwitches_.push_back(
            monotonicNow - std::chrono::seconds(age));
    }
    lastGoodCandidateIndex_ = restoredLastGood;
    stateRevision_ = loaded.revision;
    lastObservedSessionTime_ = timeNow;
    persistenceHealthy_ = true;
    return true;
}

bool FailoverController::persistState()
{
    // Optional-cache errors never escape into tunnel control. A conflict or
    // unreadable record is left untouched, while this session uses RAM hints.
    if (!persistenceHealthy_) return true;
    try {
        if (!persistHints()) handlePersistenceFailure();
    } catch (...) {
        handlePersistenceFailure();
    }
    return true;
}

bool FailoverController::persistHints()
{
    if (stateStore_ == nullptr) {
        return true;
    }
    if (!persistenceHealthy_ || !stateContext_.has_value() ||
        sessionTimeSource_ == nullptr) {
        return false;
    }

    const auto timeNow = currentSessionTime();
    if (!timeNow.has_value() ||
        (lastObservedSessionTime_.has_value() &&
         (timeNow->sessionAnchorId !=
              lastObservedSessionTime_->sessionAnchorId ||
          timeNow->monotonicMilliseconds <
              lastObservedSessionTime_->
                  monotonicMilliseconds))) {
        return false;
    }

    pruneSwitchBudget();
    const MonotonicTimePoint monotonicNow = clock_.now();
    PersistedFailoverState snapshot{
        .writtenAt = *timeNow,
    };
    snapshot.candidateCooldowns.reserve(candidates_.size());
    for (const CandidateRuntime& runtime : candidates_) {
        if (!runtime.cooldownUntil.has_value() ||
            *runtime.cooldownUntil <= monotonicNow) {
            continue;
        }
        const auto remaining =
            std::chrono::ceil<std::chrono::seconds>(
                *runtime.cooldownUntil - monotonicNow)
                .count();
        if (remaining <= 0) {
            continue;
        }
        snapshot.candidateCooldowns.push_back({
            .candidateId = runtime.candidate.id,
            .remainingSeconds =
                static_cast<std::uint64_t>(remaining),
        });
    }

    snapshot.automaticSwitchAgesSeconds.reserve(
        automaticSwitches_.size());
    for (const MonotonicTimePoint timestamp :
         automaticSwitches_) {
        if (timestamp > monotonicNow) {
            return false;
        }
        const auto age =
            std::chrono::duration_cast<std::chrono::seconds>(
                monotonicNow - timestamp)
                .count();
        snapshot.automaticSwitchAgesSeconds.push_back(
            static_cast<std::uint64_t>(age));
    }
    if (lastGoodCandidateIndex_.has_value()) {
        snapshot.lastGoodCandidateId =
            candidates_[*lastGoodCandidateIndex_].candidate.id;
    }
    if (!isStructurallyValidPersistedFailoverState(snapshot)) {
        return false;
    }

    const FailoverStateSaveResult saved =
        stateStore_->save(
            *stateContext_, stateRevision_, snapshot);
    if (saved.status != FailoverStateSaveStatus::Saved ||
        saved.revision == 0U ||
        saved.revision <= stateRevision_) {
        return false;
    }

    stateRevision_ = saved.revision;
    lastObservedSessionTime_ = timeNow;
    return true;
}

std::optional<FailoverSessionTimePoint>
FailoverController::currentSessionTime() const noexcept
{
    if (sessionTimeSource_ == nullptr) {
        return std::nullopt;
    }
    try {
        auto timePoint = sessionTimeSource_->sample();
        if (!timePoint.has_value() ||
            !isValidFailoverSessionTimePoint(*timePoint)) {
            return std::nullopt;
        }
        return timePoint;
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<std::size_t>
FailoverController::candidateIndexById(
    const std::string_view candidateId) const noexcept
{
    for (std::size_t index = 0; index < candidates_.size(); ++index) {
        if (candidates_[index].candidate.id == candidateId) {
            return index;
        }
    }
    return std::nullopt;
}

} // namespace devour::failover
