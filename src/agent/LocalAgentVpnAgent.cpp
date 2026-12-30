#include "agent/LocalAgentVpnAgent.h"

#include "agent/ProtocolDescriptor.h"
#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticSpan.h"

#include <algorithm>
#include <array>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace devour::agent {
void LocalAgentVpnAgent::cancelPendingConnect() noexcept
{
    // This is intentionally the only cross-thread operation on the bridge.
    // The IPC client owns its independently synchronized cancellation lane.
    try { (void)client_.cancelConnect(); } catch (...) { }
}

void LocalAgentVpnAgent::retireExcludedPendingConnect(const std::unordered_set<std::string>& eligible)
{
    if (retiredConnectCleanupPending_ || !pendingConnect_ ||
        eligible.contains(pendingConnect_->selection.candidateId)) return;
    recoveryCleanupSelection_ = pendingConnect_->selection;
    retiredConnectCleanupPending_ = true;
    stopCleanupPending_ = true;
}

void LocalAgentVpnAgent::retryRetiredConnectCleanup()
{
    if (!retiredConnectCleanupPending_) return;
    const diagnostics::RequestDeadlineScope cleanupDeadline(
        diagnostics::SpanClock::now() + std::chrono::seconds{4});
    disconnect(true);
}

void LocalAgentVpnAgent::setReconnectAuthority(std::optional<protection::Generation> authority) noexcept
{
    // A local request snapshot, set while the serial bridge is quiescent.
    // Already dispatched operations retain their captured authority below.
    reconnectAuthority_ = std::move(authority);
}

namespace {

// The service answered and cannot hold a reserve. Any other error, including a
// broken-off handshake, only means that it could not be asked.
[[nodiscard]] constexpr bool standbyCapabilitiesRefused(const LocalAgentError error) noexcept
{
    return error == LocalAgentError::CapabilityUnavailable ||
        error == LocalAgentError::ProtocolVersionMismatch;
}

[[nodiscard]] std::string knownProtectionFailure(const std::string_view code)
{
    // The IPC adapter supplies only these fixed enum-derived names. Never
    // promote arbitrary driver/process text over a typed error into the UI.
    static constexpr std::array<std::string_view, 19> Known{
        "protection_unavailable", "protection_unauthorized", "protection_machine_busy",
        "protection_stale_generation", "protection_idempotency_conflict",
        "protection_invalid_duration", "protection_strict_pause_unavailable",
        "protection_clock_untrusted", "protection_profile_expired",
        "protection_cleanup_required", "protection_durable_write_required",
        "protection_native_stage_mismatch", "protection_recovery_required",
        "protection_safe_mode_active", "protection_codec_invalid", "protection_overflow",
        "protection_startup_dns_cleanup_required", "protection_startup_guard_cleanup_required",
        "protection_startup_tunnel_cleanup_required",
    };
    if (std::ranges::find(Known, code) == Known.end()) return {};
    if (code == "protection_machine_busy") return "machine_busy";
    if (code == "protection_cleanup_required") return "cleanup_required";
    if (code == "protection_clock_untrusted") return "clock_untrusted";
    if (code == "protection_profile_expired") return "profile_expired";
    return std::string(code);
}

[[nodiscard]] bool knownNativeFailure(const std::string_view code) noexcept
{
    static constexpr std::array<std::string_view, 14U> Known{
        "engine_exited", "engine_start_failure", "driver_upgrade_required",
        "foreign_vpn_full_tunnel", "foreign_vpn_transport_unsupported",
        "foreign_vpn_transport_untrusted", "foreign_vpn_inventory_unavailable",
        "direct_lan_choice_unavailable", "direct_lan_snapshot_unavailable",
        "connect_deadline_exceeded", "unauthorized", "certificate_pin_failure",
        "adapter_operation_timeout", "userspace_retirement_debt"};
    return std::ranges::find(Known, code) != Known.end();
}

[[nodiscard]] bool knownProbeDiagnostic(const std::string_view code) noexcept
{
    static constexpr std::array<std::string_view, 7U> Known{
        "egress_probe_failed", "xray_probe_connect_failed", "xray_probe_send_failed",
        "xray_probe_receive_failed", "xray_probe_tls_failed", "xray_probe_proxy_failed",
        "xray_probe_response_invalid"};
    return std::ranges::find(Known, code) != Known.end();
}

[[nodiscard]] failover::HealthSnapshot legacyProbeDiagnostic(const std::string_view code)
{
    // A 0.4.3 service omits native evidence on this diagnostic error. Preserve
    // Unknown, including across repeated reads; only an established owned
    // controller path may retain it. This cannot authenticate a new path.
    failover::HealthSnapshot unknown;
    unknown.telemetryAvailable = false;
    unknown.peerStatisticsAvailable = false;
    unknown.errorCode = code;
    unknown.egressCheckFailed = true;
    return unknown;
}

[[nodiscard]] std::string resultErrorCode(
    const LocalAgentSessionResult& result)
{
    if (auto code = knownProtectionFailure(result.adapterErrorCode); !code.empty()) return code;
    if (knownNativeFailure(result.adapterErrorCode) || knownProbeDiagnostic(result.adapterErrorCode))
        return result.adapterErrorCode;
    if (result.error != LocalAgentError::None) {
        return std::string(localAgentErrorCode(result.error));
    }
    if (result.sessionError !=
        LocalAgentSessionError::None) {
        return std::string(
            localAgentSessionErrorCode(
                result.sessionError));
    }
    return "session_state_mismatch";
}

[[nodiscard]] failover::HealthSnapshot nativeFailureHealth(const std::string_view code)
{
    auto failure = failover::HealthSnapshot::hardFailureSample();
    if (knownNativeFailure(code)) failure.errorCode = code;
    return failure;
}

[[nodiscard]] bool sameCandidateInNewerProfile(
    const LocalAgentSessionSelection& known,
    const LocalAgentSessionSelection& observed) noexcept
{
    return known.profileId == observed.profileId && known.deviceId == observed.deviceId &&
        known.candidateId == observed.candidateId && known.manifestVersion < observed.manifestVersion;
}

// The service keeps a tunnel whose server and credentials a profile refresh
// repeats, and reports that same generation under the newer version.
[[nodiscard]] bool keptAcrossRefresh(
    const std::optional<LocalAgentTunnelIdentity>& known,
    const LocalAgentTunnelIdentity& observed) noexcept
{
    return known && known->generation != 0U && known->generation == observed.generation &&
        (known->interfaceId == 0U || known->interfaceId == observed.interfaceId) &&
        sameCandidateInNewerProfile(known->selection, observed.selection);
}

template<class Result>
[[nodiscard]] std::string standbyErrorCode(const Result& result)
{
    if (result.status.detailCode == StandbyProfileSuperseded) return result.status.detailCode;
    if (auto code = knownProtectionFailure(result.adapterErrorCode); !code.empty()) return code;
    if (knownNativeFailure(result.adapterErrorCode) || knownProbeDiagnostic(result.adapterErrorCode) ||
        result.adapterErrorCode == "observation_failure")
        return result.adapterErrorCode;
    if (result.error != LocalAgentError::None) {
        return std::string(localAgentErrorCode(result.error));
    }
    if (result.sessionError != LocalAgentSessionError::None) {
        return std::string(
            localAgentSessionErrorCode(result.sessionError));
    }
    if (!result.adapterErrorCode.empty()) {
        return result.adapterErrorCode;
    }
    if (!result.status.detailCode.empty()) {
        return result.status.detailCode;
    }
    return "standby_state_mismatch";
}

[[nodiscard]] std::string standbyErrorCode(
    const LocalAgentPromotionResult& result)
{
    if (result.status.detailCode == StandbyProfileSuperseded) return result.status.detailCode;
    if (auto code = knownProtectionFailure(result.adapterErrorCode); !code.empty()) return code;
    if (knownNativeFailure(result.adapterErrorCode) || knownProbeDiagnostic(result.adapterErrorCode))
        return result.adapterErrorCode;
    if (result.error != LocalAgentError::None) {
        return std::string(localAgentErrorCode(result.error));
    }
    if (result.sessionError != LocalAgentSessionError::None) {
        return std::string(
            localAgentSessionErrorCode(result.sessionError));
    }
    if (!result.adapterErrorCode.empty()) {
        return result.adapterErrorCode;
    }
    if (!result.status.detailCode.empty()) {
        return result.status.detailCode;
    }
    return "standby_state_mismatch";
}

[[nodiscard]] bool completedStandbyRollback(
    const LocalAgentPromotionResult& result,
    const LocalAgentTunnelIdentity& expectedActive) noexcept
{
    // The named-pipe client exposes a payload only after the ACK receipt.
    // Semantic promotion failure is final when rollback has durably retained
    // this active identity and removed its reserve; it must not be retried.
    return result.error == LocalAgentError::None &&
        result.sessionError != LocalAgentSessionError::None &&
        !result.promoted && !result.protectedTerminal &&
        result.rollbackAttempted && result.rollbackSucceeded && result.oldActiveRetained &&
        result.status.state == LocalAgentStandbyState::Empty && !result.status.reserve &&
        result.status.active && (*result.status.active == expectedActive ||
            keptAcrossRefresh(expectedActive, *result.status.active));
}

[[nodiscard]] bool canRequestProtectionRelease(
    const LocalAgentSessionResult& result) noexcept
{
    return result.error == LocalAgentError::None &&
        result.state == LocalAgentConnectionState::Disconnected &&
        !result.selection.has_value();
}

[[nodiscard]] const ProtocolDescriptor* descriptorFor(
    const failover::Candidate& candidate) noexcept
{
    return findProtocolDescriptor(candidate.protocol);
}

[[nodiscard]] bool isAmneziaWireGuardProtocol(
    const failover::Candidate& candidate) noexcept
{
    const auto* descriptor = descriptorFor(candidate);
    return descriptor != nullptr &&
        descriptor->engine == ProtocolEngineKind::AmneziaWireGuard;
}

[[nodiscard]] failover::PathState pathStateForStandby(
    const LocalAgentStandbyState state,
    const std::optional<LocalAgentTunnelIdentity>& identity) noexcept
{
    switch (state) {
    case LocalAgentStandbyState::Ready:
        return identity.has_value() && identity->interfaceId != 0U
            ? failover::PathState::Ready
            : failover::PathState::Preparing;
    case LocalAgentStandbyState::Preparing:
        return failover::PathState::Preparing;
    case LocalAgentStandbyState::Promoting:
        return failover::PathState::Draining;
    case LocalAgentStandbyState::ProtectedTerminal:
        return failover::PathState::Failed;
    case LocalAgentStandbyState::Dropping:
    case LocalAgentStandbyState::Empty:
    case LocalAgentStandbyState::Unavailable:
        return failover::PathState::Stopped;
    }
    return failover::PathState::Failed;
}

[[nodiscard]] bool isFullIdentity(
    const LocalAgentTunnelIdentity& identity) noexcept
{
    return isValidLocalAgentTunnelIdentity(identity, true);
}

} // namespace

LocalAgentVpnAgent::LocalAgentVpnAgent(
    LocalAgentVpnProfileBinding profile,
    ILocalAgentClient& client,
    client::IRequestIdGenerator& operationIds,
    std::function<std::chrono::steady_clock::time_point()> healthClock)
    : profile_(std::move(profile)),
      client_(client),
      operationIds_(operationIds),
      healthClock_(healthClock ? std::move(healthClock) : [] { return std::chrono::steady_clock::now(); })
{
    if (profile_.profileId.empty() ||
        profile_.deviceId.empty() ||
        profile_.manifestVersion == 0U) {
        throw std::invalid_argument(
            "invalid local-agent VPN profile binding");
    }
}

void LocalAgentVpnAgent::enableKillSwitch()
{
    // This is a failover-policy intent. The privileged adapter owns the
    // actual WFP guard and will not report Connected before guarded commit.
    protectionEnabled_ = true;
}

void LocalAgentVpnAgent::disableKillSwitch()
{
    // An explicit release never replays a connect whose answer was lost:
    // stopping must not bring a tunnel up first.
    if (stopCleanupPending_ || hasStandbyStopDebt()) {
        disconnect();
        if (stopCleanupPending_ || hasStandbyStopDebt()) {
            return;
        }
    }
    if (!resolvePendingDisconnect()) {
        return;
    }
    lastResult_ = client_.sessionStatus();
    applyObservedState(lastResult_);
    if (lastResult_.error == LocalAgentError::None &&
        (lastResult_.state == LocalAgentConnectionState::Connected ||
         lastResult_.state == LocalAgentConnectionState::CleanupRequired)) {
        // A session the caller holds no tunnel handle for: that lost connect,
        // one the service applied although the caller saw it fail, or a
        // teardown that ended in CleanupRequired after the caller already
        // discarded its handle. End it in the service (a DisconnectSession
        // also retries the cleanup) before any release is considered; the
        // release below still requires a confirmed clean Disconnected.
        disconnect();
        if (pendingDisconnectKey_.has_value() ||
            pendingStandbyDrop_.has_value() ||
            reserve_.has_value()) {
            return;
        }
        lastResult_ = client_.sessionStatus();
        applyObservedState(lastResult_);
    }
    if (!canRequestProtectionRelease(lastResult_) ||
        reserve_.has_value() || pendingStandbyDrop_.has_value() ||
        pendingStandbyPrepare_.has_value() ||
        pendingStandbyPromotion_.has_value()) {
        return;
    }
    // Confirmed clean: no lost connect left a session behind.
    pendingConnect_.reset();
    active_.reset();
    retired_.clear();
    if (!pendingReleaseProtectionKey_.has_value()) {
        pendingReleaseProtectionKey_ =
            nextIdempotencyKey("release-protection:");
    }
    if (resolvePendingReleaseProtection()) {
        protectionEnabled_ = false;
    }
}

bool LocalAgentVpnAgent::adoptServiceOwnedCleanup(const bool retainPrimary, const bool protectedState)
{
    if (!retainPrimary && activeHealthUnavailable_ && activeHealthUnavailable_->outageExpired) {
        // Reserve requests that the lost service never answered must not hold
        // the old connection on screen. The next adopted session discovers its
        // reserve and its primary anew, whatever became of these requests.
        pendingStandbyPrepare_.reset();
        pendingStandbyDrop_.reset();
        pendingStandbyPromotion_.reset();
    }
    // A service-owned transition is admitted only while the GUI's calls are
    // quiescent. Unresolved GUI receipts are not discarded by a status read.
    if (pendingConnect_ || pendingDisconnectKey_ || pendingReleaseProtectionKey_ || pendingStandbyPrepare_ ||
        pendingStandbyDrop_ || pendingStandbyPromotion_ || stopCleanupPending_) return false;
    reserve_.reset(); retired_.clear();
    if (!retainPrimary) { active_.reset(); activeCandidateId_.reset(); }
    protectionEnabled_ = protectedState;
    lastResult_ = {.state = LocalAgentConnectionState::Disconnected};
    return true;
}

bool LocalAgentVpnAgent::isKillSwitchEnabled() const
{
    return protectionEnabled_;
}

bool LocalAgentVpnAgent::adoptServiceSession(const LocalAgentSessionResult& result,
    const std::vector<failover::Candidate>& candidates)
{
    return adoptServiceSession(result, candidates, std::nullopt);
}

bool LocalAgentVpnAgent::adoptServiceSession(const LocalAgentSessionResult& result,
    const std::vector<failover::Candidate>& candidates,
    const std::optional<protection::Generation> generation)
{
    if (pendingConnect_ || pendingDisconnectKey_ || pendingReleaseProtectionKey_ || pendingStandbyPrepare_ ||
        pendingStandbyDrop_ || pendingStandbyPromotion_ || stopCleanupPending_ || !result.succeeded() ||
        result.state != LocalAgentConnectionState::Connected || !result.selection ||
        result.selection->profileId != profile_.profileId || result.selection->deviceId != profile_.deviceId) return false;
    // The service keeps a healthy primary on its older version when a refresh
    // changes only its credentials. This client may take back exactly the
    // session it had before; any other session needs the current version.
    const bool previouslyOwned = (active_ && active_->selection == result.selection) ||
        (activeHealthUnavailable_ && activeHealthUnavailable_->selection == *result.selection);
    if (result.selection->manifestVersion != profile_.manifestVersion &&
        !(previouslyOwned && result.selection->manifestVersion < profile_.manifestVersion)) return false;
    const auto candidate = std::ranges::find(candidates, result.selection->candidateId, &failover::Candidate::id);
    if (candidate == candidates.end() || !descriptorFor(*candidate)) return false;
    const bool generationChanged = generation && observedServiceGeneration_ &&
        *generation != *observedServiceGeneration_;
    const bool selectionChanged = (active_ && active_->selection != result.selection) ||
        (activeHealthUnavailable_ && activeHealthUnavailable_->selection != *result.selection);
    if (generationChanged || selectionChanged) activeHealthUnavailable_.reset();
    if (generationChanged) {
        // The new service lifetime confirms its reserve support itself.
        standbyCapabilitiesExpires_ = {};
        standbyCapabilitiesRetryAt_ = {};
    }
    if (selectionChanged) observedServiceGeneration_.reset();
    if (generation) observedServiceGeneration_ = generation;
    reserveHealthUnavailable_.reset();
    // A restarted client or service may have different standby receipts.
    // Discover the live slot through deferred maintenance after primary proof.
    reserve_.reset();
    serviceStandbyDiscoveryPending_ = true;
    retired_.clear();
    for (const auto& entry : candidates) candidateProtocols_[entry.id] = entry.protocol;
    // Re-reading Connected proves ownership, not fresh health. Preserve the
    // local handle and the original unknown-health deadline for this lifetime,
    // including after presentation cleanup has retired the previous handle.
    if (generationChanged || selectionChanged) {
        active_.reset();
        activeCandidateId_.reset();
    }
    lastResult_ = result;
    applyObservedState(lastResult_);
    protectionEnabled_ = true;
    return active_.has_value();
}

bool LocalAgentVpnAgent::setConnectionSplitTunnelPolicy(SplitTunnelPolicy policy)
{
    if (!isValidSplitTunnelPolicy(policy)) return false;
    if (policy.mode == SplitTunnelMode::Include || !policy.domains.empty() || policy.applicationsMode != SplitTunnelMode::Off) {
        const auto capabilities = client_.capabilities();
        if (((policy.mode == SplitTunnelMode::Include || !policy.domains.empty()) && !capabilities.inverseSplitTunnelAvailable) ||
            (policy.applicationsMode != SplitTunnelMode::Off && !capabilities.applicationSplitTunnelAvailable)) return false;
        if (policy.applicationsMode != SplitTunnelMode::Off) applicationSplitCapabilities_ = capabilities;
    }
    if (policy.applicationsMode == SplitTunnelMode::Off) applicationSplitCapabilities_.reset();
    connectionSplitPolicy_ = std::move(policy);
    return true;
}

failover::CandidatePreference LocalAgentVpnAgent::candidatePreference(const failover::Candidate& candidate) const
{
    return candidatePreference(candidate, connectionSplitPolicy_.applicationsMode != SplitTunnelMode::Off);
}

failover::CandidatePreference LocalAgentVpnAgent::candidatePreference(
    const failover::Candidate& candidate, const bool applicationPolicyActive) const
{
    using failover::CandidatePreference;
    if (!applicationPolicyActive) return CandidatePreference::Normal;
    if (applicationSplitCapabilities_) {
        if (!applicationSplitTunnelProtocolAdvertised(*applicationSplitCapabilities_, candidate.protocol))
            return CandidatePreference::Incompatible;
        if (candidate.protocol == "wg_adaptive" &&
            !applicationSplitTunnelProtocolAdvertised(*applicationSplitCapabilities_, "amneziawg"))
            return CandidatePreference::Preferred;
        return CandidatePreference::Normal;
    }
    // First selection can run before capability negotiation. Keep the
    // legacy WG preference until the exact capabilities become known.
    if (candidate.protocol == "wg_adaptive") return CandidatePreference::Preferred;
    return applicationSplitTunnelProtocolSupported(candidate.protocol)
        ? CandidatePreference::Normal : CandidatePreference::Incompatible;
}

std::string_view LocalAgentVpnAgent::applicationProtocolError(const std::string_view protocol) const noexcept
{
    if (connectionSplitPolicy_.applicationsMode == SplitTunnelMode::Off) return {};
    if (applicationSplitCapabilities_ && applicationSplitTunnelProtocolAdvertised(*applicationSplitCapabilities_, protocol))
        return {};
    return protocol == "amneziawg" ? "application_split_amneziawg_unsupported" : "application_split_protocol_unavailable";
}

bool LocalAgentVpnAgent::adoptExplicitOwnerRelease(const ProtectionSnapshot& snapshot)
{
    if (!validProtectionSnapshot(snapshot) || !snapshot.available ||
        snapshot.error != protection::ProtectionError::None ||
        snapshot.phase != protection::ProtectionPhase::IdleOpen ||
        (snapshot.observed != ProtectionObservation::Open &&
            snapshot.observed != ProtectionObservation::Absent &&
            !(snapshot.mode == protection::ProtectionMode::NoBlocking &&
                snapshot.observed == ProtectionObservation::Unknown)) ||
        snapshot.lanRestoreRequired) return false;

    // The caller just completed authenticated typed ReleaseOwnedProtection.
    // That completion proves Stop released internet, even when optional WFP
    // observation remains Unknown in NoBlocking. The native service owns any
    // remaining retirement/cleanup. Retire old GUI receipts here because
    // replaying a lost response could recreate a stopped operation.
    pendingConnect_.reset();
    pendingDisconnectKey_.reset();
    recoveryCleanupSelection_.reset();
    pendingRecoveryDisconnect_.reset();
    pendingReleaseProtectionKey_.reset();
    pendingStandbyPrepare_.reset();
    pendingStandbyDrop_.reset();
    pendingStandbyPromotion_.reset();
    active_.reset();
    reserve_.reset();
    retired_.clear();
    activeCandidateId_.reset();
    candidateProtocols_.clear();
    activeHealthUnavailable_.reset();
    observedServiceGeneration_.reset();
    serviceStandbyDiscoveryPending_ = false;
    reserveHealthUnavailable_.reset();
    lastStandbyError_.clear();
    standbyCapabilitiesCache_.reset();
    standbyCapabilitiesExpires_ = {};
    standbyCapabilitiesRetryAt_ = {};
    standbyCapabilitiesRetryAttempt_ = 0U;
    stopCleanupPending_ = false;
    retiredConnectCleanupPending_ = false;
    protectionEnabled_ = false;
    lastResult_ = {.state = LocalAgentConnectionState::Disconnected};
    return true;
}

failover::AgentConnectResult LocalAgentVpnAgent::connect(
    const failover::Candidate& candidate)
{
    if (const auto error = applicationProtocolError(candidate.protocol); !error.empty())
        return failover::AgentConnectResult::failure(std::string(error));
    if (connectionSplitPolicy_.routingRulesEnabled && !routingRulesProtocolSupported(candidate.protocol))
        return failover::AgentConnectResult::failure("routing_rules_protocol_unavailable");
    retryRetiredConnectCleanup();
    if (retiredConnectCleanupPending_) return failover::AgentConnectResult::failure("stop_cleanup_pending");
    if (stopCleanupPending_) {
        // Standby receipts are a generation barrier. Only explicit all-role
        // Stop/release may retire those debts; starting a new generation must
        // not silently consume another observation and discard their handles.
        if (hasStandbyStopDebt()) return failover::AgentConnectResult::failure("stop_cleanup_pending");
        // A service restart can have finished the old cleanup while the last
        // GUI receipt was lost. Retry Stop before a fresh explicit connect.
        disconnect();
        if (stopCleanupPending_) return failover::AgentConnectResult::failure("stop_cleanup_pending");
    }
    if (!protectionEnabled_) {
        return failover::AgentConnectResult::failure(
            "protection_not_requested");
    }
    if (!resolvePendingDisconnect() || !resolvePendingReleaseProtection()) {
        return failover::AgentConnectResult::failure(
            resultErrorCode(lastResult_));
    }

    candidateProtocols_[candidate.id] = candidate.protocol;
    const auto expected = selectionFor(candidate);
    if (pendingConnect_.has_value()) {
        if (pendingConnect_->selection != expected) {
            if (!resolvePendingConnect()) {
                return failover::AgentConnectResult::failure(
                    resultErrorCode(lastResult_));
            }
            if (activeCandidateId_.has_value()) {
                return failover::AgentConnectResult::failure(
                    "already_active");
            }
        } else {
            lastResult_ = client_.connectSession(
                expected,
                pendingConnect_->idempotencyKey, pendingConnect_->splitPolicy,
                pendingConnect_->reconnectAuthority);
            if (lastResult_.error ==
                LocalAgentError::Unavailable) {
                return failover::AgentConnectResult::failure(
                    resultErrorCode(lastResult_));
            }
            const auto sentPolicy = std::move(pendingConnect_->splitPolicy);
            pendingConnect_.reset();
            applyObservedState(lastResult_);
            return connectResult(lastResult_, expected, sentPolicy);
        }
    }

    // A newly admitted request gets a new observation budget; replaying an
    // unresolved Connect above does not renew it.
    activeHealthUnavailable_.reset();
    observedServiceGeneration_.reset();
    serviceStandbyDiscoveryPending_ = false;
    PendingConnect operation{
        .selection = expected,
        .idempotencyKey =
            nextIdempotencyKey("connect-session:"),
        .splitPolicy = connectionSplitPolicy_,
        .reconnectAuthority = reconnectAuthority_,
    };
    lastResult_ = client_.connectSession(
        operation.selection,
        operation.idempotencyKey, operation.splitPolicy, operation.reconnectAuthority);
    if (lastResult_.error ==
        LocalAgentError::Unavailable) {
        pendingConnect_.emplace(std::move(operation));
        return failover::AgentConnectResult::failure(
            resultErrorCode(lastResult_));
    }
    applyObservedState(lastResult_);
    return connectResult(lastResult_, expected, operation.splitPolicy);
}

void LocalAgentVpnAgent::disconnect()
{
    disconnect(false);
}

void LocalAgentVpnAgent::disconnect(const bool requireInactiveSession)
{
    // Never replays a pending (ambiguous) connect: a stop must not bring the
    // tunnel up. Whatever that connect may have created is ended below by an
    // ordinary DisconnectSession, and the pending connect is retired once the
    // service confirms it is disconnected.
    // DisconnectSession cancels and cleans every role. A failed standby
    // replay must not prevent active teardown or replay prepare/promotion.
    stopCleanupPending_ = true;
    if (requireInactiveSession && pendingRecoveryDisconnect_) {
        resolveRecoveryDisconnect();
        return;
    }
    const auto requestAuthority = retiredConnectCleanupPending_ ? pendingConnect_->reconnectAuthority : reconnectAuthority_;
    const bool checkRecoverySelection = requireInactiveSession && recoveryCleanupSelection_ && requestAuthority;
    // The generation must precede the selection and health reads so a
    // concurrent replacement invalidates the resulting cleanup mutation.
    const auto authority = checkRecoverySelection ? client_.protectionStatus() : ProtectionSnapshot{};
    if (!requireInactiveSession && !resolvePendingDisconnect()) return;

    lastResult_ = client_.sessionStatus();
    if (lastResult_.error == LocalAgentError::Unavailable) return;
    if (requireInactiveSession) {
        if (lastResult_.state == LocalAgentConnectionState::Connected) {
            if (checkRecoverySelection) {
                retryStaleRecoveryDisconnect(authority, *requestAuthority);
                return;
            }
            // Legacy services have no typed generation. Only a matching
            // retired Connect may be cleaned up on that lane.
            if (!retiredConnectCleanupPending_ || !lastResult_.succeeded() || !lastResult_.selection) return;
        } else if (lastResult_.state != LocalAgentConnectionState::CleanupRequired &&
            (lastResult_.state != LocalAgentConnectionState::Disconnected || !lastResult_.succeeded())) return;
        if (recoveryCleanupSelection_ && lastResult_.selection && !matchesRecoverySelection(*lastResult_.selection)) return;
        if (pendingDisconnectKey_) {
            if (resolvePendingDisconnect() && lastResult_.succeeded() &&
                lastResult_.state == LocalAgentConnectionState::Disconnected)
                reconcileStoppedStandby();
            return;
        }
    }
    applyObservedState(lastResult_);
    if (lastResult_.error == LocalAgentError::None &&
        lastResult_.state ==
            LocalAgentConnectionState::Disconnected) {
        if (!retiredConnectCleanupPending_) pendingConnect_.reset();
        active_.reset();
        // A clean status can reflect a receipt written before an error was
        // returned. Explicit Stop must still finish the backend cleanup/WAL.
    }

    std::string operation =
        nextIdempotencyKey("disconnect-session:");
    lastResult_ =
        client_.disconnectSession(operation);
    if (lastResult_.error ==
        LocalAgentError::Unavailable) {
        pendingDisconnectKey_.emplace(
            std::move(operation));
        return;
    }
    applyObservedState(lastResult_);
    if (lastResult_.error == LocalAgentError::None &&
        lastResult_.state ==
            LocalAgentConnectionState::Disconnected) {
        if (!retiredConnectCleanupPending_) pendingConnect_.reset();
        active_.reset();
        if (lastResult_.succeeded()) {
            reconcileStoppedStandby();
        }
    }
}

bool LocalAgentVpnAgent::advanceProfile(const LocalAgentVpnProfileBinding& profile) noexcept
{
    if (profile.profileId != profile_.profileId || profile.deviceId != profile_.deviceId ||
        profile.manifestVersion <= profile_.manifestVersion) return false;
    profile_.manifestVersion = profile.manifestVersion;
    return true;
}

failover::HealthSnapshot LocalAgentVpnAgent::health()
{
    if (stopCleanupPending_) {
        return failover::HealthSnapshot::hardFailureSample();
    }
    const auto sampleStarted = healthClock_();
    const auto result = client_.counterHealth();
    if (!result.unanswered) answeringServiceProcess_ = client_.serviceProcess();
    const auto protocol = activeCandidateId_ ? candidateProtocols_.find(*activeCandidateId_) : candidateProtocols_.end();
    const std::string* code = protocol == candidateProtocols_.end() ? nullptr : &protocol->second;
    const auto expected = active_ && active_->selection ? *active_->selection : LocalAgentSessionSelection{
        .profileId = profile_.profileId, .deviceId = profile_.deviceId, .manifestVersion = profile_.manifestVersion,
        .candidateId = activeCandidateId_.value_or("")};
    const auto* observed = result.succeeded() ? &result.snapshot->selection : nullptr;
    const bool samePrimary = activeCandidateId_ && observed &&
        observed->profileId == profile_.profileId && observed->deviceId == profile_.deviceId &&
        observed->candidateId == *activeCandidateId_ && observed->manifestVersion >= expected.manifestVersion;
    if (samePrimary && observed->manifestVersion > profile_.manifestVersion && !result.snapshot->hardFailure) {
        // The service can rebind before the signed lifecycle snapshot reaches this worker.
        // Only a dead tunnel must not wait for it.
        return {.telemetryAvailable = false};
    }
    const bool boundSample = samePrimary;
    if (boundSample) {
        if (active_ && result.snapshot->selection != expected) active_->selection = result.snapshot->selection;
        auto mapped = mapHealth(*result.snapshot, code);
        mapped.egressCheckFailed = result.adapterErrorCode == "egress_probe_failed";
        if (mapped.isOnline() || mapped.hardFailure) {
            activeHealthUnavailable_.reset();
            return mapped;
        }
    }
    const bool lostService = activeCandidateId_ && activeHealthUnavailable_ &&
        activeHealthUnavailable_->transportUnavailable;
    const bool nativeFailure = activeCandidateId_ && !result.snapshot &&
        result.error == LocalAgentError::None && knownNativeFailure(result.adapterErrorCode);
    if (nativeFailure) {
        // A typed failure without a selection may describe startup restore.
        // After transport loss, bind it to the exact session before allowing
        // it to drive teardown. A failure carrying its selection already
        // returned above.
        const auto session = lostService ? client_.sessionStatus() : LocalAgentSessionResult{};
        if (!lostService || (session.succeeded() && session.state == LocalAgentConnectionState::Connected &&
                session.selection == expected)) {
            activeHealthUnavailable_.reset();
            return nativeFailureHealth(result.adapterErrorCode);
        }
    }
    if (lostService) {
        // Keep the original deadline while service recovery provides only
        // inconclusive or differently bound observations.
        return unavailableHealth(expected, sampleStarted, activeHealthUnavailable_, true, result.unanswered);
    }
    if (activeCandidateId_ && !result.snapshot && result.error == LocalAgentError::None &&
        result.sessionError == LocalAgentSessionError::HealthUnavailable &&
        knownProbeDiagnostic(result.adapterErrorCode)) {
        activeHealthUnavailable_.reset();
        return legacyProbeDiagnostic(result.adapterErrorCode);
    }
    // A refused read carries no verdict about the tunnel (for example, a
    // protection generation that advanced while the request waited). It gets
    // the same bounded grace as missing telemetry, not an instant switch.
    const bool refusedRead = (result.error == LocalAgentError::Rejected ||
        result.error == LocalAgentError::AuthenticationRequired) &&
        result.sessionError == LocalAgentSessionError::None && result.adapterErrorCode.empty();
    if (activeCandidateId_ && !result.snapshot &&
        (result.error == LocalAgentError::Unavailable || refusedRead ||
            (result.error == LocalAgentError::None && result.sessionError == LocalAgentSessionError::HealthUnavailable &&
                !result.snapshot))) {
        return unavailableHealth(expected, sampleStarted, activeHealthUnavailable_,
            result.error == LocalAgentError::Unavailable, result.unanswered);
    }
    if (!boundSample) {
        return nativeFailureHealth(result.adapterErrorCode);
    }
    auto mapped = mapHealth(*result.snapshot, code);
    mapped.egressCheckFailed = result.adapterErrorCode == "egress_probe_failed";
    return mapped;
}

failover::HealthSnapshot LocalAgentVpnAgent::unavailableHealth(
    const LocalAgentSessionSelection& selection,
    const std::chrono::steady_clock::time_point sampleStarted,
    std::optional<UnavailableHealthObservation>& observation,
    const bool transportUnavailable, const bool unanswered)
{
    const auto now = healthClock_();
    if (!observation || observation->selection != selection)
        observation = UnavailableHealthObservation{selection, sampleStarted};
    observation->transportUnavailable = observation->transportUnavailable || transportUnavailable;
    // A loaded PC can keep a healthy service from answering for tens of
    // seconds while the tunnel carries traffic. Any other observation, such as
    // a missing or restarted service, keeps the short grace.
    const auto process = client_.serviceProcess();
    observation->serviceBusy = observation->serviceBusy && unanswered &&
        process != 0U && process == answeringServiceProcess_;
    const auto grace = std::chrono::seconds{observation->serviceBusy ? 30 : 10};
    const bool expired = now < observation->since || now - observation->since >= grace;
    observation->outageExpired = expired && observation->transportUnavailable;
    if (expired && !observation->transportUnavailable) {
        auto failure = failover::HealthSnapshot::hardFailureSample();
        // Local provenance for the selection-bound health grace. A known
        // native failure must still reach normal failover, even during recovery.
        failure.errorCode = "native_health_unavailable_timeout";
        return failure;
    }
    // Missing telemetry is neither positive proof nor a native failure.
    // Failover keeps its current path only within this bounded grace.
    failover::HealthSnapshot unknown;
    unknown.telemetryAvailable = false;
    if (observation->transportUnavailable)
        // IPC absence proves nothing about the old tunnel. Converting this
        // into native death made failover send DisconnectSession after an
        // agent crash, erasing the user's durable Connected intent. The GUI
        // retires its presentation after the grace, then discovers read-only.
        unknown.errorCode = expired ? "service_unavailable_timeout" : "service_unavailable";
    unknown.serviceBusy = observation->serviceBusy && !expired;
    return unknown;
}

failover::TunnelAgentCapabilities LocalAgentVpnAgent::capabilities() const
{
    const auto caps = standbyCapabilities();
    const bool supported = caps.extensionVersion >= 2U
        ? std::ranges::any_of(caps.protocolPairs, [&caps](const auto& pair) {
              return localAgentStandbyPairSupported(
                  caps, pair.activeProtocol, pair.reserveProtocol);
          })
        : localAgentStandbyPairSupported(caps, "wg_adaptive", "wg_adaptive");
    return {
        .supportsWarmStandby = supported,
        .supportsDrain = false,
        .supportsStableInnerIdentity = false,
        .maximumConcurrentTunnels = supported ? 2U : 1U,
        .supportsMakeBeforeBreak = false,
        .unanswered = standbyCapabilitiesError_ != LocalAgentError::None &&
            !standbyCapabilitiesRefused(standbyCapabilitiesError_),
    };
}

failover::TunnelPrepareResult LocalAgentVpnAgent::prepare(
    const failover::Candidate& candidate)
{
    if (!active_.has_value()) {
        const auto connected = connect(candidate);
        if (!connected.connected) {
            return failover::TunnelPrepareResult::failure(
                connected.errorCode);
        }
        if (!active_.has_value()) {
            return failover::TunnelPrepareResult::failure(
                "session_state_mismatch");
        }
        return failover::TunnelPrepareResult::success(
            active_->handle);
    }
    return prepareStandby(candidate);
}

failover::TunnelPrepareResult LocalAgentVpnAgent::prepareForRecovery(
    const failover::Candidate& candidate)
{
    if (stopCleanupPending_) {
        // Finish all-role cleanup without releasing the guard or replaying
        // standby mutations. A clean Disconnect and role readback are still
        // required before the next Connect can use the original authority.
        const diagnostics::RequestDeadlineScope cleanupDeadline(
            diagnostics::SpanClock::now() + std::chrono::seconds{4});
        disconnect(true);
        if (stopCleanupPending_) return failover::TunnelPrepareResult::failure("stop_cleanup_pending");
    }
    return prepare(candidate);
}

failover::StandbySupportStatus LocalAgentVpnAgent::standbySupport(
    const failover::Candidate& candidate) const
{
    if (!applicationProtocolError(candidate.protocol).empty() ||
        (connectionSplitPolicy_.routingRulesEnabled && !routingRulesProtocolSupported(candidate.protocol)))
        return {.supported = false, .reason = failover::StandbyUnavailableReason::AgentUnsupported};
    const auto caps = standbyCapabilities();
    if (const auto tunnels = capabilities(); !tunnels.supportsWarmStandby) {
        // Silence with no earlier answer. A remembered answer is judged below.
        const bool unanswered = tunnels.unanswered && !standbyCapabilitiesCache_;
        return {
            .supported = false,
            .reason = unanswered ? failover::StandbyUnavailableReason::AgentUnanswered
                : failover::StandbyUnavailableReason::AgentUnsupported,
            .unanswered = unanswered,
        };
    }
    if (!active_.has_value()) {
        return {
            .supported = false,
            .reason = failover::StandbyUnavailableReason::ActiveCandidateUnknown,
        };
    }
    failover::Candidate activeCandidate{
        .id = active_->candidateId,
        .protocol = active_->protocol,
    };
    if (caps.extensionVersion < 2U &&
        isAmneziaWireGuardProtocol(activeCandidate) &&
        !caps.activeAwgWireGuardReserveAvailable) {
        return {
            .supported = false,
            .reason = failover::StandbyUnavailableReason::
                ActiveAwgStandbyUnsupported,
        };
    }
    if (!localAgentStandbyPairSupported(
            caps, active_->protocol, candidate.protocol)) {
        return {
            .supported = false,
            .reason = failover::StandbyUnavailableReason::AgentUnsupported,
        };
    }
    return {
        .supported = true,
        .reason = failover::StandbyUnavailableReason::None,
    };
}

failover::ServiceStandbyDiscovery LocalAgentVpnAgent::discoverServiceStandby()
{
    using failover::PathState;
    if (!active_ || !active_->selection || stopCleanupPending_ ||
        pendingStandbyPrepare_ || pendingStandbyPromotion_ || pendingStandbyDrop_) return {};

    if (serviceStandbyDiscoveryPending_) {
        const auto result = client_.standbyHealth();
        const auto& status = result.status;
        if (result.error != LocalAgentError::None &&
            result.error != LocalAgentError::CapabilityUnavailable) return {.pending = true};
        if (!status.reserve && (status.state == LocalAgentStandbyState::Empty ||
            result.error == LocalAgentError::CapabilityUnavailable)) {
            serviceStandbyDiscoveryPending_ = false;
            return {};
        }
        if (!status.active || !status.reserve || !isFullIdentity(*status.active) ||
            status.active->selection != *active_->selection ||
            (active_->identity && (active_->identity->generation != status.active->generation ||
                active_->identity->interfaceId != status.active->interfaceId)) ||
            !isValidLocalAgentTunnelIdentity(*status.reserve, false) ||
            status.active->generation == status.reserve->generation ||
            (status.reserve->interfaceId != 0U && status.active->interfaceId == status.reserve->interfaceId) ||
            status.reserve->selection.profileId != profile_.profileId ||
            status.reserve->selection.deviceId != profile_.deviceId) return {.pending = true};

        applyStandbyStatus(status);
        serviceStandbyDiscoveryPending_ = false;
        const auto& health = result.reserveHealth;
        const bool ready = result.succeeded() && status.state == LocalAgentStandbyState::Ready &&
            isFullIdentity(*status.reserve) && health && health->selection == status.reserve->selection &&
            health->engineHealthy && health->nativeAuthenticated && !health->hardFailure;
        const bool preparing = status.state == LocalAgentStandbyState::Preparing &&
            result.error == LocalAgentError::None &&
            (result.sessionError == LocalAgentSessionError::None ||
                result.sessionError == LocalAgentSessionError::HealthUnavailable) &&
            (!health || (health->selection == status.reserve->selection && !health->hardFailure));
        if (!ready && !preparing) reserve_->state = PathState::Failed;
    } else if (!reserve_ || !reserve_->selection ||
        reserve_->selection->manifestVersion == profile_.manifestVersion) return {};

    if (reserve_->selection->manifestVersion != profile_.manifestVersion)
        reserve_->state = PathState::Failed;
    return {.reserve = failover::TunnelDescriptor{
        .handle = reserve_->handle, .candidateId = reserve_->candidateId, .state = reserve_->state}};
}

failover::TunnelPrepareResult LocalAgentVpnAgent::prepareStandby(
    const failover::Candidate& candidate)
{
    if (const auto error = applicationProtocolError(candidate.protocol); !error.empty())
        return failover::TunnelPrepareResult::failure(std::string(error));
    if (connectionSplitPolicy_.routingRulesEnabled && !routingRulesProtocolSupported(candidate.protocol))
        return failover::TunnelPrepareResult::failure("routing_rules_protocol_unavailable");
    if (stopCleanupPending_) {
        return failover::TunnelPrepareResult::failure("stop_cleanup_pending");
    }
    if (!protectionEnabled_) {
        return failover::TunnelPrepareResult::failure(
            "protection_not_requested");
    }
    if (!resolvePendingStandbyDrop() ||
        !resolvePendingStandbyPromotion()) {
        return failover::TunnelPrepareResult::failure(
            lastStandbyError_.empty() ? "unavailable" : lastStandbyError_);
    }
    const auto pendingSelection = pendingStandbyPrepare_
        ? std::optional{pendingStandbyPrepare_->selection} : std::nullopt;
    if (!resolvePendingStandbyPrepare()) {
        if (lastStandbyError_ == "unavailable" && pendingStandbyPrepare_ &&
            reserve_ && reserve_->handle == pendingStandbyPrepare_->handle &&
            reserve_->selection == pendingStandbyPrepare_->selection) {
            return failover::TunnelPrepareResult::pending(reserve_->handle,
                reserve_->candidateId, lastStandbyError_);
        }
        return failover::TunnelPrepareResult::failure(
            lastStandbyError_.empty() ? "unavailable" : lastStandbyError_);
    }
    if (pendingSelection && reserve_ && reserve_->selection &&
        (reserve_->selection == pendingSelection ||
            sameCandidateInNewerProfile(*pendingSelection, *reserve_->selection)) &&
        (reserve_->state == failover::PathState::Preparing ||
            reserve_->state == failover::PathState::Ready)) {
        // A retry may have selected a different candidate while the original
        // service reply was lost. Adopt the confirmed operation, including its
        // original identity, rather than attempting a second reserve.
        return failover::TunnelPrepareResult::success(
            reserve_->handle, reserve_->candidateId);
    }
    const auto discovered = discoverServiceStandby();
    if (discovered.pending)
        return failover::TunnelPrepareResult::failure("standby_reconciliation_pending");
    if (discovered.reserve && reserve_->selection != selectionFor(candidate))
        reserve_->state = failover::PathState::Failed;
    if (reserve_.has_value() && reserve_->state == failover::PathState::Failed &&
        !dropStandby(reserve_->handle)) {
        return failover::TunnelPrepareResult::failure("standby_reconciliation_pending");
    }
    const auto support = standbySupport(candidate);
    if (!support.supported) {
        return failover::TunnelPrepareResult::failure(
            support.reason == failover::StandbyUnavailableReason::
                    ActiveAwgStandbyUnsupported
                ? "active_awg_standby_unsupported"
                : "standby_unsupported");
    }
    if (reserve_.has_value()) {
        if (reserve_->selection ==
            std::optional<LocalAgentSessionSelection>{selectionFor(candidate)}) {
            return failover::TunnelPrepareResult::success(
                reserve_->handle, reserve_->candidateId);
        }
        return failover::TunnelPrepareResult::failure(
            "standby_already_active");
    }

    candidateProtocols_[candidate.id] = candidate.protocol;
    const LocalAgentSessionSelection selection = selectionFor(candidate);
    PendingStandbyPrepare operation{
        .handle = assignHandle(),
        .candidate = candidate,
        .selection = selection,
        .idempotencyKey =
            nextIdempotencyKey("prepare-standby:"),
        .splitPolicy = connectionSplitPolicy_,
    };
    const auto* descriptor = descriptorFor(candidate);
    const diagnostics::StandbyProtocolScope diagnosticProtocol(
        descriptor ? static_cast<std::uint64_t>(descriptor->engine) + 1U : 0U);
    auto result = client_.prepareStandby(
        operation.selection,
        operation.idempotencyKey, operation.splitPolicy);
    if (result.status.reserve && (result.adapterErrorCode == "already_active" ||
        result.status.detailCode == StandbyProfileSuperseded)) {
        // An existing native slot can appear between discovery and Prepare.
        // Re-read it against the current primary before adopting or dropping.
        serviceStandbyDiscoveryPending_ = true;
        return failover::TunnelPrepareResult::failure("standby_reconciliation_pending");
    }
    if (result.error == LocalAgentError::Unavailable) {
        reserve_ = Instance{
            .handle = operation.handle,
            .role = Role::Reserve,
            .candidateId = candidate.id,
            .protocol = candidate.protocol,
            .state = failover::PathState::Preparing,
            .selection = selection,
        };
        pendingStandbyPrepare_.emplace(std::move(operation));
        return failover::TunnelPrepareResult::pending(
            reserve_->handle, reserve_->candidateId, standbyErrorCode(result));
    }
    reserve_ = Instance{
        .handle = operation.handle,
        .role = Role::Reserve,
        .candidateId = candidate.id,
        .protocol = candidate.protocol,
        .state = failover::PathState::Preparing,
        .selection = selection,
    };
    applyStandbyStatus(result.status);
    if (!result.succeeded()) {
        if (reserve_ && reserve_->identity)
            return failover::TunnelPrepareResult::pending(
                reserve_->handle, reserve_->candidateId, standbyErrorCode(result));
        reserve_.reset();
        return failover::TunnelPrepareResult::failure(
            standbyErrorCode(result));
    }
    if (!reserve_.has_value() ||
        reserve_->selection !=
            std::optional<LocalAgentSessionSelection>{selection}) {
        reserve_ = Instance{
            .handle = operation.handle,
            .role = Role::Reserve,
            .candidateId = candidate.id,
            .protocol = candidate.protocol,
            .state = pathStateForStandby(result.status.state,
                result.status.reserve),
            .identity = result.status.reserve,
            .selection = selection,
        };
    } else if (reserve_->handle == failover::InvalidTunnelHandle) {
        reserve_->handle = operation.handle;
    }
    reserve_->appliedSplitPolicy = operation.splitPolicy;
    return failover::TunnelPrepareResult::success(
        reserve_->handle, reserve_->candidateId);
}

failover::TunnelPromotionResult LocalAgentVpnAgent::promoteStandby(
    const failover::TunnelHandle expectedActiveHandle,
    const failover::TunnelHandle reserveHandle)
{
    if (stopCleanupPending_) {
        return {
            .promoted = false,
            .errorCode = "stop_cleanup_pending",
            .oldActiveRetained = false,
            .protectedTerminal = true,
        };
    }
    const bool resolvingPromotion = pendingStandbyPromotion_.has_value();
    if (!resolvePendingStandbyPromotion() ||
        !resolvePendingStandbyPrepare() ||
        !resolvePendingStandbyDrop()) {
        return {
            .promoted = false,
            .errorCode = "unavailable",
            .oldActiveRetained = active_.has_value(),
            .protectedTerminal = false,
        };
    }
    if (active_.has_value() && active_->handle == reserveHandle) {
        return {
            .promoted = true,
            .oldActiveRetained = false,
            .protectedTerminal = false,
        };
    }
    if (resolvingPromotion && active_ && active_->handle == expectedActiveHandle &&
        !reserve_ && !lastStandbyError_.empty()) {
        return {.promoted = false, .errorCode = lastStandbyError_,
            .oldActiveRetained = true, .protectedTerminal = false};
    }
    static_cast<void>(reconcileStandbyReadOnly());
    if (!active_.has_value() || !reserve_.has_value() ||
        active_->handle != expectedActiveHandle ||
        reserve_->handle != reserveHandle ||
        !active_->identity.has_value() ||
        !reserve_->identity.has_value() ||
        !isFullIdentity(*active_->identity) ||
        !isFullIdentity(*reserve_->identity) ||
        !isCompatibleLocalAgentPromotionIdentityPair(
            *active_->identity,
            *reserve_->identity)) {
        return {
            .promoted = false,
            .errorCode = "standby_identity_mismatch",
            .oldActiveRetained = active_.has_value(),
            .protectedTerminal = false,
        };
    }

    PendingStandbyPromotion operation{
        .activeHandle = expectedActiveHandle,
        .reserveHandle = reserveHandle,
        .active = *active_->identity,
        .reserve = *reserve_->identity,
        .idempotencyKey = nextIdempotencyKey("promote-standby:"),
    };
    auto result = client_.promoteStandby(
        operation.active,
        operation.reserve,
        operation.idempotencyKey);
    if (result.error == LocalAgentError::None && !result.promoted && result.oldActiveRetained &&
        result.status.detailCode == StandbyProfileSuperseded &&
        result.status.state == LocalAgentStandbyState::Ready && result.status.active && result.status.reserve &&
        (*result.status.active == operation.active || keptAcrossRefresh(operation.active, *result.status.active)) &&
        keptAcrossRefresh(operation.reserve, *result.status.reserve)) {
        // A refresh came between the last read and this request. The service
        // started nothing: it only holds the same tunnels under new versions.
        operation.active = *result.status.active;
        operation.reserve = *result.status.reserve;
        operation.idempotencyKey = nextIdempotencyKey("promote-standby:");
        result = client_.promoteStandby(operation.active, operation.reserve, operation.idempotencyKey);
    }
    if (result.error == LocalAgentError::Unavailable) {
        if (reconcileStandbyReadOnly() &&
            active_.has_value() && active_->handle == reserveHandle) {
            auto replay = client_.promoteStandby(
                operation.active,
                operation.reserve,
                operation.idempotencyKey);
            if (!replay.succeeded()) {
                applyStandbyStatus(replay.status);
                lastStandbyError_ = standbyErrorCode(replay);
                if (!completedStandbyRollback(replay, operation.active)) {
                    pendingStandbyPromotion_.emplace(std::move(operation));
                }
                return {
                    .promoted = false,
                    .errorCode = lastStandbyError_,
                    .oldActiveRetained = replay.oldActiveRetained,
                    .protectedTerminal = replay.protectedTerminal,
                };
            }
            applyStandbyStatus(replay.status);
            return {
                .promoted = true,
                .oldActiveRetained = replay.oldActiveRetained,
                .protectedTerminal = replay.protectedTerminal,
            };
        }
        pendingStandbyPromotion_.emplace(std::move(operation));
        return {
            .promoted = false,
            .errorCode = "unavailable",
            .oldActiveRetained = active_.has_value(),
            .protectedTerminal = false,
        };
    }
    applyStandbyStatus(result.status);
    if (!result.succeeded()) {
        return {
            .promoted = false,
            .errorCode = standbyErrorCode(result),
            .oldActiveRetained = result.oldActiveRetained,
            .protectedTerminal = result.protectedTerminal,
        };
    }
    if (active_.has_value() && active_->handle != reserveHandle &&
        reserve_.has_value() && reserve_->handle == reserveHandle) {
        auto old = std::move(*active_);
        old.role = Role::Retired;
        old.state = failover::PathState::Stopped;
        retired_.push_back(std::move(old));
        active_ = std::move(*reserve_);
        active_->role = Role::Active;
        active_->state = failover::PathState::Active;
        activeCandidateId_ = active_->candidateId;
        reserve_.reset();
    }
    return {
        .promoted = true,
        .oldActiveRetained = result.oldActiveRetained,
        .protectedTerminal = result.protectedTerminal,
    };
}

bool LocalAgentVpnAgent::activate(const failover::TunnelHandle handle)
{
    if (stopCleanupPending_) {
        return false;
    }
    if (active_.has_value() && active_->handle == handle) {
        active_->state = failover::PathState::Active;
        return true;
    }
    if (reserve_.has_value() && reserve_->handle == handle) {
        return false;
    }
    return false;
}

void LocalAgentVpnAgent::drain(const failover::TunnelHandle handle)
{
    if (active_.has_value() && active_->handle == handle) {
        active_->state = failover::PathState::Draining;
    }
}

void LocalAgentVpnAgent::destroy(const failover::TunnelHandle handle)
{
    if (stopCleanupPending_) {
        disconnect();
        return;
    }
    if (reserve_.has_value() && reserve_->handle == handle) {
        (void)dropStandby(handle);
        return;
    }
    if (active_.has_value() && active_->handle == handle) {
        disconnect();
        return;
    }
    auto found = std::ranges::find(
        retired_, handle, &Instance::handle);
    if (found != retired_.end()) {
        retired_.erase(found);
    }
}

bool LocalAgentVpnAgent::destroyForRecovery(const failover::TunnelHandle handle)
{
    if (stopCleanupPending_) return true;
    if (!active_ || active_->handle != handle) return false;
    recoveryCleanupSelection_ = active_->selection;
    disconnect();
    return true;
}

bool LocalAgentVpnAgent::dropStandby(
    const failover::TunnelHandle handle)
{
    if (stopCleanupPending_) {
        // A repeated controller Stop may no longer hold an active handle.
        // Retry only all-role cleanup, never an obsolete standby mutation.
        disconnect();
        return !stopCleanupPending_ && !hasStandbyStopDebt();
    }
    const auto retainUnsettledPrepare = [this, handle] {
        if (!pendingStandbyPrepare_ || pendingStandbyPrepare_->handle != handle) return false;
        // Empty is an observation, not a receipt settling an earlier create.
        // The original worker may still publish its reserve after this read.
        preservePendingStandbyPrepareRole();
        return true;
    };
    if (!resolvePendingStandbyDrop()) {
        (void)retainUnsettledPrepare();
        return false;
    }
    if (!reserve_.has_value() || reserve_->handle != handle || !reserve_->identity.has_value()) {
        static_cast<void>(reconcileStandbyReadOnly());
        if (pendingStandbyPrepare_ && pendingStandbyPrepare_->handle == handle &&
            (!reserve_ || reserve_->handle != handle || !reserve_->identity)) {
            // Empty cannot settle a create, including one never dispatched.
            // Replay its exact key/selection/policy to obtain a receipt or an
            // identity for scoped cleanup. This caller owns the drop, so a
            // terminal replay must not recursively call dropStandby().
            static_cast<void>(resolvePendingStandbyPrepare(false));
        }
        if (!reserve_.has_value() || reserve_->handle != handle) {
            if (retainUnsettledPrepare()) return false;
            return true;
        }
    }
    if (!reserve_->identity.has_value()) {
        return false;
    }
    if (pendingStandbyPrepare_ && pendingStandbyPrepare_->handle == handle &&
        reserve_->selection != pendingStandbyPrepare_->selection) {
        return false;
    }
    PendingStandbyDrop operation{
        .handle = handle,
        .reserve = *reserve_->identity,
        .idempotencyKey = nextIdempotencyKey("drop-standby:"),
    };
    auto result = client_.dropStandby(
        operation.reserve,
        operation.idempotencyKey);
    if (result.error == LocalAgentError::Unavailable) {
        if (reconcileStandbyReadOnly() && !reserve_.has_value()) {
            auto replay = client_.dropStandby(
                operation.reserve,
                operation.idempotencyKey);
            if (!replay.succeeded()) {
                applyStandbyStatus(replay.status);
                lastStandbyError_ = standbyErrorCode(replay);
                pendingStandbyDrop_.emplace(std::move(operation));
                (void)retainUnsettledPrepare();
                return false;
            }
            applyStandbyStatus(replay.status);
            settleDroppedPromotion(operation.reserve, replay.status);
            if (pendingStandbyPrepare_ &&
                pendingStandbyPrepare_->selection == operation.reserve.selection &&
                replay.status.state == LocalAgentStandbyState::Empty && !replay.status.reserve) {
                pendingStandbyPrepare_.reset();
            }
            return true;
        }
        pendingStandbyDrop_.emplace(std::move(operation));
        return false;
    }
    applyStandbyStatus(result.status);
    if (!result.succeeded()) {
        (void)retainUnsettledPrepare();
        return false;
    }
    settleDroppedPromotion(operation.reserve, result.status);
    if (pendingStandbyPrepare_ &&
        pendingStandbyPrepare_->selection == operation.reserve.selection &&
        result.status.state == LocalAgentStandbyState::Empty && !result.status.reserve) {
        pendingStandbyPrepare_.reset();
    }
    if (reserve_.has_value() && reserve_->handle == handle &&
        result.status.state == LocalAgentStandbyState::Empty) {
        reserve_.reset();
    }
    return !reserve_.has_value();
}

void LocalAgentVpnAgent::requestStandbyEgressProof(const failover::TunnelHandle handle)
{
    if (reserve_ && reserve_->handle == handle && reserve_->identity &&
        isFullIdentity(*reserve_->identity)) {
        const auto identity = *reserve_->identity;
        client_.refreshStandbyEgressProof(identity);
    }
}

failover::HealthSnapshot LocalAgentVpnAgent::health(
    const failover::TunnelHandle handle)
{
    if (stopCleanupPending_) {
        return failover::HealthSnapshot::hardFailureSample();
    }
    if (active_.has_value() && active_->handle == handle) {
        return health();
    }
    if (pendingStandbyPrepare_ && pendingStandbyPrepare_->handle == handle &&
        !resolvePendingStandbyPrepare()) {
        if (lastStandbyError_ == "unavailable" && pendingStandbyPrepare_ &&
            reserve_ && reserve_->handle == handle &&
            reserve_->selection == pendingStandbyPrepare_->selection) {
            // A missing mutation receipt cannot prove failure, readiness or
            // absence. Keep its handle/key without spending candidate cooldown.
            failover::HealthSnapshot unknown;
            unknown.telemetryAvailable = false;
            unknown.peerStatisticsAvailable = false;
            unknown.errorCode = "unavailable";
            return unknown;
        }
        auto failure = failover::HealthSnapshot::hardFailureSample();
        failure.errorCode = lastStandbyError_;
        return failure;
    }
    if (!reserve_.has_value() || reserve_->handle != handle || !reserve_->selection) {
        auto failure = failover::HealthSnapshot::hardFailureSample();
        failure.errorCode = "standby_state_mismatch";
        return failure;
    }
    auto expectedSelection = *reserve_->selection;
    auto expectedIdentity = reserve_->identity;
    const auto sampleStarted = healthClock_();
    const auto result = client_.standbyHealth();
    // A restarted service answers here before it restores the primary.
    if (!result.unanswered && result.status.active) answeringServiceProcess_ = client_.serviceProcess();
    if (result.status.reserve && keptAcrossRefresh(expectedIdentity, *result.status.reserve)) {
        expectedIdentity = result.status.reserve;
        expectedSelection = expectedIdentity->selection;
    }
    if (result.status.reserve.has_value() &&
        (result.status.reserve->selection != expectedSelection ||
            (expectedIdentity.has_value() &&
                (result.status.reserve->generation != expectedIdentity->generation ||
                    (expectedIdentity->interfaceId != 0U &&
                        result.status.reserve->interfaceId != expectedIdentity->interfaceId))))) {
        auto failure = failover::HealthSnapshot::hardFailureSample();
        failure.errorCode = "standby_selection_mismatch";
        return failure;
    }
    if (!result.reserveHealth && result.error == LocalAgentError::None &&
        result.sessionError == LocalAgentSessionError::HealthUnavailable &&
        knownProbeDiagnostic(result.adapterErrorCode)) {
        reserveHealthUnavailable_.reset();
        return legacyProbeDiagnostic(result.adapterErrorCode);
    }
    if (!result.reserveHealth && knownNativeFailure(result.adapterErrorCode)) {
        reserveHealthUnavailable_.reset();
        return nativeFailureHealth(result.adapterErrorCode);
    }
    // As for the primary: a refused read carries no verdict about the tunnel.
    const bool refusedRead = (result.error == LocalAgentError::Rejected ||
        result.error == LocalAgentError::AuthenticationRequired) &&
        result.sessionError == LocalAgentSessionError::None && result.adapterErrorCode.empty() &&
        !result.status.reserve;
    if (!result.reserveHealth &&
        (result.error == LocalAgentError::Unavailable || refusedRead ||
            (result.error == LocalAgentError::None && result.sessionError == LocalAgentSessionError::HealthUnavailable &&
                result.status.state == LocalAgentStandbyState::Ready)))
        return unavailableHealth(expectedSelection, sampleStarted, reserveHealthUnavailable_,
            result.error == LocalAgentError::Unavailable, result.unanswered);
    reserveHealthUnavailable_.reset();
    applyStandbyStatus(result.status);
    if (result.reserveHealth && result.reserveHealth->hardFailure) {
        auto failure = mapHealth(*result.reserveHealth, nullptr);
        failure.errorCode = standbyErrorCode(result);
        return failure;
    }
    if (result.error == LocalAgentError::None &&
        (result.sessionError == LocalAgentSessionError::None ||
            result.sessionError == LocalAgentSessionError::HealthUnavailable) &&
        result.status.state == LocalAgentStandbyState::Preparing &&
        result.status.reserve.has_value() &&
        isValidLocalAgentTunnelIdentity(*result.status.reserve, false) &&
        reserve_.has_value() && reserve_->handle == handle &&
        (!result.reserveHealth.has_value() ||
            result.reserveHealth->selection == expectedSelection)) {
        // The worker may not have a native instance yet. Preparing also
        // covers waiting for a fresh handshake: neither case proves Ready.
        return failover::HealthSnapshot::softFailure();
    }
    if (!result.succeeded() || result.status.state != LocalAgentStandbyState::Ready ||
        !result.status.reserve.has_value() ||
        !isFullIdentity(*result.status.reserve) ||
        !result.reserveHealth.has_value() ||
        !reserve_.has_value() || reserve_->handle != handle ||
        result.reserveHealth->selection != expectedSelection) {
        auto failure = failover::HealthSnapshot::hardFailureSample();
        failure.errorCode = standbyErrorCode(result);
        return failure;
    }
    return mapHealth(*result.reserveHealth, &reserve_->protocol);
}

failover::PathState LocalAgentVpnAgent::pathState(
    const failover::TunnelHandle handle) const
{
    const Instance* instance = findInstance(handle);
    return instance == nullptr ? failover::PathState::Stopped
                               : instance->state;
}

std::vector<failover::TunnelDescriptor> LocalAgentVpnAgent::tunnels() const
{
    std::vector<failover::TunnelDescriptor> result;
    if (active_.has_value()) {
        result.push_back({
            .handle = active_->handle,
            .candidateId = active_->candidateId,
            .state = active_->state,
        });
    }
    if (reserve_.has_value()) {
        result.push_back({
            .handle = reserve_->handle,
            .candidateId = reserve_->candidateId,
            .state = reserve_->state,
        });
    }
    for (const auto& instance : retired_) {
        result.push_back({
            .handle = instance.handle,
            .candidateId = instance.candidateId,
            .state = instance.state,
        });
    }
    return result;
}

std::optional<failover::TunnelHandle>
LocalAgentVpnAgent::activeTunnel() const
{
    return active_.has_value()
        ? std::optional<failover::TunnelHandle>{active_->handle}
        : std::nullopt;
}

std::uint64_t LocalAgentVpnAgent::activeConnectSequence(const failover::TunnelHandle handle) const noexcept
{
    return active_ && active_->handle == handle ? active_->connectSequence : 0U;
}

bool LocalAgentVpnAgent::activeSplitPolicyMatches(
    const failover::TunnelHandle handle, const SplitTunnelPolicy& policy) const noexcept
{
    return active_ && active_->handle == handle && active_->appliedSplitPolicy == policy;
}

const LocalAgentSessionResult&
LocalAgentVpnAgent::lastSessionResult() const noexcept
{
    return lastResult_;
}

std::string LocalAgentVpnAgent::nextIdempotencyKey(
    const char* prefix)
{
    return std::string(prefix) +
        operationIds_.nextUuid();
}

LocalAgentSessionSelection
LocalAgentVpnAgent::selectionFor(
    const failover::Candidate& candidate) const
{
    return {
        .profileId = profile_.profileId,
        .deviceId = profile_.deviceId,
        .manifestVersion = profile_.manifestVersion,
        .candidateId = candidate.id,
    };
}

bool LocalAgentVpnAgent::resolvePendingConnect()
{
    if (!pendingConnect_.has_value()) {
        return true;
    }
    lastResult_ = client_.connectSession(
        pendingConnect_->selection,
        pendingConnect_->idempotencyKey, pendingConnect_->splitPolicy,
        pendingConnect_->reconnectAuthority);
    if (lastResult_.error ==
        LocalAgentError::Unavailable) {
        return false;
    }
    // Resolving an ambiguous Connect can install a native session even when
    // the caller is now asking for a different candidate (already_active).
    (void)connectResult(lastResult_, pendingConnect_->selection, pendingConnect_->splitPolicy);
    pendingConnect_.reset();
    applyObservedState(lastResult_);
    return true;
}

bool LocalAgentVpnAgent::resolvePendingDisconnect()
{
    if (!pendingDisconnectKey_.has_value()) {
        return true;
    }
    lastResult_ = client_.disconnectSession(
        *pendingDisconnectKey_);
    if (lastResult_.error ==
        LocalAgentError::Unavailable) {
        return false;
    }
    pendingDisconnectKey_.reset();
    applyObservedState(lastResult_);
    return true;
}

bool LocalAgentVpnAgent::matchesRecoverySelection(const LocalAgentSessionSelection& observed) const noexcept
{
    return recoveryCleanupSelection_ &&
        observed.profileId == recoveryCleanupSelection_->profileId &&
        observed.deviceId == recoveryCleanupSelection_->deviceId &&
        observed.candidateId == recoveryCleanupSelection_->candidateId &&
        observed.manifestVersion >= recoveryCleanupSelection_->manifestVersion &&
        observed.manifestVersion <= profile_.manifestVersion;
}

void LocalAgentVpnAgent::retryStaleRecoveryDisconnect(const ProtectionSnapshot& authority,
    const protection::Generation& requestAuthority)
{
    using namespace protection;
    if (!lastResult_.succeeded() || !lastResult_.selection || !matchesRecoverySelection(*lastResult_.selection) ||
        !authority.available || !validProtectionSnapshot(authority) ||
        (authority.error != ProtectionError::None && authority.error != ProtectionError::CleanupRequired &&
            authority.error != ProtectionError::RecoveryRequired && authority.error != ProtectionError::SafeModeActive) ||
        authority.generation.machineSessionId != requestAuthority.machineSessionId ||
        authority.generation.value < requestAuthority.value ||
        authority.generation.value == (std::numeric_limits<std::uint64_t>::max)() ||
        (authority.lastOwnerStop && authority.lastOwnerStop->value > requestAuthority.value)) return;
    // A stale Connected journal after failed cold teardown is not native
    // readiness. Confirm the failure before retrying the exact owned
    // generation. A recovered path or a different selection is untouched.
    if (!retiredConnectCleanupPending_) {
        const auto health = client_.counterHealth();
        const bool ownedFailure = health.succeeded() && health.snapshot->selection == lastResult_.selection &&
            (health.snapshot->hardFailure || health.adapterErrorCode == "egress_probe_failed");
        const bool fixedNativeFailure = health.error == LocalAgentError::None && !health.snapshot &&
            knownNativeFailure(health.adapterErrorCode);
        if (!ownedFailure && !fixedNativeFailure) return;
    }
    pendingRecoveryDisconnect_ = PendingRecoveryDisconnect{
        .mutation = {.expected = authority.generation},
        .idempotencyKey = nextIdempotencyKey("protected-reconnect:"),
    };
    resolveRecoveryDisconnect();
}

void LocalAgentVpnAgent::resolveRecoveryDisconnect()
{
    const auto& operation = *pendingRecoveryDisconnect_;
    const auto result = client_.mutateProtection(ProtectionOperation::DisconnectProtected,
        operation.mutation, operation.idempotencyKey);
    if (!result.available || !validProtectionSnapshot(result)) {
        if (client_.protectionMutationCapabilityRefused()) pendingRecoveryDisconnect_.reset();
        return;
    }
    auto epoch = operation.mutation.expected;
    ++epoch.value;
    pendingRecoveryDisconnect_.reset();
    // Even a valid replay is only a cleanup result for its own generation.
    // An intervening user Stop or native Connect must remain authoritative.
    if (result.generation == epoch && result.reconnectEpoch == epoch)
        (void)adoptProtectedDisconnect(result);
}

bool LocalAgentVpnAgent::resolvePendingReleaseProtection()
{
    if (!pendingReleaseProtectionKey_.has_value()) {
        return true;
    }
    lastResult_ = client_.releaseProtection(*pendingReleaseProtectionKey_);
    if (lastResult_.error == LocalAgentError::Unavailable) {
        return false;
    }
    pendingReleaseProtectionKey_.reset();
    applyObservedState(lastResult_);
    return lastResult_.succeeded() &&
        lastResult_.state == LocalAgentConnectionState::Disconnected &&
        !lastResult_.selection.has_value();
}

bool LocalAgentVpnAgent::hasStandbyStopDebt() const noexcept
{
    return reserve_.has_value() || !retired_.empty() ||
        pendingStandbyPrepare_.has_value() ||
        pendingStandbyDrop_.has_value() ||
        pendingStandbyPromotion_.has_value();
}

void LocalAgentVpnAgent::reconcileStoppedStandby()
{
    if (hasStandbyStopDebt()) {
        // Retire ambiguous operation keys only after both the legacy session
        // result and the extension confirm that Stop cleaned every role.
        const auto observed = client_.standbyHealth();
        if (!observed.succeeded() ||
            observed.status.state != LocalAgentStandbyState::Empty ||
            observed.status.active.has_value() ||
            observed.status.reserve.has_value()) {
            lastStandbyError_ = "stop_cleanup_pending";
            return;
        }
    }
    reserve_.reset();
    retired_.clear();
    pendingStandbyPrepare_.reset();
    pendingStandbyDrop_.reset();
    pendingStandbyPromotion_.reset();
    lastStandbyError_.clear();
    recoveryCleanupSelection_.reset();
    pendingRecoveryDisconnect_.reset();
    if (retiredConnectCleanupPending_) pendingConnect_.reset();
    retiredConnectCleanupPending_ = false;
    stopCleanupPending_ = false;
}

bool LocalAgentVpnAgent::resolvePendingStandbyPrepare(const bool dropFailedPrepare)
{
    if (!pendingStandbyPrepare_.has_value()) {
        return true;
    }
    const auto operation = *pendingStandbyPrepare_;
    // A previous Empty observation may have removed the local role. Restore
    // its handle before another read can discover the completed operation.
    preservePendingStandbyPrepareRole();
    const auto retireFailedPrepare = [this, &operation, dropFailedPrepare](const LocalAgentStandbyResult& result) {
        // A transport failure remains ambiguous and keeps its exact key.
        // A semantic terminal answer may retire that key only after the
        // matching role has been durably dropped, or proved absent.
        if (result.error != LocalAgentError::None ||
            result.sessionError == LocalAgentSessionError::None) return;
        if (result.status.state == LocalAgentStandbyState::Empty && !result.status.reserve) {
            pendingStandbyPrepare_.reset();
        } else if (dropFailedPrepare && result.status.state == LocalAgentStandbyState::ProtectedTerminal &&
            result.status.reserve && result.status.reserve->selection == operation.selection &&
            reserve_ && reserve_->identity == result.status.reserve &&
            dropStandby(reserve_->handle)) {
            pendingStandbyPrepare_.reset();
        }
    };
    const bool reconciled = reconcileStandbyReadOnly();
    if (!pendingStandbyPrepare_) {
        lastStandbyError_.clear();
        return true;
    }
    if (reconciled && reserve_.has_value() &&
        reserve_->selection == operation.selection) {
        auto replay = client_.prepareStandby(
            operation.selection,
            operation.idempotencyKey, operation.splitPolicy);
        if (!replay.succeeded()) {
            if (replay.error == LocalAgentError::None) {
                applyStandbyStatus(replay.status);
            }
            if (replay.error == LocalAgentError::Unavailable) {
                preservePendingStandbyPrepareRole();
            }
            retireFailedPrepare(replay);
            lastStandbyError_ = standbyErrorCode(replay);
            return false;
        }
        applyStandbyStatus(replay.status);
        if (reserve_ && reserve_->handle == operation.handle && reserve_->selection == operation.selection)
            reserve_->appliedSplitPolicy = operation.splitPolicy;
        pendingStandbyPrepare_.reset();
        lastStandbyError_.clear();
        return true;
    }
    auto result = client_.prepareStandby(
        operation.selection,
        operation.idempotencyKey, operation.splitPolicy);
    if (result.error == LocalAgentError::Unavailable) {
        preservePendingStandbyPrepareRole();
        lastStandbyError_ = standbyErrorCode(result);
        return false;
    }
    if (result.error == LocalAgentError::None) {
        // An authenticated empty read can race completion of this exact
        // operation. Its later success or terminal identity must retain the
        // controller's handle, including when the caller will drop it.
        preservePendingStandbyPrepareRole();
    }
    applyStandbyStatus(result.status);
    if (!result.succeeded()) {
        retireFailedPrepare(result);
        lastStandbyError_ = standbyErrorCode(result);
        return false;
    }
    if (reserve_ && reserve_->handle == operation.handle && reserve_->selection == operation.selection)
        reserve_->appliedSplitPolicy = operation.splitPolicy;
    pendingStandbyPrepare_.reset();
    lastStandbyError_.clear();
    return true;
}

bool LocalAgentVpnAgent::adoptProtectedDisconnect(const ProtectionSnapshot& snapshot)
{
    using namespace protection;
    const bool noBlocking = snapshot.mode == ProtectionMode::NoBlocking;
    if (!validProtectionSnapshot(snapshot) || !snapshot.available || snapshot.error != ProtectionError::None ||
        snapshot.lanRestoreRequired ||
        (noBlocking ? snapshot.phase != ProtectionPhase::IdleOpen
                    : snapshot.phase != ProtectionPhase::DisconnectedProtected || snapshot.observed != ProtectionObservation::Protected))
        return false;
    // Cleanup has been confirmed by the typed service receipt. Reuse the
    // local retirement bookkeeping only; this issues no Release or status RPC.
    auto localRetirement = snapshot;
    localRetirement.phase = ProtectionPhase::IdleOpen;
    localRetirement.observed = ProtectionObservation::Open;
    if (!adoptExplicitOwnerRelease(localRetirement)) return false;
    protectionEnabled_ = true;
    return true;
}

void LocalAgentVpnAgent::preservePendingStandbyPrepareRole()
{
    if (!pendingStandbyPrepare_ || reserve_) return;
    const auto& operation = *pendingStandbyPrepare_;
    reserve_ = Instance{
        .handle = operation.handle,
        .role = Role::Reserve,
        .candidateId = operation.candidate.id,
        .protocol = operation.candidate.protocol,
        .state = failover::PathState::Preparing,
        .selection = operation.selection,
    };
}

void LocalAgentVpnAgent::settleDroppedPromotion(
    const LocalAgentTunnelIdentity& dropped, const LocalAgentStandbyStatus& status)
{
    // The confirmed Drop of this very reserve beside its primary proves that
    // the promotion never happened. Replaying it would block every reserve.
    if (pendingStandbyPromotion_ && status.state == LocalAgentStandbyState::Empty && !status.reserve &&
        pendingStandbyPromotion_->reserve.generation == dropped.generation &&
        pendingStandbyPromotion_->reserve.selection.candidateId == dropped.selection.candidateId &&
        status.active && status.active->generation == pendingStandbyPromotion_->active.generation &&
        status.active->selection.candidateId == pendingStandbyPromotion_->active.selection.candidateId)
        pendingStandbyPromotion_.reset();
}

bool LocalAgentVpnAgent::resolvePendingStandbyDrop()
{
    if (!pendingStandbyDrop_.has_value()) {
        return true;
    }
    const auto operation = *pendingStandbyDrop_;
    if (reconcileStandbyReadOnly() && !reserve_.has_value()) {
        auto replay = client_.dropStandby(
            operation.reserve,
            operation.idempotencyKey);
        if (!replay.succeeded()) {
            applyStandbyStatus(replay.status);
            lastStandbyError_ = standbyErrorCode(replay);
            return false;
        }
        applyStandbyStatus(replay.status);
        settleDroppedPromotion(operation.reserve, replay.status);
        if (pendingStandbyPrepare_ && pendingStandbyPrepare_->selection == operation.reserve.selection &&
            replay.status.state == LocalAgentStandbyState::Empty && !replay.status.reserve) {
            pendingStandbyPrepare_.reset();
        }
        pendingStandbyDrop_.reset();
        lastStandbyError_.clear();
        return true;
    }
    auto result = client_.dropStandby(
        operation.reserve,
        operation.idempotencyKey);
    if (result.error == LocalAgentError::Unavailable) {
        lastStandbyError_ = standbyErrorCode(result);
        return false;
    }
    applyStandbyStatus(result.status);
    if (!result.succeeded()) {
        lastStandbyError_ = standbyErrorCode(result);
        return false;
    }
    pendingStandbyDrop_.reset();
    settleDroppedPromotion(operation.reserve, result.status);
    if (pendingStandbyPrepare_ && pendingStandbyPrepare_->selection == operation.reserve.selection &&
        result.status.state == LocalAgentStandbyState::Empty && !result.status.reserve) {
        pendingStandbyPrepare_.reset();
    }
    lastStandbyError_.clear();
    return true;
}

bool LocalAgentVpnAgent::resolvePendingStandbyPromotion()
{
    if (!pendingStandbyPromotion_.has_value()) {
        return true;
    }
    const auto operation = *pendingStandbyPromotion_;
    if (reconcileStandbyReadOnly() && active_.has_value() &&
        active_->handle == operation.reserveHandle) {
        auto replay = client_.promoteStandby(
            operation.active,
            operation.reserve,
            operation.idempotencyKey);
        if (!replay.succeeded()) {
            applyStandbyStatus(replay.status);
            lastStandbyError_ = standbyErrorCode(replay);
            if (completedStandbyRollback(replay, operation.active)) {
                pendingStandbyPromotion_.reset();
                return true;
            }
            return false;
        }
        applyStandbyStatus(replay.status);
        pendingStandbyPromotion_.reset();
        lastStandbyError_.clear();
        return true;
    }
    auto result = client_.promoteStandby(
        operation.active,
        operation.reserve,
        operation.idempotencyKey);
    if (result.error == LocalAgentError::Unavailable) {
        lastStandbyError_ = standbyErrorCode(result);
        return false;
    }
    applyStandbyStatus(result.status);
    if (!result.succeeded()) {
        lastStandbyError_ = standbyErrorCode(result);
        if (completedStandbyRollback(result, operation.active) ||
            (result.oldActiveRetained && result.status.detailCode == StandbyProfileSuperseded)) {
            pendingStandbyPromotion_.reset();
            return true;
        }
        return false;
    }
    pendingStandbyPromotion_.reset();
    lastStandbyError_.clear();
    return true;
}

void LocalAgentVpnAgent::applyObservedState(
    const LocalAgentSessionResult& result)
{
    if (result.error != LocalAgentError::None) {
        return;
    }
    if (result.state ==
            LocalAgentConnectionState::Connected ||
        result.state ==
            LocalAgentConnectionState::CleanupRequired) {
        if (result.selection.has_value()) {
            activeCandidateId_ =
                result.selection->candidateId;
            const auto protocol = candidateProtocols_.find(
                result.selection->candidateId);
            if (!active_.has_value()) {
                // The service matrix now reflects the policy and engine of
                // this bound connection, rather than its disconnected state.
                if (connectionSplitPolicy_.routingRulesEnabled || connectionSplitPolicy_.applicationsMode != SplitTunnelMode::Off) {
                    standbyCapabilitiesCache_.reset();
                    standbyCapabilitiesRetryAt_ = {};
                    standbyCapabilitiesRetryAttempt_ = 0U;
                }
                active_ = Instance{
                    .handle = assignHandle(),
                    .role = Role::Active,
                    .candidateId = result.selection->candidateId,
                    .protocol = protocol == candidateProtocols_.end()
                        ? std::string{} : protocol->second,
                    .state = failover::PathState::Active,
                    .selection = result.selection,
                };
            } else {
                if (active_->selection != result.selection) {
                    active_->connectSequence = 0U;
                    active_->appliedSplitPolicy.reset();
                }
                active_->candidateId = result.selection->candidateId;
                if (protocol != candidateProtocols_.end()) {
                    active_->protocol = protocol->second;
                }
                active_->state = failover::PathState::Active;
                active_->selection = result.selection;
            }
        }
        return;
    }
    activeCandidateId_.reset();
    active_.reset();
    activeHealthUnavailable_.reset();
}

void LocalAgentVpnAgent::applyStandbyStatus(
    const LocalAgentStandbyStatus& status)
{
    if (status.active.has_value()) {
        const auto& activeIdentity = *status.active;
        const auto reserveWasPromoted = reserve_.has_value() &&
            reserve_->identity.has_value() &&
            reserve_->identity->generation == activeIdentity.generation;
        if (reserveWasPromoted) {
            if (active_.has_value()) {
                auto old = std::move(*active_);
                old.role = Role::Retired;
                old.state = failover::PathState::Stopped;
                retired_.push_back(std::move(old));
            }
            active_ = std::move(*reserve_);
            active_->role = Role::Active;
            active_->state = failover::PathState::Active;
            active_->identity = activeIdentity;
            active_->selection = activeIdentity.selection;
            activeCandidateId_ = active_->candidateId;
            reserve_.reset();
        } else if (active_.has_value()) {
            if (!keptAcrossRefresh(active_->identity, activeIdentity) &&
                ((active_->identity && active_->identity->generation != activeIdentity.generation) ||
                    active_->selection != activeIdentity.selection)) {
                active_->connectSequence = 0U;
                active_->appliedSplitPolicy.reset();
            }
            active_->identity = activeIdentity;
            active_->selection = activeIdentity.selection;
            active_->candidateId = activeIdentity.selection.candidateId;
            active_->state = failover::PathState::Active;
            activeCandidateId_ = active_->candidateId;
        }
    }

    if (status.reserve.has_value()) {
        const auto& reserveIdentity = *status.reserve;
        if (!reserve_.has_value()) {
            reserve_ = Instance{
                .handle = assignHandle(),
                .role = Role::Reserve,
                .candidateId = reserveIdentity.selection.candidateId,
                .protocol = {},
                .state = pathStateForStandby(status.state,
                    status.reserve),
                .identity = reserveIdentity,
                .selection = reserveIdentity.selection,
            };
        } else {
            if (!keptAcrossRefresh(reserve_->identity, reserveIdentity) &&
                ((reserve_->identity && reserve_->identity->generation != reserveIdentity.generation) ||
                    reserve_->selection != reserveIdentity.selection))
                reserve_->appliedSplitPolicy.reset();
            reserve_->identity = reserveIdentity;
            reserve_->selection = reserveIdentity.selection;
            reserve_->candidateId =
                reserveIdentity.selection.candidateId;
            reserve_->state = pathStateForStandby(
                status.state,
                status.reserve);
        }
        if (reserve_->protocol.empty()) {
            const auto protocol = candidateProtocols_.find(
                reserve_->candidateId);
            if (protocol != candidateProtocols_.end()) {
                reserve_->protocol = protocol->second;
            }
        }
        if (pendingStandbyPrepare_ &&
            sameCandidateInNewerProfile(pendingStandbyPrepare_->selection, reserveIdentity.selection)) {
            // Only the final receipt of this Prepare was lost. The service
            // raises the version of a completed reserve alone, and refuses
            // the older version from now on.
            if (reserve_->handle == pendingStandbyPrepare_->handle)
                reserve_->appliedSplitPolicy = pendingStandbyPrepare_->splitPolicy;
            pendingStandbyPrepare_.reset();
        }
    } else if (status.state == LocalAgentStandbyState::Empty ||
               status.state == LocalAgentStandbyState::Unavailable) {
        reserve_.reset();
    } else if (reserve_.has_value()) {
        reserve_->state = pathStateForStandby(status.state, status.reserve);
    }
}

failover::AgentConnectResult
LocalAgentVpnAgent::connectResult(
    const LocalAgentSessionResult& result,
    const LocalAgentSessionSelection& expected, const SplitTunnelPolicy& sentPolicy)
{
    if (result.succeeded() &&
        result.state ==
            LocalAgentConnectionState::Connected &&
        result.selection ==
            std::optional<LocalAgentSessionSelection>{
                expected}) {
        // An idempotent replay can accept the earlier request after the GUI
        // has already bound the saved policy for a new connection attempt.
        lastAcceptedConnectUsedBoundPolicy_ = sentPolicy == connectionSplitPolicy_;
        const auto sequence = ++acceptedConnectSequence_;
        if (active_ && active_->selection == expected) {
            active_->connectSequence = sequence;
            active_->appliedSplitPolicy = sentPolicy;
        }
        return failover::AgentConnectResult::success();
    }
    return failover::AgentConnectResult::failure(
        resultErrorCode(result));
}

LocalAgentStandbyCapabilities
LocalAgentVpnAgent::standbyCapabilities() const
{
    const auto now = healthClock_();
    if (standbyCapabilitiesCache_ && now < standbyCapabilitiesExpires_) return *standbyCapabilitiesCache_;
    // Until the service answers again its last confirmed answer describes the
    // reserve it already holds. A busy service used to look like one that
    // cannot hold a reserve, and a healthy reserve was dropped for it.
    const auto lastKnown = [this] {
        return standbyCapabilitiesCache_ ? *standbyCapabilitiesCache_
            : LocalAgentStandbyCapabilities{.admissionError = standbyCapabilitiesError_};
    };
    if (now < standbyCapabilitiesRetryAt_) return lastKnown();
    LocalAgentStandbyCapabilities observed;
    try { observed = client_.extensionCapabilities(); }
    catch (...) { observed.admissionError = LocalAgentError::Unavailable; }
    if (observed.admissionError != LocalAgentError::None) {
        standbyCapabilitiesError_ = observed.admissionError;
        if (standbyCapabilitiesRefused(observed.admissionError)) standbyCapabilitiesCache_.reset();
        const auto delay = std::chrono::seconds{1U << (std::min)(standbyCapabilitiesRetryAttempt_, 2U)};
        if (standbyCapabilitiesRetryAttempt_ < 2U) ++standbyCapabilitiesRetryAttempt_;
        standbyCapabilitiesRetryAt_ = now + delay;
        return lastKnown();
    }
    standbyCapabilitiesRetryAttempt_ = 0U;
    standbyCapabilitiesRetryAt_ = {};
    standbyCapabilitiesError_ = LocalAgentError::None;
    standbyCapabilitiesCache_ = observed;
    // Even a confirmed unsupported answer belongs to one service lifetime.
    // A later service upgrade/restart is rediscovered without restarting GUI.
    standbyCapabilitiesExpires_ = now + std::chrono::seconds{30};
    return observed;
}

LocalAgentVpnAgent::Instance* LocalAgentVpnAgent::findInstance(
    const failover::TunnelHandle handle)
{
    if (active_.has_value() && active_->handle == handle) {
        return &*active_;
    }
    if (reserve_.has_value() && reserve_->handle == handle) {
        return &*reserve_;
    }
    auto found = std::ranges::find(
        retired_, handle, &Instance::handle);
    return found == retired_.end() ? nullptr : &*found;
}

const LocalAgentVpnAgent::Instance* LocalAgentVpnAgent::findInstance(
    const failover::TunnelHandle handle) const
{
    if (active_.has_value() && active_->handle == handle) {
        return &*active_;
    }
    if (reserve_.has_value() && reserve_->handle == handle) {
        return &*reserve_;
    }
    const auto found = std::ranges::find(
        retired_, handle, &Instance::handle);
    return found == retired_.end() ? nullptr : &*found;
}

failover::TunnelHandle LocalAgentVpnAgent::assignHandle()
{
    return nextHandle_++;
}

bool LocalAgentVpnAgent::reconcileStandbyReadOnly()
{
    const auto result = client_.standbyHealth();
    if (result.error == LocalAgentError::Unavailable) {
        return false;
    }
    applyStandbyStatus(result.status);
    return result.error == LocalAgentError::None;
}

failover::HealthSnapshot LocalAgentVpnAgent::mapHealth(
    const LocalAgentHealthSnapshot& snapshot,
    const std::string* protocol) const
{
    // Userspace engines report their own entry transport evidence. Diagnostic
    // proxy requests need not create any TUN RX. Unknown protocols
    // keep the WireGuard peer receive requirement.
    const auto* descriptor = protocol == nullptr
        ? nullptr : findProtocolDescriptor(*protocol);
    return {
        .engineHealthy = snapshot.engineHealthy,
        .nativeAuthenticated = snapshot.nativeAuthenticated,
        .rxObserved = snapshot.rxObserved,
        .dnsHealthy = snapshot.dnsHealthy,
        .egressProbeHealthy = snapshot.egressProbeHealthy,
        .hardFailure = snapshot.hardFailure,
        .receiveRequired = descriptor == nullptr ||
            (descriptor->engine != ProtocolEngineKind::Hysteria2 &&
             descriptor->engine != ProtocolEngineKind::XrayReality),
        .rxBytes = snapshot.rxBytes,
        .txBytes = snapshot.txBytes,
        .counterIdentity = snapshot.counterIdentity,
        .peerStatisticsAvailable = snapshot.peerStatisticsAvailable,
        .handshakeAgeBucket = snapshot.handshakeAgeBucket,
        .probeFresh = snapshot.probeFresh,
        .probeAgeMilliseconds = snapshot.probeAgeMilliseconds,
        .lastProofError = snapshot.lastProofError,
        .proofKind = snapshot.proofKind,
        .actualExitRegion = snapshot.probeFresh && snapshot.dnsHealthy && snapshot.egressProbeHealthy
            ? snapshot.actualExitRegion : std::string{},
        .nameRulesDnsState = snapshot.nameRulesDnsState,
    };
}

} // namespace devour::agent
