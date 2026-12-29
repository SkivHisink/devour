#include "agent/linux/LinuxVpnAgentBackend.h"

#include "agent/CredentialEnvelope.h"
#include "agent/ProtocolConfiguration.h"
#include "agent/ProfileValidityProof.h"
#include "agent/TrafficJournal.h"
#include "agent/linux/LinuxAgentIpcContract.h"
#include "agent/linux/LinuxDeviceRoutingRules.h"
#include "agent/linux/LinuxConnectProtection.h"
#include "agent/linux/LinuxProfileIdentifier.h"
#include "diagnostics/DiagnosticLog.h"

#include <openssl/crypto.h>

#include <algorithm>
#include <atomic>
#include <cstdio>
#include <limits>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace devour::agent {
namespace {

using diagnostics::Event;
using diagnostics::Field;

void recordCommandResult(const LocalAgentCommand command,
                         const LocalAgentWireResponse& response) noexcept
{
    const auto& health = response.counterHealth ? response.counterHealth : response.health;
    const auto sessionError = response.session ? response.session->sessionError :
        health ? health->sessionError : LocalAgentSessionError::None;
    const auto error = health && health->error != LocalAgentError::None ? health->error : response.error;
    const bool nativeFailure = health && health->snapshot &&
        (!health->snapshot->engineHealthy || health->snapshot->hardFailure);
    const bool succeeded = error == LocalAgentError::None &&
        sessionError == LocalAgentSessionError::None && !nativeFailure;
    const bool mutation = command == LocalAgentCommand::StageProfile ||
        command == LocalAgentCommand::ConnectSession || command == LocalAgentCommand::DisconnectSession ||
        command == LocalAgentCommand::ReleaseProtection;
    if (mutation || !succeeded) {
        diagnostics::record(command == LocalAgentCommand::ReleaseProtection
                ? Event::ProtectionRelease : Event::AgentCommandResult,
            {{Field::Command, static_cast<std::uint64_t>(command)},
             {Field::AgentError, static_cast<std::uint64_t>(error)},
             {Field::Error, static_cast<std::uint64_t>(nativeFailure
                 ? LocalAgentSessionError::HealthUnavailable : sessionError)},
             {Field::Success, succeeded}});
    }
}

[[nodiscard]] std::shared_ptr<IProfileValidityClock> profileClock(
    std::shared_ptr<IProfileValidityClock> supplied,
    const std::shared_ptr<const AgentEncryptionIdentityMaterial>& identity)
{
    if (supplied) {
        return supplied;
    }
    if (!identity || !isValidAgentEncryptionIdentityMaterial(*identity)) {
        throw std::invalid_argument("invalid Linux profile validity identity");
    }
    return std::make_shared<AuthenticatedProfileValidityClock>(
        std::make_shared<SystemProfileValidityClock>(), *identity);
}

[[nodiscard]] bool validSelection(
    const LocalAgentSessionSelection& selection) noexcept
{
    return isCanonicalLinuxProfileIdentifier(selection.profileId) &&
        isCanonicalLinuxProfileIdentifier(selection.deviceId) &&
        isCanonicalLinuxProfileIdentifier(selection.candidateId) &&
        selection.manifestVersion > 0U;
}

[[nodiscard]] bool supportedLinuxProtocol(const std::string_view protocol) noexcept
{
    // The Linux Xray runtime protects TCP only. Shadowsocks also opens UDP
    // sockets, so registering the shared Xray engine cannot enable it here.
    return protocol != "shadowsocks";
}

[[nodiscard]] bool validOperationKey(
    const std::string_view value,
    const std::string_view prefix)
{
    return value.starts_with(prefix) &&
        isCanonicalRequestId(std::string(value.substr(prefix.size())));
}

[[nodiscard]] LocalAgentSessionResult sessionFailure(
    const LocalAgentSessionError error,
    std::string adapterErrorCode = {})
{
    LocalAgentSessionResult result;
    result.sessionError = error;
    result.adapterErrorCode = std::move(adapterErrorCode);
    result.state = error == LocalAgentSessionError::RecoveryRequired ||
            error == LocalAgentSessionError::RecoveryFailure ||
            error == LocalAgentSessionError::CleanupFailure ||
            error == LocalAgentSessionError::JournalFailure
        ? LocalAgentConnectionState::CleanupRequired
        : LocalAgentConnectionState::Disconnected;
    return result;
}

[[nodiscard]] LocalAgentSessionResult disconnectedSession()
{
    LocalAgentSessionResult result;
    result.state = LocalAgentConnectionState::Disconnected;
    return result;
}

[[nodiscard]] std::string adapterErrorCode(
    const VpnAdapterError error)
{
    return "linux_adapter_error_" +
        std::to_string(static_cast<unsigned int>(error));
}

} // namespace

bool LinuxRecoveryResult::complete() const noexcept
{
    return journalTable == LinuxRecoveryState::Absent && std::ranges::all_of(adapters, [](const auto& item) {
        return item.adapter == LinuxRecoveryState::Absent && item.guard == LinuxRecoveryState::Absent;
    });
}

LinuxVpnAgentBackend::LinuxVpnAgentBackend(
    std::shared_ptr<const AgentEncryptionIdentityMaterial> identity,
    std::shared_ptr<VpnAdapterRegistry> adapters,
    std::shared_ptr<IProfileValidityClock> clock,
    std::shared_ptr<ILinuxProfileValidityStore> validityStore,
    std::shared_ptr<ILinuxTunnelRouteApi> tunnelRouteApi,
    std::unique_ptr<LinuxJournalObserver> journalObserver,
    ObserveJournalSession observeJournalSession,
    const StartupRecovery startupRecovery, const std::chrono::milliseconds startupRecoveryBudget,
    const std::chrono::milliseconds journalConsumerGrace)
    : identity_(std::move(identity))
    , adapters_(std::move(adapters))
    , clock_(profileClock(std::move(clock), identity_))
    , validityState_(clock_, std::move(validityStore))
    , tunnelRouteApi_(std::move(tunnelRouteApi))
    , journalObserver_(std::move(journalObserver))
    , observeJournalSession_(std::move(observeJournalSession))
    , journalConsumerGrace_(journalConsumerGrace)
    , startupRecoveryBudget_(startupRecoveryBudget)
{
    if (!identity_ || !isValidAgentEncryptionIdentityMaterial(*identity_) ||
        !adapters_ || adapters_->registrations().empty()) {
        throw std::invalid_argument("invalid Linux VPN agent backend");
    }
    for (const auto& registration : adapters_->registrations()) recovery_.adapters.push_back({registration.engine});
    recoveryFailed_ = !validityState_.healthy();
    validityCleanupScheduled_ = recoveryFailed_;
    scheduleRecoveryUnlocked();
    recordSessionStateUnlocked();
    if (startupRecovery == StartupRecovery::Immediate) {
        startupRecoveryDeadline_.store(LinuxAgentClock::now() + startupRecoveryBudget_);
        recoverResourcesUnlocked();
        startRecovery();
    }
}

LinuxVpnAgentBackend::~LinuxVpnAgentBackend()
{
    static_cast<void>(shutdown());
}

void LinuxVpnAgentBackend::startRecovery(std::function<void()> startupRecovered, const bool startupPrerequisitesMet,
    std::function<bool()> retireStartupGuards)
{
    if (startupRecoveryStarted_) return;
    startupRecovered_ = std::move(startupRecovered);
    retireStartupGuards_ = std::move(retireStartupGuards);
    startupPrerequisitesMet_ = startupPrerequisitesMet;
    if (startupRecoveryDeadline_.load() == LinuxAgentClock::time_point::max())
        startupRecoveryDeadline_.store(LinuxAgentClock::now() + startupRecoveryBudget_);
    readinessWorker_ = std::jthread([this](std::stop_token stop) { watchReadiness(stop); });
    watchdog_ = std::thread([this] { watchValidity(); });
    startupRecoveryStarted_ = true;
}

LinuxStartupRecoveryPhase LinuxVpnAgentBackend::startupRecoveryPhase() const noexcept
{
    auto phase = startupRecoveryPhase_.load();
    if (phase == LinuxStartupRecoveryPhase::Pending && LinuxAgentClock::now() >= startupRecoveryDeadline_.load()) {
        if (startupRecoveryPhase_.compare_exchange_strong(phase, LinuxStartupRecoveryPhase::Failed))
            return LinuxStartupRecoveryPhase::Failed;
    }
    return phase;
}

bool LinuxVpnAgentBackend::startupRecoveryRetirementDue() const noexcept
{
    return startupRecoveryPhase() == LinuxStartupRecoveryPhase::Failed &&
        LinuxAgentClock::now() - startupRecoveryDeadline_.load() >= LinuxStartupRecoveryFailureNotice;
}

void LinuxVpnAgentBackend::setConnectRetired(std::function<void()> retired)
{
    std::scoped_lock lock(mutex_);
    connectRetired_ = std::move(retired);
}

LocalAgentWireResponse LinuxVpnAgentBackend::handle(
    const std::string& uniqueSender,
    LocalAgentWireRequest request)
{
    return connect(uniqueSender, std::move(request), {});
}

LocalAgentWireResponse LinuxVpnAgentBackend::connect(
    const std::string& uniqueSender, LocalAgentWireRequest request, const AdmitConnect& admit)
{
    const auto command = request.command;
    if (command == LocalAgentCommand::StageProfile || command == LocalAgentCommand::ConnectSession ||
        command == LocalAgentCommand::DisconnectSession || command == LocalAgentCommand::ReleaseProtection) {
        diagnostics::record(Event::ConnectionCommand, {{Field::Command, static_cast<std::uint64_t>(command)}});
    }
    try {
        auto response = handleRequest(uniqueSender, std::move(request), admit);
        recordCommandResult(command, response);
        return response;
    } catch (...) {
        diagnostics::record(Event::RuntimeFailure,
            {{Field::Command, static_cast<std::uint64_t>(command)}, {Field::Success, 0U}});
        throw;
    }
}

LocalAgentWireResponse LinuxVpnAgentBackend::handleRequest(
    const std::string& uniqueSender,
    LocalAgentWireRequest request, const AdmitConnect& admit)
{
    std::unique_lock lock(mutex_);
    enforceValidityUnlocked();
    LocalAgentWireResponse response;
    response.requestId = request.context.requestId;
    if (stopped_) {
        response.error = LocalAgentError::Unavailable;
        return response;
    }
    if (!isCanonicalLinuxUniqueSender(uniqueSender) ||
        pending_.contains(uniqueSender)) {
        response.error = LocalAgentError::Rejected;
        return response;
    }
    switch (request.command) {
    case LocalAgentCommand::Capabilities: {
        auto protocols = adapters_->supportedProtocolCodes();
        std::erase_if(protocols, [](const std::string& protocol) {
            return !supportedLinuxProtocol(protocol);
        });
        const auto sample = sampleProfileValidityCapabilities(*clock_);
        response.capabilities = LocalAgentCapabilities{
            .available = !recoveryRequired() && !protocols.empty(),
            .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes,
            .supportedProtocols = std::move(protocols),
            .sessionCommandsAvailable = true,
            .healthCommandAvailable = true,
            .profileBootId = sample
                ? std::optional<std::string>(sample->profileBootId) : std::nullopt,
            .profileBootElapsedMilliseconds = sample
                ? std::optional<std::uint64_t>(sample->profileBootElapsedMilliseconds) : std::nullopt,
        };
        return response;
    }
    case LocalAgentCommand::EncryptionIdentity:
        response.encryptionIdentity = identity_->identity;
        return response;
    case LocalAgentCommand::StageProfile:
        return handleStage(uniqueSender, std::move(request));
    case LocalAgentCommand::ConnectSession:
        return handleConnect(uniqueSender, std::move(request), admit);
    case LocalAgentCommand::DisconnectSession:
        return handleDisconnect(uniqueSender, std::move(request));
    case LocalAgentCommand::ReleaseProtection:
        if (!validOperationKey(request.context.idempotencyKey, "release-protection:") ||
            active_ || !pending_.empty()) {
            response.error = LocalAgentError::Rejected;
        } else {
            response.session = releaseIdleProtection();
        }
        return response;
    case LocalAgentCommand::SessionStatus:
        response.session = statusUnlocked();
        return response;
    case LocalAgentCommand::GetTunnelRoute:
        response.tunnelRoute = tunnelRouteUnlocked(lock);
        response.error = response.tunnelRoute ? LocalAgentError::None : LocalAgentError::Unavailable;
        return response;
    case LocalAgentCommand::ConnectOpenVpnLan:
    case LocalAgentCommand::DisconnectOpenVpnLan:
    case LocalAgentCommand::OpenVpnLanStatus:
    case LocalAgentCommand::ReleaseOpenVpnLanProtection:
        // The Linux composition owns one primary session. Never interpret an
        // opt-in LAN command as primary health, disconnect, or guard release.
        response.error = LocalAgentError::CapabilityUnavailable;
        return response;
    case LocalAgentCommand::TrafficJournal:
        return handleTrafficJournal(std::move(request));
    case LocalAgentCommand::ProtectionStatus:
        // No typed protection machine on Linux: an explicit, authenticated
        // refusal lets the owner's Stop use the legacy disconnect/release
        // lane. Never answer it as session health.
        response.error = LocalAgentError::CapabilityUnavailable;
        return response;
    case LocalAgentCommand::SessionHealth:
    case LocalAgentCommand::EgressHealth:
        break;
    }

    const bool includeEgress = request.command == LocalAgentCommand::EgressHealth;
    auto& health = includeEgress ? response.counterHealth : response.health;
    response.includeEgressProof = includeEgress;
    if (recoveryRequired()) {
        health = LocalAgentHealthResult{
            .error = LocalAgentError::None,
            .sessionError = LocalAgentSessionError::RecoveryRequired,
            .adapterErrorCode = "linux_runtime_recovery_required",
            .snapshot = std::nullopt,
        };
        return response;
    }
    if (!active_.has_value()) {
        health = LocalAgentHealthResult{
            .error = LocalAgentError::None,
            .sessionError = LocalAgentSessionError::ProfileUnavailable,
            .adapterErrorCode = "no_active_linux_session",
            .snapshot = std::nullopt,
        };
        return response;
    }
    const auto binding = *active_;
    const auto generation = activeGeneration_;
    lock.unlock();
    const VpnAdapterHealth native = binding.adapter->health(binding.handle);
    lock.lock();
    enforceValidityUnlocked();
    if (stopped_ || recoveryRequired() || !active_ || generation != activeGeneration_ ||
        active_->selection != binding.selection || active_->handle != binding.handle ||
        active_->adapter != binding.adapter || active_->readinessExpired ||
        validityError_ != LocalAgentSessionError::None) {
        health = LocalAgentHealthResult{
            .error = LocalAgentError::Unavailable,
            .sessionError = LocalAgentSessionError::HealthUnavailable,
            .adapterErrorCode = "linux_health_binding_changed",
            .snapshot = std::nullopt,
        };
        return response;
    }
    acceptReadinessUnlocked(native);
    health = LocalAgentHealthResult{
        .error = LocalAgentError::None,
        .sessionError = LocalAgentSessionError::None,
        .adapterErrorCode = includeEgress && native.confirmedEgressFailure ? "egress_probe_failed" : "",
        .snapshot = LocalAgentHealthSnapshot{
            .selection = active_->selection,
            .engineHealthy = native.engineHealthy,
            .nativeAuthenticated = native.nativeAuthenticated,
            .rxObserved = native.rxObserved,
            .dnsHealthy = native.engineHealthy,
            .egressProbeHealthy = includeEgress && native.egressProbeHealthy,
            .hardFailure = native.hardFailure,
            .rxBytes = native.rxBytes,
            .txBytes = native.txBytes,
            .probeFresh = includeEgress && native.probeFresh,
        },
    };
    return response;
}

bool LinuxVpnAgentBackend::acknowledge(
    const std::string& uniqueSender,
    const std::string& requestId)
{
    std::scoped_lock lock(mutex_);
    enforceValidityUnlocked();
    if (stopped_ || recovering_) {
        return false;
    }
    const auto pending = pending_.find(uniqueSender);
    if (pending == pending_.end()) {
        return true;
    }
    if (pending->second.requestId != requestId) {
        return false;
    }
    if (pending->second.validityError != LocalAgentSessionError::None) {
        return false;
    }
    if (pending->second.kind == PendingKind::StageProfile) {
        if (!pending->second.stagedProfile.has_value()) {
            return false;
        }
        stagedProfile_ = std::move(pending->second.stagedProfile);
        lease_ = std::move(pending->second.lease);
        if (active_) active_->selection.manifestVersion = stagedProfile_->manifestVersion;
        validityError_ = LocalAgentSessionError::None;
        diagnostics::record(Event::ProfileStaged,
            {{Field::ManifestVersion, stagedProfile_->manifestVersion},
             {Field::Epoch, stagedProfile_->validity ? stagedProfile_->validity->epoch : 0U},
             {Field::Success, 1U}});
    } else {
        if (!pending->second.instance.has_value() || active_.has_value()) {
            return false;
        }
        active_ = std::move(pending->second.instance);
        const auto clock = clock_->sample();
        const auto grace = std::chrono::seconds(stagedProfile_->connectGraceSeconds);
        const auto budget = static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(grace).count());
        active_->readinessFallbackDeadline = LinuxAgentClock::now() + grace;
        active_->readinessDeadlineMs = clock
            ? std::min(clock->elapsedMilliseconds, (std::numeric_limits<std::uint64_t>::max)() - budget) + budget
            : 0U;
        ++activeGeneration_;
        readinessWake_.notify_one();
        refreshTrafficJournalUnlocked();
        diagnosticCleanup_.reset();
    }
    pending_.erase(pending);
    recordSessionStateUnlocked();
    return true;
}

void LinuxVpnAgentBackend::abandon(
    const std::string& uniqueSender,
    const std::string& requestId) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto pending = pending_.find(uniqueSender);
        if (pending == pending_.end() ||
            pending->second.requestId != requestId) {
            return;
        }
        if (pending->second.kind == PendingKind::Connect &&
            pending->second.instance.has_value() &&
            !pending->second.instance->adapter
                 ->destroy(pending->second.instance->handle)
                 .succeeded()) {
            scheduleRecoveryUnlocked();
            pending->second.validityError = LocalAgentSessionError::CleanupFailure;
            recordCleanupUnlocked(false);
            return;
        }
        if (pending->second.kind == PendingKind::Connect) {
            if (connectRetired_) connectRetired_();
            recordCleanupUnlocked(true);
        }
        pending_.erase(pending);
    } catch (...) {
        recoveryFailed_ = true;
    }
}

bool LinuxVpnAgentBackend::shutdown() noexcept
{
    if (!startupRecoveryStarted_) {
        // Startup did not acquire the name or start native recovery.
        return true;
    }
    {
        std::scoped_lock stopLock(watchdogMutex_);
        watchdogStop_.store(true, std::memory_order_release);
    }
    watchdogWake_.notify_all();
    readinessWorker_.request_stop();
    if (readinessWorker_.joinable()) readinessWorker_.join();
    if (watchdog_.joinable()) {
        watchdog_.join();
    }
    if (!startupPrerequisitesMet_) return true;
    try {
        std::scoped_lock lock(mutex_);
        stopped_ = true;
        const bool journalStopped = !journalObserver_ || journalObserver_->shutdown();
        TrafficJournal::instance().setEnabled(false);
        bool succeeded = validityState_.observe() && journalStopped;
        for (auto& [sender, operation] : pending_) {
            static_cast<void>(sender);
            if (operation.kind == PendingKind::Connect &&
                operation.instance.has_value()) {
                succeeded = operation.instance->adapter
                                ->destroy(operation.instance->handle)
                                .succeeded() &&
                    succeeded;
            }
        }
        pending_.clear();
        if (active_.has_value()) {
            const bool destroyed =
                active_->adapter->destroy(active_->handle).succeeded();
            succeeded = destroyed && succeeded;
            if (destroyed) {
                active_.reset();
            }
        }
        succeeded = adapters_->destroyAll().succeeded() && succeeded;
        // A stopped daemon no longer has a recovery request. Release exact
        // guard ownership after native teardown, even if a GUI is absent.
        succeeded = adapters_->releaseProtection().succeeded() && succeeded;
        stagedProfile_.reset();
        lease_.reset();
        if (!succeeded) {
            recoveryFailed_ = true;
        }
        recordCleanupUnlocked(succeeded);
        return succeeded;
    } catch (...) {
        recoveryFailed_ = true;
        return false;
    }
}

LocalAgentWireResponse LinuxVpnAgentBackend::handleStage(
    const std::string& uniqueSender,
    LocalAgentWireRequest request)
{
    LocalAgentWireResponse response;
    response.requestId = request.context.requestId;
    if (recoveryRequired() || !pending_.empty() ||
        !request.stageProfile.has_value() ||
        request.context.idempotencyKey !=
            stageProfileIdempotencyKey(*request.stageProfile) ||
        !validateStage(*request.stageProfile)) {
        response.error = LocalAgentError::Rejected;
        return response;
    }
    if (active_) {
        // A restarted client may acknowledge the exact held profile without
        // replacing the live instance. The idempotency key contains only its
        // profile/version, so require every canonical payload byte as well.
        const auto& stage = *request.stageProfile;
        const auto held = stagedProfile_ ? stageProfilePayloadDigest(*stagedProfile_) : std::nullopt;
        const auto incoming = stageProfilePayloadDigest(stage);
        if (!stagedProfile_ || !lease_ || stagedProfile_->protocolVersion != stage.protocolVersion ||
            !held || !incoming || (*held != *incoming && !canRenewActiveLease(stage))) {
            response.error = LocalAgentError::Rejected;
            return response;
        }
    }
    auto prepared = validityState_.prepare(*request.stageProfile);
    if (!prepared.lease) {
        response.error = prepared.error;
        return response;
    }
    // Once a higher epoch/version is durable, an abandoned handoff must not
    // reconnect the previously staged profile through the old in-memory slot.
    // An active replay or renewal keeps the current authority until ACK. Abandon
    // or a refused ACK must leave its original lease and instance intact.
    if (!active_) {
        stagedProfile_.reset();
        lease_.reset();
    }
    PendingOperation pending;
    pending.kind = PendingKind::StageProfile;
    pending.requestId = request.context.requestId;
    pending.stagedProfile = std::move(request.stageProfile);
    pending.lease = std::move(prepared.lease);
    pending_.emplace(uniqueSender, std::move(pending));
    return response;
}

LocalAgentWireResponse LinuxVpnAgentBackend::handleConnect(
    const std::string& uniqueSender,
    LocalAgentWireRequest request, const AdmitConnect& admit)
{
    LocalAgentWireResponse response;
    response.requestId = request.context.requestId;
    if (recoveryRequired()) {
        response.session = sessionFailure(
            LocalAgentSessionError::RecoveryRequired,
            "linux_runtime_recovery_required");
        return response;
    }
    if (!request.sessionSelection.has_value() ||
        !validSelection(*request.sessionSelection) ||
        !validOperationKey(
            request.context.idempotencyKey, "connect-session:")) {
        response.error = LocalAgentError::InvalidRequest;
        return response;
    }
    if (!pending_.empty()) {
        response.error = LocalAgentError::Rejected;
        return response;
    }
    const auto validity = validityError_ != LocalAgentSessionError::None ? validityError_ :
        lease_ ? lease_->checkNewConnection() : LocalAgentSessionError::None;
    if (validity != LocalAgentSessionError::None) {
        if (!validityState_.observe()) {
            recoveryFailed_ = true;
        }
        if (stagedProfile_ && !validityState_.invalidate(stagedProfile_->profileId,
                stagedProfile_->manifestVersion, validity)) {
            recoveryFailed_ = true;
        }
        response.session = sessionFailure(validity, "linux_profile_validity");
        return response;
    }
    if (active_.has_value()) {
        if (active_->readinessExpired) {
            response.session = statusUnlocked();
            return response;
        }
        // SessionStatus can observe a surviving tunnel. Only the sender that
        // admitted it can obtain a successful replay of its Connect.
        if (active_->sender == uniqueSender && active_->selection == *request.sessionSelection) {
            LocalAgentSessionResult result;
            result.state = LocalAgentConnectionState::Connected;
            result.selection = active_->selection;
            response.session = std::move(result);
        } else {
            response.session = sessionFailure(
                LocalAgentSessionError::SelectionMismatch,
                "linux_session_already_active");
        }
        return response;
    }
    if (!stagedProfile_ || !validityState_.isCurrent(stagedProfile_->profileId, stagedProfile_->manifestVersion)) {
        response.session = sessionFailure(LocalAgentSessionError::ProfileNotApplied, "linux_profile_not_staged");
        return response;
    }
    const AgentProfileCandidate* candidate =
        selectedCandidate(*request.sessionSelection);
    if (candidate == nullptr) {
        response.session = sessionFailure(
            LocalAgentSessionError::CandidateUnavailable,
            "linux_candidate_unavailable");
        return response;
    }
    auto adapter = adapters_->adapterFor(candidate->protocol);
    if (!supportedLinuxProtocol(candidate->protocol) || !adapter) {
        response.session = sessionFailure(
            LocalAgentSessionError::CandidateUnavailable,
            "linux_protocol_unavailable");
        return response;
    }
    // Linux enforces only device routing rules (ROADMAP 19), inside Xray.
    // Any other split selector would silently become a full tunnel here.
    std::optional<SplitTunnelPolicy> routingRules;
    if (request.splitTunnelPolicy.has_value()) {
        if (request.splitTunnelPolicy->routingRulesEnabled) {
            routingRules = std::move(*request.splitTunnelPolicy);
        } else if (*request.splitTunnelPolicy != SplitTunnelPolicy{}) {
            response.error = LocalAgentError::CapabilityUnavailable;
            return response;
        }
    }
    const auto* descriptor = findProtocolDescriptor(candidate->protocol);
    if (routingRules && (!descriptor || descriptor->engine != ProtocolEngineKind::XrayReality)) {
        response.session = sessionFailure(
            LocalAgentSessionError::CandidateUnavailable,
            "routing_rules_protocol_unavailable");
        return response;
    }
    LinuxDeviceRoutingRules::set(std::move(routingRules));
    auto opened = openCredentialEnvelope(
        *identity_,
        credentialEnvelopeContext(*stagedProfile_, *candidate),
        candidate->encryptedConfiguration);
    if (!opened.opened()) {
        response.session = sessionFailure(
            LocalAgentSessionError::CandidateUnavailable,
            "linux_credential_envelope_unavailable");
        return response;
    }
    const auto ownerUid = admit ? admit() : std::nullopt;
    if (admit && !ownerUid) {
        LinuxDeviceRoutingRules::set(std::nullopt);
        response.error = LocalAgentError::Unavailable;
        return response;
    }
    if (!request.linuxKillSwitchRequested && guardsRetained_) {
        if (!adapters_->releaseProtection().succeeded()) {
            scheduleRecoveryUnlocked();
            response.session = sessionFailure(LocalAgentSessionError::CleanupFailure,
                "linux_runtime_recovery_required");
            return response;
        }
        guardsRetained_ = false;
    }
    const LinuxConnectProtection protection(request.linuxKillSwitchRequested);
    auto readiness = std::make_shared<LinuxReadinessAdmission>();
    const LinuxReadinessAdmission::Scope bindReadiness(readiness);
    guardsRetained_ = request.linuxKillSwitchRequested;
    const VpnInstanceResult created = adapter->create(
        *candidate, std::move(*opened.plaintext));
    if (!created.created()) {
        // Fixed numbers only: the client sees just "adapter_failure".
        std::fprintf(stderr, "Devour Linux adapter create failed: engine=%u error=%u\n",
            descriptor ? static_cast<unsigned int>(descriptor->engine) + 1U : 0U,
            static_cast<unsigned int>(created.error));
        response.session = sessionFailure(
            created.error == VpnAdapterError::CleanupFailure
                ? LocalAgentSessionError::CleanupFailure
                : LocalAgentSessionError::AdapterFailure,
            adapterErrorCode(created.error));
        if (created.error == VpnAdapterError::CleanupFailure) {
            scheduleRecoveryUnlocked();
        } else if (connectRetired_) {
            connectRetired_();
        }
        return response;
    }
    const auto afterCreate = lease_ ? lease_->checkNewConnection()
                                    : LocalAgentSessionError::None;
    if (afterCreate != LocalAgentSessionError::None) {
        diagnostics::record(Event::DeadlineExpired,
            {{Field::Error, static_cast<std::uint64_t>(afterCreate)},
             {Field::Command, static_cast<std::uint64_t>(LocalAgentCommand::ConnectSession)}});
        if (!validityState_.observe()) {
            recoveryFailed_ = true;
        }
        if (!validityState_.invalidate(stagedProfile_->profileId,
                stagedProfile_->manifestVersion, afterCreate)) {
            recoveryFailed_ = true;
        }
        const bool destroyed = adapter->destroy(created.handle).succeeded();
        if (!destroyed) {
            scheduleRecoveryUnlocked();
            validityError_ = afterCreate;
            active_ = ActiveInstance{
                *request.sessionSelection, adapter, created.handle, uniqueSender, ownerUid};
        } else if (connectRetired_) {
            connectRetired_();
        }
        recordCleanupUnlocked(destroyed);
        response.session = sessionFailure(
            destroyed ? afterCreate : LocalAgentSessionError::CleanupFailure,
            "linux_profile_expired_during_create");
        return response;
    }

    LocalAgentSessionResult result;
    result.state = LocalAgentConnectionState::Connected;
    result.selection = *request.sessionSelection;
    response.session = std::move(result);
    PendingOperation pending;
    pending.kind = PendingKind::Connect;
    pending.requestId = request.context.requestId;
    pending.instance = ActiveInstance{
        .selection = *request.sessionSelection,
        .adapter = std::move(adapter),
        .handle = created.handle,
        .sender = uniqueSender,
        .ownerUid = ownerUid,
        .readiness = std::move(readiness),
    };
    diagnosticCleanup_.reset();
    pending_.emplace(uniqueSender, std::move(pending));
    return response;
}

LocalAgentWireResponse LinuxVpnAgentBackend::handleDisconnect(
    const std::string& uniqueSender, LocalAgentWireRequest request)
{
    LocalAgentWireResponse response;
    response.requestId = request.context.requestId;
    const auto& key = request.context.idempotencyKey;
    const bool heldDisconnect = validOperationKey(key, LinuxHeldDisconnectKeyPrefix);
    if (!heldDisconnect && !validOperationKey(key, LinuxDisconnectKeyPrefix) &&
        !validOperationKey(key, LinuxExplicitRecoveryDisconnectKeyPrefix)) {
        response.error = LocalAgentError::InvalidRequest;
        return response;
    }
    if (heldDisconnect && active_ && active_->sender != uniqueSender) {
        response.error = LocalAgentError::Rejected;
        return response;
    }
    if (!pending_.empty()) {
        response.error = LocalAgentError::Rejected;
        return response;
    }
    if (recovering_) {
        response.session = ownerReleaseStatusUnlocked();
        return response;
    }
    if (active_.has_value()) {
        const bool journalAbsent = retireTrafficJournalUnlocked();
        if (!active_->adapter->destroy(active_->handle).succeeded()) {
            scheduleRecoveryUnlocked();
            recordCleanupUnlocked(false);
            response.session = sessionFailure(
                LocalAgentSessionError::CleanupFailure,
                "linux_runtime_disconnect_failed");
            return response;
        }
        active_.reset();
        LinuxDeviceRoutingRules::set(std::nullopt);
        recordCleanupUnlocked(journalAbsent);
        if (!journalAbsent) {
            scheduleRecoveryUnlocked();
            response.session = ownerReleaseStatusUnlocked();
            return response;
        }
    }
    if (connectRetired_) connectRetired_();
    response.session = disconnectedSession();
    return response;
}

LocalAgentSessionResult LinuxVpnAgentBackend::releaseIdleProtection()
{
    if (!recovering_) {
        const bool journalAbsent = retireTrafficJournalUnlocked();
        const bool guardsAbsent = adapters_->releaseProtection().succeeded();
        if (guardsAbsent) guardsRetained_ = false;
        if (!journalAbsent || !guardsAbsent) scheduleRecoveryUnlocked();
    }
    return ownerReleaseStatusUnlocked();
}

LocalAgentWireResponse LinuxVpnAgentBackend::handleTrafficJournal(
    LocalAgentWireRequest request)
{
    LocalAgentWireResponse response;
    response.requestId = request.context.requestId;
    if (!request.trafficJournalQuery.has_value()) {
        response.error = LocalAgentError::InvalidRequest;
        return response;
    }
    auto& journal = TrafficJournal::instance();
    if (request.trafficJournalQuery->setEnabled.has_value()) {
        journal.setEnabled(*request.trafficJournalQuery->setEnabled);
    }
    journalRequestedAt_ = LinuxAgentClock::now();
    refreshTrafficJournalUnlocked();
    response.trafficJournal = journal.snapshot(
        request.trafficJournalQuery->since, trafficJournalNowMilliseconds());
    return response;
}

void LinuxVpnAgentBackend::refreshTrafficJournalUnlocked() noexcept
{
    auto& journal = TrafficJournal::instance();
    try {
        // Nobody reads the journal any more: the next request starts it again.
        const bool wanted = journal.enabled() &&
            (!journalRequestedAt_ || LinuxAgentClock::now() - *journalRequestedAt_ < journalConsumerGrace_);
        if (!wanted || !active_ || active_->readinessExpired || recoveryRequired() || stopped_) {
            if (journalObserver_) journalObserver_->refresh(std::nullopt);
            else journal.setState(TrafficJournalState::NotConnected);
            return;
        }
        const auto* candidate = selectedCandidate(active_->selection);
        const auto* descriptor = candidate ? findProtocolDescriptor(candidate->protocol) : nullptr;
        if (!descriptor || !active_->ownerUid) {
            static_cast<void>(retireTrafficJournalUnlocked());
            journal.setState(TrafficJournalState::Unavailable, "Linux traffic journal session binding unavailable");
            return;
        }
        if (journalObserver_ && observeJournalSession_) {
            const auto index = active_->adapter->interfaceLuid(active_->handle).value_or(0U);
            auto binding = observeJournalSession_(descriptor->engine, activeGeneration_,
                index <= std::numeric_limits<std::uint32_t>::max() ? static_cast<std::uint32_t>(index) : 0U,
                active_->handle);
            if (binding) {
                binding->ownerUid = active_->ownerUid;
                journalObserver_->refresh(std::move(binding));
                return;
            }
        }
        static_cast<void>(retireTrafficJournalUnlocked());
        journal.setState(TrafficJournalState::Unavailable, "Linux traffic journal observer unavailable");
    } catch (...) {
        static_cast<void>(retireTrafficJournalUnlocked());
        journal.setState(TrafficJournalState::Unavailable, "Linux traffic journal binding failed");
    }
}

bool LinuxVpnAgentBackend::retireTrafficJournalUnlocked() noexcept
{
    auto& journal = TrafficJournal::instance();
    journal.setState(TrafficJournalState::NotConnected);
    const bool absent = !journalObserver_ || journalObserver_->retire();
    journal.clear();
    return absent;
}

LocalAgentSessionResult LinuxVpnAgentBackend::statusUnlocked() const
{
    if (recoveryRequired()) {
        return sessionFailure(
            LocalAgentSessionError::RecoveryRequired,
            "linux_runtime_recovery_required");
    }
    if (!active_.has_value()) {
        if (std::ranges::any_of(pending_, [](const auto& entry) { return entry.second.instance.has_value(); })) {
            return sessionFailure(LocalAgentSessionError::HealthUnavailable, "linux_connect_awaiting_ack");
        }
        if (validityError_ != LocalAgentSessionError::None) {
            return sessionFailure(validityError_, "linux_profile_validity");
        }
        return disconnectedSession();
    }
    if (active_->readinessExpired) {
        return sessionFailure(LocalAgentSessionError::CleanupFailure, "linux_unready_cleanup_pending");
    }
    LocalAgentSessionResult result;
    result.state = LocalAgentConnectionState::Connected;
    result.selection = active_->selection;
    return result;
}

std::optional<LocalAgentTunnelRoute> LinuxVpnAgentBackend::tunnelRouteUnlocked(std::unique_lock<std::mutex>& lock)
{
    // Fixed step numbers only, printed when the refusal step changes, so a
    // polling client cannot flood the journal with one repeated line.
    static std::atomic<unsigned int> lastRefusal{0U};
    const auto refuse = [](const unsigned int step) -> std::optional<LocalAgentTunnelRoute> {
        if (lastRefusal.exchange(step) != step) {
            std::fprintf(stderr, "Devour Linux tunnel route refused: step=%u\n", step);
        }
        return std::nullopt;
    };
    if (recoveryRequired() || stopped_ || !active_ || !pending_.empty()) {
        return refuse(1U);
    }
    if (!stagedProfile_ || !tunnelRouteApi_ || !lease_ ||
        validityError_ != LocalAgentSessionError::None ||
        lease_->checkContinuation() != LocalAgentSessionError::None) {
        return refuse(2U);
    }
    if (selectedCandidate(active_->selection) == nullptr) {
        return refuse(3U);
    }
    const auto binding = active_->selection;
    const auto generation = activeGeneration_;
    const auto handle = active_->handle;
    const auto adapter = active_->adapter;
    const auto index = adapter->interfaceLuid(handle);
    if (!index || *index == 0U || *index > static_cast<std::uint64_t>(std::numeric_limits<int>::max()) ||
        adapter->candidateId(handle) != binding.candidateId) {
        return refuse(4U);
    }
    const auto exactInstance = [&] {
        if (adapter->interfaceLuid(handle) != index || adapter->candidateId(handle) != binding.candidateId) {
            return false;
        }
        std::size_t count = 0U;
        for (const auto& registration : adapters_->registrations()) {
            for (const auto& instance : registration.adapter->instances()) {
                if (registration.adapter != adapter || instance.handle != handle ||
                    instance.candidateId != binding.candidateId || instance.interfaceLuid != *index) {
                    return false;
                }
                ++count;
            }
        }
        return count == 1U;
    };
    if (!exactInstance()) {
        return refuse(5U);
    }
    const auto healthy = [&] {
        const auto health = adapter->health(handle);
        return health.engineHealthy && health.nativeAuthenticated && !health.hardFailure;
    };
    // Health includes native DNS inspection too. Keep all blocking probes
    // outside the deadline state lock, then verify this exact generation.
    lock.unlock();
    const bool healthyBefore = healthy();
    const auto observed = healthyBefore ? tunnelRouteApi_->observe(*index) : std::nullopt;
    const bool stillHealthy = observed && healthy();
    lock.lock();
    // Native link/DNS inspection may block. Never publish a route after a
    // deadline or a changed engine/instance binding during that inspection.
    enforceValidityUnlocked();
    if (!healthyBefore) {
        return refuse(6U);
    }
    if (!observed) {
        return refuse(7U);
    }
    if (!stillHealthy || observed->interfaceId != *index || stopped_ || recoveryRequired() || !active_ ||
        activeGeneration_ != generation || !pending_.empty() ||
        active_->selection != binding || active_->handle != handle ||
        validityError_ != LocalAgentSessionError::None || !exactInstance()) {
        return refuse(8U);
    }
    LocalAgentTunnelRoute result{binding, *index, observed->sourceAddresses, observed->dnsServers};
    if (!isValidLocalAgentTunnelRoute(result)) {
        return refuse(9U);
    }
    lastRefusal.store(0U);
    return result;
}

const AgentProfileCandidate* LinuxVpnAgentBackend::selectedCandidate(
    const LocalAgentSessionSelection& selection) const noexcept
{
    if (!stagedProfile_.has_value() ||
        stagedProfile_->profileId != selection.profileId ||
        stagedProfile_->deviceId != selection.deviceId ||
        stagedProfile_->manifestVersion != selection.manifestVersion) {
        return nullptr;
    }
    const auto candidate = std::ranges::find_if(
        stagedProfile_->candidates,
        [&](const AgentProfileCandidate& value) {
            return value.id == selection.candidateId;
        });
    return candidate == stagedProfile_->candidates.end()
        ? nullptr
        : &*candidate;
}

bool LinuxVpnAgentBackend::canRenewActiveLease(const StageProfileRequest& request) const
{
    const auto& selection = active_->selection;
    if (!stagedProfile_->validity || !request.validity || request.localKeySource ||
        request.profileId != selection.profileId || request.deviceId != selection.deviceId ||
        request.manifestVersion <= selection.manifestVersion ||
        request.expectedExitRegion != stagedProfile_->expectedExitRegion) {
        return false;
    }
    const auto* held = selectedCandidate(selection);
    const auto incoming = std::ranges::find(request.candidates, selection.candidateId, &AgentProfileCandidate::id);
    if (!held || incoming == request.candidates.end() || held->protocol != incoming->protocol ||
        held->entryCode != incoming->entryCode || held->faultDomain != incoming->faultDomain ||
        held->transport != incoming->transport) {
        return false;
    }
    const auto oldConfiguration = openCredentialEnvelope(
        *identity_, credentialEnvelopeContext(*stagedProfile_, *held), held->encryptedConfiguration);
    const auto newConfiguration = openCredentialEnvelope(
        *identity_, credentialEnvelopeContext(request, *incoming), incoming->encryptedConfiguration);
    return oldConfiguration.opened() && newConfiguration.opened() &&
        oldConfiguration.plaintext->size() == newConfiguration.plaintext->size() &&
        CRYPTO_memcmp(oldConfiguration.plaintext->bytes().data(), newConfiguration.plaintext->bytes().data(),
            oldConfiguration.plaintext->size()) == 0;
}

bool LinuxVpnAgentBackend::validateStage(
    const StageProfileRequest& request) const
{
    if (request.candidates.empty() ||
        request.candidates.size() > MaximumAgentCandidates) {
        return false;
    }
    return std::ranges::all_of(
        request.candidates,
        [&](const AgentProfileCandidate& candidate) {
            if (!supportedLinuxProtocol(candidate.protocol) ||
                !adapters_->adapterFor(candidate.protocol)) {
                return false;
            }
            auto opened = openCredentialEnvelope(
                *identity_,
                credentialEnvelopeContext(request, candidate),
                candidate.encryptedConfiguration);
            return opened.opened() &&
                validateProtocolConfiguration(
                    candidate, *opened.plaintext)
                    .validated();
        });
}

LinuxRecoveryResult LinuxVpnAgentBackend::recoveryResult() const
{
    std::scoped_lock lock(mutex_);
    return recovery_;
}

LocalAgentSessionResult LinuxVpnAgentBackend::ownerReleaseStatusUnlocked() const
{
    if (stopped_ || recovering_ || !recovery_.complete() || active_ || !pending_.empty())
        return sessionFailure(LocalAgentSessionError::RecoveryRequired, "linux_runtime_recovery_required");
    return disconnectedSession();
}

LocalAgentSessionResult LinuxVpnAgentBackend::releaseOwnerResources(const bool begin)
{
    std::scoped_lock lock(mutex_);
    if (begin && !stopped_) {
        scheduleRecoveryUnlocked();
        recoverResourcesUnlocked();
    }
    return ownerReleaseStatusUnlocked();
}

LocalAgentSessionResult LinuxVpnAgentBackend::releaseUnownedProtection()
{
    std::scoped_lock lock(mutex_);
    if (stopped_ || active_ || !pending_.empty()) return ownerReleaseStatusUnlocked();
    return releaseIdleProtection();
}

void LinuxVpnAgentBackend::scheduleRecoveryUnlocked() noexcept
{
    if (recovering_) return;
    recovering_ = true;
    nextRecovery_ = LinuxAgentClock::time_point{};
    recoveryBackoff_ = std::chrono::milliseconds(250);
    recovery_.journalTable = LinuxRecoveryState::Pending;
    for (auto& resource : recovery_.adapters) resource = {resource.engine};
    diagnostics::record(Event::RecoveryStarted);
}

void LinuxVpnAgentBackend::recoverResourcesUnlocked() noexcept
{
    if (!recovering_ || !startupPrerequisitesMet_ || LinuxAgentClock::now() < nextRecovery_ ||
        startupRecoveryPhase() == LinuxStartupRecoveryPhase::Failed) return;
    std::optional<LinuxConnectProtection> startupGuardPolicy;
    if (startupRecoveryPhase() == LinuxStartupRecoveryPhase::Pending) startupGuardPolicy.emplace(false);
    const auto report = [](LinuxRecoveryState& state, const bool absent, const char* name, const unsigned engine) {
        const auto current = absent ? LinuxRecoveryState::Absent : LinuxRecoveryState::Failed;
        if (current != state) {
            std::fprintf(stderr, "Devour Linux recovery: resource=%s engine=%u result=%s\n",
                name, engine, absent ? "absent" : "cleanup_failed");
            state = current;
        }
    };
    if (recovery_.journalTable != LinuxRecoveryState::Absent)
        report(recovery_.journalTable, retireTrafficJournalUnlocked(), "inet/devour_journal", 0U);

    const auto registrations = adapters_->registrations();
    bool adaptersAbsent = true;
    for (std::size_t index = 0; index < registrations.size(); ++index) {
        if (startupRecoveryPhase() == LinuxStartupRecoveryPhase::Failed) return;
        auto& state = recovery_.adapters[index];
        const auto& adapter = registrations[index].adapter;
        if (state.adapter != LinuxRecoveryState::Absent) {
            bool absent = false;
            try {
                absent = (adapter->instances().empty() || adapter->destroyAll().succeeded()) &&
                    adapter->recover().succeeded() && adapter->instances().empty();
            } catch (...) {
            }
            report(state.adapter, absent, "adapter", static_cast<unsigned>(state.engine) + 1U);
        }
        adaptersAbsent = adaptersAbsent && state.adapter == LinuxRecoveryState::Absent;
        // Release only this engine's guard once its native state is gone,
        // even if other engines still have outstanding recovery work.
        if (state.adapter == LinuxRecoveryState::Absent && state.guard != LinuxRecoveryState::Absent &&
            startupRecoveryPhase() != LinuxStartupRecoveryPhase::Failed)
            report(state.guard, adapter->releaseProtection().succeeded(),
                "guard", static_cast<unsigned>(state.engine) + 1U);
    }
    if (adaptersAbsent) {
        active_.reset();
        pending_.clear();
        stagedProfile_.reset();
        lease_.reset();
        LinuxDeviceRoutingRules::set(std::nullopt);
    }
    if (recovery_.complete() && retireStartupGuards_) {
        try {
            if (retireStartupGuards_()) retireStartupGuards_ = {};
        } catch (...) {
        }
    }
    recovering_ = !recovery_.complete() || static_cast<bool>(retireStartupGuards_);
    if (recovering_) {
        nextRecovery_ = LinuxAgentClock::now() + recoveryBackoff_;
        recoveryBackoff_ = (std::min)(recoveryBackoff_ * 2, std::chrono::milliseconds(2000));
    } else {
        guardsRetained_ = false;
        if (connectRetired_) connectRetired_();
        auto pending = startupRecoveryPhase();
        if (pending == LinuxStartupRecoveryPhase::Pending && startupRecovered_) {
            startupRecovered_();
            pending = startupRecoveryPhase();
        }
        if (pending == LinuxStartupRecoveryPhase::Pending)
            startupRecoveryPhase_.compare_exchange_strong(pending, LinuxStartupRecoveryPhase::Ready);
    }
    diagnostics::record(Event::RecoveryResult, {{Field::Success, !recovering_}});
    recordSessionStateUnlocked();
}

void LinuxVpnAgentBackend::enforceValidityUnlocked() noexcept
{
    try {
        const auto previousValidity = validityError_;
        const bool durable = validityState_.observe();
        const bool lostValidityStore = !durable && !validityCleanupScheduled_;
        if (!durable) {
            validityCleanupScheduled_ = true;
            recoveryFailed_ = true;
            validityError_ = LocalAgentSessionError::ClockUntrusted;
        }
        if (recovering_) return;
        for (auto& [sender, operation] : pending_) {
            static_cast<void>(sender);
            auto error = !durable ? LocalAgentSessionError::ClockUntrusted :
                operation.kind == PendingKind::StageProfile
                ? (operation.lease ? operation.lease->checkNewConnection()
                                   : LocalAgentSessionError::None)
                : (lease_ ? lease_->checkNewConnection()
                          : LocalAgentSessionError::None);
            const auto& staged = operation.kind == PendingKind::StageProfile
                ? operation.stagedProfile : stagedProfile_;
            if (staged && validityState_.failure(staged->profileId, staged->manifestVersion) ==
                    LocalAgentSessionError::ClockUntrusted) {
                error = LocalAgentSessionError::ClockUntrusted;
            }
            if (staged && !validityState_.invalidate(staged->profileId,
                    staged->manifestVersion, error)) {
                recoveryFailed_ = true;
                error = LocalAgentSessionError::ClockUntrusted;
            }
            if (error == LocalAgentSessionError::None &&
                operation.validityError == LocalAgentSessionError::None) {
                continue;
            }
            if (error != LocalAgentSessionError::None) {
                if (operation.validityError != error) {
                    diagnostics::record(Event::DeadlineExpired,
                        {{Field::Error, static_cast<std::uint64_t>(error)},
                         {Field::Command, static_cast<std::uint64_t>(operation.kind == PendingKind::StageProfile
                             ? LocalAgentCommand::StageProfile : LocalAgentCommand::ConnectSession)}});
                }
                operation.validityError = error;
            }
            if (operation.instance) {
                if (operation.instance->adapter
                        ->destroy(operation.instance->handle).succeeded()) {
                    operation.instance.reset();
                    if (connectRetired_) connectRetired_();
                    recordCleanupUnlocked(true);
                } else {
                    scheduleRecoveryUnlocked();
                    recordCleanupUnlocked(false);
                }
            }
        }
        if (active_ && lease_) {
            auto error = lease_->checkContinuation();
            if (stagedProfile_ && validityState_.failure(stagedProfile_->profileId,
                    stagedProfile_->manifestVersion) == LocalAgentSessionError::ClockUntrusted) {
                error = LocalAgentSessionError::ClockUntrusted;
            }
            if (stagedProfile_ && !validityState_.invalidate(stagedProfile_->profileId,
                    stagedProfile_->manifestVersion, error)) {
                recoveryFailed_ = true;
                error = LocalAgentSessionError::ClockUntrusted;
            }
            if (error != LocalAgentSessionError::None ||
                validityError_ != LocalAgentSessionError::None) {
                const auto failure = error != LocalAgentSessionError::None ? error : validityError_;
                if (previousValidity != failure) {
                    diagnostics::record(Event::DeadlineExpired,
                        {{Field::Error, static_cast<std::uint64_t>(failure)},
                         {Field::ConnectionState, static_cast<std::uint64_t>(LocalAgentConnectionState::Connected)}});
                }
                if (error != LocalAgentSessionError::None) {
                    validityError_ = error;
                }
                const bool journalAbsent = retireTrafficJournalUnlocked();
                if (active_->adapter->destroy(active_->handle).succeeded()) {
                    active_.reset();
                    if (journalAbsent && connectRetired_) connectRetired_();
                    recordCleanupUnlocked(journalAbsent);
                    if (!journalAbsent) scheduleRecoveryUnlocked();
                } else {
                    scheduleRecoveryUnlocked();
                    recordCleanupUnlocked(false);
                }
            }
        }
        if (stagedProfile_ && validityState_.failure(stagedProfile_->profileId,
                stagedProfile_->manifestVersion) == LocalAgentSessionError::ClockUntrusted) {
            validityError_ = LocalAgentSessionError::ClockUntrusted;
        }
        if (lostValidityStore) scheduleRecoveryUnlocked();
    } catch (...) {
        scheduleRecoveryUnlocked();
    }
    refreshTrafficJournalUnlocked();
    recordSessionStateUnlocked();
}

void LinuxVpnAgentBackend::recordSessionStateUnlocked() noexcept
{
    const auto* candidate = active_ ? selectedCandidate(active_->selection) : nullptr;
    const auto* descriptor = candidate ? findProtocolDescriptor(candidate->protocol) : nullptr;
    const auto protocol = descriptor ? static_cast<std::uint64_t>(descriptor->engine) + 1U : 0U;
    const auto state = recoveryRequired() ? LocalAgentConnectionState::CleanupRequired :
        active_ ? LocalAgentConnectionState::Connected : LocalAgentConnectionState::Disconnected;
    const auto error = recoveryRequired() ? LocalAgentSessionError::RecoveryRequired : validityError_;
    const auto fingerprint = (static_cast<std::uint64_t>(state) << 32U) | static_cast<std::uint64_t>(error);
    if (diagnosticState_ != fingerprint) {
        diagnosticState_ = fingerprint;
        diagnostics::record(Event::SessionStateChanged,
            {{Field::ConnectionState, static_cast<std::uint64_t>(state)},
             {Field::Error, static_cast<std::uint64_t>(error)}, {Field::Protocol, protocol}});
    }
}

void LinuxVpnAgentBackend::recordCleanupUnlocked(const bool succeeded) noexcept
{
    if (diagnosticCleanup_ != succeeded) {
        diagnosticCleanup_ = succeeded;
        diagnostics::record(Event::CleanupResult,
            {{Field::Success, succeeded}, {Field::Error, static_cast<std::uint64_t>(succeeded
                ? LocalAgentSessionError::None : LocalAgentSessionError::CleanupFailure)}});
    }
    recordSessionStateUnlocked();
}

void LinuxVpnAgentBackend::acceptReadinessUnlocked(const VpnAdapterHealth& health) noexcept
{
    if (active_->readinessDeadlineMs && !active_->readinessExpired &&
        health.engineHealthy && health.nativeAuthenticated && !health.hardFailure &&
        LinuxReadinessAdmission::publish(active_->readiness, [] { return true; })) {
        active_->readinessDeadlineMs.reset();
    }
}

void LinuxVpnAgentBackend::watchReadiness(const std::stop_token stop) noexcept
{
    std::unique_lock lock(mutex_);
    const auto pending = [this] {
        return active_ && active_->readinessDeadlineMs && !active_->readinessExpired &&
            !active_->readiness->ready() && !recoveryRequired();
    };
    while (readinessWake_.wait(lock, stop, pending)) {
        const auto generation = activeGeneration_;
        // The desktop will normally sample first. Native I/O runs on this
        // worker independently of the validity and retirement deadlines.
        readinessWake_.wait_for(lock, stop, std::chrono::milliseconds(500),
            [&] { return !pending() || generation != activeGeneration_; });
        if (stop.stop_requested()) return;
        if (!pending() || generation != activeGeneration_) continue;
        const auto adapter = active_->adapter;
        const auto handle = active_->handle;
        lock.unlock();
        const auto health = adapter->health(handle);
        lock.lock();
        if (pending() && generation == activeGeneration_) acceptReadinessUnlocked(health);
    }
}

void LinuxVpnAgentBackend::expireReadinessUnlocked() noexcept
{
    if (recoveryRequired() || !active_ || !active_->readinessDeadlineMs) return;
    if (active_->readiness->ready()) {
        active_->readinessDeadlineMs.reset();
        return;
    }
    const auto clock = clock_->sample();
    const bool due = LinuxAgentClock::now() >= active_->readinessFallbackDeadline ||
        (clock && *active_->readinessDeadlineMs != 0U && clock->elapsedMilliseconds >= *active_->readinessDeadlineMs);
    if (!active_->readinessExpired) {
        if (!due || !active_->readiness->expire()) return;
        active_->readinessExpired = true;
        diagnostics::record(Event::DeadlineExpired,
            {{Field::Error, static_cast<std::uint64_t>(LocalAgentSessionError::ConnectDeadlineExceeded)},
             {Field::Command, static_cast<std::uint64_t>(LocalAgentCommand::ConnectSession)}});
    }
    // Keep retrying exact native cleanup without releasing the opt-in guard.
    const bool journalAbsent = retireTrafficJournalUnlocked();
    const bool destroyed = active_->adapter->destroy(active_->handle).succeeded();
    if (!destroyed || !journalAbsent) {
        recordCleanupUnlocked(false);
        return;
    }
    active_.reset();
    LinuxDeviceRoutingRules::set(std::nullopt);
    if (connectRetired_) connectRetired_();
    recordCleanupUnlocked(true);
}

void LinuxVpnAgentBackend::watchValidity() noexcept
{
    while (!watchdogStop_.load(std::memory_order_acquire)) {
        if (startupRecoveryPhase() == LinuxStartupRecoveryPhase::Failed) return;
        {
            std::scoped_lock lock(mutex_);
            enforceValidityUnlocked();
            expireReadinessUnlocked();
            recoverResourcesUnlocked();
        }
        {
            std::unique_lock waitLock(watchdogMutex_);
            watchdogWake_.wait_for(waitLock, std::chrono::milliseconds(250),
                [this] { return watchdogStop_.load(std::memory_order_acquire); });
        }
    }
}

} // namespace devour::agent
