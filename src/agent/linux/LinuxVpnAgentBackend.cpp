#include "agent/linux/LinuxVpnAgentBackend.h"

#include "agent/CredentialEnvelope.h"
#include "agent/ProtocolConfiguration.h"
#include "agent/ProfileValidityProof.h"
#include "agent/TrafficJournal.h"
#include "agent/linux/LinuxDeviceRoutingRules.h"
#include "agent/linux/LinuxProfileIdentifier.h"
#include "diagnostics/DiagnosticLog.h"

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
    const auto sessionError = response.session ? response.session->sessionError :
        response.health ? response.health->sessionError : LocalAgentSessionError::None;
    const auto error = response.health && response.health->error != LocalAgentError::None
        ? response.health->error : response.error;
    const bool nativeFailure = response.health && response.health->snapshot &&
        (!response.health->snapshot->engineHealthy || response.health->snapshot->hardFailure);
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

LinuxVpnAgentBackend::LinuxVpnAgentBackend(
    std::shared_ptr<const AgentEncryptionIdentityMaterial> identity,
    std::shared_ptr<VpnAdapterRegistry> adapters,
    std::shared_ptr<IProfileValidityClock> clock,
    std::shared_ptr<ILinuxProfileValidityStore> validityStore,
    std::shared_ptr<ILinuxTunnelRouteApi> tunnelRouteApi)
    : identity_(std::move(identity))
    , adapters_(std::move(adapters))
    , clock_(profileClock(std::move(clock), identity_))
    , validityState_(clock_, std::move(validityStore))
    , tunnelRouteApi_(std::move(tunnelRouteApi))
{
    if (!identity_ || !isValidAgentEncryptionIdentityMaterial(*identity_) ||
        !adapters_ || adapters_->registrations().empty()) {
        throw std::invalid_argument("invalid Linux VPN agent backend");
    }
    diagnostics::record(Event::RecoveryStarted);
    recoveryFailed_ = !recoverAdapters() || !validityState_.healthy();
    // This agent restores no session and Linux has no internet-block setting:
    // a leak guard left by a crashed predecessor (re-armed by the recovery
    // above) protects nothing. It must not keep the machine offline after a
    // crash or reboot. A failed release stays retryable through owner Stop.
    if (!recoveryFailed_ && !adapters_->releaseProtection().succeeded()) {
        std::fprintf(stderr, "Devour Linux startup protection release failed\n");
    }
    diagnostics::record(Event::RecoveryResult, {{Field::Success, !recoveryFailed_}});
    recordSessionStateUnlocked();
    watchdog_ = std::thread([this] { watchValidity(); });
}

LinuxVpnAgentBackend::~LinuxVpnAgentBackend()
{
    static_cast<void>(shutdown());
}

LocalAgentWireResponse LinuxVpnAgentBackend::handle(
    const std::string& uniqueSender,
    LocalAgentWireRequest request)
{
    const auto command = request.command;
    if (command == LocalAgentCommand::StageProfile || command == LocalAgentCommand::ConnectSession ||
        command == LocalAgentCommand::DisconnectSession || command == LocalAgentCommand::ReleaseProtection) {
        diagnostics::record(Event::ConnectionCommand, {{Field::Command, static_cast<std::uint64_t>(command)}});
    }
    try {
        auto response = handleRequest(uniqueSender, std::move(request));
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
    LocalAgentWireRequest request)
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
            .available = !recoveryFailed_ && !protocols.empty(),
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
        return handleConnect(uniqueSender, std::move(request));
    case LocalAgentCommand::DisconnectSession:
        return handleDisconnect(std::move(request));
    case LocalAgentCommand::ReleaseProtection:
        if (!validOperationKey(request.context.idempotencyKey, "release-protection:") ||
            recoveryFailed_ || active_ || !pending_.empty()) {
            response.error = LocalAgentError::Rejected;
        } else {
            const auto released = adapters_->releaseProtection();
            response.session = released.succeeded() ? disconnectedSession() :
                sessionFailure(LocalAgentSessionError::CleanupFailure,
                               "linux_protection_release_failed");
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
        return handleTrafficJournal(lock, std::move(request));
    case LocalAgentCommand::ProtectionStatus:
        // No typed protection machine on Linux: an explicit, authenticated
        // refusal lets the owner's Stop use the legacy disconnect/release
        // lane. Never answer it as session health.
        response.error = LocalAgentError::CapabilityUnavailable;
        return response;
    case LocalAgentCommand::SessionHealth:
        break;
    }

    if (recoveryFailed_) {
        response.health = LocalAgentHealthResult{
            .error = LocalAgentError::None,
            .sessionError = LocalAgentSessionError::RecoveryRequired,
            .adapterErrorCode = "linux_runtime_recovery_required",
            .snapshot = std::nullopt,
        };
        return response;
    }
    if (!active_.has_value()) {
        response.health = LocalAgentHealthResult{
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
    if (stopped_ || recoveryFailed_ || !active_ || generation != activeGeneration_ ||
        active_->selection != binding.selection || active_->handle != binding.handle ||
        active_->adapter != binding.adapter || validityError_ != LocalAgentSessionError::None) {
        response.health = LocalAgentHealthResult{
            .error = LocalAgentError::Unavailable,
            .sessionError = LocalAgentSessionError::HealthUnavailable,
            .adapterErrorCode = "linux_health_binding_changed",
            .snapshot = std::nullopt,
        };
        return response;
    }
    response.health = LocalAgentHealthResult{
        .error = LocalAgentError::None,
        .sessionError = LocalAgentSessionError::None,
        .adapterErrorCode = {},
        .snapshot = LocalAgentHealthSnapshot{
            .selection = active_->selection,
            .engineHealthy = native.engineHealthy,
            .nativeAuthenticated = native.nativeAuthenticated,
            .rxObserved = native.rxObserved,
            .dnsHealthy = native.engineHealthy,
            .egressProbeHealthy = false,
            .hardFailure = native.hardFailure,
            .rxBytes = native.rxBytes,
            .txBytes = native.txBytes,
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
    if (stopped_) {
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
        ++activeGeneration_;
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
            recoveryFailed_ = true;
            pending->second.validityError = LocalAgentSessionError::CleanupFailure;
            recordCleanupUnlocked(false);
            return;
        }
        if (pending->second.kind == PendingKind::Connect) {
            recordCleanupUnlocked(true);
        }
        pending_.erase(pending);
    } catch (...) {
        recoveryFailed_ = true;
    }
}

bool LinuxVpnAgentBackend::shutdown() noexcept
{
    {
        std::scoped_lock stopLock(watchdogMutex_);
        watchdogStop_.store(true, std::memory_order_release);
    }
    watchdogWake_.notify_all();
    if (watchdog_.joinable()) {
        watchdog_.join();
    }
    try {
        std::scoped_lock lock(mutex_);
        stopped_ = true;
        bool succeeded = validityState_.observe();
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
    if (recoveryFailed_ || !pending_.empty() ||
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
        const auto held = stagedProfile_ ? stageProfilePayloadDigest(*stagedProfile_) : std::nullopt;
        const auto incoming = stageProfilePayloadDigest(*request.stageProfile);
        if (!stagedProfile_ || !lease_ || stagedProfile_->protocolVersion != request.stageProfile->protocolVersion ||
            !held || !incoming || *held != *incoming) {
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
    // An exact active replay keeps the current authority until ACK. Abandon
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
    LocalAgentWireRequest request)
{
    LocalAgentWireResponse response;
    response.requestId = request.context.requestId;
    if (recoveryFailed_) {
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
        if (active_->selection == *request.sessionSelection) {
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
    if (routingRules && !routingRulesProtocolSupported(candidate->protocol)) {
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
    const VpnInstanceResult created = adapter->create(
        *candidate, std::move(*opened.plaintext));
    if (!created.created()) {
        // Fixed numbers only: the client sees just "adapter_failure".
        const auto* failedDescriptor = findProtocolDescriptor(candidate->protocol);
        std::fprintf(stderr, "Devour Linux adapter create failed: engine=%u error=%u\n",
            failedDescriptor ? static_cast<unsigned int>(failedDescriptor->engine) + 1U : 0U,
            static_cast<unsigned int>(created.error));
        response.session = sessionFailure(
            created.error == VpnAdapterError::CleanupFailure
                ? LocalAgentSessionError::CleanupFailure
                : LocalAgentSessionError::AdapterFailure,
            adapterErrorCode(created.error));
        if (created.error == VpnAdapterError::CleanupFailure) {
            recoveryFailed_ = true;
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
            recoveryFailed_ = true;
            validityError_ = afterCreate;
            active_ = ActiveInstance{
                *request.sessionSelection, adapter, created.handle};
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
    };
    diagnosticCleanup_.reset();
    pending_.emplace(uniqueSender, std::move(pending));
    return response;
}

LocalAgentWireResponse LinuxVpnAgentBackend::handleDisconnect(
    LocalAgentWireRequest request)
{
    LocalAgentWireResponse response;
    response.requestId = request.context.requestId;
    if (!validOperationKey(
            request.context.idempotencyKey, "disconnect-session:")) {
        response.error = LocalAgentError::InvalidRequest;
        return response;
    }
    if (!pending_.empty()) {
        response.error = LocalAgentError::Rejected;
        return response;
    }
    if (!active_.has_value()) {
        response.session = disconnectedSession();
        return response;
    }
    if (!active_->adapter->destroy(active_->handle).succeeded()) {
        recoveryFailed_ = true;
        recordCleanupUnlocked(false);
        response.session = sessionFailure(
            LocalAgentSessionError::CleanupFailure,
            "linux_runtime_disconnect_failed");
        return response;
    }
    active_.reset();
    LinuxDeviceRoutingRules::set(std::nullopt);
    // Destinations of the ended session never outlive it.
    TrafficJournal::instance().clear();
    recordCleanupUnlocked(true);
    response.session = disconnectedSession();
    return response;
}

LocalAgentWireResponse LinuxVpnAgentBackend::handleTrafficJournal(
    std::unique_lock<std::mutex>& lock,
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
    if (journal.enabled() && active_.has_value() && !recoveryFailed_) {
        // Engine output is read when health is sampled; sample now so the
        // page shows the latest connections instead of the last health poll.
        const auto binding = *active_;
        lock.unlock();
        static_cast<void>(binding.adapter->health(binding.handle));
        lock.lock();
    }
    response.trafficJournal = journal.snapshot(
        request.trafficJournalQuery->since, trafficJournalNowMilliseconds());
    return response;
}

LocalAgentSessionResult LinuxVpnAgentBackend::statusUnlocked() const
{
    if (recoveryFailed_) {
        return sessionFailure(
            LocalAgentSessionError::RecoveryRequired,
            "linux_runtime_recovery_required");
    }
    if (!active_.has_value()) {
        if (validityError_ != LocalAgentSessionError::None) {
            return sessionFailure(validityError_, "linux_profile_validity");
        }
        return disconnectedSession();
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
    if (recoveryFailed_ || stopped_ || !active_ || !pending_.empty()) {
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
    if (!stillHealthy || observed->interfaceId != *index || stopped_ || recoveryFailed_ || !active_ ||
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

bool LinuxVpnAgentBackend::recoverAdapters() noexcept
{
    try {
        return adapters_->recoverAll().succeeded() &&
            !adapters_->hasInstances();
    } catch (...) {
        return false;
    }
}

void LinuxVpnAgentBackend::enforceValidityUnlocked() noexcept
{
    try {
        const auto previousValidity = validityError_;
        const bool durable = validityState_.observe();
        if (!durable) {
            recoveryFailed_ = true;
            validityError_ = LocalAgentSessionError::ClockUntrusted;
        }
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
                    recordCleanupUnlocked(true);
                } else {
                    recoveryFailed_ = true;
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
                if (active_->adapter->destroy(active_->handle).succeeded()) {
                    active_.reset();
                    recordCleanupUnlocked(true);
                } else {
                    recoveryFailed_ = true;
                    recordCleanupUnlocked(false);
                }
            }
        }
        if (stagedProfile_ && validityState_.failure(stagedProfile_->profileId,
                stagedProfile_->manifestVersion) == LocalAgentSessionError::ClockUntrusted) {
            validityError_ = LocalAgentSessionError::ClockUntrusted;
        }
    } catch (...) {
        // Adapters retain their handles for the next watchdog cleanup attempt.
        recoveryFailed_ = true;
    }
    recordSessionStateUnlocked();
}

void LinuxVpnAgentBackend::recordSessionStateUnlocked() noexcept
{
    const auto* candidate = active_ ? selectedCandidate(active_->selection) : nullptr;
    const auto* descriptor = candidate ? findProtocolDescriptor(candidate->protocol) : nullptr;
    const auto protocol = descriptor ? static_cast<std::uint64_t>(descriptor->engine) + 1U : 0U;
    const auto state = recoveryFailed_ ? LocalAgentConnectionState::CleanupRequired :
        active_ ? LocalAgentConnectionState::Connected : LocalAgentConnectionState::Disconnected;
    const auto error = recoveryFailed_ ? LocalAgentSessionError::RecoveryRequired : validityError_;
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

void LinuxVpnAgentBackend::watchValidity() noexcept
{
    while (!watchdogStop_.load(std::memory_order_acquire)) {
        {
            std::unique_lock waitLock(watchdogMutex_);
            watchdogWake_.wait_for(waitLock, std::chrono::milliseconds(250),
                [this] { return watchdogStop_.load(std::memory_order_acquire); });
        }
        if (watchdogStop_.load(std::memory_order_acquire)) {
            return;
        }
        std::scoped_lock lock(mutex_);
        enforceValidityUnlocked();
    }
}

} // namespace devour::agent
