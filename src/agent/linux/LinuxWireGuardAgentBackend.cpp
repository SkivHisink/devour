#include "agent/linux/LinuxWireGuardAgentBackend.h"

#include "agent/CredentialEnvelope.h"
#include "agent/ProtocolConfiguration.h"
#include "agent/ProfileValidityProof.h"
#include "agent/linux/LinuxProfileIdentifier.h"
#include "diagnostics/DiagnosticLog.h"

#include <algorithm>
#include <chrono>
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

[[nodiscard]] std::int64_t unixSeconds()
{
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

[[nodiscard]] bool validSelection(
    const LocalAgentSessionSelection& selection) noexcept
{
    return isCanonicalLinuxProfileIdentifier(selection.profileId) &&
        isCanonicalLinuxProfileIdentifier(selection.deviceId) &&
        isCanonicalLinuxProfileIdentifier(selection.candidateId) &&
        selection.manifestVersion > 0U;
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

} // namespace

LinuxWireGuardAgentBackend::LinuxWireGuardAgentBackend(
    LinuxWireGuardAgentBackendConfiguration configuration,
    std::shared_ptr<const AgentEncryptionIdentityMaterial> identity,
    std::shared_ptr<ILinuxWireGuardRuntime> runtime)
    : configuration_(std::move(configuration))
    , identity_(std::move(identity))
    , runtime_(std::move(runtime))
    , validityState_(configuration_.validityClock =
          profileClock(configuration_.validityClock, identity_), configuration_.validityStore)
{
    if (!isCanonicalLinuxWireGuardInterfaceName(
            configuration_.interfaceName) ||
        configuration_.firewallMark == 0U ||
        configuration_.routingTable < 256U ||
        configuration_.maximumHandshakeAge <=
            std::chrono::seconds::zero() ||
        configuration_.maximumHandshakeAge > std::chrono::minutes(5) ||
        identity_ == nullptr ||
        !isValidAgentEncryptionIdentityMaterial(*identity_) ||
        runtime_ == nullptr) {
        throw std::invalid_argument("invalid Linux WireGuard agent backend");
    }
    if (!configuration_.nowUnixSeconds) {
        configuration_.nowUnixSeconds = unixSeconds;
    }
    diagnostics::record(Event::RecoveryStarted);
    recoveryFailed_ = !recoverRuntime() || !validityState_.healthy();
    diagnostics::record(Event::RecoveryResult, {{Field::Success, !recoveryFailed_}});
    recordSessionStateUnlocked();
    watchdog_ = std::thread([this] { watchValidity(); });
}

LinuxWireGuardAgentBackend::~LinuxWireGuardAgentBackend()
{
    static_cast<void>(shutdown());
}

LocalAgentWireResponse LinuxWireGuardAgentBackend::handle(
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

LocalAgentWireResponse LinuxWireGuardAgentBackend::handleRequest(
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
        const auto sample = sampleProfileValidityCapabilities(*configuration_.validityClock);
        response.capabilities = LocalAgentCapabilities{
            .available = !recoveryFailed_ && runtime_->journalHealthy(),
            .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes,
            .supportedProtocols = {"wg_adaptive"},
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
            recoveryFailed_ || runtime_->recoveryRequired() ||
            !runtime_->journalHealthy() || activeSelection_ || !pending_.empty()) {
            response.error = LocalAgentError::Rejected;
        } else {
            response.session = runtime_->releaseProtection() ? disconnectedSession() :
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
    case LocalAgentCommand::SessionHealth:
        break;
    }

    if (recoveryFailed_ || runtime_->recoveryRequired() ||
        !runtime_->journalHealthy()) {
        response.health = LocalAgentHealthResult{
            .error = LocalAgentError::None,
            .sessionError = LocalAgentSessionError::RecoveryRequired,
            .adapterErrorCode = "linux_runtime_recovery_required",
            .snapshot = std::nullopt,
        };
        return response;
    }
    if (!activeSelection_.has_value()) {
        response.health = LocalAgentHealthResult{
            .error = LocalAgentError::None,
            .sessionError = LocalAgentSessionError::ProfileUnavailable,
            .adapterErrorCode = "no_active_linux_session",
            .snapshot = std::nullopt,
        };
        return response;
    }
    std::int64_t now = 0;
    try {
        now = configuration_.nowUnixSeconds();
    } catch (...) {
        response.health = LocalAgentHealthResult{
            .error = LocalAgentError::Unavailable,
            .sessionError = LocalAgentSessionError::HealthUnavailable,
            .adapterErrorCode = "linux_clock_unavailable",
            .snapshot = std::nullopt,
        };
        return response;
    }
    const auto binding = *activeSelection_;
    const auto generation = activeGeneration_;
    lock.unlock();
    const auto native = runtime_->health(
        configuration_.interfaceName,
        now,
        configuration_.maximumHandshakeAge);
    lock.lock();
    enforceValidityUnlocked();
    if (stopped_ || recoveryFailed_ || !activeSelection_ || generation != activeGeneration_ ||
        *activeSelection_ != binding || runtime_->recoveryRequired() || !runtime_->journalHealthy() ||
        validityError_ != LocalAgentSessionError::None) {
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
            .selection = *activeSelection_,
            .engineHealthy = native.deviceExact && native.networkExact &&
                native.leakGuardExact,
            .nativeAuthenticated = native.handshakeFresh,
            .rxObserved = native.receiveBytes > 0U,
            .dnsHealthy = native.networkExact,
            .egressProbeHealthy = false,
            .hardFailure = native.hardFailure,
            .rxBytes = native.receiveBytes,
            .txBytes = native.transmitBytes,
        },
    };
    return response;
}

bool LinuxWireGuardAgentBackend::acknowledge(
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
        if (!pending->second.selection.has_value() ||
            !runtime_->commit(configuration_.interfaceName)) {
            diagnostics::record(Event::AgentCommandResult,
                {{Field::Command, static_cast<std::uint64_t>(LocalAgentCommand::ConnectSession)},
                 {Field::Error, static_cast<std::uint64_t>(LocalAgentSessionError::AdapterFailure)},
                 {Field::Success, 0U}});
            return false;
        }
        pending->second.committed = true;
        const auto afterCommit = lease_ ? lease_->checkNewConnection()
                                        : LocalAgentSessionError::None;
        if (afterCommit != LocalAgentSessionError::None) {
            diagnostics::record(Event::DeadlineExpired,
                {{Field::Error, static_cast<std::uint64_t>(afterCommit)},
                 {Field::Command, static_cast<std::uint64_t>(LocalAgentCommand::ConnectSession)}});
            if (!validityState_.observe()) {
                recoveryFailed_ = true;
            }
            if (stagedProfile_ && !validityState_.invalidate(stagedProfile_->profileId,
                    stagedProfile_->manifestVersion, afterCommit)) {
                recoveryFailed_ = true;
            }
            pending->second.validityError = afterCommit;
            if (runtime_->disconnect(configuration_.interfaceName)) {
                pending->second.selection.reset();
                recordCleanupUnlocked(true);
            } else {
                recoveryFailed_ = true;
                recordCleanupUnlocked(false);
            }
            return false;
        }
        activeSelection_ = std::move(pending->second.selection);
        ++activeGeneration_;
        diagnosticCleanup_.reset();
    }
    pending_.erase(pending);
    recordSessionStateUnlocked();
    return true;
}

void LinuxWireGuardAgentBackend::abandon(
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
            pending->second.selection.has_value() &&
            !(pending->second.committed
                  ? runtime_->disconnect(configuration_.interfaceName)
                  : runtime_->abandon(configuration_.interfaceName))) {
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

bool LinuxWireGuardAgentBackend::shutdown() noexcept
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
        bool pendingConnect = false;
        bool pendingCommitted = false;
        for (const auto& [sender, operation] : pending_) {
            static_cast<void>(sender);
            pendingConnect = pendingConnect ||
                (operation.kind == PendingKind::Connect &&
                 operation.selection.has_value());
            pendingCommitted = pendingCommitted || operation.committed;
        }
        if (pendingConnect) {
            succeeded = (pendingCommitted
                ? runtime_->disconnect(configuration_.interfaceName)
                : runtime_->abandon(configuration_.interfaceName)) && succeeded;
        }
        pending_.clear();
        if (activeSelection_.has_value()) {
            const bool disconnected =
                runtime_->disconnect(configuration_.interfaceName);
            succeeded = disconnected && succeeded;
            if (disconnected) {
                activeSelection_.reset();
            }
        }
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

LocalAgentWireResponse LinuxWireGuardAgentBackend::handleStage(
    const std::string& uniqueSender,
    LocalAgentWireRequest request)
{
    LocalAgentWireResponse response;
    response.requestId = request.context.requestId;
    if (recoveryFailed_ || runtime_->recoveryRequired() ||
        activeSelection_.has_value() || !pending_.empty() ||
        !request.stageProfile.has_value() ||
        request.context.idempotencyKey !=
            stageProfileIdempotencyKey(*request.stageProfile) ||
        !validateStage(*request.stageProfile)) {
        response.error = LocalAgentError::Rejected;
        return response;
    }
    auto prepared = validityState_.prepare(*request.stageProfile);
    if (!prepared.lease) {
        response.error = prepared.error;
        return response;
    }
    stagedProfile_.reset();
    lease_.reset();
    PendingOperation pending;
    pending.kind = PendingKind::StageProfile;
    pending.requestId = request.context.requestId;
    pending.stagedProfile = std::move(request.stageProfile);
    pending.lease = std::move(prepared.lease);
    pending_.emplace(uniqueSender, std::move(pending));
    return response;
}

LocalAgentWireResponse LinuxWireGuardAgentBackend::handleConnect(
    const std::string& uniqueSender,
    LocalAgentWireRequest request)
{
    LocalAgentWireResponse response;
    response.requestId = request.context.requestId;
    if (recoveryFailed_ || runtime_->recoveryRequired() ||
        !runtime_->journalHealthy()) {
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
    if (activeSelection_.has_value()) {
        if (*activeSelection_ == *request.sessionSelection) {
            LocalAgentSessionResult result;
            result.state = LocalAgentConnectionState::Connected;
            result.selection = *activeSelection_;
            response.session = std::move(result);
        } else {
            response.session = sessionFailure(
                LocalAgentSessionError::SelectionMismatch,
                "linux_session_already_active");
        }
        return response;
    }
    auto configuration = selectedConfiguration(*request.sessionSelection);
    if (!configuration.has_value()) {
        response.session = sessionFailure(
            LocalAgentSessionError::CandidateUnavailable,
            "linux_candidate_unavailable");
        return response;
    }
    if (configuration->peer.endpointHostname.has_value()) {
        response.session = sessionFailure(
            LocalAgentSessionError::AdapterFailure,
            "linux_endpoint_resolution_unavailable");
        return response;
    }
    if (!runtime_->prepare(
            request.context.requestId,
            *configuration,
            configuration_.interfaceName,
            configuration_.firewallMark,
            configuration_.routingTable)) {
        response.session = sessionFailure(
            runtime_->recoveryRequired()
                ? LocalAgentSessionError::CleanupFailure
                : LocalAgentSessionError::AdapterFailure,
            "linux_runtime_prepare_failed");
        return response;
    }
    const auto afterPrepare = lease_ ? lease_->checkNewConnection()
                                     : LocalAgentSessionError::None;
    if (afterPrepare != LocalAgentSessionError::None) {
        diagnostics::record(Event::DeadlineExpired,
            {{Field::Error, static_cast<std::uint64_t>(afterPrepare)},
             {Field::Command, static_cast<std::uint64_t>(LocalAgentCommand::ConnectSession)}});
        if (!validityState_.observe()) {
            recoveryFailed_ = true;
        }
        if (!validityState_.invalidate(stagedProfile_->profileId,
                stagedProfile_->manifestVersion, afterPrepare)) {
            recoveryFailed_ = true;
        }
        const bool abandoned = runtime_->abandon(configuration_.interfaceName);
        if (!abandoned) {
            recoveryFailed_ = true;
            validityError_ = afterPrepare;
            activeSelection_ = *request.sessionSelection;
        }
        recordCleanupUnlocked(abandoned);
        response.session = sessionFailure(
            abandoned ? afterPrepare : LocalAgentSessionError::CleanupFailure,
            "linux_profile_expired_during_prepare");
        return response;
    }
    LocalAgentSessionResult result;
    result.state = LocalAgentConnectionState::Connected;
    result.selection = *request.sessionSelection;
    response.session = std::move(result);
    PendingOperation pending;
    pending.kind = PendingKind::Connect;
    pending.requestId = request.context.requestId;
    pending.selection = std::move(request.sessionSelection);
    diagnosticCleanup_.reset();
    pending_.emplace(uniqueSender, std::move(pending));
    return response;
}

LocalAgentWireResponse LinuxWireGuardAgentBackend::handleDisconnect(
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
    if (!activeSelection_.has_value()) {
        response.session = disconnectedSession();
        return response;
    }
    if (!runtime_->disconnect(configuration_.interfaceName)) {
        recoveryFailed_ = true;
        recordCleanupUnlocked(false);
        response.session = sessionFailure(
            LocalAgentSessionError::CleanupFailure,
            "linux_runtime_disconnect_failed");
        return response;
    }
    activeSelection_.reset();
    recordCleanupUnlocked(true);
    response.session = disconnectedSession();
    return response;
}

LocalAgentSessionResult
LinuxWireGuardAgentBackend::statusUnlocked() const
{
    if (recoveryFailed_ || runtime_->recoveryRequired() ||
        !runtime_->journalHealthy()) {
        return sessionFailure(
            LocalAgentSessionError::RecoveryRequired,
            "linux_runtime_recovery_required");
    }
    if (!activeSelection_.has_value()) {
        if (validityError_ != LocalAgentSessionError::None) {
            return sessionFailure(validityError_, "linux_profile_validity");
        }
        return disconnectedSession();
    }
    LocalAgentSessionResult result;
    result.state = LocalAgentConnectionState::Connected;
    result.selection = *activeSelection_;
    return result;
}

std::optional<LocalAgentTunnelRoute> LinuxWireGuardAgentBackend::tunnelRouteUnlocked(std::unique_lock<std::mutex>& lock)
{
    if (stopped_ || recoveryFailed_ || runtime_->recoveryRequired() || !runtime_->journalHealthy() ||
        !activeSelection_ || !pending_.empty() || !stagedProfile_ || !lease_ ||
        !configuration_.tunnelRouteApi || validityError_ != LocalAgentSessionError::None ||
        lease_->checkContinuation() != LocalAgentSessionError::None ||
        !selectedConfiguration(*activeSelection_)) {
        return std::nullopt;
    }
    const auto binding = *activeSelection_;
    const auto generation = activeGeneration_;
    const auto healthy = [&] {
        const auto health = runtime_->health(configuration_.interfaceName,
            configuration_.nowUnixSeconds(), configuration_.maximumHandshakeAge);
        return health.ready && health.deviceExact && health.networkExact &&
            health.leakGuardExact && health.handshakeFresh && !health.hardFailure;
    };
    const auto index = configuration_.tunnelRouteApi->interfaceIndex(configuration_.interfaceName);
    if (!index || *index == 0U || *index > static_cast<std::uint64_t>(std::numeric_limits<int>::max())) {
        return std::nullopt;
    }
    lock.unlock();
    const auto observed = healthy() ? configuration_.tunnelRouteApi->observe(*index) : std::nullopt;
    const bool stillHealthy = observed && healthy();
    lock.lock();
    enforceValidityUnlocked();
    if (!observed || !stillHealthy || observed->interfaceId != *index || stopped_ || !activeSelection_ ||
        activeGeneration_ != generation || !pending_.empty() ||
        *activeSelection_ != binding || recoveryFailed_ || runtime_->recoveryRequired() ||
        !runtime_->journalHealthy() || validityError_ != LocalAgentSessionError::None ||
        configuration_.tunnelRouteApi->interfaceIndex(configuration_.interfaceName) != index) {
        return std::nullopt;
    }
    LocalAgentTunnelRoute result{binding, *index, observed->sourceAddresses, observed->dnsServers};
    return isValidLocalAgentTunnelRoute(result) ? std::optional(std::move(result)) : std::nullopt;
}

std::optional<WireGuardConfiguration>
LinuxWireGuardAgentBackend::selectedConfiguration(
    const LocalAgentSessionSelection& selection) const
{
    if (!stagedProfile_.has_value() ||
        stagedProfile_->profileId != selection.profileId ||
        stagedProfile_->deviceId != selection.deviceId ||
        stagedProfile_->manifestVersion != selection.manifestVersion) {
        return std::nullopt;
    }
    const auto candidate = std::ranges::find_if(
        stagedProfile_->candidates,
        [&](const AgentProfileCandidate& value) {
            return value.id == selection.candidateId;
        });
    if (candidate == stagedProfile_->candidates.end()) {
        return std::nullopt;
    }
    auto opened = openCredentialEnvelope(
        *identity_,
        credentialEnvelopeContext(*stagedProfile_, *candidate),
        candidate->encryptedConfiguration);
    if (!opened.opened()) {
        return std::nullopt;
    }
    auto validated = validateProtocolConfiguration(*candidate, *opened.plaintext);
    if (!validated.validated()) {
        return std::nullopt;
    }
    return std::move(validated.wireGuard);
}

bool LinuxWireGuardAgentBackend::validateStage(
    const StageProfileRequest& request) const
{
    if (request.candidates.empty() ||
        request.candidates.size() > MaximumAgentCandidates) {
        return false;
    }
    return std::ranges::all_of(
        request.candidates,
        [&](const AgentProfileCandidate& candidate) {
            if (!isSupportedProtocolConfiguration(candidate.protocol)) {
                return false;
            }
            auto opened = openCredentialEnvelope(
                *identity_,
                credentialEnvelopeContext(request, candidate),
                candidate.encryptedConfiguration);
            return opened.opened() &&
                validateProtocolConfiguration(
                    candidate, *opened.plaintext).validated();
        });
}

bool LinuxWireGuardAgentBackend::recoverRuntime() noexcept
{
    try {
        if (!runtime_->journalHealthy()) {
            return false;
        }
        for (const auto& interfaceName : runtime_->pendingInterfaces()) {
            if (!runtime_->disconnect(interfaceName)) {
                return false;
            }
        }
        return !runtime_->recoveryRequired() &&
            runtime_->pendingInterfaces().empty();
    } catch (...) {
        return false;
    }
}

void LinuxWireGuardAgentBackend::enforceValidityUnlocked() noexcept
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
            if (operation.selection) {
                const bool cleaned = operation.committed
                    ? runtime_->disconnect(configuration_.interfaceName)
                    : runtime_->abandon(configuration_.interfaceName);
                if (cleaned) {
                    operation.selection.reset();
                    recordCleanupUnlocked(true);
                } else {
                    recoveryFailed_ = true;
                    recordCleanupUnlocked(false);
                }
            }
        }
        if (activeSelection_ && lease_) {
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
                if (runtime_->disconnect(configuration_.interfaceName)) {
                    activeSelection_.reset();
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
        recoveryFailed_ = true;
    }
    recordSessionStateUnlocked();
}

void LinuxWireGuardAgentBackend::recordSessionStateUnlocked() noexcept
{
    const auto state = recoveryFailed_ ? LocalAgentConnectionState::CleanupRequired :
        activeSelection_ ? LocalAgentConnectionState::Connected : LocalAgentConnectionState::Disconnected;
    const auto error = recoveryFailed_ ? LocalAgentSessionError::RecoveryRequired : validityError_;
    const auto fingerprint = (static_cast<std::uint64_t>(state) << 32U) | static_cast<std::uint64_t>(error);
    if (diagnosticState_ != fingerprint) {
        diagnosticState_ = fingerprint;
        diagnostics::record(Event::SessionStateChanged,
            {{Field::ConnectionState, static_cast<std::uint64_t>(state)},
             {Field::Error, static_cast<std::uint64_t>(error)},
             {Field::Protocol, static_cast<std::uint64_t>(ProtocolEngineKind::WireGuard) + 1U}});
    }
}

void LinuxWireGuardAgentBackend::recordCleanupUnlocked(const bool succeeded) noexcept
{
    if (diagnosticCleanup_ != succeeded) {
        diagnosticCleanup_ = succeeded;
        diagnostics::record(Event::CleanupResult,
            {{Field::Success, succeeded}, {Field::Error, static_cast<std::uint64_t>(succeeded
                ? LocalAgentSessionError::None : LocalAgentSessionError::CleanupFailure)}});
    }
    recordSessionStateUnlocked();
}

void LinuxWireGuardAgentBackend::watchValidity() noexcept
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
