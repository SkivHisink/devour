#include "app/LocalNetworkController.h"
#include "agent/CredentialEnvelope.h"
#include "agent/ProtocolConfiguration.h"
#include "agent/WireGuardConfiguration.h"
#include "client/LocalNetworkInvite.h"
#include "client/NativeWireGuardImport.h"
#include <QDateTime>
#include <QFileInfo>
#include <nlohmann/json.hpp>
#include <set>
#include <sstream>
#include <thread>
#include "app/ApplicationController.h"
#include "app/AppPreferences.h"
#include "app/ClientLifecycleController.h"
#include "app/KeyPoolController.h"
#include "app/MobileLanguagePreference.h"
#include "app/ResponsiveTunnelAgent.h"
#include "app/RoutingRulesController.h"
#include "app/SplitTunnelController.h"
#include "app/SplitTunnelSettings.h"
#include "agent/AgentEncryptionIdentity.h"
#include "client/SelfHostedKeyCatalogCodec.h"
#include "ProtectionReconnectPipeFixture.h"
#include "agent/windows/WindowsBootstrapProtectionRelease.h"
#include "agent/windows/WindowsProtectionLifecycleGate.h"

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QFile>
#include <QSettings>
#include <QScopeGuard>
#include <QTemporaryDir>
#include <QThread>
#include <QTimer>
#include <QtTest>
#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <random>
#include <string>
#include <utility>
#include <vector>

#if defined(Q_OS_WIN)
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <shlobj.h>
#endif

#if defined(_WIN32) || defined(WIN32)
namespace devour::agent {
// The generated GUI model supplies an offline held actor at the same service
// boundary at which the named-pipe server supplies its verified kernel actor.
class DiagnosticActorTestFixture final {
public:
    static AuthenticatedDiagnosticActor make(const std::uint64_t epoch = 9U)
    {
        class Lifetime final : public IDiagnosticActorLifetime {
        public:
            bool alive() const noexcept override { return true; }
        };
        AuthenticatedDiagnosticActor::OwnerKey process{}, principal{}, logon{};
        process.fill(30U); principal = windowsUserPrincipalDigest(reconnect_pipe_test::canonicalCurrentUserSid());
        logon.fill(static_cast<std::uint8_t>(epoch));
        return AuthenticatedDiagnosticActor(process, epoch, std::make_shared<Lifetime>(), principal, logon);
    }
};
}
#endif

namespace {
using namespace devour;
using namespace std::chrono_literals;
const QString ServerA = QStringLiteral("3bd8f7a4-2a3d-4411-8cbe-1e1cf67b0080");
const QString ServerB = QStringLiteral("1d232c68-440b-44fe-93b8-21fb30ebd3ce");
constexpr auto OperatorProfile = "d727ca99-6247-4e5a-9559-fffe23733e6a";
constexpr auto OperatorDevice = "a7f6254a-75d7-4754-929e-5ecffca611ac";

QString importedWireGuardConfiguration(const bool amnezia)
{
    return QStringLiteral(
        "[Interface]\nPrivateKey = %1\nAddress = 10.93.0.2/32\nDNS = 1.1.1.1\nMTU = 1380\n%3"
        "[Peer]\nPublicKey = %2\nEndpoint = 198.51.100.20:51820\nAllowedIPs = 0.0.0.0/0, ::/0\n"
        "PersistentKeepalive = 25\n").arg(QString::fromLatin1(QByteArray(32, '\10').toBase64()),
            QString::fromLatin1(QByteArray(32, '\7').toBase64()),
            amnezia ? QStringLiteral("Jc = 4\nJmin = 40\nJmax = 70\nS1 = 10\nS2 = 20\n"
                "H1 = 100\nH2 = 200\nH3 = 300\nH4 = 400\n") : QString{});
}

#if defined(_WIN32) || defined(WIN32)
class ModelProtectionService final {
public:
    explicit ModelProtectionService(agent::protection::ProtectionMode mode)
        : service(mode), actor(agent::DiagnosticActorTestFixture::make()) {}
    agent::LocalAgentWireResponse dispatch(agent::LocalAgentWireRequest request)
    {
        request.context.requestId = "gui-model-" + std::to_string(++requests);
        return service.handle(actor, request, service.captureGeneration(), [&] {
            return agent::LocalAgentWireResponse{.requestId = request.context.requestId,
                .session = agent::LocalAgentSessionResult{}};
        });
    }
    agent::ProtectionSnapshot status()
    {
        auto result = dispatch({.command = agent::LocalAgentCommand::ProtectionStatus});
        return result.protection.value_or(agent::ProtectionSnapshot{});
    }
    agent::ProtectionSnapshot mutate(agent::ProtectionOperation operation,
        agent::ProtectionMutation mutation, std::string key)
    {
        using Operation = agent::ProtectionOperation;
        const auto command = operation == Operation::SetMode ? agent::LocalAgentCommand::SetProtectionMode
            : operation == Operation::Pause ? agent::LocalAgentCommand::PauseProtection
            : operation == Operation::Resume ? agent::LocalAgentCommand::ResumeProtection
            : operation == Operation::Release ? agent::LocalAgentCommand::ReleaseOwnedProtection
            : operation == Operation::Reattach ? agent::LocalAgentCommand::ReattachProtectionOwner
            : agent::LocalAgentCommand::DisconnectProtected;
        auto result = dispatch({.command = command, .context = {.idempotencyKey = std::move(key)},
            .protectionMutation = mutation});
        auto snapshot = result.protection.value_or(agent::ProtectionSnapshot{});
        if (operation == Operation::SetMode) modeReceipts.push_back({mutation, snapshot});
        return snapshot;
    }
    bool receiptPressure(const unsigned count = 2U * agent::protection::MaxProtectionReceipts)
    {
        for (unsigned index = 0U; index < count; ++index) {
            const auto record = service.coordinator.snapshot().record;
            const auto result = mutate(agent::ProtectionOperation::SetMode,
                {.expected = record.generation, .mode = record.mode}, "model-pressure-" + std::to_string(++pressureKeys));
            if (!result.available || result.error != agent::protection::ProtectionError::None) return false;
        }
        return service.coordinator.snapshot().record.idempotencyReceiptCount == agent::protection::MaxProtectionReceipts;
    }
    bool maintenance(const bool uninstall)
    {
        auto current = service.store.load();
        if (!current.loaded()) return false;
        const auto intent = agent::prepareWindowsProtectionUninstallIntent(*current.record,
            uninstall ? agent::protection::ProtectionReleaseReason::Uninstall
                : agent::protection::ProtectionReleaseReason::AdministrativeRecovery);
        if (!intent) return false;
        const auto prepared = service.store.saveRecord(*intent, current.stamp);
        if (!prepared.saved()) return false;
        service.native.openEverything();
        const auto complete = agent::completeWindowsProtectionUninstallIntent(*intent, true, uninstall);
        if (!complete || agent::protection::retainsReconnectProtection(*complete)) return false;
        if (!service.store.saveRecord(*complete, prepared.stamp).saved()) return false;
        service.restartCoordinator();
        return !service.native.global && !service.native.selective && !service.native.requested &&
            !service.native.connected && !agent::protection::retainsReconnectProtection(service.coordinator.snapshot().record);
    }
    void pumpServiceTimerWhileWaiting()
    {
        const auto now = std::chrono::steady_clock::now();
        // This is the same monotonic source used by FakeService's retry
        // scheduler and trusted boot sample. Explicit virtual clock events
        // add their own delta; ordinary async waits add actual elapsed time.
        const auto delta = std::chrono::duration_cast<std::chrono::milliseconds>(now - realClockAnchor_);
        if (delta.count() > 0) {
            service.native.elapsed += static_cast<std::uint64_t>(delta.count());
            realClockAnchor_ += delta;
        }
        if (now < nextServiceTimer_) return;
        // Production Main calls tick/observe, then waits one second. A delayed
        // observer does not invent catch-up ticks or reset a lease/deadline.
        nextServiceTimer_ = now + std::chrono::seconds(1);
        std::shared_lock lifetime(service.coordinatorLifetime);
        const auto tick = service.coordinator.tick();
        if (tick.initialized) (void)service.coordinator.observeConnection();
        ++serviceTimerTicks;
    }
    reconnect_pipe_test::FakeService service;
    agent::AuthenticatedDiagnosticActor actor;
    std::uint64_t requests{0U};
    std::uint64_t pressureKeys{0U};
    std::function<void(ModelProtectionService&)> afterProtectedMutation;
    struct ModeReceipt {
        agent::ProtectionMutation request;
        agent::ProtectionSnapshot response;
    };
    std::vector<ModeReceipt> modeReceipts;
    std::uint64_t serviceTimerTicks{0U};
private:
    std::chrono::steady_clock::time_point realClockAnchor_{std::chrono::steady_clock::now()};
    std::chrono::steady_clock::time_point nextServiceTimer_{realClockAnchor_ + std::chrono::seconds(1)};
};

agent::LocalAgentError modelProtectionLocalError(const agent::protection::ProtectionError error)
{
    using E = agent::protection::ProtectionError;
    switch (error) {
    case E::None: return agent::LocalAgentError::None;
    case E::Unauthorized: return agent::LocalAgentError::AuthenticationRequired;
    case E::ProfileExpired: return agent::LocalAgentError::ProfileExpired;
    case E::ClockUntrusted: return agent::LocalAgentError::ClockUntrusted;
    case E::Unavailable:
    case E::StrictPauseUnavailable: return agent::LocalAgentError::CapabilityUnavailable;
    default: return agent::LocalAgentError::Rejected;
    }
}

// Match WindowsNamedPipeAgent.cpp's legacySessionResponse at the direct
// boundary too: an authenticated admission refusal is not transport loss.
agent::LocalAgentSessionResult modelSessionResponse(agent::LocalAgentWireResponse response)
{
    if (response.error != agent::LocalAgentError::None) return {.error = response.error};
    if (response.protection && response.protection->error != agent::protection::ProtectionError::None) {
        using E = agent::protection::ProtectionError;
        agent::LocalAgentSessionError session = agent::LocalAgentSessionError::SelectionMismatch;
        switch (response.protection->error) {
        case E::None: session = agent::LocalAgentSessionError::None; break;
        case E::ProfileExpired: session = agent::LocalAgentSessionError::ProfileExpired; break;
        case E::ClockUntrusted: session = agent::LocalAgentSessionError::ClockUntrusted; break;
        case E::CleanupRequired: session = agent::LocalAgentSessionError::CleanupFailure; break;
        case E::RecoveryRequired:
        case E::SafeModeActive:
        case E::NativeStageMismatch:
        case E::DurableWriteRequired: session = agent::LocalAgentSessionError::RecoveryRequired; break;
        case E::Unavailable: session = agent::LocalAgentSessionError::ProfileUnavailable; break;
        default: break;
        }
        constexpr std::array<const char*, 17U> codes{"", "protection_unavailable", "protection_unauthorized",
            "protection_machine_busy", "protection_stale_generation", "protection_idempotency_conflict",
            "protection_invalid_duration", "protection_strict_pause_unavailable", "protection_clock_untrusted",
            "protection_profile_expired", "protection_cleanup_required", "protection_durable_write_required",
            "protection_native_stage_mismatch", "protection_recovery_required", "protection_safe_mode_active",
            "protection_codec_invalid", "protection_overflow"};
        return {.error = modelProtectionLocalError(response.protection->error), .sessionError = session,
            .adapterErrorCode = codes.at(static_cast<std::size_t>(response.protection->error)),
            .state = agent::LocalAgentConnectionState::CleanupRequired};
    }
    return response.session.value_or(agent::LocalAgentSessionResult{.error = agent::LocalAgentError::InvalidRequest});
}
#endif

struct State {
    std::mutex mutex;
    std::condition_variable changed;
    std::optional<agent::AgentEncryptionIdentityMaterial> identity;
    std::atomic<int> bootstraps{0};
    std::atomic<int> exitSelections{0};
    std::atomic<int> localStages{0};
    std::atomic<int> signedStages{0};
    std::atomic<int> deactivations{0};
    std::atomic<bool> networkAvailable{true};
    std::atomic<bool> networkChanged{false};
    bool policyRefreshEnabled{false};
    std::atomic<bool> policyRestricted{false};
    std::vector<failover::Candidate> operatorCandidates{
        {"operator-key", "operator-entry", "trojan", 0, "operator-domain"}};
    std::vector<std::string> currentExitEntries;
    std::vector<std::string> otherExitEntries;
    std::string selectedExit{"de"};
    bool failSignout{false};
    bool failWrites{false};
    profile::SecretBytes catalogBytes;
    std::atomic<bool> stageEntered{false};
    std::atomic<bool> disconnectEntered{false};
    std::atomic<bool> survivingSession{false};
    std::atomic<bool> protection{false};
    std::atomic<int> protectionReleases{0};
    std::atomic<bool> protectionLostDuringReconnect{false};
    std::atomic<bool> failConnect{false};
    bool holdStage{false};
    bool releaseStage{false};
    bool failStage{false};
    bool holdDisconnect{false};
    bool releaseDisconnect{false};
    bool typedProtection{false};
    agent::protection::ProtectionMode typedMode{agent::protection::ProtectionMode::Normal};
    agent::protection::ProtectionPhase typedPhase{agent::protection::ProtectionPhase::OnlineProtected};
    agent::protection::ProtectionError typedReleaseError{agent::protection::ProtectionError::None};
    std::atomic<bool> ownerReleased{false};
    std::atomic<bool> protectedCommandEntered{false};
    std::atomic<bool> newConnectEntered{false};
    std::atomic<bool> holdNextOwnerObservation{false}, ownerObservationEntered{false}, ownerObservationCompleted{false};
    bool releaseOwnerObservation{false};
    bool holdConnect{false};
    bool releaseConnect{false};
    bool releaseOnConnectFailure{false};
    bool admitFreshConnectAfterOwnerRelease{false};
    std::atomic<int> unavailableReleaseStatusReplies{0};
    bool loseProtectedDisconnectReply{false};
    bool refuseProtectedDisconnect{false};
    bool modeledProtectionTransitions{false};
#if defined(_WIN32) || defined(WIN32)
    std::shared_ptr<ModelProtectionService> modelService;
#endif
    std::uint64_t typedGeneration{7U};
    std::optional<agent::protection::Generation> typedReconnectEpoch;
    std::string lastProtectedDisconnectKey;
    std::atomic<unsigned> dropProtectedReplies{0U}, dropReconnectStatusReplies{0U};
    std::atomic<unsigned> dropOwnerStatusReplies{0U};
    bool loseConnectReply{false};
    bool serviceOperationHeldAfterLostReply{false};
    bool traceOwnerStop{false};
    bool ownerReleaseStatusUnavailable{false};
    std::vector<std::string> ownerStopOperations;
    std::vector<std::string> attempted;
    std::vector<std::string> connectionOperations;
    std::vector<std::string> stagedIds;
    std::vector<std::string> stagedProtocols;
    std::vector<std::string> supportedProtocols{"trojan"};
    std::set<std::string> failCandidateIds;
    std::string stagedProfileId;
    std::string stagedServerId;
    bool typedLocalStage{false};
    std::vector<failover::FailoverStateContext> persistenceContexts;
    struct StoredFailoverHints {
        failover::FailoverStateContext context;
        std::uint64_t revision{0U};
        failover::PersistedFailoverState value;
    };
    std::vector<StoredFailoverHints> persistedHints;
    std::optional<agent::LocalAgentSessionResult> lastModelConnect, lastModelDisconnect, lastModelRelease;
    std::function<agent::ProtectionSnapshot()> protectionStatusSource;
    std::function<agent::ProtectionSnapshot(agent::ProtectionOperation, agent::ProtectionMutation, std::string)> protectionMutationSource;
    std::function<failover::HealthSnapshot()> healthSource;
};

#if defined(_WIN32) || defined(WIN32)
void syncModelProtection(const std::shared_ptr<State>& state)
{
    if (!state->modelService) return;
    // The service thread replaces its coordinator on a simulated restart.
    const std::shared_lock lifetime(state->modelService->service.coordinatorLifetime);
    const auto snapshot = state->modelService->service.coordinator.snapshot();
    state->typedMode = snapshot.record.mode;
    state->typedPhase = snapshot.record.phase;
    state->typedGeneration = snapshot.record.generation.value;
    state->typedReconnectEpoch = agent::protection::isZeroSessionId(snapshot.reconnectEpoch.machineSessionId)
        ? std::nullopt : std::optional{snapshot.reconnectEpoch};
    state->protection = state->modelService->service.native.global.load();
}
#endif

class Runtime final : public app::IClientLifecycleRuntime {
public:
    explicit Runtime(std::shared_ptr<State> state) : state_(std::move(state)) {}
    app::ClientLifecycleSnapshot bootstrap() override
    {
        const auto revision = ++state_->bootstraps;
        if (state_->survivingSession) return {.state = client::EnrollmentState::EnrolledOffline,
            .activationError = client::ProfileActivationError::AgentRejected,
            .agentError = agent::LocalAgentError::Rejected};
        return {.state = client::EnrollmentState::EnrolledOffline,
            .connectionProfile = agent::LocalAgentVpnProfileBinding{OperatorProfile, OperatorDevice,
                static_cast<std::uint64_t>(revision)},
            .connectionCandidates = state_->operatorCandidates,
            .connectionPolicy = failover::FailoverPolicy{}, .connectionExitRegion = "de",
            .connectionEntryLabels = {{"operator-entry", {"Subscription entry", "Synthetic city"}}},
            .profileReady = true};
    }
    bool exitsRefreshEnabled() const noexcept override { return true; }
    agent::ProtectionSnapshot protectionStatus() override
    { return state_->protectionStatusSource ? state_->protectionStatusSource() : agent::ProtectionSnapshot{}; }
    agent::ProtectionSnapshot mutateProtection(agent::ProtectionOperation operation,
        agent::ProtectionMutation mutation, const std::string& key) override
    { return state_->protectionMutationSource ? state_->protectionMutationSource(operation, mutation, key) : agent::ProtectionSnapshot{}; }
    bool policyRefreshEnabled() const noexcept override { return state_->policyRefreshEnabled; }
    app::ClientPolicySnapshot loadCachedPolicy() override { return refreshPolicy(); }
    app::ClientPolicySnapshot refreshPolicy() override
    {
        if (!state_->policyRefreshEnabled) return {};
        return {.available = true, .fresh = true,
            .restricted = state_->policyRestricted.load(),
            .expiresAt = std::chrono::system_clock::now() + 1h};
    }
    std::optional<client::DeviceExits> refreshExits() override
    {
        return client::DeviceExits{.available = true, .current = state_->selectedExit,
            .options = {{.code = "de", .region = "de", .label = "Germany",
                .entries = state_->currentExitEntries},
                {.code = "fr", .region = "fr", .label = "France", .entries = state_->otherExitEntries}}};
    }
    client::ClientApiResult<client::DeviceExits> selectExit(const std::string& code) override
    { ++state_->exitSelections; state_->selectedExit = code; return {.value = refreshExits()}; }
    app::ClientLifecycleSnapshot deactivate() override
    {
        ++state_->deactivations;
        if (state_->failSignout) return {.state = client::EnrollmentState::EnrolledOffline,
            .error = client::EnrollmentLifecycleError::ApiFailure};
        return {.state = client::EnrollmentState::Unenrolled};
    }
private:
    std::shared_ptr<State> state_;
};

class LocalClient final : public agent::ILocalAgentClient {
public:
    explicit LocalClient(std::shared_ptr<State> state) : state_(std::move(state)) {}
    agent::LocalAgentCapabilities capabilities() override
    {
        return {.available = true, .protocolVersion = agent::LocalAgentProtocolVersion,
            .maximumRequestBytes = agent::MaximumAgentRequestBytes,
            .supportedProtocols = state_->supportedProtocols, .sessionCommandsAvailable = true};
    }
    agent::AgentEncryptionIdentityResult encryptionIdentity() override
    { return state_->identity ? agent::AgentEncryptionIdentityResult{.identity = state_->identity->identity}
        : agent::AgentEncryptionIdentityResult{.error = agent::LocalAgentError::Unavailable}; }
    agent::LocalAgentResult stageProfile(agent::StageProfileRequest) override
    { ++state_->signedStages; return {.error = agent::LocalAgentError::Rejected}; }
    agent::LocalAgentSessionResult sessionStatus() override
    {
#if defined(_WIN32) || defined(WIN32)
        if (state_->modelService) {
            auto result = state_->modelService->dispatch({.command = agent::LocalAgentCommand::SessionStatus});
            syncModelProtection(state_);
            return modelSessionResponse(std::move(result));
        }
#endif
        if (!state_->survivingSession) return {};
        return {.state = agent::LocalAgentConnectionState::Connected,
            .selection = agent::LocalAgentSessionSelection{ServerA.toStdString(),
                "06a18d46-345e-4513-8e8d-868460e9185c", 100U, "surviving-local-key"}};
    }
    agent::LocalAgentSessionResult disconnectSession(std::string key) override
    {
        const std::lock_guard lock(state_->mutex);
#if defined(_WIN32) || defined(WIN32)
        if (state_->modelService) {
            auto result = state_->modelService->dispatch({.command = agent::LocalAgentCommand::DisconnectSession,
                .context = {.idempotencyKey = std::move(key)}});
            syncModelProtection(state_);
            state_->lastModelDisconnect = modelSessionResponse(std::move(result));
            return *state_->lastModelDisconnect;
        }
#endif
        if (state_->traceOwnerStop) state_->ownerStopOperations.push_back("legacy-disconnect");
        state_->survivingSession = false;
        return {};
    }
    agent::LocalAgentSessionResult releaseProtection(std::string key) override
    {
        const std::lock_guard lock(state_->mutex);
#if defined(_WIN32) || defined(WIN32)
        if (state_->modelService) {
            auto result = state_->modelService->dispatch({.command = agent::LocalAgentCommand::ReleaseProtection,
                .context = {.idempotencyKey = std::move(key)}});
            syncModelProtection(state_);
            state_->lastModelRelease = modelSessionResponse(std::move(result));
            return *state_->lastModelRelease;
        }
#endif
        if (state_->traceOwnerStop) state_->ownerStopOperations.push_back("legacy-release");
        return {};
    }
    agent::ProtectionSnapshot protectionStatus() override
    {
        const std::lock_guard lock(state_->mutex);
#if defined(_WIN32) || defined(WIN32)
        if (state_->modelService) {
            auto result = state_->modelService->status();
            syncModelProtection(state_);
            return result;
        }
#endif
        if (state_->traceOwnerStop) state_->ownerStopOperations.push_back("primary-status");
        if (state_->serviceOperationHeldAfterLostReply) return {};
        return protectionSnapshot();
    }
    agent::ProtectionSnapshot protectionStatusForOwnerRelease() override
    {
        std::unique_lock lock(state_->mutex);
        if (state_->holdNextOwnerObservation.exchange(false)) {
            state_->ownerObservationEntered = true;
            state_->changed.wait_for(lock, 5s, [&] { return state_->releaseOwnerObservation; });
            state_->ownerObservationCompleted = true;
        }
        if (state_->traceOwnerStop) state_->ownerStopOperations.push_back("protection-status");
        if (state_->dropOwnerStatusReplies > 0U) { --state_->dropOwnerStatusReplies; return {}; }
        if (state_->ownerReleaseStatusUnavailable) return {};
        if (state_->ownerReleased && state_->unavailableReleaseStatusReplies > 0) {
            --state_->unavailableReleaseStatusReplies;
            return {};
        }
#if defined(_WIN32) || defined(WIN32)
        if (state_->modelService) {
            auto result = state_->modelService->service.ownerReleaseStatus(state_->modelService->actor);
            syncModelProtection(state_);
            return result;
        }
#endif
        return protectionSnapshot();
    }
    agent::ProtectionSnapshot protectionStatusForExplicitStart() override
    { return protectionStatusForOwnerRelease(); }
    agent::ProtectionSnapshot protectionStatusForReconnect(agent::protection::Generation epoch) override
    {
        if (!state_->modeledProtectionTransitions) return protectionStatusForOwnerRelease();
        const std::lock_guard lock(state_->mutex);
        if (state_->dropReconnectStatusReplies > 0U) { --state_->dropReconnectStatusReplies; return {}; }
#if defined(_WIN32) || defined(WIN32)
        if (state_->modelService) {
            auto result = state_->modelService->service.reconnectStatus(state_->modelService->actor, epoch);
            syncModelProtection(state_);
            return result;
        }
#endif
        auto result = protectionSnapshot();
        if (!state_->typedReconnectEpoch || epoch != *state_->typedReconnectEpoch)
            result.error = agent::protection::ProtectionError::StaleGeneration;
        return result;
    }
    bool ownerReleaseStatusCapabilityRefused() const noexcept override
    { return !state_->typedProtection && !state_->ownerReleaseStatusUnavailable; }
    agent::ProtectionSnapshot mutateProtection(agent::ProtectionOperation operation,
        agent::ProtectionMutation mutation, std::string key) override
    {
        mutationCapabilityRefused_ = false;
        std::unique_lock lock(state_->mutex);
        if (!state_->typedProtection) return {};
#if defined(_WIN32) || defined(WIN32)
        if (state_->modelService) {
            if (operation == agent::ProtectionOperation::DisconnectProtected && state_->refuseProtectedDisconnect) {
                mutationCapabilityRefused_ = true;
                return {};
            }
            auto result = state_->modelService->mutate(operation, mutation, std::move(key));
            if (operation == agent::ProtectionOperation::DisconnectProtected && result.available &&
                result.error == agent::protection::ProtectionError::None && state_->modelService->afterProtectedMutation) {
                auto callback = std::move(state_->modelService->afterProtectedMutation);
                callback(*state_->modelService);
            }
            syncModelProtection(state_);
            if (operation == agent::ProtectionOperation::DisconnectProtected && state_->dropProtectedReplies > 0U) {
                --state_->dropProtectedReplies;
                return {};
            }
            return result;
        }
#endif
        if (operation == agent::ProtectionOperation::DisconnectProtected) {
            if (state_->refuseProtectedDisconnect) { mutationCapabilityRefused_ = true; return {}; }
            state_->protectedCommandEntered = true;
            if (key != state_->lastProtectedDisconnectKey) {
                state_->lastProtectedDisconnectKey = key;
                ++state_->typedGeneration;
                auto epoch = mutation.expected;
                epoch.value = state_->typedGeneration;
                state_->typedReconnectEpoch = epoch;
            }
            if (state_->loseProtectedDisconnectReply) {
                state_->serviceOperationHeldAfterLostReply = true;
                return {};
            }
            state_->changed.wait_for(lock, 5s, [&] { return !state_->holdDisconnect || state_->releaseDisconnect; });
            if (!state_->ownerReleased)
                state_->typedPhase = state_->typedMode == agent::protection::ProtectionMode::NoBlocking
                    ? agent::protection::ProtectionPhase::IdleOpen : agent::protection::ProtectionPhase::DisconnectedProtected;
            if (state_->dropProtectedReplies > 0U) { --state_->dropProtectedReplies; return {}; }
        } else if (operation == agent::ProtectionOperation::SetMode && state_->modeledProtectionTransitions) {
            state_->typedMode = mutation.mode;
            ++state_->typedGeneration;
            const bool active = state_->typedPhase == agent::protection::ProtectionPhase::OnlineProtected ||
                state_->typedPhase == agent::protection::ProtectionPhase::ConnectingProtected;
            state_->protection = mutation.mode == agent::protection::ProtectionMode::Strict ||
                (mutation.mode == agent::protection::ProtectionMode::Normal && active);
            if (state_->typedPhase != agent::protection::ProtectionPhase::OnlineProtected)
                state_->typedPhase = mutation.mode == agent::protection::ProtectionMode::Strict
                    ? agent::protection::ProtectionPhase::DisconnectedProtected : agent::protection::ProtectionPhase::IdleOpen;
        } else if (operation == agent::ProtectionOperation::Release) {
            if (state_->traceOwnerStop) state_->ownerStopOperations.push_back("owner-release");
            state_->ownerReleased = true;
            state_->protection = false;
            ++state_->protectionReleases;
            state_->typedPhase = agent::protection::ProtectionPhase::IdleOpen;
            if (state_->modeledProtectionTransitions) { ++state_->typedGeneration; state_->typedReconnectEpoch.reset(); }
        }
        auto result = protectionSnapshot();
        if (operation == agent::ProtectionOperation::DisconnectProtected)
            result.reconnectEpoch = state_->typedReconnectEpoch;
        return result;
    }
    agent::LocalAgentSessionResult connectSession(agent::LocalAgentSessionSelection selection, std::string key) override
    { return connectSession(std::move(selection), std::move(key), agent::SplitTunnelPolicy{}); }
    agent::LocalAgentSessionResult connectSession(agent::LocalAgentSessionSelection selection, std::string key,
        agent::SplitTunnelPolicy policy) override
    { return connectSession(std::move(selection), std::move(key), std::move(policy), std::nullopt); }
    agent::LocalAgentSessionResult connectSession(agent::LocalAgentSessionSelection selection, std::string key,
        agent::SplitTunnelPolicy policy, [[maybe_unused]] std::optional<agent::protection::Generation> authority) override
    {
#if defined(_WIN32) || defined(WIN32)
        if (state_->modelService) {
            const std::lock_guard lock(state_->mutex);
            state_->attempted.push_back(selection.candidateId);
            auto result = state_->modelService->dispatch({.command = agent::LocalAgentCommand::ConnectSession,
                .context = {.idempotencyKey = std::move(key)}, .sessionSelection = std::move(selection),
                .splitTunnelPolicy = std::move(policy), .connectAuthority = std::move(authority)});
            syncModelProtection(state_);
            state_->lastModelConnect = modelSessionResponse(std::move(result));
            return *state_->lastModelConnect;
        }
#endif
        return {.error = agent::LocalAgentError::Unavailable};
    }
    agent::LocalAgentHealthResult sessionHealth() override
    {
#if defined(_WIN32) || defined(WIN32)
        if (state_->modelService) {
            const std::lock_guard lock(state_->mutex);
            auto result = state_->modelService->dispatch({.command = agent::LocalAgentCommand::SessionHealth});
            syncModelProtection(state_);
            const auto error = result.error != agent::LocalAgentError::None ? result.error : result.protection
                ? modelProtectionLocalError(result.protection->error) : agent::LocalAgentError::None;
            if (error != agent::LocalAgentError::None) return {.error = error};
            return result.health.value_or(agent::LocalAgentHealthResult{.error = agent::LocalAgentError::InvalidRequest});
        }
#endif
        return {.error = agent::LocalAgentError::Unavailable};
    }
    agent::LocalAgentHealthResult counterHealth() override
    { return sessionHealth(); }
    bool protectionMutationCapabilityRefused() const noexcept override { return mutationCapabilityRefused_; }
    agent::LocalAgentResult stageLocalKeys(agent::StageProfileRequest request) override
    {
        std::unique_lock lock(state_->mutex);
        ++state_->localStages;
        state_->stageEntered = true;
        state_->stagedIds.clear();
        state_->stagedProtocols.clear();
        state_->stagedProfileId = request.profileId;
        state_->stagedServerId = request.localKeySource ? request.localKeySource->serverId : std::string{};
        state_->typedLocalStage = state_->identity && agent::isValidLocalKeyStage(request);
        for (const auto& candidate : request.candidates) {
            state_->stagedIds.push_back(candidate.id);
            state_->stagedProtocols.push_back(candidate.protocol);
            if (!state_->identity) continue;
            auto opened = agent::openCredentialEnvelope(*state_->identity,
                agent::credentialEnvelopeContext(request, candidate), candidate.encryptedConfiguration);
            state_->typedLocalStage = state_->typedLocalStage && opened.opened() &&
                agent::validateProtocolConfiguration(candidate, *opened.plaintext).validated();
        }
        state_->changed.wait_for(lock, 3s, [&] { return !state_->holdStage || state_->releaseStage; });
        return {.error = state_->failStage ? agent::LocalAgentError::Rejected : agent::LocalAgentError::None};
    }
private:
    agent::ProtectionSnapshot protectionSnapshot() const
    {
        if (!state_->typedProtection) return {};
        agent::ProtectionSnapshot result{.available = true, .mode = state_->typedMode, .phase = state_->typedPhase,
            .capabilities = {.status = true, .mode = true, .guardedEngineAvailable = true},
            .observed = state_->protection ? agent::ProtectionObservation::Protected : agent::ProtectionObservation::Open,
            .error = state_->ownerReleased ? state_->typedReleaseError : agent::protection::ProtectionError::None};
        result.generation.machineSessionId.fill(7U);
        result.generation.value = state_->typedGeneration;
        return result;
    }
    std::shared_ptr<State> state_;
    bool mutationCapabilityRefused_{false};
};

class VpnAgent final : public failover::IVpnAgent, public agent::ILocalAgentSessionControl {
public:
    explicit VpnAgent(std::shared_ptr<State> state) : state_(std::move(state)) {}
    void enableKillSwitch() override
    {
        if (state_->typedProtection && (state_->ownerReleased ||
            state_->typedMode == agent::protection::ProtectionMode::NoBlocking)) return;
        state_->protection = true;
    }
    void disableKillSwitch() override
    {
        const std::lock_guard lock(state_->mutex);
        if (state_->modeledProtectionTransitions) {
            if (state_->typedMode == agent::protection::ProtectionMode::Strict && !state_->ownerReleased) {
                state_->protection = true;
                state_->typedPhase = agent::protection::ProtectionPhase::DisconnectedProtected;
                return;
            }
            state_->typedPhase = agent::protection::ProtectionPhase::IdleOpen;
        }
        ++state_->protectionReleases;
        state_->protection = false;
    }
    bool isKillSwitchEnabled() const override { return state_->protection; }
    failover::AgentConnectResult connect(const failover::Candidate& candidate) override
    {
        std::unique_lock lock(state_->mutex);
        state_->attempted.push_back(candidate.id);
        state_->connectionOperations.push_back("connect:" + candidate.id);
        if (state_->loseConnectReply && state_->attempted.size() > 1U) {
            state_->serviceOperationHeldAfterLostReply = true;
            return failover::AgentConnectResult::failure("transport_failure");
        }
        if (state_->holdConnect && state_->attempted.size() > 1U) {
            state_->newConnectEntered = true;
            state_->changed.wait_for(lock, 5s, [&] { return state_->releaseConnect; });
        }
        if (state_->ownerReleased && state_->admitFreshConnectAfterOwnerRelease) {
            state_->ownerReleased = false;
            state_->protection = state_->typedMode != agent::protection::ProtectionMode::NoBlocking;
        }
        if (state_->ownerReleased) return failover::AgentConnectResult::failure("cancelled");
        if (state_->modeledProtectionTransitions) {
            state_->typedPhase = agent::protection::ProtectionPhase::OnlineProtected;
            state_->protection = state_->typedMode != agent::protection::ProtectionMode::NoBlocking;
            ++state_->typedGeneration;
        }
        if (!state_->protection) state_->protectionLostDuringReconnect = true;
        if (state_->failConnect && state_->releaseOnConnectFailure) {
            state_->ownerReleased = true;
            state_->protection = false;
            state_->typedPhase = agent::protection::ProtectionPhase::IdleOpen;
        }
        return state_->failConnect || state_->failCandidateIds.contains(candidate.id)
            ? failover::AgentConnectResult::failure("configuration_failure")
            : failover::AgentConnectResult::success();
    }
    void disconnect() override
    {
        std::unique_lock lock(state_->mutex);
        state_->connectionOperations.push_back("disconnect");
        if (!state_->protection) state_->protectionLostDuringReconnect = true;
        state_->disconnectEntered = true;
        state_->changed.wait_for(lock, 3s, [&] {
            return !state_->holdDisconnect || state_->releaseDisconnect;
        });
    }
    failover::HealthSnapshot health() override
    { return state_->healthSource ? state_->healthSource() : failover::HealthSnapshot::online(); }
    void cancelPendingConnect() noexcept override {}
    bool adoptServiceSession(const agent::LocalAgentSessionResult&,
        const std::vector<failover::Candidate>&) override { return false; }
    bool adoptExplicitOwnerRelease(const agent::ProtectionSnapshot&) override { return state_->typedProtection; }
    bool adoptProtectedDisconnect(const agent::ProtectionSnapshot&) override { return state_->typedProtection; }
    bool adoptServiceOwnedCleanup(bool, bool) override { return state_->typedProtection; }
private:
    std::shared_ptr<State> state_;
};

#if defined(_WIN32) || defined(WIN32)
// Model traces use the production GUI-to-service VPN bridge. Its native end
// is the inert Native seam in ProtectionReconnectPipeFixture.h; protection
// mutations, logon reattach, journal reads and bounded receipts are real code.
class ModelVpnAgent final : public failover::IVpnAgent, public agent::ILocalAgentSessionControl {
public:
    ModelVpnAgent(agent::LocalAgentVpnProfileBinding profile, std::shared_ptr<State> state)
        : client_(std::move(state)), agent_(std::move(profile), client_, ids_) {}
    void enableKillSwitch() override { agent_.enableKillSwitch(); }
    void disableKillSwitch() override { agent_.disableKillSwitch(); }
    bool isKillSwitchEnabled() const override { return agent_.isKillSwitchEnabled(); }
    failover::AgentConnectResult connect(const failover::Candidate& candidate) override { return agent_.connect(candidate); }
    void disconnect() override { agent_.disconnect(); }
    failover::HealthSnapshot health() override { return agent_.health(); }
    void cancelPendingConnect() noexcept override { agent_.cancelPendingConnect(); }
    bool adoptServiceSession(const agent::LocalAgentSessionResult& status,
        const std::vector<failover::Candidate>& candidates) override
    { return agent_.adoptServiceSession(status, candidates); }
    bool adoptExplicitOwnerRelease(const agent::ProtectionSnapshot& status) override
    { return agent_.adoptExplicitOwnerRelease(status); }
    bool adoptProtectedDisconnect(const agent::ProtectionSnapshot& status) override
    { return agent_.adoptProtectedDisconnect(status); }
    bool adoptServiceOwnedCleanup(bool retain, bool protectedState) override
    { return agent_.adoptServiceOwnedCleanup(retain, protectedState); }
    void setReconnectAuthority(std::optional<agent::protection::Generation> authority) noexcept override
    { agent_.setReconnectAuthority(std::move(authority)); }
private:
    LocalClient client_;
    client::OpenSslRequestIdGenerator ids_;
    agent::LocalAgentVpnAgent agent_;
};
#endif

class Clock final : public failover::IClock {
public:
    failover::MonotonicTimePoint current{std::chrono::steady_clock::now()};
    failover::MonotonicTimePoint now() const override { return current; }
};

class PresentationMultiAgent final : public failover::IMultiTunnelAgent {
public:
    std::function<void()> onPromote;
    bool promoted{false};
    failover::TunnelAgentCapabilities capabilities() const override
    { return {.supportsWarmStandby = true, .maximumConcurrentTunnels = 2U}; }
    failover::TunnelPrepareResult prepare(const failover::Candidate& candidate) override
    {
        const auto handle = ++sequence_;
        paths_.push_back({handle, candidate.id, failover::PathState::Ready});
        return failover::TunnelPrepareResult::success(handle);
    }
    failover::StandbySupportStatus standbySupport(const failover::Candidate&) const override
    { return {.supported = true}; }
    failover::TunnelPrepareResult prepareStandby(const failover::Candidate& candidate) override
    { return prepare(candidate); }
    bool activate(const failover::TunnelHandle handle) override
    {
        const auto path = std::ranges::find(paths_, handle, &failover::TunnelDescriptor::handle);
        if (path == paths_.end()) return false;
        path->state = failover::PathState::Active;
        active_ = handle;
        return true;
    }
    failover::TunnelPromotionResult promoteStandby(const failover::TunnelHandle expected,
        const failover::TunnelHandle reserve) override
    {
        if (active_ != expected || pathState(reserve) != failover::PathState::Ready)
            return {.errorCode = "instance_mismatch", .oldActiveRetained = true};
        if (onPromote) onPromote();
        if (!activate(reserve)) return {.errorCode = "instance_mismatch", .oldActiveRetained = true};
        destroy(expected);
        promoted = true;
        return {.promoted = true};
    }
    void drain(failover::TunnelHandle) override {}
    void destroy(const failover::TunnelHandle handle) override
    {
        std::erase_if(paths_, [handle](const auto& path) { return path.handle == handle; });
        if (active_ == handle) active_.reset();
    }
    bool dropStandby(const failover::TunnelHandle handle) override
    {
        if (active_ == handle) return false;
        destroy(handle);
        return true;
    }
    failover::HealthSnapshot health(const failover::TunnelHandle handle) override
    {
        if (pathState(handle) == failover::PathState::Stopped)
            return failover::HealthSnapshot::hardFailureSample();
        auto sample = failover::HealthSnapshot::online();
        sample.receiveRequired = false;
        // Independent reserve proof is fresh; after commitment, native
        // readiness remains valid while the public checks are unknown.
        sample.probeFresh = active_ != handle;
        sample.dnsHealthy = sample.probeFresh;
        sample.egressProbeHealthy = sample.probeFresh;
        return sample;
    }
    failover::PathState pathState(const failover::TunnelHandle handle) const override
    {
        const auto path = std::ranges::find(paths_, handle, &failover::TunnelDescriptor::handle);
        return path == paths_.end() ? failover::PathState::Stopped : path->state;
    }
    std::vector<failover::TunnelDescriptor> tunnels() const override { return paths_; }
    std::optional<failover::TunnelHandle> activeTunnel() const override { return active_; }
    void enableKillSwitch() override { protected_ = true; }
    void disableKillSwitch() override { protected_ = false; }
    bool isKillSwitchEnabled() const override { return protected_; }
private:
    failover::TunnelHandle sequence_{0U};
    std::optional<failover::TunnelHandle> active_;
    std::vector<failover::TunnelDescriptor> paths_;
    bool protected_{false};
};

class Lease final : public failover::IFailoverControllerLease {
public:
    failover::FailoverControllerLeaseStatus tryAcquire() noexcept override { return status(); }
    failover::FailoverControllerLeaseStatus status() const noexcept override
    { return failover::FailoverControllerLeaseStatus::Acquired; }
};
class NetworkScope final : public failover::INetworkScopeProvider {
public:
    explicit NetworkScope(std::shared_ptr<State> state) : state_(std::move(state)) {}
    failover::NetworkScopeResult currentScope() override
    {
        if (!state_->networkAvailable) return {.status = failover::NetworkScopeStatus::Unavailable};
        return {.status = failover::NetworkScopeStatus::Available, .scopeId = std::string(64U, 'a')};
    }
private:
    std::shared_ptr<State> state_;
};
class NetworkMonitor final : public failover::INetworkChangeMonitor {
public:
    explicit NetworkMonitor(std::shared_ptr<State> state = {}) : state_(std::move(state)) {}
    bool healthy() const noexcept override { return true; }
    failover::NetworkChangeEvents consumeEvents() noexcept override
    { return {.networkChanged = state_ && state_->networkChanged.exchange(false)}; }
private:
    std::shared_ptr<State> state_;
};
class Persistence final : public failover::IFailoverStateStore {
public:
    explicit Persistence(std::shared_ptr<State> state) : state_(std::move(state)) {}
    failover::FailoverStateLoadResult load(const failover::FailoverStateContext& context) override
    {
        const std::lock_guard lock(state_->mutex);
        state_->persistenceContexts.push_back(context);
        if (!failover::isValidFailoverStateContext(context)) return {};
        const auto found = std::ranges::find_if(state_->persistedHints,
            [&](const auto& entry) { return sameContext(context, entry.context); });
        if (found != state_->persistedHints.end())
            return {.status = failover::FailoverStateLoadStatus::Loaded,
                .revision = found->revision, .state = found->value};
        return {.status = failover::FailoverStateLoadStatus::NotFound};
    }
    failover::FailoverStateSaveResult save(const failover::FailoverStateContext& context,
        const std::uint64_t revision, const failover::PersistedFailoverState& value) override
    {
        const std::lock_guard lock(state_->mutex);
        if (!failover::isValidFailoverStateContext(context) ||
            !failover::isStructurallyValidPersistedFailoverState(value) || revision == UINT64_MAX) return {};
        const auto found = std::ranges::find_if(state_->persistedHints,
            [&](const auto& entry) { return sameContext(context, entry.context); });
        const auto current = found == state_->persistedHints.end() ? 0U : found->revision;
        if (current != revision) return {.status = failover::FailoverStateSaveStatus::Conflict, .revision = current};
        if (found == state_->persistedHints.end()) state_->persistedHints.push_back({context, revision + 1U, value});
        else { found->revision = revision + 1U; found->value = value; }
        return {.status = failover::FailoverStateSaveStatus::Saved, .revision = revision + 1U};
    }
private:
    static bool sameContext(const failover::FailoverStateContext& left, const failover::FailoverStateContext& right)
    {
        return left.profileId == right.profileId && left.deviceId == right.deviceId &&
            left.manifestVersion == right.manifestVersion && left.networkScopeId == right.networkScopeId;
    }
    std::shared_ptr<State> state_;
};
class SessionTime final : public failover::IFailoverSessionTimeSource {
public:
    std::optional<failover::FailoverSessionTimePoint> sample() const noexcept override
    { return failover::FailoverSessionTimePoint{std::string(64U, 'a'), 1000000U}; }
};

struct Fixture {
    std::shared_ptr<State> state;
    app::KeyPoolController pool;
    app::ApplicationController controller;
    explicit Fixture(const bool survivingSession = false,
        std::shared_ptr<State> initialState = std::make_shared<State>(),
        const bool wireGuardPoolConnectionsAvailable = true)
        : state(std::move(initialState))
        , pool({.load = [value = state] {
                if (value->catalogBytes.size() == 0U) return app::KeyPoolStorageLoad{.missing = true};
                auto decoded = client::SelfHostedKeyCatalogCodec::decode(value->catalogBytes);
                return app::KeyPoolStorageLoad{.catalog = std::move(decoded.catalog)};
            },
            .mutate = [value = state](const app::KeyPoolMutation& operation) {
                client::SelfHostedKeyCatalog catalog;
                if (value->catalogBytes.size() != 0U) {
                    auto decoded = client::SelfHostedKeyCatalogCodec::decode(value->catalogBytes);
                    if (!decoded.catalog) return app::KeyPoolStorageLoad{};
                    catalog = std::move(*decoded.catalog);
                }
                if (!operation(catalog)) return app::KeyPoolStorageLoad{.rejected = true};
                if (value->failWrites) return app::KeyPoolStorageLoad{};
                auto encoded = client::SelfHostedKeyCatalogCodec::encode(catalog);
                if (!encoded.encoded()) return app::KeyPoolStorageLoad{};
                value->catalogBytes = std::move(encoded.bytes);
                return app::KeyPoolStorageLoad{.catalog = std::move(catalog)};
            },
            .clientFactory = [value = state] { return std::make_unique<LocalClient>(value); },
            .wireGuardPoolConnectionsAvailable = wireGuardPoolConnectionsAvailable})
        , controller([value = state] { return std::make_unique<Runtime>(value); },
            [value = state](agent::LocalAgentVpnProfileBinding profile) -> std::unique_ptr<failover::IVpnAgent> {
#if defined(_WIN32) || defined(WIN32)
                if (value->modelService) return std::make_unique<ModelVpnAgent>(std::move(profile), value);
#endif
                return std::make_unique<VpnAgent>(value);
            },
            [value = state] {
                auto runtime = std::make_unique<app::FailoverPersistenceRuntime>();
                runtime->controllerLease = std::make_unique<Lease>();
                runtime->networkScopeProvider = std::make_unique<NetworkScope>(value);
                runtime->networkChangeMonitor = std::make_unique<NetworkMonitor>(value);
                runtime->stateStore = std::make_unique<Persistence>(value);
                runtime->sessionTimeSource = std::make_unique<SessionTime>();
                return runtime;
            })
    {
        auto identity = agent::generateAgentEncryptionIdentity();
        state->identity = std::move(identity.material);
        controller.setForeignVpnSourceForTesting([] { return QString{}; });
        controller.setKeyPool(&pool);
        state->survivingSession = survivingSession;
        if (survivingSession) controller.setSessionControlClientFactory(
            [value = state] { return std::make_unique<LocalClient>(value); });
        controller.startClientLifecycle();
    }
    ~Fixture()
    {
        { const std::lock_guard lock(state->mutex); state->releaseStage = true; }
        state->changed.notify_all();
        controller.shutdownForTesting();
    }
    QString add(const QString& server)
    {
        return addConfiguration(server, QStringLiteral("trojan://synthetic-app-test-password@entry.example:443#Synthetic"));
    }
    QString addConfiguration(const QString& server, const QString& configuration)
    {
        const auto before = pool.keys();
        if (!pool.importKey(configuration, server))
            return {};
        // Catalog cloning may reorder random UUIDs. Identify the one new key
        // in the requested group rather than treating list order as authority.
        QString added;
        for (const auto& value : pool.keys()) {
            const auto row = value.toMap();
            const auto id = row.value(QStringLiteral("keyId")).toString();
            if (row.value(QStringLiteral("serverId")).toString() != server ||
                std::ranges::any_of(before, [&id](const auto& previous) {
                    return previous.toMap().value(QStringLiteral("keyId")).toString() == id;
                })) continue;
            if (!added.isEmpty()) return {};
            added = id;
        }
        return added;
    }
    void release()
    {
        { const std::lock_guard lock(state->mutex); state->releaseStage = true; }
        state->changed.notify_all();
    }
};

#if defined(_WIN32) || defined(WIN32)
struct PipeReplyFaults {
    std::atomic<unsigned> lostDisconnectReplies{0U};
    std::atomic<bool> loseReconnectStatus{false};
    std::atomic<unsigned> droppedDisconnectReplies{0U}, droppedReconnectStatusReplies{0U};
    std::vector<std::pair<agent::protection::Generation, std::string>> requests;
    std::vector<std::optional<agent::protection::Generation>> disconnectEpochs;
    std::function<void()> afterDisconnectMutation;
    std::function<void()> afterAnyDisconnectMutation;
};

class FaultingPipeClient final : public agent::ILocalAgentClient {
public:
    FaultingPipeClient(std::unique_ptr<agent::WindowsNamedPipeAgentClient> client, std::shared_ptr<PipeReplyFaults> faults)
        : client_(std::move(client)), faults_(std::move(faults)) {}
    agent::LocalAgentCapabilities capabilities() override { return client_->capabilities(); }
    agent::LocalAgentResult stageProfile(agent::StageProfileRequest request) override
    { return client_->stageProfile(std::move(request)); }
    agent::LocalAgentSessionResult sessionStatus() override { return client_->sessionStatus(); }
    agent::LocalAgentSessionResult disconnectSession(std::string key) override { return client_->disconnectSession(std::move(key)); }
    agent::LocalAgentSessionResult releaseProtection(std::string key) override { return client_->releaseProtection(std::move(key)); }
    agent::ProtectionSnapshot protectionStatus() override { return client_->protectionStatus(); }
    agent::ProtectionSnapshot protectionStatusForOwnerRelease() override { return client_->protectionStatusForOwnerRelease(); }
    bool ownerReleaseStatusCapabilityRefused() const noexcept override { return client_->ownerReleaseStatusCapabilityRefused(); }
    agent::ProtectionSnapshot protectionStatusForReconnect(agent::protection::Generation epoch) override
    {
        if (faults_->loseReconnectStatus) { ++faults_->droppedReconnectStatusReplies; return {}; }
        return client_->protectionStatusForReconnect(epoch);
    }
    agent::ProtectionSnapshot mutateProtection(agent::ProtectionOperation operation,
        agent::ProtectionMutation mutation, std::string key) override
    {
        if (operation == agent::ProtectionOperation::DisconnectProtected) faults_->requests.emplace_back(mutation.expected, key);
        const auto result = client_->mutateProtection(operation, mutation, std::move(key));
        if (operation == agent::ProtectionOperation::DisconnectProtected) {
            faults_->disconnectEpochs.push_back(result.reconnectEpoch);
            if (faults_->afterAnyDisconnectMutation) {
                auto callback = std::move(faults_->afterAnyDisconnectMutation);
                callback();
            }
            if (result.available && result.reconnectEpoch && faults_->afterDisconnectMutation) {
                auto callback = std::move(faults_->afterDisconnectMutation);
                callback();
            }
        }
        if (operation == agent::ProtectionOperation::DisconnectProtected && faults_->lostDisconnectReplies > 0U) {
            --faults_->lostDisconnectReplies;
            ++faults_->droppedDisconnectReplies;
            return {};
        }
        return result;
    }
    bool protectionMutationCapabilityRefused() const noexcept override { return client_->protectionMutationCapabilityRefused(); }
private:
    std::unique_ptr<agent::WindowsNamedPipeAgentClient> client_;
    std::shared_ptr<PipeReplyFaults> faults_;
};

struct PipeReconnectFixture {
    reconnect_pipe_test::Service service;
    std::shared_ptr<State> state{std::make_shared<State>()};
    app::ApplicationController controller;
    explicit PipeReconnectFixture(agent::protection::ProtectionMode mode,
        std::shared_ptr<PipeReplyFaults> faults = {})
        : service(mode)
        , controller([value = state] { return std::make_unique<Runtime>(value); },
            [this](agent::LocalAgentVpnProfileBinding profile) {
                return std::make_unique<reconnect_pipe_test::Bridge>(std::move(profile), service);
            }, [value = state] {
                auto runtime = std::make_unique<app::FailoverPersistenceRuntime>();
                runtime->controllerLease = std::make_unique<Lease>();
                runtime->networkScopeProvider = std::make_unique<NetworkScope>(value);
                runtime->networkChangeMonitor = std::make_unique<NetworkMonitor>(value);
                runtime->stateStore = std::make_unique<Persistence>(value);
                runtime->sessionTimeSource = std::make_unique<SessionTime>();
                return runtime;
            })
    {
        state->operatorCandidates = {{ServerA.toStdString(), "entry-a", "trojan", 0, "domain-a"},
            {ServerB.toStdString(), "entry-b", "vmess", 1, "domain-b"}};
        state->protectionStatusSource = [this] { return service.client()->protectionStatus(); };
        state->protectionMutationSource = [this](auto operation, auto mutation, auto key) {
            return service.client()->mutateProtection(operation, mutation, std::move(key));
        };
        controller.setForeignVpnSourceForTesting([] { return QString{}; });
        controller.setSessionControlClientFactory([this, faults]() -> std::unique_ptr<agent::ILocalAgentClient> {
            if (faults) return std::make_unique<FaultingPipeClient>(service.client(), faults);
            return service.client();
        });
        controller.startClientLifecycle();
    }
    ~PipeReconnectFixture() { service.control->unblock(); controller.shutdownForTesting(); }
    bool refreshGuiProtection()
    {
        auto* lifecycle = controller.findChild<app::ClientLifecycleController*>();
        auto* protection = qobject_cast<app::ProtectionController*>(controller.protectionController());
        const auto status = service.client()->protectionStatus();
        return lifecycle && protection && status.available && status.error == agent::protection::ProtectionError::None &&
            protection->applyStatus(status, lifecycle->subscriptionGeneration(), 100U);
    }
    QString diagnosticState() const
    {
        const auto snapshot = service.control->coordinator.snapshot();
        return QStringLiteral("state=%1 failure=%2 home=%3 connects=%4 coordinatorError=%5 phase=%6 global=%7 requested=%8")
            .arg(controller.connectionState(), controller.connectionFailure(), controller.homeActionError())
            .arg(service.control->connects.load()).arg(static_cast<unsigned>(snapshot.error))
            .arg(static_cast<unsigned>(snapshot.record.phase)).arg(service.control->native.global.load())
            .arg(service.control->native.requested.load());
    }
};
#endif

bool applyProtectionMode(app::ApplicationController& controller,
    const agent::protection::ProtectionMode mode)
{
    auto* lifecycle = controller.findChild<app::ClientLifecycleController*>();
    auto* protection = qobject_cast<app::ProtectionController*>(controller.protectionController());
    if (!lifecycle || !protection) return false;
    agent::ProtectionSnapshot snapshot{.available = true, .mode = mode,
        .phase = agent::protection::ProtectionPhase::OnlineProtected,
        .capabilities = {.status = true, .mode = true, .guardedEngineAvailable = true},
        .observed = mode == agent::protection::ProtectionMode::NoBlocking
            ? agent::ProtectionObservation::Open : agent::ProtectionObservation::Protected,
        .error = agent::protection::ProtectionError::None};
    snapshot.generation.machineSessionId.fill(7U);
    snapshot.generation.value = 7U;
    return protection->applyStatus(snapshot, lifecycle->subscriptionGeneration(), 100U) &&
        protection->available() && !protection->busy();
}

agent::protection::ProtectionMode protectionMode(const QString& mode)
{
    using Mode = agent::protection::ProtectionMode;
    return mode == QStringLiteral("strict") ? Mode::Strict
        : mode == QStringLiteral("normal") ? Mode::Normal : Mode::NoBlocking;
}

void protectionModeRows()
{
    QTest::addColumn<QString>("mode");
    QTest::newRow("no_blocking") << QStringLiteral("no_blocking");
    QTest::newRow("normal") << QStringLiteral("normal");
    QTest::newRow("strict") << QStringLiteral("strict");
}

void reconnectPathRows(const bool includeFailure)
{
    QTest::addColumn<QString>("mode");
    QTest::addColumn<QString>("path");
    if (includeFailure) QTest::addColumn<bool>("failConnect");
    for (const auto* mode : {"no_blocking", "normal", "strict"}) {
        for (const auto* path : {"entry", "protocol", "exit", "split"}) {
            const auto row = QByteArray(mode) + '_' + path;
            if (includeFailure) {
                QTest::newRow((row + "_success").constData())
                    << QString::fromLatin1(mode) << QString::fromLatin1(path) << false;
                QTest::newRow((row + "_failure").constData())
                    << QString::fromLatin1(mode) << QString::fromLatin1(path) << true;
            } else {
                QTest::newRow(row.constData()) << QString::fromLatin1(mode) << QString::fromLatin1(path);
            }
        }
    }
}

void applyReconnect(app::ApplicationController& controller, const QString& path)
{
    if (path == QStringLiteral("entry")) (void)controller.reconnectWithEntryPool({QStringLiteral("entry-b")});
    else if (path == QStringLiteral("protocol")) (void)controller.reconnectWithProtocol(QStringLiteral("vmess"));
    else if (path == QStringLiteral("exit")) controller.selectExit(QStringLiteral("fr"));
    else {
        controller.splitTunnelPolicyUpdated();
        controller.applySplitTunnelPolicyUpdate();
    }
}

// Stands for any owner of settings: the drafts, the preferences or the rules.
class ResetData final : public QObject {
    Q_OBJECT
    Q_PROPERTY(bool applyPending MEMBER applyPending)
    Q_PROPERTY(QString error MEMBER error)
public:
    bool draftsWritable{true};
    bool writable{true};
    bool applyPending{false};
    QString error;
    int clears{0};
    int resets{0};
    Q_INVOKABLE bool clearDrafts() { ++clears; return draftsWritable; }
    Q_INVOKABLE bool reset() { ++resets; return writable; }
};
} // namespace

namespace {
using namespace devour;
using namespace std::chrono_literals;
const QString OwnTestServerA = QStringLiteral("3bd8f7a4-2a3d-4411-8cbe-1e1cf67b0080");
const QString OwnTestServerB = QStringLiteral("1d232c68-440b-44fe-93b8-21fb30ebd3ce");
constexpr auto OwnTestOperatorProfile = "d727ca99-6247-4e5a-9559-fffe23733e6a";
constexpr auto OwnTestOperatorDevice = "a7f6254a-75d7-4754-929e-5ecffca611ac";
constexpr auto OwnDeviceA = "22222222-2222-4222-8222-222222222222";
constexpr auto OwnDeviceB = "55555555-5555-4555-8555-555555555555";
constexpr auto OwnDeviceC = "88888888-8888-4888-8888-888888888888";
constexpr auto OwnNetwork = "44444444-4444-4444-8444-444444444444";
using Json = nlohmann::json;

struct WireGuardStage {
    std::uint64_t revision{0U};
    std::vector<std::string> members;
    std::vector<std::string> exactRoutes;
    std::optional<std::uint64_t> expiresAt;
    bool protectedAtStage{false};
    bool lanPolicy{false};
};

struct OwnTestState {
    std::mutex mutex;
    std::condition_variable changed;
    std::optional<agent::AgentEncryptionIdentityMaterial> identity;
    std::atomic<int> bootstraps{0};
    std::atomic<int> exitSelections{0};
    std::atomic<int> localStages{0};
    std::atomic<int> signedStages{0};
    std::atomic<bool> stageEntered{false};
    std::atomic<bool> survivingSession{false};
    bool holdStage{false};
    bool releaseStage{false};
    bool failStage{false};
    std::vector<std::string> attempted;
    std::vector<std::string> stagedIds;
    std::vector<failover::FailoverStateContext> persistenceContexts;
    std::vector<WireGuardStage> wireGuardStages;
    std::optional<agent::LocalAgentSessionSelection> tunnelSelection;
    std::string sourceIpv4;
    std::atomic<int> protectionDisables{0}, protectionReleases{0}, disconnects{0};
    std::atomic<int> operatorLanRequests{0};
    std::atomic<int> operatorLanRequestsDuringOwn{0};
    std::atomic<bool> ownSourceActive{false};
    std::atomic<bool> protectedNow{false}, networkChanged{false};
    std::atomic<bool> failBinding{false};
    std::atomic<bool> networkMonitorHealthy{true};
    std::atomic<std::uint64_t> expiredRevision{0U};
    std::atomic<char> scopeCharacter{'a'};
    std::function<void()> networkCallback;
};

class OwnTestRuntime final : public app::IClientLifecycleRuntime {
public:
    explicit OwnTestRuntime(std::shared_ptr<OwnTestState> state) : state_(std::move(state)) {}
    app::ClientLifecycleSnapshot bootstrap() override
    {
        const auto revision = ++state_->bootstraps;
        if (state_->survivingSession) return {.state = client::EnrollmentState::EnrolledOffline,
            .activationError = client::ProfileActivationError::AgentRejected,
            .agentError = agent::LocalAgentError::Rejected};
        return {.state = client::EnrollmentState::EnrolledOffline,
            .connectionProfile = agent::LocalAgentVpnProfileBinding{OwnTestOperatorProfile, OwnTestOperatorDevice,
                static_cast<std::uint64_t>(revision)},
            .connectionCandidates = {{"operator-key", "operator-entry", "trojan", 0, "operator-domain"}},
            .connectionPolicy = failover::FailoverPolicy{}, .connectionExitRegion = "de",
            .connectionEntryLabels = {{"operator-entry", {"Subscription entry", "Synthetic city"}}},
            .profileReady = true};
    }
    bool exitsRefreshEnabled() const noexcept override { return true; }
    std::optional<client::DeviceExits> refreshExits() override
    {
        return client::DeviceExits{.available = true, .current = "de",
            .options = {{.code = "de", .region = "de", .label = "Germany"},
                {.code = "fr", .region = "fr", .label = "France"}}};
    }
    client::ClientApiResult<client::DeviceExits> selectExit(const std::string&) override
    { ++state_->exitSelections; return {.value = refreshExits()}; }
    client::ClientApiResult<client::LocalNetworks> executeLocalNetworks(const client::LocalNetworkCommand&) override
    {
        ++state_->operatorLanRequests;
        if (state_->ownSourceActive) ++state_->operatorLanRequestsDuringOwn;
        return {.value = client::LocalNetworks{}};
    }
private:
    std::shared_ptr<OwnTestState> state_;
};

class OwnTestLocalClient final : public agent::ILocalAgentClient {
public:
    explicit OwnTestLocalClient(std::shared_ptr<OwnTestState> state) : state_(std::move(state)) {}
    agent::LocalAgentCapabilities capabilities() override
    {
        return {.available = true, .protocolVersion = agent::LocalAgentProtocolVersion,
            .maximumRequestBytes = agent::MaximumAgentRequestBytes,
            .supportedProtocols = {"trojan", "wg_adaptive"}, .sessionCommandsAvailable = true};
    }
    agent::AgentEncryptionIdentityResult encryptionIdentity() override
    { return state_->identity ? agent::AgentEncryptionIdentityResult{.identity = state_->identity->identity}
        : agent::AgentEncryptionIdentityResult{.error = agent::LocalAgentError::Unavailable}; }
    agent::LocalAgentResult stageProfile(agent::StageProfileRequest) override
    { ++state_->signedStages; return {.error = agent::LocalAgentError::Rejected}; }
    agent::LocalAgentSessionResult sessionStatus() override
    {
        if (!state_->survivingSession) return {};
        return {.state = agent::LocalAgentConnectionState::Connected,
            .selection = agent::LocalAgentSessionSelection{OwnTestServerA.toStdString(),
                "06a18d46-345e-4513-8e8d-868460e9185c", 100U, "surviving-local-key"}};
    }
    agent::LocalAgentSessionResult disconnectSession(std::string) override
    { state_->survivingSession = false; return {}; }
    agent::LocalAgentSessionResult releaseProtection(std::string) override
    { ++state_->protectionReleases; return {}; }
    agent::LocalAgentTunnelRouteResult tunnelRoute() override
    {
        const std::lock_guard lock(state_->mutex);
        if (!state_->tunnelSelection) return {.error = agent::LocalAgentError::Rejected};
        return {.route = agent::LocalAgentTunnelRoute{*state_->tunnelSelection, 123U, {state_->sourceIpv4}, {}}};
    }
    agent::LocalAgentResult stageLocalKeys(agent::StageProfileRequest request) override
    {
        std::unique_lock lock(state_->mutex);
        ++state_->localStages;
        state_->stageEntered = true;
        state_->stagedIds.clear();
        for (const auto& candidate : request.candidates) state_->stagedIds.push_back(candidate.id);
        if (request.candidates.size() == 1U && request.candidates.front().protocol == "wg_adaptive") {
            const auto& candidate = request.candidates.front();
            auto opened = agent::openCredentialEnvelope(*state_->identity,
                agent::credentialEnvelopeContext(request, candidate), candidate.encryptedConfiguration);
            if (!opened.opened()) return {.error = agent::LocalAgentError::Rejected};
            auto parsed = agent::parseWireGuardConfiguration(*opened.plaintext);
            if (!parsed.parsed() || !parsed.configuration->ownLocalNetwork)
                return {.error = agent::LocalAgentError::Rejected};
            WireGuardStage observation{.revision = request.manifestVersion,
                .expiresAt = parsed.configuration->ownLocalNetwork->rosterExpiresAtUnixSeconds,
                .protectedAtStage = state_->protectedNow.load(),
                .lanPolicy = agent::wireGuardAllowedNetworksExcludeLan(parsed.configuration->peer.allowedNetworks,
                    parsed.configuration->interfaceConfiguration.dnsServers,
                    parsed.configuration->localNetworkMemberAddresses)};
            for (const auto& address : parsed.configuration->localNetworkMemberAddresses)
                observation.members.push_back(client::selfHostedIpv4Text(address));
            for (const auto& route : parsed.configuration->peer.allowedNetworks)
                if (route.prefixLength == 32U) observation.exactRoutes.push_back(client::selfHostedIpv4Text(route.address));
            std::ranges::sort(observation.members);
            std::ranges::sort(observation.exactRoutes);
            state_->wireGuardStages.push_back(std::move(observation));
        }
        state_->changed.wait_for(lock, 3s, [&] { return !state_->holdStage || state_->releaseStage; });
        return {.error = state_->failStage ? agent::LocalAgentError::Rejected : agent::LocalAgentError::None};
    }
private:
    std::shared_ptr<OwnTestState> state_;
};

class OwnTestVpnAgent final : public failover::IVpnAgent {
public:
    explicit OwnTestVpnAgent(std::shared_ptr<OwnTestState> state,
        agent::LocalAgentVpnProfileBinding binding = {}) : state_(std::move(state)), binding_(std::move(binding)) {}
    void enableKillSwitch() override { protected_ = true; state_->protectedNow = true; }
    void disableKillSwitch() override
    { protected_ = false; state_->protectedNow = false; ++state_->protectionDisables; }
    bool isKillSwitchEnabled() const override { return protected_; }
    failover::AgentConnectResult connect(const failover::Candidate& candidate) override
    {
        const std::lock_guard lock(state_->mutex);
        state_->attempted.push_back(candidate.id);
        if (binding_.manifestVersion != 0U && binding_.manifestVersion == state_->expiredRevision.load())
            return failover::AgentConnectResult::failure("profile_expired");
        if (!state_->sourceIpv4.empty()) state_->tunnelSelection = agent::LocalAgentSessionSelection{
            binding_.profileId, binding_.deviceId, binding_.manifestVersion, candidate.id};
        return failover::AgentConnectResult::success();
    }
    void disconnect() override
    { const std::lock_guard lock(state_->mutex); ++state_->disconnects; state_->tunnelSelection.reset(); }
    failover::HealthSnapshot health() override { return failover::HealthSnapshot::online(); }
private:
    std::shared_ptr<OwnTestState> state_;
    agent::LocalAgentVpnProfileBinding binding_;
    bool protected_{false};
};
class OwnTestLease final : public failover::IFailoverControllerLease {
public:
    failover::FailoverControllerLeaseStatus tryAcquire() noexcept override { return status(); }
    failover::FailoverControllerLeaseStatus status() const noexcept override
    { return failover::FailoverControllerLeaseStatus::Acquired; }
};
class OwnTestNetworkScope final : public failover::INetworkScopeProvider {
public:
    explicit OwnTestNetworkScope(std::shared_ptr<OwnTestState> state = {}) : state_(std::move(state)) {}
    failover::NetworkScopeResult currentScope() override
    { return {.status = failover::NetworkScopeStatus::Available, .scopeId = std::string(64U, state_ ? state_->scopeCharacter.load() : 'a')}; }
private:
    std::shared_ptr<OwnTestState> state_;
};
class OwnTestNetworkMonitor final : public failover::INetworkChangeMonitor {
public:
    explicit OwnTestNetworkMonitor(std::shared_ptr<OwnTestState> state = {}) : state_(std::move(state)) {}
    bool healthy() const noexcept override { return !state_ || state_->networkMonitorHealthy; }
    void setEventCallback(std::function<void()> callback) override
    { if (state_) state_->networkCallback = std::move(callback); }
    failover::NetworkChangeEvents consumeEvents() noexcept override
    { return {.networkChanged = state_ && state_->networkChanged.exchange(false)}; }
private:
    std::shared_ptr<OwnTestState> state_;
};
class OwnTestPersistence final : public failover::IFailoverStateStore {
public:
    explicit OwnTestPersistence(std::shared_ptr<OwnTestState> state) : state_(std::move(state)) {}
    failover::FailoverStateLoadResult load(const failover::FailoverStateContext& context) override
    {
        const std::lock_guard lock(state_->mutex);
        state_->persistenceContexts.push_back(context);
        return {.status = failover::FailoverStateLoadStatus::NotFound};
    }
    failover::FailoverStateSaveResult save(const failover::FailoverStateContext&,
        const std::uint64_t revision, const failover::PersistedFailoverState&) override
    { return {.status = failover::FailoverStateSaveStatus::Saved, .revision = revision + 1U}; }
private:
    std::shared_ptr<OwnTestState> state_;
};
class OwnTestSessionTime final : public failover::IFailoverSessionTimeSource {
public:
    std::optional<failover::FailoverSessionTimePoint> sample() const noexcept override
    { return failover::FailoverSessionTimePoint{std::string(64U, 'a'), 1000000U}; }
};

// The synthetic entry shares only its public roster between two independent
// app instances. All agent, persistence, route and HTTP boundaries remain fake.
struct OwnEntry {
    std::mutex mutex;
    std::set<std::string> joined;
    bool exists{false};
    bool extraMember{false};
    std::atomic<bool> holdReply{false}, replyEntered{false}, wrongInvite{false};
    std::atomic<int> requests{0};
    std::atomic<int> enrollments{0};
    std::atomic<std::int64_t> now{QDateTime::currentSecsSinceEpoch()};

    static std::string device(const std::string& source)
    { return source == "10.90.0.2" ? OwnDeviceA : OwnDeviceB; }
    static Json metadata()
    {
        return {{"schema", 1}, {"deployment_id", OwnTestServerA.toStdString()}, {"entry_code", "own"},
            {"control_ipv4", "10.90.0.1"}, {"control_port", 8462},
            {"server_public_key", QByteArray(32, '\7').toBase64().toStdString()}};
    }
    static std::string invitation(const bool wrong = false)
    {
        client::LocalNetworkInvite invite{wrong ? OwnTestServerB.toStdString() : OwnTestServerA.toStdString(),
            "own", OwnNetwork, profile::SecretBytes(std::vector<std::uint8_t>(32U, 8U))};
        return *client::renderLocalNetworkInviteKey(invite);
    }
    client::OwnLocalNetworkHttpReply reply(const client::OwnLocalNetworkBinding& binding,
        const client::OwnLocalNetworkHttpRequest& request, std::stop_token stop)
    {
        ++requests;
        auto response = metadata();
        const auto deviceId = device(binding.metadata.sourceIpv4);
        if (request.path == "/v1/self-hosted/challenge") {
            response["challenge_id"] = "66666666-6666-4666-8666-666666666666";
            response["nonce"] = std::string(43U, 'a'); response["expires_at"] = now.load() + 60;
        } else if (request.path == "/v1/self-hosted/enroll") {
            ++enrollments;
            response["device_id"] = deviceId; response["access_token"] = std::string(48U, 's');
            response["access_expires_at"] = now.load() + 300; response["credential_generation"] = 1;
        } else {
            const std::lock_guard lock(mutex);
            const auto body = request.body.empty() ? Json::object() : Json::parse(request.body);
            if (request.method == "POST" && request.path == "/v1/local-networks") {
                exists = true; joined.insert(OwnDeviceA);
            } else if (request.path.ends_with("/join")) joined.insert(deviceId);
            else if (request.path.ends_with("/leave")) joined.erase(deviceId);
            else if (request.path.ends_with("/kick")) joined.erase(body.at("device_id").get<std::string>());
            else if (request.path.ends_with("/close")) { exists = false; joined.clear(); }
            response["device_id"] = deviceId; response["roster_expires_at"] = now.load() + 60;
            response["networks"] = Json::array();
            if (exists && joined.contains(deviceId)) {
                auto members = Json::array();
                const auto add = [&members](const char* id, const char* name, const char* address) {
                    members.push_back({{"device_id", id}, {"name", name}, {"online", true},
                        {"available_on_entry", true}, {"tunnel_addresses", {address}}});
                };
                add(OwnDeviceA, "Desktop", "10.90.0.2");
                if (joined.contains(OwnDeviceB)) add(OwnDeviceB, "Laptop", "10.90.0.3");
                if (extraMember) add(OwnDeviceC, "Other desktop", "10.90.0.4");
                response["networks"].push_back({{"id", OwnNetwork}, {"name", "Synthetic LAN"},
                    {"entry_code", "own"}, {"owner_device_id", OwnDeviceA}, {"members", std::move(members)}});
                if ((request.path == "/v1/local-networks" && request.method == "POST") ||
                    request.path.ends_with("/rotate-invite")) response["invite"] = invitation(wrongInvite.load());
            }
        }
        // Return a captured reply even after cancellation so the worker's
        // completion fence must discard the previous source's roster.
        replyEntered = true;
        while (holdReply && !stop.stop_requested()) std::this_thread::yield();
        return {200U, response.dump()};
    }
};

struct OwnMemory {
    std::vector<std::uint8_t> catalog;
    std::vector<std::uint8_t> signingPrivate;
    client::DevicePublicKey signingPublic{};
    std::string deviceId;
    bool failWrites{false};
};

app::KeyPoolControllerOptions ownOptions(const std::shared_ptr<OwnTestState>& state,
    const std::shared_ptr<OwnMemory>& memory, const std::shared_ptr<OwnEntry>& entry)
{
    client::OwnLocalNetworkOptions own;
    own.agentFactory = [state] { return std::make_unique<OwnTestLocalClient>(state); };
    own.load = [memory](const auto&) -> client::OwnLocalNetworkIdentityLoad {
        if (memory->signingPrivate.empty()) return {.missing = true};
        return {.identity = client::OwnLocalNetworkIdentity{memory->signingPublic,
            profile::SecretBytes(memory->signingPrivate), memory->deviceId}};
    };
    own.save = [memory](const auto&, const auto& identity) {
        memory->signingPrivate.assign(identity.privateKey.bytes().begin(), identity.privateKey.bytes().end());
        memory->signingPublic = identity.publicKey; memory->deviceId = identity.deviceId; return true;
    };
    own.routeProof = [](const auto& binding, const auto& route) {
        return route.interfaceId == 123U && route.selection == binding.selection &&
            route.sourceAddresses == std::vector<std::string>{binding.metadata.sourceIpv4};
    };
    own.send = [entry](const auto& binding, const auto&, const auto& request, auto stop) {
        return entry->reply(binding, request, stop);
    };
    own.now = [entry] { return entry->now.load(); };
    return {.load = [memory]() -> app::KeyPoolStorageLoad {
        if (memory->catalog.empty()) return {.missing = true};
        auto decoded = client::SelfHostedKeyCatalogCodec::decode(profile::SecretBytes(memory->catalog));
        return {.catalog = std::move(decoded.catalog)};
    }, .mutate = [memory](const app::KeyPoolMutation& operation) -> app::KeyPoolStorageLoad {
        client::SelfHostedKeyCatalog catalog;
        if (!memory->catalog.empty()) {
            auto decoded=client::SelfHostedKeyCatalogCodec::decode(profile::SecretBytes(memory->catalog));
            if (!decoded.catalog) return {};
            catalog=std::move(*decoded.catalog);
        }
        const auto revision=catalog.revision();
        if (!operation(catalog) || catalog.revision()<revision) return {.rejected=true};
        if (memory->failWrites) return {};
        auto encoded=client::SelfHostedKeyCatalogCodec::encode(catalog);
        if (!encoded.encoded()) return {};
        memory->catalog.assign(encoded.bytes.bytes().begin(),encoded.bytes.bytes().end());
        return {.catalog=std::move(catalog)};
    }, .clientFactory = [state] { return std::make_unique<OwnTestLocalClient>(state); },
        .ownLocalNetworkOptions = std::move(own)};
}

struct OwnFixture {
    std::shared_ptr<OwnTestState> state{std::make_shared<OwnTestState>()};
    std::shared_ptr<OwnMemory> memory{std::make_shared<OwnMemory>()};
    std::shared_ptr<OwnEntry> entry;
    app::KeyPoolController pool;
    app::ApplicationController controller;
    app::LocalNetworkController* lan;
    QString key;
    int operatorLanBeforeOwn{0};

    explicit OwnFixture(std::shared_ptr<OwnEntry> sharedEntry, const bool second = false, const bool lanMode = false)
        : entry(std::move(sharedEntry)), pool(ownOptions(state, memory, entry)),
          controller([value = state] { return std::make_unique<OwnTestRuntime>(value); },
              [value = state](agent::LocalAgentVpnProfileBinding binding) -> std::unique_ptr<failover::IVpnAgent> {
                  if (value->failBinding) return {};
                  return std::make_unique<OwnTestVpnAgent>(value, std::move(binding));
              }, [value = state] {
                  auto runtime = std::make_unique<app::FailoverPersistenceRuntime>();
                  runtime->controllerLease = std::make_unique<OwnTestLease>();
                  runtime->networkScopeProvider = std::make_unique<OwnTestNetworkScope>(value);
                  runtime->networkChangeMonitor = std::make_unique<OwnTestNetworkMonitor>(value);
                  runtime->stateStore = std::make_unique<OwnTestPersistence>(value);
                  runtime->sessionTimeSource = std::make_unique<OwnTestSessionTime>(); return runtime;
              }), lan(nullptr)
    {
        state->sourceIpv4 = second ? "10.90.0.3" : "10.90.0.2";
        auto identity = agent::generateAgentEncryptionIdentity(); state->identity = std::move(identity.material);
        controller.setForeignVpnSourceForTesting([] { return QString{}; });
        controller.configureClientMetadata(); controller.setKeyPool(&pool);
        QObject::connect(&controller, &app::ApplicationController::connectionChanged, &controller, [this] {
            state->ownSourceActive = controller.poolSourceActive() || controller.poolConnectionPending();
        });
        lan = qobject_cast<app::LocalNetworkController*>(controller.localNetworkController());
        controller.startClientLifecycle();
        const auto publicKey = QString::fromLatin1(QByteArray(32, '\7').toBase64());
        QString allowed = QStringLiteral("0.0.0.0/0, ::/0");
        if (lanMode) {
            QStringList routes;
            for (const auto& route : agent::wireGuardLanAllowedNetworks()) {
                std::string address;
                if (route.address.family == agent::WireGuardAddressFamily::Ipv4) address = client::selfHostedIpv4Text(route.address);
                else {
                    std::ostringstream text; text << std::hex;
                    for (std::size_t index = 0U; index < 16U; index += 2U) {
                        if (index) text << ':';
                        text << ((static_cast<unsigned>(route.address.bytes[index]) << 8U) | route.address.bytes[index + 1U]);
                    }
                    address = text.str();
                }
                routes.push_back(QString::fromStdString(address) + QStringLiteral("/") + QString::number(route.prefixLength));
            }
            allowed = routes.join(QStringLiteral(", "));
        }
        const auto configuration = QStringLiteral("[Interface]\nPrivateKey=%1\nAddress=%2/32\nDNS=1.1.1.1\n"
            "[Peer]\nPublicKey=%3\nEndpoint=192.0.2.20:51820\nAllowedIPs=%4\n").arg(
            QString::fromLatin1(QByteArray(32, second ? '\11' : '\10').toBase64()),
            QString::fromStdString(state->sourceIpv4), publicKey, allowed);
        const auto metadata = QStringLiteral("{\"version\":1,\"deploymentId\":\"%1\",\"entryCode\":\"own\","
            "\"controlIpv4\":\"10.90.0.1\",\"controlPort\":8462,\"serverPublicKey\":\"%2\","
            "\"endpointIpv4\":\"192.0.2.20\",\"endpointPort\":51820}").arg(OwnTestServerA, publicKey);
        if (pool.importWireGuardKey(configuration, metadata, OwnTestServerA, second ? QStringLiteral("Laptop") : QStringLiteral("Desktop")))
            key = pool.keys().front().toMap().value(QStringLiteral("keyId")).toString();
    }
    ~OwnFixture()
    {
        entry->holdReply = false;
        { const std::lock_guard lock(state->mutex); state->releaseStage = true; }
        state->changed.notify_all(); controller.shutdownForTesting();
    }
    std::vector<WireGuardStage> stages() const
    { const std::lock_guard lock(state->mutex); return state->wireGuardStages; }
    std::size_t attempts() const
    { const std::lock_guard lock(state->mutex); return state->attempted.size(); }
    void networkChange()
    {
        state->scopeCharacter = state->scopeCharacter == 'a' ? 'b' : 'a';
        state->networkChanged = true; if (state->networkCallback) state->networkCallback();
    }
    bool connectOwn()
    {
        // Bootstrap schedules an allowed operator roster read. Wait for its
        // worker to become idle before asking the source barrier to switch.
        if (!controller.canStart() || controller.clientLifecycleBusy() || !lan || lan->busy() || pool.busy()) return false;
        const auto before = state->operatorLanRequests.load();
        if (!controller.connectPoolKey(key)) return false;
        operatorLanBeforeOwn = before; return true;
    }
};
} // namespace

class KeyPoolApplicationControllerTests final : public QObject {
    Q_OBJECT
    int settingsRow_{0};
private slots:
    void init()
    {
        const auto root=QCoreApplication::instance()->property("testSettingsRoot").toString();
        QVERIFY(!root.isEmpty());
        const auto row=root+QStringLiteral("/row-")+QString::number(++settingsRow_);
        QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,row+QStringLiteral("/user"));
        QSettings::setPath(QSettings::IniFormat,QSettings::SystemScope,row+QStringLiteral("/system"));
    }
    void ownDevicesCreateJoinAndWithdrawExactRoutes_data()
    {
        QTest::addColumn<bool>("lanMode");
        QTest::newRow("full-tunnel") << false;
        QTest::newRow("LAN-private-complement") << true;
    }
    void ownDevicesCreateJoinAndWithdrawExactRoutes()
    {
        QFETCH(bool, lanMode);
        const auto entry = std::make_shared<OwnEntry>();
        OwnFixture owner(entry, false, lanMode), member(entry, true, lanMode);
        QVERIFY(owner.lan); QVERIFY(member.lan); QVERIFY(!owner.key.isEmpty()); QVERIFY(!member.key.isEmpty());
        QTRY_VERIFY_WITH_TIMEOUT(owner.controller.canStart() && member.controller.canStart(), 3000);
        bool ownerAdmitted = false, memberAdmitted = false;
        QTRY_VERIFY_WITH_TIMEOUT(ownerAdmitted || (ownerAdmitted = owner.connectOwn()), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(memberAdmitted || (memberAdmitted = member.connectOwn()), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(owner.controller.online() && member.controller.online() &&
            owner.lan->enabled() && member.lan->enabled() && !owner.lan->busy() && !member.lan->busy(), 6000);
        QVERIFY(owner.lan->ownSource()); QCOMPARE(owner.lan->ownEntryCode(), QStringLiteral("own"));
        QVERIFY(owner.lan->sourceBinding() != member.lan->sourceBinding());
        const auto ownerDisables = owner.state->protectionDisables.load();
        const auto memberDisables = member.state->protectionDisables.load();
        QVERIFY(owner.lan->createNetwork(QStringLiteral("own"), QStringLiteral("Synthetic LAN")));
        QTRY_VERIFY_WITH_TIMEOUT(!owner.lan->busy() && !owner.lan->invite().isEmpty(), 3000);
        const auto invitation = owner.lan->invite();
        QVERIFY(member.lan->joinNetwork(invitation));
        QTRY_VERIFY_WITH_TIMEOUT(member.controller.online() && !member.lan->busy() &&
            member.lan->networks().size() == 1 && member.stages().back().members.size() == 2U, 6000);
        QVERIFY(owner.lan->refresh());
        QTRY_VERIFY_WITH_TIMEOUT(owner.controller.online() && !owner.lan->busy() &&
            owner.stages().back().members.size() == 2U, 6000);
        const auto ownerStage = owner.stages().back();
        QCOMPARE(ownerStage.members, (std::vector<std::string>{"10.90.0.1", "10.90.0.3"}));
        QCOMPARE(ownerStage.exactRoutes, ownerStage.members); QVERIFY(ownerStage.expiresAt.has_value());
        QCOMPARE(ownerStage.lanPolicy, lanMode); QVERIFY(ownerStage.protectedAtStage);
        QCOMPARE(member.stages().back().members, (std::vector<std::string>{"10.90.0.1", "10.90.0.2"}));
        QCOMPARE(member.stages().back().lanPolicy, lanMode);
        const auto rows = owner.lan->networks().front().toMap().value(QStringLiteral("members")).toList();
        QCOMPARE(rows.size(), 2); QCOMPARE(rows.back().toMap().value(QStringLiteral("name")).toString(), QStringLiteral("Laptop"));
        QCOMPARE(rows.back().toMap().value(QStringLiteral("addresses")).toStringList(), QStringList{QStringLiteral("10.90.0.3")});

        // An unchanged authenticated roster renews the encrypted lease at the
        // existing revision, without interrupting the live protected tunnel.
        const auto attemptsBeforeRenew = owner.attempts(); const auto stagesBeforeRenew = owner.stages().size();
        QVERIFY(owner.lan->refresh());
        QTRY_VERIFY_WITH_TIMEOUT(!owner.lan->busy() && owner.stages().size() > stagesBeforeRenew, 3000);
        QCOMPARE(owner.stages().back().revision, ownerStage.revision); QCOMPARE(owner.attempts(), attemptsBeforeRenew);
        QVERIFY(owner.controller.online()); QVERIFY(owner.stages().back().protectedAtStage);

        QVERIFY(member.lan->leaveNetwork(QString::fromLatin1(OwnNetwork)));
        QTRY_VERIFY_WITH_TIMEOUT(member.controller.online() && !member.lan->busy() &&
            member.lan->networks().isEmpty() && member.stages().back().members.size() == 1U, 6000);
        QCOMPARE(member.stages().back().members, std::vector<std::string>{"10.90.0.1"});
        QVERIFY(!member.stages().back().expiresAt);
        QVERIFY(owner.lan->closeNetwork(QString::fromLatin1(OwnNetwork)));
        QTRY_VERIFY_WITH_TIMEOUT(owner.controller.online() && !owner.lan->busy() &&
            owner.lan->networks().isEmpty() && owner.stages().back().members.size() == 1U, 6000);
        QCOMPARE(owner.stages().back().exactRoutes, std::vector<std::string>{"10.90.0.1"});
        QCOMPARE(owner.state->protectionDisables.load(), ownerDisables);
        QCOMPARE(member.state->protectionDisables.load(), memberDisables);
        QCOMPARE(owner.state->protectionReleases.load(), 0); QCOMPARE(member.state->protectionReleases.load(), 0);
        QCOMPARE(owner.state->operatorLanRequests.load(), owner.operatorLanBeforeOwn);
        QCOMPARE(member.state->operatorLanRequests.load(), member.operatorLanBeforeOwn);
        QCOMPARE(owner.state->operatorLanRequestsDuringOwn.load(), 0); QCOMPARE(member.state->operatorLanRequestsDuringOwn.load(), 0);
        QCOMPARE(owner.state->signedStages.load(), 0); QCOMPARE(member.state->signedStages.load(), 0);
        QVERIFY(owner.memory->signingPublic != member.memory->signingPublic);
        QVERIFY(owner.pool.metadataForKey(owner.key)->localNetwork->peerPublicKey !=
            member.pool.metadataForKey(member.key)->localNetwork->peerPublicKey);
    }

    void ownSubsetSaveFailureRestagesControlOnlyAutomatically()
    {
        const auto entry = std::make_shared<OwnEntry>();
        entry->exists = true; entry->joined = {OwnDeviceA, OwnDeviceB}; entry->extraMember = true;
        OwnFixture fixture(entry);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart(), 3000);
        bool admitted = false; QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = fixture.connectOwn()), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online() && !fixture.lan->busy() &&
            fixture.stages().back().members.size() == 3U, 6000);
        const auto catalogBeforeFailure = fixture.memory->catalog;
        const auto disables = fixture.state->protectionDisables.load();
        fixture.memory->failWrites = true;
        { const std::lock_guard lock(entry->mutex); entry->extraMember = false; }
        QVERIFY(fixture.lan->refresh());
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.offlineProtected() && fixture.lan->routesExpired(), 3000);
        QVERIFY(fixture.controller.connectionRequestedForTesting());
        QCOMPARE(fixture.memory->catalog, catalogBeforeFailure);
        const auto attempts = fixture.attempts(); const auto stages = fixture.stages().size();
        QTest::qWait(3300); fixture.networkChange(); QTest::qWait(200);
        QCOMPARE(fixture.attempts(), attempts); QCOMPARE(fixture.stages().size(), stages);
        QVERIFY(fixture.controller.offlineProtected()); QVERIFY(!fixture.controller.online());
        QCOMPARE(fixture.state->protectionDisables.load(), disables); QCOMPARE(fixture.state->protectionReleases.load(), 0);
        QTest::qWait(150);
        QCOMPARE(fixture.stages().size(), stages); // OwnTestPersistence is still unavailable.
        fixture.memory->failWrites = false;
        QTRY_VERIFY_WITH_TIMEOUT(fixture.stages().size() > stages, 6000);
        const auto retryStages = fixture.stages();
        QCOMPARE(retryStages[stages].members, std::vector<std::string>{"10.90.0.1"});
        QVERIFY(!retryStages[stages].expiresAt); QVERIFY(retryStages[stages].protectedAtStage);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online() && !fixture.lan->busy() &&
            fixture.stages().back().members.size() == 2U, 6000);
        QCOMPARE(fixture.stages().back().members, (std::vector<std::string>{"10.90.0.1", "10.90.0.3"}));
        QCOMPARE(fixture.state->protectionDisables.load(), disables); QCOMPARE(fixture.state->protectionReleases.load(), 0);
        QCOMPARE(fixture.state->operatorLanRequests.load(), fixture.operatorLanBeforeOwn);
        QCOMPARE(fixture.state->operatorLanRequestsDuringOwn.load(), 0);
    }

    void ownLeaseRenewalFailureRetriesRestageWithoutUsingRetiredBinding()
    {
        const auto entry = std::make_shared<OwnEntry>(); entry->exists = true; entry->joined = {OwnDeviceA, OwnDeviceB};
        OwnFixture fixture(entry); QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart(), 3000);
        bool admitted = false; QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = fixture.connectOwn()), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online() && !fixture.lan->busy() &&
            fixture.stages().back().members.size() == 2U, 6000);
        const auto disables = fixture.state->protectionDisables.load();
        { const std::lock_guard lock(fixture.state->mutex); fixture.state->failStage = true; }
        QVERIFY(fixture.lan->refresh());
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.offlineProtected() && fixture.lan->routesExpired(), 3000);
        const auto attempts = fixture.attempts();
        QTest::qWait(100); fixture.networkChange(); QTest::qWait(100);
        QCOMPARE(fixture.attempts(), attempts); QVERIFY(fixture.controller.offlineProtected());
        QVERIFY(fixture.controller.connectionRequestedForTesting());
        { const std::lock_guard lock(fixture.state->mutex); fixture.state->failStage = false; }
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online() && fixture.attempts() > attempts, 7000);
        QCOMPARE(fixture.state->protectionDisables.load(), disables); QCOMPARE(fixture.state->protectionReleases.load(), 0);
    }

    void ownRouteBindingFailureRestagesWithoutUsingRetiredProfile()
    {
        const auto entry=std::make_shared<OwnEntry>();
        entry->exists=true; entry->joined={OwnDeviceA,OwnDeviceB};
        OwnFixture fixture(entry);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart(),3000);
        bool admitted=false;
        QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted=fixture.connectOwn()),3000);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online() && !fixture.lan->busy() &&
            fixture.stages().back().members.size()==2U,6000);
        const auto previous=fixture.stages().back();
        const auto disables=fixture.state->protectionDisables.load();
        fixture.state->failBinding=true;
        { const std::lock_guard lock(entry->mutex);entry->extraMember=true; }
        QVERIFY(fixture.lan->refresh());
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.offlineProtected() && fixture.lan->routesExpired(),3000);
        QVERIFY(fixture.stages().back().revision>previous.revision);
        QCOMPARE(fixture.stages().back().members.size(),std::size_t(3U));
        QVERIFY(fixture.controller.connectionRequestedForTesting());
        const auto attempts=fixture.attempts();const auto stages=fixture.stages().size();
        QTest::qWait(100);fixture.networkChange();QTest::qWait(100);
        QCOMPARE(fixture.attempts(),attempts);QCOMPARE(fixture.stages().size(),stages);
        QVERIFY(fixture.controller.offlineProtected());
        QCOMPARE(fixture.state->protectionDisables.load(),disables);
        QCOMPARE(fixture.state->protectionReleases.load(),0);
        fixture.state->failBinding=false;
        QTRY_VERIFY_WITH_TIMEOUT(fixture.stages().size()>stages,6000);
        QCOMPARE(fixture.stages()[stages].members,std::vector<std::string>{"10.90.0.1"});
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online() && !fixture.lan->busy() &&
            fixture.stages().back().members.size()==3U,6000);
        QCOMPARE(fixture.state->protectionDisables.load(),disables);
        QCOMPARE(fixture.state->protectionReleases.load(),0);
        fixture.controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.canDisconnect() && !fixture.controller.stopping(),3000);
        QVERIFY(!fixture.controller.connectionRequestedForTesting());
    }

#if defined(_WIN32) || defined(WIN32)
    void initialOwnStageRecoversWhenNetworkMonitorBecomesHealthy()
    {
        const auto entry = std::make_shared<OwnEntry>();
        OwnFixture fixture(entry);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart(), 3000);
        fixture.state->networkMonitorHealthy = false;
        bool admitted = false;
        QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = fixture.connectOwn()), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.poolConnectionPending() && fixture.stages().size() == 1U, 3000);
        QVERIFY(fixture.controller.connectionRequestedForTesting());
        QCOMPARE(fixture.attempts(), std::size_t(0U));
        fixture.state->networkMonitorHealthy = true;
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online() && fixture.attempts() == 1U, 6000);
    }
#endif

    void ownLateRosterCannotChangeOperatorSource()
    {
        const auto entry = std::make_shared<OwnEntry>(); OwnFixture fixture(entry);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart(), 3000);
        bool admitted = false; QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = fixture.connectOwn()), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online() && fixture.lan->enabled() && !fixture.lan->busy(), 6000);
        { const std::lock_guard lock(entry->mutex); entry->exists = true; entry->joined = {OwnDeviceA, OwnDeviceB}; }
        entry->replyEntered = false; entry->holdReply = true;
        QVERIFY(fixture.lan->refresh()); QTRY_VERIFY_WITH_TIMEOUT(entry->replyEntered.load(), 3000);
        const auto stages = fixture.stages().size(); const auto catalog = fixture.memory->catalog;
        QCOMPARE(fixture.state->operatorLanRequests.load(), fixture.operatorLanBeforeOwn);
        fixture.controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.canDisconnect() && !fixture.controller.stopping(), 3000);
        QVERIFY(fixture.controller.useOperatorProfile()); entry->holdReply = false;
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.poolSourceActive() && fixture.controller.canStart(), 3000);
        QTest::qWait(150);
        QCOMPARE(fixture.stages().size(), stages); QCOMPARE(fixture.memory->catalog, catalog);
        QVERIFY(!fixture.lan->ownSource()); QVERIFY(fixture.lan->invite().isEmpty());
        QCOMPARE(fixture.state->operatorLanRequestsDuringOwn.load(), 0);
    }

    void ownReturnedInvitationMustMatchSelectedDeployment()
    {
        const auto entry = std::make_shared<OwnEntry>(); OwnFixture fixture(entry);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart(), 3000);
        bool admitted = false; QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = fixture.connectOwn()), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online() && fixture.lan->enabled() && !fixture.lan->busy(), 6000);
        entry->wrongInvite = true;
        const auto stages = fixture.stages().size();
        QVERIFY(fixture.lan->createNetwork(QStringLiteral("own"), QStringLiteral("Synthetic LAN")));
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.lan->busy(), 3000);
        QVERIFY(fixture.lan->invite().isEmpty()); QVERIFY(!fixture.lan->message().isEmpty());
        QCOMPARE(fixture.stages().size(), stages); QVERIFY(fixture.controller.online());
        entry->wrongInvite = false; QVERIFY(fixture.lan->refresh());
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.lan->busy() && fixture.lan->networks().size() == 1, 3000);
        QVERIFY(fixture.lan->rotateInvite(QString::fromLatin1(OwnNetwork)));
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.lan->busy() && !fixture.lan->invite().isEmpty(), 3000);
        auto parsed = client::parseLocalNetworkInvite(fixture.lan->invite().toStdString());
        QVERIFY(parsed.parsed()); QCOMPARE(parsed.invite->deploymentId, OwnTestServerA.toStdString());
        QCOMPARE(fixture.state->operatorLanRequests.load(), fixture.operatorLanBeforeOwn);
        QCOMPARE(fixture.state->operatorLanRequestsDuringOwn.load(), 0);
    }

    void ownConsumedProfileAutomaticallyBootstrapsControlBeforeFreshEnrollment()
    {
        const auto entry = std::make_shared<OwnEntry>(); entry->exists = true; entry->joined = {OwnDeviceA, OwnDeviceB};
        OwnFixture fixture(entry); QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart(), 3000);
        bool admitted = false; QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = fixture.connectOwn()), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online() && !fixture.lan->busy() &&
            fixture.stages().back().members.size() == 2U, 6000);
        const auto previous = fixture.stages().back(); const auto stages = fixture.stages().size();
        const auto enrollments = entry->enrollments.load();
        // The native dynamic lease permits one activation. An underlay rebind
        // must refuse that consumed revision and bootstrap fresh authority.
        fixture.state->expiredRevision = previous.revision; fixture.networkChange();
        QTRY_VERIFY_WITH_TIMEOUT(fixture.stages().size() > stages, 3000);
        const auto bootstrap = fixture.stages()[stages];
        QVERIFY(bootstrap.revision > previous.revision);
        QCOMPARE(bootstrap.members, std::vector<std::string>{"10.90.0.1"}); QVERIFY(!bootstrap.expiresAt);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online() && !fixture.lan->busy() &&
            fixture.stages().back().members.size() == 2U, 6000);
        QVERIFY(entry->enrollments.load() > enrollments);
        QCOMPARE(fixture.state->operatorLanRequests.load(), fixture.operatorLanBeforeOwn);
        QCOMPARE(fixture.state->operatorLanRequestsDuringOwn.load(), 0);
    }

    void ownStoppedProfileUserRetryBootstrapsControlBeforeFreshEnrollment_data()
    {
        QTest::addColumn<bool>("stopDuringStage");
        QTest::addColumn<bool>("stopDuringRouteWrite");
        QTest::newRow("fresh_enrollment") << false << false;
        QTest::newRow("stop_during_stage") << true << false;
        QTest::newRow("stop_during_route_write") << false << true;
    }

    void ownStoppedProfileUserRetryBootstrapsControlBeforeFreshEnrollment()
    {
        QFETCH(bool, stopDuringStage);
        QFETCH(bool, stopDuringRouteWrite);
        const auto entry = std::make_shared<OwnEntry>(); entry->exists = true; entry->joined = {OwnDeviceA, OwnDeviceB};
        OwnFixture fixture(entry); QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart(), 3000);
        bool admitted = false; QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = fixture.connectOwn()), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online() && !fixture.lan->busy() &&
            fixture.stages().back().members.size() == 2U, 6000);
        fixture.controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.canDisconnect() && !fixture.controller.stopping(), 3000);
        QVERIFY(!fixture.controller.connectionRequestedForTesting());
        const auto previous = fixture.stages().back(); const auto stages = fixture.stages().size();
        const auto enrollments = entry->enrollments.load();
        const auto attempts = fixture.attempts();
        if (stopDuringRouteWrite) {
            bool stopped = false;
            const auto observer = connect(&fixture.pool, &app::KeyPoolController::changed, &fixture.controller, [&] {
                if (!std::exchange(stopped, true)) fixture.controller.stop();
            });
            fixture.controller.retry();
            disconnect(observer);
            QVERIFY(stopped);
            QTest::qWait(300);
            QVERIFY(!fixture.controller.poolConnectionPending());
            QVERIFY(!fixture.controller.online());
            QVERIFY(!fixture.controller.connectionRequestedForTesting());
            QCOMPARE(fixture.stages().size(), stages);
            QCOMPARE(fixture.attempts(), attempts);
            return;
        }
        if (stopDuringStage) {
            const std::lock_guard lock(fixture.state->mutex);
            fixture.state->holdStage = true;
        }
        fixture.controller.retry();
        QTRY_VERIFY_WITH_TIMEOUT(fixture.stages().size() > stages, 3000);
        const auto bootstrap = fixture.stages()[stages];
        QVERIFY(bootstrap.revision > previous.revision);
        QCOMPARE(bootstrap.members, std::vector<std::string>{"10.90.0.1"}); QVERIFY(!bootstrap.expiresAt);
        if (stopDuringStage) {
            QVERIFY(fixture.controller.poolConnectionPending());
            QVERIFY(fixture.controller.connectionRequestedForTesting());
            QCOMPARE(fixture.attempts(), attempts);
            fixture.controller.stop();
            QVERIFY(!fixture.controller.connectionRequestedForTesting());
            {
                const std::lock_guard lock(fixture.state->mutex);
                fixture.state->releaseStage = true;
            }
            fixture.state->changed.notify_all();
            QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.poolConnectionPending() &&
                !fixture.controller.canDisconnect() && !fixture.controller.stopping(), 3000);
            QTest::qWait(1100);
            QVERIFY(!fixture.controller.online());
            QVERIFY(!fixture.controller.connectionRequestedForTesting());
            QCOMPARE(fixture.attempts(), attempts);
            QCOMPARE(entry->enrollments.load(), enrollments);
            return;
        }
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online() && !fixture.lan->busy() &&
            fixture.stages().back().members.size() == 2U, 6000);
        QVERIFY(entry->enrollments.load() > enrollments);
        QCOMPARE(fixture.state->operatorLanRequests.load(), fixture.operatorLanBeforeOwn);
        QCOMPARE(fixture.state->operatorLanRequestsDuringOwn.load(), 0);
    }

#if defined(_WIN32) || defined(WIN32)
    void nativeFixtureHandoffProofRequiresKnownCleanAbsence()
    {
        reconnect_pipe_test::Native native;
        QVERIFY(native.cleanHandoffNativeProof());
        native.nativeProofAvailable = false;
        QVERIFY(!native.cleanHandoffNativeProof());
        native.nativeProofAvailable = true;
        native.networkDebtsClean = false;
        QVERIFY(!native.cleanHandoffNativeProof());
        native.networkDebtsClean = true;
        native.global = true;
        QVERIFY(!native.cleanHandoffNativeProof());
        native.global = false;
        native.selective = true;
        QVERIFY(!native.cleanHandoffNativeProof());
        native.selective = false;
        native.connected = true;
        QVERIFY(!native.cleanHandoffNativeProof());
        native.connected = false;
        QVERIFY(native.cleanHandoffNativeProof());
    }

    void nativeFixtureExternalReceiptReadErrorIsNeverAbsence()
    {
        reconnect_pipe_test::FakeService service(agent::protection::ProtectionMode::Normal);
        auto& native = service.native;
        const auto record = service.coordinator.snapshot().record;
        native.reattachRootExists = true;
        // A protected, empty root has two independently absent leaves.
        QVERIFY(native.validateUserReattach(record));
        QVERIFY(!native.userReattachAuthorityUncertain());
        QVERIFY(!native.userReattachRetryIntent());
        for (std::size_t file = 0U; file < native.reattachIo.readErrors.size(); ++file) {
            const auto hits = native.reattachIo.perFileReadFaultHits[file].load();
            native.reattachIo.readErrors[file] = agent::WindowsUpdateAuthorizationFileIoError::Unavailable;
            QVERIFY2(!native.validateUserReattach(record), file == 0U ? "Record read error + Floor NotFound" : "Record NotFound + Floor read error");
            QVERIFY(native.userReattachAuthorityUncertain());
            QVERIFY(!native.userReattachRetryIntent());
            QCOMPARE(native.reattachIo.perFileReadFaultHits[file].load(), hits + 1U);
            native.reattachIo.readErrors[file] = agent::WindowsUpdateAuthorizationFileIoError::None;
            QVERIFY(native.validateUserReattach(record));
            QVERIFY(!native.userReattachAuthorityUncertain());
        }
    }

    void namedPipeNormalTerminalProofSurvivesModeChangeBeforeGuiReceipt_data()
    {
        QTest::addColumn<QString>("mode");
        QTest::addColumn<bool>("startBeforeProof");
        for (const auto* mode : {"strict", "no_blocking"})
            for (const bool startBeforeProof : {false, true})
                QTest::newRow((QByteArray(mode) + (startBeforeProof ? "_Start_before_proof" : "_proof_before_Start")).constData())
                    << QString::fromLatin1(mode) << startBeforeProof;
    }

    void namedPipeNormalTerminalProofSurvivesModeChangeBeforeGuiReceipt()
    {
        QFETCH(QString, mode);
        QFETCH(bool, startBeforeProof);
        auto faults = std::make_shared<PipeReplyFaults>();
        PipeReconnectFixture fixture(agent::protection::ProtectionMode::Normal, faults);
        auto& controller = fixture.controller;
        auto control = fixture.service.control;
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy() &&
            !controller.serviceSessionDiscoveryPending(), 4000);
        QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        controller.start();
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online(), qPrintable(fixture.diagnosticState()), 4000);
        QVERIFY(fixture.refreshGuiProtection());
        control->holdReplacement = true;
        QTimer deadline;
        deadline.setInterval(1);
        connect(&deadline, &QTimer::timeout, &controller, [&] {
            if (!control->replacementEntered) return;
            deadline.stop();
            // The retained proof must first admit this replacement. Lose only
            // the later terminal observation whose delivery is under test.
            faults->loseReconnectStatus = true;
            control->expireNormalWindow();
            controller.refreshProtectionStatus();
            control->unblock();
        });
        deadline.start();
        (void)controller.reconnectWithProtocol(QStringLiteral("vmess"));
        QVERIFY(faults->droppedReconnectStatusReplies > 0U);
        QVERIFY(!control->native.global && !control->native.selective);
        auto* protection = qobject_cast<app::ProtectionController*>(controller.protectionController());
        QVERIFY(protection);
        controller.refreshProtectionStatus();
        QTRY_VERIFY_WITH_TIMEOUT(!protection->refreshing() && protection->modeChangeAllowed(), 4000);
        QVERIFY(protection->requestProtectionMode(mode));
        QTRY_VERIFY_WITH_TIMEOUT(!protection->busy() && protection->mode() == mode, 4000);
        QCOMPARE(control->coordinator.snapshot().record.mode, protectionMode(mode));
        QVERIFY(!control->native.global && !control->native.selective);
        // This read bypasses the intentionally lost GUI receipt. It checks
        // that changing only the preference preserves the service's explicit
        // terminal certificate before testing the GUI's adoption of it.
        const auto terminalRecord = control->coordinator.snapshot().record;
        auto terminalClient = fixture.service.client();
        agent::ProtectionSnapshot terminal;
        bool terminalReadFinished = false;
        unsigned terminalReadAttempts = 0U;
        QStringList terminalTransportErrors;
        const auto readTerminal = [&] {
            if (terminalReadFinished) return true;
            ++terminalReadAttempts;
            terminal = terminalClient->protectionStatusForReconnect(terminalRecord.generation);
            const auto transportError = terminalClient->lastError();
            terminalTransportErrors.push_back(QString::number(static_cast<unsigned>(transportError)));
            // Each real pipe read has the production 500 ms bound. Concurrent
            // mode/status work can temporarily occupy that worker; a missing
            // reply is not a negative terminal certificate. An available
            // response, identity/protocol failure or malformed reply must be
            // assessed immediately, without polling until it becomes valid.
            const bool retryableTransport = transportError == agent::WindowsNamedPipeClientError::ConnectFailure ||
                transportError == agent::WindowsNamedPipeClientError::WriteFailure ||
                transportError == agent::WindowsNamedPipeClientError::ReadFailure;
            terminalReadFinished = terminal.available || !retryableTransport;
            return terminalReadFinished;
        };
        QTRY_VERIFY2_WITH_TIMEOUT(readTerminal(), qPrintable(QStringLiteral("terminal observer attempts=%1 transportErrors=%2")
            .arg(terminalReadAttempts).arg(terminalTransportErrors.join(QLatin1Char(',')))), 3000);
        QString terminalDiagnostic = fixture.diagnosticState() +
            QStringLiteral(" proofAvailable=%1 proofError=%2 proofReleased=%3 proofPhase=%4 proofObservation=%5 generation=%6 attempts=%7 transportErrors=%8")
                .arg(terminal.available).arg(static_cast<unsigned>(terminal.error)).arg(terminal.normalRequestReleased)
                .arg(static_cast<unsigned>(terminal.phase)).arg(static_cast<unsigned>(terminal.observed))
                .arg(terminalRecord.generation.value).arg(terminalReadAttempts).arg(terminalTransportErrors.join(QLatin1Char(',')));
        for (std::size_t i = 0U; i < terminalRecord.idempotencyReceiptCount; ++i) {
            const auto& receipt = terminalRecord.idempotencyReceipts[i];
            terminalDiagnostic += QStringLiteral(" receipt=%1:%2:%3:%4")
                .arg(static_cast<unsigned>(receipt.command)).arg(receipt.generation.value)
                .arg(receipt.deadlineElapsedMs).arg(receipt.completed);
        }
        QVERIFY2(terminal.available && agent::validProtectionSnapshot(terminal) &&
            terminal.normalRequestReleased && terminal.mode == protectionMode(mode) &&
            terminal.reconnectEpoch == terminalRecord.generation, qPrintable(terminalDiagnostic));
        faults->loseReconnectStatus = false;
        const auto proofReads = control->reconnectStatusReads.load();
        if (!startBeforeProof) {
            controller.refreshProtectionStatus();
            QTRY_COMPARE_WITH_TIMEOUT(controller.connectionState(), QStringLiteral("Disconnected"), 4000);
            QVERIFY(controller.connectionRequestedForTesting());
            QCOMPARE(protection->mode(), mode);
        } else controller.start();
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online(), qPrintable(fixture.diagnosticState()), 4000);
        QVERIFY(control->reconnectStatusReads > proofReads);
        QCOMPARE(control->connects.load(), 3U);
        QCOMPARE(control->native.global.load(), mode == QStringLiteral("strict"));
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 4000);
        QVERIFY(!control->native.global && !control->native.selective);
    }

    void namedPipeNormalDeadlineProofSurvivesCoordinatorRestart_data()
    {
        QTest::addColumn<bool>("initial");
        QTest::addColumn<bool>("startBeforeProof");
        QTest::addColumn<bool>("waitUnderlay");
        QTest::newRow("protected_reconnect_release") << false << false << false;
        QTest::newRow("initial_release") << true << false << false;
        QTest::newRow("initial_old_certificate_new_Start_waits_for_underlay") << true << true << true;
        QTest::newRow("protected_old_certificate_new_Start_waits_for_underlay") << false << true << true;
        QTest::newRow("initial_unconsumed_certificate_same_click_Start") << true << true << false;
        QTest::newRow("protected_unconsumed_certificate_same_click_Start") << false << true << false;
    }

    void delayedFirstReadinessDoesNotWaitForOnlinePollingCadence()
    {
        QElapsedTimer sinceStart;
        std::atomic<unsigned> healthReads{0U};
        Fixture fixture;
        auto& controller = fixture.controller;
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy(), 3000);
        fixture.state->healthSource = [&] {
            ++healthReads;
            if (sinceStart.elapsed() >= 1100) return failover::HealthSnapshot::online();
            failover::HealthSnapshot pending;
            pending.telemetryAvailable = false;
            return pending;
        };
        sinceStart.start();
        controller.start();
        QVERIFY(!controller.online());
        // Readiness just after the old one-second tick must be consumed by
        // the pending request, without waiting for the next Online cadence.
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 1700);
        qInfo("First readiness Online at %lld ms after %u health reads",
            static_cast<long long>(sinceStart.elapsed()), healthReads.load());
        QVERIFY2(sinceStart.elapsed() < 1900, "First readiness missed the two-second Online budget");
        const auto onlineReads = healthReads.load();
        QTest::qWait(450);
        QCOMPARE(healthReads.load(), onlineReads);
        QTRY_VERIFY_WITH_TIMEOUT(healthReads.load() > onlineReads, 1100);
        controller.stop();
        QVERIFY(!controller.canDisconnect());
    }

    void namedPipeNormalDeadlineProofSurvivesCoordinatorRestart()
    {
        QFETCH(bool, initial);
        QFETCH(bool, startBeforeProof);
        QFETCH(bool, waitUnderlay);
        auto faults = std::make_shared<PipeReplyFaults>();
        PipeReconnectFixture fixture(agent::protection::ProtectionMode::Normal, faults);
        auto& controller = fixture.controller;
        auto control = fixture.service.control;
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy() &&
            !controller.serviceSessionDiscoveryPending(), 4000);
        // Initial deadline observation needs the actual Normal context too,
        // before baseline admission; canStart alone does not imply it is loaded.
        if (initial) QVERIFY(fixture.refreshGuiProtection());
        if (!initial) {
            QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
            controller.start();
            QTRY_VERIFY2_WITH_TIMEOUT(controller.online(), qPrintable(fixture.diagnosticState()), 4000);
            QVERIFY(fixture.refreshGuiProtection());
        }
        if (initial) control->holdInitial = true; else control->holdReplacement = true;
        bool expired = false;
        bool droppedWhileConnectHeld = false;
        QTimer deadline;
        deadline.setInterval(1);
        connect(&deadline, &QTimer::timeout, &controller, [&] {
            if (!(initial ? control->initialEntered.load() : control->replacementEntered.load())) return;
            deadline.stop();
            expired = true;
            faults->loseReconnectStatus = true;
            control->expireNormalWindow();
            controller.refreshProtectionStatus();
            // Establish the lost-reply scenario before the held Connect can
            // finish. Owner discovery runs on its independent observation lane.
            // Move the existing budget here and always unblock before asserting.
            droppedWhileConnectHeld = QTest::qWaitFor([&] {
                return faults->droppedReconnectStatusReplies > 0U;
            }, 4000);
            control->unblock();
        });
        deadline.start();
        if (initial) controller.start(); else (void)controller.reconnectWithProtocol(QStringLiteral("vmess"));
        QVERIFY(expired);
        QVERIFY2(droppedWhileConnectHeld && faults->droppedReconnectStatusReplies > 0U,
            qPrintable(fixture.diagnosticState()));
        QVERIFY(!control->native.global && !control->native.selective && !control->native.connected);
        control->restartCoordinator();
        if (startBeforeProof) {
            if (waitUnderlay) {
                fixture.state->networkAvailable = false;
                fixture.state->networkChanged = true;
                controller.processNetworkChangeForTesting();
            }
            // A new click keeps the same intent while the first lease receipt
            // settles. A retained protected replacement still needs its
            // exact epoch read before the next native attempt.
            faults->loseReconnectStatus = false;
            const auto proofReads = control->reconnectStatusReads.load();
            controller.start();
            if (!initial) QTRY_VERIFY_WITH_TIMEOUT(control->reconnectStatusReads > proofReads, 2000);
            QVERIFY(controller.connectionRequestedForTesting());
            controller.refreshProtectionStatus();
            if (waitUnderlay) {
                QTest::qWait(100);
                QVERIFY(controller.connectionRequestedForTesting());
                QVERIFY(!controller.online());
                fixture.state->networkAvailable = true;
                fixture.state->networkChanged = true;
                controller.processNetworkChangeForTesting();
            }
        } else {
            faults->loseReconnectStatus = false;
            controller.refreshProtectionStatus();
            QVERIFY(controller.connectionRequestedForTesting());
        }
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online(), qPrintable(fixture.diagnosticState()), 4000);
        QCOMPARE(control->connects.load(), initial ? 2U : 3U);
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 4000);
        QVERIFY(!control->native.global && !control->native.selective && !control->native.connected);
    }

    void namedPipeInitialNormalDeadlineDiscardsLateConnectAndRetries()
    {
        PipeReconnectFixture fixture(agent::protection::ProtectionMode::Normal);
        auto& controller = fixture.controller;
        auto control = fixture.service.control;
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy() &&
            !controller.serviceSessionDiscoveryPending(), 4000);
        QVERIFY(fixture.refreshGuiProtection());
        control->holdInitial = true;
        bool releasedWhileInitialConnectHeld = false;
        QTimer deadline;
        deadline.setInterval(1);
        connect(&deadline, &QTimer::timeout, &controller, [&] {
            if (!control->initialEntered) return;
            deadline.stop();
            control->expireNormalWindow();
            QTest::qWait(1250);
            releasedWhileInitialConnectHeld = controller.connectionState() == QStringLiteral("Disconnected") &&
                controller.connectionRequestedForTesting() && !controller.busy() &&
                !controller.offlineProtected() && !controller.trafficProtected() &&
                controller.protectionState() == QStringLiteral("Unprotected") &&
                !control->native.global && !control->native.selective;
            control->unblock();
        });
        deadline.start();
        controller.start();
        QVERIFY2(releasedWhileInitialConnectHeld, qPrintable(fixture.diagnosticState()));
        QVERIFY(controller.connectionRequestedForTesting());
        QVERIFY(!control->native.global && !control->native.selective && !control->native.connected);
        QCOMPARE(control->connects.load(), 1U);
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online(), qPrintable(fixture.diagnosticState()), 4000);
        QCOMPARE(control->connects.load(), 2U);
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 4000);
        QVERIFY(!control->native.global && !control->native.selective && !control->native.connected);
    }

    void namedPipeLostProtectedDisconnectReplyReconcilesSameRequest_data()
    {
        QTest::addColumn<QString>("mode");
        QTest::addColumn<unsigned>("lostReplies");
        for (const auto* mode : {"normal", "strict", "no_blocking"})
            for (const auto lostReplies : {1U, 3U})
                QTest::newRow((QByteArray(mode) + '_' + QByteArray::number(lostReplies)).constData())
                    << QString::fromLatin1(mode) << lostReplies;
    }

    void namedPipeLostProtectedDisconnectReplyReconcilesSameRequest()
    {
        QFETCH(QString, mode);
        QFETCH(unsigned, lostReplies);
        auto faults = std::make_shared<PipeReplyFaults>();
        PipeReconnectFixture fixture(protectionMode(mode), faults);
        auto& controller = fixture.controller;
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy() &&
            !controller.serviceSessionDiscoveryPending(), 4000);
        QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        controller.start();
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online(), qPrintable(fixture.diagnosticState()), 4000);
        QVERIFY(fixture.refreshGuiProtection());
        faults->lostDisconnectReplies = lostReplies;
        QVERIFY(controller.reconnectWithProtocol(QStringLiteral("vmess")));
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online() && controller.activeCandidateId() == ServerB,
            qPrintable(fixture.diagnosticState()), 4000);
        QCOMPARE(fixture.service.control->connects.load(), 2U);
        QVERIFY(faults->requests.size() >= 2U);
        QCOMPARE(faults->droppedDisconnectReplies.load(), lostReplies);
        QCOMPARE(faults->lostDisconnectReplies.load(), 0U);
        for (const auto& request : faults->requests) QCOMPARE(request, faults->requests.front());
        QCOMPARE(fixture.service.control->native.protectedTeardowns.load(), 1U);
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 4000);
        QVERIFY(!fixture.service.control->native.global && !fixture.service.control->native.selective);
    }

    void namedPipeLostDisconnectReceiptStillAcceptsOriginalNormalDeadline()
    {
        auto faults = std::make_shared<PipeReplyFaults>();
        PipeReconnectFixture fixture(agent::protection::ProtectionMode::Normal, faults);
        auto& controller = fixture.controller;
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy() &&
            !controller.serviceSessionDiscoveryPending(), 4000);
        QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        controller.start();
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online(), qPrintable(fixture.diagnosticState()), 4000);
        QVERIFY(fixture.refreshGuiProtection());
        faults->lostDisconnectReplies = 3U;
        faults->loseReconnectStatus = true;
        QVERIFY(!controller.reconnectWithProtocol(QStringLiteral("vmess")));
        QCOMPARE(faults->droppedDisconnectReplies.load(), 3U);
        QVERIFY(faults->droppedReconnectStatusReplies > 0U);
        QCOMPARE(fixture.service.control->native.protectedTeardowns.load(), 1U);
        fixture.service.control->expireNormalWindow();
        faults->loseReconnectStatus = false;
        controller.refreshProtectionStatus();
        QTRY_COMPARE_WITH_TIMEOUT(controller.connectionState(), QStringLiteral("Disconnected"), 4000);
        QVERIFY(controller.connectionRequestedForTesting());
        QVERIFY(!fixture.service.control->native.global && !fixture.service.control->native.selective);
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online(), qPrintable(fixture.diagnosticState()), 4000);
        QCOMPARE(fixture.service.control->connects.load(), 2U);
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 4000);
    }

    void namedPipeRelogonCommand39EpochSurvivesDuplicatePressureAndRestart_data()
    {
        QTest::addColumn<QString>("mode");
        QTest::addColumn<unsigned>("lostReplies");
        QTest::addColumn<bool>("pressure");
        QTest::addColumn<bool>("teardownFailure");
        for (const auto* mode : {"normal", "strict", "no_blocking"})
            for (const auto lostReplies : {0U, 1U})
                for (const bool pressure : {false, true})
                    QTest::newRow((QByteArray(mode) + "_lost" + QByteArray::number(lostReplies) +
                        (pressure ? "_bounded_eviction_restart" : "_success")).constData())
                        << QString::fromLatin1(mode) << lostReplies << pressure << false;
        QTest::newRow("normal_all_immediate_replies_lost_bounded_eviction_restart")
            << QStringLiteral("normal") << 3U << true << false;
        for (const auto* mode : {"normal", "strict", "no_blocking"}) {
            QTest::newRow((QByteArray(mode) + "_failed_applied39_lost_reply_bounded_eviction_restart").constData())
                << QString::fromLatin1(mode) << 1U << true << true;
            QTest::newRow((QByteArray(mode) + "_failed_applied39_lost_reply_live_recovery").constData())
                << QString::fromLatin1(mode) << 1U << false << true;
        }
    }

    void namedPipeRelogonCommand39EpochSurvivesDuplicatePressureAndRestart()
    {
        QFETCH(QString, mode);
        QFETCH(unsigned, lostReplies);
        QFETCH(bool, pressure);
        QFETCH(bool, teardownFailure);
        auto faults = std::make_shared<PipeReplyFaults>();
        PipeReconnectFixture fixture(protectionMode(mode), faults);
        auto& controller = fixture.controller;
        auto control = fixture.service.control;
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy() &&
            !controller.serviceSessionDiscoveryPending(), 4000);
        QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        controller.start();
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online(), qPrintable(fixture.diagnosticState()), 4000);
        const auto fillReceipts = [&] {
            for (std::size_t index = 0U; index < 2U * agent::protection::MaxProtectionReceipts; ++index) {
                auto client = fixture.service.client();
                const auto status = client->protectionStatus();
                const auto result = client->mutateProtection(agent::ProtectionOperation::SetMode,
                    {.expected = status.generation, .mode = status.mode},
                    "gui-receipt-pressure:" + QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString());
                if (!status.available || !result.available || result.error != agent::protection::ProtectionError::None)
                    return false;
            }
            return control->coordinator.snapshot().record.idempotencyReceiptCount == agent::protection::MaxProtectionReceipts;
        };
        if (pressure) QVERIFY(fillReceipts());
        control->seedOldLogonOwnerForNextMutation();
        QVERIFY(fixture.refreshGuiProtection());
        const auto before = control->coordinator.snapshot().record.generation;
        bool pressureSucceeded = !pressure;
        unsigned expectedTeardowns = 1U;
        if (teardownFailure) control->native.protectedTeardownError = agent::protection::ProtectionError::CleanupRequired;
        if (pressure || teardownFailure) faults->afterDisconnectMutation = [&] {
            const auto epoch = control->coordinator.snapshot().reconnectEpoch;
            control->native.protectedTeardownError = agent::protection::ProtectionError::None;
            if (teardownFailure) (void)control->coordinator.tick();
            pressureSucceeded = !pressure || fillReceipts();
            if (pressure) control->restartCoordinator();
            pressureSucceeded = pressureSucceeded && control->coordinator.snapshot().reconnectEpoch == epoch;
            expectedTeardowns = control->native.protectedTeardowns.load();
        };
        faults->lostDisconnectReplies = lostReplies;
        const bool accepted = controller.reconnectWithProtocol(QStringLiteral("vmess"));
        if (lostReplies < 3U && !teardownFailure) QVERIFY2(accepted, qPrintable(fixture.diagnosticState()));
        else if (!accepted) {
            // The chosen protocol stays queued until the original command's
            // exact epoch establishes that teardown completed.
            controller.refreshProtectionStatus();
        }
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online() && controller.activeCandidateId() == ServerB && control->native.connected,
            qPrintable(fixture.diagnosticState()), 4000);
        QVERIFY(pressureSucceeded);
        QCOMPARE(control->connects.load(), 2U);
        QCOMPARE(control->native.protectedTeardowns.load(), expectedTeardowns);
        QVERIFY(!faults->disconnectEpochs.empty());
        auto epoch = before;
        epoch.value += 2U; // automatic Reattach plus this command 39
        for (const auto& receipt : faults->disconnectEpochs) {
            QVERIFY(receipt.has_value());
            QCOMPARE(*receipt, epoch);
        }
        for (const auto& request : faults->requests) QCOMPARE(request, faults->requests.front());
        QCOMPARE(faults->droppedDisconnectReplies.load(), lostReplies);
        QVERIFY(control->reconnectStatusReads > 0U || mode != QStringLiteral("normal"));
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 4000);
        QVERIFY(!control->native.global && !control->native.selective && !control->native.requested);
    }

    void namedPipeRepeatedForeignVpnVetoDoesNotReopenRetiredCleanup()
    {
        PipeReconnectFixture fixture(agent::protection::ProtectionMode::Normal);
        auto& controller = fixture.controller;
        auto control = fixture.service.control;
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy() &&
            !controller.serviceSessionDiscoveryPending(), 4000);
        QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        controller.start();
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online(), qPrintable(fixture.diagnosticState()), 4000);
        QVERIFY(fixture.refreshGuiProtection());
        controller.setForeignVpnSourceForTesting([] { return QStringLiteral("Synthetic foreign VPN"); });
        (void)controller.reconnectWithProtocol(QStringLiteral("vmess"));
        QTRY_COMPARE_WITH_TIMEOUT(controller.connectionState(), QStringLiteral("ForeignVpn"), 4000);
        QVERIFY(controller.connectionRequestedForTesting());
        QVERIFY(controller.homeActionError().contains(QStringLiteral("Synthetic foreign VPN")));
        control->expireNormalWindow();
        controller.refreshProtectionStatus();
        QTRY_VERIFY_WITH_TIMEOUT(!control->native.global && !control->native.selective &&
            !control->native.connected && !control->native.requested, 4000);
        const auto disconnects = control->legacyDisconnectCalls.load(), releases = control->legacyReleaseCalls.load();
        controller.retry();
        controller.start();
        QCOMPARE(control->legacyDisconnectCalls.load(), disconnects);
        QCOMPARE(control->legacyReleaseCalls.load(), releases);
        QCOMPARE(control->connects.load(), 1U);
        fixture.state->networkAvailable = false;
        fixture.state->networkChanged = true;
        controller.processNetworkChangeForTesting();
        controller.setForeignVpnSourceForTesting([] { return QString{}; });
        controller.retry();
        QVERIFY(controller.connectionRequestedForTesting());
        QVERIFY(!controller.online());
        fixture.state->networkAvailable = true;
        fixture.state->networkChanged = true;
        controller.processNetworkChangeForTesting();
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online() && controller.activeCandidateId() == ServerB,
            qPrintable(fixture.diagnosticState()), 4000);
        QCOMPARE(control->connects.load(), 2U);
        QVERIFY(controller.homeActionError().isEmpty());
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 4000);
        QVERIFY(!control->native.global && !control->native.selective && !control->native.requested);
    }

    void namedPipeRelogonReadbackFaultReplaysOriginalCommand39_data()
    {
        QTest::addColumn<QString>("mode");
        QTest::addColumn<bool>("restart");
        QTest::addColumn<bool>("parentWrite");
        for (const auto* mode : {"normal", "strict", "no_blocking"})
            for (const bool restart : {false, true}) {
                QTest::newRow((QByteArray(mode) + (restart ? "_pending_record_readback_lost_restart" : "_pending_record_readback_lost_live")).constData())
                    << QString::fromLatin1(mode) << restart << true;
                QTest::newRow((QByteArray(mode) + (restart ? "_external_intent_readback_lost_restart" : "_external_intent_readback_lost_live")).constData())
                    << QString::fromLatin1(mode) << restart << false;
            }
    }

    void namedPipeRelogonReadbackFaultReplaysOriginalCommand39()
    {
        QFETCH(QString, mode);
        QFETCH(bool, restart);
        QFETCH(bool, parentWrite);
        auto faults = std::make_shared<PipeReplyFaults>();
        PipeReconnectFixture fixture(protectionMode(mode), faults);
        auto& controller = fixture.controller;
        auto control = fixture.service.control;
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy() &&
            !controller.serviceSessionDiscoveryPending(), 4000);
        QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        controller.start();
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online(), qPrintable(fixture.diagnosticState()), 4000);
        control->seedOldLogonOwnerForNextMutation();
        QVERIFY(fixture.refreshGuiProtection());
        if (parentWrite) control->io.failReadbackAfterReattachWrite = true;
        else control->native.reattachIo.failReadbackAfterIntentWrite = true;
        faults->lostDisconnectReplies = 1U;
        if (restart) faults->afterAnyDisconnectMutation = [control] { control->restartCoordinator(false); };
        const bool accepted = controller.reconnectWithProtocol(QStringLiteral("vmess"));
        if (!accepted) {
            controller.refreshProtectionStatus();
            controller.start();
        }
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online() &&
            controller.activeCandidateId() == (accepted ? ServerB : ServerA), qPrintable(fixture.diagnosticState()), 4000);
        QCOMPARE(control->io.ordinalReadFaultHits.load(), parentWrite ? 1U : 0U);
        QCOMPARE(control->io.reattachRecordFaultArmed.load(), parentWrite ? 1U : 0U);
        QCOMPARE(control->native.reattachIo.oneShotReadFaultHits.load(), parentWrite ? 0U : 1U);
        QCOMPARE(control->native.reattachIo.intentReadbackFaultArmed.load(), parentWrite ? 0U : 1U);
        QCOMPARE(faults->droppedDisconnectReplies.load(), 1U);
        QVERIFY(faults->requests.size() >= 2U);
        for (const auto& request : faults->requests) QCOMPARE(request, faults->requests.front());
        QVERIFY(std::ranges::any_of(faults->disconnectEpochs, [](const auto& epoch) { return epoch.has_value(); }));
        QCOMPARE(control->connects.load(), 2U);
        QCOMPARE(control->native.protectedTeardowns.load(), 1U);
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 4000);
        QVERIFY(!control->native.global && !control->native.selective && !control->native.connected);
    }

    void namedPipeModeChangeWhileNormalReconnectWaitsForNetwork_data()
    {
        QTest::addColumn<QString>("mode");
        QTest::newRow("strict") << QStringLiteral("strict");
        QTest::newRow("no_blocking") << QStringLiteral("no_blocking");
    }

    void namedPipeModeChangeWhileNormalReconnectWaitsForNetwork()
    {
        QFETCH(QString, mode);
        PipeReconnectFixture fixture(agent::protection::ProtectionMode::Normal);
        auto& controller = fixture.controller;
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy() &&
            !controller.serviceSessionDiscoveryPending(), 4000);
        QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        controller.start();
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online(), qPrintable(fixture.diagnosticState()), 4000);
        QVERIFY(fixture.refreshGuiProtection());
        fixture.state->networkAvailable = false;
        fixture.state->networkChanged = true;
        controller.processNetworkChangeForTesting();
        QVERIFY(controller.reconnectWithProtocol(QStringLiteral("vmess")));
        QVERIFY(!controller.online());
        QCOMPARE(fixture.service.control->connects.load(), 1U);
        auto* protection = qobject_cast<app::ProtectionController*>(controller.protectionController());
        QVERIFY(protection);
        controller.refreshProtectionStatus();
        QTRY_VERIFY_WITH_TIMEOUT(!protection->refreshing() && protection->modeChangeAllowed(), 4000);
        QVERIFY(protection->requestProtectionMode(mode));
        QTRY_VERIFY_WITH_TIMEOUT(!protection->busy() && protection->mode() == mode, 4000);
        QCOMPARE(fixture.service.control->connects.load(), 1U);
        fixture.state->networkAvailable = true;
        fixture.state->networkChanged = true;
        controller.processNetworkChangeForTesting();
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online() && controller.activeCandidateId() == ServerB,
            qPrintable(fixture.diagnosticState()), 4000);
        QCOMPARE(fixture.service.control->connects.load(), 2U);
        QCOMPARE(fixture.service.control->native.global.load(), mode == QStringLiteral("strict"));
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 4000);
        QVERIFY(!fixture.service.control->native.global && !fixture.service.control->native.selective);
    }

    void namedPipeProtectedReconnectActuallyReplacesTunnel_data()
    {
        QTest::addColumn<QString>("mode");
        QTest::addColumn<QString>("path");
        for (const auto* mode : {"no_blocking", "normal", "strict"}) {
            for (const auto* path : {"entry", "protocol"})
                QTest::newRow((QByteArray(mode) + '_' + path).constData())
                    << QString::fromLatin1(mode) << QString::fromLatin1(path);
        }
    }

    void namedPipeProtectedReconnectActuallyReplacesTunnel()
    {
        QFETCH(QString, mode);
        QFETCH(QString, path);
        PipeReconnectFixture fixture(protectionMode(mode));
        auto& controller = fixture.controller;
        auto& native = fixture.service.control->native;
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy() &&
            !controller.serviceSessionDiscoveryPending(), 4000);
        if (path == QStringLiteral("entry")) QVERIFY(controller.setEntryPool({QStringLiteral("entry-a")}));
        else QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        controller.start();
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online(), qPrintable(fixture.diagnosticState()), 4000);
        QCOMPARE(controller.activeCandidateId(), ServerA);
        QCOMPARE(fixture.service.control->connects.load(), 1U);
        QVERIFY(fixture.refreshGuiProtection());
        const auto discovery = fixture.service.client()->protectionStatusForOwnerRelease();
        QVERIFY(discovery.available);
        QCOMPARE(discovery.observed, agent::ProtectionObservation::Unknown);
        QVERIFY(!native.selective);
        QCOMPARE(native.global.load(), mode != QStringLiteral("no_blocking"));

        const auto firstGeneration = fixture.service.control->coordinator.captureGeneration();
        native.retentionWatch = mode != QStringLiteral("no_blocking");
        if (path == QStringLiteral("entry")) QVERIFY(controller.reconnectWithEntryPool({QStringLiteral("entry-b")}));
        else QVERIFY(controller.reconnectWithProtocol(QStringLiteral("vmess")));
        // Merely accepting the GUI command or ending its busy state is not
        // success: require a second authenticated Connect and the new Online path.
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online() && controller.activeCandidateId() == ServerB,
            qPrintable(fixture.diagnosticState()), 4000);
        QCOMPARE(fixture.service.control->connects.load(), 2U);
        if (mode == QStringLiteral("normal")) QVERIFY(fixture.service.control->reconnectStatusReads > 0U);
        QVERIFY(fixture.service.control->coordinator.captureGeneration().value > firstGeneration.value);
        QVERIFY(native.protectedTeardowns > 0U);
        QVERIFY(!native.lostRetainedBlock);
        QVERIFY(!native.selective);
        QCOMPARE(native.global.load(), mode != QStringLiteral("no_blocking"));
        if (mode == QStringLiteral("no_blocking")) QCOMPARE(native.arms.load(), 0U);
        native.retentionWatch = false;

        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(controller.connectionState() == QStringLiteral("Disconnected") &&
            !controller.canDisconnect() && !controller.stopping(), 4000);
        QVERIFY(!native.global && !native.selective && !native.connected && !native.requested);
        controller.pollHealthForTesting();
        QTest::qWait(100);
        QCOMPARE(fixture.service.control->connects.load(), 2U);
        QVERIFY(!native.global && !native.selective);

        controller.start();
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online(), qPrintable(fixture.diagnosticState()), 4000);
        QCOMPARE(fixture.service.control->connects.load(), 3U);
        QCOMPARE(native.global.load(), mode != QStringLiteral("no_blocking"));
        QVERIFY(!native.selective);
        if (mode == QStringLiteral("no_blocking")) QCOMPARE(native.arms.load(), 0U);
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 4000);
        QVERIFY(!native.global && !native.selective && !native.connected && !native.requested);
        QVERIFY(!fixture.service.transportFailures);
    }

    void namedPipeNormalDeadlineReleaseIsAcceptedByGui()
    {
        PipeReconnectFixture fixture(agent::protection::ProtectionMode::Normal);
        auto& controller = fixture.controller;
        auto control = fixture.service.control;
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy() &&
            !controller.serviceSessionDiscoveryPending(), 4000);
        QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        controller.start();
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online(), qPrintable(fixture.diagnosticState()), 4000);
        QVERIFY(fixture.refreshGuiProtection());
        control->holdReplacement = true;
        bool releasedWhileConnectHeld = false;
        QTimer deadline;
        deadline.setInterval(1);
        connect(&deadline, &QTimer::timeout, &controller, [&] {
            if (!control->replacementEntered) return;
            deadline.stop();
            control->expireNormalWindow();
            // Real GUI polling must consume the separate epoch-bound receipt
            // while the primary pipe's replacement Connect still owns its lock.
            QTest::qWait(1250);
            releasedWhileConnectHeld = controller.connectionState() == QStringLiteral("Disconnected") &&
                controller.connectionRequestedForTesting() && !controller.busy() &&
                !controller.offlineProtected() && !controller.trafficProtected() &&
                controller.protectionState() == QStringLiteral("Unprotected") &&
                !control->native.global && !control->native.selective;
            control->unblock();
        });
        deadline.start();
        (void)controller.reconnectWithProtocol(QStringLiteral("vmess"));
        QVERIFY(releasedWhileConnectHeld);
        QVERIFY(control->reconnectStatusReads > 0U);
        QVERIFY(controller.connectionRequestedForTesting());
        QVERIFY(!control->native.global && !control->native.selective && !control->native.connected);
        controller.pollHealthForTesting();
        QTest::qWait(100);
        QCOMPARE(control->connects.load(), 2U);
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online(), qPrintable(fixture.diagnosticState()), 4000);
        QCOMPARE(control->connects.load(), 3U);
        QVERIFY(control->native.global);
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 4000);
        QVERIFY(!control->native.global && !control->native.selective && !control->native.connected);
        QVERIFY(!fixture.service.transportFailures);
    }
#endif
    void normalStartRetriesBoundedBaselineDiscoveryWithoutPermanentGate()
    {
        auto state = std::make_shared<State>();
        state->typedProtection = true;
        state->modeledProtectionTransitions = true;
        state->typedPhase = agent::protection::ProtectionPhase::IdleOpen;
        state->admitFreshConnectAfterOwnerRelease = true;
        const auto weakState = std::weak_ptr<State>(state);
        state->protectionStatusSource = [weakState] {
            const auto value = weakState.lock();
            return value ? LocalClient(value).protectionStatus() : agent::ProtectionSnapshot{};
        };
        Fixture fixture(false, state);
        auto& controller = fixture.controller;
        controller.setSessionControlClientFactory([state] { return std::make_unique<LocalClient>(state); });
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy() &&
            !controller.serviceSessionDiscoveryPending(), 3000);
        auto* protection = qobject_cast<app::ProtectionController*>(controller.protectionController());
        QVERIFY(protection);
        controller.refreshProtectionStatus();
        QTRY_VERIFY_WITH_TIMEOUT(protection->available() && !protection->refreshing() &&
            protection->mode() == QStringLiteral("normal"), 3000);
        state->dropOwnerStatusReplies = 3U;
        controller.start();
#ifdef _WIN32
        QVERIFY(controller.connectionRequestedForTesting());
#else
        QVERIFY(!controller.connectionRequestedForTesting());
#endif
        QVERIFY(!controller.online());
        QVERIFY(!controller.busy());
        QVERIFY(state->attempted.empty());
        QVERIFY(!controller.homeActionError().isEmpty());
        state->dropOwnerStatusReplies = 1U;
#ifndef _WIN32
        controller.start();
#endif
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QCOMPARE(state->dropOwnerStatusReplies.load(), 0U);
        QCOMPARE(state->attempted.size(), std::size_t(1U));
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 3000);
        QVERIFY(!state->protection);
    }

    void generatedProtectionGuiLifecycleSequences()
    {
        if (qEnvironmentVariableIntValue("DEVOUR_RUN_PROTECTION_GUI_MODEL") != 1)
            QSKIP("The bounded generated GUI model runs as its separate CTest suite.");
#if !defined(_WIN32) && !defined(WIN32)
        QSKIP("The GUI lifecycle model requires the Windows coordinator's offline native seam.");
#else
        using Mode = agent::protection::ProtectionMode;
        using Phase = agent::protection::ProtectionPhase;
        enum Event : unsigned { Start, Stop, Retry, Entry, Protocol, Exit, Split, Normal, Strict,
            NoBlocking, LostReply, ForeignVpn, Deadline, OldService, NetworkDown, NetworkUp,
            Relogon, ReceiptPressure, AuthorityReadErrors, ClockLossReload, Maintenance, Upgrade, Downgrade, EventCount };
        const char* names[]{"Start", "Stop", "Retry", "Entry", "Protocol", "Exit", "Split", "Normal",
            "Strict", "NoBlocking", "LostReply", "ForeignVpn", "Deadline", "OldService", "NetworkDown", "NetworkUp",
            "Relogon", "ReceiptPressure", "AuthorityReadErrors", "ClockLossReload", "Maintenance", "Upgrade", "Downgrade"};
        constexpr std::array<std::uint32_t, 4U> Seeds{0x04680001U, 0x04680017U, 0x0468c0deU, 0x0468ffffU};
        constexpr std::array<std::uint32_t, 4U> BaselineSeeds{0x04670001U, 0x04670017U, 0x0467c0deU, 0x0467ffffU};
        constexpr unsigned BaselineEventCount = 16U;
        constexpr unsigned Depth = 2U, RandomLength = 64U;
        QElapsedTimer elapsed;
        elapsed.start();
        std::size_t sequences = 0U, steps = 0U, predicates = 0U;
        std::array<std::size_t, EventCount> eventHits{};
        std::size_t relogons = 0U, pressureRestarts = 0U, authorityFaults = 0U, maintenanceRestarts = 0U, clockReloads = 0U;
        std::size_t acceptedModes = 0U, refusedModes = 0U;
        std::size_t externalReceiptFaults = 0U, externalReceiptReleaseBypasses = 0U;
        std::uint64_t serviceTimerTicks = 0U;
        QString failure;
        const auto waitForWithService = [](const std::function<bool()>& predicate, ModelProtectionService& service,
                                            const int limit = 2500) {
            QElapsedTimer budget;
            budget.start();
            while (!predicate() && budget.elapsed() < limit) {
                QCoreApplication::processEvents(QEventLoop::AllEvents, 1);
                service.pumpServiceTimerWhileWaiting();
                QThread::yieldCurrentThread();
            }
            return predicate();
        };
        const auto run = [&](const std::vector<Event>& events, Mode mode) {
            if (elapsed.elapsed() > 600000) { failure = QStringLiteral("GUI_MODEL bounded runtime exceeded"); return false; }
            auto state = std::make_shared<State>();
            state->typedProtection = true;
            state->modeledProtectionTransitions = true;
            state->typedMode = mode;
            state->typedPhase = Phase::IdleOpen;
            state->modelService = std::make_shared<ModelProtectionService>(mode);
            const auto waitFor = [&](const std::function<bool()>& predicate) {
                return waitForWithService(predicate, *state->modelService);
            };
            state->admitFreshConnectAfterOwnerRelease = true;
            state->operatorCandidates = {{ServerA.toStdString(), "entry-a", "trojan", 0, "domain-a"},
                {ServerB.toStdString(), "entry-b", "trojan", 1, "domain-b"}};
            const auto weakState = std::weak_ptr<State>(state);
            state->protectionStatusSource = [weakState] {
                const auto value = weakState.lock();
                return value ? LocalClient(value).protectionStatus() : agent::ProtectionSnapshot{};
            };
            state->protectionMutationSource = [weakState](auto operation, auto mutation, auto key) {
                const auto value = weakState.lock();
                return value ? LocalClient(value).mutateProtection(operation, mutation, std::move(key)) : agent::ProtectionSnapshot{};
            };
            Fixture fixture(false, state);
            auto& controller = fixture.controller;
            controller.setSessionControlClientFactory([state] { return std::make_unique<LocalClient>(state); });
            const auto reconnectOppositeEntry = [&] {
                // Both candidates share trojan, so a same-protocol pin is
                // local. Events testing command 39 must exclude the actual
                // active entry to require a protected native replacement.
                const auto active = controller.activeCandidateId();
                if (active != ServerA && active != ServerB) return false;
                return controller.reconnectWithEntryPool({active == ServerA
                    ? QStringLiteral("entry-b") : QStringLiteral("entry-a")});
            };
            QStringList trace;
            bool stopped = false, foreign = false;
            const auto check = [&](bool condition, const char* predicate) {
                ++predicates;
                if (condition) return true;
                failure = QStringLiteral("GUI_MODEL %1 initialMode=%2 sequence=%3 trace=%4 gui=%5 requested=%6 nativeBlock=%7")
                    .arg(QString::fromLatin1(predicate)).arg(static_cast<unsigned>(mode)).arg(sequences)
                    .arg(trace.join(QStringLiteral(" -> ")), controller.connectionState())
                    .arg(controller.connectionRequestedForTesting()).arg(state->protection.load());
                const auto current = state->modelService->service.coordinator.snapshot();
                failure += QStringLiteral(" serviceMode=%1 servicePhase=%2 serviceGeneration=%3 serviceError=%4")
                    .arg(static_cast<unsigned>(current.record.mode)).arg(static_cast<unsigned>(current.record.phase))
                    .arg(current.record.generation.value).arg(static_cast<unsigned>(current.error));
                failure += QStringLiteral(" serviceConnects=%1 connectDispatches=%2 nativeRequested=%3 nativeConnected=%4")
                    .arg(state->modelService->service.connects.load()).arg(state->attempted.size())
                    .arg(state->modelService->service.native.requested.load())
                    .arg(state->modelService->service.native.connected.load());
                failure += QStringLiteral(" serviceTimerTicks=%1").arg(state->modelService->serviceTimerTicks);
                failure += QStringLiteral(" externalReadFaultHits=%1,%2 externalAuthorityUncertain=%3 externalRetryIntent=%4")
                    .arg(state->modelService->service.native.reattachIo.perFileReadFaultHits[0U].load())
                    .arg(state->modelService->service.native.reattachIo.perFileReadFaultHits[1U].load())
                    .arg(state->modelService->service.native.userReattachAuthorityUncertain())
                    .arg(state->modelService->service.native.userReattachRetryIntent());
                const auto appendSession = [&](const char* name, const auto& result) {
                    if (!result) return;
                    failure += QStringLiteral(" %1=%2:%3:%4:%5")
                        .arg(QString::fromLatin1(name)).arg(static_cast<unsigned>(result->error))
                        .arg(static_cast<unsigned>(result->sessionError)).arg(static_cast<unsigned>(result->state))
                        .arg(QString::fromStdString(result->adapterErrorCode));
                };
                appendSession("lastConnect", state->lastModelConnect);
                appendSession("lastDisconnect", state->lastModelDisconnect);
                appendSession("lastRelease", state->lastModelRelease);
                if (!state->modelService->modeReceipts.empty()) {
                    const auto& last = state->modelService->modeReceipts.back();
                    failure += QStringLiteral(" modeExpected=%1 modeRequested=%2 modeReplyAvailable=%3 modeReplyError=%4 modeReplyMode=%5 modeReplyGeneration=%6")
                        .arg(last.request.expected.value).arg(static_cast<unsigned>(last.request.mode))
                        .arg(last.response.available).arg(static_cast<unsigned>(last.response.error))
                        .arg(static_cast<unsigned>(last.response.mode)).arg(last.response.generation.value);
                }
                return false;
            };
            if (!check(waitFor([&] { return controller.canStart() && !controller.clientLifecycleBusy() &&
                    !controller.serviceSessionDiscoveryPending(); }), "bootstrap_ready")) return false;
            controller.start();
            if (!check(waitFor([&] { return controller.online(); }), "I4_initial_Start_Online")) return false;
            for (const auto event : events) {
                ++eventHits[event];
                trace.push_back(QString::fromLatin1(names[event]));
                const bool wasOnline = controller.online();
                bool requireOnline = false;
                switch (event) {
                case Start:
                case Retry:
                    stopped = false;
                    if (event == Start) controller.start(); else controller.retry();
                    requireOnline = state->networkAvailable && !foreign;
                    break;
                case Stop:
                    controller.stop(); stopped = true;
                    if (!check(waitFor([&] { return !controller.canDisconnect() && !controller.stopping(); }), "I1_Stop_completes")) return false;
                    break;
                case Entry:
                case Protocol:
                case Exit:
                case Split:
                    if (stopped) break;
                    if (event == Entry) (void)controller.reconnectWithEntryPool({QStringLiteral("entry-b")});
                    else if (event == Protocol) (void)controller.reconnectWithProtocol(QStringLiteral("trojan"));
                    else if (event == Exit) controller.selectExit(state->selectedExit == "de" ? QStringLiteral("fr") : QStringLiteral("de"));
                    else { controller.splitTunnelPolicyUpdated(); controller.applySplitTunnelPolicyUpdate(); }
                    requireOnline = wasOnline && state->networkAvailable && !foreign;
                    break;
                case Normal:
                case Strict:
                case NoBlocking:
                    if (!stopped && (controller.connectionRequestedForTesting() || wasOnline)) {
                        auto* protection = qobject_cast<app::ProtectionController*>(controller.protectionController());
                        controller.refreshProtectionStatus();
                        if (!check(protection && waitFor([&] {
                                return !protection->refreshing() && protection->modeChangeAllowed() &&
                                    (event != Strict || protection->strictModeAllowed());
                            }), "mode_command_available")) return false;
                        const auto code = event == Normal ? QStringLiteral("normal") : event == Strict
                            ? QStringLiteral("strict") : QStringLiteral("no_blocking");
                        const auto receiptIndex = state->modelService->modeReceipts.size();
                        if (!check(protection->requestProtectionMode(code), "mode_command_accepted")) return false;
                        if (!check(waitFor([&] { return !protection->busy() && !protection->refreshing() &&
                                state->modelService->modeReceipts.size() > receiptIndex; }), "mode_receipt_completed")) return false;
                        const auto& receipt = state->modelService->modeReceipts.back().response;
                        if (!check(receipt.available && agent::validProtectionSnapshot(receipt), "mode_receipt_authenticated")) return false;
                        if (receipt.error == agent::protection::ProtectionError::None) {
                            ++acceptedModes;
                            if (!check(protection->mode() == code && state->typedMode == (event == Normal ? Mode::Normal :
                                    event == Strict ? Mode::Strict : Mode::NoBlocking), "mode_receipt_applied")) return false;
                        } else {
                            ++refusedModes;
                            // requestProtectionMode acknowledges enqueueing.
                            // A raced generation/terminal gate can refuse it;
                            // its authenticated returned mode stays authority.
                            const auto currentMode = state->typedMode == Mode::Normal ? QStringLiteral("normal") :
                                state->typedMode == Mode::Strict ? QStringLiteral("strict") : QStringLiteral("no_blocking");
                            using Error = agent::protection::ProtectionError;
                            if (!check(receipt.error == Error::StaleGeneration || receipt.error == Error::RecoveryRequired ||
                                    receipt.error == Error::CleanupRequired || receipt.error == Error::DurableWriteRequired,
                                    "mode_refusal_is_bounded_reconciliation")) return false;
                            if (!check(protection->mode() == currentMode, "mode_refusal_preserves_authoritative_projection")) return false;
                        }
                    }
                    break;
                case LostReply:
                    if (wasOnline && !foreign) {
                        const auto previous = controller.activeCandidateId();
                        const auto expected = previous == ServerA ? ServerB : ServerA;
                        const auto connects = state->modelService->service.connects.load();
                        state->dropProtectedReplies = 3U;
                        state->dropReconnectStatusReplies = 1U;
                        (void)reconnectOppositeEntry();
                        const bool lostReply = state->dropProtectedReplies.load() < 3U;
                        controller.refreshProtectionStatus();
                        requireOnline = state->networkAvailable;
                        if (requireOnline && lostReply && !check(waitFor([&] {
                                // The GUI retains its last Online projection
                                // while resolving the lost command-39 receipt.
                                // Advance the model only after the actual
                                // replacement tunnel has come back.
                                return state->modelService->service.native.connected.load() && controller.online() &&
                                    state->modelService->service.connects.load() == connects + 1U &&
                                    controller.activeCandidateId() == expected;
                            }), "I4_lost_reply_native_reconnect_completed")) return false;
                    }
                    break;
                case ForeignVpn:
                    foreign = !foreign;
                    controller.setForeignVpnSourceForTesting([foreign] { return foreign ? QStringLiteral("Synthetic VPN") : QString{}; });
                    if (foreign && wasOnline) (void)reconnectOppositeEntry();
                    break;
                case Deadline:
                    if (state->typedMode == Mode::Normal && state->typedReconnectEpoch && !wasOnline) {
                        state->modelService->service.expireNormalWindow();
                        syncModelProtection(state);
                        controller.refreshProtectionStatus();
                        if (!check(waitFor([&] {
                                const auto presentation = controller.connectionState();
                                return (presentation == QStringLiteral("Disconnected") ||
                                           (foreign && presentation == QStringLiteral("ForeignVpn"))) &&
                                    controller.connectionRequestedForTesting() && !controller.trafficProtected() &&
                                    !state->protection.load();
                            }),
                                "I3_Normal_deadline_opens_protection_and_retains_intent")) return false;
                    }
                    break;
                case OldService:
                    if (wasOnline) {
                        const auto attempts = state->attempted.size();
                        const auto& native = state->modelService->service.native;
                        const auto arms = native.arms.load();
                        const auto global = native.global.load(), selected = native.selective.load();
                        const auto connected = native.connected.load(), requested = native.requested.load();
                        state->refuseProtectedDisconnect = true;
                        // Both model candidates use trojan. Pinning the live
                        // protocol is an existing local eligibility update,
                        // so it must succeed without command 39 or replacement.
                        const bool pinAccepted = controller.reconnectWithProtocol(QStringLiteral("trojan"));
                        const bool pinKeptNative = controller.online() && state->attempted.size() == attempts &&
                            native.arms == arms && native.global == global && native.selective == selected &&
                            native.connected == connected && native.requested == requested;
                        // Exclude the active entry to require a real protected
                        // replacement and exercise the old service refusal.
                        const bool accepted = reconnectOppositeEntry();
                        state->refuseProtectedDisconnect = false;
                        if (!check(pinAccepted && pinKeptNative,
                                "I5_old_service_same_protocol_pin_is_local")) return false;
                        if (!check(!accepted && controller.online() && state->attempted.size() == attempts &&
                                native.arms == arms && native.global == global && native.selective == selected &&
                                native.connected == connected && native.requested == requested,
                                "I5_old_service_working_tunnel_unchanged")) return false;
                    }
                    break;
                case NetworkDown:
                    state->networkAvailable = false; state->networkChanged = true;
                    controller.processNetworkChangeForTesting();
                    break;
                case NetworkUp:
                    state->networkAvailable = true; state->networkChanged = true;
                    controller.processNetworkChangeForTesting();
                    requireOnline = controller.connectionRequestedForTesting() && !foreign;
                    break;
                case Relogon:
                    state->modelService->actor = agent::DiagnosticActorTestFixture::make(
                        state->modelService->actor.authorizationEpoch() + 1U);
                    if (wasOnline && !foreign && state->networkAvailable) {
                        ++relogons;
                        if (!check(reconnectOppositeEntry(),
                                "I4_same_principal_relogon_command39_admitted")) return false;
                        requireOnline = true;
                    }
                    break;
                case ReceiptPressure:
                    if (wasOnline && !foreign && state->networkAvailable) {
                        auto service = state->modelService;
                        if (!check(service->receiptPressure(), "production_receipt_array_filled")) return false;
                        bool callbackOk = false;
                        service->afterProtectedMutation = [&](ModelProtectionService& active) {
                            const auto epoch = active.service.coordinator.snapshot().reconnectEpoch;
                            callbackOk = active.receiptPressure();
                            active.service.restartCoordinator();
                            callbackOk = callbackOk && active.service.coordinator.snapshot().reconnectEpoch == epoch;
                            ++pressureRestarts;
                        };
                        (void)reconnectOppositeEntry();
                        service->afterProtectedMutation = {};
                        if (!check(callbackOk, "I4_active_command39_epoch_survives_real_eviction_restart")) return false;
                        requireOnline = true;
                    }
                    break;
                case AuthorityReadErrors: {
                    auto& service = state->modelService->service;
                    const auto authenticatedReleaseBypassesExternal = [&] {
                        // Stop is independently authoritative and deliberately
                        // precedes relogon admission reads during initialize.
                        // Authenticate that narrow reason anew; an arbitrary
                        // early refusal must still fail the actual-hit check.
                        const auto authority = agent::readWindowsBootstrapProtectionAuthority(service.store, true);
                        const auto current = service.coordinator.snapshot().record;
                        return authority.authenticated() && authority.state.loaded() &&
                            (authority.ownerStopRequested() || agent::windowsProtectionOwnerStopRequested(*authority.state.record) ||
                                agent::windowsProtectionMaintenanceReleaseRequested(*authority.state.record)) &&
                            current.generation == authority.state.record->generation && current.mode == authority.state.record->mode &&
                            !agent::protection::retainsReconnectProtection(current) &&
                            !service.native.requested && !service.native.connected && !service.native.global && !service.native.selective;
                    };
                    for (auto& fault : service.io.readErrors) {
                        const auto global = service.native.global.load(), selected = service.native.selective.load();
                        const auto arms = service.native.arms.load();
                        fault = agent::WindowsProtectionStateFileIoError::Unavailable;
                        service.restartCoordinator(false);
                        (void)service.coordinator.tick();
                        ++authorityFaults;
                        if (!check(service.native.global == global && service.native.selective == selected &&
                                service.native.arms == arms, "authority_read_error_keeps_native_state")) return false;
                        fault = agent::WindowsProtectionStateFileIoError::None;
                        (void)service.coordinator.tick();
                        (void)service.coordinator.initialize();
                    }
                    // An owned empty receipt root is valid authority too.
                    // The two independently protected external leaves must
                    // distinguish NotFound from actual read uncertainty.
                    service.native.reattachRootExists = true;
                    for (std::size_t file = 0U; file < service.native.reattachIo.readErrors.size(); ++file) {
                        auto& fault = service.native.reattachIo.readErrors[file];
                        const auto global = service.native.global.load(), selected = service.native.selective.load();
                        const auto arms = service.native.arms.load();
                        const auto nativeMode = service.native.mode.load();
                        const auto hits = service.native.reattachIo.perFileReadFaultHits[file].load();
                        fault = agent::WindowsUpdateAuthorizationFileIoError::Unavailable;
                        service.restartCoordinator(false);
                        (void)service.coordinator.tick();
                        const bool reached = service.native.reattachIo.perFileReadFaultHits[file] > hits;
                        if (reached) { ++authorityFaults; ++externalReceiptFaults; }
                        else {
                            if (!check(authenticatedReleaseBypassesExternal(),
                                    "external_unread_receipt_requires_authenticated_release")) return false;
                            ++externalReceiptReleaseBypasses;
                        }
                        if (!check(service.native.global == global && service.native.selective == selected &&
                                service.native.arms == arms && service.native.mode == nativeMode &&
                                (!reached || service.native.userReattachAuthorityUncertain()),
                                "external_receipt_read_error_keeps_native_state")) return false;
                        fault = agent::WindowsUpdateAuthorizationFileIoError::None;
                        (void)service.coordinator.tick();
                        (void)service.coordinator.initialize();
                    }
                    const auto global = service.native.global.load(), selected = service.native.selective.load();
                    const auto arms = service.native.arms.load();
                    const auto nativeMode = service.native.mode.load();
                    const auto rootHits = service.native.reattachRootFaultHits.load();
                    service.native.reattachRootAvailable = false;
                    service.restartCoordinator(false);
                    (void)service.coordinator.tick();
                    const bool rootReached = service.native.reattachRootFaultHits > rootHits;
                    if (rootReached) { ++authorityFaults; ++externalReceiptFaults; }
                    else {
                        if (!check(authenticatedReleaseBypassesExternal(),
                                "external_unread_root_requires_authenticated_release")) return false;
                        ++externalReceiptReleaseBypasses;
                    }
                    if (!check(service.native.global == global && service.native.selective == selected &&
                            service.native.arms == arms && service.native.mode == nativeMode &&
                            (!rootReached || service.native.userReattachAuthorityUncertain()),
                            "external_receipt_root_error_keeps_native_state")) return false;
                    service.native.reattachRootAvailable = true;
                    (void)service.coordinator.tick();
                    (void)service.coordinator.initialize();
                    syncModelProtection(state);
                    break;
                }
                case ClockLossReload: {
                    auto& service = state->modelService->service;
                    if (wasOnline && state->typedMode == Mode::Normal) {
                        ++clockReloads;
                        // Reproduce the real reservation-write failure that
                        // leaves journalReloadPending_, then lose the clock
                        // while that same live monotonic lease is reloaded.
                        service.io.writeErrors[0U] = agent::WindowsProtectionStateFileIoError::StorageFailure;
                        service.restartCoordinator(false);
                        service.io.writeErrors[0U] = agent::WindowsProtectionStateFileIoError::None;
                        (void)service.coordinator.tick();
                        service.native.clockTrusted = false;
                        service.native.elapsed += 44'000U;
                        (void)service.coordinator.tick();
                        if (!check(service.native.global, "I3_clock_loss_reload_keeps_original_44s_lease")) return false;
                        service.native.elapsed += 1'000U;
                        (void)service.coordinator.tick();
                        if (!check(!service.native.global && !service.native.selective,
                                "I3_clock_loss_reload_releases_at_original_45s")) return false;
                        service.native.clockTrusted = true;
                        syncModelProtection(state);
                        const auto terminal = service.reconnectStatus(state->modelService->actor,
                            service.coordinator.snapshot().record.generation);
                        if (!check(terminal.available && terminal.normalRequestReleased &&
                                terminal.phase == Phase::IdleOpen && terminal.observed == agent::ProtectionObservation::Open,
                                "I3_clock_loss_reload_has_authenticated_terminal_proof")) return false;
                        // This event advanced the service's virtual clock,
                        // not ten real seconds of the bridge's missing-health
                        // grace. Retire that old GUI presentation explicitly;
                        // deadline callback delivery has separate pipe rows.
                        controller.stop();
                        if (!check(waitFor([&] { return !controller.canDisconnect() && !controller.stopping(); }),
                                "I1_clock_loss_trace_Stop_settles")) return false;
                        stopped = true;
                    } else {
                        const auto global = service.native.global.load(), selected = service.native.selective.load();
                        service.native.clockTrusted = false;
                        (void)state->modelService->status();
                        service.native.clockTrusted = true;
                        if (!check(service.native.global == global && service.native.selective == selected,
                                "clock_uncertainty_status_keeps_native_state")) return false;
                    }
                    break;
                }
                case Maintenance:
                case Upgrade:
                case Downgrade: {
                    auto service = state->modelService;
                    if (wasOnline) {
                        const auto before = service->service.coordinator.snapshot().record;
                        const auto retained = service->mutate(agent::ProtectionOperation::DisconnectProtected,
                            {.expected = before.generation}, "model-maintenance-" + std::to_string(service->requests));
                        if (!check(retained.available && retained.error == agent::protection::ProtectionError::None,
                                "maintenance_begins_with_real_retained_command39")) return false;
                    }
                    if (!check(service->maintenance(event == Downgrade), "I1_maintenance_restart_no_request_no_rearm")) return false;
                    ++maintenanceRestarts;
                    syncModelProtection(state);
                    controller.stop();
                    stopped = true;
                    if (!check(waitFor([&] { return !controller.canDisconnect() && !controller.stopping(); }),
                            "maintenance_gui_Stop_settles")) return false;
                    // A downgrade has an explicit capability refusal until
                    // upgrade restores command 39. Existing OldService traces
                    // independently prove a refusal keeps a working tunnel.
                    state->refuseProtectedDisconnect = event == Downgrade;
                    break;
                }
                case EventCount: break;
                }
                // The core's own bounded recovery of a lost reply takes about eight seconds.
                if (requireOnline && !check(waitForWithService([&] { return controller.online(); }, *state->modelService, 15000),
                        "I4_requested_reconnect_Online")) return false;
                if (!check(waitFor([&] { return !app::agentCallInFlight() && !controller.clientLifecycleBusy(); }), "event_quiescent")) return false;
                controller.refreshProtectionStatus();
                if (!check(waitFor([&] { auto* p = qobject_cast<app::ProtectionController*>(controller.protectionController());
                        return p && !p->busy() && !p->refreshing(); }), "status_settled")) return false;
                controller.pollHealthForTesting();
                if (!check(!stopped || (!state->protection && !controller.connectionRequestedForTesting()), "I1_no_rearm_after_Stop")) return false;
                if (!check(state->typedMode != Mode::NoBlocking || !state->protection, "I2_NoBlocking_no_global_BLOCK")) return false;
                if (!check(!stopped || controller.connectionState() == QStringLiteral("Disconnected"), "I1_stopped_GUI_Disconnected")) return false;
                ++steps;
            }
            // Every trace ends with an independent liveness probe. A release
            // must not leave stale reconnect state that refuses the next Start.
            controller.stop();
            if (!check(waitFor([&] { return !controller.canDisconnect() && !controller.stopping(); }) &&
                    !state->protection, "I1_trace_final_Stop")) return false;
            state->networkAvailable = true;
            state->networkChanged = true;
            controller.processNetworkChangeForTesting();
            controller.setForeignVpnSourceForTesting([] { return QString{}; });
            controller.start();
            if (!check(waitFor([&] { return controller.online(); }), "I4_Start_after_release")) return false;
            controller.stop();
            if (!check(waitFor([&] { return !controller.canDisconnect() && !controller.stopping(); }) &&
                    !state->protection, "I1_final_cleanup")) return false;
            ++sequences;
            serviceTimerTicks += state->modelService->serviceTimerTicks;
            return true;
        };
        const auto replay = qEnvironmentVariable("DEVOUR_GUI_MODEL_REPLAY");
        if (!replay.isEmpty()) {
            std::vector<Event> events;
            auto serialized = replay;
            serialized.replace(QStringLiteral("->"), QStringLiteral(","));
            for (const auto& token : serialized.split(',', Qt::SkipEmptyParts)) {
                const auto name = token.trimmed();
                const auto found = std::find_if(names, names + EventCount,
                    [&](const auto* candidate) { return name == QString::fromLatin1(candidate); });
                QVERIFY2(found != names + EventCount, qPrintable(QStringLiteral("Unknown GUI replay event: ") + name));
                events.push_back(static_cast<Event>(found - names));
            }
            const auto requestedMode = qEnvironmentVariableIntValue("DEVOUR_GUI_MODEL_MODE");
            const auto mode = requestedMode == 3 ? Mode::Strict : requestedMode == 4 ? Mode::NoBlocking : Mode::Normal;
            QVERIFY2(run(events, mode), qPrintable(failure));
            qInfo().noquote() << QStringLiteral("GUI_MODEL_REPLAY mode=%1 sequences=%2 steps=%3 predicates=%4 elapsedMs=%5 serviceTimerTicks=%6")
                .arg(static_cast<unsigned>(mode)).arg(sequences).arg(steps).arg(predicates).arg(elapsed.elapsed()).arg(serviceTimerTicks);
            return;
        }
        for (const auto mode : {Mode::Normal, Mode::Strict, Mode::NoBlocking}) {
            QVERIFY2(run({}, mode), qPrintable(failure));
            for (unsigned first = 0U; first < EventCount; ++first) {
                QVERIFY2(run({static_cast<Event>(first)}, mode), qPrintable(failure));
                for (unsigned second = 0U; second < EventCount; ++second)
                    QVERIFY2(run({static_cast<Event>(first), static_cast<Event>(second)}, mode), qPrintable(failure));
            }
            for (const auto seed : Seeds) {
                std::mt19937 random(seed);
                std::vector<Event> events;
                for (unsigned index = 0U; index < RandomLength; ++index)
                    events.push_back(static_cast<Event>(random() % EventCount));
                QVERIFY2(run(events, mode), qPrintable(failure));
            }
            // Preserve the exact G random event corpus as well as all G
            // depth-two prefixes when adding H's larger event alphabet.
            for (const auto seed : BaselineSeeds) {
                std::mt19937 random(seed);
                std::vector<Event> events;
                for (unsigned index = 0U; index < RandomLength; ++index)
                    events.push_back(static_cast<Event>(random() % BaselineEventCount));
                QVERIFY2(run(events, mode), qPrintable(failure));
            }
        }
        QVERIFY(relogons > 0U && pressureRestarts > 0U && authorityFaults > 0U && maintenanceRestarts > 0U && clockReloads > 0U && externalReceiptFaults > 0U);
        for (unsigned event = 0U; event < EventCount; ++event) QVERIFY(eventHits[event] > 0U);
        qInfo().noquote() << QStringLiteral("GUI_MODEL depth=%1 alphabet=%2 modes=3 seeds=04680001,04680017,0468c0de,0468ffff baselineSeeds=04670001,04670017,0467c0de,0467ffff baselineAlphabet=16 randomLength=%3 sequences=%4 completedSteps=%5 predicates=%6 finalLivenessProbes=%4 violations=0 elapsedMs=%7 relogons=%8 pressureRestarts=%9 authorityFaults=%10 maintenanceRestarts=%11 clockReloads=%12 acceptedModes=%13 refusedModes=%14 serviceTimerTicks=%15 externalReceiptFaults=%16 externalReceiptReleaseBypasses=%17 productionCoordinator=1 productionVpnBridge=1 productionReattachReceiptStore=1")
            .arg(Depth).arg(EventCount).arg(RandomLength).arg(sequences).arg(steps).arg(predicates).arg(elapsed.elapsed())
            .arg(relogons).arg(pressureRestarts).arg(authorityFaults).arg(maintenanceRestarts).arg(clockReloads)
            .arg(acceptedModes).arg(refusedModes).arg(serviceTimerTicks).arg(externalReceiptFaults).arg(externalReceiptReleaseBypasses);
#endif
    }

    void reconnectWithEntryPoolStopsAppliesAndRestarts()
    {
        auto state = std::make_shared<State>();
        VpnAgent agent(state);
        app::ApplicationController controller({
            {"entry-a", "entry-a", "trojan", 0, "domain-a"},
            {"entry-b", "entry-b", "trojan", 1, "domain-b"}}, failover::FailoverPolicy{});
        controller.setPrototypeAgentForTesting(agent);
        QVERIFY(controller.setEntryPool({QStringLiteral("entry-a")}));
        controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QCOMPARE(controller.activeCandidateId(), QStringLiteral("entry-a"));
        QVERIFY(applyProtectionMode(controller, agent::protection::ProtectionMode::NoBlocking));

        QVERIFY(controller.reconnectWithEntryPool({QStringLiteral("entry-b")}));
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QCOMPARE(controller.activeCandidateId(), QStringLiteral("entry-b"));
        QCOMPARE(controller.eligibleCandidateCount(), 1);
        QVERIFY(controller.routePreferenceError().isEmpty());
        {
            const std::lock_guard lock(state->mutex);
            QCOMPARE(state->connectionOperations,
                (std::vector<std::string>{"connect:entry-a", "disconnect", "connect:entry-b"}));
        }
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect(), 3000);
    }

    void reconnectWithEntryPoolRejectsUnknownEntryBeforeStopping()
    {
        auto state = std::make_shared<State>();
        VpnAgent agent(state);
        app::ApplicationController controller({
            {"entry-a", "entry-a", "trojan", 0, "domain-a"},
            {"entry-b", "entry-b", "trojan", 1, "domain-b"}}, failover::FailoverPolicy{});
        controller.setPrototypeAgentForTesting(agent);
        QVERIFY(controller.setEntryPool({QStringLiteral("entry-a")}));
        controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QVERIFY(applyProtectionMode(controller, agent::protection::ProtectionMode::NoBlocking));
        const auto generation = controller.requestGenerationForTesting();

        QVERIFY(!controller.reconnectWithEntryPool({QStringLiteral("entry-b"), QStringLiteral("unknown-entry")}));
        QCOMPARE(controller.routePreferenceError(), QStringLiteral("unknown_entry"));
        QVERIFY(controller.online());
        QCOMPARE(controller.activeCandidateId(), QStringLiteral("entry-a"));
        QCOMPARE(controller.eligibleCandidateCount(), 1);
        QCOMPARE(controller.requestGenerationForTesting(), generation);
        QVERIFY(controller.connectionRequestedForTesting());
        {
            const std::lock_guard lock(state->mutex);
            QCOMPARE(state->connectionOperations, (std::vector<std::string>{"connect:entry-a"}));
        }
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect(), 3000);
    }

    void reconnectWithEntryPoolRefusesRestrictedPolicyWithoutStopping()
    {
        auto state = std::make_shared<State>();
        state->policyRefreshEnabled = true;
        state->operatorCandidates = {
            {"entry-a", "entry-a", "trojan", 0, "domain-a"},
            {"entry-b", "entry-b", "trojan", 1, "domain-b"}};
        Fixture fixture(false, state);
        auto& controller = fixture.controller;
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy(), 3000);
        QVERIFY(controller.setEntryPool({QStringLiteral("entry-a")}));
        controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QVERIFY(applyProtectionMode(controller, agent::protection::ProtectionMode::NoBlocking));
        state->policyRestricted = true;
        controller.refreshClientPolicy();
        QTRY_VERIFY_WITH_TIMEOUT(controller.clientPolicyRestricted(), 3000);
        const auto generation = controller.requestGenerationForTesting();

        QVERIFY(!controller.reconnectWithEntryPool({QStringLiteral("entry-b")}));
        QCOMPARE(controller.routePreferenceError(), QStringLiteral("client_policy_restricted"));
        QVERIFY(controller.online());
        QVERIFY(controller.canDisconnect());
        QVERIFY(controller.connectionRequestedForTesting());
        QCOMPARE(controller.activeCandidateId(), QStringLiteral("entry-a"));
        QCOMPARE(controller.eligibleCandidateCount(), 1);
        QCOMPARE(controller.requestGenerationForTesting(), generation);
        const std::lock_guard lock(state->mutex);
        QCOMPARE(state->connectionOperations, (std::vector<std::string>{"connect:entry-a"}));
    }

    void reconnectWithEntryPoolKeepsProtection_data()
    {
        protectionModeRows();
    }

    void reconnectWithEntryPoolKeepsProtection()
    {
        QFETCH(QString, mode);
        auto state = std::make_shared<State>();
        VpnAgent agent(state);
        app::ApplicationController controller({
            {"entry-a", "entry-a", "trojan", 0, "domain-a"},
            {"entry-b", "entry-b", "trojan", 1, "domain-b"}}, failover::FailoverPolicy{});
        controller.setPrototypeAgentForTesting(agent);
        QVERIFY(controller.setEntryPool({QStringLiteral("entry-a")}));
        controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QVERIFY(applyProtectionMode(controller, protectionMode(mode)));

        QVERIFY(controller.reconnectWithEntryPool({QStringLiteral("entry-b")}));
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QVERIFY(controller.routePreferenceError().isEmpty());
        QVERIFY(controller.canDisconnect());
        QVERIFY(controller.connectionRequestedForTesting());
        QCOMPARE(controller.activeCandidateId(), QStringLiteral("entry-b"));
        QCOMPARE(controller.eligibleCandidateCount(), 1);
        QCOMPARE(state->protectionReleases.load(), 0);
        QVERIFY(state->protection);
        QVERIFY(!state->protectionLostDuringReconnect);
        {
            const std::lock_guard lock(state->mutex);
            QCOMPARE(state->connectionOperations,
                (std::vector<std::string>{"connect:entry-a", "disconnect", "connect:entry-b"}));
        }
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect(), 3000);
        QCOMPARE(state->protectionReleases.load(), 1);
        QVERIFY(!state->protection);
    }

    void liveReconnectRefusesUnconfirmedProtectionWithoutStopping_data()
    {
        QTest::addColumn<bool>("protocolChange");
        QTest::addColumn<QString>("protectionState");
        // In-process protection (no service) is owned by this controller, so
        // an unknown or stale no_blocking snapshot is not a refusal reason;
        // a mode change in flight is. The service path reads the service.
        QTest::newRow("entry_pool_pending_mode_mutation") << false << QStringLiteral("pending_mode_mutation");
        QTest::newRow("protocol_pending_mode_mutation") << true << QStringLiteral("pending_mode_mutation");
    }

    void liveReconnectRefusesUnconfirmedProtectionWithoutStopping()
    {
        QFETCH(bool, protocolChange);
        QFETCH(QString, protectionState);
        auto state = std::make_shared<State>();
        VpnAgent agent(state);
        auto protectionNow = std::chrono::steady_clock::now();
        app::ApplicationController controller({
            {"entry-a", "entry-a", "trojan", 0, "domain-a"},
            {"entry-b", "entry-b", "vmess", 1, "domain-b"}}, failover::FailoverPolicy{});
        controller.configureProtectionController({.steadyNow = [&protectionNow] { return protectionNow; }});
        controller.setPrototypeAgentForTesting(agent);
        if (protocolChange) QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        else QVERIFY(controller.setEntryPool({QStringLiteral("entry-a")}));
        controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        auto* protection = qobject_cast<app::ProtectionController*>(controller.protectionController());
        QVERIFY(protection);
        if (protectionState != QStringLiteral("unknown")) {
            QVERIFY(applyProtectionMode(controller, agent::protection::ProtectionMode::NoBlocking));
            if (protectionState == QStringLiteral("stale")) {
                // Expire the real freshness fence without waiting for timers
                // or changing the last confirmed no_blocking projection.
                protectionNow += 4s;
            } else {
                // Hold dispatch to model an asynchronous service mutation.
                // Its reply has not changed the last no_blocking snapshot.
                QVERIFY(QObject::disconnect(protection, &app::ProtectionController::mutationRequested,
                    &controller, nullptr));
                QSignalSpy mutations(protection, &app::ProtectionController::mutationRequested);
                QVERIFY(protection->requestProtectionMode(QStringLiteral("normal")));
                QCOMPARE(mutations.size(), 1);
                QCOMPARE(mutations.front().at(1).value<agent::ProtectionMutation>().mode,
                    agent::protection::ProtectionMode::Normal);
                QVERIFY(protection->available());
                QVERIFY(protection->busy());
            }
        }
        QCOMPARE(protection->mode(), QStringLiteral("no_blocking"));
        if (protectionState != QStringLiteral("pending_mode_mutation")) {
            QVERIFY(!protection->available());
            QVERIFY(!protection->busy());
        }
        const auto generation = controller.requestGenerationForTesting();
        const auto protocolPin = controller.managedProtocolPin();

        const bool accepted = protocolChange
            ? controller.reconnectWithProtocol(QStringLiteral("vmess"))
            : controller.reconnectWithEntryPool({QStringLiteral("entry-b")});
        QVERIFY(!accepted);
        QCOMPARE(controller.routePreferenceError(), QStringLiteral("connection_locked"));
        QVERIFY(controller.online());
        QVERIFY(controller.canDisconnect());
        QVERIFY(controller.connectionRequestedForTesting());
        QCOMPARE(controller.activeCandidateId(), QStringLiteral("entry-a"));
        QCOMPARE(controller.managedProtocolPin(), protocolPin);
        QCOMPARE(controller.eligibleCandidateCount(), 1);
        QCOMPARE(controller.requestGenerationForTesting(), generation);
        {
            const std::lock_guard lock(state->mutex);
            QCOMPARE(state->connectionOperations, (std::vector<std::string>{"connect:entry-a"}));
        }
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect(), 3000);
    }

    void reconnectWithEntryPoolRefusesIneligibleConstraintsWithoutStopping_data()
    {
        QTest::addColumn<QString>("protocolPin");
        QTest::addColumn<QStringList>("pool");
        QTest::addColumn<bool>("constrainExit");
        QTest::newRow("protocol_pin") << QStringLiteral("trojan")
            << QStringList{QStringLiteral("entry-b")} << false;
        QTest::newRow("selected_exit") << QString{}
            << QStringList{QStringLiteral("entry-c")} << true;
        // Each constraint alone admits one requested entry, but their
        // intersection admits neither. Reconnect must preserve both.
        QTest::newRow("protocol_pin_and_selected_exit") << QStringLiteral("trojan")
            << QStringList{QStringLiteral("entry-b"), QStringLiteral("entry-c")} << true;
    }

    void reconnectWithEntryPoolRefusesIneligibleConstraintsWithoutStopping()
    {
        QFETCH(QString, protocolPin);
        QFETCH(QStringList, pool);
        QFETCH(bool, constrainExit);
        auto state = std::make_shared<State>();
        state->operatorCandidates = {
            {"entry-a", "entry-a", "trojan", 0, "domain-a"},
            {"entry-b", "entry-b", "vmess", 1, "domain-b"},
            {"entry-c", "entry-c", "trojan", 2, "domain-c"}};
        if (constrainExit) state->currentExitEntries = {"entry-a", "entry-b"};
        Fixture fixture(false, state);
        auto& controller = fixture.controller;
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy() &&
            controller.exits().value(QStringLiteral("available")).toBool(), 3000);
        QVERIFY(controller.setManagedProtocolPin(protocolPin));
        QVERIFY(controller.setEntryPool({QStringLiteral("entry-a")}));
        controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QVERIFY(applyProtectionMode(controller, agent::protection::ProtectionMode::NoBlocking));
        const auto generation = controller.requestGenerationForTesting();

        QVERIFY(!controller.reconnectWithEntryPool(pool));
        QCOMPARE(controller.routePreferenceError(), QStringLiteral("no_eligible_candidate"));
        QVERIFY(controller.online());
        QVERIFY(controller.canDisconnect());
        QVERIFY(controller.connectionRequestedForTesting());
        QCOMPARE(controller.activeCandidateId(), QStringLiteral("entry-a"));
        QCOMPARE(controller.managedProtocolPin(), protocolPin);
        QCOMPARE(controller.eligibleCandidateCount(), 1);
        QCOMPARE(controller.requestGenerationForTesting(), generation);
        const std::lock_guard lock(state->mutex);
        QCOMPARE(state->connectionOperations, (std::vector<std::string>{"connect:entry-a"}));
    }

    void reconnectWithProtocolKeepsProtection_data()
    {
        protectionModeRows();
    }

    void reconnectWithProtocolKeepsProtection()
    {
        QFETCH(QString, mode);
        auto state = std::make_shared<State>();
        VpnAgent agent(state);
        app::ApplicationController controller({
            {"entry-a", "entry-a", "trojan", 0, "domain-a"},
            {"entry-b", "entry-b", "vmess", 1, "domain-b"}}, failover::FailoverPolicy{});
        controller.setPrototypeAgentForTesting(agent);
        QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QVERIFY(applyProtectionMode(controller, protectionMode(mode)));

        QVERIFY(controller.reconnectWithProtocol(QStringLiteral("vmess")));
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QVERIFY(controller.routePreferenceError().isEmpty());
        QVERIFY(controller.canDisconnect());
        QVERIFY(controller.connectionRequestedForTesting());
        QCOMPARE(controller.activeCandidateId(), QStringLiteral("entry-b"));
        QCOMPARE(controller.managedProtocolPin(), QStringLiteral("vmess"));
        QCOMPARE(controller.eligibleCandidateCount(), 1);
        QCOMPARE(state->protectionReleases.load(), 0);
        QVERIFY(state->protection);
        QVERIFY(!state->protectionLostDuringReconnect);
        {
            const std::lock_guard lock(state->mutex);
            QCOMPARE(state->connectionOperations,
                (std::vector<std::string>{"connect:entry-a", "disconnect", "connect:entry-b"}));
        }
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect(), 3000);
        QCOMPARE(state->protectionReleases.load(), 1);
        QVERIFY(!state->protection);
    }

    void reconnectWithProtocolNoBlockingStopsAppliesAndRestarts()
    {
        auto state = std::make_shared<State>();
        VpnAgent agent(state);
        app::ApplicationController controller({
            {"entry-a", "entry-a", "trojan", 0, "domain-a"},
            {"entry-b", "entry-b", "vmess", 1, "domain-b"}}, failover::FailoverPolicy{});
        controller.setPrototypeAgentForTesting(agent);
        QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QVERIFY(applyProtectionMode(controller, agent::protection::ProtectionMode::NoBlocking));

        QVERIFY(controller.reconnectWithProtocol(QStringLiteral("vmess")));
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QCOMPARE(controller.activeCandidateId(), QStringLiteral("entry-b"));
        QCOMPARE(controller.managedProtocolPin(), QStringLiteral("vmess"));
        QCOMPARE(controller.eligibleCandidateCount(), 1);
        QVERIFY(controller.routePreferenceError().isEmpty());
        {
            const std::lock_guard lock(state->mutex);
            QCOMPARE(state->connectionOperations,
                (std::vector<std::string>{"connect:entry-a", "disconnect", "connect:entry-b"}));
        }
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect(), 3000);
    }

    void deferredExitWaitsForProofFromTheReplacementPath()
    {
        using namespace agent::protection;
        auto state = std::make_shared<State>();
        state->operatorCandidates = {{"entry-a", "entry-a", "trojan", 0, "domain-a"},
            {"entry-b", "entry-b", "vmess", 1, "domain-b"}};
        state->currentExitEntries = {"entry-a", "entry-b"};
        state->otherExitEntries = {"entry-b"};
        Fixture fixture(false, state);
        auto& controller = fixture.controller;
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy() &&
            controller.exits().value(QStringLiteral("available")).toBool(), 3000);
        controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QCOMPARE(controller.activeCandidateId(), QStringLiteral("entry-a"));
        QVERIFY(applyProtectionMode(controller, ProtectionMode::Normal));

        auto* protection = qobject_cast<app::ProtectionController*>(controller.protectionController());
        QVERIFY(protection);
        QVERIFY(QObject::disconnect(protection, &app::ProtectionController::mutationRequested, &controller, nullptr));
        agent::ProtectionMutation mutation;
        quint64 context = 0U;
        quint64 sequence = 0U;
        connect(protection, &app::ProtectionController::mutationRequested, &controller,
            [&](agent::ProtectionOperation, agent::ProtectionMutation request, QString, quint64 generation, quint64 receipt) {
                mutation = request;
                context = generation;
                sequence = receipt;
            });
        QVERIFY(protection->requestProtectionMode(QStringLiteral("no_blocking")));
        QVERIFY(protection->busy());
        controller.selectExit(QStringLiteral("fr"));
        QTRY_VERIFY_WITH_TIMEOUT(!controller.homeActionError().isEmpty(), 3000);
        const auto deferred = controller.homeActionError();
        QCOMPARE(controller.activeCandidateId(), QStringLiteral("entry-a"));
        QVERIFY(protection->applyStatus({.available = true, .mode = ProtectionMode::Normal,
            .phase = ProtectionPhase::OnlineProtected, .generation = mutation.expected,
            .capabilities = {.status = true, .mode = true}, .observed = agent::ProtectionObservation::Protected,
            .error = ProtectionError::None},
            context, sequence));

        controller.submitHealthSampleForTesting(failover::HealthSnapshot::hardFailureSample());
        QTRY_VERIFY_WITH_TIMEOUT(controller.online() && controller.activeCandidateId() == QStringLiteral("entry-b"), 3000);
        QCOMPARE(controller.homeActionError(), deferred);

        auto observation = failover::HealthSnapshot::online();
        observation.probeFresh = true;
        observation.actualExitRegion = "de";
        controller.submitHealthSampleForTesting(observation);
        QCOMPARE(controller.homeActionError(), deferred);
        observation.actualExitRegion = "fr";
        controller.submitHealthSampleForTesting(observation);
        QVERIFY(controller.homeActionError().isEmpty());
    }

    void reconnectAllPathsKeepProtectionOnSuccessAndFailure_data()
    {
        reconnectPathRows(true);
    }

    void reconnectAllPathsKeepProtectionOnSuccessAndFailure()
    {
        QFETCH(QString, mode);
        QFETCH(QString, path);
        QFETCH(bool, failConnect);
        auto state = std::make_shared<State>();
        state->operatorCandidates = {
            {"entry-a", "entry-a", "trojan", 0, "domain-a"},
            {"entry-b", "entry-b", "vmess", 1, "domain-b"}};
        state->otherExitEntries = {"entry-b"};
        Fixture fixture(false, state);
        auto& controller = fixture.controller;
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy() &&
            controller.exits().value(QStringLiteral("available")).toBool(), 3000);
        if (path == QStringLiteral("entry")) QVERIFY(controller.setEntryPool({QStringLiteral("entry-a")}));
        if (path == QStringLiteral("protocol")) QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QCOMPARE(controller.activeCandidateId(), QStringLiteral("entry-a"));
        QVERIFY(applyProtectionMode(controller, protectionMode(mode)));
        state->failConnect = failConnect;

        applyReconnect(controller, path);
        if (failConnect) {
            QTRY_COMPARE_WITH_TIMEOUT(controller.connectionState(), QStringLiteral("OfflineProtected"), 3000);
            QVERIFY(!controller.online());
        } else {
            const auto expected = path == QStringLiteral("split") ? QStringLiteral("entry-a") : QStringLiteral("entry-b");
            QTRY_VERIFY_WITH_TIMEOUT(controller.online() && controller.activeCandidateId() == expected, 3000);
            QVERIFY(controller.routePreferenceError().isEmpty());
            QVERIFY(controller.homeActionError().isEmpty());
        }
        QCOMPARE(state->protectionReleases.load(), 0);
        QVERIFY(state->protection);
        QVERIFY(!state->protectionLostDuringReconnect);
        {
            const std::lock_guard lock(state->mutex);
            QVERIFY(state->attempted.size() >= 2U);
            QVERIFY(std::ranges::find(state->connectionOperations, "disconnect") != state->connectionOperations.end());
        }
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 3000);
        QCOMPARE(state->protectionReleases.load(), 1);
        QVERIFY(!state->protection);
    }

    void stopDuringReconnectTeardownWins_data()
    {
        reconnectPathRows(false);
    }

    void stopDuringReconnectTeardownWins()
    {
        QFETCH(QString, mode);
        QFETCH(QString, path);
        auto state = std::make_shared<State>();
        state->operatorCandidates = {
            {"entry-a", "entry-a", "trojan", 0, "domain-a"},
            {"entry-b", "entry-b", "vmess", 1, "domain-b"}};
        state->otherExitEntries = {"entry-b"};
        Fixture fixture(false, state);
        auto& controller = fixture.controller;
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy() &&
            controller.exits().value(QStringLiteral("available")).toBool(), 3000);
        if (path == QStringLiteral("entry")) QVERIFY(controller.setEntryPool({QStringLiteral("entry-a")}));
        if (path == QStringLiteral("protocol")) QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QVERIFY(applyProtectionMode(controller, protectionMode(mode)));
        state->holdDisconnect = true;
        bool explicitStopDelivered = false;
        QTimer stopDuringTeardown;
        stopDuringTeardown.setInterval(1);
        connect(&stopDuringTeardown, &QTimer::timeout, &controller, [&] {
            if (!state->disconnectEntered.load()) return;
            stopDuringTeardown.stop();
            explicitStopDelivered = true;
            controller.stop();
            {
                const std::lock_guard lock(state->mutex);
                state->releaseDisconnect = true;
            }
            state->changed.notify_all();
        });
        stopDuringTeardown.start();

        applyReconnect(controller, path);
        QTRY_VERIFY_WITH_TIMEOUT(explicitStopDelivered, 3000);
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 3000);
        QVERIFY(!controller.online());
        QVERIFY(!controller.connectionRequestedForTesting());
        QCOMPARE(controller.connectionState(), QStringLiteral("Disconnected"));
        QCOMPARE(state->protectionReleases.load(), 1);
        QVERIFY(!state->protection);
        {
            const std::lock_guard lock(state->mutex);
            QCOMPARE(state->connectionOperations,
                (std::vector<std::string>{"connect:entry-a", "disconnect"}));
        }
        // Cross the split policy coalescing interval: no stale timer may
        // resurrect an explicit Stop after its nested native call completes.
        QTest::qWait(path == QStringLiteral("split") ? 800 : 25);
        QVERIFY(!controller.online());
        const std::lock_guard lock(state->mutex);
        QCOMPARE(state->attempted, (std::vector<std::string>{"entry-a"}));
    }

    void ownerReleaseBypassesHeldReconnectCall_data()
    {
        QTest::addColumn<QString>("mode");
        QTest::addColumn<bool>("newConnect");
        QTest::addColumn<bool>("cancel");
        QTest::addColumn<int>("cleanupError");
        for (const auto* mode : {"normal", "strict", "no_blocking"})
            for (const bool newConnect : {false, true})
                for (const bool cancel : {false, true})
                    QTest::newRow((QByteArray(mode) + (newConnect ? "_new_connect" : "_command39") +
                        (cancel ? "_cancel" : "_stop")).constData())
                        << QString::fromLatin1(mode) << newConnect << cancel << 0;
        for (const auto* mode : {"normal", "strict"})
            for (const auto error : {agent::protection::ProtectionError::CleanupRequired,
                agent::protection::ProtectionError::DurableWriteRequired})
                QTest::newRow((QByteArray(mode) + "_command39_stop_debt_" +
                    QByteArray::number(static_cast<int>(error))).constData())
                    << QString::fromLatin1(mode) << false << false << static_cast<int>(error);
    }

    void ownerReleaseBypassesHeldReconnectCall()
    {
        QFETCH(QString, mode);
        QFETCH(bool, newConnect);
        QFETCH(bool, cancel);
        QFETCH(int, cleanupError);
        auto state = std::make_shared<State>();
        state->typedProtection = true;
        state->typedMode = protectionMode(mode);
        state->typedReleaseError = static_cast<agent::protection::ProtectionError>(cleanupError);
        state->operatorCandidates = {{"entry-a", "entry-a", "trojan", 0, "domain-a"},
            {"entry-b", "entry-b", "vmess", 1, "domain-b"}};
        Fixture fixture(false, state);
        auto& controller = fixture.controller;
        controller.setSessionControlClientFactory([state] { return std::make_unique<LocalClient>(state); });
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy(), 3000);
        QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QVERIFY(applyProtectionMode(controller, state->typedMode));
        state->holdDisconnect = !newConnect;
        state->holdConnect = newConnect;
        bool delivered = false;
        bool releasedBeforeOldCall = false;
        qint64 stopMilliseconds = -1;
        QTimer stopTimer;
        stopTimer.setInterval(1);
        connect(&stopTimer, &QTimer::timeout, &controller, [&] {
            if (!(newConnect ? state->newConnectEntered.load() : state->protectedCommandEntered.load())) return;
            stopTimer.stop();
            delivered = true;
            QElapsedTimer elapsed;
            elapsed.start();
            if (cancel) controller.cancelConnection();
            else controller.stop();
            stopMilliseconds = elapsed.elapsed();
            releasedBeforeOldCall = state->ownerReleased && !state->protection;
            {
                const std::lock_guard lock(state->mutex);
                // The slow command/engine call has not been permitted to
                // finish when the owner release is already authenticated.
                releasedBeforeOldCall = releasedBeforeOldCall &&
                    !state->releaseDisconnect && !state->releaseConnect;
                state->releaseDisconnect = true;
                state->releaseConnect = true;
            }
            state->changed.notify_all();
        });
        stopTimer.start();
        (void)controller.reconnectWithProtocol(QStringLiteral("vmess"));
        QVERIFY(delivered);
        QVERIFY(releasedBeforeOldCall);
        QVERIFY2(stopMilliseconds >= 0 && stopMilliseconds < 2000,
            qPrintable(QStringLiteral("Independent owner release took %1 ms").arg(stopMilliseconds)));
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 3000);
        QCOMPARE(controller.connectionState(), QStringLiteral("Disconnected"));
        QVERIFY(!controller.connectionRequestedForTesting());
        QVERIFY(!state->protection);
        QCOMPARE(state->protectionReleases.load(), 1);
        const auto attempts = state->attempted.size();
        QTest::qWait(300);
        controller.pollHealthForTesting();
        QVERIFY(!state->protection);
        QCOMPARE(state->attempted.size(), attempts);
        QCOMPARE(state->protectionReleases.load(), 1);
    }

    void ownerStopAfterLostReplyUsesProtectionPipeFirst_data()
    {
        QTest::addColumn<QString>("mode");
        QTest::addColumn<bool>("lostConnectReply");
        for (const auto* mode : {"no_blocking", "normal", "strict"})
            for (const bool lostConnectReply : {false, true})
                QTest::newRow((QByteArray(mode) + (lostConnectReply ? "_connect" : "_command39")).constData())
                    << QString::fromLatin1(mode) << lostConnectReply;
    }

    void ownerStopAfterLostReplyUsesProtectionPipeFirst()
    {
        QFETCH(QString, mode);
        QFETCH(bool, lostConnectReply);
        auto state = std::make_shared<State>();
        state->typedProtection = true;
        state->typedMode = protectionMode(mode);
        state->operatorCandidates = {{"entry-a", "entry-a", "trojan", 0, "domain-a"},
            {"entry-b", "entry-b", "vmess", 1, "domain-b"}};
        Fixture fixture(false, state);
        auto& controller = fixture.controller;
        controller.setSessionControlClientFactory([state] { return std::make_unique<LocalClient>(state); });
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy(), 3000);
        QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QVERIFY(applyProtectionMode(controller, state->typedMode));
        state->loseConnectReply = lostConnectReply;
        state->loseProtectedDisconnectReply = !lostConnectReply;
        (void)controller.reconnectWithProtocol(QStringLiteral("vmess"));
        QVERIFY(state->serviceOperationHeldAfterLostReply);
        QVERIFY(!app::agentCallInFlight());
        // The service is still busy, although the GUI has received a transport
        // failure. Its primary Status would be unavailable until that work ends.
        state->traceOwnerStop = true;
        QElapsedTimer elapsed;
        elapsed.start();
        controller.stop();
        QVERIFY(elapsed.elapsed() < 2000);
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 3000);
        QCOMPARE(controller.connectionState(), QStringLiteral("Disconnected"));
        QVERIFY(!state->protection);
        QVERIFY(!controller.connectionRequestedForTesting());
        {
            const std::lock_guard lock(state->mutex);
            QCOMPARE(state->ownerStopOperations,
                (std::vector<std::string>{"protection-status", "owner-release"}));
        }
        const auto attempts = state->attempted.size();
        controller.pollHealthForTesting();
        QTest::qWait(100);
        QCOMPARE(state->attempted.size(), attempts);
        QVERIFY(!state->protection);
        QCOMPARE(state->protectionReleases.load(), 1);
    }

    void unavailableOwnerStatusNeverGuessesLegacyStop()
    {
        auto state = std::make_shared<State>();
        state->ownerReleaseStatusUnavailable = true;
        Fixture fixture(true, state);
        auto& controller = fixture.controller;
#ifdef _WIN32
        QTRY_VERIFY_WITH_TIMEOUT(controller.serviceSessionDiscoveryPending() && controller.stopRetryAvailable() &&
            controller.canDisconnect(), 3000);
#else
        QTRY_VERIFY_WITH_TIMEOUT(!controller.serviceSessionDiscoveryPending() && controller.canDisconnect(), 3000);
#endif
        state->traceOwnerStop = true;
        QVERIFY(!controller.disconnectServiceAndConfirm());
        const std::lock_guard lock(state->mutex);
        QCOMPARE(state->ownerStopOperations, (std::vector<std::string>{"protection-status"}));
        QVERIFY(state->survivingSession);
    }

    void explicitOwnerStatusCapabilityRefusalAllowsLegacyStop()
    {
        Fixture fixture(true);
        auto& controller = fixture.controller;
#ifdef _WIN32
        QTRY_VERIFY_WITH_TIMEOUT(controller.serviceSessionDiscoveryPending() && controller.stopRetryAvailable() &&
            controller.canDisconnect(), 3000);
#else
        QTRY_VERIFY_WITH_TIMEOUT(!controller.serviceSessionDiscoveryPending() && controller.canDisconnect(), 3000);
#endif
        fixture.state->traceOwnerStop = true;
        QVERIFY(controller.disconnectServiceAndConfirm());
        const std::lock_guard lock(fixture.state->mutex);
        QCOMPARE(fixture.state->ownerStopOperations,
            (std::vector<std::string>{"protection-status", "legacy-disconnect", "legacy-release"}));
        QVERIFY(!fixture.state->survivingSession);
    }

#if defined(_WIN32) || defined(WIN32)
    void normalReleasedReconnectSnapshotKeepsGuiIntent_data()
    {
        QTest::addColumn<bool>("duringConnect");
        QTest::addColumn<int>("cleanupError");
        for (const auto error : {agent::protection::ProtectionError::None,
            agent::protection::ProtectionError::CleanupRequired, agent::protection::ProtectionError::DurableWriteRequired}) {
            const auto suffix = QByteArray::number(static_cast<int>(error));
            QTest::newRow(("after_failed_connect_" + suffix).constData()) << false << static_cast<int>(error);
            QTest::newRow(("deadline_during_new_connect_" + suffix).constData()) << true << static_cast<int>(error);
        }
    }

    void normalReleasedReconnectSnapshotKeepsGuiIntent()
    {
        QFETCH(bool, duringConnect);
        QFETCH(int, cleanupError);
        auto state = std::make_shared<State>();
        state->typedProtection = true;
        state->typedReleaseError = static_cast<agent::protection::ProtectionError>(cleanupError);
        state->operatorCandidates = {{"entry-a", "entry-a", "trojan", 0, "domain-a"},
            {"entry-b", "entry-b", "vmess", 1, "domain-b"}};
        Fixture fixture(false, state);
        auto& controller = fixture.controller;
        controller.setSessionControlClientFactory([state] { return std::make_unique<LocalClient>(state); });
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy(), 3000);
        QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QVERIFY(applyProtectionMode(controller, agent::protection::ProtectionMode::Normal));
        state->failConnect = true;
        auto* lifecycle = controller.findChild<app::ClientLifecycleController*>();
        QVERIFY(lifecycle != nullptr);
        const auto publishReleasedDeadline = [&](const bool deliverSnapshot) {
            LocalClient service(state);
            const auto released = service.mutateProtection(agent::ProtectionOperation::Release, {}, "normal-deadline");
            if (deliverSnapshot)
                emit lifecycle->protectionStatusReceived(released, lifecycle->subscriptionGeneration(), 101U);
        };
        QTimer deadline;
        bool disconnectedWhileOldCallHeld = false;
        if (duringConnect) {
            state->holdConnect = true;
            deadline.setInterval(1);
            connect(&deadline, &QTimer::timeout, &controller, [&] {
                if (!state->newConnectEntered) return;
                deadline.stop();
                publishReleasedDeadline(false);
                // Only the independent periodic protection read can observe
                // this release; the serial Connect is deliberately still held.
                QTest::qWait(1250);
                disconnectedWhileOldCallHeld = controller.connectionState() == QStringLiteral("Disconnected") &&
                    controller.connectionRequestedForTesting() && !controller.busy() && !controller.offlineProtected() &&
                    controller.protectionState() == QStringLiteral("Unprotected") && !controller.trafficProtected();
                { const std::lock_guard lock(state->mutex); state->releaseConnect = true; }
                state->changed.notify_all();
            });
            deadline.start();
        }
        (void)controller.reconnectWithProtocol(QStringLiteral("vmess"));
        if (!duringConnect) publishReleasedDeadline(true);
        if (duringConnect) QVERIFY(disconnectedWhileOldCallHeld);
        QTRY_COMPARE_WITH_TIMEOUT(controller.connectionState(), QStringLiteral("Disconnected"), 3000);
        QVERIFY(controller.connectionRequestedForTesting());
        const auto attempts = state->attempted.size();
        controller.pollHealthForTesting();
        QTest::qWait(300);
        QCOMPARE(state->attempted.size(), attempts);
        QVERIFY(!state->protection);
        state->admitFreshConnectAfterOwnerRelease = true;
        state->failConnect = false;
        QTRY_VERIFY_WITH_TIMEOUT(controller.online() && state->attempted.size() > attempts, 5000);
        controller.stop();
    }

    void normalTerminalReleaseFencesOldEpochAndRetries_data()
    {
        QTest::addColumn<bool>("lostStatus");
        QTest::newRow("confirmed_terminal_release") << false;
        QTest::newRow("lost_status_after_terminal_release") << true;
    }
#endif

    void blockedOwnerObserverDoesNotDelayConnectAndCannotUndoStop_data()
    {
        QTest::addColumn<bool>("shutdown");
        QTest::newRow("stop_discards_old_observer") << false;
        QTest::newRow("shutdown_drains_borrowed_factory") << true;
    }

    void blockedOwnerObserverDoesNotDelayConnectAndCannotUndoStop()
    {
        QFETCH(bool, shutdown);
        auto state = std::make_shared<State>();
        state->typedProtection = true;
        state->operatorCandidates = {{"entry-a", "entry-a", "trojan", 0, "domain-a"},
            {"entry-b", "entry-b", "vmess", 1, "domain-b"}};
        Fixture fixture(false, state);
        struct ReleaseOnExit {
            std::shared_ptr<State> state;
            ~ReleaseOnExit() {
                { const std::lock_guard lock(state->mutex); state->releaseOwnerObservation = true; state->releaseConnect = true; }
                state->changed.notify_all();
            }
        } releaseOnExit{state};
        auto& controller = fixture.controller;
        controller.setSessionControlClientFactory([state] { return std::make_unique<LocalClient>(state); });
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy() &&
            !controller.serviceSessionDiscoveryPending(), 3000);
        QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QVERIFY(applyProtectionMode(controller, agent::protection::ProtectionMode::Normal));
        state->holdConnect = true;
        bool refreshReturnedBeforeRelease = false;
        bool fallbackReleasedObserver = false;
        QTimer fallback;
        fallback.setSingleShot(true);
        connect(&fallback, &QTimer::timeout, &controller, [&] {
            fallbackReleasedObserver = true;
            { const std::lock_guard lock(state->mutex); state->releaseOwnerObservation = true; state->releaseConnect = true; }
            state->changed.notify_all();
        });
        fallback.start(2000);
        QTimer connectHeld;
        connectHeld.setInterval(1);
        connect(&connectHeld, &QTimer::timeout, &controller, [&] {
            if (!state->newConnectEntered) return;
            connectHeld.stop();
            state->holdNextOwnerObservation = true;
            controller.refreshProtectionStatus();
            refreshReturnedBeforeRelease = !fallbackReleasedObserver;
            QTRY_VERIFY_WITH_TIMEOUT(state->ownerObservationEntered.load(), 1000);
            { const std::lock_guard lock(state->mutex); state->releaseConnect = true; }
            state->changed.notify_all();
        });
        connectHeld.start();
        (void)controller.reconnectWithProtocol(QStringLiteral("vmess"));
        fallback.stop();
        QVERIFY(refreshReturnedBeforeRelease);
        QVERIFY(!fallbackReleasedObserver);
        QVERIFY(state->ownerObservationEntered.load());
        QVERIFY(controller.online());
        QVERIFY(!state->releaseOwnerObservation);
        if (shutdown) {
            std::thread releaseWorker([state] {
                std::this_thread::sleep_for(20ms);
                { const std::lock_guard lock(state->mutex); state->releaseOwnerObservation = true; }
                state->changed.notify_all();
            });
            // This call must drain the active bounded read before resetting
            // the core/factory's borrowed owner. The worker owns no UI pointer.
            controller.shutdownForTesting();
            const bool readFinishedBeforeShutdownReturned = state->ownerObservationCompleted.load();
            releaseWorker.join();
            QVERIFY(readFinishedBeforeShutdownReturned);
            QVERIFY(!controller.connectionRequestedForTesting());
            QVERIFY(!controller.online());
            return;
        }
        // Stop still has its independent worker/lane while the old read owns
        // its mailbox. Completing that stale read cannot restore Online.
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 3000);
        const auto generation = controller.requestGenerationForTesting();
        { const std::lock_guard lock(state->mutex); state->releaseOwnerObservation = true; }
        state->changed.notify_all();
        QTest::qWait(50);
        QCOMPARE(controller.requestGenerationForTesting(), generation);
        QVERIFY(!controller.online());
        QVERIFY(!controller.connectionRequestedForTesting());
        QCOMPARE(state->attempted.size(), std::size_t(2U));
    }

    void stopBypassesHeldMandatoryProtectionBaseline()
    {
        auto state = std::make_shared<State>();
        state->typedProtection = true;
        state->typedPhase = agent::protection::ProtectionPhase::IdleOpen;
        Fixture fixture(false, state);
        struct ReleaseOnExit {
            std::shared_ptr<State> state;
            ~ReleaseOnExit() {
                { const std::lock_guard lock(state->mutex); state->releaseOwnerObservation = true; }
                state->changed.notify_all();
            }
        } releaseOnExit{state};
        auto& controller = fixture.controller;
        controller.setSessionControlClientFactory([state] { return std::make_unique<LocalClient>(state); });
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy() &&
            !controller.serviceSessionDiscoveryPending(), 3000);
        state->holdNextOwnerObservation = true;
        bool fallbackReleased = false, stopPassedHeldBaseline = false;
        QTimer fallback;
        fallback.setSingleShot(true);
        connect(&fallback, &QTimer::timeout, &controller, [&] {
            fallbackReleased = true;
            { const std::lock_guard lock(state->mutex); state->releaseOwnerObservation = true; }
            state->changed.notify_all();
        });
        fallback.start(2000);
        QTimer baselineHeld;
        baselineHeld.setInterval(1);
        connect(&baselineHeld, &QTimer::timeout, &controller, [&] {
            if (!state->ownerObservationEntered) return;
            baselineHeld.stop();
            controller.stop();
            stopPassedHeldBaseline = !fallbackReleased && state->ownerReleased;
            { const std::lock_guard lock(state->mutex); state->releaseOwnerObservation = true; }
            state->changed.notify_all();
        });
        baselineHeld.start();
        controller.start();
        fallback.stop();
        QVERIFY(stopPassedHeldBaseline);
        QVERIFY(!fallbackReleased);
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 3000);
        QVERIFY(!controller.connectionRequestedForTesting());
        QVERIFY(!controller.online());
        QVERIFY(state->attempted.empty());
    }

#if defined(_WIN32) || defined(WIN32)
    void normalTerminalReleaseFencesOldEpochAndRetries()
    {
        QFETCH(bool, lostStatus);
        auto state = std::make_shared<State>();
        state->typedProtection = true;
        state->operatorCandidates = {{"entry-a", "entry-a", "trojan", 0, "domain-a"},
            {"entry-b", "entry-b", "vmess", 1, "domain-b"},
            {"entry-c", "entry-c", "vmess", 2, "domain-c"}};
        Fixture fixture(false, state);
        auto& controller = fixture.controller;
        controller.setSessionControlClientFactory([state] { return std::make_unique<LocalClient>(state); });
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy(), 3000);
        QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QVERIFY(applyProtectionMode(controller, agent::protection::ProtectionMode::Normal));
        state->failConnect = true;
        state->releaseOnConnectFailure = true;
        state->unavailableReleaseStatusReplies = lostStatus ? 2 : 0;
        (void)controller.reconnectWithProtocol(QStringLiteral("vmess"));
        QTRY_COMPARE_WITH_TIMEOUT(controller.connectionState(), QStringLiteral("Disconnected"), 3000);
        QVERIFY(controller.connectionRequestedForTesting());
        QVERIFY(!controller.trafficProtected());
        {
            const std::lock_guard lock(state->mutex);
            QCOMPARE(state->attempted, (std::vector<std::string>{"entry-a", "entry-b"}));
            QVERIFY(!state->protection);
            state->admitFreshConnectAfterOwnerRelease = true;
        }
        const auto ownerReleases = state->protectionReleases.load();
        state->failConnect = false;
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 5000);
        QCOMPARE(state->protectionReleases.load(), ownerReleases);
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect(), 3000);
    }

    void foreignVpnDefersReconnectUntilUnderlaySafe_data() { protectionModeRows(); }

    void foreignVpnDefersReconnectUntilUnderlaySafe()
    {
        QFETCH(QString, mode);
        auto state = std::make_shared<State>();
        state->typedProtection = true;
        state->typedMode = protectionMode(mode);
        state->operatorCandidates = {{"entry-a", "entry-a", "trojan", 0, "domain-a"},
            {"entry-b", "entry-b", "vmess", 1, "domain-b"}};
        Fixture fixture(false, state);
        auto& controller = fixture.controller;
        controller.setSessionControlClientFactory([state] { return std::make_unique<LocalClient>(state); });
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy(), 3000);
        QVERIFY(controller.setManagedProtocolPin(QStringLiteral("trojan")));
        controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QVERIFY(applyProtectionMode(controller, state->typedMode));
        controller.setForeignVpnSourceForTesting([state] {
            return state->protectedCommandEntered ? QStringLiteral("Synthetic foreign VPN") : QString{};
        });
        (void)controller.reconnectWithProtocol(QStringLiteral("vmess"));
        QVERIFY(controller.connectionRequestedForTesting());
        QCOMPARE(state->protection.load(), mode != QStringLiteral("no_blocking"));
        QCOMPARE(state->protectionReleases.load(), 0);
        QCOMPARE(state->attempted.size(), std::size_t(1));
        controller.setForeignVpnSourceForTesting([] { return QString{}; });
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 5000);
        QCOMPARE(state->attempted.size(), std::size_t(2));
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect(), 3000);
        QVERIFY(!state->protection);
    }
#endif

    void egressHintRequiresCompletedFailureAndFreshSuccess()
    {
        Fixture fixture;
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart() && !fixture.controller.clientLifecycleBusy(), 3000);
        const auto selected = fixture.add(ServerA);
        QVERIFY(!selected.isEmpty());
        bool admitted = false;
        QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = fixture.controller.connectPoolKey(selected)), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online(), 3000);
        auto unknown = failover::HealthSnapshot::online();
        unknown.dnsHealthy = false;
        unknown.egressProbeHealthy = false;
        for (int index = 0; index != 60; ++index) {
            fixture.controller.submitHealthSampleForTesting(unknown);
            QVERIFY(!fixture.controller.egressCheckFailing());
        }
        auto failed = unknown;
        failed.egressCheckFailed = true;
        failed.errorCode = "egress_probe_failed";
        fixture.controller.submitHealthSampleForTesting(failed);
        QVERIFY(fixture.controller.egressCheckFailing());
        fixture.controller.submitHealthSampleForTesting(unknown);
        QVERIFY(fixture.controller.egressCheckFailing());
        auto staleSuccess = failover::HealthSnapshot::online();
        fixture.controller.submitHealthSampleForTesting(staleSuccess);
        QVERIFY(fixture.controller.egressCheckFailing());
        staleSuccess.probeFresh = true;
        fixture.controller.submitHealthSampleForTesting(staleSuccess);
        QVERIFY(!fixture.controller.egressCheckFailing());
        fixture.controller.submitHealthSampleForTesting(failed);
        QVERIFY(fixture.controller.egressCheckFailing());
        fixture.controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.canDisconnect(), 3000);
        QVERIFY(!fixture.controller.egressCheckFailing());
    }

    void egressFailureRetainsConnectedPresentationAndLifecycle()
    {
        Fixture fixture;
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart() && !fixture.controller.clientLifecycleBusy(), 3000);
        const auto selected = fixture.add(ServerA);
        QVERIFY(!selected.isEmpty());
        bool admitted = false;
        QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = fixture.controller.connectPoolKey(selected)), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online(), 3000);
        fixture.controller.setWindowVisible(false);
        auto* lifecycle = fixture.controller.findChild<app::ClientLifecycleController*>();
        QVERIFY(lifecycle != nullptr);
        const auto protection = fixture.controller.protectionState();
        const auto generation = fixture.controller.requestGenerationForTesting();
        bool presentationChanged = false;
        QObject presentationObserver;
        connect(&fixture.controller, &app::ApplicationController::connectionChanged, &presentationObserver, [&] {
            if (fixture.controller.connectionState() != QStringLiteral("Online") ||
                !fixture.controller.online() || fixture.controller.busy() ||
                !fixture.controller.canDisconnect()) presentationChanged = true;
        });
        for (const auto* code : {"egress_probe_failed", "xray_probe_connect_failed",
                "xray_probe_send_failed", "xray_probe_receive_failed", "xray_probe_tls_failed",
                "xray_probe_proxy_failed", "xray_probe_response_invalid"}) {
            auto sample = failover::HealthSnapshot::online();
            sample.dnsHealthy = false;
            sample.egressProbeHealthy = false;
            sample.egressCheckFailed = true;
            sample.errorCode = code;
            fixture.controller.submitHealthSampleForTesting(sample);
            lifecycle->activationFinished(QString::fromLatin1(code));
            QCOMPARE(fixture.controller.connectionState(), QStringLiteral("Online"));
            QVERIFY(fixture.controller.online());
            QVERIFY(fixture.controller.canDisconnect());
            QVERIFY(!fixture.controller.canStart());
            QVERIFY(!fixture.controller.canRetry());
            QVERIFY(!fixture.controller.busy());
            QVERIFY(!fixture.controller.stopping());
            QVERIFY(fixture.controller.connectionProgress().isEmpty());
            QVERIFY(fixture.controller.homeActionError().isEmpty());
            QVERIFY(fixture.controller.egressCheckFailing());
            QCOMPARE(fixture.controller.protectionState(), protection);
            QCOMPARE(fixture.controller.activeCandidateId(), selected);
            QCOMPARE(fixture.controller.requestGenerationForTesting(), generation);
            QVERIFY(fixture.controller.connectionRequestedForTesting());
            // Remove the separate activity input so dormant() observes the
            // cached lifecycle-online value published by this health sample.
            lifecycle->setConnectionActive(false);
            QVERIFY(!lifecycle->dormant());
        }
        QVERIFY(!presentationChanged);
        const std::lock_guard lock(fixture.state->mutex);
        QCOMPARE(fixture.state->attempted.size(), std::size_t(1U));
    }

    void genuineEngineDeathRemainsAuthoritativeDuringEgressFailure()
    {
        Fixture fixture;
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart() && !fixture.controller.clientLifecycleBusy(), 3000);
        const auto selected = fixture.add(ServerA);
        QVERIFY(!selected.isEmpty());
        bool admitted = false;
        QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = fixture.controller.connectPoolKey(selected)), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online(), 3000);
        auto failed = failover::HealthSnapshot::online();
        failed.dnsHealthy = false;
        failed.egressProbeHealthy = false;
        failed.egressCheckFailed = true;
        failed.errorCode = "egress_probe_failed";
        fixture.controller.submitHealthSampleForTesting(failed);
        QVERIFY(fixture.controller.online());
        QVERIFY(fixture.controller.egressCheckFailing());
        auto dead = failover::HealthSnapshot::hardFailureSample();
        dead.egressCheckFailed = true;
        dead.errorCode = "engine_exited";
        fixture.controller.submitHealthSampleForTesting(dead);
        QVERIFY(!fixture.controller.online());
        QVERIFY(!fixture.controller.egressCheckFailing());
        QVERIFY(fixture.controller.connectionState() != QStringLiteral("Online"));
        QVERIFY(!fixture.controller.homeActionError().isEmpty());
    }

    void egressPromotionRetainsConnectedPresentationWithoutPostCommitProof()
    {
        Clock clock;
        PresentationMultiAgent agent;
        failover::FailoverPolicy policy;
        policy.maxAutomaticSwitches = 1U;
        app::ApplicationController controller({
            {"entry-a", "entry-a", "trojan", 0, "domain-a"},
            {"entry-b", "entry-b", "trojan", 1, "domain-b"},
            {"entry-c", "entry-c", "trojan", 2, "domain-c"}}, policy);
        controller.setForeignVpnSourceForTesting([] { return QString{}; });
        controller.setPrototypeClockForTesting(&clock);
        controller.setPrototypeMultiTunnelAgentForTesting(agent);
        controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 3000);
        QCOMPARE(controller.activeCandidateId(), QStringLiteral("entry-a"));
        controller.pollHealthForTesting();
        // Optional standby work is queued after the primary-ready signal.
        QTRY_COMPARE_WITH_TIMEOUT(controller.standbyState(), QStringLiteral("Ready"), 3000);
        // Exhaust the valid one-switch native budget before asking for an
        // independent egress optimization. Policy validation remains intact.
        auto nativeDeath = failover::HealthSnapshot::hardFailureSample();
        nativeDeath.errorCode = "engine_exited";
        controller.submitHealthSampleForTesting(nativeDeath);
        QCOMPARE(controller.connectionState(), QStringLiteral("Online"));
        QCOMPARE(controller.activeCandidateId(), QStringLiteral("entry-b"));
        controller.pollHealthForTesting();
        QTRY_COMPARE_WITH_TIMEOUT(controller.standbyState(), QStringLiteral("Ready"), 3000);
        agent.promoted = false;
        bool inspectedPromotion = false;
        bool stablePromotion = false;
        agent.onPromote = [&] {
            inspectedPromotion = true;
            stablePromotion = controller.connectionState() == QStringLiteral("Online") &&
                controller.online() && !controller.busy() && controller.canDisconnect() &&
                !controller.stopping() && controller.standbyState() != QStringLiteral("Promoting") &&
                controller.connectionProgress().isEmpty();
        };
        auto failed = failover::HealthSnapshot::online();
        failed.telemetryAvailable = false; // Exercise the legacy error-only reply.
        failed.peerStatisticsAvailable = false;
        failed.receiveRequired = false;
        failed.dnsHealthy = false;
        failed.egressProbeHealthy = false;
        failed.egressCheckFailed = true;
        failed.errorCode = "egress_probe_failed";
        controller.submitHealthSampleForTesting(failed);
        QVERIFY(inspectedPromotion);
        QVERIFY(stablePromotion);
        QVERIFY(agent.promoted);
        QCOMPARE(controller.activeCandidateId(), QStringLiteral("entry-c"));
        for (int index = 0; index != 60; ++index) {
            clock.current += 1s;
            controller.pollHealthForTesting();
            QCOMPARE(controller.connectionState(), QStringLiteral("Online"));
            QCOMPARE(controller.activeCandidateId(), QStringLiteral("entry-c"));
            QVERIFY(!controller.busy());
            QVERIFY(controller.canDisconnect());
            QVERIFY(controller.homeActionError().isEmpty());
            QVERIFY(!controller.egressCheckFailing());
        }
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect(), 3000);
    }

    void freshVlessKeyExposesCanonicalApplicationProtocol_data()
    {
        QTest::addColumn<QString>("link");
        QTest::addColumn<QString>("protocol");
        QTest::newRow("reality") << QStringLiteral(
            "vless://7b7dfcf4-3874-4efe-9af5-776a9abef622@entry.example:443?security=reality&pbk=") +
            QString::fromLatin1(QByteArray(32, 'A').toBase64()) + QStringLiteral("#Synthetic")
            << QStringLiteral("xray_client");
        QTest::newRow("tls") << QStringLiteral(
            "vless://7b7dfcf4-3874-4efe-9af5-776a9abef622@entry.example:443?security=tls#Synthetic")
            << QStringLiteral("vless_tls");
    }

    void freshVlessKeyExposesCanonicalApplicationProtocol()
    {
        QFETCH(QString, link);
        QFETCH(QString, protocol);
        Fixture fixture;
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart() && !fixture.controller.clientLifecycleBusy(), 3000);
        QVERIFY(fixture.pool.importKey(link, ServerA));
        QVERIFY(fixture.controller.selectedPoolKeyId().isEmpty());
        QVERIFY(fixture.controller.activeProtocol().isEmpty());
        QVERIFY(fixture.controller.managedProtocolPin().isEmpty());
        QCOMPARE(fixture.controller.selectedPoolProtocol(), protocol);
        QVERIFY(agent::applicationSplitTunnelProtocolSupported(fixture.controller.selectedPoolProtocol().toStdString()));
        QCOMPARE(fixture.state->localStages.load(), 0);
    }

    void freshSavedKeyExposesProtocolAndNotifiesProfileReadiness()
    {
        Fixture fixture;
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart() && !fixture.controller.clientLifecycleBusy(), 3000);
        const auto selected = fixture.add(ServerA);
        QVERIFY(!selected.isEmpty());
        QVERIFY(fixture.controller.activeProtocol().isEmpty());
        QVERIFY(fixture.controller.managedProtocolPin().isEmpty());
        QCOMPARE(fixture.controller.selectedPoolProtocol(), QStringLiteral("trojan"));
        std::vector<bool> readiness;
        QObject readinessObserver;
        connect(&fixture.controller, &app::ApplicationController::clientProfileReadyChanged,
            &readinessObserver, [&] { readiness.push_back(fixture.controller.clientProfileReady()); });
        bool admitted = false;
        QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = fixture.controller.connectPoolKey(selected)), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online(), 3000);
        QVERIFY(fixture.controller.clientProfileReady());
        QVERIFY(std::ranges::find(readiness, false) != readiness.end());
        QVERIFY(!readiness.empty() && readiness.back());
        fixture.controller.stop();
        QCOMPARE(fixture.controller.selectedPoolProtocol(), QStringLiteral("trojan"));
        QVERIFY(fixture.controller.useOperatorProfile());
        QVERIFY(!fixture.controller.clientProfileReady());
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.clientProfileReady(), 3000);
    }

    void delayedNetworkResumesSavedKeyConnect()
    {
        Fixture fixture;
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart() && !fixture.controller.clientLifecycleBusy(), 3000);
        const auto selected = fixture.add(ServerA);
        fixture.state->networkAvailable = false;
        bool admitted = false;
        QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = fixture.controller.connectPoolKey(selected)), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.poolConnectionPending(), 3000);
        QVERIFY(!fixture.controller.clientProfileReady());
        QVERIFY(fixture.controller.canDisconnect());
        QVERIFY(!fixture.controller.online());
        // Home shows the retained request as connecting, with Cancel.
        QVERIFY(fixture.controller.busy());
        fixture.state->networkAvailable = true;
        fixture.controller.processNetworkChangeForTesting();
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online(), 3000);
        QVERIFY(!fixture.controller.busy());
        const std::lock_guard lock(fixture.state->mutex);
        QCOMPARE(fixture.state->attempted.size(), std::size_t(1));
        QCOMPARE(fixture.state->attempted.front(), selected.toStdString());
    }

    void delayedNetworkConnectStillChecksForeignVpn()
    {
        Fixture fixture;
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart() && !fixture.controller.clientLifecycleBusy(), 3000);
        const auto selected = fixture.add(ServerA);
        fixture.state->networkAvailable = false;
        bool admitted = false;
        QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = fixture.controller.connectPoolKey(selected)), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.poolConnectionPending(), 3000);
        fixture.controller.setForeignVpnSourceForTesting([] { return QStringLiteral("Synthetic VPN"); });
        fixture.state->networkAvailable = true;
        fixture.controller.processNetworkChangeForTesting();
        QVERIFY(!fixture.controller.online());
        QCOMPARE(fixture.controller.otherVpnName(), QStringLiteral("Synthetic VPN"));
        const std::lock_guard lock(fixture.state->mutex);
        QVERIFY(fixture.state->attempted.empty());
    }

    void stopOrCancelClearsDelayedSavedKeyConnect_data()
    {
        QTest::addColumn<bool>("cancel");
        QTest::newRow("stop") << false;
        QTest::newRow("cancel") << true;
    }

    void stopOrCancelClearsDelayedSavedKeyConnect()
    {
        QFETCH(bool, cancel);
        Fixture fixture;
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart() && !fixture.controller.clientLifecycleBusy(), 3000);
        const auto selected = fixture.add(ServerA);
        fixture.state->networkAvailable = false;
        bool admitted = false;
        QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = fixture.controller.connectPoolKey(selected)), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.poolConnectionPending(), 3000);
        QVERIFY(fixture.controller.busy());
        if (cancel) fixture.controller.cancelConnection();
        else fixture.controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.canDisconnect() && !fixture.controller.stopping(), 3000);
        QVERIFY(!fixture.controller.busy());
        fixture.state->networkAvailable = true;
        fixture.controller.processNetworkChangeForTesting();
        QVERIFY(fixture.controller.clientProfileReady());
        QVERIFY(!fixture.controller.online());
        QVERIFY(fixture.controller.useOperatorProfile());
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart(), 3000);
        const std::lock_guard lock(fixture.state->mutex);
        QVERIFY(fixture.state->attempted.empty());
    }

    void resetSettlesAdmissionClearsPoolSelectionAndSignsOut()
    {
        Fixture fixture;
        ResetData drafts;
        ResetData data;
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart() && !fixture.controller.clientLifecycleBusy(), 3000);
        const auto selected = fixture.add(ServerA);
        fixture.state->holdStage = true;
        bool admitted = false;
        QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = fixture.controller.connectPoolKey(selected)), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.state->stageEntered.load(), 3000);
        QVERIFY(fixture.controller.resetApplicationData(&drafts, &data));
        QVERIFY(fixture.controller.applicationResetBusy());
        QVERIFY(!fixture.controller.resetApplicationData(&drafts, &data));
        QVERIFY(!fixture.controller.connectPoolKey(selected));
        QVERIFY(!fixture.controller.clientCanDeactivate());
        QVERIFY(!fixture.controller.clientCanSwitchAccount());
        QVERIFY(!fixture.pool.renameKey(selected, QStringLiteral("Blocked during reset")));
        QCOMPARE(data.resets, 0);
        QCOMPARE(fixture.state->deactivations.load(), 0);
        fixture.release();
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.applicationResetBusy(), 3000);
        QCOMPARE(fixture.controller.applicationResetError(), QString{});
        QVERIFY(fixture.pool.keys().isEmpty());
        QVERIFY(!fixture.controller.poolSourceActive());
        QVERIFY(fixture.controller.selectedPoolKeyId().isEmpty());
        QVERIFY(fixture.controller.selectedPoolProtocol().isEmpty());
        QCOMPARE(fixture.state->deactivations.load(), 1);
        QCOMPARE(fixture.state->bootstraps.load(), 1);
        QCOMPARE(data.resets, 1);
        QCOMPARE(drafts.clears, 1);
        QCOMPARE(drafts.resets, 1);
        const auto stored = client::SelfHostedKeyCatalogCodec::decode(fixture.state->catalogBytes);
        QVERIFY(stored.decoded());
        QVERIFY(stored.catalog->keys().empty());
        QVERIFY(stored.catalog->revision() > 0U);
        const std::lock_guard lock(fixture.state->mutex);
        QVERIFY(fixture.state->attempted.empty());
    }

    void resetReportsCatalogAndSignoutFailures_data()
    {
        QTest::addColumn<bool>("catalogFailure");
        QTest::newRow("catalog") << true;
        QTest::newRow("signout") << false;
    }

    void resetReportsCatalogAndSignoutFailures()
    {
        QFETCH(bool, catalogFailure);
        Fixture fixture;
        ResetData drafts;
        ResetData data;
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart() && !fixture.controller.clientLifecycleBusy(), 3000);
        QVERIFY(!fixture.add(ServerA).isEmpty());
        fixture.state->failWrites = catalogFailure;
        fixture.state->failSignout = !catalogFailure;
        QVERIFY(fixture.controller.resetApplicationData(&drafts, &data));
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.applicationResetBusy(), 3000);
        QCOMPARE(fixture.controller.applicationResetError(),
            catalogFailure ? QStringLiteral("key_catalog") : QStringLiteral("operator_signout"));
        QCOMPARE(data.resets, 0);
        QCOMPARE(fixture.state->deactivations.load(), catalogFailure ? 0 : 1);
        QCOMPARE(fixture.pool.keys().isEmpty(), !catalogFailure);
    }

    void resetReportsPreferencesWriteFailure()
    {
        Fixture fixture;
        ResetData drafts;
        ResetData data;
        data.writable = false;
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart() && !fixture.controller.clientLifecycleBusy(), 3000);
        QVERIFY(fixture.controller.resetApplicationData(&drafts, &data));
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.applicationResetBusy(), 3000);
        QCOMPARE(fixture.controller.applicationResetError(), QStringLiteral("preferences"));
        QCOMPARE(fixture.state->deactivations.load(), 1);
        QCOMPARE(data.resets, 1);
    }

    void resetGoesOnWithoutTheVpnService_data()
    {
        QTest::addColumn<QString>("refused");
        QTest::newRow("rules not stored") << QStringLiteral("rules");
        QTest::newRow("rules not accepted") << QStringLiteral("policy");
        QTest::newRow("split tunneling") << QStringLiteral("split");
    }

    // A policy the service does not release is reported and can be retried,
    // but the keys and the other settings are gone all the same.
    void resetGoesOnWithoutTheVpnService()
    {
        QFETCH(QString, refused);
        Fixture fixture;
        ResetData drafts;
        ResetData data;
        ResetData rules;
        rules.applyPending = true;
        rules.writable = refused != QStringLiteral("rules");
        drafts.writable = refused != QStringLiteral("split");
        int erased = 0;
        fixture.controller.setDiagnosticsEraser([&] { ++erased; return true; });
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart() && !fixture.controller.clientLifecycleBusy(), 3000);
        QVERIFY(!fixture.add(ServerA).isEmpty());
        QVERIFY(fixture.controller.resetApplicationData(&drafts, &data, &rules));
        QTRY_COMPARE_WITH_TIMEOUT(rules.resets, 1, 3000);
        QTest::qWait(200);
        // Split tunneling is released only after the rules that share its policy.
        QVERIFY(fixture.controller.applicationResetBusy());
        QCOMPARE(rules.resets, 1);
        QCOMPARE(drafts.resets, 0);
        QCOMPARE(data.resets, 0);
        if (refused == QStringLiteral("policy")) rules.error = QStringLiteral("admission");
        rules.applyPending = false;
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.applicationResetBusy(), 3000);
        QCOMPARE(fixture.controller.applicationResetError(),
            refused == QStringLiteral("split") ? QStringLiteral("split_policy") : QStringLiteral("routing_rules"));
        QVERIFY(fixture.pool.keys().isEmpty());
        QCOMPARE(fixture.state->deactivations.load(), 1);
        QCOMPARE(drafts.resets, 1);
        QCOMPARE(data.resets, 1);
        QCOMPARE(erased, 0);

        rules.error.clear();
        rules.writable = drafts.writable = true;
        QVERIFY(fixture.controller.resetApplicationData(&drafts, &data, &rules));
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.applicationResetBusy(), 3000);
        QCOMPARE(fixture.controller.applicationResetError(), QString{});
        QCOMPARE(rules.resets, 2);
        QCOMPARE(erased, 1);
    }

    void resetRemovesRulesSplitTunnelingAndLanguage_data()
    {
        QTest::addColumn<bool>("rulesInUse");
        QTest::addColumn<bool>("refusedAtFirst");
        QTest::newRow("sites in use") << false << false;
        QTest::newRow("rules in use") << true << false;
        QTest::newRow("service busy") << true << true;
    }

    // With the real owners of the settings: what is left is read as the next
    // start of the application reads it.
    void resetRemovesRulesSplitTunnelingAndLanguage()
    {
        QFETCH(bool, rulesInUse);
        QFETCH(bool, refusedAtFirst);
        const auto stored = [](const char* group) {
            QSettings settings;
            settings.sync();
            settings.beginGroup(QLatin1String(group));
            return settings.allKeys();
        };
        QSettings().clear();
        {
            Fixture fixture;
            const auto shared = std::make_shared<app::SplitTunnelSettings>();
            app::SplitTunnelController split(shared);
            QString answer;
            std::vector<agent::SplitTunnelPolicy> admitted;
            const auto admission = [&](const agent::SplitTunnelPolicy& policy) {
                if (answer.isEmpty()) admitted.push_back(policy);
                return answer;
            };
            split.setRuntimePolicyAdmission(admission);
            app::RoutingRulesController rules(&split, {}, [&] { return fixture.controller.canDisconnect(); });
            split.setPolicyAdmission(admission);
            app::MobileLanguagePreference language;
            language.setLanguage(QStringLiteral("de"));
            QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart() && !fixture.controller.clientLifecycleBusy(), 3000);
            QCOMPARE(split.addEntry(QStringLiteral("8.8.8.0/24")), QString{});
            QCOMPARE(rules.addRule(QStringLiteral("direct"), QStringLiteral("games.example"), QStringLiteral("any"),
                QStringLiteral("Games")), QString{});
            if (rulesInUse) QCOMPARE(rules.setEnabled(true), QString{});
            else split.setEnabled(true);
            QTRY_VERIFY_WITH_TIMEOUT(!rules.applyPending() && !split.mutationPending(), 3000);
            QCOMPARE(shared->policy().routingRulesEnabled, rulesInUse);
            QCOMPARE(split.enabled(), !rulesInUse);
            QVERIFY(shared->policy() != agent::SplitTunnelPolicy{});
            QVERIFY(!stored("RoutingRules").isEmpty() && !stored("splitTunnel").isEmpty());
            QCOMPARE(app::MobileLanguagePreference().language(), QStringLiteral("de"));

            if (refusedAtFirst) {
                answer = QStringLiteral("admission");
                QVERIFY(fixture.controller.resetApplicationData(&split, &language, &rules));
                QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.applicationResetBusy(), 3000);
                QCOMPARE(fixture.controller.applicationResetError(), QStringLiteral("routing_rules"));
                QVERIFY(rules.rules().isEmpty() && language.language().isEmpty());
                answer.clear();
            }
            QVERIFY(fixture.controller.resetApplicationData(&split, &language, &rules));
            QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.applicationResetBusy(), 3000);
            QCOMPARE(fixture.controller.applicationResetError(), QString{});
            QVERIFY(shared->policy() == agent::SplitTunnelPolicy{});
            QVERIFY(shared->validationError().empty());
            if (rulesInUse) QVERIFY(admitted.back() == agent::SplitTunnelPolicy{});
            QVERIFY(!rules.enabled() && rules.rules().isEmpty());
            QVERIFY(!split.enabled() && split.entries().isEmpty());
            QCOMPARE(language.language(), QString{});
        }
        QCOMPARE(stored("RoutingRules"), QStringList{});
        QCOMPARE(stored("splitTunnel"), QStringList{});
        QVERIFY(!QSettings().contains(QStringLiteral("app/language")));
        const auto shared = std::make_shared<app::SplitTunnelSettings>();
        app::SplitTunnelController split(shared);
        app::RoutingRulesController rules(&split, {}, [] { return false; });
        QVERIFY(!rules.enabled() && rules.rules().isEmpty());
        QVERIFY(!split.enabled() && split.entries().isEmpty());
        QVERIFY(shared->policy() == agent::SplitTunnelPolicy{});
        QCOMPARE(app::MobileLanguagePreference().language(), QString{});
    }

    void phoneLanguageIsKeptUntilItIsReset()
    {
        QSettings().clear();
        app::MobileLanguagePreference language;
        QSignalSpy changes(&language, &app::MobileLanguagePreference::languageChanged);
        QCOMPARE(language.language(), QString{});
        language.setLanguage(QStringLiteral("fr"));
        language.setLanguage(QStringLiteral("fr"));
        QCOMPARE(changes.size(), 1);
        // Unknown to this version: the choice stays as it is.
        language.setLanguage(QStringLiteral("xx"));
        QCOMPARE(language.language(), QStringLiteral("fr"));
        QCOMPARE(changes.size(), 1);
        QCOMPARE(app::MobileLanguagePreference().language(), QStringLiteral("fr"));
        // The system language can be chosen by hand as well.
        language.setLanguage(QString{});
        QCOMPARE(app::MobileLanguagePreference().language(), QString{});
        language.setLanguage(QStringLiteral("es"));
        QVERIFY(language.reset());
        QCOMPARE(language.language(), QString{});
        QCOMPARE(changes.size(), 4);
        QVERIFY(!QSettings().contains(QStringLiteral("app/language")));
        QVERIFY(language.reset());
        QCOMPARE(changes.size(), 4);
        // Written by a version with a language this one does not have.
        QSettings().setValue(QStringLiteral("app/language"), QStringLiteral("xx"));
        QCOMPARE(app::MobileLanguagePreference().language(), QString{});
    }

    void resetDeletesTheLogsLast_data()
    {
        QTest::addColumn<bool>("deleted");
        QTest::newRow("deleted") << true;
        QTest::newRow("left") << false;
    }

    void resetDeletesTheLogsLast()
    {
        QFETCH(bool, deleted);
        Fixture fixture;
        ResetData drafts;
        ResetData data;
        int erased = 0;
        fixture.controller.setDiagnosticsEraser([&] {
            ++erased;
            return data.resets == 1 && fixture.state->deactivations.load() == 1 && deleted;
        });
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart() && !fixture.controller.clientLifecycleBusy(), 3000);
        QVERIFY(fixture.controller.resetApplicationData(&drafts, &data));
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.applicationResetBusy(), 3000);
        QCOMPARE(erased, 1);
        QCOMPARE(fixture.controller.applicationResetError(), deleted ? QString{} : QStringLiteral("diagnostics"));
    }

    void preferencesResetReturnsPersistedWriteStatus()
    {
        QTemporaryDir temporary(QDir::tempPath() + QStringLiteral("/devour-reset-XXXXXX"));
        QVERIFY(temporary.isValid());
        QSettings writable(temporary.filePath(QStringLiteral("settings.ini")), QSettings::IniFormat);
        app::AppPreferences preferences(false, writable);
        preferences.setConnectOnStart(true);
        QVERIFY(preferences.reset());
        QSettings reloaded(writable.fileName(), QSettings::IniFormat);
        QVERIFY(!reloaded.value(QStringLiteral("app/connectOnStart"), false).toBool());
        const auto deniedFormat = QSettings::registerFormat("devour-reset-denied",
            [](QIODevice&, QSettings::SettingsMap& values) {
                values.insert(QStringLiteral("app/connectOnStart"), true);
                return true;
            },
            [](QIODevice&, const QSettings::SettingsMap&) { return false; });
        QFile deniedFile(temporary.filePath(QStringLiteral("denied.devour-reset-denied")));
        QVERIFY(deniedFile.open(QIODevice::WriteOnly));
        QVERIFY(deniedFile.write("synthetic persisted settings") > 0);
        deniedFile.close();
        QSettings denied(deniedFile.fileName(), deniedFormat);
        app::AppPreferences deniedPreferences(false, denied);
        QVERIFY(deniedPreferences.connectOnStart());
        QVERIFY(!deniedPreferences.reset());
    }

    void signInReconcilesAndHonorsUserAndWindowsChoices()
    {
        using Entry = app::WindowsSignInRegistry::Entry;
        QTemporaryDir directory;
        QSettings settings(directory.filePath(QStringLiteral("settings.ini")), QSettings::IniFormat);
        const auto choice = QStringLiteral("app/launchAtSignInChoice");
        const QString root = QStringLiteral("C:/Fixture Program Files");
        const auto executable = root + QStringLiteral("/Devour/bin/Devour.exe");
        QVERIFY(app::isCanonicalMsiExecutable(
            root.toLower() + QStringLiteral("/devour/bin/../bin/DEVOUR.exe"), root));
        QVERIFY(!app::isCanonicalMsiExecutable(QStringLiteral("C:/Temp/Devour.exe"), root));
        QVERIFY(!app::isCanonicalMsiExecutable(QStringLiteral("Devour/bin/Devour.exe"), root));
        QVariant run;
        QVariant approved;
        int writes = 0;
        bool fail = false;
        bool loseWrite = false;
        const app::WindowsSignInRegistry registry{
            [&](Entry entry) -> std::optional<QVariant> { return entry == Entry::Run ? run : approved; },
            [&](Entry entry, const QVariant& value) {
                ++writes;
                if (fail) return false;
                if (!loseWrite) (entry == Entry::Run ? run : approved) = value;
                return true;
            },
        };
        app::AppPreferences portable(false, settings,
            app::windowsSignInIntegration(registry, QStringLiteral("C:/Downloads/Devour.exe"), false));
        portable.reconcileLaunchAtSignIn();
        QCOMPARE(writes, 0);
        QVERIFY(portable.launchAtSignInAvailable());

        app::AppPreferences msi(false, settings, app::windowsSignInIntegration(registry, executable, true));
        msi.reconcileLaunchAtSignIn();
        QCOMPARE(writes, 1);
        QVERIFY(msi.launchAtSignIn());
        QVERIFY(!settings.contains(choice));
        const auto command = run;
        run = QStringLiteral("\"C:/Old/Devour.exe\" --other");
        approved = QByteArray::fromHex("03");
        msi.reconcileLaunchAtSignIn();
        QCOMPARE(run, command);
        QCOMPARE(approved.toByteArray(), QByteArray::fromHex("03"));
        QVERIFY(msi.launchAtSignInBlocked());
        QVERIFY(!msi.launchAtSignIn());
        approved = QByteArray::fromHex("02");
        QVERIFY(msi.launchAtSignIn());
        approved = QByteArray::fromHex("06");
        QVERIFY(msi.launchAtSignIn());
        approved = QStringLiteral("03");
        QVERIFY(msi.launchAtSignIn());
        approved = QByteArray::fromHex("03");
        msi.setLaunchAtSignIn(true);
        QVERIFY(!approved.isValid());
        QCOMPARE(settings.value(choice).toString(), QStringLiteral("on"));
        msi.setLaunchAtSignIn(false);
        QCOMPARE(settings.value(choice).toString(), QStringLiteral("off"));
        msi.reconcileLaunchAtSignIn();
        QVERIFY(!run.isValid());
        QVERIFY(msi.reset());
        QVERIFY(!settings.contains(choice));
        msi.setLaunchAtSignIn(false);
        settings.remove(choice);
        fail = true;
        msi.setLaunchAtSignIn(true);
        QVERIFY(msi.launchAtSignInError());
        QVERIFY(!settings.contains(choice));
        fail = false;
        loseWrite = true;
        msi.setLaunchAtSignIn(true);
        QVERIFY(msi.launchAtSignInError());
        QVERIFY(!settings.contains(choice));
        loseWrite = false;
        msi.reconcileLaunchAtSignIn();
        QVERIFY(msi.launchAtSignIn());
        QVERIFY(portable.reset());
        QVERIFY(!run.isValid());
        QVERIFY(!settings.contains(choice));
    }

#if defined(Q_OS_WIN)
    void canonicalMsiAcceptsShortProgramFilesPath()
    {
        // Use the system directory's actual alias without writing to Program Files
        // or requiring the test volume to generate aliases for new directories.
        wchar_t programFiles[MAX_PATH]{};
        QVERIFY(SUCCEEDED(SHGetFolderPathW(nullptr, CSIDL_PROGRAM_FILESX86,
            nullptr, SHGFP_TYPE_CURRENT, programFiles)));
        wchar_t shortPath[MAX_PATH]{};
        const auto size = GetShortPathNameW(programFiles, shortPath, MAX_PATH);
        QVERIFY(size > 0 && size < MAX_PATH);
        const auto executable = QString::fromWCharArray(programFiles) + QStringLiteral("/Devour/bin/Devour.exe");
        QVERIFY(app::isCanonicalMsiExecutable(executable, QString::fromWCharArray(shortPath)));
    }

    void msiReconcilePreservesPortableAndUnknownRunValues()
    {
        using Entry = app::WindowsSignInRegistry::Entry;
        QTemporaryDir directory;
        QSettings settings(directory.filePath(QStringLiteral("settings.ini")), QSettings::IniFormat);
        const auto portablePath = directory.filePath(QStringLiteral("Devour.exe"));
        QFile portableExecutable(portablePath);
        QVERIFY(portableExecutable.open(QIODevice::WriteOnly));
        portableExecutable.close();
        QVariant run;
        const app::WindowsSignInRegistry registry{
            [&](Entry entry) -> std::optional<QVariant> { return entry == Entry::Run ? run : QVariant{}; },
            [&](Entry entry, const QVariant& value) {
                if (entry == Entry::Run) run = value;
                return true;
            },
        };
        app::AppPreferences portable(false, settings, app::windowsSignInIntegration(registry, portablePath, false));
        app::AppPreferences msi(false, settings, app::windowsSignInIntegration(registry,
            QStringLiteral("C:/Program Files/Devour/bin/Devour.exe"), true));
        portable.setLaunchAtSignIn(true);
        const QVariant portableCommand = run;
        QVERIFY(portableCommand.isValid());
        msi.reconcileLaunchAtSignIn();
        QCOMPARE(run, portableCommand);
        QVERIFY(msi.launchAtSignIn());
        QVERIFY(portableExecutable.remove());
        msi.reconcileLaunchAtSignIn();
        QVERIFY(run != portableCommand);
        QVERIFY(msi.launchAtSignIn());

        run = QStringLiteral("\"C:/Old/Another.exe\" --at-sign-in");
        const auto unknown = run;
        msi.reconcileLaunchAtSignIn();
        QCOMPARE(run, unknown);
        msi.setLaunchAtSignIn(true);
        QVERIFY(run != unknown);
        QVERIFY(msi.launchAtSignIn());
    }
#endif

    void resetRestoresDefaultOnAndPreservesWindowsVeto()
    {
        using Entry = app::WindowsSignInRegistry::Entry;
        QTemporaryDir directory;
        QSettings settings(directory.filePath(QStringLiteral("settings.ini")), QSettings::IniFormat);
        const auto choice = QStringLiteral("app/launchAtSignInChoice");
        QVariant run;
        QVariant approved;
        const app::WindowsSignInRegistry registry{
            [&](Entry entry) -> std::optional<QVariant> { return entry == Entry::Run ? run : approved; },
            [&](Entry entry, const QVariant& value) {
                (entry == Entry::Run ? run : approved) = value;
                return true;
            },
        };
        app::AppPreferences msi(false, settings, app::windowsSignInIntegration(registry,
            QStringLiteral("C:/Program Files/Devour/bin/Devour.exe"), true));
        msi.setLaunchAtSignIn(false);
        QCOMPARE(settings.value(choice).toString(), QStringLiteral("off"));
        QVERIFY(msi.reset());
        QVERIFY(msi.launchAtSignIn());
        QVERIFY(!settings.contains(choice));

        const auto registered = run;
        approved = QByteArray::fromHex("03000000");
        QVERIFY(msi.reset());
        QCOMPARE(run, registered);
        QCOMPARE(approved.toByteArray(), QByteArray::fromHex("03000000"));
        QVERIFY(msi.launchAtSignInBlocked());
        QVERIFY(!msi.launchAtSignIn());
    }

#if defined(Q_OS_LINUX)
    void xdgSignInUsesLauncherPreservesDesktopVetoAndRejectsSymlink()
    {
        QTemporaryDir directory;
        const auto oldConfig = qgetenv("XDG_CONFIG_HOME");
        const auto restoreConfig = qScopeGuard([&] {
            if (oldConfig.isNull()) qunsetenv("XDG_CONFIG_HOME");
            else qputenv("XDG_CONFIG_HOME", oldConfig);
        });
        qputenv("XDG_CONFIG_HOME", directory.path().toUtf8());
        const auto launcher = directory.filePath(QStringLiteral("launcher.desktop"));
        const auto target = directory.filePath(QStringLiteral("autostart/app.devour.client.desktop"));
        const QByteArray shipped("[Desktop Entry]\nExec=Devour\nTryExec=Devour\nName=Devour\nIcon=network-vpn\n");
        const auto write = [](const QString& path, const QByteArray& data) {
            QFile file(path);
            return file.open(QIODevice::WriteOnly) && file.write(data) == data.size();
        };
        QVERIFY(write(launcher, shipped));
        QSettings settings(directory.filePath(QStringLiteral("settings.ini")), QSettings::IniFormat);
        app::AppPreferences preferences(false, settings, app::xdgSignInIntegration(launcher));
        preferences.reconcileLaunchAtSignIn();
        QVERIFY(preferences.launchAtSignIn());
        QFile entry(target);
        QVERIFY(entry.open(QIODevice::ReadOnly));
        const auto original = entry.readAll();
        entry.close();
        QVERIFY(original.contains("\nExec=/usr/bin/Devour --at-sign-in\n"));
        QVERIFY(original.contains("\nX-GNOME-Autostart-enabled=true\n"));
        QVERIFY(original.contains("\nIcon=network-vpn\n"));
        const auto modeBits = QFile::ReadOwner | QFile::WriteOwner | QFile::ExeOwner |
            QFile::ReadGroup | QFile::WriteGroup | QFile::ExeGroup |
            QFile::ReadOther | QFile::WriteOther | QFile::ExeOther;
        QCOMPARE(QFile::permissions(target) & modeBits,
            QFile::ReadOwner | QFile::WriteOwner | QFile::ReadGroup | QFile::ReadOther);
        for (const auto& veto : {QByteArray("Hidden=true\n"), QByteArray("X-GNOME-Autostart-enabled=false\n")}) {
            auto vetoed = original;
            vetoed.replace("X-GNOME-Autostart-enabled=true\n", veto);
            QVERIFY(write(target, vetoed));
            preferences.reconcileLaunchAtSignIn();
            QVERIFY(preferences.launchAtSignInBlocked());
            QVERIFY(!preferences.launchAtSignIn());
            QVERIFY(entry.open(QIODevice::ReadOnly));
            QCOMPARE(entry.readAll(), vetoed);
            entry.close();
            preferences.setLaunchAtSignIn(true);
            QVERIFY(preferences.launchAtSignIn());
        }
        preferences.setLaunchAtSignIn(false);
        preferences.reconcileLaunchAtSignIn();
        QVERIFY(!QFileInfo::exists(target));
        QVERIFY(preferences.reset());
        if (QFileInfo::exists(target)) QVERIFY(QFile::remove(target));
        QVERIFY(QFile::link(launcher, target));
        preferences.setLaunchAtSignIn(true);
        QVERIFY(QFileInfo(target).isSymLink());
        QVERIFY(preferences.launchAtSignInError());
        QFile untouched(launcher);
        QVERIFY(untouched.open(QIODevice::ReadOnly));
        QCOMPARE(untouched.readAll(), shipped);
    }

    void xdgReconcileAndResetPreserveUserEntries_data()
    {
        QTest::addColumn<QByteArray>("execLine");
        QTest::addColumn<QByteArray>("extraKeys");
        QTest::addColumn<bool>("symlink");
        QTest::addColumn<bool>("blocked");
        QTest::addColumn<bool>("replaced");
        QTest::newRow("quoted exec") << QByteArray("Exec=\"/usr/bin/Devour\" --at-sign-in\n")
            << QByteArray{} << false << false << false;
        QTest::newRow("custom keys on stale path") << QByteArray("Exec=/missing/Devour --at-sign-in\n")
            << QByteArray("OnlyShowIn=KDE;\n") << false << false << false;
        QTest::newRow("generated entry on stale path") << QByteArray("Exec=/missing/Devour --at-sign-in\n")
            << QByteArray{} << false << false << true;
        QTest::newRow("symlink enabled") << QByteArray("Exec=/usr/bin/Devour --at-sign-in\n")
            << QByteArray{} << true << false << false;
        QTest::newRow("symlink veto") << QByteArray("Exec=/usr/bin/Devour --at-sign-in\n")
            << QByteArray("Hidden=true\n") << true << true << false;
        QTest::newRow("regular veto") << QByteArray("Exec=/usr/bin/Devour --at-sign-in\n")
            << QByteArray("Hidden=true\n") << false << true << false;
    }

    void xdgReconcileAndResetPreserveUserEntries()
    {
        QFETCH(QByteArray, execLine);
        QFETCH(QByteArray, extraKeys);
        QFETCH(bool, symlink);
        QFETCH(bool, blocked);
        QFETCH(bool, replaced);
        QTemporaryDir directory;
        const auto oldConfig = qgetenv("XDG_CONFIG_HOME");
        const auto restoreConfig = qScopeGuard([&] {
            if (oldConfig.isNull()) qunsetenv("XDG_CONFIG_HOME");
            else qputenv("XDG_CONFIG_HOME", oldConfig);
        });
        qputenv("XDG_CONFIG_HOME", directory.path().toUtf8());
        const auto launcher = directory.filePath(QStringLiteral("launcher.desktop"));
        const auto target = directory.filePath(QStringLiteral("autostart/app.devour.client.desktop"));
        const auto stored = symlink ? directory.filePath(QStringLiteral("dotfiles.desktop")) : target;
        const QByteArray shipped("[Desktop Entry]\nExec=Devour\nTryExec=Devour\nName=Devour\n");
        const auto original = "[Desktop Entry]\n" + execLine +
            "X-GNOME-Autostart-enabled=true\nTryExec=Devour\nName=Devour\n" + extraKeys;
        const auto write = [](const QString& path, const QByteArray& data) {
            QFile file(path);
            return file.open(QIODevice::WriteOnly) && file.write(data) == data.size();
        };
        const auto read = [](const QString& path) {
            QFile file(path);
            return file.open(QIODevice::ReadOnly) ? file.readAll() : QByteArray{};
        };
        QVERIFY(QDir().mkpath(QFileInfo(target).absolutePath()));
        QVERIFY(write(launcher, shipped));
        QVERIFY(write(stored, original));
        if (symlink) QVERIFY(QFile::link(stored, target));
        QSettings settings(directory.filePath(QStringLiteral("settings.ini")), QSettings::IniFormat);
        const auto choice = QStringLiteral("app/launchAtSignInChoice");
        settings.setValue(choice, QStringLiteral("on"));
        app::AppPreferences preferences(false, settings, app::xdgSignInIntegration(launcher));
        preferences.reconcileLaunchAtSignIn();
        if (replaced) QVERIFY(read(target).contains("\nExec=/usr/bin/Devour --at-sign-in\n"));
        else QCOMPARE(read(stored), original);
        QCOMPARE(preferences.launchAtSignInBlocked(), blocked);
        QCOMPARE(preferences.launchAtSignIn(), !blocked);
        QVERIFY(!preferences.launchAtSignInError());
        QVERIFY(preferences.reset());
        QVERIFY(!settings.contains(choice));
        if (!replaced) QCOMPARE(read(stored), original);
        QCOMPARE(preferences.launchAtSignInBlocked(), blocked);
        QCOMPARE(preferences.launchAtSignIn(), !blocked);
        QCOMPARE(QFileInfo(target).isSymLink(), symlink);
        if (symlink) {
            preferences.setLaunchAtSignIn(false);
            QVERIFY(preferences.launchAtSignInError());
            QCOMPARE(read(stored), original);
        }
    }
#endif

    void tunnelProtocolPersistsImmediatelyAndClearsOnReset()
    {
        QTemporaryDir temporary(QDir::tempPath() + QStringLiteral("/devour-protocol-XXXXXX"));
        QVERIFY(temporary.isValid());
        QSettings writable(temporary.filePath(QStringLiteral("settings.ini")), QSettings::IniFormat);
        app::AppPreferences preferences(false, writable);
        QCOMPARE(preferences.tunnelProtocol(), QString{});
        preferences.setTunnelProtocol(QStringLiteral("hysteria2"));
        // Synced at once: a crash right after a working connection keeps it.
        QSettings reloaded(writable.fileName(), QSettings::IniFormat);
        QCOMPARE(reloaded.value(QStringLiteral("route/tunnelProtocol")).toString(), QStringLiteral("hysteria2"));
        preferences.setTunnelProtocol(QStringLiteral("Not a code!"));
        QCOMPARE(preferences.tunnelProtocol(), QStringLiteral("hysteria2"));
        preferences.setTunnelProtocol(QString{});
        QCOMPARE(preferences.tunnelProtocol(), QString{});
        preferences.setTunnelProtocol(QStringLiteral("vless_tls"));
        QVERIFY(preferences.reset());
        QCOMPARE(preferences.tunnelProtocol(), QString{});
    }

    void survivingLocalSessionRequiresStopBeforeExplicitOperatorRestage()
    {
        Fixture fixture(true);
#ifdef _WIN32
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.serviceSessionDiscoveryPending() && fixture.controller.stopRetryAvailable() &&
            fixture.controller.canDisconnect(), 3000);
#else
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.serviceSessionDiscoveryPending() &&
            fixture.controller.canDisconnect(), 3000);
#endif
        QVERIFY(!fixture.controller.canStart());
        QVERIFY(!fixture.controller.online());
        QVERIFY(fixture.controller.stopRetryAvailable());
        QVERIFY(!fixture.controller.useOperatorProfile());
        QCOMPARE(fixture.state->bootstraps.load(), 1);
        fixture.controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.canDisconnect() && !fixture.controller.stopping() &&
            !fixture.controller.serviceSessionDiscoveryPending(), 3000);
        QVERIFY(!fixture.state->survivingSession);
        QVERIFY(fixture.controller.useOperatorProfile());
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart() && fixture.controller.clientProfileReady(), 3000);
        QCOMPARE(fixture.state->bootstraps.load(), 2);
        const std::lock_guard lock(fixture.state->mutex);
        QVERIFY(fixture.state->attempted.empty());
    }

    void importedWireGuardKeysConnectFailOverReconnectAndStop_data()
    {
        QTest::addColumn<bool>("amnezia");
        QTest::addColumn<QString>("mode");
        QTest::addColumn<bool>("selectedFails");
        for (const bool amnezia : {false, true}) {
            for (const auto* mode : {"no_blocking", "normal", "strict"}) {
                const auto row = QByteArray(amnezia ? "awg_" : "wg_") + mode;
                QTest::newRow((row + "_selected").constData()) << amnezia << QString::fromLatin1(mode) << false;
                QTest::newRow((row + "_failover").constData()) << amnezia << QString::fromLatin1(mode) << true;
            }
        }
    }

    void importedWireGuardKeysConnectFailOverReconnectAndStop()
    {
        QFETCH(bool, amnezia);
        QFETCH(QString, mode);
        QFETCH(bool, selectedFails);
        auto state = std::make_shared<State>();
        state->supportedProtocols = {"trojan", "wg_adaptive", "amneziawg"};
        state->typedProtection = true;
        state->modeledProtectionTransitions = true;
        state->typedMode = protectionMode(mode);
        // No tunnel/request exists before this click. An OnlineProtected
        // phase with an Open observation is invalid for Normal/Strict and
        // correctly refuses Normal's baseline admission before Connect.
        state->typedPhase = agent::protection::ProtectionPhase::IdleOpen;
        Fixture fixture(false, state);
        auto& controller = fixture.controller;
        controller.setSessionControlClientFactory([state] { return std::make_unique<LocalClient>(state); });
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy(), 3000);
        const auto initialProtection = LocalClient(state).protectionStatus();
        QVERIFY(agent::validProtectionSnapshot(initialProtection));
        auto* lifecycle = controller.findChild<app::ClientLifecycleController*>();
        auto* protection = qobject_cast<app::ProtectionController*>(controller.protectionController());
        QVERIFY(lifecycle && protection);
        QVERIFY(protection->applyStatus(initialProtection, lifecycle->subscriptionGeneration(), 100U));
        QCOMPARE(protection->mode(), mode);
        const auto reserve = fixture.addConfiguration(ServerA, importedWireGuardConfiguration(!amnezia));
        const auto selected = fixture.addConfiguration(ServerA, importedWireGuardConfiguration(amnezia));
        const auto other = fixture.addConfiguration(ServerB, importedWireGuardConfiguration(amnezia));
        QVERIFY(!reserve.isEmpty() && !selected.isEmpty() && !other.isEmpty());
        if (selectedFails) state->failCandidateIds.insert(selected.toStdString());
        const auto expected = selectedFails ? reserve : selected;
        const auto expectedProtocol = (selectedFails ? !amnezia : amnezia)
            ? QStringLiteral("amneziawg") : QStringLiteral("wg_adaptive");
        const auto operatorServers = controller.entryServers();
        const auto diagnosticState = [&] {
            return QStringLiteral("state=%1 failure=%2 home=%3 pool=%4")
                .arg(controller.connectionState(), controller.connectionFailure(),
                    controller.homeActionError(), fixture.pool.error());
        };
        bool admitted = false;
        QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = controller.connectPoolKey(selected)), 3000);
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online(), qPrintable(diagnosticState()), 3000);
        QCOMPARE(controller.activeCandidateId(), expected);
        QCOMPARE(controller.activeProtocol(), expectedProtocol);
        QCOMPARE(controller.selectedPoolKeyId(), selected);
        QCOMPARE(controller.eligibleCandidateCount(), 2);
        QVERIFY(controller.poolSourceActive());
        QCOMPARE(controller.entryServers(), operatorServers);
        QVERIFY(controller.exitRegion().isEmpty());
        QCOMPARE(state->protection.load(), mode != QStringLiteral("no_blocking"));
        QCOMPARE(state->bootstraps.load(), 1);
        QCOMPARE(state->signedStages.load(), 0);
        {
            const std::lock_guard lock(state->mutex);
            QVERIFY(state->typedLocalStage);
            QCOMPARE(state->stagedProfileId, ServerA.toStdString());
            QCOMPARE(state->stagedServerId, ServerA.toStdString());
            QCOMPARE(state->stagedIds.size(), std::size_t(2));
            QCOMPARE(state->stagedIds.front(), selected.toStdString());
            QVERIFY(std::ranges::find(state->stagedIds, reserve.toStdString()) != state->stagedIds.end());
            QVERIFY(std::ranges::find(state->stagedIds, other.toStdString()) == state->stagedIds.end());
            QVERIFY(std::ranges::find(state->stagedIds, "operator-key") == state->stagedIds.end());
            QCOMPARE(state->attempted.front(), selected.toStdString());
            QVERIFY(std::ranges::find(state->attempted, other.toStdString()) == state->attempted.end());
        }
        std::size_t attemptsBeforeReconnect = 0U;
        {
            const std::lock_guard lock(state->mutex);
            attemptsBeforeReconnect = state->attempted.size();
        }
        // The same production protected teardown/restart path used for a
        // changed policy must preserve the saved-key source and guard mode.
        controller.splitTunnelPolicyUpdated();
        controller.applySplitTunnelPolicyUpdate();
        QTRY_VERIFY2_WITH_TIMEOUT(controller.online() && state->protectedCommandEntered.load(), qPrintable(diagnosticState()), 3000);
        {
            const std::lock_guard lock(state->mutex);
            QVERIFY(state->attempted.size() > attemptsBeforeReconnect);
            QCOMPARE(state->attempted.back(), expected.toStdString());
            QVERIFY(std::ranges::find(state->attempted, other.toStdString()) == state->attempted.end());
            QVERIFY(std::ranges::find(state->attempted, "operator-key") == state->attempted.end());
        }
        QCOMPARE(controller.selectedPoolKeyId(), selected);
        QCOMPARE(controller.activeProtocol(), expectedProtocol);
        QCOMPARE(state->protectionReleases.load(), 0);
        QCOMPARE(state->protection.load(), mode != QStringLiteral("no_blocking"));
        if (mode != QStringLiteral("no_blocking")) QVERIFY(!state->protectionLostDuringReconnect);
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 3000);
        QVERIFY(!controller.online());
        QVERIFY(!controller.connectionRequestedForTesting());
        QVERIFY(!state->protection);
        QCOMPARE(state->protectionReleases.load(), 1);
        QVERIFY(controller.useOperatorProfile());
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && state->bootstraps.load() == 2, 3000);
        QVERIFY(!controller.poolSourceActive());
    }

#if defined(_WIN32) || defined(WIN32)
    void desktopPoolConnectionIntent_data()
    {
        QTest::addColumn<bool>("switchServer");
        QTest::addColumn<bool>("serviceOutage");
        QTest::addColumn<bool>("stopBeforeRetry");
        QTest::newRow("switch") << true << false << false;
        QTest::newRow("retry_switch") << true << true << false;
        QTest::newRow("stop_before_retry") << true << true << true;
        QTest::newRow("home_start_and_restore") << false << false << false;
    }

    void desktopPoolConnectionIntent()
    {
        QFETCH(bool, switchServer);
        QFETCH(bool, serviceOutage);
        QFETCH(bool, stopBeforeRetry);
        QTemporaryDir directory;
        QVERIFY(directory.isValid());
        const auto path = directory.filePath(QStringLiteral("intent.ini"));
        const auto intent = [&] {
            return QSettings(path, QSettings::IniFormat).value(QStringLiteral("runtime/desktopConnectionIntent")).toMap();
        };
        auto state = std::make_shared<State>();
        state->typedProtection = true;
        state->modeledProtectionTransitions = true;
        state->typedPhase = agent::protection::ProtectionPhase::IdleOpen;
        state->admitFreshConnectAfterOwnerRelease = true;
        const auto client = [state] { return std::make_unique<LocalClient>(state); };
        QString first;
        {
            Fixture fixture(false, state);
            auto& controller = fixture.controller;
            controller.setSessionControlClientFactory(client);
            QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy(), 5000);
            auto* lifecycle = controller.findChild<app::ClientLifecycleController*>();
            auto* protection = qobject_cast<app::ProtectionController*>(controller.protectionController());
            QVERIFY(lifecycle && protection);
            QVERIFY(protection->applyStatus(LocalClient(state).protectionStatus(), lifecycle->subscriptionGeneration(), 100U));
            QCOMPARE(protection->mode(), QStringLiteral("normal"));
            controller.enableDesktopConnectionIntent(path);
            first = fixture.add(ServerA);
            const auto second = fixture.add(ServerB);
            QVERIFY(!first.isEmpty() && !second.isEmpty() && first != second);
            bool admitted = false;
            QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = controller.connectPoolKey(first)), 5000);
            QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 5000);
            QCOMPARE(controller.activeCandidateId(), first);
            QCOMPARE(intent().value("poolKey").toString(), first);
            controller.stop();
            QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping() && controller.canStart(), 5000);
            QVERIFY(intent().isEmpty());
            QCOMPARE(controller.selectedPoolKeyId(), first);

            if (switchServer) {
                // A is still prepared. Lose the service only during the explicit request for B.
                { const std::lock_guard lock(state->mutex); state->ownerReleaseStatusUnavailable = serviceOutage; }
                const bool accepted = controller.connectPoolKey(second);
                { const std::lock_guard lock(state->mutex); state->ownerReleaseStatusUnavailable = false; }
                QVERIFY(accepted);
                QCOMPARE(intent().value("poolKey").toString(), second);
                if (serviceOutage) {
                    QVERIFY(controller.connectionRequestedForTesting());
                    QVERIFY(!controller.online());
                    QCOMPARE(state->localStages.load(), 1);
                }
                if (stopBeforeRetry) {
                    controller.stop();
                    QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping(), 5000);
                    // Cross the two-second retry boundary and check transient attempts as well.
                    QTest::qWait(2500);
                    QVERIFY(!controller.connectionRequestedForTesting() && !controller.online());
                    QVERIFY(intent().isEmpty());
                    QCOMPARE(state->localStages.load(), 1);
                    const std::lock_guard lock(state->mutex);
                    QCOMPARE(state->attempted, std::vector<std::string>{first.toStdString()});
                    return;
                }
                QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 8000);
                QCOMPARE(controller.selectedPoolKeyId(), second);
                QCOMPARE(controller.activeCandidateId(), second);
                QCOMPARE(intent().value("poolKey").toString(), second);
                QCOMPARE(intent().value("profile").toString(), ServerB);
                QCOMPARE(state->localStages.load(), 2);
                {
                    const std::lock_guard lock(state->mutex);
                    QCOMPARE(state->stagedServerId, ServerB.toStdString());
                    QCOMPARE(state->stagedIds, std::vector<std::string>{second.toStdString()});
                    const std::vector<std::string> expected{first.toStdString(), second.toStdString()};
                    QCOMPARE(state->attempted, expected);
                }
                controller.stop();
                return;
            }

            // Home starts the existing selection, without a second connectPoolKey call.
            controller.start();
            QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 5000);
            QCOMPARE(controller.activeCandidateId(), first);
            QCOMPARE(intent().value("poolKey").toString(), first);
            QCOMPARE(intent().value("profile").toString(), ServerA);
        }

        // A fresh controller starts on the operator profile with no surviving tunnel.
        Fixture restarted(false, state);
        auto& controller = restarted.controller;
        controller.enableDesktopConnectionIntent(path);
        controller.setSessionControlClientFactory(client);
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 9000);
        QVERIFY(controller.poolSourceActive());
        QCOMPARE(controller.selectedPoolKeyId(), first);
        QCOMPARE(controller.activeCandidateId(), first);
        controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!controller.canDisconnect() && !controller.stopping() && controller.canStart(), 5000);
        QVERIFY(controller.useOperatorProfile());
        QTRY_VERIFY_WITH_TIMEOUT(controller.canStart() && !controller.clientLifecycleBusy(), 5000);
        controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(controller.online(), 5000);
        QCOMPARE(controller.activeCandidateId(), QStringLiteral("operator-key"));
        QCOMPARE(intent().value("profile").toString(), QString::fromLatin1(OperatorProfile));
        QVERIFY(intent().value("poolKey").toString().isEmpty());
        controller.stop();
    }
#endif

    void connectsOnlySelectedServerAndPreservesOperatorControls()
    {
        Fixture fixture;
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart() && !fixture.controller.clientLifecycleBusy(), 3000);
        const auto reserve = fixture.add(ServerA);
        const auto selected = fixture.add(ServerA);
        const auto other = fixture.add(ServerB);
        QVERIFY(!reserve.isEmpty());
        QVERIFY(!selected.isEmpty());
        QVERIFY(!other.isEmpty());
        const auto operatorServers = fixture.controller.entryServers();
        QVERIFY(fixture.controller.setManagedProtocolPin(QStringLiteral("trojan")));
        bool admitted = false;
        QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = fixture.controller.connectPoolKey(selected)), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online(), 3000);
        QVERIFY(fixture.controller.poolSourceActive());
        QCOMPARE(fixture.controller.selectedPoolKeyId(), selected);
        QCOMPARE(fixture.controller.eligibleCandidateCount(), 2);
        QVERIFY(fixture.controller.entryServers() == operatorServers);
        QVERIFY(fixture.controller.exitRegion().isEmpty());
        QVERIFY(!fixture.controller.exits().value(QStringLiteral("available")).toBool());
        fixture.controller.selectExit(QStringLiteral("fr"));
        QCOMPARE(fixture.state->exitSelections.load(), 0);
        QCOMPARE(fixture.state->signedStages.load(), 0);
        QCOMPARE(fixture.state->bootstraps.load(), 1);
        QVERIFY(!fixture.controller.useOperatorProfile());
        QVERIFY(!fixture.controller.removePoolKey(selected));
        QVERIFY(!fixture.pool.removeKey(selected));
        QVERIFY(!fixture.pool.removeServer(ServerA));
        // An established tunnel blocks only removals: adding and renaming keys
        // never touches what is already sealed to the agent.
        QVERIFY(fixture.pool.renameServer(ServerA, QStringLiteral("Renamed while connected")));
        QVERIFY(!fixture.add(ServerB).isEmpty());
        {
            const std::lock_guard lock(fixture.state->mutex);
            QCOMPARE(fixture.state->stagedIds.size(), std::size_t(2));
            QCOMPARE(fixture.state->stagedIds.front(), selected.toStdString());
            QVERIFY(std::ranges::find(fixture.state->stagedIds, reserve.toStdString()) != fixture.state->stagedIds.end());
            QVERIFY(std::ranges::find(fixture.state->stagedIds, other.toStdString()) == fixture.state->stagedIds.end());
            QCOMPARE(fixture.state->attempted.front(), selected.toStdString());
            QVERIFY(std::ranges::any_of(fixture.state->persistenceContexts, [](const auto& context) {
                return context.profileId == ServerA.toStdString();
            }));
        }
        fixture.controller.stop();
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.canDisconnect(), 3000);
        QVERIFY(fixture.controller.useOperatorProfile());
        QTRY_VERIFY_WITH_TIMEOUT(fixture.state->bootstraps.load() == 2 && fixture.controller.canStart(), 3000);
        QVERIFY(!fixture.controller.poolSourceActive());
        QVERIFY(fixture.controller.selectedPoolKeyId().isEmpty());
        QCOMPARE(fixture.controller.eligibleCandidateCount(), 1);
        fixture.controller.start();
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online(), 3000);
        {
            const std::lock_guard lock(fixture.state->mutex);
            QCOMPARE(fixture.state->attempted.back(), std::string("operator-key"));
        }
        fixture.controller.stop();
    }

    void stopDuringAdmissionNeverStartsThePreparedKey()
    {
        Fixture fixture;
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart() && !fixture.controller.clientLifecycleBusy(), 3000);
        const auto selected = fixture.add(ServerA);
        QVERIFY(!selected.isEmpty());
        fixture.state->holdStage = true;
        bool admitted = false;
        QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = fixture.controller.connectPoolKey(selected)), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.state->stageEntered.load(), 3000);
        QVERIFY(fixture.controller.poolConnectionPending());
        QVERIFY(fixture.controller.busy());
        QVERIFY(!fixture.controller.canStart());
        QVERIFY(!fixture.controller.useOperatorProfile());
        fixture.controller.stop();
        fixture.release();
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.poolConnectionPending(), 3000);
        QVERIFY(fixture.controller.poolSourceActive());
        QVERIFY(!fixture.controller.online());
        QVERIFY(!fixture.controller.connectionRequestedForTesting());
        QCOMPARE(fixture.state->bootstraps.load(), 1);
        {
            const std::lock_guard lock(fixture.state->mutex);
            QVERIFY(fixture.state->attempted.empty());
        }
        QVERIFY(fixture.controller.useOperatorProfile());
        QTRY_VERIFY_WITH_TIMEOUT(fixture.state->bootstraps.load() == 2 && fixture.controller.canStart(), 3000);
    }

    void rejectedLocalStageRestagesOperatorWithoutStartingIt_data()
    {
        QTest::addColumn<bool>("capabilityRefused");
        QTest::addColumn<bool>("stoppedSavedSource");
        QTest::newRow("native_rejection") << false << false;
        QTest::newRow("android_capability_refusal") << true << false;
        QTest::newRow("native_rejection_after_stopped_saved_source") << false << true;
    }

    void rejectedLocalStageRestagesOperatorWithoutStartingIt()
    {
        QFETCH(bool, capabilityRefused);
        QFETCH(bool, stoppedSavedSource);
        Fixture fixture(false, std::make_shared<State>(), !capabilityRefused);
        QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.canStart() && !fixture.controller.clientLifecycleBusy(), 3000);
        const auto selected = capabilityRefused
            ? fixture.addConfiguration(ServerA, importedWireGuardConfiguration(false)) : fixture.add(ServerA);
        QVERIFY(!selected.isEmpty());
        if (stoppedSavedSource) {
            const auto prior = fixture.addConfiguration(ServerB,
                QStringLiteral("trojan://synthetic-prior-test-password@prior.example:443#Prior"));
            QVERIFY(!prior.isEmpty());
            bool priorAdmitted = false;
            QTRY_VERIFY_WITH_TIMEOUT(priorAdmitted || (priorAdmitted = fixture.controller.connectPoolKey(prior)), 3000);
            QTRY_VERIFY_WITH_TIMEOUT(fixture.controller.online(), 3000);
            fixture.controller.stop();
            QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.canDisconnect() && !fixture.controller.stopping(), 3000);
            QVERIFY(fixture.controller.poolSourceActive());
        }
        const auto stagesBefore = fixture.state->localStages.load();
        const auto attemptedBefore = [&] {
            const std::lock_guard lock(fixture.state->mutex);
            return fixture.state->attempted;
        }();
        fixture.state->failStage = true;
        bool admitted = false;
        QTRY_VERIFY_WITH_TIMEOUT(admitted || (admitted = fixture.controller.connectPoolKey(selected)), 3000);
        QTRY_VERIFY_WITH_TIMEOUT(!fixture.controller.poolConnectionPending() && fixture.controller.canStart() &&
            fixture.controller.clientProfileReady(), 3000);
        QVERIFY(!fixture.controller.poolSourceActive());
        QVERIFY(!fixture.controller.connectionRequestedForTesting());
        QCOMPARE(fixture.state->bootstraps.load(), 2);
        QCOMPARE(fixture.state->localStages.load() - stagesBefore, capabilityRefused ? 0 : 1);
        QCOMPARE(fixture.pool.error(), capabilityRefused ? QStringLiteral("protocol_unavailable")
            : QStringLiteral("local_stage_rejected"));
        QVERIFY(!fixture.controller.homeActionError().isEmpty());
        const std::lock_guard lock(fixture.state->mutex);
        QCOMPARE(fixture.state->attempted, attemptedBefore);
    }
};
int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    // Default controller caches stay under the test build, including in CI.
    const auto scratch = QDir(QCoreApplication::applicationDirPath()).filePath(QStringLiteral("offline-test-settings"));
    if (!QDir().mkpath(scratch)) return 2;
    QTemporaryDir settings(scratch + QStringLiteral("/key-pool-app-settings-XXXXXX"));
    settings.setAutoRemove(false);
    if (!settings.isValid()) return 2;
    QCoreApplication::setOrganizationName(QStringLiteral("DevourOfflineTests"));
    QCoreApplication::setApplicationName(QStringLiteral("KeyPoolApplicationControllerTests"));
    QSettings::setDefaultFormat(QSettings::IniFormat);
    application.setProperty("testSettingsRoot", settings.path());
    KeyPoolApplicationControllerTests tests;
    return QTest::qExec(&tests, argc, argv);
}
#include "KeyPoolApplicationControllerTests.moc"
