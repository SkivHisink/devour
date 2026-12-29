#include "app/ApplicationController.h"
#include "app/ClientSubscriptionController.h"
#include "app/DiagnosticsController.h"
#include "app/ProtectionController.h"
#include "app/ResponsiveTunnelAgent.h"
#include "tests/qt/FakeClientUpdateRuntime.h"

#include "failover/FailoverTypes.h"
#include "failover/IMultiTunnelAgent.h"
#include "failover/IVpnAgent.h"

#include <QQmlContext>
#include <QQmlComponent>
#include <QQmlEngine>
#include <QDir>
#include <QEventLoop>
#include <QColor>
#include <QClipboard>
#include <QFileInfo>
#include <QFont>
#include <QFontDatabase>
#include <QGuiApplication>
#include <QImage>
#include <QLocale>
#include <QQuickWindow>
#include <QPalette>
#include <QTranslator>
#include <QSettings>
#include <QTemporaryDir>
#include <QTest>
#include <QTimer>
#include <QtQuickTest>

#include <algorithm>
#include <atomic>
#include <array>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <stop_token>
#include <thread>
#include <type_traits>
#include <unordered_map>
#include <utility>
#include <vector>

namespace {

using namespace std::chrono_literals;
using devour::app::ApplicationController;
using devour::app::ClientLifecycleSnapshot;
using devour::app::ClientPolicySnapshot;
using devour::app::ClientMetadataSnapshot;
using devour::app::IClientLifecycleRuntime;
using devour::failover::AgentConnectResult;
using devour::failover::Candidate;
using devour::failover::FailoverPolicy;
using devour::failover::HealthSnapshot;
using devour::failover::PathState;
using devour::failover::StandbySupportStatus;
using devour::failover::TunnelAgentCapabilities;
using devour::failover::TunnelDescriptor;
using devour::failover::TunnelHandle;
using devour::failover::TunnelPrepareResult;
using devour::failover::TunnelPromotionResult;

[[nodiscard]] std::vector<Candidate> testCandidates();
[[nodiscard]] FailoverPolicy testPolicy();
void verifyAutomaticDisconnectRecoveryKeepsPolling();

struct QuickDiagnosticsState {
    devour::diagnostics::ConnectionDiagnosticModel model;
    devour::diagnostics::DiagnosticSessionContext context;
    devour::app::DiagnosticUiSnapshot ui;
    std::optional<devour::client::PreparedDiagnosticsRequest> pending;
    std::uint64_t previewRevision{9007199254740992ULL};
    std::uint64_t operationSequence{0};
    std::uint64_t receiptVersion{0};
    std::uint64_t operationBase{0};
    std::chrono::steady_clock::time_point stageTime{std::chrono::steady_clock::now()};
    std::condition_variable changed;
    bool observationsAvailable{true};
    bool holdChecks{false};
    bool holdSend{false};
    bool receiptExpired{false};
    bool storageFailure{false};
    bool refuseCommands{false};
    bool sameRetryRequest{true};
    int checksStarted{0};
    int polls{0};
    int posts{0};
    int cancels{0};
    int discarded{0};
    std::string submittedBody;
    std::string firstSubmittedBody;
    std::string firstSubmittedKey;
};

struct QuickPolicyState {
    std::mutex mutex;
    ClientPolicySnapshot snapshot;
    ClientMetadataSnapshot metadata;
    std::string metadataLocale;
    int metadataRefreshCount{0};
    devour::app::ClientSubscriptionResourceSnapshot subscription;
    int subscriptionRefreshCount{0};
    QuickDiagnosticsState diagnostics;
    devour::agent::ProtectionSnapshot protection;
    std::condition_variable protectionStatusChanged;
    bool holdProtectionStatus{false};
    bool protectionStatusEntered{false};
    int protectionMutations{0};
    int lastPauseSeconds{0};
    devour::app::ClientDevicesResourceSnapshot devices;
    devour::app::ClientDeviceCommand lastDeviceCommand;
    int deviceMutations{0};
    bool pairingUnenrolled{false};
    bool pairingCompletionPending{false};
    devour::client::PairingSnapshot pairing;
    int pairingCalls{0};
    std::condition_variable activationChanged;
    bool activationFixtureEnabled{false};
    bool holdActivation{false};
    bool activationReleased{false};
    bool activationSucceeds{false};
    bool activationReturnsPending{false};
    std::string submittedAccessKey;
    std::string connectionExitRegion;
    bool pendingEnrollmentFixture{false};
    int recoveryCalls{0};
    int activationCalls{0};
    int newAccessKeyCalls{0};
    int pendingRetirementCalls{0};
    int observeCalls{0};
    int replacementCalls{0};
    devour::client::ClientApiRequestControl enrollmentControl;
};

// This ledger has no filesystem or registry access. The real ledger's atomic
// store/locking contracts are verified by its separate Qt tests.
class QuickSubscriptionLedger final : public devour::app::ISubscriptionNotificationLedger {
public:
    [[nodiscard]] devour::app::SubscriptionNotificationClaim claim(
        const devour::app::SubscriptionNotificationKey& key) override
    {
        if (fail) return devour::app::SubscriptionNotificationClaim::StorageFailure;
        const bool claimed = std::ranges::any_of(keys, [&key](const auto& previous) {
            return previous.accountScope == key.accountScope && previous.audience == key.audience &&
                previous.paidExpiryUnixSeconds == key.paidExpiryUnixSeconds &&
                static_cast<int>(previous.stage) >= static_cast<int>(key.stage);
        });
        if (claimed) return devour::app::SubscriptionNotificationClaim::AlreadyClaimed;
        keys.push_back(key);
        return devour::app::SubscriptionNotificationClaim::Claimed;
    }
    bool fail{false};
    std::vector<devour::app::SubscriptionNotificationKey> keys;
};

class QuickTestLifecycleRuntime final : public IClientLifecycleRuntime {
public:
    explicit QuickTestLifecycleRuntime(std::shared_ptr<QuickPolicyState> policy) : policy_(std::move(policy)) {}
    void setEnrollmentRequestControl(const devour::client::ClientApiRequestControl& control) override
    {
        const std::lock_guard lock(policy_->mutex);
        policy_->enrollmentControl = control;
    }
    [[nodiscard]] ClientLifecycleSnapshot observe() override
    {
        {
            const std::lock_guard lock(policy_->mutex);
            ++policy_->observeCalls;
            // The draft cancellation barrier now observes the serial worker's
            // result while retaining the exact pending operation.
            ++policy_->newAccessKeyCalls;
        }
        return bootstrap();
    }
    [[nodiscard]] ClientLifecycleSnapshot abandonPendingEnrollment() override
    {
        const std::lock_guard lock(policy_->mutex);
        ++policy_->pendingRetirementCalls;
        policy_->pendingEnrollmentFixture = false;
        policy_->pairingUnenrolled = true;
        return {.state = devour::client::EnrollmentState::Unenrolled,
            .credentialIdentityEvaluated = true};
    }
    [[nodiscard]] ClientLifecycleSnapshot activate(const std::string& key) override
    {
        std::unique_lock lock(policy_->mutex);
        ++policy_->activationCalls;
        if (!policy_->activationFixtureEnabled) {
            lock.unlock();
            return IClientLifecycleRuntime::activate(key);
        }
        policy_->submittedAccessKey = key;
        const auto cancellation = policy_->enrollmentControl.stopToken;
        std::stop_callback cancelled(cancellation, [policy = policy_] {
            policy->activationChanged.notify_all();
        });
        if (policy_->holdActivation) {
            // Bounded even when a failing QML assertion skips the release.
            policy_->activationChanged.wait_for(lock, 10s, [&] {
                return policy_->activationReleased || !policy_->holdActivation || cancellation.stop_requested();
            });
        }
        if (cancellation.stop_requested()) {
            policy_->holdActivation = false;
            return {.state = devour::client::EnrollmentState::Unenrolled,
                .error = devour::client::EnrollmentLifecycleError::ApiFailure,
                .apiError = devour::client::ClientApiError::Cancelled,
                .credentialIdentityEvaluated = true};
        }
        const bool success = policy_->activationReleased && policy_->activationSucceeds;
        policy_->holdActivation = false;
        if (policy_->activationReleased && policy_->activationReturnsPending) {
            policy_->pendingEnrollmentFixture = true;
            policy_->pairingUnenrolled = false;
            lock.unlock();
            return bootstrap();
        }
        if (!success) {
            return {.state = devour::client::EnrollmentState::Unenrolled,
                .error = devour::client::EnrollmentLifecycleError::ApiFailure,
                .apiError = devour::client::ClientApiError::AccessKeyBound,
                .credentialIdentityEvaluated = true};
        }
        policy_->pendingEnrollmentFixture = false;
        policy_->pairingUnenrolled = false;
        lock.unlock();
        return bootstrap();
    }
    [[nodiscard]] ClientLifecycleSnapshot activateReplacement(const std::string& key) override
    {
        {
            const std::lock_guard lock(policy_->mutex);
            ++policy_->replacementCalls;
        }
        return activate(key);
    }
    [[nodiscard]] ClientLifecycleSnapshot recover() override
    {
        {
            const std::lock_guard lock(policy_->mutex);
            ++policy_->recoveryCalls;
        }
        return bootstrap();
    }
    [[nodiscard]] devour::app::ClientPairingResult executePairing(const devour::app::ClientPairingOperation operation,const std::string&) override
    {
        std::unique_lock lock(policy_->mutex);using namespace devour::client;using namespace devour::app;
        ++policy_->pairingCalls;
        if(!policy_->pairingUnenrolled)return {.error=PairingLifecycleError::ExistingCredentials};
        policy_->pairing={.state=operation==ClientPairingOperation::Poll ? (policy_->pairingCompletionPending
                ? PairingLifecycleState::CompletionPending : PairingLifecycleState::Approved):
                operation==ClientPairingOperation::Complete ? PairingLifecycleState::PairedOffline:PairingLifecycleState::Claimed,
            .pairingId="55555555-5555-4555-8555-555555555555",.fingerprint="RB-FAKE-FINGERPRINT",
            .expiresAtUnixSeconds=std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count()+300};
        ClientPairingResult result{.snapshot=policy_->pairing};
        if(operation==ClientPairingOperation::Complete){policy_->pairingUnenrolled=false;lock.unlock();result.enrollment=bootstrap();}
        return result;
    }
    [[nodiscard]] devour::app::ClientDevicesResourceSnapshot executeDevices(const devour::app::ClientDeviceCommand& command) override
    {
        const std::lock_guard lock(policy_->mutex);
        auto& state=policy_->devices;
        if(command.action!=devour::app::ClientDeviceAction::Refresh){
            ++policy_->deviceMutations;policy_->lastDeviceCommand=command;
            if(state.value){
                auto row=std::ranges::find(state.value->devices,command.target,&devour::app::ClientDeviceRow::id);
                if(row!=state.value->devices.end()){
                    if(command.action==devour::app::ClientDeviceAction::Rename)row->name=command.name;
                    else if(command.action==devour::app::ClientDeviceAction::Revoke){
                        row->state=devour::app::ClientDeviceState::Revoked;row->canRevoke=false;
                        state.operation=devour::app::ClientDeviceOperation{.audience=command.audience,.deviceId=command.target,
                            .state=devour::app::ClientDeviceOperationState::Accepted};
                    }
                }
            }
        }
        return state;
    }
    [[nodiscard]] bool policyRefreshEnabled() const noexcept override { return true; }
    [[nodiscard]] ClientPolicySnapshot loadCachedPolicy() override { return refreshPolicy(); }
    [[nodiscard]] ClientPolicySnapshot refreshPolicy() override
    {
        const std::lock_guard lock(policy_->mutex);
        return policy_->snapshot;
    }
    [[nodiscard]] bool metadataRefreshEnabled() const noexcept override { return true; }
    [[nodiscard]] ClientMetadataSnapshot loadCachedMetadata(std::string_view locale) override { return refreshMetadata(locale); }
    [[nodiscard]] ClientMetadataSnapshot refreshMetadata(std::string_view locale) override
    {
        const std::lock_guard lock(policy_->mutex);
        policy_->metadataLocale = locale;
        ++policy_->metadataRefreshCount;
        auto result = policy_->metadata;
        if (result.locale != locale) result = {};
        result.locale = locale;
        return result;
    }
    [[nodiscard]] bool signedSubscriptionRefreshEnabled() const noexcept override { return true; }
    [[nodiscard]] devour::app::ClientSubscriptionResourceSnapshot loadCachedSubscriptionMetadata() override
    { return refreshSubscriptionMetadata(); }
    [[nodiscard]] devour::app::ClientSubscriptionResourceSnapshot refreshSubscriptionMetadata() override
    {
        const std::lock_guard lock(policy_->mutex);
        ++policy_->subscriptionRefreshCount;
        return policy_->subscription;
    }
    [[nodiscard]] bool diagnosticsEnabled() const noexcept override { return true; }
    [[nodiscard]] devour::agent::ProtectionSnapshot protectionStatus() override
    {
        std::unique_lock lock(policy_->mutex);
        if (policy_->holdProtectionStatus) {
            policy_->protectionStatusEntered = true;
            policy_->protectionStatusChanged.notify_all();
            policy_->protectionStatusChanged.wait_for(lock, 10s, [&] {
                return !policy_->holdProtectionStatus;
            });
        }
        return policy_->protection;
    }
    [[nodiscard]] devour::agent::ProtectionSnapshot mutateProtection(devour::agent::ProtectionOperation operation,
        devour::agent::ProtectionMutation mutation, const std::string&) override
    {
        using namespace devour::agent;
        using namespace devour::agent::protection;
        const std::lock_guard lock(policy_->mutex);
        auto& value = policy_->protection;
        if (!value.available || mutation.expected != value.generation) {
            auto denied = value; denied.error = ProtectionError::StaleGeneration; return denied;
        }
        ++policy_->protectionMutations; ++value.generation.value;
        value.error = ProtectionError::None;
        switch (operation) {
        case ProtectionOperation::SetMode:
            value.mode = mutation.mode;
            if (mutation.mode == ProtectionMode::NoBlocking) {
                value.observed = ProtectionObservation::Open;
                value.remainingPauseSeconds = 0U;
                if (value.phase != ProtectionPhase::OnlineProtected) value.phase = ProtectionPhase::IdleOpen;
            }
            break;
        case ProtectionOperation::Pause:
            policy_->lastPauseSeconds = static_cast<int>(mutation.pauseSeconds);
            value.phase = ProtectionPhase::PausedOpen; value.observed = ProtectionObservation::Open;
            value.remainingPauseSeconds = mutation.pauseSeconds; break;
        case ProtectionOperation::Resume:
            value.phase = ProtectionPhase::OnlineProtected; value.observed = ProtectionObservation::Protected;
            value.remainingPauseSeconds = 0U; break;
        case ProtectionOperation::Release:
            value.phase = ProtectionPhase::IdleOpen; value.observed = ProtectionObservation::Open;
            value.remainingPauseSeconds = 0U; break;
        case ProtectionOperation::Reattach: break;
        }
        return value;
    }
    void setDiagnosticsContext(
        const devour::app::DiagnosticUiFence& fence,
        devour::diagnostics::LocalDiagnosticProtocol protocol) override
    {
        const std::lock_guard lock(policy_->mutex);
        applyDiagnosticsContextLocked(policy_->diagnostics, fence, protocol);
    }
    [[nodiscard]] devour::app::DiagnosticUiSnapshot loadSavedDiagnostics(
        const devour::app::DiagnosticUiFence& fence) override
    {
        const std::lock_guard lock(policy_->mutex);
        auto& fake = policy_->diagnostics;
        applyDiagnosticsContextLocked(fake, fence, fake.context.protocol);
        return diagnosticsSnapshot(fence);
    }

    [[nodiscard]] devour::app::DiagnosticUiSnapshot executeDiagnosticsCommand(
        const devour::app::DiagnosticUiCommand& command,
        const devour::client::ClientApiRequestControl& control) override
    {
        using namespace devour::app;
        using namespace devour::diagnostics;
        using namespace devour::client;
        std::unique_lock lock(policy_->mutex);
        auto& fake = policy_->diagnostics;
        return std::visit([&](const auto& value) -> DiagnosticUiSnapshot {
            using Command = std::decay_t<decltype(value)>;
            const auto invalid = [&] {
                auto denied = diagnosticsSnapshot(value.expected);
                denied.error = DiagnosticUiError::InvalidState;
                return denied;
            };
            if (fake.refuseCommands) return invalid();
            if constexpr (std::is_same_v<Command, StartDiagnosticCheck>) {
                fake.stageTime = std::chrono::steady_clock::now();
                if (!fake.model.beginCheck(fake.context, fake.stageTime)) return invalid();
                ++fake.checksStarted;
                fake.ui.preview.reset(); fake.ui.receipt.reset(); fake.ui.error = DiagnosticUiError::None;
                static_cast<void>(fake.model.beginNextStage(fake.context, fake.stageTime));
            } else if constexpr (std::is_same_v<Command, PollDiagnosticCheck>) {
                ++fake.polls;
                if (!fake.holdChecks && fake.model.snapshot().state == ConnectionDiagnosticState::Checking) {
                    const auto running = std::ranges::find_if(fake.model.snapshot().stages,
                        [](const auto& row) { return row.progress == DiagnosticStageProgress::Running; });
                    if (running != fake.model.snapshot().stages.end()) {
                        const auto start = fake.stageTime;
                        const auto complete = start + (fake.observationsAvailable ? 20ms : 0ms);
                        const auto evidence = running->stage == DiagnosticStage::Dns ? DiagnosticEvidence::BoundDns
                            : running->stage == DiagnosticStage::Entry ? DiagnosticEvidence::AuthenticatedEngineHandshakePeerRx
                            : running->stage == DiagnosticStage::Exit ? DiagnosticEvidence::BoundEgress
                            : DiagnosticEvidence::BoundHttps204;
                        // Positive results require the explicitly injected
                        // stage evidence, never the FakeVpnAgent Online flag.
                        const bool accepted = fake.model.observe({
                            .generation = fake.model.snapshot().generation, .stage = running->stage,
                            .result = fake.observationsAvailable ? DiagnosticResult::Ok : DiagnosticResult::Skipped,
                            .error = DiagnosticError::None,
                            .evidence = fake.observationsAvailable ? evidence : DiagnosticEvidence::None,
                            .reason = fake.observationsAvailable ? LocalDiagnosticReason::None
                                : LocalDiagnosticReason::AgentCapabilityUnavailable,
                            .startedAt = start, .completedAt = complete,
                            .actuallyStarted = fake.observationsAvailable,
                        }, fake.context, complete);
                        if (!accepted) return invalid();
                        fake.stageTime = complete;
                        static_cast<void>(fake.model.beginNextStage(fake.context, complete));
                    }
                }
            } else if constexpr (std::is_same_v<Command, PrepareDiagnosticPreview>) {
                const auto serialized = fake.model.preparePreview(DiagnosticPlatform::Windows,
                    {0U, 3U, 47U}, value.includeCounters ? std::optional<DiagnosticCounters>{
                        {.txBytes = 2048U, .rxBytes = 4096U, .switches = 1U}} : std::nullopt);
                if (!serialized.accepted()) return invalid();
                fake.ui.preview = ImmutableDiagnosticsPreview::fromSerialization(serialized,
                    ++fake.previewRevision, value.expected, value.includeCounters);
                if (!fake.ui.preview) return invalid();
                fake.ui.error = DiagnosticUiError::None;
            } else if constexpr (std::is_same_v<Command, ConfirmDiagnosticSubmission> ||
                std::is_same_v<Command, RetryDiagnosticSubmission>) {
                if (!value.userConsented || !fake.ui.preview || value.previewRevision != fake.ui.preview->revision())
                    return invalid();
                if constexpr (std::is_same_v<Command, RetryDiagnosticSubmission>) {
                    if (!fake.pending || !fake.model.restorePending(*fake.pending, fake.context)) return invalid();
                }
                if (!fake.model.setConsent(true, fake.model.snapshot().previewRevision)) return invalid();
                const auto key = fake.pending ? std::optional{fake.pending->idempotencyKey()}
                    : DiagnosticsIdempotencyKey::parse("quick-diagnostics-operation-" + std::to_string(++fake.operationSequence));
                if (!key) return invalid();
                const auto prepared = fake.model.beginSubmission(*key, fake.context);
                if (!prepared.accepted()) return invalid();
                fake.pending = prepared.request;
                const auto generation = fake.model.snapshot().generation;
                if (!fake.model.pendingPersisted(generation, !fake.storageFailure)) return invalid();
                if (fake.storageFailure) {
                    fake.ui.error = DiagnosticUiError::StorageFailure;
                    return diagnosticsSnapshot(value.expected);
                }
                const auto post = fake.model.beginPostAttempt(generation, fake.context);
                if (!post) return invalid();
                ++fake.posts;
                fake.submittedBody = post->canonicalBody();
                if (fake.firstSubmittedBody.empty()) {
                    fake.firstSubmittedBody = fake.submittedBody;
                    fake.firstSubmittedKey = post->idempotencyKey().value();
                } else {
                    fake.sameRetryRequest = fake.sameRetryRequest && fake.firstSubmittedBody == fake.submittedBody &&
                        fake.firstSubmittedKey == post->idempotencyKey().value();
                }
                // Only this worker owns the fake request. The wait unlocks
                // the state mutex and observes root's cooperative stop token.
                std::stop_callback stopped(control.stopToken, [&] { fake.changed.notify_all(); });
                const auto deadline = control.deadline.value_or(std::chrono::steady_clock::now() + 5s);
                fake.changed.wait_until(lock, deadline, [&] { return !fake.holdSend || control.stopToken.stop_requested(); });
                if (control.stopToken.stop_requested() || fake.holdSend) {
                    static_cast<void>(fake.model.cancelSubmission(true, std::chrono::steady_clock::now()));
                    fake.ui.error = DiagnosticUiError::Cancelled;
                    return diagnosticsSnapshot(value.expected);
                }
                DiagnosticsReceiptAcceptance accepted;
                if (fake.receiptExpired) {
                    accepted.error = DiagnosticsReceiptError::ReceiptExpired;
                    fake.ui.error = DiagnosticUiError::ReceiptExpired;
                } else {
                    const auto wall = std::chrono::system_clock::now();
                    accepted.ticket = DiagnosticsTicket{
                        .ticket = "RB-ABCDEFGHIJKL1234", .version = ++fake.receiptVersion,
                        .audience = "22222222-2222-4222-8222-222222222222",
                        .issuedAt = wall, .metadataExpiresAt = wall + 60s, .asOf = wall,
                        .retentionExpiresAt = wall + 7 * 24h, .requestDigest = post->requestDigest(),
                    };
                    fake.ui.error = DiagnosticUiError::None;
                }
                if (!fake.model.finishSubmission(generation, accepted, true)) return invalid();
                if (accepted.accepted()) {
                    // Explicitly prevalidated core fixture acceptance; real
                    // signature/request-binding tests live in the core suite.
                    fake.ui.receipt = PreviouslyAcceptedDiagnosticsReceipt::fromAcceptance(accepted,
                        diagnosticsFence(value.expected), std::chrono::steady_clock::now() + 7 * 24h);
                    if (!fake.ui.receipt) return invalid();
                    fake.pending.reset(); fake.ui.preview.reset();
                }
            } else if constexpr (std::is_same_v<Command, CancelDiagnosticUiOperation>) {
                ++fake.cancels;
                static_cast<void>(fake.model.cancelCheck(LocalDiagnosticReason::Cancelled, std::chrono::steady_clock::now()));
                static_cast<void>(fake.model.cancelSubmission(true, std::chrono::steady_clock::now()));
                fake.ui.error = DiagnosticUiError::Cancelled;
            } else if constexpr (std::is_same_v<Command, DiscardPendingDiagnostics>) {
                if (!value.acknowledgedPossibleDelivery || !fake.pending) return invalid();
                if (!fake.model.discardPending(fake.context)) return invalid();
                ++fake.discarded;
                fake.pending.reset(); fake.ui.preview.reset(); fake.ui.receipt.reset();
                fake.ui.error = DiagnosticUiError::None;
            }
            return diagnosticsSnapshot(value.expected);
        }, command);
    }
    [[nodiscard]] ClientLifecycleSnapshot bootstrap() override
    {
        std::string exitRegion;
        {const std::lock_guard lock(policy_->mutex);
            exitRegion = policy_->connectionExitRegion;
            if (policy_->pendingEnrollmentFixture) return {
                .state = devour::client::EnrollmentState::RecoveryRequired,
                .error = devour::client::EnrollmentLifecycleError::ApiFailure,
                .apiError = devour::client::ClientApiError::ProvisioningFailed,
                .pendingEnrollment = true, .credentialIdentityEvaluated = true};
            if(policy_->pairingUnenrolled)return {.state=devour::client::EnrollmentState::Unenrolled,
                .credentialIdentityEvaluated=true};}
        return {
            .state = devour::client::EnrollmentState::EnrolledOffline,
            .catalogSource = devour::client::CatalogSource::Network,
            .catalogProtocols = {
                "wireguard",
                "amneziawg",
                "xray",
                "hysteria2",
                "openvpn",
            },
            .connectionProfile = devour::agent::LocalAgentVpnProfileBinding{
                .profileId = "11111111-1111-4111-8111-111111111111",
                .deviceId = "22222222-2222-4222-8222-222222222222",
                .manifestVersion = 1U,
            },
            .connectionCandidates = testCandidates(),
            .connectionPolicy = testPolicy(),
            .connectionExitRegion = exitRegion,
            .connectionEntryLabels = {
                {
                    "ENX-01",
                    {
                        .displayName = "ENX-01",
                        .city = "Novosibirsk",
                        .description = {{"en", "Entry description with a long secondary line"},
                            {"ru", "Google via EU"}, {"zz", "Future language"}},
                    },
                },
                {
                    "ENX-02",
                    {
                        .displayName = "ENX-02",
                        .city = "Novosibirsk",
                    },
                },
                {
                    "EFX-01",
                    {
                        .displayName = "EFX-01",
                        .city = "Frankfurt",
                    },
                },
            },
            .profileRefreshAfter =
                std::chrono::system_clock::now() + std::chrono::hours(1),
            .profileReady = true,
            .catalogEvaluated = true,
            .catalogReady = true,
        };
    }

    [[nodiscard]] std::optional<devour::client::DeviceExits> refreshExits() override
    {
        auto exits = exits_;
        const std::lock_guard lock(policy_->mutex);
        if (!policy_->connectionExitRegion.empty()) exits.options.front().region = policy_->connectionExitRegion;
        return exits;
    }

    [[nodiscard]] devour::client::ClientApiResult<devour::client::DeviceExits> selectExit(
        const std::string& code) override
    {
        const auto option = std::ranges::find(
            exits_.options, code, &devour::client::ExitOption::code);
        if (option == exits_.options.end() || option->locked) {
            return {.error = devour::client::ClientApiError::InvalidRequest};
        }
        exits_.current = code;
        return {.value = exits_};
    }

private:
    void applyDiagnosticsContextLocked(
        QuickDiagnosticsState& fake,
        const devour::app::DiagnosticUiFence& fence,
        const devour::diagnostics::LocalDiagnosticProtocol protocol) const
    {
        const devour::diagnostics::DiagnosticSessionContext context{
            fence.accountGeneration,
            fence.routeGeneration,
            fence.accountGeneration != 0U,
            protocol,
        };
        const auto sameContext = [&] {
            return context.accountGeneration == fake.context.accountGeneration &&
                context.routeGeneration == fake.context.routeGeneration &&
                context.enrolledAccountAvailable == fake.context.enrolledAccountAvailable &&
                context.protocol == fake.context.protocol;
        };
        if (!sameContext()) {
            fake.context = context;
            fake.model.contextChanged(fake.context, std::chrono::steady_clock::now());
            const auto operation = fake.model.snapshot().generation.operation;
            fake.operationBase = fence.operationGeneration >= operation
                ? fence.operationGeneration - operation : 0U;
        }
        const auto state = fake.model.snapshot().state;
        if (fake.pending && !fake.model.snapshot().pendingOperation &&
            state != devour::diagnostics::ConnectionDiagnosticState::Checking &&
            state != devour::diagnostics::ConnectionDiagnosticState::Sending) {
            if (fake.model.restorePending(*fake.pending, fake.context)) {
                fake.ui.preview = devour::app::ImmutableDiagnosticsPreview::fromPrepared(
                    *fake.pending,
                    fake.model.snapshot().previewRevision,
                    diagnosticsFence(fence),
                    fake.ui.preview ? fake.ui.preview->includeCounters() : false);
            }
        }
    }

    [[nodiscard]] devour::app::DiagnosticUiFence diagnosticsFence(devour::app::DiagnosticUiFence fence) const
    {
        fence.operationGeneration = policy_->diagnostics.operationBase +
            policy_->diagnostics.model.snapshot().generation.operation;
        return fence;
    }
    [[nodiscard]] devour::app::DiagnosticUiSnapshot diagnosticsSnapshot(
        const devour::app::DiagnosticUiFence& fence)
    {
        auto& fake = policy_->diagnostics;
        const auto current = diagnosticsFence(fence);
        if (fake.ui.preview && fake.ui.preview->fence() != current) {
            const auto revision = fake.ui.preview->revision();
            const auto counters = fake.ui.preview->includeCounters();
            if (fake.pending) fake.ui.preview = devour::app::ImmutableDiagnosticsPreview::fromPrepared(
                *fake.pending, revision, current, counters);
            else {
                const auto parsed = devour::client::parseDiagnosticsPackage(fake.ui.preview->canonicalBody());
                fake.ui.preview = parsed.accepted() ? devour::app::ImmutableDiagnosticsPreview::fromSerialization(
                    devour::client::serializeDiagnosticsPackage(*parsed.package), revision, current, counters) : std::nullopt;
            }
        }
        fake.ui.fence = current;
        fake.ui.model = fake.model.snapshot();
        fake.ui.model.generation = {current.accountGeneration, current.routeGeneration, current.operationGeneration};
        fake.ui.model.previewRevision = fake.ui.preview ? fake.ui.preview->revision() : 0U;
        fake.ui.checkAvailable = true;
        fake.ui.previewPreparationAvailable = true;
        fake.ui.authenticatedSubmissionAvailable = true;
        fake.ui.unresolvedPending = fake.pending.has_value();
        return fake.ui;
    }
    std::shared_ptr<QuickPolicyState> policy_;
    devour::client::DeviceExits exits_{
        .available = true,
        .current = "all",
        .chooseEntry = true,
        .chooseExit = true,
        .options = {
            {
                .code = "all",
                .region = "ru",
                .label = qEnvironmentVariableIsEmpty("DEVOUR_HOME_SCREENSHOT_DIR")
                    ? "All entries" : "\xD0\x92\xD1\x81\xD0\xB5 \xD0\xB2\xD1\x85\xD0\xBE\xD0\xB4\xD1\x8B",
                .entries = {},
                .description = {{"en", "Exit description with a long secondary line"}, {"ru", "Exit via EU"}},
            },
            {
                .code = "backup-only",
                .region = "de",
                .label = "Backup only",
                .entries = {"ENX-02"},
            },
        },
    };
};

class QuickTestVpnAgent final : public devour::failover::IVpnAgent {
public:
    void setCounterIdentity(const devour::traffic::TrafficCounterIdentity& identity) noexcept
    { health_.counterIdentity = identity; }
    [[nodiscard]] bool adoptServiceOwnedCleanup(bool retainPrimary, bool protectedState) override
    { if (!retainPrimary) connectedCandidateId_.reset(); killSwitchEnabled_ = protectedState; return true; }
    void reset()
    {
        killSwitchEnabled_ = false;
        disableFailuresRemaining_ = 0;
        connectedCandidateId_.reset();
        scriptedResults_.clear();
        events_.clear();
        health_ = HealthSnapshot::online();
    }

    void scriptConnectResults(
        const std::string& candidateId,
        std::vector<AgentConnectResult> results)
    {
        auto& queue = scriptedResults_[candidateId];
        queue.clear();
        for (AgentConnectResult& result : results) {
            queue.push_back(std::move(result));
        }
    }

    void retainKillSwitchOnDisableOnce() noexcept
    {
        disableFailuresRemaining_ = 1;
    }

    void setTraffic(
        const std::uint64_t rxBytes,
        const std::uint64_t txBytes) noexcept
    {
        health_ = HealthSnapshot::online();
        health_.rxBytes = rxBytes;
        health_.txBytes = txBytes;
    }

    void enableKillSwitch() override
    {
        killSwitchEnabled_ = true;
        events_.emplace_back("kill-switch:on");
    }

    void disableKillSwitch() override
    {
        events_.emplace_back("kill-switch:off");
        if (disableFailuresRemaining_ > 0) {
            --disableFailuresRemaining_;
            return;
        }
        killSwitchEnabled_ = false;
    }

    [[nodiscard]] bool isKillSwitchEnabled() const override
    {
        return killSwitchEnabled_;
    }

    [[nodiscard]] AgentConnectResult connect(
        const Candidate& candidate) override
    {
        events_.push_back("connect:" + candidate.id);

        AgentConnectResult result = AgentConnectResult::success();
        const auto scripted = scriptedResults_.find(candidate.id);
        if (scripted != scriptedResults_.end() && !scripted->second.empty()) {
            result = std::move(scripted->second.front());
            scripted->second.pop_front();
        }

        if (result.connected) {
            connectedCandidateId_ = candidate.id;
            health_ = HealthSnapshot::online();
        } else {
            connectedCandidateId_.reset();
        }
        return result;
    }

    void disconnect() override
    {
        events_.push_back(
            "disconnect:" +
            connectedCandidateId_.value_or(std::string{"none"}));
        connectedCandidateId_.reset();
    }

    [[nodiscard]] HealthSnapshot health() override
    {
        return connectedCandidateId_.has_value()
            ? health_
            : HealthSnapshot::hardFailureSample();
    }

    [[nodiscard]] const std::vector<std::string>& events() const noexcept
    {
        return events_;
    }

private:
    bool killSwitchEnabled_{false};
    int disableFailuresRemaining_{0};
    std::optional<std::string> connectedCandidateId_;
    std::unordered_map<std::string, std::deque<AgentConnectResult>>
        scriptedResults_;
    std::vector<std::string> events_;
    HealthSnapshot health_{HealthSnapshot::online()};
};

class QuickTestMultiTunnelAgent final : public devour::failover::IMultiTunnelAgent {
public:
    std::function<void()> beforeCapabilities;
    std::function<void()> beforeStandbyPrepare;
    bool failStandbyPrepare{false};
    mutable std::size_t capabilityCalls{0U};
    std::size_t standbyPrepareCalls{0U};
    void setCounterIdentity(const devour::traffic::TrafficCounterIdentity& identity) noexcept
    {
        activeHealth_.counterIdentity = identity;
        if (activeHandle_) instances_[*activeHandle_].health.counterIdentity = identity;
    }
    void reset()
    {
        beforeCapabilities = {};
        beforeStandbyPrepare = {};
        failStandbyPrepare = false;
        capabilityCalls = 0U;
        standbyPrepareCalls = 0U;
        killSwitchEnabled_ = false;
        activeHandle_.reset();
        instances_.clear();
        events_.clear();
        activeHealth_ = HealthSnapshot::online();
        reserveHealth_ = HealthSnapshot::online();
        nextHandle_ = 1U;
        reserveProtocol_.clear();
    }

    void setReserveProtocol(std::string protocol)
    {
        reserveProtocol_ = std::move(protocol);
    }

    void setActiveTraffic(
        const std::uint64_t rxBytes,
        const std::uint64_t txBytes) noexcept
    {
        activeHealth_ = HealthSnapshot::online();
        activeHealth_.rxBytes = rxBytes;
        activeHealth_.txBytes = txBytes;
        if (activeHandle_.has_value()) {
            instances_[*activeHandle_].health = activeHealth_;
        }
    }

    void setReserveTraffic(
        const std::uint64_t rxBytes,
        const std::uint64_t txBytes) noexcept
    {
        auto health = HealthSnapshot::online();
        health.rxBytes = rxBytes;
        health.txBytes = txBytes;
        setReserveHealth(std::move(health));
    }

    void setReserveHealth(HealthSnapshot health) noexcept
    {
        reserveHealth_ = std::move(health);
        for (auto& [handle, instance] : instances_) {
            if (instance.state == PathState::Ready) {
                instance.health = reserveHealth_;
            }
        }
    }

    [[nodiscard]] TunnelAgentCapabilities capabilities() const override
    {
        ++capabilityCalls;
        if (beforeCapabilities) beforeCapabilities();
        return {
            .supportsWarmStandby = true,
            .supportsDrain = false,
            .supportsStableInnerIdentity = false,
            .maximumConcurrentTunnels = 2U,
        };
    }

    [[nodiscard]] TunnelPrepareResult prepare(
        const Candidate& candidate) override
    {
        const TunnelHandle handle = nextHandle_++;
        instances_.emplace(handle, Instance{
            .candidateId = candidate.id,
            .protocol = candidate.protocol,
            .state = PathState::Preparing,
            .health = HealthSnapshot::online(),
        });
        events_.push_back("prepare:" + candidate.id);
        return TunnelPrepareResult::success(handle);
    }

    [[nodiscard]] StandbySupportStatus standbySupport(
        const Candidate& candidate) const override
    {
        const auto active = activeHandle_.has_value()
            ? instances_.find(*activeHandle_) : instances_.end();
        if (reserveProtocol_.empty() && active != instances_.end() &&
            active->second.protocol == "amneziawg") {
            return {
                .supported = false,
                .reason = devour::failover::StandbyUnavailableReason::
                    ActiveAwgStandbyUnsupported,
            };
        }
        if ((!reserveProtocol_.empty() && candidate.protocol != reserveProtocol_) ||
            (reserveProtocol_.empty() && candidate.protocol != "WireGuard")) {
            return {
                .supported = false,
                .reason = devour::failover::StandbyUnavailableReason::AgentUnsupported,
            };
        }
        return {
            .supported = true,
            .reason = devour::failover::StandbyUnavailableReason::None,
        };
    }

    [[nodiscard]] TunnelPrepareResult prepareStandby(
        const Candidate& candidate) override
    {
        ++standbyPrepareCalls;
        if (beforeStandbyPrepare) beforeStandbyPrepare();
        if (failStandbyPrepare) return TunnelPrepareResult::failure("handshake_timeout");
        const TunnelHandle handle = nextHandle_++;
        instances_.emplace(handle, Instance{
            .candidateId = candidate.id,
            .protocol = candidate.protocol,
            .state = PathState::Ready,
            .health = reserveHealth_,
        });
        events_.push_back("prepare-standby:" + candidate.id);
        return TunnelPrepareResult::success(handle);
    }

    [[nodiscard]] TunnelPromotionResult promoteStandby(
        const TunnelHandle expectedActiveHandle,
        const TunnelHandle reserveHandle) override
    {
        const auto active = instances_.find(expectedActiveHandle);
        const auto reserve = instances_.find(reserveHandle);
        if (!activeHandle_.has_value() || *activeHandle_ != expectedActiveHandle ||
            active == instances_.end() || reserve == instances_.end() ||
            reserve->second.state != PathState::Ready) {
            return {
                .promoted = false,
                .errorCode = "promotion_rejected",
                .oldActiveRetained = true,
                .protectedTerminal = false,
            };
        }
        events_.push_back(
            "promote:" + active->second.candidateId + "->" +
            reserve->second.candidateId);
        instances_.erase(active);
        activeHandle_ = reserveHandle;
        reserve->second.state = PathState::Active;
        activeHealth_ = HealthSnapshot::online();
        reserve->second.health = activeHealth_;
        return {
            .promoted = true,
            .errorCode = {},
            .oldActiveRetained = false,
            .protectedTerminal = false,
        };
    }

    [[nodiscard]] bool activate(const TunnelHandle handle) override
    {
        const auto instance = instances_.find(handle);
        if (instance == instances_.end()) {
            return false;
        }
        if (activeHandle_.has_value() && *activeHandle_ != handle) {
            instances_[*activeHandle_].state = PathState::Draining;
        }
        activeHandle_ = handle;
        activeHealth_ = HealthSnapshot::online();
        instance->second.state = PathState::Active;
        instance->second.health = activeHealth_;
        events_.push_back("activate:" + instance->second.candidateId);
        return true;
    }

    void drain(const TunnelHandle handle) override
    {
        const auto instance = instances_.find(handle);
        if (instance != instances_.end()) {
            instance->second.state = PathState::Draining;
            events_.push_back("drain:" + instance->second.candidateId);
        }
    }

    void destroy(const TunnelHandle handle) override
    {
        const auto instance = instances_.find(handle);
        if (instance == instances_.end()) {
            return;
        }
        events_.push_back("destroy:" + instance->second.candidateId);
        if (activeHandle_.has_value() && *activeHandle_ == handle) {
            activeHandle_.reset();
        }
        instances_.erase(instance);
    }

    [[nodiscard]] bool dropStandby(const TunnelHandle handle) override
    {
        const auto instance = instances_.find(handle);
        if (instance == instances_.end() ||
            (activeHandle_.has_value() && *activeHandle_ == handle)) {
            return false;
        }
        events_.push_back("drop-standby:" + instance->second.candidateId);
        instances_.erase(instance);
        return true;
    }

    [[nodiscard]] HealthSnapshot health(const TunnelHandle handle) override
    {
        const auto instance = instances_.find(handle);
        return instance == instances_.end()
            ? HealthSnapshot::hardFailureSample()
            : instance->second.health;
    }

    [[nodiscard]] PathState pathState(const TunnelHandle handle) const override
    {
        const auto instance = instances_.find(handle);
        return instance == instances_.end()
            ? PathState::Stopped
            : instance->second.state;
    }

    [[nodiscard]] std::vector<TunnelDescriptor> tunnels() const override
    {
        std::vector<TunnelDescriptor> paths;
        paths.reserve(instances_.size());
        for (const auto& [handle, instance] : instances_) {
            paths.push_back({
                .handle = handle,
                .candidateId = instance.candidateId,
                .state = instance.state,
            });
        }
        std::ranges::sort(paths, {}, &TunnelDescriptor::handle);
        return paths;
    }

    [[nodiscard]] std::optional<TunnelHandle> activeTunnel() const override
    {
        return activeHandle_;
    }

    void enableKillSwitch() override
    {
        killSwitchEnabled_ = true;
        events_.emplace_back("kill-switch:on");
    }

    void disableKillSwitch() override
    {
        killSwitchEnabled_ = false;
        events_.emplace_back("kill-switch:off");
    }

    [[nodiscard]] bool isKillSwitchEnabled() const override
    {
        return killSwitchEnabled_;
    }

    [[nodiscard]] const std::vector<std::string>& events() const noexcept
    {
        return events_;
    }

private:
    struct Instance {
        std::string candidateId;
        std::string protocol;
        PathState state{PathState::Preparing};
        HealthSnapshot health{HealthSnapshot::online()};
    };

    bool killSwitchEnabled_{false};
    TunnelHandle nextHandle_{1U};
    std::optional<TunnelHandle> activeHandle_;
    std::unordered_map<TunnelHandle, Instance> instances_;
    std::vector<std::string> events_;
    HealthSnapshot activeHealth_{HealthSnapshot::online()};
    HealthSnapshot reserveHealth_{HealthSnapshot::online()};
    std::string reserveProtocol_;
};

[[nodiscard]] std::vector<Candidate> testCandidates()
{
    return {
        {
            .id = "qml-primary",
            .entryCode = "ENX-01",
            .protocol = "WireGuard",
            .priority = 0,
            .faultDomain = "enx/rack-a",
        },
        {
            .id = "qml-backup",
            .entryCode = "ENX-02",
            .protocol = "WireGuard",
            .priority = 1,
            .faultDomain = "enx/rack-b",
        },
        {
            .id = "qml-xray",
            .entryCode = "EFX-01",
            .protocol = "xray_client",
            .priority = 2,
            .faultDomain = "efx/rack-a",
        },
        {
            .id = "qml-awg",
            .entryCode = "ENX-01",
            .protocol = "amneziawg",
            .priority = 3,
            .faultDomain = "enx/rack-a",
        },
    };
}

[[nodiscard]] FailoverPolicy testPolicy()
{
    return {
        .failureThreshold = 1,
        .connectGrace = 0s,
        .candidateCooldown = 1s,
        .minimumDwell = 0s,
        .maxAutomaticSwitches = 6,
        .switchWindow = 15min,
    };
}

class QuickPeerCounterClock final : public devour::failover::IClock {
public:
    devour::failover::MonotonicTimePoint current{std::chrono::steady_clock::now()};
    [[nodiscard]] devour::failover::MonotonicTimePoint now() const override { return current; }
};

class ApplicationControllerTestDriver final : public QObject {
    Q_OBJECT

    Q_PROPERTY(QObject* controller READ controller CONSTANT)
    Q_PROPERTY(int reportRequestCount READ reportRequestCount NOTIFY metadataTestChanged)
    Q_PROPERTY(int openedUrlCount READ openedUrlCount NOTIFY metadataTestChanged)
    Q_PROPERTY(QString openedUrl READ openedUrl NOTIFY metadataTestChanged)
    Q_PROPERTY(QString lastReportResource READ lastReportResource NOTIFY metadataTestChanged)
    Q_PROPERTY(int subscriptionOpenedUrlCount READ subscriptionOpenedUrlCount NOTIFY subscriptionTestChanged)
    Q_PROPERTY(QString subscriptionOpenedUrl READ subscriptionOpenedUrl NOTIFY subscriptionTestChanged)
    Q_PROPERTY(int subscriptionDeliveryCount READ subscriptionDeliveryCount NOTIFY subscriptionTestChanged)
    Q_PROPERTY(int subscriptionMessageCount READ subscriptionMessageCount NOTIFY subscriptionTestChanged)
    Q_PROPERTY(int subscriptionFocusCount READ subscriptionFocusCount NOTIFY subscriptionTestChanged)
    Q_PROPERTY(int diagnosticsCopyCount READ diagnosticsCopyCount NOTIFY diagnosticsTestChanged)
    Q_PROPERTY(QString copiedDiagnosticsTicket READ copiedDiagnosticsTicket NOTIFY diagnosticsTestChanged)
    Q_PROPERTY(QObject* updateTestController READ updateTestController CONSTANT)
    Q_PROPERTY(QObject* windowsUsersTestController READ windowsUsersTestController CONSTANT)
    Q_PROPERTY(QString homeScreenshotDirectory READ homeScreenshotDirectory CONSTANT)

public:
    Q_INVOKABLE void verifyAutomaticDisconnectRecovery() { verifyAutomaticDisconnectRecoveryKeepsPolling(); }

    class FakeWindowsUsersRuntime final:public devour::app::IWindowsUsersRuntime {
    public:
        bool admin{true};int applied{0};
        devour::app::WindowsUsersRuntimeError next{devour::app::WindowsUsersRuntimeError::None};
        devour::app::WindowsUsersRuntimeListResult listLocalUsers()override{
            return {true,admin,{{QStringLiteral("S-1-5-21-1-2-3-1001"),QStringLiteral("Local A"),true},
                {QStringLiteral("S-1-5-21-1-2-3-1002"),QStringLiteral("<b>Local B</b>"),false}},devour::app::WindowsUsersRuntimeError::None};
        }
        devour::app::WindowsUsersRuntimeError applyAllowedUserChange(const QString&,bool)override{++applied;return next;}
        void cancel()noexcept override{}
    };
    QObject* windowsUsersTestController()const{return usersTestController_.get();}
    Q_INVOKABLE void configureWindowsUsersFixture(bool admin,bool busyOwner){
        (void)usersTestController_->cancel();usersFixture_->admin=admin;usersFixture_->applied=0;
        usersFixture_->next=busyOwner?devour::app::WindowsUsersRuntimeError::MachineBusy:devour::app::WindowsUsersRuntimeError::None;
        (void)usersTestController_->reload();
    }
    Q_INVOKABLE int windowsUsersApplyCalls()const{return usersFixture_->applied;}
    QObject* updateTestController() const { return updateTestController_.get(); }
    Q_INVOKABLE bool configureUpdateFixture(const QString& phase, bool verified, bool enabled) {
        if (updateTestController_->busy()) return false;
        updateFixture_->seed(phase, verified, enabled);
        updateFixture_->downloads = 0; updateFixture_->installs = 0; updateFixture_->retries = 0;
        updateFixture_->result = FakeClientUpdateRuntime::Result::Success;
        return updateTestController_->refresh();
    }
    Q_INVOKABLE int updateInstallCalls() const { return updateFixture_->installs.load(); }
    Q_INVOKABLE void cancelUpdateUacFixture() { updateFixture_->result = FakeClientUpdateRuntime::Result::UacCancelled; }
private:
    std::shared_ptr<FakeWindowsUsersRuntime> usersFixture_=std::make_shared<FakeWindowsUsersRuntime>();
    std::unique_ptr<devour::app::WindowsUsersController> usersTestController_=
        std::make_unique<devour::app::WindowsUsersController>(usersFixture_);
    std::shared_ptr<FakeClientUpdateRuntime> updateFixture_ = std::make_shared<FakeClientUpdateRuntime>();
    std::unique_ptr<devour::app::ClientUpdateController> updateTestController_ =
        std::make_unique<devour::app::ClientUpdateController>(updateFixture_);
public:
    explicit ApplicationControllerTestDriver(QObject* parent = nullptr)
        : QObject(parent)
    {
        controller_ = std::make_unique<ApplicationController>(
            testCandidates(),
            testPolicy(),
            [policy = policy_] {
                return std::make_unique<QuickTestLifecycleRuntime>(policy);
            },
            devour::app::LocalAgentVpnAgentFactory{},
            devour::app::FailoverPersistenceRuntimeFactory{},
            this);
        devour::app::ClientMetadataControllerOptions metadataOptions;
        metadataOptions.openUrl = [this](const QUrl& url) {
            openedUrl_ = url.toString(); ++openedUrlCount_; emit metadataTestChanged(); return true;
        };
        controller_->configureClientMetadata(std::move(metadataOptions));
        devour::app::ClientSubscriptionControllerOptions subscriptionOptions;
        subscriptionOptions.wallNow = [this] { return subscriptionWallNow_; };
        subscriptionOptions.steadyNow = [this] { return subscriptionSteadyNow_; };
        subscriptionOptions.openUrl = [this](const QUrl& url) {
            subscriptionOpenedUrl_ = url.toString(); ++subscriptionOpenedUrlCount_;
            emit subscriptionTestChanged(); return true;
        };
        // Use the App's default notification boundary. QML supplies an
        // in-memory adapter sink and availability handshake; an injected
        // notify callback would own delivery and suppress this signal path.
        subscriptionOptions.ledgerForScope = [this](const devour::app::SubscriptionControllerScope&) {
            return subscriptionLedger_;
        };
        controller_->configureClientSubscription(std::move(subscriptionOptions));
        devour::app::DiagnosticsControllerOptions diagnosticsOptions;
        diagnosticsOptions.wallNow = [this] { return diagnosticsWallNow_; };
        diagnosticsOptions.steadyNow = [this] { return diagnosticsSteadyNow_; };
        diagnosticsOptions.copyTicket = [this](const QString& ticket) {
            if (diagnosticsClipboardFailure_) return false;
            copiedDiagnosticsTicket_ = ticket; ++diagnosticsCopyCount_;
            emit diagnosticsTestChanged(); return true;
        };
        controller_->configureDiagnosticsController(std::move(diagnosticsOptions));
        controller_->configureProtectionController({.steadyNow = [this] {
            return std::chrono::steady_clock::now() + protectionClockOffset_;
        }});
        QObject::connect(controller_.get(), &ApplicationController::subscriptionReminderMessage, this,
            [this](const QString&, const QString&) {
                ++subscriptionDeliveryCount_; ++subscriptionMessageCount_; emit subscriptionTestChanged();
            });
        QObject::connect(controller_.get(), &ApplicationController::focusSubscriptionRequested, this,
            [this] { ++subscriptionFocusCount_; emit subscriptionTestChanged(); });
        QObject::connect(controller_.get(), &ApplicationController::diagnosticReportRequested, this,
            [this](const QString& resource) { ++reportRequestCount_; lastReportResource_ = resource; emit metadataTestChanged(); });
        controller_->setPrototypeAgentForTesting(agent_);
        controller_->setOpenVpnLanStatusForTesting({
            .error = devour::agent::LocalAgentError::None,
            .available = true,
        });
    }

    [[nodiscard]] QObject* controller()
    {
        return controller_.get();
    }

    [[nodiscard]] QString homeScreenshotDirectory() const
    {
        return qEnvironmentVariable("DEVOUR_HOME_SCREENSHOT_DIR");
    }

    // The render cases use only the in-memory test controller. QPA offscreen
    // keeps this production QML window off the owner's desktop; grabWindow
    // captures the shell, title bar and tabs exactly as rendered by Qt Quick.
    Q_INVOKABLE bool saveHomeScreenshot(QObject* object, const QString& name)
    {
        auto* window = qobject_cast<QQuickWindow*>(object);
        const auto directory = homeScreenshotDirectory();
        if (window == nullptr || directory.isEmpty() ||
            QFileInfo(name).fileName() != name || !name.endsWith(QStringLiteral(".png")) ||
            qEnvironmentVariable("QT_QPA_PLATFORM") != QStringLiteral("offscreen") ||
            !QDir().mkpath(directory)) {
            return false;
        }
        const QImage image = window->grabWindow();
        return !image.isNull() && image.save(QDir(directory).filePath(name), "PNG");
    }

    Q_INVOKABLE void setDescriptionTestLanguage(const QString& language)
    {
        static const QLocale initialLocale;
        QLocale::setDefault(language.isEmpty() ? initialLocale : QLocale(language));
        controller_->retranslate();
    }

    Q_INVOKABLE void reset()
    {
        {
            const std::lock_guard lock(policy_->mutex);
            policy_->holdActivation = false;
            policy_->activationReleased = true;
            policy_->activationChanged.notify_all();
            policy_->holdProtectionStatus = false;
            policy_->protectionStatusChanged.notify_all();
        }
        controller_->resetPrototypeForTesting();
        controller_->clearHomeActionError();
        controller_->setPrototypeClockForTesting(nullptr);
        agent_.reset();
        multiAgent_.reset();
        usingMultiAgent_ = false;
        controller_->setPrototypeAgentForTesting(agent_);
        reportRequestCount_ = 0; openedUrlCount_ = 0; openedUrl_.clear(); lastReportResource_.clear();
        controller_->setSubscriptionNotificationAvailable(false);
        subscriptionOpenedUrlCount_ = 0; subscriptionOpenedUrl_.clear();
        subscriptionDeliveryCount_ = 0; subscriptionMessageCount_ = 0; subscriptionFocusCount_ = 0;
        subscriptionWallNow_ = std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now());
        subscriptionSteadyNow_ = std::chrono::steady_clock::now();
        diagnosticsWallNow_ = std::chrono::system_clock::now();
        diagnosticsSteadyNow_ = std::chrono::steady_clock::now();
        protectionClockOffset_ = std::chrono::steady_clock::duration::zero();
        diagnosticsCopyCount_ = 0; copiedDiagnosticsTicket_.clear(); diagnosticsClipboardFailure_ = false;
        // Synthetic server publications remain monotonic across prototype
        // resets; the lifecycle's protected per-scope floor is not cleared.
        subscriptionLedger_->keys.clear(); subscriptionLedger_->fail = false;
        {
            const std::lock_guard lock(policy_->mutex);
            policy_->metadata = {};
            policy_->metadata.locale = "ru";
            policy_->metadataRefreshCount = 0;
            policy_->subscription = {.audience = "22222222-2222-4222-8222-222222222222"};
            policy_->subscriptionRefreshCount = 0;
            policy_->protection = {}; policy_->protectionMutations = 0; policy_->lastPauseSeconds = 0;
            policy_->holdProtectionStatus = false;
            policy_->protectionStatusEntered = false;
            policy_->devices={};policy_->deviceMutations=0;
            policy_->pairingUnenrolled=false;policy_->pairingCompletionPending=false;policy_->pairing={};policy_->pairingCalls=0;
            policy_->activationFixtureEnabled = false;
            policy_->holdActivation = false;
            policy_->activationReleased = false;
            policy_->activationSucceeds = false;
            policy_->activationReturnsPending = false;
            policy_->submittedAccessKey.clear();
            policy_->pendingEnrollmentFixture = false;
            policy_->recoveryCalls = 0;
            policy_->activationCalls = 0;
            policy_->newAccessKeyCalls = 0;
            policy_->pendingRetirementCalls = 0;
            policy_->observeCalls = 0;
            policy_->replacementCalls = 0;
            policy_->enrollmentControl = {};
            auto& fake = policy_->diagnostics;
            fake.observationsAvailable = true; fake.holdChecks = false; fake.holdSend = false;
            fake.receiptExpired = false; fake.storageFailure = false; fake.refuseCommands = false;
            fake.sameRetryRequest = true;
            fake.model = devour::diagnostics::ConnectionDiagnosticModel{};
            fake.context = {};
            fake.ui = {}; fake.pending.reset(); fake.operationBase = 0U;
            fake.checksStarted = 0; fake.polls = 0; fake.posts = 0; fake.cancels = 0; fake.discarded = 0;
            fake.submittedBody.clear(); fake.firstSubmittedBody.clear(); fake.firstSubmittedKey.clear();
            fake.changed.notify_all();
        }
        // Each independent page fixture represents an open foreground view.
        // A temporary hidden App from an earlier case must not keep it dormant.
        controller_->setWindowVisible(true);
        metadata()->setLocale(QStringLiteral("ru"));
        metadata()->refresh();
        controller_->refreshSubscription();
        emit metadataTestChanged();
        emit subscriptionTestChanged();
        emit diagnosticsTestChanged();
        setPolicy(false, false, 3600000);
    }

    Q_INVOKABLE void setProtectionFixture(const bool strict = false, const bool paused = false, const int remaining = 900)
    {
        using namespace devour::agent;
        using namespace devour::agent::protection;
        {
            const std::lock_guard lock(policy_->mutex);
            auto& value = policy_->protection;
            value = {.available = true, .mode = strict ? ProtectionMode::Strict : ProtectionMode::Normal,
                .phase = paused ? ProtectionPhase::PausedOpen : ProtectionPhase::OnlineProtected,
                .capabilities = {.status = true, .mode = true, .normalPause = true, .ownerReattach = true, .guardedEngineAvailable = true},
                .observed = paused ? ProtectionObservation::Open : ProtectionObservation::Protected,
                .remainingPauseSeconds = paused ? static_cast<std::uint32_t>(remaining) : 0U,
                .error = ProtectionError::None};
            value.generation.machineSessionId.fill(7U); value.generation.value = 7U;
        }
        controller_->refreshProtectionStatus();
    }
    Q_INVOKABLE int protectionMutationCount() const
    { const std::lock_guard lock(policy_->mutex); return policy_->protectionMutations; }
    Q_INVOKABLE void setProtectionIdleFixture()
    {
        using namespace devour::agent;
        using namespace devour::agent::protection;
        {
            const std::lock_guard lock(policy_->mutex);
            auto& value = policy_->protection;
            value = {.available = true, .mode = ProtectionMode::Normal,
                .phase = ProtectionPhase::IdleOpen,
                .capabilities = {.status = true, .mode = true, .guardedEngineAvailable = true},
                .observed = ProtectionObservation::Open, .error = ProtectionError::None};
            value.generation.machineSessionId.fill(7U);
            value.generation.value = 7U;
        }
        controller_->refreshProtectionStatus();
    }
    Q_INVOKABLE void setProtectionRecoveryFixture(const bool safeMode = false)
    {
        using namespace devour::agent;
        using namespace devour::agent::protection;
        {
            const std::lock_guard lock(policy_->mutex);
            auto& value = policy_->protection;
            value = {.available = true, .mode = ProtectionMode::Strict,
                .phase = safeMode ? ProtectionPhase::SafeModeProtected : ProtectionPhase::RecoveryProtected,
                .capabilities = {.status = true, .mode = true, .ownerReattach = true},
                .observed = ProtectionObservation::Protected, .error = ProtectionError::RecoveryRequired};
            value.generation.machineSessionId.fill(7U);
            value.generation.value = 8U;
        }
        controller_->refreshProtectionStatus();
    }
    Q_INVOKABLE void setProtectionNoBlockingFixture()
    {
        using namespace devour::agent;
        using namespace devour::agent::protection;
        {
            const std::lock_guard lock(policy_->mutex);
            auto& value = policy_->protection;
            value = {.available = true, .mode = ProtectionMode::NoBlocking,
                .phase = ProtectionPhase::IdleOpen,
                .capabilities = {.status = true, .mode = true, .guardedEngineAvailable = true},
                .observed = ProtectionObservation::Open, .error = ProtectionError::None};
            value.generation.machineSessionId.fill(7U);
            value.generation.value = 7U;
        }
        controller_->refreshProtectionStatus();
    }
    Q_INVOKABLE bool disableBlockingDuringSimulatedSlowConnect()
    {
        auto* control = qobject_cast<devour::app::ProtectionController*>(controller_->protectionController());
        if (!control || !control->available()) return false;
        int before{};
        { const std::lock_guard lock(policy_->mutex); before = policy_->protectionMutations; }
        // Time advances without sleeping, while the production responsive
        // agent wrapper supplies its real nested event-loop/in-flight guard.
        protectionClockOffset_ += 4s;
        bool requested = false;
        bool receivedDuringConnect = false;
        QTimer::singleShot(0, this, [&] {
            if (devour::app::agentCallInFlight() && !control->modeChangeAllowed() &&
                control->disableBlockingAllowed())
                requested = control->requestProtectionMode(QStringLiteral("no_blocking"));
        });
        devour::app::runAgentCall([&] {
            const auto deadline = std::chrono::steady_clock::now() + 2s;
            while (std::chrono::steady_clock::now() < deadline) {
                {
                    const std::lock_guard lock(policy_->mutex);
                    if (policy_->protectionMutations > before &&
                        policy_->protection.mode == devour::agent::protection::ProtectionMode::NoBlocking) {
                        receivedDuringConnect = true;
                        return;
                    }
                }
                std::this_thread::sleep_for(1ms);
            }
        });
        return requested && receivedDuringConnect;
    }
    Q_INVOKABLE bool releaseDuringSimulatedSlowConnect()
    {
        int before{};
        { const std::lock_guard lock(policy_->mutex); before = policy_->protectionMutations; }
        bool requested = false;
        bool receivedDuringConnect = false;
        QTimer::singleShot(0, this, [&] {
            if (devour::app::agentCallInFlight()) requested = controller_->releaseOwnedProtection();
        });
        devour::app::runAgentCall([&] {
            const auto deadline = std::chrono::steady_clock::now() + 2s;
            while (std::chrono::steady_clock::now() < deadline) {
                {
                    const std::lock_guard lock(policy_->mutex);
                    if (policy_->protectionMutations > before &&
                        policy_->protection.phase == devour::agent::protection::ProtectionPhase::IdleOpen) {
                        receivedDuringConnect = true;
                        return;
                    }
                }
                std::this_thread::sleep_for(1ms);
            }
        });
        return requested && receivedDuringConnect;
    }
    Q_INVOKABLE void holdNextProtectionPoll()
    {
        const std::lock_guard lock(policy_->mutex);
        policy_->holdProtectionStatus = true;
        policy_->protectionStatusEntered = false;
    }
    Q_INVOKABLE bool protectionPollEntered() const
    {
        const std::lock_guard lock(policy_->mutex);
        return policy_->protectionStatusEntered;
    }
    Q_INVOKABLE void releaseProtectionPoll()
    {
        const std::lock_guard lock(policy_->mutex);
        policy_->holdProtectionStatus = false;
        policy_->protectionStatusChanged.notify_all();
    }
    Q_INVOKABLE void setProtectionUnavailable()
    {
        { const std::lock_guard lock(policy_->mutex); policy_->protection = {}; }
        controller_->refreshProtectionStatus();
    }
    Q_INVOKABLE void setManagedAwgProtectionCapability(const bool managed)
    {
        { const std::lock_guard lock(policy_->mutex);
            policy_->protection.capabilities.guardedEngineAvailable=managed;
            policy_->protection.capabilities.normalPause=managed; }
        controller_->refreshProtectionStatus();
    }
    Q_INVOKABLE void advanceProtectionGeneration()
    {
        { const std::lock_guard lock(policy_->mutex); ++policy_->protection.generation.value; }
        controller_->refreshProtectionStatus();
    }
    Q_INVOKABLE void setProtectionPauseAuthority(const bool capability, const bool expired)
    {
        { const std::lock_guard lock(policy_->mutex);
            policy_->protection.capabilities.normalPause = capability;
            policy_->protection.profileExpired = expired; }
        controller_->refreshProtectionStatus();
    }
    Q_INVOKABLE int protectionPauseSeconds() const
    { const std::lock_guard lock(policy_->mutex); return policy_->lastPauseSeconds; }

    Q_INVOKABLE void setProtectionDisconnectedFixture()
    {
        { const std::lock_guard lock(policy_->mutex);
            policy_->protection.phase = devour::agent::protection::ProtectionPhase::DisconnectedProtected;
            policy_->protection.observed = devour::agent::ProtectionObservation::Protected;
            ++policy_->protection.generation.value; }
        controller_->refreshProtectionStatus();
    }
    Q_INVOKABLE void waitForNetwork()
    { controller_->waitForNetworkForTesting(); }
    Q_INVOKABLE bool connectionRequested() const
    { return controller_->connectionRequestedForTesting(); }
    Q_INVOKABLE QString requestGeneration() const
    { return QString::number(controller_->requestGenerationForTesting()); }

    Q_INVOKABLE void setPolicy(const bool restricted, const bool recommended, const int expiresInMilliseconds)
    {
        {
            const std::lock_guard lock(policy_->mutex);
            policy_->snapshot = {
                .available = true, .fresh = true, .restricted = restricted,
                .updateRecommended = recommended,
                .minimumVersion = restricted ? "0.3.99" : "0.3.47",
                .recommendedVersion = recommended ? "0.3.99" : "0.3.47",
                .trustedNoticeActionOrigins = {"https://support.synthetic.example"},
                .expiresAt = std::chrono::system_clock::now() + std::chrono::milliseconds(expiresInMilliseconds),
            };
        }
        controller_->refreshClientPolicy();
    }

    [[nodiscard]] int reportRequestCount() const noexcept { return reportRequestCount_; }
    [[nodiscard]] int openedUrlCount() const noexcept { return openedUrlCount_; }
    [[nodiscard]] QString openedUrl() const { return openedUrl_; }
    [[nodiscard]] QString lastReportResource() const { return lastReportResource_; }
    [[nodiscard]] int subscriptionOpenedUrlCount() const noexcept { return subscriptionOpenedUrlCount_; }
    [[nodiscard]] QString subscriptionOpenedUrl() const { return subscriptionOpenedUrl_; }
    [[nodiscard]] int subscriptionDeliveryCount() const noexcept { return subscriptionDeliveryCount_; }
    [[nodiscard]] int subscriptionMessageCount() const noexcept { return subscriptionMessageCount_; }
    [[nodiscard]] int subscriptionFocusCount() const noexcept { return subscriptionFocusCount_; }
    [[nodiscard]] int diagnosticsCopyCount() const noexcept { return diagnosticsCopyCount_; }
    [[nodiscard]] QString copiedDiagnosticsTicket() const { return copiedDiagnosticsTicket_; }

    Q_INVOKABLE int diagnosticsCheckCount() const
    { const std::lock_guard lock(policy_->mutex); return policy_->diagnostics.checksStarted; }
    Q_INVOKABLE int diagnosticsPostCount() const
    { const std::lock_guard lock(policy_->mutex); return policy_->diagnostics.posts; }
    Q_INVOKABLE int diagnosticsCancelCount() const
    { const std::lock_guard lock(policy_->mutex); return policy_->diagnostics.cancels; }
    Q_INVOKABLE QString diagnosticsSubmittedBody() const
    { const std::lock_guard lock(policy_->mutex); return QString::fromStdString(policy_->diagnostics.submittedBody); }
    Q_INVOKABLE bool diagnosticsRetryUsedSameRequest() const
    { const std::lock_guard lock(policy_->mutex); return policy_->diagnostics.sameRetryRequest; }

    Q_INVOKABLE void setDiagnosticsTestMode(const QString& mode)
    {
        const std::lock_guard lock(policy_->mutex);
        auto& fake = policy_->diagnostics;
        fake.observationsAvailable = mode != QStringLiteral("unavailable");
        fake.holdChecks = mode == QStringLiteral("hold_check");
        fake.holdSend = mode == QStringLiteral("hold_send");
        fake.receiptExpired = mode == QStringLiteral("expired_receipt");
        fake.storageFailure = mode == QStringLiteral("storage_failure");
        fake.refuseCommands = mode == QStringLiteral("refuse_commands");
        fake.changed.notify_all();
    }

    Q_INVOKABLE void setDiagnosticsClipboardFailure(const bool failed)
    { diagnosticsClipboardFailure_ = failed; }

    Q_INVOKABLE void advanceDiagnosticsClock(const int seconds)
    {
        diagnosticsWallNow_ += std::chrono::seconds(seconds);
        if (seconds > 0) diagnosticsSteadyNow_ += std::chrono::seconds(seconds);
        static_cast<devour::app::DiagnosticsController*>(controller_->diagnosticsController())->reevaluate();
    }

    Q_INVOKABLE int subscriptionRefreshCount() const
    {
        const std::lock_guard lock(policy_->mutex);
        return policy_->subscriptionRefreshCount;
    }

    Q_INVOKABLE void setSubscriptionFixture(const QString& state, const int paidInSeconds,
        const bool fresh, const bool unlimited, const bool autoRenew, const bool publishDeviceLimit,
        const QString& audience)
    {
        using devour::client::SubscriptionEntitlementState;
        devour::app::ClientSubscriptionResourceSnapshot fixture;
        fixture.audience = audience.toStdString(); fixture.available = true;
        if (state == QStringLiteral("legacy")) {
            fixture.provenance = devour::app::SubscriptionProvenance::LegacyInformational;
            fixture.legacyValue = devour::client::SubscriptionStatus{
                .available = true, .title = "<b>Legacy plan</b>",
                .expiresAtUnixSeconds = std::chrono::duration_cast<std::chrono::seconds>(
                    (subscriptionWallNow_ + std::chrono::seconds(paidInSeconds)).time_since_epoch()).count(),
                .autoRenew = autoRenew, .usedBytes = 12ULL * 1073741824ULL,
                .limitBytes = unlimited ? std::nullopt : std::optional<std::uint64_t>{10ULL * 1073741824ULL},
                .deviceUsedBytes = 2ULL * 1073741824ULL,
            };
        } else {
            fixture.provenance = devour::app::SubscriptionProvenance::SignedSchema2;
            fixture.authenticated = true; fixture.freshSigned = fresh;
            fixture.signedFloorPresence = devour::profile::VersionRecordPresence::Present;
            const auto entitlement = state == QStringLiteral("grace") ? SubscriptionEntitlementState::Grace
                : state == QStringLiteral("suspended") ? SubscriptionEntitlementState::Suspended
                : SubscriptionEntitlementState::Active;
            fixture.signedValue = devour::client::SignedSubscriptionSnapshot{
                .version = ++subscriptionVersion_, .audience = fixture.audience,
                .issuedAt = subscriptionWallNow_, .metadataExpiresAt = subscriptionWallNow_ + 5min,
                .asOf = subscriptionWallNow_,
                .plan = {.titleUtf8 = "<b>Signed plan</b>", .titlesUtf8 = {
                    {"ru", "<b>Signed plan</b>"}, {"en", "Signed plan English"}}},
                .paidExpiresAt = subscriptionWallNow_ + std::chrono::seconds(paidInSeconds),
                .graceUntil = entitlement == SubscriptionEntitlementState::Grace
                    ? std::optional{subscriptionWallNow_ + 48h} : std::nullopt,
                .entitlementState = entitlement, .autoRenew = autoRenew,
                .renewUrl = "https://t.me/devour_fixture_bot?start=topup",
                .deviceLimit = publishDeviceLimit ? std::optional<std::uint32_t>{4U} : std::nullopt,
                .traffic = {.usedBytes = 12ULL * 1073741824ULL,
                    .limitBytes = unlimited ? std::nullopt : std::optional<std::uint64_t>{10ULL * 1073741824ULL},
                    .deviceUsedBytes = 2ULL * 1073741824ULL},
            };
            fixture.freshnessDeadline = fresh ? subscriptionSteadyNow_ + 5min : subscriptionSteadyNow_ - 1ms;
            const auto actionEnd = devour::client::subscriptionActionExpiresAt(*fixture.signedValue);
            fixture.actionableDeadline = fresh && actionEnd
                ? subscriptionSteadyNow_ + std::chrono::duration_cast<std::chrono::steady_clock::duration>(
                    *actionEnd - subscriptionWallNow_) : subscriptionSteadyNow_ - 1ms;
        }
        {
            const std::lock_guard lock(policy_->mutex);
            policy_->subscription = std::move(fixture);
        }
        controller_->refreshSubscription();
    }

    Q_INVOKABLE void setSubscriptionError()
    {
        {
            const std::lock_guard lock(policy_->mutex);
            policy_->subscription.apiError = devour::client::ClientApiError::TransportFailure;
        }
        controller_->refreshSubscription();
    }

    Q_INVOKABLE void advanceSubscriptionClock(const int seconds)
    {
        subscriptionWallNow_ += std::chrono::seconds(seconds);
        if (seconds > 0) subscriptionSteadyNow_ += std::chrono::seconds(seconds);
        subscription()->reevaluateNotifications();
    }

    Q_INVOKABLE void setSubscriptionLedgerFailure(const bool fail)
    {
        subscriptionLedger_->fail = fail;
        subscription()->reevaluateNotifications();
    }

    Q_INVOKABLE void setMetadataFixture(const QString& id, const QString& revision,
        const QString& state, const QString& audience, const QString& locale)
    {
        bool valid = false;
        const auto exactRevision = revision.toULongLong(&valid);
        if (!valid || QString::number(exactRevision) != revision) return;
        const auto now = std::chrono::system_clock::now();
        const auto steadyNow = std::chrono::steady_clock::now();
        const auto deadline = steadyNow + 1h;
        ClientMetadataSnapshot fixture;
        fixture.audience = audience.toStdString(); fixture.locale = locale.toStdString();
        fixture.notices.available = true; fixture.notices.fresh = true; fixture.notices.freshnessDeadline = deadline;
        fixture.notices.value = devour::client::NoticeSnapshot{
            .version = 1, .audience = fixture.audience, .locale = fixture.locale,
            .issuedAt = now - 1min, .expiresAt = now + 1h,
            .notices = {{.id = id.toStdString(), .revision = exactRevision,
                .startsAt = now - 1min, .endsAt = now + 1h, .severity = devour::client::NoticeSeverity::Warning,
                .textUtf8 = "<b>Scheduled maintenance</b>",
                .action = devour::client::NoticeAction{"https://support.synthetic.example/help", "https://support.synthetic.example"}}},
        };
        // Capture each signed row's end when constructing the immutable
        // fixture. Runtime refresh/delivery copies it and never restarts it.
        for (const auto& notice : fixture.notices.value->notices) {
            fixture.noticeEndDeadlines.push_back({fixture.audience, notice.id, notice.revision,
                steadyNow + std::chrono::duration_cast<std::chrono::steady_clock::duration>(notice.endsAt - now)});
        }
        fixture.status.available = true; fixture.status.fresh = state != QStringLiteral("EXPIRED");
        fixture.status.freshnessDeadline = state == QStringLiteral("EXPIRED")
            ? std::chrono::steady_clock::now() - 1ms : deadline;
        fixture.status.value = devour::client::StatusSnapshot{
            .version = 1, .issuedAt = now - 1min, .expiresAt = now + 1h, .asOf = now,
        };
        const std::array<const char*, 5> protocols{"wireguard", "amneziawg", "vless", "hysteria2", "openvpn"};
        for (std::size_t index = 0; index < 10U; ++index) {
            fixture.status.value->services[index] = {.role = index < 5U ? "entry" : "exit", .protocol = protocols[index % 5U],
                .state = state == QStringLiteral("DOWN") ? devour::client::ServiceState::Down : devour::client::ServiceState::Up};
        }
        {
            const std::lock_guard lock(policy_->mutex);
            policy_->metadata = std::move(fixture);
        }
        metadata()->refresh();
    }

    Q_INVOKABLE void setMetadataErrors()
    {
        {
            const std::lock_guard lock(policy_->mutex);
            policy_->metadata.notices.apiError = devour::client::ClientApiError::TransportFailure;
            policy_->metadata.status.trustError = devour::client::SignedPolicyError::BadSignature;
        }
        metadata()->refresh();
    }

    Q_INVOKABLE QString requestedMetadataLocale() const
    {
        const std::lock_guard lock(policy_->mutex);
        return QString::fromStdString(policy_->metadataLocale);
    }

    Q_INVOKABLE int metadataRefreshCount() const
    {
        const std::lock_guard lock(policy_->mutex);
        return policy_->metadataRefreshCount;
    }
    Q_INVOKABLE void setDevicesFixture(const bool stale=false)
    {
        {
            const std::lock_guard lock(policy_->mutex);using namespace devour::app;
            const auto wall=std::chrono::system_clock::now();const auto steady=std::chrono::steady_clock::now();
            ClientDevicesSnapshot value{.audience="22222222-2222-4222-8222-222222222222",.version=1U,
                .issuedAt=wall-1s,.expiresAt=wall+59s,.asOf=wall-1s,.deviceLimit=3U,
                .devices={{.id="22222222-2222-4222-8222-222222222222",.name="<b>Self</b>",.platform="windows",.canRename=true,.canRevoke=true},
                    {.id="33333333-3333-4333-8333-333333333333",.name="Other",.platform="android",.canRename=true,.canRevoke=true},
                    {.id="44444444-4444-4444-8444-444444444444",.kind=ClientDeviceKind::SubscriptionObservation,
                        .name="Subscription",.platform="unknown",.canRename=true,.state=ClientDeviceState::Observed}}};
            policy_->devices={.value=std::move(value),.freshnessDeadline=stale ? steady-1s:steady+59s,.available=true,.fresh=!stale,.durable=true};
            policy_->deviceMutations=0;
        }
        qobject_cast<devour::app::ClientDevicesController*>(controller_->devicesController())->refresh();
    }
    Q_INVOKABLE void setPairingUnenrolledFixture()
    {
        {const std::lock_guard lock(policy_->mutex);policy_->pairingUnenrolled=true;policy_->pairingCalls=0;}
        controller_->startClientLifecycle();
    }
    Q_INVOKABLE int pairingCallCount()const
    {const std::lock_guard lock(policy_->mutex);return policy_->pairingCalls;}
    Q_INVOKABLE bool setTestClipboardText(const QString& text)
    {
        // The offscreen plugin owns an in-memory clipboard. Refuse to touch
        // the desktop clipboard if somebody runs these cases without QPA.
        if (qEnvironmentVariable("QT_QPA_PLATFORM") != QStringLiteral("offscreen")) return false;
        auto* clipboard = QGuiApplication::clipboard();
        if (clipboard == nullptr) return false;
        clipboard->setText(text, QClipboard::Clipboard);
        return clipboard->text(QClipboard::Clipboard) == text;
    }
    Q_INVOKABLE void setActivationPendingFixture()
    {
        {
            const std::lock_guard lock(policy_->mutex);
            policy_->pendingEnrollmentFixture = true;
            policy_->pairingUnenrolled = false;
        }
        controller_->startClientLifecycle();
    }
    Q_INVOKABLE int recoveryCallCount() const
    { const std::lock_guard lock(policy_->mutex); return policy_->recoveryCalls; }
    Q_INVOKABLE int activationCallCount() const
    { const std::lock_guard lock(policy_->mutex); return policy_->activationCalls; }
    Q_INVOKABLE int newAccessKeyCallCount() const
    { const std::lock_guard lock(policy_->mutex); return policy_->newAccessKeyCalls; }
    Q_INVOKABLE int pendingRetirementCallCount() const
    { const std::lock_guard lock(policy_->mutex); return policy_->pendingRetirementCalls; }
    Q_INVOKABLE int observeCallCount() const
    { const std::lock_guard lock(policy_->mutex); return policy_->observeCalls; }
    Q_INVOKABLE int replacementCallCount() const
    { const std::lock_guard lock(policy_->mutex); return policy_->replacementCalls; }
    Q_INVOKABLE void holdNextActivation()
    {
        const std::lock_guard lock(policy_->mutex);
        policy_->activationFixtureEnabled = true;
        policy_->holdActivation = true;
        policy_->activationReleased = false;
        policy_->activationSucceeds = false;
        policy_->activationReturnsPending = false;
        policy_->submittedAccessKey.clear();
    }
    Q_INVOKABLE void releaseActivation(const bool success)
    {
        const std::lock_guard lock(policy_->mutex);
        policy_->activationSucceeds = success;
        policy_->activationReturnsPending = false;
        policy_->activationReleased = true;
        policy_->activationChanged.notify_all();
    }
    Q_INVOKABLE void releaseActivationPending()
    {
        const std::lock_guard lock(policy_->mutex);
        policy_->activationReturnsPending = true;
        policy_->activationReleased = true;
        policy_->activationChanged.notify_all();
    }
    Q_INVOKABLE QString submittedActivationKey() const
    {
        const std::lock_guard lock(policy_->mutex);
        return QString::fromStdString(policy_->submittedAccessKey);
    }
    Q_INVOKABLE void setPairingCompletionPendingFixture()
    {const std::lock_guard lock(policy_->mutex);policy_->pairingCompletionPending=true;}
    Q_INVOKABLE int deviceMutationCount()const
    {const std::lock_guard lock(policy_->mutex);return policy_->deviceMutations;}
    Q_INVOKABLE QString lastDeviceName()const
    {const std::lock_guard lock(policy_->mutex);return QString::fromStdString(policy_->lastDeviceCommand.name);}

    Q_INVOKABLE void shutdown()
    {
        {
            const std::lock_guard lock(policy_->mutex);
            policy_->holdActivation = false;
            policy_->activationReleased = true;
            policy_->activationChanged.notify_all();
            policy_->holdProtectionStatus = false;
            policy_->protectionStatusChanged.notify_all();
        }
        if (controller_) {
            controller_->shutdownForTesting();
        }
        agent_.reset();
        multiAgent_.reset();
    }

    Q_INVOKABLE void startLifecycle()
    {
        controller_->startClientLifecycle();
    }

    Q_INVOKABLE void prepareOfflineThenRetry()
    {
        reset();
        agent_.retainKillSwitchOnDisableOnce();
        agent_.scriptConnectResults(
            "qml-primary",
            {
                AgentConnectResult::failure("primary-offline"),
                AgentConnectResult::success(),
            });
        agent_.scriptConnectResults(
            "qml-awg",
            {
                AgentConnectResult::failure("awg-offline"),
                AgentConnectResult::success(),
            });
        agent_.scriptConnectResults(
            "qml-backup",
            {
                AgentConnectResult::failure("backup-offline"),
                AgentConnectResult::success(),
            });
        agent_.scriptConnectResults(
            "qml-xray",
            {
                AgentConnectResult::failure("xray-offline"),
                AgentConnectResult::success(),
            });
    }

    Q_INVOKABLE void submitHardFailure()
    {
        controller_->submitHealthSampleForTesting(
            HealthSnapshot::hardFailureSample());
    }

    Q_INVOKABLE void setChosenExitRegion(const QString& region)
    {
        { const std::lock_guard lock(policy_->mutex); policy_->connectionExitRegion = region.toStdString(); }
        controller_->startClientLifecycle();
    }

    Q_INVOKABLE void submitExitProof(const QString& region, const bool fresh = true,
        const bool dns = true, const bool https = true)
    {
        auto sample = HealthSnapshot::online();
        sample.probeFresh = fresh; sample.dnsHealthy = dns; sample.egressProbeHealthy = https;
        sample.actualExitRegion = region.toStdString();
        controller_->submitHealthSampleForTesting(sample);
    }

    Q_INVOKABLE void submitFailedEgressCheck()
    {
        auto sample = HealthSnapshot::online();
        sample.dnsHealthy = false;
        sample.egressProbeHealthy = false;
        sample.egressCheckFailed = true;
        controller_->submitHealthSampleForTesting(sample);
    }

    Q_INVOKABLE void submitUnknownExitTelemetry(const bool missingPeerStatistics)
    {
        auto sample = HealthSnapshot::online();
        sample.telemetryAvailable = missingPeerStatistics;
        sample.peerStatisticsAvailable = !missingPeerStatistics;
        sample.probeFresh = false;
        controller_->submitHealthSampleForTesting(sample);
    }

    Q_INVOKABLE bool hasAgentEvent(const QString& event) const
    {
        const std::string expected = event.toStdString();
        const std::vector<std::string>& events = usingMultiAgent_
            ? multiAgent_.events()
            : agent_.events();
        return std::find(events.begin(), events.end(), expected) != events.end();
    }

    Q_INVOKABLE int agentEventCount() const
    {
        return static_cast<int>(usingMultiAgent_ ? multiAgent_.events().size() : agent_.events().size());
    }

    Q_INVOKABLE int agentEventOccurrences(const QString& event) const
    {
        const auto& events = usingMultiAgent_ ? multiAgent_.events() : agent_.events();
        return static_cast<int>(std::ranges::count(events, event.toStdString()));
    }

    Q_INVOKABLE int agentConnectCount() const
    {
        const auto& events = usingMultiAgent_ ? multiAgent_.events() : agent_.events();
        return static_cast<int>(std::ranges::count_if(events,
            [](const std::string& event) { return event.starts_with("connect:"); }));
    }

    Q_INVOKABLE void useMultiTunnelAgent()
    {
        multiAgent_.reset();
        usingMultiAgent_ = true;
        controller_->setPrototypeMultiTunnelAgentForTesting(multiAgent_);
    }

    Q_INVOKABLE void useMultiTunnelAgentWithReserveProtocol(const QString& protocol)
    {
        useMultiTunnelAgent();
        multiAgent_.setReserveProtocol(protocol.toStdString());
    }

    Q_INVOKABLE void setTraffic(double receivedBytes, double sentBytes)
    {
        const auto rx = static_cast<std::uint64_t>(std::max(0.0, receivedBytes));
        const auto tx = static_cast<std::uint64_t>(std::max(0.0, sentBytes));
        if (usingMultiAgent_) {
            multiAgent_.setActiveTraffic(rx, tx);
        } else {
            agent_.setTraffic(rx, tx);
        }
        controller_->pollHealthForTesting();
    }

    Q_INVOKABLE void usePeerCounterClock()
    {
        peerCounterClock_.current = std::chrono::steady_clock::now();
        controller_->setPrototypeClockForTesting(&peerCounterClock_);
    }

    Q_INVOKABLE void failPeerStallReplacements(const bool failProtectionRelease)
    {
        for (const auto* id : {"qml-backup", "qml-xray", "qml-awg"})
            agent_.scriptConnectResults(id, {AgentConnectResult::failure("offline-fixture")});
        if (failProtectionRelease) agent_.retainKillSwitchOnDisableOnce();
    }

    Q_INVOKABLE void peerCounterSample(int seconds, double receivedBytes, double sentBytes,
        int epoch, bool interfaceCounters = false)
    {
        if (seconds < 0 || seconds > 3600 || epoch < 0 || epoch > 255) return;
        peerCounterClock_.current += std::chrono::seconds(seconds);
        devour::traffic::TrafficCounterIdentity identity;
        identity.provenance = interfaceCounters
            ? devour::traffic::TrafficCounterProvenance::InterfaceProcess
            : devour::traffic::TrafficCounterProvenance::WireGuardPeer;
        identity.epoch.fill(static_cast<std::uint8_t>(epoch));
        const auto rx = static_cast<std::uint64_t>(std::max(0.0, receivedBytes));
        const auto tx = static_cast<std::uint64_t>(std::max(0.0, sentBytes));
        if (usingMultiAgent_) {
            multiAgent_.setActiveTraffic(rx, tx); multiAgent_.setCounterIdentity(identity);
        } else {
            agent_.setTraffic(rx, tx); agent_.setCounterIdentity(identity);
        }
        controller_->pollHealthForTesting();
    }

    Q_INVOKABLE void setTrafficWithoutPolling(
        double receivedBytes,
        double sentBytes)
    {
        const auto rx = static_cast<std::uint64_t>(std::max(0.0, receivedBytes));
        const auto tx = static_cast<std::uint64_t>(std::max(0.0, sentBytes));
        if (usingMultiAgent_) {
            multiAgent_.setActiveTraffic(rx, tx);
        } else {
            agent_.setTraffic(rx, tx);
        }
    }

    Q_INVOKABLE void setReserveTrafficWithoutPolling(
        double receivedBytes,
        double sentBytes)
    {
        multiAgent_.setReserveTraffic(
            static_cast<std::uint64_t>(std::max(0.0, receivedBytes)),
            static_cast<std::uint64_t>(std::max(0.0, sentBytes)));
    }

    Q_INVOKABLE bool reconnectDuringConnectingSignal(const QString& protocol)
    {
        bool attempted = false;
        bool rejected = false;
        QMetaObject::Connection connection;
        connection = QObject::connect(
            controller_.get(),
            &ApplicationController::connectionChanged,
            controller_.get(),
            [&] {
                if (attempted ||
                    controller_->connectionState() != QStringLiteral("Connecting")) {
                    return;
                }
                attempted = true;
                rejected = !controller_->reconnectWithProtocol(protocol);
            });
        controller_->start();
        QObject::disconnect(connection);
        return attempted && rejected;
    }

    Q_INVOKABLE bool cancelDuringConnectingSignal()
    {
        bool attempted = false;
        QMetaObject::Connection connection;
        connection = QObject::connect(
            controller_.get(),
            &ApplicationController::connectionChanged,
            controller_.get(),
            [&] {
                if (attempted ||
                    controller_->connectionState() != QStringLiteral("Connecting")) {
                    return;
                }
                attempted = true;
                controller_->cancelConnection();
            });
        controller_->start();
        QObject::disconnect(connection);
        return attempted;
    }

    // Stop pressed while a call runs is queued: the controller reports
    // "stopping", offers no Start, and a repeated click cannot replace it.
    Q_INVOKABLE bool stopThenStartDuringConnectingSignal()
    {
        bool attempted = false;
        bool held = false;
        QMetaObject::Connection connection;
        connection = QObject::connect(
            controller_.get(),
            &ApplicationController::connectionChanged,
            controller_.get(),
            [&] {
                if (attempted ||
                    controller_->connectionState() != QStringLiteral("Connecting")) {
                    return;
                }
                attempted = true;
                controller_->stop();
                const bool stoppingShown = controller_->stopping() && !controller_->canStart();
                controller_->start();
                held = stoppingShown && controller_->stopping();
            });
        controller_->start();
        QObject::disconnect(connection);
        return attempted && held;
    }

signals:
    void metadataTestChanged();
    void subscriptionTestChanged();
    void diagnosticsTestChanged();

private:
    [[nodiscard]] devour::app::ClientMetadataController* metadata() const noexcept
    {
        return static_cast<devour::app::ClientMetadataController*>(controller_->metadataController());
    }
    [[nodiscard]] devour::app::ClientSubscriptionController* subscription() const noexcept
    {
        return static_cast<devour::app::ClientSubscriptionController*>(controller_->subscriptionController());
    }
    std::shared_ptr<QuickPolicyState> policy_{std::make_shared<QuickPolicyState>()};
    int reportRequestCount_{0};
    int openedUrlCount_{0};
    QString openedUrl_;
    QString lastReportResource_;
    std::chrono::system_clock::time_point subscriptionWallNow_{
        std::chrono::floor<std::chrono::seconds>(std::chrono::system_clock::now())};
    std::chrono::steady_clock::time_point subscriptionSteadyNow_{std::chrono::steady_clock::now()};
    std::uint64_t subscriptionVersion_{0};
    std::shared_ptr<QuickSubscriptionLedger> subscriptionLedger_{std::make_shared<QuickSubscriptionLedger>()};
    int subscriptionOpenedUrlCount_{0};
    QString subscriptionOpenedUrl_;
    int subscriptionDeliveryCount_{0};
    int subscriptionMessageCount_{0};
    int subscriptionFocusCount_{0};
    std::chrono::system_clock::time_point diagnosticsWallNow_{std::chrono::system_clock::now()};
    std::chrono::steady_clock::time_point diagnosticsSteadyNow_{std::chrono::steady_clock::now()};
    std::chrono::steady_clock::duration protectionClockOffset_{};
    int diagnosticsCopyCount_{0};
    QString copiedDiagnosticsTicket_;
    bool diagnosticsClipboardFailure_{false};
    QuickTestVpnAgent agent_;
    QuickPeerCounterClock peerCounterClock_;
    QuickTestMultiTunnelAgent multiAgent_;
    bool usingMultiAgent_{false};
    std::unique_ptr<ApplicationController> controller_;
};

struct StartupDiscoveryState {
    std::mutex mutex;
    std::condition_variable changed;
    bool released{false};
    bool failBootstrap{false};
    std::atomic<bool> bootstrapEntered{false};
    std::atomic<int> capabilityCalls{0};
    std::atomic<int> unavailableCapabilityCalls{0};
    std::atomic<int> statusCalls{0};
    bool holdStatus{false};
    bool statusReleased{false};
    std::atomic<bool> serviceConnected{false};
    // A Windows service always reports a protection generation for a running
    // session; false models a lost/unavailable ProtectionStatus read.
    bool protectionPrefix{true};
    bool legacyOwnerRelease{false};
    std::uint64_t protectionGeneration{7U};
    std::optional<devour::agent::protection::Generation> lastOwnerStop;
    bool cleanupRequired{false};
    bool failAutomaticDisconnect{false};
    bool allowAutomaticCleanup{true};
    bool failFirstPrepare{false};
    std::atomic<int> prepareCalls{0};
    std::atomic<int> lanStatusCalls{0};
    bool holdLanStatus{false};
    bool lanStatusReleased{false};
    bool lanAvailable{true};
    std::atomic<bool> failDiscovery{false};
    std::atomic<bool> serviceHealthUnavailable{false};
    std::atomic<bool> serviceHealthUnavailableExpired{false};
    std::atomic<bool> serviceHealthBusy{false};
    std::atomic<bool> serviceRestoreFailed{false};
    std::atomic<int> newConnections{0};
    std::atomic<int> adoptions{0};
    std::atomic<int> disconnects{0};
    std::atomic<int> protectionReleases{0};
    std::atomic<int> controlConnects{0};
    std::atomic<int> controlDisconnects{0};
    std::atomic<int> controlProtectionReleases{0};
    std::atomic<int> typedProtectionReleases{0};
    std::atomic<int> releaseReceiptAdoptions{0};
};

class StartupDiscoveryRuntime final : public IClientLifecycleRuntime {
public:
    explicit StartupDiscoveryRuntime(std::shared_ptr<StartupDiscoveryState> state)
        : state_(std::move(state)), delegate_(std::make_shared<QuickPolicyState>()) {}
    ClientLifecycleSnapshot bootstrap() override
    {
        std::unique_lock lock(state_->mutex);
        state_->bootstrapEntered.store(true);
        state_->changed.wait_for(lock, 2s, [&] { return state_->released; });
        if (state_->failBootstrap) throw std::runtime_error("synthetic startup composition failure");
        lock.unlock();
        return delegate_.bootstrap();
    }
    devour::agent::ProtectionSnapshot protectionStatus() override;
private:
    std::shared_ptr<StartupDiscoveryState> state_;
    QuickTestLifecycleRuntime delegate_;
};

class StartupDiscoveryClient final : public devour::agent::ILocalAgentClient {
public:
    explicit StartupDiscoveryClient(std::shared_ptr<StartupDiscoveryState> state) : state_(std::move(state)) {}
    bool ownerReleaseStatusCapabilityRefused() const noexcept override { return ownerReleaseRefused_; }
    devour::agent::LocalAgentCapabilities capabilities() override
    {
        ++state_->capabilityCalls;
        if (state_->failDiscovery) {
            ++state_->unavailableCapabilityCalls;
            return {.admissionError = devour::agent::LocalAgentError::Unavailable};
        }
        return {.available = true, .protocolVersion = devour::agent::LocalAgentProtocolVersion,
            .maximumRequestBytes = devour::agent::MaximumAgentRequestBytes};
    }
    devour::agent::LocalAgentSessionResult sessionStatus() override
    {
        ++state_->statusCalls;
        std::unique_lock lock(state_->mutex);
        if (state_->holdStatus) state_->changed.wait_for(lock, 2s, [&] { return state_->statusReleased; });
        if (state_->failDiscovery) return {.error = devour::agent::LocalAgentError::Unavailable};
        if (state_->serviceRestoreFailed) return {.sessionError = devour::agent::LocalAgentSessionError::AdapterFailure,
            .adapterErrorCode = "engine_start_failure"};
        if (state_->cleanupRequired) return {.adapterErrorCode = "cleanup_failure",
            .state = devour::agent::LocalAgentConnectionState::CleanupRequired};
        if (!state_->serviceConnected) return {};
        return {.state = devour::agent::LocalAgentConnectionState::Connected,
            .selection = devour::agent::LocalAgentSessionSelection{
                .profileId = "11111111-1111-4111-8111-111111111111",
                .deviceId = "22222222-2222-4222-8222-222222222222",
                .manifestVersion = 1U, .candidateId = "qml-primary"}};
    }
    devour::agent::LocalAgentResult stageProfile(devour::agent::StageProfileRequest) override
    { return {.error = devour::agent::LocalAgentError::Unavailable}; }
    devour::agent::ProtectionSnapshot protectionStatus() override
    {
        const std::lock_guard lock(state_->mutex);
        // An agent outage fails this read like every other one.
        if (!state_->protectionPrefix || state_->failDiscovery) return {};
        return protectionSnapshotLocked();
    }
    devour::agent::ProtectionSnapshot protectionStatusForOwnerRelease() override
    {
        const std::lock_guard lock(state_->mutex);
        // Only a received capability refusal permits legacy serial Stop.
        // A missing service never authenticates that fallback.
        ownerReleaseRefused_ = state_->legacyOwnerRelease && !state_->failDiscovery;
        if (state_->failDiscovery || ownerReleaseRefused_) return {};
        auto bounded = protectionSnapshotLocked();
        // The real independent lane proves generation/owner, not fresh native
        // readiness or internet release. Only the Release receipt proves Stop.
        bounded.observed = devour::agent::ProtectionObservation::Unknown;
        if (state_->serviceConnected) {
            bounded.phase = devour::agent::protection::ProtectionPhase::RecoveryProtected;
            bounded.error = devour::agent::protection::ProtectionError::RecoveryRequired;
        }
        return bounded;
    }
    devour::agent::ProtectionSnapshot mutateProtection(devour::agent::ProtectionOperation operation,
        devour::agent::ProtectionMutation mutation, std::string) override
    {
        using namespace devour::agent;
        const std::lock_guard lock(state_->mutex);
        if (state_->failDiscovery) return {};
        if (operation != ProtectionOperation::Release || state_->legacyOwnerRelease)
            qFatal("startup fixture received an unsupported protection mutation");
        if (mutation.expected != protectionSnapshotLocked().generation)
            qFatal("startup Stop must use the fresh authenticated protection generation");
        ++state_->controlProtectionReleases;
        ++state_->typedProtectionReleases;
        ++state_->protectionGeneration;
        state_->lastOwnerStop = protectionSnapshotLocked().generation;
        state_->serviceConnected = false;
        state_->cleanupRequired = false;
        return protectionSnapshotLocked();
    }
    devour::agent::OpenVpnLanStatus openVpnLanStatus() override
    {
        ++state_->lanStatusCalls;
        std::unique_lock lock(state_->mutex);
        if (state_->holdLanStatus) state_->changed.wait_for(lock, 2s, [&] { return state_->lanStatusReleased; });
        return {.error = devour::agent::LocalAgentError::None, .available = state_->lanAvailable};
    }
    devour::agent::LocalAgentSessionResult connectSession(devour::agent::LocalAgentSessionSelection, std::string) override
    { ++state_->controlConnects; return {}; }
    devour::agent::LocalAgentSessionResult disconnectSession(std::string) override
    {
        ++state_->controlDisconnects;
        if (state_->failDiscovery) return {.error = devour::agent::LocalAgentError::Unavailable};
        state_->serviceConnected = false;
        return {};
    }
    devour::agent::LocalAgentSessionResult releaseProtection(std::string) override
    {
        ++state_->controlProtectionReleases;
        if (state_->failDiscovery) return {.error = devour::agent::LocalAgentError::Unavailable};
        state_->serviceConnected = false;
        return {};
    }
private:
    devour::agent::ProtectionSnapshot protectionSnapshotLocked() const
    {
        using namespace devour::agent;
        return {.available = true,
            .mode = protection::ProtectionMode::NoBlocking,
            .phase = state_->failAutomaticDisconnect && state_->cleanupRequired
                ? protection::ProtectionPhase::RecoveryProtected
                : state_->serviceConnected ? protection::ProtectionPhase::OnlineProtected : protection::ProtectionPhase::IdleOpen,
            .generation = {.machineSessionId = {1U}, .value = state_->protectionGeneration},
            .observed = ProtectionObservation::Open,
            .error = state_->failAutomaticDisconnect && state_->cleanupRequired
                ? protection::ProtectionError::CleanupRequired : protection::ProtectionError::None,
            .lastOwnerStop = state_->lastOwnerStop};
    }
    std::shared_ptr<StartupDiscoveryState> state_;
    bool ownerReleaseRefused_{false};
};

devour::agent::ProtectionSnapshot StartupDiscoveryRuntime::protectionStatus()
{
    return state_->failAutomaticDisconnect ? StartupDiscoveryClient(state_).protectionStatus()
        : devour::agent::ProtectionSnapshot{};
}

class StartupManagedAgent final : public devour::failover::IVpnAgent,
    public devour::failover::IMultiTunnelAgent, public devour::agent::ILocalAgentSessionControl {
public:
    explicit StartupManagedAgent(std::shared_ptr<StartupDiscoveryState> state) : state_(std::move(state)) {}
    TunnelAgentCapabilities capabilities() const override { return {}; }
    TunnelPrepareResult prepare(const Candidate& candidate) override
    {
        const std::lock_guard lock(state_->mutex);
        ++state_->prepareCalls;
        if (std::exchange(state_->failFirstPrepare, false)) {
            state_->cleanupRequired = true;
            ++state_->protectionGeneration;
            return TunnelPrepareResult::failure("engine_start_failure");
        }
        if (state_->failAutomaticDisconnect && state_->cleanupRequired)
            return TunnelPrepareResult::failure("stop_cleanup_pending");
        ++state_->newConnections;
        candidate_ = candidate.id;
        return TunnelPrepareResult::success(1U);
    }
    TunnelPrepareResult prepareForRecovery(const Candidate& candidate) override
    {
        if (state_->failAutomaticDisconnect) {
            const std::lock_guard lock(state_->mutex);
            if (state_->allowAutomaticCleanup) {
                state_->cleanupRequired = false;
                state_->serviceConnected = true;
                ++state_->protectionGeneration;
            }
        }
        return prepare(candidate);
    }
    bool activate(TunnelHandle) override { active_ = true; return true; }
    void drain(TunnelHandle) override {}
    void destroy(TunnelHandle) override { disconnect(); }
    HealthSnapshot health(TunnelHandle) override { return health(); }
    PathState pathState(TunnelHandle) const override { return active_ ? PathState::Active : PathState::Ready; }
    std::vector<TunnelDescriptor> tunnels() const override
    { return candidate_.empty() ? std::vector<TunnelDescriptor>{} : std::vector<TunnelDescriptor>{{1U, candidate_, pathState(1U)}}; }
    std::optional<TunnelHandle> activeTunnel() const override { return active_ ? std::optional<TunnelHandle>(1U) : std::nullopt; }
    void enableKillSwitch() override { protected_ = true; }
    void disableKillSwitch() override { ++state_->protectionReleases; protected_ = false; }
    bool isKillSwitchEnabled() const override { return protected_; }
    AgentConnectResult connect(const Candidate& candidate) override
    { (void)prepare(candidate); active_ = true; return AgentConnectResult::success(); }
    void disconnect() override
    {
        ++state_->disconnects;
        active_ = false;
        candidate_.clear();
        if (state_->failAutomaticDisconnect) {
            const std::lock_guard lock(state_->mutex);
            state_->cleanupRequired = true;
            state_->serviceConnected = false;
            ++state_->protectionGeneration;
        }
    }
    HealthSnapshot health() override
    {
        if (!state_->serviceHealthUnavailable) return HealthSnapshot::online();
        HealthSnapshot unknown;
        unknown.telemetryAvailable = false;
        unknown.errorCode = state_->serviceHealthUnavailableExpired
            ? "service_unavailable_timeout" : "service_unavailable";
        unknown.serviceBusy = state_->serviceHealthBusy;
        return unknown;
    }
    bool adoptServiceOwnedCleanup(bool retainPrimary, bool protectedState) override
    { if (!retainPrimary) { active_ = false; candidate_.clear(); } protected_ = protectedState; return true; }
    bool adoptExplicitOwnerRelease(const devour::agent::ProtectionSnapshot& snapshot) override
    {
        using namespace devour::agent;
        if (!snapshot.available || !validProtectionSnapshot(snapshot) ||
            snapshot.error != protection::ProtectionError::None ||
            snapshot.phase != protection::ProtectionPhase::IdleOpen ||
            snapshot.observed != ProtectionObservation::Open || snapshot.lanRestoreRequired) return false;
        ++state_->releaseReceiptAdoptions;
        return adoptServiceOwnedCleanup(false, false);
    }
    void cancelPendingConnect() noexcept override {}
    bool adoptServiceSession(const devour::agent::LocalAgentSessionResult& result,
        const std::vector<Candidate>& candidates) override
    {
        if (!result.selection || !std::ranges::any_of(candidates,
                [&](const Candidate& candidate) { return candidate.id == result.selection->candidateId; })) return false;
        ++state_->adoptions; candidate_ = result.selection->candidateId; active_ = true; protected_ = true;
        return true;
    }
private:
    std::shared_ptr<StartupDiscoveryState> state_;
    std::string candidate_;
    bool active_{false};
    bool protected_{false};
};

class StartupLease final : public devour::failover::IFailoverControllerLease {
public:
    devour::failover::FailoverControllerLeaseStatus tryAcquire() noexcept override { return status(); }
    devour::failover::FailoverControllerLeaseStatus status() const noexcept override
    { return devour::failover::FailoverControllerLeaseStatus::Acquired; }
};
class StartupNetworkScope final : public devour::failover::INetworkScopeProvider {
public:
    devour::failover::NetworkScopeResult currentScope() override
    { return {.status = devour::failover::NetworkScopeStatus::Available, .scopeId = std::string(64U, 'a')}; }
};
struct StartupNetworkEvents {
    std::function<void()> callback;
    devour::failover::NetworkChangeEvents pending;
    unsigned consumedEvents{0U};
    void resume()
    {
        pending.resumed = true;
        if (callback) callback();
    }
};

class StartupNetworkMonitor final : public devour::failover::INetworkChangeMonitor {
public:
    explicit StartupNetworkMonitor(std::shared_ptr<StartupNetworkEvents> events = {}) : events_(std::move(events)) {}
    void setEventCallback(std::function<void()> callback) override
    { if (events_) events_->callback = std::move(callback); }
    bool healthy() const noexcept override { return true; }
    devour::failover::NetworkChangeEvents consumeEvents() noexcept override
    {
        if (!events_) return {};
        const auto result = events_->pending;
        events_->pending = {};
        if (result.any()) ++events_->consumedEvents;
        return result;
    }
private:
    std::shared_ptr<StartupNetworkEvents> events_;
};
class StartupFailoverState final : public devour::failover::IFailoverStateStore {
public:
    devour::failover::FailoverStateLoadResult load(const devour::failover::FailoverStateContext&) override
    { return {.status = devour::failover::FailoverStateLoadStatus::NotFound}; }
    devour::failover::FailoverStateSaveResult save(const devour::failover::FailoverStateContext&,
        std::uint64_t expectedRevision, const devour::failover::PersistedFailoverState&) override
    { return {.status = devour::failover::FailoverStateSaveStatus::Saved, .revision = expectedRevision + 1U}; }
};
class StartupSessionTime final : public devour::failover::IFailoverSessionTimeSource {
public:
    std::optional<devour::failover::FailoverSessionTimePoint> sample() const noexcept override
    { return devour::failover::FailoverSessionTimePoint{std::string(64U, 'a'), 1000000U}; }
};

void verifyStartupDiscoveryPrecedesAnyNewConnect()
{
    // Scenario 3: a running session whose ProtectionStatus read is lost.
    for (unsigned scenario = 0U; scenario < 4U; ++scenario) {
        auto state = std::make_shared<StartupDiscoveryState>();
        state->released = true; state->holdStatus = true;
        state->serviceConnected = scenario == 0U || scenario == 3U; state->failDiscovery = scenario == 2U;
        state->protectionPrefix = scenario != 3U;
#ifdef _WIN32
        const bool prefixLost = scenario == 3U;
#else
        const bool prefixLost = false;
#endif
        ApplicationController controller(testCandidates(), testPolicy(), [state] {
            return std::make_unique<StartupDiscoveryRuntime>(state);
        }, [state](const devour::agent::LocalAgentVpnProfileBinding&) {
            return std::make_unique<StartupManagedAgent>(state);
        }, [] {
            auto runtime = std::make_unique<devour::app::FailoverPersistenceRuntime>();
            runtime->controllerLease = std::make_unique<StartupLease>();
            runtime->networkScopeProvider = std::make_unique<StartupNetworkScope>();
            runtime->networkChangeMonitor = std::make_unique<StartupNetworkMonitor>();
            runtime->stateStore = std::make_unique<StartupFailoverState>();
            runtime->sessionTimeSource = std::make_unique<StartupSessionTime>();
            return runtime;
        });
        controller.setSessionControlClientFactory([state] { return std::make_unique<StartupDiscoveryClient>(state); });
        bool readyObserved = false;
        bool gateHeldAtReady = false;
        bool manualStartBlocked = false;
        QObject::connect(&controller, &ApplicationController::clientLifecycleChanged, &controller, [&] {
            if (!controller.clientProfileReady() || readyObserved) return;
            readyObserved = true; gateHeldAtReady = !controller.canStart();
            controller.start(); manualStartBlocked = state->newConnections.load() == 0;
        });
        QEventLoop loop;
        bool completed = false;
        QTimer poll;
        poll.setInterval(5);
        QObject::connect(&poll, &QTimer::timeout, &loop, [&] {
            if (state->statusCalls.load() > 0) {
                { const std::lock_guard lock(state->mutex); state->statusReleased = true; }
                state->changed.notify_all();
                if (prefixLost ? controller.stopRetryAvailable() :
                    ((state->serviceConnected && controller.online()) ||
                        (!state->serviceConnected && controller.canStart()))) { completed = true; loop.quit(); }
            }
        });
        QTimer timeout;
        timeout.setSingleShot(true);
        QObject::connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
        controller.startClientLifecycle(); poll.start(); timeout.start(3000); loop.exec();
        { const std::lock_guard lock(state->mutex); state->statusReleased = true; }
        state->changed.notify_all();
        if (!completed || !readyObserved || !gateHeldAtReady || !manualStartBlocked || state->newConnections.load() != 0)
            qFatal("Ready must precede discovery while all new Connect commands remain gated "
                "(scenario=%u completed=%d ready=%d gate=%d manual=%d connects=%d online=%d canStart=%d "
                "adoptions=%d status=%d stopRetry=%d discoveryPending=%d state=%s)",
                scenario, completed, readyObserved, gateHeldAtReady, manualStartBlocked,
                state->newConnections.load(), controller.online(), controller.canStart(),
                state->adoptions.load(), state->statusCalls.load(), controller.stopRetryAvailable(),
                controller.serviceSessionDiscoveryPending(), qPrintable(controller.connectionState()));
        if (prefixLost) {
            // Never adopted without an authority, never a new Connect, and the
            // main action stays an available Stop for the running session.
            if (state->adoptions.load() != 0 || controller.online() || controller.canStart() ||
                !controller.stopRetryAvailable() || !controller.canDisconnect() ||
                state->controlConnects.load() != 0 || state->disconnects.load() != 0)
                qFatal("lost protection prefix adopted a session, admitted Connect or hid Stop");
            controller.stop();
            if (state->serviceConnected || controller.online() || controller.canDisconnect() ||
                controller.connectionRequestedForTesting() || !controller.serviceDisconnectError().isEmpty() ||
                state->typedProtectionReleases.load() != 1 || state->releaseReceiptAdoptions.load() != 1 ||
                state->controlDisconnects.load() != 0 || state->newConnections.load() != 0 || state->adoptions.load() != 0)
                qFatal("independent Stop must release an unadopted session even when its discovery prefix is unavailable");
        } else if (state->serviceConnected) {
            if (state->adoptions.load() != 1 || !controller.online() || state->disconnects.load() != 0 ||
                state->protectionReleases.load() != 0 || state->controlConnects.load() != 0 ||
                state->controlDisconnects.load() != 0 || state->controlProtectionReleases.load() != 0)
                qFatal("existing service connection was not adopted without Connect, Disconnect or protection release");
        } else {
            controller.start();
            if (state->newConnections.load() != 1 || !controller.online())
                qFatal("completed disconnected/unavailable discovery did not release new Connect");
        }
    }
    qInfo("STARTUP_ADOPTION connected_disconnected_unavailable_lostprefix=passed connects_before_discovery=0");
}

void verifyAutomaticDisconnectRecoveryKeepsPolling()
{
    auto state = std::make_shared<StartupDiscoveryState>();
    state->released = true;
    state->serviceConnected = true;
    state->failAutomaticDisconnect = true;
    state->allowAutomaticCleanup = false;
#if defined(__linux__) && !defined(__ANDROID__)
    state->protectionPrefix = false;
#endif
    ApplicationController controller(testCandidates(), testPolicy(), [state] {
        return std::make_unique<StartupDiscoveryRuntime>(state);
    }, [state](const devour::agent::LocalAgentVpnProfileBinding&) {
        return std::make_unique<StartupManagedAgent>(state);
    }, [] {
        auto runtime = std::make_unique<devour::app::FailoverPersistenceRuntime>();
        runtime->controllerLease = std::make_unique<StartupLease>();
        runtime->networkScopeProvider = std::make_unique<StartupNetworkScope>();
        runtime->networkChangeMonitor = std::make_unique<StartupNetworkMonitor>();
        runtime->stateStore = std::make_unique<StartupFailoverState>();
        runtime->sessionTimeSource = std::make_unique<StartupSessionTime>();
        return runtime;
    });
    controller.setSessionControlClientFactory([state] { return std::make_unique<StartupDiscoveryClient>(state); });
    const auto waitFor = [](const auto& complete) {
        QEventLoop loop;
        QTimer poll;
        poll.setInterval(20);
        QObject::connect(&poll, &QTimer::timeout, &loop, [&] { if (complete()) loop.quit(); });
        QTimer::singleShot(6000, &loop, &QEventLoop::quit);
        if (!complete()) { poll.start(); loop.exec(); }
        return complete();
    };
    controller.startClientLifecycle();
    if (!waitFor([&] { return controller.online(); })) qFatal("automatic recovery fixture did not adopt the active session");
    controller.submitHealthSampleForTesting(HealthSnapshot::hardFailureSample());
    if (state->disconnects != 1 || controller.automaticReconnectSeconds() != 3 ||
        !controller.connectionRequestedForTesting()) qFatal("cold stop failed to arm protected recovery");
    controller.refreshProtectionStatus();
#if defined(__linux__) && !defined(__ANDROID__)
    if (controller.protectionController()->property("available").toBool() ||
        controller.localPollingScheduleForTesting().value(QStringLiteral("health")).toInt() <= 0 ||
        controller.automaticReconnectSeconds() < 0)
        qFatal("Linux automatic cleanup debt stopped the established request's bounded retry");
#else
    if (!waitFor([&] { return controller.protectionController()->property("phase").toString() == QStringLiteral("recovery_protected"); }) ||
        controller.localPollingScheduleForTesting().value(QStringLiteral("health")).toInt() <= 0 ||
        controller.automaticReconnectSeconds() < 0)
        qFatal("RecoveryProtected stopped the established request's bounded retry");
#endif
    {
        const std::lock_guard lock(state->mutex);
        state->allowAutomaticCleanup = true;
    }
    if (!waitFor([&] { return controller.online(); }) || state->newConnections != 1 ||
        state->controlProtectionReleases != 0 || state->protectionReleases != 0 ||
        controller.automaticReconnectSeconds() != -1)
        qFatal("Qt timer failed to recover the automatic disconnect without a release");
    controller.shutdownForTesting();
}

void verifyAgentCrashRecoveryAdoptsReadOnlyAndExplicitStopWins()
{
    // Keep all original legacy cases and additionally exercise the real
    // Windows independent typed owner-release lane.
    // Linux desktop adds row 6: the restarted agent has no session journal and
    // reports a clean Disconnected, which must end recovery with Start offered.
#if defined(__linux__) && !defined(__ANDROID__)
    constexpr unsigned rows = 7U;
#else
    constexpr unsigned rows = 6U;
#endif
    for (unsigned row = 0U; row < rows; ++row) {
        const unsigned scenario = row < 6U ? row % 3U : 3U;
        auto state = std::make_shared<StartupDiscoveryState>();
        state->legacyOwnerRelease = row < 3U || row >= 6U;
        // Like the real Linux agent: no ProtectionStatus at all.
        if (row >= 6U) state->protectionPrefix = false;
        state->released = true;
        state->serviceConnected = true;
        ApplicationController controller(testCandidates(), testPolicy(), [state] {
            return std::make_unique<StartupDiscoveryRuntime>(state);
        }, [state](const devour::agent::LocalAgentVpnProfileBinding&) {
            return std::make_unique<StartupManagedAgent>(state);
        }, [] {
            auto runtime = std::make_unique<devour::app::FailoverPersistenceRuntime>();
            runtime->controllerLease = std::make_unique<StartupLease>();
            runtime->networkScopeProvider = std::make_unique<StartupNetworkScope>();
            runtime->networkChangeMonitor = std::make_unique<StartupNetworkMonitor>();
            runtime->stateStore = std::make_unique<StartupFailoverState>();
            runtime->sessionTimeSource = std::make_unique<StartupSessionTime>();
            return runtime;
        });
        controller.setSessionControlClientFactory([state] { return std::make_unique<StartupDiscoveryClient>(state); });
        const auto waitFor = [&](const std::function<bool()>& complete, const int limit = 3000) {
            if (complete()) return true;
            QEventLoop loop;
            QTimer poll;
            poll.setInterval(5);
            QObject::connect(&poll, &QTimer::timeout, &loop, [&] { if (complete()) loop.quit(); });
            QTimer timeout;
            timeout.setSingleShot(true);
            QObject::connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
            poll.start(); timeout.start(limit); loop.exec();
            return complete();
        };
        controller.startClientLifecycle();
        if (!waitFor([&] { return controller.online(); })) qFatal("crash recovery fixture did not adopt startup session");
        state->failDiscovery = true;
        state->serviceHealthUnavailable = true;
        // A running service that answers late is neither an outage nor a
        // reason to ask it more questions.
        state->serviceHealthBusy = true;
        for (unsigned poll = 0U; poll < 4U; ++poll) {
            controller.pollHealthForTesting();
            (void)waitFor([] { return false; }, 50);
        }
        if (!controller.online() || controller.busy() || controller.serviceConnectionRecoveryPending() ||
            !controller.homeActionError().isEmpty() || state->unavailableCapabilityCalls.load() != 0 ||
            state->disconnects.load() != 0)
            qFatal("a slow service was presented as a lost connection or got discovery on top (state=%s discovery=%d)",
                qPrintable(controller.connectionState()), state->unavailableCapabilityCalls.load());
        state->serviceHealthBusy = false;
        controller.pollHealthForTesting();
        if (!waitFor([&] { return controller.connectionState() == QStringLiteral("Connecting"); }) ||
            state->unavailableCapabilityCalls.load() == 0 || !controller.busy() || controller.online() ||
            !controller.canDisconnect() || !controller.serviceConnectionRecoveryPending() || state->disconnects.load() != 0)
            qFatal("agent outage was not displayed as read-only recovery (scenario=%u state=%s disconnects=%d online=%d busy=%d)",
                scenario, qPrintable(controller.connectionState()), state->disconnects.load(), controller.online(), controller.busy());
        state->serviceHealthUnavailableExpired = true;
        controller.pollHealthForTesting();
        if (controller.busy() || controller.online() || controller.homeActionError().isEmpty() ||
            state->disconnects.load() != 0 || state->protectionReleases.load() != 0 ||
            state->controlConnects.load() != 0 || state->controlDisconnects.load() != 0 ||
            state->controlProtectionReleases.load() != 0)
            qFatal("expired agent outage kept a spinner or synthesized Stop/release/Connect");
        const auto adoptedBeforeRestart = state->adoptions.load();
        if (scenario == 1U) {
            controller.stop();
            if (state->controlDisconnects.load() != 0 || state->controlProtectionReleases.load() != 0 ||
                state->typedProtectionReleases.load() != 0 || state->releaseReceiptAdoptions.load() != 0)
                qFatal("an absent agent cannot authenticate a legacy Stop fallback or a successful typed Release");
        }
        state->failDiscovery = false;
        state->serviceHealthUnavailableExpired = false;
        state->serviceRestoreFailed = scenario == 2U;
        if (state->serviceRestoreFailed || scenario == 3U) state->serviceConnected = false;
        controller.setWindowVisible(false);
        controller.setWindowVisible(true);
        if (scenario == 1U) {
            if (!waitFor([&] { return !controller.stopping() && !state->serviceConnected; }) ||
                controller.online() || state->adoptions.load() != adoptedBeforeRestart ||
                state->controlProtectionReleases.load() != 1 ||
                state->releaseReceiptAdoptions.load() != (state->legacyOwnerRelease ? 0 : 1) ||
                state->newConnections.load() != 0 || state->controlConnects.load() != 0 ||
                state->disconnects.load() != 0 || state->protectionReleases.load() != 0 ||
                controller.busy() || controller.canDisconnect() || controller.connectionRequestedForTesting() ||
                controller.connectionState() != QStringLiteral("Disconnected") ||
                !controller.homeActionError().isEmpty() || !controller.serviceDisconnectError().isEmpty() ||
                (state->legacyOwnerRelease ? state->controlDisconnects.load() != 1 || state->typedProtectionReleases.load() != 0
                    : state->controlDisconnects.load() != 0 || state->typedProtectionReleases.load() != 1))
                qFatal("explicit Stop during agent outage was replaced by restored Connected intent "
                    "(legacy=%d state=%s stopping=%d connected=%d adoptions=%d before=%d disconnects=%d releases=%d typed=%d)",
                    state->legacyOwnerRelease, qPrintable(controller.connectionState()), controller.stopping(),
                    state->serviceConnected.load(), state->adoptions.load(), adoptedBeforeRestart,
                    state->controlDisconnects.load(), state->controlProtectionReleases.load(), state->typedProtectionReleases.load());
            controller.setMobileApplicationActive(false);
            controller.setMobileApplicationActive(true);
            controller.pollHealthForTesting();
            if (controller.online() || controller.busy() || controller.connectionRequestedForTesting() ||
                state->serviceConnected || state->adoptions.load() != adoptedBeforeRestart ||
                state->newConnections.load() != 0 || state->controlConnects.load() != 0 ||
                state->controlProtectionReleases.load() != 1 ||
                state->controlDisconnects.load() != (state->legacyOwnerRelease ? 1 : 0) ||
                state->typedProtectionReleases.load() != (state->legacyOwnerRelease ? 0 : 1) ||
                state->releaseReceiptAdoptions.load() != (state->legacyOwnerRelease ? 0 : 1))
                qFatal("a read-only wake after confirmed Stop resurrected intent or repeated a mutation");
        } else if (scenario == 3U) {
            // The predecessor's leak guard is released exactly like an explicit
            // Stop: one legacy Disconnect and one Release, never a new Connect.
            if (!waitFor([&] { return controller.canStart(); }) || controller.busy() || controller.online() ||
                controller.stopping() || controller.stopRetryAvailable() || controller.connectionRequestedForTesting() ||
                controller.homeActionError().isEmpty() || state->adoptions.load() != adoptedBeforeRestart ||
                state->newConnections.load() != 0 || state->controlConnects.load() != 0 ||
                state->disconnects.load() != 0 || state->protectionReleases.load() != 0 ||
                state->controlDisconnects.load() != 1 || state->controlProtectionReleases.load() != 1 ||
                state->typedProtectionReleases.load() != 0)
                qFatal("a clean Linux agent restart was not settled by one owner Stop "
                    "(disconnects=%d releases=%d connects=%d start=%d)",
                    state->controlDisconnects.load(), state->controlProtectionReleases.load(),
                    state->controlConnects.load(), controller.canStart());
        } else if (scenario == 2U) {
#ifdef _WIN32
            state->serviceHealthUnavailable = false;
            if (!waitFor([&] { return controller.connectionRequestedForTesting() && !controller.busy() &&
                !controller.serviceConnectionRecoveryPending() && !controller.homeActionError().isEmpty(); }))
                qFatal("failed service restore did not retain its request and report the failure");
            state->serviceRestoreFailed = false;
            if (!waitFor([&] { return controller.online(); }) || state->newConnections != 1 ||
                state->adoptions.load() != adoptedBeforeRestart || state->controlDisconnects != 0 ||
                state->controlProtectionReleases != 0 || state->protectionReleases != 0)
                qFatal("failed startup restore did not automatically reconnect under the original request");
#else
            if (!waitFor([&] { return controller.canStart(); }) || controller.busy() || controller.online() ||
                controller.stopRetryAvailable() || controller.connectionRequestedForTesting() ||
                controller.homeActionError().isEmpty() || state->adoptions.load() != adoptedBeforeRestart ||
                state->newConnections.load() != 0 || state->controlConnects.load() != 0 ||
                state->disconnects.load() != 0 || state->controlDisconnects.load() != 0 ||
                state->protectionReleases.load() != 0 || state->controlProtectionReleases.load() != 0)
                qFatal("failed service restore synthesized Stop or a new Connect instead of a terminal visible result");
#endif
        } else {
            if (!waitFor([&] { return state->adoptions.load() == adoptedBeforeRestart + 1; }) ||
                controller.connectionState() != QStringLiteral("Connecting"))
                qFatal("restored native session was not displayed Connecting before fresh readiness");
            state->serviceHealthUnavailable = false;
            controller.pollHealthForTesting();
            if (!waitFor([&] { return controller.online(); }) ||
            state->adoptions.load() != adoptedBeforeRestart + 1 || state->newConnections.load() != 0 ||
            state->disconnects.load() != 0 || state->protectionReleases.load() != 0 ||
            state->controlConnects.load() != 0 || state->controlDisconnects.load() != 0 ||
                state->controlProtectionReleases.load() != 0)
                qFatal("restored service session was not reattached with fresh readiness and no native mutation");
        }
    }
    qInfo("AGENT_CRASH_GUI scenarios=%u passed=%u legacy_and_typed_stop=1 outage_native_mutations=0 restored_connecting=1 restored_reattach=1 explicit_stop_wins=1 restore_failure_checked=1 clean_disconnect_terminal=%u",
        rows, rows, rows > 6U ? 1U : 0U);
}

#ifdef _WIN32
void verifyDesktopIntentAcrossGuiRestarts(const QString& settingsPath)
{
    auto state = std::make_shared<StartupDiscoveryState>();
    state->released = true;
    state->serviceConnected = true;
    const auto make = [&] {
        auto controller = std::make_unique<ApplicationController>(testCandidates(), testPolicy(), [state] {
            return std::make_unique<StartupDiscoveryRuntime>(state);
        }, [state](const devour::agent::LocalAgentVpnProfileBinding&) {
            return std::make_unique<StartupManagedAgent>(state);
        }, [] {
            auto runtime = std::make_unique<devour::app::FailoverPersistenceRuntime>();
            runtime->controllerLease = std::make_unique<StartupLease>();
            runtime->networkScopeProvider = std::make_unique<StartupNetworkScope>();
            runtime->networkChangeMonitor = std::make_unique<StartupNetworkMonitor>();
            runtime->stateStore = std::make_unique<StartupFailoverState>();
            runtime->sessionTimeSource = std::make_unique<StartupSessionTime>();
            return runtime;
        });
        controller->setSessionControlClientFactory([state] { return std::make_unique<StartupDiscoveryClient>(state); });
        controller->enableDesktopConnectionIntent(settingsPath);
        controller->startClientLifecycle();
        return controller;
    };
    {
        auto controller = make();
        if (!QTest::qWaitFor([&] { return controller->online(); }, 3000))
            qFatal("offline restart fixture did not adopt the live service session");
        state->failAutomaticDisconnect = true;
        controller->submitHealthSampleForTesting(HealthSnapshot::hardFailureSample());
        if (!controller->connectionRequestedForTesting() || controller->online() || state->disconnects != 1)
            qFatal("offline restart fixture did not enter recovery before the GUI restart");
    }
    state->failAutomaticDisconnect = false;
    state->cleanupRequired = false;
    {
        auto controller = make();
        if (!QTest::qWaitFor([&] { return controller->online(); }, 5500) ||
            state->newConnections != 1 || !controller->connectionRequestedForTesting())
            qFatal("restarted GUI failed to issue a native attempt from saved offline intent");
        controller->quitDevour();
        if (!QTest::qWaitFor([&] { return !controller->stopping(); }, 7500) ||
            controller->connectionRequestedForTesting() || state->typedProtectionReleases != 1)
            qFatal("explicit Quit did not stop the restored request");
    }
    {
        auto controller = make();
        if (!QTest::qWaitFor([&] { return controller->canStart(); }, 3000) ||
            state->newConnections != 1 || controller->connectionRequestedForTesting())
            qFatal("a later GUI instance restored an explicitly quit request");
    }
    {
        // The installer can restart the agent before the new GUI's first
        // discovery. Its own Start must take over the saved request once
        // discovery opens admission, even if that read could not restore it.
        QSettings settings(settingsPath, QSettings::IniFormat);
        QByteArray machine(16, '\0');
        machine[0] = 1;
        settings.setValue(QStringLiteral("runtime/desktopConnectionIntent"), QVariantMap{
            {QStringLiteral("profile"), QStringLiteral("11111111-1111-4111-8111-111111111111")},
            {QStringLiteral("device"), QStringLiteral("22222222-2222-4222-8222-222222222222")},
            {QStringLiteral("generation"), QVariant::fromValue<qulonglong>(state->protectionGeneration)},
            {QStringLiteral("machine"), machine},
            {QStringLiteral("poolKey"), QString{}},
        });
        settings.sync();
        state->failDiscovery = true;
        std::optional<int> firstOnlineCountdown;
        auto controller = make();
        if (!QTest::qWaitFor([&] { return controller->canStart(); }, 3000))
            qFatal("startup restore fixture did not admit Start after unavailable discovery");
        state->failDiscovery = false;
        QObject::connect(controller.get(), &ApplicationController::connectionChanged, controller.get(), [&] {
            if (controller->online() && !firstOnlineCountdown)
                firstOnlineCountdown = controller->automaticReconnectSeconds();
        });
        // App.qml's connect-on-start one-shot calls this same entry point.
        controller->start();
        if (!QTest::qWaitFor([&] { return controller->online(); }, 3000) ||
            state->newConnections != 2 || !controller->connectionRequestedForTesting())
            qFatal("startup restore fixture did not come online through a fresh Start");
        QTest::qWait(2200);
        if (firstOnlineCountdown != -1 || controller->automaticReconnectSeconds() != -1)
            qFatal("startup restore kept the reconnect timer armed after a fresh Start went online");
    }
}

void verifyPreOnlineRecoveryProtectedDoesNotStarveRetry()
{
    auto state = std::make_shared<StartupDiscoveryState>();
    state->released = true;
    state->failFirstPrepare = true;
    state->failAutomaticDisconnect = true;
    ApplicationController controller(testCandidates(), testPolicy(), [state] {
        return std::make_unique<StartupDiscoveryRuntime>(state);
    }, [state](const devour::agent::LocalAgentVpnProfileBinding&) {
        return std::make_unique<StartupManagedAgent>(state);
    }, [] {
        auto runtime = std::make_unique<devour::app::FailoverPersistenceRuntime>();
        runtime->controllerLease = std::make_unique<StartupLease>();
        runtime->networkScopeProvider = std::make_unique<StartupNetworkScope>();
        runtime->networkChangeMonitor = std::make_unique<StartupNetworkMonitor>();
        runtime->stateStore = std::make_unique<StartupFailoverState>();
        runtime->sessionTimeSource = std::make_unique<StartupSessionTime>();
        return runtime;
    });
    controller.setSessionControlClientFactory([state] { return std::make_unique<StartupDiscoveryClient>(state); });
    controller.startClientLifecycle();
    if (!QTest::qWaitFor([&] { return controller.canStart(); }, 3000))
        qFatal("pre-Online recovery fixture did not finish discovery");
    controller.start();
    controller.refreshProtectionStatus();
    if (!QTest::qWaitFor([&] {
            return controller.protectionController()->property("phase").toString() == QStringLiteral("recovery_protected");
        }, 2000) || !controller.connectionRequestedForTesting())
        qFatal("pre-Online RecoveryProtected lost the user's requested connection");
    if (!QTest::qWaitFor([&] { return controller.online(); }, 5500) ||
        state->prepareCalls < 2 || state->newConnections != 1 || state->typedProtectionReleases != 0)
        qFatal("pre-Online RecoveryProtected suppressed the native retry");
}
#endif

void verifyDormantLocalPollingBudgetAndImmediateWake()
{
    auto state = std::make_shared<StartupDiscoveryState>();
    auto networkEvents = std::make_shared<StartupNetworkEvents>();
    state->released = true;
    ApplicationController controller(testCandidates(), testPolicy(), [state] {
        return std::make_unique<StartupDiscoveryRuntime>(state);
    }, [state](const devour::agent::LocalAgentVpnProfileBinding&) {
        return std::make_unique<StartupManagedAgent>(state);
    }, [networkEvents] {
        auto runtime = std::make_unique<devour::app::FailoverPersistenceRuntime>();
        runtime->controllerLease = std::make_unique<StartupLease>();
        runtime->networkScopeProvider = std::make_unique<StartupNetworkScope>();
        runtime->networkChangeMonitor = std::make_unique<StartupNetworkMonitor>(networkEvents);
        runtime->stateStore = std::make_unique<StartupFailoverState>();
        runtime->sessionTimeSource = std::make_unique<StartupSessionTime>();
        return runtime;
    });
    controller.setSessionControlClientFactory([state] { return std::make_unique<StartupDiscoveryClient>(state); });
    controller.setOpenVpnLanClientFactory([state] { return std::make_unique<StartupDiscoveryClient>(state); });
    QEventLoop loop;
    QTimer poll;
    poll.setInterval(5);
    QObject::connect(&poll, &QTimer::timeout, &loop, [&] { if (controller.canStart() && !controller.openVpnLanBusy()) loop.quit(); });
    QTimer timeout;
    timeout.setSingleShot(true);
    QObject::connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
    controller.startClientLifecycle();
    poll.start(); timeout.start(3000); loop.exec();
    if (!controller.canStart()) qFatal("dormant polling fixture did not finish startup discovery");

    int activeWakesPerMinute = 0;
    const auto activeSchedule = controller.localPollingScheduleForTesting();
    for (auto entry = activeSchedule.cbegin(); entry != activeSchedule.cend(); ++entry) {
        if (entry.key() == QStringLiteral("dormant")) continue;
        const int interval = entry.value().toInt();
        if (interval > 0) activeWakesPerMinute += 60000 / interval;
    }

    controller.setWindowVisible(false);
    for (const bool available : {true, false}) {
        {
            const std::lock_guard lock(state->mutex);
            state->holdLanStatus = true;
            state->lanStatusReleased = false;
            state->lanAvailable = available;
        }
        controller.refreshOpenVpnLanStatus();
        QTimer::singleShot(30, &controller, [state] {
            { const std::lock_guard lock(state->mutex); state->lanStatusReleased = true; }
            state->changed.notify_all();
        });
        QEventLoop completion;
        QTimer completionPoll;
        completionPoll.setInterval(5);
        QObject::connect(&completionPoll, &QTimer::timeout, &completion, [&] {
            if (!controller.openVpnLanBusy()) completion.quit();
        });
        QTimer::singleShot(1000, &completion, &QEventLoop::quit);
        completionPoll.start(); completion.exec();
        if (controller.openVpnLanBusy() ||
            controller.localPollingScheduleForTesting().value(QStringLiteral("lanStatus")).toInt() != 60000)
            qFatal("LAN IPC completion must retain the dormant interval for available and missing components");
    }

    const auto consumedBeforeHeldIpc = networkEvents->consumedEvents;
    bool eventConsumedDuringIpc = false;
    bool releaseHeldIpc = false;
    QTimer::singleShot(20, &controller, [networkEvents] { networkEvents->resume(); });
    QTimer::singleShot(60, &controller, [&] {
        eventConsumedDuringIpc = networkEvents->consumedEvents != consumedBeforeHeldIpc;
        { const std::lock_guard lock(state->mutex); releaseHeldIpc = true; }
        state->changed.notify_all();
    });
    devour::app::runAgentCall([&] {
        std::unique_lock lock(state->mutex);
        state->changed.wait_for(lock, 2s, [&] { return releaseHeldIpc; });
    });
    QEventLoop eventDrain;
    QTimer drainPoll;
    drainPoll.setInterval(5);
    QObject::connect(&drainPoll, &QTimer::timeout, &eventDrain, [&] {
        if (networkEvents->consumedEvents > consumedBeforeHeldIpc) eventDrain.quit();
    });
    QTimer::singleShot(500, &eventDrain, &QEventLoop::quit);
    drainPoll.start(); eventDrain.exec();
    if (eventConsumedDuringIpc || networkEvents->consumedEvents == consumedBeforeHeldIpc)
        qFatal("native network event during held IPC must drain after quiescence without waiting for the 60 s poll");
    const auto schedule = controller.localPollingScheduleForTesting();
    if (!schedule.value(QStringLiteral("dormant")).toBool() || schedule.value(QStringLiteral("health")).toInt() != 0)
        qFatal("hidden disconnected app must stop health polling");
    int wakesPerMinute = 0;
    int activeTimers = 0;
    for (auto entry = schedule.cbegin(); entry != schedule.cend(); ++entry) {
        if (entry.key() == QStringLiteral("dormant")) continue;
        const int interval = entry.value().toInt();
        if (interval == 0) continue;
        if (interval < 60000) qFatal("DORMANT must not leave any sub-minute local polling timer");
        ++activeTimers;
        // Simulate one minute using the controller's actual active QTimer
        // schedule; includes discovery, LAN, protection, network and UI work.
        for (int elapsed = interval; elapsed <= 60000; elapsed += interval) ++wakesPerMinute;
    }
    if (activeTimers != 5 || wakesPerMinute > 5)
        qFatal("DORMANT local polling exceeded five scheduled timer wakeups per minute");

    const auto discoveryBeforeShow = state->statusCalls.load();
    controller.setWindowVisible(true);
    if (controller.localPollingScheduleForTesting().value(QStringLiteral("dormant")).toBool() ||
        controller.localPollingScheduleForTesting().value(QStringLiteral("serviceDiscovery")).toInt() != 2500 ||
        state->statusCalls.load() <= discoveryBeforeShow)
        qFatal("showing the window must immediately reconcile the service and restore active polling");
    controller.setWindowVisible(false);
    controller.start(); // Same entry point used by tray Connect.
    const auto connecting = controller.localPollingScheduleForTesting();
    if (!controller.online() || connecting.value(QStringLiteral("dormant")).toBool() ||
        connecting.value(QStringLiteral("health")).toInt() != 1000 ||
        connecting.value(QStringLiteral("networkChanges")).toInt() != 250)
        qFatal("hidden Connect and a connected VPN must keep existing fast health/recovery polling");
#ifdef _WIN32
    if (connecting.value(QStringLiteral("serviceDiscovery")).toInt() != 10000 ||
        connecting.value(QStringLiteral("protectionStatus")).toInt() != 5000 ||
        connecting.value(QStringLiteral("lanStatus")).toInt() < 5000)
        qFatal("hidden connected desktop did not back off optional status and discovery");
    controller.setWindowVisible(true);
    const auto visible = controller.localPollingScheduleForTesting();
    if (visible.value(QStringLiteral("serviceDiscovery")).toInt() != 2500 ||
        visible.value(QStringLiteral("protectionStatus")).toInt() != 1000)
        qFatal("showing an online window did not restore its interactive status cadence");
    controller.setWindowVisible(false);
#endif
    qInfo("DORMANT_LOCAL_POLLING simulated_seconds=60 active_wakeups_per_minute=%d dormant_timers=%d dormant_wakeups_per_minute=%d minimum_interval_ms=60000 health_wakeups=0 show_connect_wake=passed",
        activeWakesPerMinute, activeTimers, wakesPerMinute);
    controller.setMobileApplicationActive(false);
    const auto mobileInactive = controller.localPollingScheduleForTesting();
    if (!controller.online() || !mobileInactive.value(QStringLiteral("dormant")).toBool())
        qFatal("Android background pause must retain the connected tunnel");
    for (auto entry = mobileInactive.cbegin(); entry != mobileInactive.cend(); ++entry) {
        if (entry.key() != QStringLiteral("dormant") && entry.value().toInt() != 0)
            qFatal("Android background pause retained a periodic UI polling timer");
    }
    controller.setMobileApplicationActive(true);
    if (!controller.online() ||
        controller.localPollingScheduleForTesting().value(QStringLiteral("health")).toInt() != 1000)
        qFatal("Android foreground must retain the tunnel and resume observation");
    controller.shutdownForTesting();

    // Retained cleanup/protection is not a connected VPN. Keep its controls
    // available without letting an old service selection defeat dormancy.
    auto cleanup = std::make_shared<StartupDiscoveryState>();
    cleanup->cleanupRequired = true;
    ApplicationController cleanupController;
    cleanupController.setSessionControlClientFactory([cleanup] { return std::make_unique<StartupDiscoveryClient>(cleanup); });
    cleanupController.setWindowVisible(false);
    cleanupController.setWindowVisible(true);
    cleanupController.setWindowVisible(false);
    if (cleanup->statusCalls.load() == 0 ||
        !cleanupController.localPollingScheduleForTesting().value(QStringLiteral("dormant")).toBool())
        qFatal("retained service cleanup without a connected VPN must remain dormant");
    cleanupController.shutdownForTesting();
}

void verifyStartInTrayReceivesInitialVisibility(QQmlEngine* engine)
{
    ApplicationController controller;
    if (!controller.windowVisible()) qFatal("visibility fixture must start with the active controller default");
    QQmlComponent component(engine);
    component.setData(R"qml(
        import QtQuick
        import Devour
        App {
            suppressAutoConnect: true
            preferences: QtObject {
                property bool startedAtSignIn: true
                property bool launchAtSignInAvailable: true
                property bool launchAtSignIn: true
                property bool connectOnStart: false
                property bool startInTray: true
                property string language: ""
                property string diagnosticsFolder: ""
                function reset() {}
            }
        }
    )qml", QUrl{});
    const std::unique_ptr<QObject> shell(component.createWithInitialProperties({
        {QStringLiteral("applicationController"), QVariant::fromValue(static_cast<QObject*>(&controller))}}));
    if (!shell) qFatal("start-in-tray App fixture failed: %s", qPrintable(component.errorString()));
    const auto* window = qobject_cast<QQuickWindow*>(shell.get());
    if (!window || window->visibility() != QWindow::Hidden || controller.windowVisible() ||
        !controller.localPollingScheduleForTesting().value(QStringLiteral("dormant")).toBool())
        qFatal("App initially hidden by start-in-tray preferences must immediately bind the controller into DORMANT");
    qInfo("DORMANT_INITIAL_QML start_in_tray=passed initial_visibility=Hidden controller_window_visible=0");
    controller.shutdownForTesting();
}

#if defined(__linux__) && !defined(__ANDROID__)
void verifyConnectOnStartWithLateLinuxAgent(QQmlEngine* engine)
{
    QQmlComponent component(engine);
    component.setData(R"qml(
        import QtQuick
        import Devour
        App {
            visible: false
            preferences: QtObject {
                property bool startedAtSignIn: true
                property bool launchAtSignInAvailable: true
                property bool launchAtSignIn: true
                property bool connectOnStart: true
                property bool startInTray: true
                property string language: ""
                property string diagnosticsFolder: ""
                function reset() {}
            }
        }
    )qml", QUrl{});

    enum class Scenario { Connect, ExistingSession, ExplicitStop };
    for (const auto scenario : {Scenario::Connect, Scenario::ExistingSession, Scenario::ExplicitStop}) {
        const bool stopFirst = scenario == Scenario::ExplicitStop;
        const bool existingSession = scenario == Scenario::ExistingSession;
        QTemporaryDir directory;
        if (!directory.isValid()) qFatal("Late Linux agent settings fixture could not be created");
        auto state = std::make_shared<StartupDiscoveryState>();
        state->released = true;
        state->failDiscovery = true;
        state->legacyOwnerRelease = true;
        ApplicationController controller(testCandidates(), testPolicy(), [state] {
            return std::make_unique<StartupDiscoveryRuntime>(state);
        }, [state](const devour::agent::LocalAgentVpnProfileBinding&) {
            return std::make_unique<StartupManagedAgent>(state);
        }, [] {
            auto runtime = std::make_unique<devour::app::FailoverPersistenceRuntime>();
            runtime->controllerLease = std::make_unique<StartupLease>();
            runtime->networkScopeProvider = std::make_unique<StartupNetworkScope>();
            runtime->networkChangeMonitor = std::make_unique<StartupNetworkMonitor>();
            runtime->stateStore = std::make_unique<StartupFailoverState>();
            runtime->sessionTimeSource = std::make_unique<StartupSessionTime>();
            return runtime;
        });
        controller.enableDesktopConnectionIntent(directory.filePath(QStringLiteral("desktop.ini")));
        controller.setSessionControlClientFactory([state] { return std::make_unique<StartupDiscoveryClient>(state); });
        controller.startClientLifecycle();
        if (!QTest::qWaitFor([&] { return controller.clientProfileReady() && controller.stopRetryAvailable(); }, 3000))
            qFatal("Late Linux agent fixture never exposed recovery");

        std::unique_ptr<QObject> shell(component.createWithInitialProperties({
            {QStringLiteral("applicationController"), QVariant::fromValue(static_cast<QObject*>(&controller))}}));
        if (!shell) qFatal("Late Linux agent App fixture failed: %s", qPrintable(component.errorString()));
        if (shell->property("autoConnectSettled").toBool() || state->newConnections != 0)
            qFatal("Connect on start was consumed while the Linux agent was unavailable");

        if (stopFirst) controller.stop();
        state->serviceConnected = existingSession;
        state->failDiscovery = false;
        // Bring the discovery timer out of dormant mode without starting a tunnel.
        controller.setWindowVisible(true);
        if (!QTest::qWaitFor([&] {
                return stopFirst ? controller.canStart() && !controller.canDisconnect() : controller.online();
            }, 7500))
            qFatal("Late Linux agent did not settle startup (scenario=%d)", static_cast<int>(scenario));
        QCoreApplication::processEvents();
        if (state->newConnections.load() != (scenario == Scenario::Connect ? 1 : 0) ||
            state->adoptions.load() != (existingSession ? 1 : 0))
            qFatal("Late Linux agent made the wrong startup decision (scenario=%d)", static_cast<int>(scenario));
        shell.reset();
        controller.shutdownForTesting();
    }
    qInfo("LATE_LINUX_AGENT scenarios=3 passed=3");
}
#endif

struct ExplicitStopState {
    devour::agent::LocalAgentSessionResult session{
        .error = devour::agent::LocalAgentError::Rejected,
        .sessionError = devour::agent::LocalAgentSessionError::CleanupFailure,
        .adapterErrorCode = "cleanup_required",
        .state = devour::agent::LocalAgentConnectionState::CleanupRequired};
    devour::agent::ProtectionSnapshot protection{
        .available = true,
        .mode = devour::agent::protection::ProtectionMode::Strict,
        .phase = devour::agent::protection::ProtectionPhase::RecoveryProtected,
        .generation = {.machineSessionId = {1U}, .value = 12U},
        .observed = devour::agent::ProtectionObservation::Protected,
        .error = devour::agent::protection::ProtectionError::RecoveryRequired};
    unsigned legacyStops{0U};
    unsigned legacyReleases{0U};
    unsigned typedReleases{0U};
    unsigned protectionReads{0U};
    devour::agent::ProtectionObservation releasedObservation{devour::agent::ProtectionObservation::Open};
};

class ExplicitStopClient final : public devour::agent::ILocalAgentClient {
public:
    explicit ExplicitStopClient(std::shared_ptr<ExplicitStopState> state) : state_(std::move(state)) {}
    devour::agent::LocalAgentCapabilities capabilities() override { return {.available = true}; }
    devour::agent::LocalAgentResult stageProfile(devour::agent::StageProfileRequest) override { return {}; }
    devour::agent::LocalAgentSessionResult sessionStatus() override { return state_->session; }
    devour::agent::LocalAgentSessionResult disconnectSession(std::string) override
    { ++state_->legacyStops; return state_->session; }
    devour::agent::LocalAgentSessionResult releaseProtection(std::string) override
    {
        ++state_->legacyReleases;
        return {.error = devour::agent::LocalAgentError::Rejected,
            .sessionError = devour::agent::LocalAgentSessionError::RecoveryRequired};
    }
    devour::agent::ProtectionSnapshot protectionStatus() override
    { ++state_->protectionReads; return state_->protection; }
    devour::agent::ProtectionSnapshot mutateProtection(devour::agent::ProtectionOperation operation,
        devour::agent::ProtectionMutation mutation, std::string) override
    {
        using namespace devour::agent;
        using namespace devour::agent::protection;
        if (operation != ProtectionOperation::Release || mutation.expected != state_->protection.generation)
            qFatal("explicit Stop must release with a freshly authenticated protection generation");
        ++state_->typedReleases;
        ++state_->protection.generation.value;
        state_->protection.phase = ProtectionPhase::IdleOpen;
        state_->protection.observed = state_->releasedObservation;
        state_->protection.error = ProtectionError::None;
        return state_->protection;
    }
private:
    std::shared_ptr<ExplicitStopState> state_;
};

void verifyExplicitStopReleasesProtectionAfterLegacyCleanupFailure()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    for (unsigned scenario = 0U; scenario < 4U; ++scenario) {
        const auto mode = scenario == 1U ? ProtectionMode::Normal :
            scenario == 2U ? ProtectionMode::Strict : ProtectionMode::NoBlocking;
        const auto observed = scenario == 3U ? ProtectionObservation::Unknown : ProtectionObservation::Open;
        auto state = std::make_shared<ExplicitStopState>();
        state->protection.mode = mode;
        state->releasedObservation = observed;
        ApplicationController controller;
        controller.setSessionControlClientFactory([state] { return std::make_unique<ExplicitStopClient>(state); });
        if (!controller.disconnectServiceAndConfirm() || !controller.serviceDisconnectError().isEmpty() ||
            controller.connectionState() != QStringLiteral("Disconnected") || controller.offlineProtected() ||
            state->typedReleases != 1U || state->legacyStops != 0U || state->legacyReleases != 0U ||
            state->protectionReads < 1U || state->protection.mode != mode ||
            state->protection.phase != ProtectionPhase::IdleOpen || state->protection.observed != observed)
            qFatal("explicit Stop must release every mode through typed control despite legacy CleanupFailure");
        if (!controller.disconnectServiceAndConfirm() || state->typedReleases != 2U || state->protection.mode != mode)
            qFatal("a later explicit Stop must remain idempotent without changing the selected blocking mode");
        controller.shutdownForTesting();
    }
    qInfo("EXPLICIT_STOP no_blocking_normal_strict=passed legacy_cleanup_failure_bypassed=1 mode_preserved=1 no_blocking_unknown=passed");
}

void verifyServiceDiscoveryWaitsForBootstrapCompletion()
{
    for (unsigned scenario = 0U; scenario < 3U; ++scenario) {
        auto state = std::make_shared<StartupDiscoveryState>();
        state->failBootstrap = scenario == 1U;
        ApplicationController controller(testCandidates(), testPolicy(), [state] {
            return std::make_unique<StartupDiscoveryRuntime>(state);
        }, devour::app::LocalAgentVpnAgentFactory{}, devour::app::FailoverPersistenceRuntimeFactory{});
        controller.setSessionControlClientFactory([state] { return std::make_unique<StartupDiscoveryClient>(state); });
        QEventLoop loop;
        bool prematureDiscovery = false;
        bool completed = false;
        bool releaseScheduled = false;
        bool releasedByTimer = false;
        QTimer release;
        release.setSingleShot(true);
        QObject::connect(&release, &QTimer::timeout, &loop, [&] {
            prematureDiscovery = state->capabilityCalls.load() != 0 || state->statusCalls.load() != 0;
            if (scenario == 2U) controller.beginNewAccessKey();
            { const std::lock_guard lock(state->mutex); state->released = true; }
            releasedByTimer = true;
            state->changed.notify_all();
        });
        QTimer poll;
        poll.setInterval(5);
        QObject::connect(&poll, &QTimer::timeout, &loop, [&] {
            // Cancellation must target a running bootstrap. Under worker
            // scheduling delays an eagerly armed release could cancel its
            // queued token before the runtime ever enters bootstrap().
            if (!releaseScheduled && state->bootstrapEntered.load()) {
                releaseScheduled = true;
                release.start(80);
            }
            if (releasedByTimer && state->bootstrapEntered.load() &&
                state->capabilityCalls.load() > 0 && state->statusCalls.load() > 0) {
                completed = true; loop.quit();
            }
        });
        QTimer timeout;
        timeout.setSingleShot(true);
        QObject::connect(&timeout, &QTimer::timeout, &loop, &QEventLoop::quit);
        controller.startClientLifecycle();
        poll.start(); timeout.start(3000);
        loop.exec();
        { const std::lock_guard lock(state->mutex); state->released = true; }
        state->changed.notify_all();
        if (prematureDiscovery || !completed)
            qFatal("service discovery must follow bootstrap completion, including failure or cancellation "
                "(scenario=%u entered=%d releaseScheduled=%d released=%d premature=%d completed=%d "
                "capabilities=%d status=%d)", scenario, state->bootstrapEntered.load(), releaseScheduled,
                releasedByTimer, prematureDiscovery, completed, state->capabilityCalls.load(), state->statusCalls.load());
    }
    qInfo("STARTUP_DISCOVERY success_failure_cancellation=passed calls_before_bootstrap_completion=0");
}

void verifyRouteValidationContextIgnoresCandidateOrder()
{
    // A protocol refusal stays explained while the validated route is the
    // same. The validator works on a set of candidates, so a refreshed plan
    // listing the same candidates in another order is the same route; any
    // changed candidate is another one (review-0437-qml v4).
    auto reordered = testCandidates();
    std::ranges::reverse(reordered);
    auto changed = testCandidates();
    changed.back().protocol = "xray_client";
    const ApplicationController original(testCandidates(), testPolicy());
    const ApplicationController reversed(std::move(reordered), testPolicy());
    const ApplicationController other(std::move(changed), testPolicy());
    const QString route = original.routeValidationContext();
    if (route.isEmpty() || reversed.routeValidationContext() != route) {
        qFatal("reordered candidates changed the validated route: '%s' vs '%s'",
            qPrintable(route), qPrintable(reversed.routeValidationContext()));
    }
    if (other.routeValidationContext() == route) qFatal("a changed candidate kept the validated route");
    qInfo("ROUTE_VALIDATION_CONTEXT order_independent=passed change_detected=passed");
}

void verifyProtectedPublicationPrecedesDeferredStandby()
{
    for (unsigned scenario = 0U; scenario < 6U; ++scenario) {
        QuickTestMultiTunnelAgent agent;
        ApplicationController controller(testCandidates(), testPolicy());
        controller.setPrototypeMultiTunnelAgentForTesting(agent);
        bool primaryPublished = false;
        bool blockedStandbyObservedProtected = false;
        QObject::connect(&controller, &ApplicationController::connectionChanged,
            &controller, [&] {
                if (!controller.online() || !controller.trafficProtected()) return;
                primaryPublished = true;
                if (scenario == 2U) controller.stop();
            });
        if (scenario == 0U) {
            agent.failStandbyPrepare = true;
            agent.beforeStandbyPrepare = [&] {
                // Keep optional work blocked across an event-loop turn while
                // checking the GUI-facing state received before this call.
                QEventLoop blocked;
                QTimer::singleShot(0, &blocked, [&] {
                    blockedStandbyObservedProtected = primaryPublished &&
                        controller.online() && controller.trafficProtected();
                    blocked.quit();
                });
                blocked.exec();
            };
        } else if (scenario == 3U) {
            agent.beforeCapabilities = [&] { controller.stop(); };
        }
        controller.start();
        if (agent.capabilityCalls != 0U || agent.standbyPrepareCalls != 0U)
            qFatal("first-primary publication must not wait for capability discovery or standby preparation");
        if (!primaryPublished)
            qFatal("verified primary readiness must reach connectionChanged before optional work is queued");
        if (scenario == 1U) controller.stop();
        if (scenario == 4U) {
            controller.stop();
            controller.start();
        }
        if (scenario == 5U) {
            // Retire the core with its old task still queued. The new core's
            // generation may reuse ordinal 1, so its epoch must fence it too.
            controller.setPrototypeMultiTunnelAgentForTesting(agent);
            controller.start();
        }
        QCoreApplication::processEvents();
        if (scenario == 0U && (!blockedStandbyObservedProtected ||
                !controller.online() || !controller.trafficProtected() ||
                agent.capabilityCalls != 1U || agent.standbyPrepareCalls != 1U))
            qFatal("blocked or failed reserve must preserve the already-published healthy Protected path");
        if ((scenario == 1U || scenario == 2U) &&
            (agent.capabilityCalls != 0U || agent.standbyPrepareCalls != 0U || controller.online()))
            qFatal("Stop before queued standby must suppress discovery and preparation");
        if (scenario == 3U && (agent.capabilityCalls != 1U ||
                agent.standbyPrepareCalls != 0U || controller.online()))
            qFatal("Stop delivered during capability discovery must suppress stale reserve preparation");
        if ((scenario == 4U || scenario == 5U) &&
            (agent.capabilityCalls != 1U || agent.standbyPrepareCalls != 1U ||
                !controller.online() || !controller.trafficProtected()))
            qFatal("request or core generation replacement must discard old queued reserve work");
        controller.shutdownForTesting();
    }
    qInfo("PRIMARY_READY_BEFORE_STANDBY scenarios=6 passed=6 blocked_failure_preserves_active=1 stop_before_queue=1 stop_at_notification=1 stop_during_discovery=1 request_generation_fence=1 core_epoch_fence=1");
}

void verifyDeferredSplitPolicySurvivesReservePromotion()
{
    using namespace devour::agent;
    using namespace devour::agent::protection;
    QuickTestMultiTunnelAgent agent;
    ApplicationController controller(testCandidates(), testPolicy());
    controller.setPrototypeMultiTunnelAgentForTesting(agent);
    controller.setForeignVpnSourceForTesting([] { return QString{}; });
    controller.start();
    QCoreApplication::processEvents();
    if (!controller.online() || controller.activeCandidateId() != QStringLiteral("qml-primary") ||
        controller.standbyState() != QStringLiteral("Ready"))
        qFatal("deferred split fixture did not prepare a reserve for the original primary");

    controller.configureProtectionController();
    auto* protection = qobject_cast<devour::app::ProtectionController*>(controller.protectionController());
    ProtectionSnapshot snapshot{.available = true, .mode = ProtectionMode::Normal,
        .phase = ProtectionPhase::OnlineProtected, .capabilities = {.status = true, .mode = true},
        .observed = ProtectionObservation::Protected, .error = ProtectionError::None};
    snapshot.generation.machineSessionId.fill(1U);
    snapshot.generation.value = 1U;
    if (!protection || !protection->applyStatus(snapshot, 0U, 1U))
        qFatal("deferred split fixture could not publish the protection status");
    QString deferredNotice;
    const auto connection = QObject::connect(protection, &devour::app::ProtectionController::changed, &controller, [&] {
        if (!protection->busy() || !deferredNotice.isEmpty()) return;
        controller.splitTunnelPolicyUpdated();
        controller.applySplitTunnelPolicyUpdate();
        deferredNotice = controller.homeActionError();
    });
    if (!protection->requestProtectionMode(QStringLiteral("no_blocking")) || deferredNotice.isEmpty() ||
        controller.activeCandidateId() != QStringLiteral("qml-primary") ||
        controller.standbyState() != QStringLiteral("Ready"))
        qFatal("busy protection did not defer the split policy while preserving both paths");
    QObject::disconnect(connection);
    agent.setReserveHealth(HealthSnapshot::online());
    controller.submitHealthSampleForTesting(HealthSnapshot::hardFailureSample());
    controller.pollHealthForTesting();
    QCoreApplication::processEvents();
    if (!controller.online() || controller.activeCandidateId() != QStringLiteral("qml-backup") ||
        std::ranges::find(agent.events(), "promote:qml-primary->qml-backup") == agent.events().end())
        qFatal("deferred split fixture did not promote the already prepared reserve");
    if (controller.homeActionError() != deferredNotice)
        qFatal("reserve promotion cleared the unapplied split-policy notice");
    controller.shutdownForTesting();
}

void verifyDeferredPromotionKeepsTheCommittedPath()
{
    QuickTestMultiTunnelAgent agent;
    QuickPeerCounterClock clock;
    auto policy = testPolicy();
    policy.candidateCooldown = 30s;
    policy.minimumDwell = 30min + 1s;
    policy.preemptToPrimary = true;
    ApplicationController controller(testCandidates(), policy);
    controller.setPrototypeClockForTesting(&clock);
    controller.setPrototypeMultiTunnelAgentForTesting(agent);
    controller.start();
    // Fail the primary before the first standby task runs, forcing a cold
    // recovery. The old generation's queued standby task is now stale.
    controller.submitHealthSampleForTesting(HealthSnapshot::hardFailureSample());
    controller.pollHealthForTesting();
    QCoreApplication::processEvents();
    if (!controller.online() || controller.activeCandidateId() != QStringLiteral("qml-backup"))
        qFatal("preferred-return fixture did not recover through the backup");

    clock.current += 30min - 1s;
    controller.pollHealthForTesting();
    QCoreApplication::processEvents();
    if (controller.activeCandidateId() != QStringLiteral("qml-backup") ||
        std::ranges::find(agent.events(), "prepare-standby:qml-primary") != agent.events().end())
        qFatal("failed primary was prepared or promoted during cooldown");

    clock.current += 1s;
    controller.pollHealthForTesting();
    QCoreApplication::processEvents();
    if (controller.activeCandidateId() != QStringLiteral("qml-backup") ||
        controller.standbyState() != QStringLiteral("Ready"))
        qFatal("preferred return ignored dwell or failed to prepare its reserve");

    clock.current += 1s;
    controller.pollHealthForTesting();
    QCoreApplication::processEvents();
    if (controller.activeCandidateId() != QStringLiteral("qml-backup"))
        qFatal("native reserve readiness authorized elective promotion without proof");

    auto proof = HealthSnapshot::online();
    proof.probeFresh = true;
    proof.probeAgeMilliseconds = 0U;
    agent.setReserveHealth(std::move(proof));
    controller.pollHealthForTesting();
    QCoreApplication::processEvents();
    if (!controller.online() || controller.activeCandidateId() != QStringLiteral("qml-primary") ||
        !controller.connectionRequestedForTesting() || !agent.isKillSwitchEnabled() ||
        std::ranges::find(agent.events(), "promote:qml-backup->qml-primary") == agent.events().end() ||
        std::ranges::find(agent.events(), "kill-switch:off") != agent.events().end())
        qFatal("deferred promotion cancelled or released its own committed generation");
    controller.shutdownForTesting();
}

class QuickTestSetup final : public QObject {
    Q_OBJECT

public:
    QuickTestSetup() = default;

public slots:
    void applicationAvailable()
    {
        if (!settingsDirectory_) {
            const QString root = QDir(QString::fromUtf8(QUICK_TEST_SOURCE_DIR))
                .absoluteFilePath(QStringLiteral("../../out/qml-regression-settings"));
            if (!QDir().mkpath(root)) qFatal("Cannot create isolated QML settings directory");
            settingsDirectory_ = std::make_unique<QTemporaryDir>(root + QStringLiteral("/run-XXXXXX"));
            if (!settingsDirectory_->isValid()) qFatal("Cannot create isolated QML settings fixture");
            QCoreApplication::setOrganizationName(QStringLiteral("DevourQmlTests"));
            QCoreApplication::setApplicationName(QStringLiteral("RegressionFixtures"));
            QSettings::setDefaultFormat(QSettings::IniFormat);
            QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, settingsDirectory_->path());
            QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, settingsDirectory_->path());
        }
        if (!driver_) {
            verifyExplicitStopReleasesProtectionAfterLegacyCleanupFailure();
            verifyServiceDiscoveryWaitsForBootstrapCompletion();
            verifyStartupDiscoveryPrecedesAnyNewConnect();
            verifyAgentCrashRecoveryAdoptsReadOnlyAndExplicitStopWins();
#ifdef _WIN32
            verifyDesktopIntentAcrossGuiRestarts(settingsDirectory_->filePath(QStringLiteral("desktop-intent.ini")));
            verifyPreOnlineRecoveryProtectedDoesNotStarveRetry();
#endif
            verifyDormantLocalPollingBudgetAndImmediateWake();
            verifyProtectedPublicationPrecedesDeferredStandby();
            verifyDeferredSplitPolicySurvivesReservePromotion();
            verifyDeferredPromotionKeepsTheCommittedPath();
            verifyRouteValidationContextIgnoresCandidateOrder();
        }
#if defined(_WIN32)
        if (QGuiApplication::platformName() == QStringLiteral("offscreen")
            || !qEnvironmentVariableIsEmpty("DEVOUR_HOME_SCREENSHOT_DIR")) {
            // The offscreen QPA does not use the Windows native font
            // database. Every Windows QML fixture needs the actual UI faces:
            // missing-font boxes have different metrics and invalidate the
            // same geometry assertions that run against the desktop page.
            for (const auto* face : {"segoeui.ttf", "segoeuib.ttf", "seguisb.ttf"}) {
                const auto path = QDir(qEnvironmentVariable("WINDIR", QStringLiteral("C:/Windows")))
                    .filePath(QStringLiteral("Fonts/") + QString::fromLatin1(face));
                if (QFontDatabase::addApplicationFont(path) < 0) {
                    qFatal("Windows QML harness requires the installed Segoe UI font faces");
                }
            }
            QGuiApplication::setFont(QFont(QStringLiteral("Segoe UI"), 9));
        }
#endif
        // Ordinary assertions remain in English. Only the explicit render
        // harness opts into the exact production Russian translation file.
        if (!qEnvironmentVariableIsEmpty("DEVOUR_HOME_SCREENSHOT_DIR")) {
            QLocale::setDefault(QLocale(QLocale::Russian, QLocale::Russia));
            // Offscreen QPA has no native Windows fallback database. Use
            // installed script fonts for the explicit seven-language renders.
            const auto renderTranslation = qEnvironmentVariable("DEVOUR_HOME_TRANSLATION_FILE");
            const auto addScriptFont = [](const char* face, const QChar::Script script) {
                const auto path = QDir(qEnvironmentVariable("WINDIR", QStringLiteral("C:/Windows")))
                    .filePath(QStringLiteral("Fonts/") + QString::fromLatin1(face));
                const int font = QFontDatabase::addApplicationFont(path);
                if (font < 0) qFatal("Home render requires an installed Windows script font");
                for (const auto& family : QFontDatabase::applicationFontFamilies(font))
                    QFontDatabase::addApplicationFallbackFontFamily(script, family);
            };
            if (renderTranslation.endsWith(QStringLiteral("_hi.qm")))
                addScriptFont("Nirmala.ttc", QChar::Script_Devanagari);
            if (renderTranslation.endsWith(QStringLiteral("_zh.qm"))) {
                addScriptFont("msyh.ttc", QChar::Script_Han);
                addScriptFont("msyhbd.ttc", QChar::Script_Han);
            }
            // Match app/main.cpp::themedPalette(). The Basic controls use
            // this inherited palette for their native text, switches and
            // popup surfaces; QPA offscreen otherwise supplies a light one.
            const QColor background(0x08, 0x0D, 0x16);
            const QColor surface(0x11, 0x1A, 0x28);
            const QColor surfaceElevated(0x19, 0x26, 0x3A);
            const QColor surfaceInteractive(0x22, 0x32, 0x4A);
            const QColor primary(0x55, 0xF6, 0xB3);
            const QColor textPrimary(0xF3, 0xF7, 0xFC);
            const QColor textSecondary(0x9A, 0xAB, 0xC2);
            const QColor outline(0x2A, 0x3A, 0x52);
            QPalette palette;
            palette.setColor(QPalette::Window, background);
            palette.setColor(QPalette::WindowText, textPrimary);
            palette.setColor(QPalette::Base, surfaceElevated);
            palette.setColor(QPalette::AlternateBase, surface);
            palette.setColor(QPalette::Text, textPrimary);
            palette.setColor(QPalette::PlaceholderText, textSecondary);
            palette.setColor(QPalette::Button, surfaceElevated);
            palette.setColor(QPalette::ButtonText, textPrimary);
            palette.setColor(QPalette::Highlight, primary);
            palette.setColor(QPalette::HighlightedText, background);
            palette.setColor(QPalette::ToolTipBase, surface);
            palette.setColor(QPalette::ToolTipText, textPrimary);
            palette.setColor(QPalette::Mid, outline);
            palette.setColor(QPalette::Dark, surfaceInteractive);
            palette.setColor(QPalette::Disabled, QPalette::Text, textSecondary);
            palette.setColor(QPalette::Disabled, QPalette::ButtonText, textSecondary);
            palette.setColor(QPalette::Disabled, QPalette::WindowText, textSecondary);
            palette.setColor(QPalette::Disabled, QPalette::Button, surface);
            palette.setColor(QPalette::Disabled, QPalette::Base, surface);
            QGuiApplication::setPalette(palette);
            const auto translation = qEnvironmentVariable("DEVOUR_HOME_TRANSLATION_FILE");
            if (translation.isEmpty() || !translator_.load(translation) ||
                !QGuiApplication::installTranslator(&translator_)) {
                qFatal("Home render requires the production Russian translation file");
            }
        }
        if (!driver_) {
            driver_ =
                std::make_unique<ApplicationControllerTestDriver>();
        }
    }

    void qmlEngineAvailable(QQmlEngine* engine)
    {
        if (!driver_) {
            applicationAvailable();
        }
        engine->rootContext()->setContextProperty(
            QStringLiteral("testDriver"),
            driver_.get());
        verifyStartInTrayReceivesInitialVisibility(engine);
#if defined(__linux__) && !defined(__ANDROID__)
        verifyConnectOnStartWithLateLinuxAgent(engine);
#endif
    }

private:
    std::unique_ptr<QTemporaryDir> settingsDirectory_;
    QTranslator translator_;
    std::unique_ptr<ApplicationControllerTestDriver> driver_;
};

} // namespace

QUICK_TEST_MAIN_WITH_SETUP(devour_qml_tests, QuickTestSetup)

#include "ApplicationControllerQuickTest.moc"
