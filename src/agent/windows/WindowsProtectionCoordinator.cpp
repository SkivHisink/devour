#include "agent/windows/WindowsProtectionCoordinator.h"
#include "agent/windows/WindowsProtectionLifecycleGate.h"
#include "agent/windows/WindowsBootstrapProtectionRelease.h"
#include "agent/windows/WindowsNamedPipeBudget.h"
#include "agent/windows/WindowsPeriodicObservation.h"
#include "agent/windows/WindowsSplitPolicyDiagnostics.h"

#include "agent/LocalAgentWire.h"
#include "agent/ProtectionJournalCodec.h"
#include "agent/WindowsClientUserContract.h"
#include "profile/OpenSslCrypto.h"
#include "diagnostics/DiagnosticSpan.h"
#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstring>
#include <condition_variable>
#include <deque>
#include <limits>
#include <string_view>
#include <thread>
#include <utility>

namespace devour::agent {
namespace {
using namespace protection;

// One owned process worker avoids creating a thread per Stop or model trace.
// Its queue lock never covers storage, coordinator authority or native work.
// Jobs own their store/IO and completion state; no task captures a coordinator.
// The process intentionally retains this executor until OS thread teardown.
class NegativePublicationExecutor final {
public:
    using Task = std::packaged_task<WindowsProtectionStateStoreError()>;
    NegativePublicationExecutor() : worker_([this] {
        for (;;) {
            Task task;
            {
                std::unique_lock lock(mutex_);
                ready_.wait(lock, [this] { return !tasks_.empty(); });
                task = std::move(tasks_.front()); tasks_.pop_front();
            }
            task();
        }
    }) {}
    void post(Task task)
    {
        { std::lock_guard lock(mutex_); tasks_.push_back(std::move(task)); }
        ready_.notify_one();
    }
private:
    std::mutex mutex_;
    std::condition_variable ready_;
    std::deque<Task> tasks_;
    std::thread worker_;
};

[[nodiscard]] NegativePublicationExecutor& negativePublicationExecutor()
{
    // Native synchronous writes have no cancellation deadline. This one
    // process-wide worker intentionally survives C++ static destruction; OS
    // exit terminates it with only old or atomically replaced leaf bytes.
    static auto* executor = new NegativePublicationExecutor;
    return *executor;
}

struct UnknownPublicationDebtRelease final {
    std::shared_ptr<WindowsProtectionUnknownPublicationDebt> debt;
    const bool* posted{nullptr};
    ~UnknownPublicationDebtRelease() noexcept
    { if (debt && (!posted || !*posted)) debt->release(); }
};

struct RetryPublicationQueueRelease final {
    std::atomic<bool>* queued{nullptr};
    const bool* posted{nullptr};
    ~RetryPublicationQueueRelease() noexcept
    { if (queued && (!posted || !*posted)) queued->store(false, std::memory_order_release); }
};

constexpr std::chrono::seconds InitialStartupRestoreBackoff{3};
constexpr std::chrono::seconds MaximumStartupRestoreBackoff{29};

[[nodiscard]] bool sameGeneration(const Generation& left, const Generation& right) noexcept
{ return left.machineSessionId == right.machineSessionId && left.value == right.value; }

[[nodiscard]] bool connectAuthorityAllowed(const Generation& authority, const JournalRecord& record) noexcept
{
    const auto stopped = lastExplicitOwnerStopGeneration(record);
    return authority.value != 0U && authority.machineSessionId == record.generation.machineSessionId &&
        authority.value <= record.generation.value && (!stopped || authority.value >= stopped->value);
}

[[nodiscard]] ProtectionSnapshot minimalOwnerStopSnapshot(const JournalRecord& record, const ProtectionError error)
{
    ProtectionSnapshot result;
    result.error = error;
    result.lastOwnerStop = lastExplicitOwnerStopGeneration(record);
    if (result.lastOwnerStop) result.generation = *result.lastOwnerStop;
    return result;
}

[[nodiscard]] bool zeroPrincipal(const PrincipalIdentity& value) noexcept
{ return isZeroDigest(value.principalDigest) || isZeroDigest(value.logonDigest) || value.authorizationEpoch == 0U; }

[[nodiscard]] Digest32 digestText(const std::string_view text, const std::uint8_t domain) noexcept
{
    std::string bytes("Devour protection coordinator SHA256 v2:");
    bytes.push_back(static_cast<char>(domain)); bytes.append(text);
    return profile::sha256(bytes).value_or(Digest32{});
}

[[nodiscard]] std::string mutationBody(const LocalAgentWireRequest& request, const ProtectionCommandKind kind)
{
    auto body = nlohmann::json::array({static_cast<unsigned>(kind), nullptr, nullptr});
    if (request.protectionMutation) {
        const auto& value = *request.protectionMutation;
        body[1] = nlohmann::json::array({value.expected.machineSessionId, value.expected.value,
            static_cast<unsigned>(value.mode), value.pauseSeconds});
    }
    if (request.sessionSelection) {
        const auto& value = *request.sessionSelection;
        body[2] = nlohmann::json::array({value.profileId, value.deviceId, value.manifestVersion, value.candidateId});
    }
    if (request.command == LocalAgentCommand::ConnectSession || request.command == LocalAgentCommand::PrepareStandby) {
        const auto policy = request.splitTunnelPolicy.value_or(SplitTunnelPolicy{});
        auto prefixes = nlohmann::json::array();
        for (const auto& prefix : policy.prefixes) prefixes.push_back(nlohmann::json::array({prefix.address, prefix.length}));
        body.push_back(nlohmann::json::array({static_cast<unsigned>(policy.mode), std::move(prefixes)}));
        if (policy.mode == SplitTunnelMode::Include || !policy.domains.empty()) {
            auto ipv6 = nlohmann::json::array();
            for (const auto& prefix : policy.ipv6Prefixes)
                ipv6.push_back(nlohmann::json::array({prefix.address, prefix.length}));
            body.push_back(nlohmann::json::array({std::move(ipv6), policy.domains}));
        }
    }
    if (request.connectAuthority)
        body.push_back(nlohmann::json::array({"connect_authority_v1", request.connectAuthority->machineSessionId,
            request.connectAuthority->value}));
    return body.dump();
}

[[nodiscard]] ProtectionError storageToProtection(const WindowsProtectionStateStoreError error) noexcept
{
    switch (error) {
    case WindowsProtectionStateStoreError::None: return ProtectionError::None;
    case WindowsProtectionStateStoreError::NotFound: return ProtectionError::Unavailable;
    case WindowsProtectionStateStoreError::StampConflict: return ProtectionError::StaleGeneration;
    case WindowsProtectionStateStoreError::CodecInvalid: return ProtectionError::CodecInvalid;
    case WindowsProtectionStateStoreError::FloorOverflow: return ProtectionError::Overflow;
    case WindowsProtectionStateStoreError::RecoveryRequired:
    case WindowsProtectionStateStoreError::ReadbackMismatch:
    case WindowsProtectionStateStoreError::Unavailable:
        return ProtectionError::RecoveryRequired;
    }
    return ProtectionError::RecoveryRequired;
}

[[nodiscard]] LocalAgentError protectionToLocal(const ProtectionError error) noexcept
{
    switch (error) {
    case ProtectionError::None: return LocalAgentError::None;
    case ProtectionError::Unauthorized: return LocalAgentError::AuthenticationRequired;
    case ProtectionError::ProfileExpired: return LocalAgentError::ProfileExpired;
    case ProtectionError::ClockUntrusted: return LocalAgentError::ClockUntrusted;
    case ProtectionError::Unavailable:
    case ProtectionError::StrictPauseUnavailable:
        return LocalAgentError::CapabilityUnavailable;
    case ProtectionError::MachineBusy:
    case ProtectionError::StaleGeneration:
    case ProtectionError::IdempotencyConflict:
    case ProtectionError::InvalidDuration:
    case ProtectionError::CleanupRequired:
    case ProtectionError::DurableWriteRequired:
    case ProtectionError::NativeStageMismatch:
    case ProtectionError::RecoveryRequired:
    case ProtectionError::SafeModeActive:
    case ProtectionError::CodecInvalid:
    case ProtectionError::Overflow:
        return LocalAgentError::Rejected;
    }
    return LocalAgentError::Rejected;
}

[[nodiscard]] LocalAgentSessionError protectionToSession(const ProtectionError error) noexcept
{
    switch (error) {
    case ProtectionError::None: return LocalAgentSessionError::None;
    case ProtectionError::ProfileExpired: return LocalAgentSessionError::ProfileExpired;
    case ProtectionError::ClockUntrusted: return LocalAgentSessionError::ClockUntrusted;
    case ProtectionError::CleanupRequired: return LocalAgentSessionError::CleanupFailure;
    case ProtectionError::RecoveryRequired:
    case ProtectionError::SafeModeActive:
    case ProtectionError::NativeStageMismatch:
    case ProtectionError::DurableWriteRequired:
        return LocalAgentSessionError::RecoveryRequired;
    case ProtectionError::Unavailable: return LocalAgentSessionError::ProfileUnavailable;
    case ProtectionError::Unauthorized:
    case ProtectionError::MachineBusy:
    case ProtectionError::StaleGeneration:
    case ProtectionError::IdempotencyConflict:
    case ProtectionError::InvalidDuration:
    case ProtectionError::StrictPauseUnavailable:
    case ProtectionError::CodecInvalid:
    case ProtectionError::Overflow:
        return LocalAgentSessionError::SelectionMismatch;
    }
    return LocalAgentSessionError::RecoveryRequired;
}

[[nodiscard]] LocalAgentWireResponse legacySessionFailure(
    const LocalAgentWireRequest& request,
    const ProtectionError error)
{
    LocalAgentWireResponse response;
    response.requestId = request.context.requestId;
    // A session result owns its error. The wire rejects an outer transport
    // error combined with any payload, and CleanupRequired needs its selection.
    response.error = LocalAgentError::None;
    response.session = LocalAgentSessionResult{.error = protectionToLocal(error),
        .sessionError = protectionToSession(error),
        .state = request.sessionSelection ? LocalAgentConnectionState::CleanupRequired : LocalAgentConnectionState::Disconnected,
        .selection = request.sessionSelection};
    return response;
}
[[nodiscard]] std::string knownWfpConflictDetailCode(const std::function<std::string()>& query)
{
    if (!query) return {};
    try {
        const auto code = query();
        if (code == "foreign_vpn_full_tunnel" || code == "foreign_vpn_transport_unsupported" ||
            code == "foreign_vpn_transport_untrusted" || code == "foreign_vpn_inventory_unavailable" ||
            code == "direct_lan_choice_unavailable" || code == "direct_lan_snapshot_unavailable") return code;
    } catch (...) {}
    return {};
}
[[nodiscard]] ProtectionObservation toPublicObservation(const WindowsProtectionObservation& value) noexcept
{
    if (value.foreignGuard) return ProtectionObservation::Protected;
    if (value.nativeOwnedGuard || value.preexistingGuard || value.legacyV1Journal || value.selectiveGuard)
        return ProtectionObservation::Protected;
    if (value.state == WindowsProtectionObservedState::CleanOpen) return ProtectionObservation::Open;
    return ProtectionObservation::Unknown;
}

void projectOnlineProtection(ProtectionSnapshot& status, const WindowsProtectionObservation& observed) noexcept
{
    if (status.phase != ProtectionPhase::OnlineProtected) return;
    if (status.mode == ProtectionMode::NoBlocking && observed.selectiveGuard &&
        observed.state == WindowsProtectionObservedState::CleanOpen && !observed.foreignGuard &&
        !observed.nativeOwnedGuard && !observed.preexistingGuard) {
        // The active routing policy can own selective filters while the global
        // kill switch is open. Keep the native observation for release proof.
        status.observed = ProtectionObservation::Open;
    }
    const bool encodable = status.mode == ProtectionMode::NoBlocking
        ? status.observed == ProtectionObservation::Open || status.observed == ProtectionObservation::Absent
        : status.observed == ProtectionObservation::Protected;
    if (!encodable) {
        status.phase = ProtectionPhase::RecoveryProtected;
        if (status.error == ProtectionError::None) status.error = ProtectionError::RecoveryRequired;
    }
}

void projectOwnerStopCleanup(ProtectionSnapshot& status, const WindowsProtectionCoordinatorSnapshot& snapshot) noexcept
{
    if (!status.available || status.lastOwnerStop != status.generation || snapshot.ownerStopCleanup == OwnerStopCleanup::None) return;
    status.ownerStopCleanup = snapshot.ownerStopCleanup;
    // The generic unavailable-journal status is RecoveryRequired. For this
    // exact Stop, IdleOpen plus open readback identifies durability debt
    // without claiming that the authenticated release has been saved.
    const bool openStop = status.phase == ProtectionPhase::IdleOpen &&
        (status.observed == ProtectionObservation::Open || status.observed == ProtectionObservation::Absent);
    if (status.error == ProtectionError::None || (status.error == ProtectionError::RecoveryRequired && openStop))
        status.error = snapshot.storageError == WindowsProtectionStateStoreError::None
            ? ProtectionError::CleanupRequired : ProtectionError::DurableWriteRequired;
}

[[nodiscard]] bool nativeReleaseAllowedForMode(
    const ProtectionMode mode,
    const ProtectionReleaseReason reason) noexcept
{
    if (mode == ProtectionMode::Strict) return reason == ProtectionReleaseReason::ExplicitOwnerRelease;
    return reason == ProtectionReleaseReason::ExplicitOwnerRelease ||
        reason == ProtectionReleaseReason::NormalDisconnect ||
        reason == ProtectionReleaseReason::NormalPause ||
        reason == ProtectionReleaseReason::FailedConnectTerminal ||
        reason == ProtectionReleaseReason::ServiceStop ||
        reason == ProtectionReleaseReason::NormalExpiredPause ||
        reason == ProtectionReleaseReason::ProfileExpired;
}

[[nodiscard]] bool isNewStartupBoot(const ClockSample& startup, const ClockSample& now,
    const ClockSample& previous, const bool signedWindowProven = false) noexcept
{
    return startup.trusted && now.trusted && now.bootIdDigest == startup.bootIdDigest &&
        !isZeroDigest(now.bootIdDigest) && previous.trusted && now.bootIdDigest != previous.bootIdDigest &&
        (signedWindowProven || now.wallUnixSeconds >= previous.wallUnixSeconds);
}

[[nodiscard]] bool signedValidityRenewalPending(const JournalRecord& record)
{
    if (record.lastError != ProtectionError::ClockUntrusted || record.phase != ProtectionPhase::IdleOpen ||
        record.resumeSelection || windowsProtectionOwnerStopRequested(record)) return false;
    const auto key = digestText("unusable-service-selection:" + std::to_string(record.generation.value), 57U);
    return std::any_of(record.idempotencyReceipts.begin(), record.idempotencyReceipts.begin() + record.idempotencyReceiptCount,
        [&](const IdempotencyReceipt& receipt) {
            return receipt.completed && receipt.generation == record.generation &&
                receipt.command == ProtectionCommandKind::StartupObserved && receipt.result == record.lastError &&
                receipt.idempotency.keyDigest == key;
        });
}

[[nodiscard]] bool staleStartupHistory(const JournalRecord& record) noexcept
{
    if (record.phase != ProtectionPhase::IdleOpen || record.resumeSelection || record.legacyUnmanagedSession ||
        record.pendingTransition || record.pendingStage || record.pause ||
        windowsProtectionMaintenanceReleaseCompleted(record) || retainsReconnectProtection(record) ||
        (!protectionHasAutomaticRestoreAttempt(record) && !protectionHasOrderlyServiceStop(record)))
        return false;
    std::uint64_t history = 0U;
    std::uint64_t retired = 0U;
    for (std::size_t i = 0; i < record.idempotencyReceiptCount; ++i) {
        const auto& receipt = record.idempotencyReceipts[i];
        if (!receipt.completed || receipt.command != ProtectionCommandKind::StartupObserved) continue;
        if (receipt.deadlineElapsedMs == StartupRestoreRetiredDeadline)
            retired = std::max(retired, receipt.generation.value);
        if (receipt.deadlineElapsedMs == AutomaticRestoreAttemptDeadline || receipt.deadlineElapsedMs == OrderlyServiceStopDeadline)
            history = std::max(history, receipt.generation.value);
    }
    return history > retired;
}

[[nodiscard]] std::optional<Digest32> startupSelectionContinuity(const JournalRecord& record)
{
    if (!record.resumeSelection) return std::nullopt;
    for (std::size_t i = 0; i < record.idempotencyReceiptCount; ++i) {
        const auto& receipt = record.idempotencyReceipts[i];
        if (receipt.completed && receipt.result == ProtectionError::None &&
            receipt.command == ProtectionCommandKind::StartupObserved &&
            receipt.deadlineElapsedMs == StartupSelectionContinuityDeadline &&
            receipt.idempotency.requestDigest == record.resumeSelection->stagedSelectionDigest &&
            !isZeroDigest(receipt.responseDigest))
            return receipt.responseDigest;
    }
    return std::nullopt;
}

[[nodiscard]] bool retainStartupSelectionContinuity(JournalRecord& record, const Digest32& continuity)
{
    const auto& binding = record.resumeSelection->stagedSelectionDigest;
    const auto key = digestText(std::string_view(reinterpret_cast<const char*>(binding.data()), binding.size()), 58U);
    return retainProtectionReceipt(record, IdempotencyReceipt{
        .idempotency = {.keyDigest = key, .requestDigest = binding},
        .generation = record.generation, .command = ProtectionCommandKind::StartupObserved,
        .deadlineElapsedMs = StartupSelectionContinuityDeadline, .responseDigest = continuity, .completed = true});
}

[[nodiscard]] bool interruptedOwnerRelease(const JournalRecord& record) noexcept
{
    return record.pendingTransition && record.pendingTransition->command == ProtectionCommandKind::Release &&
        record.pendingTransition->targetPhase == ProtectionPhase::IdleOpen &&
        record.pendingTransition->releaseReason == ProtectionReleaseReason::ExplicitOwnerRelease;
}

[[nodiscard]] bool completedOwnerRelease(const JournalRecord& record) noexcept
{
    // The durable Stop remains open-only even after all debt was cleared.
    // Startup must not reinterpret a successful Strict release as permission
    // to retain a residual/late owned block from that released generation.
    if (record.phase != ProtectionPhase::IdleOpen) return false;
    return std::any_of(record.idempotencyReceipts.begin(), record.idempotencyReceipts.begin() + record.idempotencyReceiptCount,
        [&](const auto& receipt) { return receipt.command == ProtectionCommandKind::Release && receipt.completed &&
            !protectionReceiptIsExplicitOwnerStopMarker(receipt) &&
            receipt.result == ProtectionError::None && receipt.generation == record.generation; });
}

[[nodiscard]] std::uint64_t remainingSeconds(const JournalRecord& record, const ClockSample& clock) noexcept
{
    if (record.phase != ProtectionPhase::PausedOpen || !record.pause || !clock.trusted ||
        clock.bootIdDigest != record.pause->issued.bootIdDigest ||
        clock.bootElapsedMs < record.pause->issued.bootElapsedMs ||
        clock.bootElapsedMs >= record.pause->deadlineElapsedMs) return 0U;
    const auto remainingMs = record.pause->deadlineElapsedMs - clock.bootElapsedMs;
    return std::min<std::uint64_t>(PauseDurationLongSeconds, (remainingMs + 999U) / 1000U);
}

[[nodiscard]] ProtectionCommandKind kindForOperation(const ProtectionOperation operation) noexcept
{
    switch (operation) {
    case ProtectionOperation::SetMode: return ProtectionCommandKind::SetMode;
    case ProtectionOperation::Pause: return ProtectionCommandKind::Pause;
    case ProtectionOperation::Resume: return ProtectionCommandKind::Resume;
    case ProtectionOperation::Release: return ProtectionCommandKind::Release;
    case ProtectionOperation::Reattach: return ProtectionCommandKind::Reattach;
    case ProtectionOperation::DisconnectProtected: return ProtectionCommandKind::DisconnectProtected;
    }
    return ProtectionCommandKind::Status;
}

} // namespace

using namespace protection;

bool windowsProtectionOwnerStopRequested(const JournalRecord& record) noexcept
{
    return interruptedOwnerRelease(record) || completedOwnerRelease(record);
}

[[nodiscard]] Digest32 noBlockingRequestIdentity(const IdempotencyKey& key) noexcept
{
    std::array<char, 64U> bytes{};
    std::memcpy(bytes.data(), key.keyDigest.data(), key.keyDigest.size());
    std::memcpy(bytes.data() + key.keyDigest.size(), key.requestDigest.data(), key.requestDigest.size());
    return digestText(std::string_view(bytes.data(), bytes.size()), 43U);
}

[[nodiscard]] bool completedNormalRequestRelease(const JournalRecord& record) noexcept
{
    if (record.phase != ProtectionPhase::IdleOpen ||
        record.pendingTransition || record.pendingStage) return false;
    const IdempotencyReceipt* latest = nullptr;
    for (std::size_t i = 0U; i < record.idempotencyReceiptCount; ++i) {
        const auto& receipt = record.idempotencyReceipts[i];
        if (receipt.completed && (!latest || receipt.generation.value > latest->generation.value)) latest = &receipt;
    }
    return latest && latest->deadlineElapsedMs == ReleasedReconnectDeadline;
}

[[nodiscard]] std::optional<JournalRecord> normalTerminalRecord(const JournalRecord& current)
{
    auto released = current;
    // The certificate revokes the admitted blocking lease while retaining an
    // authenticated selection for open recovery. It preserves command 39's
    // immutable identity and cannot substitute for the owner's Stop.
    bool currentReceipt = false;
    for (std::size_t i = 0U; i < released.idempotencyReceiptCount; ++i) {
        auto& receipt = released.idempotencyReceipts[i];
        if (receipt.deadlineElapsedMs == RetainedReconnectDeadline)
            receipt.deadlineElapsedMs = ReleasedReconnectDeadline;
        if (receipt.completed && receipt.generation == released.generation) {
            receipt.deadlineElapsedMs = ReleasedReconnectDeadline;
            currentReceipt = true;
        }
    }
    if (released.pendingTransition && !isZeroDigest(released.pendingTransition->idempotency.keyDigest) &&
        !isZeroDigest(released.pendingTransition->idempotency.requestDigest)) {
        const auto transition = *released.pendingTransition;
        const IdempotencyReceipt terminal{.idempotency = transition.idempotency, .generation = released.generation,
            .command = transition.command, .result = ProtectionError::RecoveryRequired,
            .deadlineElapsedMs = ReleasedReconnectDeadline, .completed = true};
        if (!retainProtectionReceipt(released, terminal)) return std::nullopt;
        currentReceipt = true;
    }
    if (!currentReceipt) {
        const auto text = "terminal-normal-request:" + std::to_string(released.generation.value);
        const IdempotencyReceipt terminal{.idempotency = {
            .keyDigest = digestText(text, 48U), .requestDigest = digestJournalRecord(current)},
            .generation = released.generation, .command = ProtectionCommandKind::ConnectIntent,
            .deadlineElapsedMs = ReleasedReconnectDeadline, .completed = true};
        if (!retainProtectionReceipt(released, terminal)) return std::nullopt;
    }
    released.pendingTransition.reset(); released.pendingStage.reset();
    released.recoveryDeadlineElapsedMs.reset();
    if (released.mode != ProtectionMode::Normal) released.resumeSelection.reset();
    released.pause.reset();
    released.phase = ProtectionPhase::IdleOpen;
    released.lastError = ProtectionError::CleanupRequired;
    return released;
}

[[nodiscard]] WindowsProtectionStateStoreError writeNormalTerminalCertificate(
    WindowsProtectionStateStore& store, const JournalRecord& released,
    const std::optional<WindowsProtectionStateStamp>& stamp,
    WindowsProtectionStateFileIoError* const publicationError = nullptr)
{
    if (publicationError) *publicationError = WindowsProtectionStateFileIoError::None;
    if (!stamp || !windowsProtectionNormalTerminalRelease(released) ||
        stamp->generationFloor > released.generationFloor ||
        stamp->generationFloor == (std::numeric_limits<std::uint64_t>::max)())
        return WindowsProtectionStateStoreError::RecoveryRequired;
    auto earliest = released.generation;
    earliest.value = std::min(earliest.value, stamp->generationFloor + 1U);
    try {
        return store.writeOwnerStop(WindowsProtectionStopTombstone{
            .earliestConnection = earliest, .latestConnection = released.generation,
            .releasedRecord = released}, publicationError);
    } catch (...) {
        return WindowsProtectionStateStoreError::Unavailable;
    }
}

[[nodiscard]] bool retryableIndependentPublication(const WindowsProtectionStateFileIoError error) noexcept
{
    return error == WindowsProtectionStateFileIoError::StorageFailure ||
        error == WindowsProtectionStateFileIoError::Unavailable || error == WindowsProtectionStateFileIoError::LockFailure;
}

WindowsProtectionCoordinator::WindowsProtectionCoordinator(
    WindowsProtectionStateStore& store,
    IWindowsProtectionCoordinatorNative& native,
    WindowsProtectionCoordinatorConfig config)
    : store_(store), publicationStore_(store.sharedPublicationStore()), native_(native), config_(std::move(config))
{
    if (config_.initialGeneration == 0U) config_.initialGeneration = 1U;
    if (!config_.cleanupRetryNow) config_.cleanupRetryNow = [] { return std::chrono::steady_clock::now(); };
}

WindowsProtectionCoordinator::~WindowsProtectionCoordinator()
{
    // No authority/sweep/certificate lease is held here. A forever-stalled
    // atomic leaf write retains shared store/IO, immutable tokens and its
    // completion sink. It cannot hold SERVICE_STOPPED or dereference this.
    const auto deadline = std::chrono::steady_clock::now() + WindowsProtectionPublicationShutdownBudget;
    for (const auto& task : negativePublicationTasks_) {
        if (task.wait_until(deadline) != std::future_status::ready) break;
    }
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::initialize()
{
    std::lock_guard lock(mutex_);
    return initializeLocked();
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::restoreConnectionAfterUnexpectedRestart(
    const Generation& expected)
{
    std::lock_guard lock(mutex_);
    const auto publish = std::shared_ptr<void>(nullptr, [this](void*) { publishFastSnapshotLocked(); });
    return restoreConnectionAfterRestartLocked(expected);
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::retryStartupConnectionRestore()
{
    std::lock_guard lock(mutex_);
    const auto publish = std::shared_ptr<void>(nullptr, [this](void*) { publishFastSnapshotLocked(); });
    const auto now = config_.cleanupRetryNow();
    const auto pending = [this] {
        auto result = snapshotLocked(lastError_, lastStorageError_);
        result.automaticRestoreAdmissionPending = true;
        result.automaticRestoreDecision = 9U;
        return result;
    };
    if (failedRestoreCleanupGeneration_ == record_.generation && !adoptFastOwnerReleaseLocked())
        return retireUnusableStartupSelectionLocked(record_.lastError);
    if (onlineOutageGeneration_ == record_.generation && !adoptFastOwnerReleaseLocked() &&
        !journalReloadPending_ && !authorityReadPending_.load(std::memory_order_acquire)) {
        if (native_.connectionPayloadRetired()) {
            // The live generation still owns the request, but the native
            // engine retired it. Reconcile it as we would at service start.
            const bool repeatedOutage = retiredOutage_ && retiredOutage_->owner == record_.owner &&
                retiredOutage_->selection == record_.resumeSelection && now >= retiredOutage_->observedAt &&
                now - retiredOutage_->observedAt < std::chrono::minutes(5);
            retiredOutage_ = RetiredOutage{record_.owner, record_.resumeSelection, now};
            (void)initializeLocked();
            startupRestoreGeneration_ = record_.generation;
            onlineOutageGeneration_.reset();
            startupRestoreReadinessDeadline_.reset();
            if (repeatedOutage) {
                nextStartupRestore_ = now + startupRestoreBackoff_;
                startupRestoreBackoff_ = std::min(MaximumStartupRestoreBackoff, startupRestoreBackoff_ * 2);
            } else {
                nextStartupRestore_ = {};
                startupRestoreBackoff_ = std::chrono::seconds(3);
            }
        }
    }
    followStartupRestoreNetworkLocked(now);
    if (now < nextStartupRestore_) return pending();
    if (journalReloadPending_) (void)initializeLocked();
    if (startupRestoreHandover_) {
        // Validation completes a receipt whose first write failed.
        const auto handedOver = startupRestoreRequestLocked();
        if (journalReloadPending_ || authorityReadPending_.load(std::memory_order_acquire) ||
            (handedOver && !native_.validateUserReattach(record_))) {
            nextStartupRestore_ = now + InitialStartupRestoreBackoff;
            return pending();
        }
        adoptStartupRestoreLocked(handedOver);
    }
    if (!startupRestoreGeneration_) return pending();
    if (startupRestoreReadinessDeadline_) {
        if (!sameGeneration(record_.generation, *startupRestoreGeneration_)) {
            startupRestoreReadinessDeadline_.reset();
        } else if (record_.phase == ProtectionPhase::ConnectingProtected) {
            if (now < *startupRestoreReadinessDeadline_ || authorityReadPending_.load(std::memory_order_acquire))
                return pending();
            const auto readiness = native_.readinessEvidence();
            if (!readiness.unknown && readiness.engineAccepted && readiness.nativeHandshakeFresh &&
                (!readiness.peerRxRequired || readiness.peerRxObserved)) return pending();
            // The accepted Resume produced no native readiness at the retry
            // deadline. Retire exactly the startup worker's own generation.
            // A matching independent Stop still preempts this operation.
            const auto cleaned = retainReconnectFailureLocked(ProtectionError::RecoveryRequired);
            if (record_.phase == ProtectionPhase::ConnectingProtected || cleaned.record.pendingStage)
                return pending();
            startupRestoreReadinessDeadline_.reset();
        } else {
            startupRestoreReadinessDeadline_.reset();
        }
    }
    // Metadata can advance an idle record without creating a connection.
    // Retire that history under its current generation, with the usual Stop fence.
    const auto expected = staleStartupHistory(record_) ? record_.generation : *startupRestoreGeneration_;
    auto result = restoreConnectionAfterRestartLocked(expected);
    if (result.automaticRestoreDecision == 10U &&
        ((result.automaticRestoreSubreason & WindowsProtectionAutomaticRestoreFailure::UnusableSelectionProof) ||
        result.error == ProtectionError::ProfileExpired ||
        (result.error == ProtectionError::ClockUntrusted &&
            (result.automaticRestoreSubreason & WindowsProtectionAutomaticRestoreFailure::ProfileExpired))) &&
        !adoptFastOwnerReleaseLocked()) return retireUnusableStartupSelectionLocked(result.error);
    if (result.automaticRestoreDecision == 1U && result.record.phase == ProtectionPhase::ConnectingProtected) {
        startupRestoreGeneration_ = record_.generation;
        startupRestoreReadinessDeadline_ = now + std::chrono::seconds(24);
        result.automaticRestoreAdmissionPending = true;
    }
    if (result.automaticRestoreDecision == 10U) {
        // Only the generation advanced by this exact recovery attempt can
        // be retried. User mutations between attempts still fence the worker.
        startupRestoreGeneration_ = record_.generation;
        lastStartupRestoreAttempt_ = now;
        nextStartupRestore_ = now + (startupRestoreNetwork_ == 0U ? MaximumStartupRestoreBackoff : startupRestoreBackoff_);
        startupRestoreBackoff_ = std::min(MaximumStartupRestoreBackoff, startupRestoreBackoff_ * 2);
        result.automaticRestoreAdmissionPending = true;
    }
    return result;
}

std::optional<JournalRecord> WindowsProtectionCoordinator::startupRestoreRequestLocked() const
{
    if (startupRestoreGeneration_ == record_.generation) return record_;
    if (startupRestoreHandover_ && startupRestoreHandover_->generation == record_.generation)
        return startupRestoreHandover_->request;
    return std::nullopt;
}

void WindowsProtectionCoordinator::adoptStartupRestoreLocked(const std::optional<JournalRecord>& request)
{
    // The owner signing in again takes over the saved request without changing
    // it, so the service keeps connecting it once the receipt is durable. Every
    // other mutation leaves the generation behind and fences the worker.
    if (request && record_.owner.principalDigest == request->owner.principalDigest &&
        record_.resumeSelection == request->resumeSelection)
        startupRestoreGeneration_ = record_.generation;
    startupRestoreHandover_.reset();
}

// The Normal window ended and opened the Internet, but the request is kept.
bool WindowsProtectionCoordinator::resumesAfterNormalReleaseLocked() const
{
    return normalReconnectReleased_ && completedNormalRequestRelease(record_) &&
        normalTerminalReleaseDurable_.load(std::memory_order_acquire) && record_.resumeSelection.has_value();
}

void WindowsProtectionCoordinator::followStartupRestoreNetworkLocked(const std::chrono::steady_clock::time_point now)
{
    const bool awaitsConnection = startupRestoreGeneration_ && !startupRestoreReadinessDeadline_ &&
        sameGeneration(record_.generation, *startupRestoreGeneration_) && record_.resumeSelection &&
        (record_.phase == ProtectionPhase::IdleOpen || record_.phase == ProtectionPhase::DisconnectedProtected ||
            record_.phase == ProtectionPhase::RecoveryProtected) &&
        !windowsProtectionOwnerStopRequested(record_) &&
        (!windowsBootstrapProtectionHasNoConnectionRequest(record_) || resumesAfterNormalReleaseLocked());
    if (!config_.networkIdentity || !awaitsConnection) {
        startupRestoreNetwork_.reset();
        return;
    }
    const auto network = config_.networkIdentity();
    if (startupRestoreNetwork_ == network) return;
    const bool first = !startupRestoreNetwork_;
    startupRestoreNetwork_ = network;
    if (network == 0U) {
        // Another attempt without a network can only fail. The first one is
        // never postponed and the wait stays bounded: a route this probe cannot
        // see must not end the automatic connection.
        if (lastStartupRestoreAttempt_ == std::chrono::steady_clock::time_point{}) return;
        nextStartupRestore_ = std::max(nextStartupRestore_, now + MaximumStartupRestoreBackoff);
    } else if (!first) {
        startupRestoreBackoff_ = InitialStartupRestoreBackoff;
        nextStartupRestore_ = std::min(nextStartupRestore_, lastStartupRestoreAttempt_ + InitialStartupRestoreBackoff);
    }
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::restoreConnectionAfterRestartLocked(
    const Generation& expected)
{
    using Failure = WindowsProtectionAutomaticRestoreFailure;
    const auto declined = [&](const std::uint64_t reason) {
        auto result = snapshotLocked(lastError_, lastStorageError_);
        result.automaticRestoreDecision = reason; return result;
    };
    if (adoptFastOwnerReleaseLocked() || windowsProtectionOwnerStopRequested(record_)) return declined(2U);
    const auto pendingAdmission = [&](const ProtectionError error) {
        auto pending = snapshotLocked(error, lastStorageError_);
        pending.automaticRestoreAdmissionPending = true;
        pending.automaticRestoreDecision = 9U;
        return pending;
    };
    if (!initialized_ || !sameGeneration(record_.generation, expected) || zeroPrincipal(record_.owner)) return declined(3U);
    if (ownerReleaseCleanupPending_) return declined(4U);
    const bool resumeAfterTerminalRelease = resumesAfterNormalReleaseLocked();
    const bool openNormalRecovery = record_.mode == ProtectionMode::Normal && resumeAfterTerminalRelease;
    const bool staleHistory = staleStartupHistory(record_);
    if (!staleHistory && windowsBootstrapProtectionHasNoConnectionRequest(record_) && !resumeAfterTerminalRelease) return declined(5U);
    if (record_.phase == ProtectionPhase::PausedOpen || record_.phase == ProtectionPhase::OnlineProtected)
        return declined(6U);
    if (record_.phase == ProtectionPhase::ConnectingProtected && !record_.pendingTransition && !record_.pendingStage &&
        protectionHasAutomaticRestoreAttempt(record_)) return declined(7U);
    if (record_.pendingTransition || record_.pendingStage) return pendingAdmission(ProtectionError::CleanupRequired);
    if (record_.phase == ProtectionPhase::SafeModeProtected &&
        config_.cleanupRetryNow() < nextSafeModeAttempt_) return pendingAdmission(ProtectionError::SafeModeActive);
    const auto dnsEpoch = config_.captureConnectionDnsAuthorizationEpoch
        ? config_.captureConnectionDnsAuthorizationEpoch() : 0U;
    if (store_.hasUnknownPublicationDebt() || authorityReadPending_.load(std::memory_order_acquire) || journalReloadPending_ ||
        !journalAuthorityValid_ || (config_.startupRecovery && !startupRecoveryComplete_))
        return pendingAdmission(ProtectionError::CleanupRequired);
    if (resumeAfterTerminalRelease && (normalCleanupRetryAttempts_ != 0U ||
        (nativeInterruptionPending_.load(std::memory_order_acquire) && !resetNativeInterruptionAfterQuiescence())))
        return pendingAdmission(ProtectionError::CleanupRequired);
    if (config_.connectionAdmission) {
        const auto admission = config_.connectionAdmission();
        if (adoptFastOwnerReleaseLocked()) return declined(2U);
        if (admission == ProtectionError::CleanupRequired || admission == ProtectionError::RecoveryRequired)
            return pendingAdmission(admission);
        if (admission != ProtectionError::None)
            return failConnectionRestoreLocked(admission, WindowsProtectionStateStoreError::None, Failure::Admission);
    }

    // Recheck both authenticated authorities after IPC admission starts. The
    // independent fast Stop leaf can win without waiting for this machine lock.
    const auto authority = readWindowsBootstrapProtectionAuthority(store_, true);
    if (!authority.authenticated() || !authority.state.loaded() || !stamp_ ||
        authority.state.stamp != stamp_ || digestJournalRecord(*authority.state.record) != digestJournalRecord(record_))
        return failConnectionRestoreLocked(ProtectionError::RecoveryRequired, authority.state.error, Failure::Authority);
    if (authority.ownerStopRequested() &&
        !(openNormalRecovery && windowsProtectionNormalTerminalRelease(authority.ownerStop.tombstone->releasedRecord))) {
        record_ = authority.ownerStop.tombstone->releasedRecord;
        auto stopped = initializeOwnerStopLocked(); stopped.automaticRestoreDecision = 2U; return stopped;
    }
    const auto settleOfflineStop = [&]() -> std::optional<WindowsProtectionCoordinatorSnapshot> {
        const auto stop = importWindowsOfflineOwnerStop(store_, record_);
        if (stop.error == WindowsProtectionStateStoreError::NotFound) return std::nullopt;
        if (stop.error != WindowsProtectionStateStoreError::None || !stop.tombstone)
            return pendingAdmission(ProtectionError::DurableWriteRequired);
        record_ = stop.tombstone->releasedRecord;
        auto stopped = initializeOwnerStopLocked();
        stopped.automaticRestoreDecision = 2U;
        return stopped;
    };
    if (const auto stopped = settleOfflineStop()) return *stopped;
    const auto now = native_.trustedClock();
    if (!startupRestoreBoot_.trusted && now.trusted) startupRestoreBoot_ = now;
    if (staleHistory) {
        observation_ = native_.observeProtection();
        if (!now.trusted || isZeroDigest(now.bootIdDigest)) return pendingAdmission(ProtectionError::ClockUntrusted);
        if (observation_.state != WindowsProtectionObservedState::CleanOpen ||
            !windowsProtectionOpenAdmissionAllowed(ProtectionMode::NoBlocking, observation_) ||
            !native_.cleanHandoffNativeProof() || (config_.disarmConnectionDns && !config_.disarmConnectionDns()))
            return pendingAdmission(ProtectionError::CleanupRequired);
        if (adoptFastOwnerReleaseLocked()) return declined(2U);
        return retireUnusableStartupSelectionLocked(ProtectionError::None, now);
    }
    std::optional<Digest32> successorLocator;
    bool successorAmbiguous = false;
    if (record_.resumeSelection) {
        const auto binding = windowsProtectionReplacementProofBinding(*record_.resumeSelection);
        for (std::size_t i = 0U; i < record_.idempotencyReceiptCount; ++i) {
            const auto& receipt = record_.idempotencyReceipts[i];
            if (receipt.completed && receipt.command == ProtectionCommandKind::StartupObserved &&
                receipt.deadlineElapsedMs == ReplacementSessionConsumedDeadline && receipt.result == ProtectionError::None &&
                receipt.generation.machineSessionId == record_.generation.machineSessionId &&
                receipt.generation.value < record_.generation.value && !isZeroDigest(receipt.idempotency.keyDigest) &&
                receipt.idempotency.requestDigest == binding && !isZeroDigest(receipt.responseDigest)) {
                if (successorLocator) successorAmbiguous = true;
                successorLocator = receipt.responseDigest;
            }
        }
    }
    auto proof = successorAmbiguous ? WindowsProtectionSelectionProofResult{.startupProofPermanentFailure = true} :
        successorLocator ? native_.restoreReplacementSelectionProof(*record_.resumeSelection, *successorLocator) :
        record_.resumeSelection ? native_.restoreOriginalSelectionProof(*record_.resumeSelection) :
        native_.originalSelectionProof(std::nullopt);
    if (!successorLocator && record_.resumeSelection &&
        (!proof.proof || (*proof.proof != *record_.resumeSelection &&
            !windowsProtectionMatchesPrimaryWithoutLan(*record_.resumeSelection, proof)))) {
        const auto continuity = startupSelectionContinuity(record_);
        const auto successor = native_.restoreSuccessorSelectionProof(*record_.resumeSelection, continuity);
        if (successor.startupSuccessor || (!proof.originalValidityExpired && !proof.originalValidityRefreshRequired))
            proof = successor.proof || successor.startupProofPermanentFailure || continuity ? successor : proof;
    }
    const bool newStartupBoot = isNewStartupBoot(startupRestoreBoot_, now, record_.clockAnchor,
        proof.originalSignedProfile && proof.proof && proof.proof->originalValidityProofPreserved);
    if (adoptFastOwnerReleaseLocked()) return declined(2U);
    std::uint64_t proofFailures = 0U;
    if (!now.trusted) proofFailures |= Failure::ClockUntrusted;
    if (!newStartupBoot && now.bootIdDigest != record_.clockAnchor.bootIdDigest) proofFailures |= Failure::BootAnchorMismatch;
    if (!newStartupBoot && now.bootElapsedMs < record_.clockAnchor.bootElapsedMs) proofFailures |= Failure::ClockRegressed;
    if (!record_.resumeSelection) proofFailures |= Failure::ResumeSelectionMissing;
    if (!proof.proof) proofFailures |= Failure::NativeSelectionMissing;
    const bool lostLanSelection = record_.resumeSelection &&
        (windowsProtectionMatchesPrimaryWithoutLan(*record_.resumeSelection, proof) ||
            (proof.startupSuccessor && proof.proof && record_.resumeSelection->lanRequested && !proof.proof->lanRequested));
    if (proof.proof && record_.resumeSelection && *proof.proof != *record_.resumeSelection && !lostLanSelection &&
        !proof.startupSuccessor)
        proofFailures |= Failure::ProofMismatch;
    if ((!record_.resumeSelection && !record_.legacyUnmanagedSession) || proof.startupProofPermanentFailure)
        proofFailures |= Failure::UnusableSelectionProof;
    const bool unusableProfile = proof.originalValidityExpired || proof.originalSelectionRemoved ||
        proof.originalValidityRefreshRequired;
    if (unusableProfile) proofFailures |= Failure::ProfileExpired;
    if (proof.lanRestoreProofMissing || (record_.resumeSelection && record_.resumeSelection->lanRequested && !lostLanSelection &&
        (!proof.proof || !proof.proof->lanRequested || !proof.proof->lanSelectionPresent ||
            proof.proof->lanSelectionDigest != record_.resumeSelection->lanSelectionDigest)))
        proofFailures |= Failure::LanProofMissing;
    if (!native_.guardedEngineAvailable(std::nullopt)) proofFailures |= Failure::EngineUnavailable;
    if (adoptFastOwnerReleaseLocked()) return declined(2U);
    if (proofFailures != 0U)
        return failConnectionRestoreLocked(proof.originalValidityRefreshRequired ? ProtectionError::ClockUntrusted
                : unusableProfile && !proof.startupProofPermanentFailure ? ProtectionError::ProfileExpired
                : ProtectionError::RecoveryRequired,
            WindowsProtectionStateStoreError::None, proofFailures);
    if (record_.mode == ProtectionMode::Normal && !openNormalRecovery && !reconnectWindowValidLocked()) {
        auto expired = releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
        expired.automaticRestoreDecision = 10U;
        expired.automaticRestoreSubreason = Failure::RecoveryWindowExpired; return expired;
    }

    auto reserved = record_;
    // RecoveryProtected is the existing reducer's authenticated Resume entry.
    // Persist the attempt before native work. The receipt records the latest
    // attempt while the durable Connected request survives a failed resume.
    reserved.phase = ProtectionPhase::RecoveryProtected;
    if (newStartupBoot) reserved.clockAnchor = now;
    if (proof.startupSuccessor) {
        reserved.resumeSelection = proof.proof;
        if (lostLanSelection) {
            reserved.resumeSelection->lanRequested = record_.resumeSelection->lanRequested;
            reserved.resumeSelection->lanSelectionPresent = record_.resumeSelection->lanSelectionPresent;
            reserved.resumeSelection->lanSelectionDigest = record_.resumeSelection->lanSelectionDigest;
        }
    }
    if (reserved.resumeSelection && (proof.startupSuccessor || !startupSelectionContinuity(reserved))) {
        const auto continuity = native_.startupSelectionContinuity(*reserved.resumeSelection);
        if (proof.startupSuccessor && !continuity) return pendingAdmission(ProtectionError::RecoveryRequired);
        if (continuity && !retainStartupSelectionContinuity(reserved, *continuity))
            return failConnectionRestoreLocked(ProtectionError::DurableWriteRequired, WindowsProtectionStateStoreError::None,
                Failure::AttemptReceipt);
    }
    const auto text = "automatic-service-restore:" + std::to_string(expected.value);
    const IdempotencyReceipt attempt{.idempotency = {
            .keyDigest = digestText(text, 51U), .requestDigest = digestJournalRecord(record_)},
        .generation = reserved.generation, .command = ProtectionCommandKind::StartupObserved,
        .result = ProtectionError::None, .deadlineElapsedMs = AutomaticRestoreAttemptDeadline, .completed = true};
    if (!retainProtectionReceipt(reserved, attempt))
        return failConnectionRestoreLocked(ProtectionError::RecoveryRequired, WindowsProtectionStateStoreError::None, Failure::AttemptReceipt);
    const auto saved = saveRecord(reserved, stamp_);
    if (saved.stamp) stamp_ = saved.stamp;
    if (adoptFastOwnerReleaseLocked()) return declined(2U);
    if (!saved.saved()) return failConnectionRestoreLocked(ProtectionError::DurableWriteRequired, saved.error, Failure::DurableWrite);
    if (record_.phase == ProtectionPhase::SafeModeProtected)
        nextSafeModeAttempt_ = config_.cleanupRetryNow() + std::chrono::milliseconds(SafeModeRetryMilliseconds);
    record_ = std::move(reserved);
    // The reservation retains the original generation. A Quit that flushed
    // its ticket while that write was in progress still owns this request.
    if (const auto stopped = settleOfflineStop()) return *stopped;
    if (openNormalRecovery) (void)configureNativeProtectionMode(ProtectionMode::NoBlocking);
    if (const auto begun = native_.beginConnectionProtection(); begun != ProtectionError::None) {
        (void)retainReconnectFailureLocked(begun);
        return failConnectionRestoreLocked(begun, WindowsProtectionStateStoreError::None, Failure::BeginProtection);
    }
    if (adoptFastOwnerReleaseLocked()) return declined(2U);
    if (config_.restoreConnectionPolicy && !config_.restoreConnectionPolicy(record_, dnsEpoch)) {
        if (adoptFastOwnerReleaseLocked()) return declined(2U);
        if (config_.disarmConnectionDns) (void)config_.disarmConnectionDns();
        (void)retainReconnectFailureLocked(ProtectionError::RecoveryRequired);
        return failConnectionRestoreLocked(ProtectionError::RecoveryRequired, WindowsProtectionStateStoreError::None, Failure::PolicyRestore);
    }
    if (adoptFastOwnerReleaseLocked()) return declined(2U);
    if (const auto stopped = settleOfflineStop()) return *stopped;
    automaticRestoreFailure_ = ProtectionError::None;
    ProtectionCommand resume{.kind = ProtectionCommandKind::Resume,
        .actor = {.identity = record_.owner, .processOwnerKey = digestText("service-restore", 52U), .authenticated = true},
        .expected = record_.generation,
        .idempotency = {.keyDigest = digestText(text, 53U), .requestDigest = digestText(text, 54U)},
        .releaseReason = ProtectionReleaseReason::StartupRecovery, .selection = *proof.proof};
    auto restored = applyLocked(resume);
    if (restored.error == ProtectionError::None && restored.record.phase != ProtectionPhase::ConnectingProtected &&
        restored.record.phase != ProtectionPhase::OnlineProtected && !windowsProtectionOwnerStopRequested(restored.record))
        restored.error = ProtectionError::RecoveryRequired;
    restored.automaticRestoreDecision = restored.error == ProtectionError::None ? 1U : 10U;
    restored.automaticRestoreSubreason = restored.error == ProtectionError::None ? 0U : Failure::Resume;
    if (restored.error != ProtectionError::None && !adoptFastOwnerReleaseLocked())
        (void)failConnectionRestoreLocked(restored.error, restored.storageError, Failure::Resume);
    diagnostics::record(diagnostics::Event::RuntimeFailure, {
        {diagnostics::Field::Operation, 94U}, {diagnostics::Field::NativeSubstep, 2U},
        {diagnostics::Field::Success, restored.error == ProtectionError::None},
        {diagnostics::Field::ProtectionError, static_cast<std::uint64_t>(restored.error)},
        {diagnostics::Field::Epoch, restored.record.generation.value},
    });
    return restored;
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::retireUnusableStartupSelectionLocked(
    const ProtectionError reason, const std::optional<ClockSample> cleanIdleClock)
{
    if (adoptFastOwnerReleaseLocked() || windowsProtectionOwnerStopRequested(record_))
        return snapshotLocked(lastError_, lastStorageError_);
    if (failedRestoreCleanupGeneration_ != record_.generation) {
        if (record_.generation.value == (std::numeric_limits<std::uint64_t>::max)())
            return snapshotLocked(ProtectionError::Overflow);
        auto idle = record_;
        idle.generationFloor = idle.generation.value;
        ++idle.generation.value;
        idle.phase = ProtectionPhase::IdleOpen;
        idle.resumeSelection.reset();
        idle.recoveryDeadlineElapsedMs.reset();
        idle.pendingTransition.reset();
        idle.pendingStage.reset();
        idle.crash = {};
        // The StageProfile successor decision is a service diagnostic. The
        // desktop still owns its saved intent and can submit a fresh selection.
        idle.lastError = reason == ProtectionError::RecoveryRequired ? ProtectionError::None : reason;
        if (cleanIdleClock) idle.clockAnchor = *cleanIdleClock;
        const auto text = (cleanIdleClock ? "stale-service-selection:" : "unusable-service-selection:") +
            std::to_string(idle.generation.value);
        const IdempotencyReceipt receipt{.idempotency = {
                .keyDigest = digestText(text, 57U), .requestDigest = digestJournalRecord(record_)},
            .generation = idle.generation, .command = ProtectionCommandKind::StartupObserved,
            .result = reason, .deadlineElapsedMs = StartupRestoreRetiredDeadline, .completed = true};
        if (!retainProtectionReceipt(idle, receipt)) return snapshotLocked(ProtectionError::Overflow);
        const auto saved = saveRecord(idle, stamp_);
        if (saved.stamp) stamp_ = saved.stamp;
        if (adoptFastOwnerReleaseLocked()) return snapshotLocked(lastError_, lastStorageError_);
        if (!saved.saved()) {
            journalReloadPending_ = true;
            auto pending = snapshotLocked(ProtectionError::DurableWriteRequired, saved.error);
            pending.automaticRestoreAdmissionPending = true;
            return pending;
        }
        record_ = std::move(idle);
        failedRestoreCleanupGeneration_ = record_.generation;
        normalUnreadyDeadline_.reset();
        retireNormalDeadlineLocked();
    }
    // The failed profile is retired durably. Disable enforcement for this
    // idle connection without changing the saved mode or issuing an owner Stop.
    if (!cleanIdleClock) native_.stopConnectionProtection();
    const bool dnsClean = cleanIdleClock || !config_.disarmConnectionDns || config_.disarmConnectionDns();
    const auto configured = cleanIdleClock ? ProtectionError::None : configureNativeProtectionMode(ProtectionMode::NoBlocking);
    const auto opened = cleanIdleClock ? ProtectionError::None :
        native_.releaseNormalFailureGuard(ProtectionReleaseReason::ProfileExpired, record_.generation);
    const auto cleaned = cleanIdleClock ? ProtectionError::None :
        native_.stopAllAndProveClean(ProtectionReleaseReason::ProfileExpired, record_.generation);
    if (adoptFastOwnerReleaseLocked()) return snapshotLocked(lastError_, lastStorageError_);
    observation_ = native_.observeProtection();
    auto result = snapshotLocked(reason);
    using Failure = WindowsProtectionAutomaticRestoreFailure;
    if (!dnsClean) result.automaticRestoreSubreason |= Failure::RetiredDnsCleanup;
    if (configured != ProtectionError::None || opened != ProtectionError::None)
        result.automaticRestoreSubreason |= Failure::RetiredGuardCleanup;
    if (cleaned != ProtectionError::None) result.automaticRestoreSubreason |= Failure::RetiredTunnelCleanup;
    result.automaticRestoreAdmissionPending = result.automaticRestoreSubreason != 0U;
    if (result.automaticRestoreAdmissionPending) {
        result.automaticRestoreDecision = 10U;
    } else {
        const auto now = native_.trustedClock();
        if (!cleanIdleClock && now.trusted && !isZeroDigest(now.bootIdDigest) &&
            (now.bootIdDigest != record_.clockAnchor.bootIdDigest || now.bootElapsedMs < record_.clockAnchor.bootElapsedMs)) {
            auto idle = record_;
            idle.clockAnchor = now;
            const auto saved = saveRecord(idle, stamp_);
            if (saved.stamp) stamp_ = saved.stamp;
            if (adoptFastOwnerReleaseLocked()) return snapshotLocked(lastError_, lastStorageError_);
            if (!saved.saved()) {
                auto pending = snapshotLocked(ProtectionError::DurableWriteRequired, saved.error);
                pending.automaticRestoreAdmissionPending = true;
                pending.automaticRestoreDecision = 10U;
                return pending;
            }
            record_ = std::move(idle);
        }
        failedRestoreCleanupGeneration_.reset();
        // Keep the captured generation as a fence against later user mutations.
        startupRestoreReadinessDeadline_.reset();
        nextStartupRestore_ = {};
        startupRestoreBackoff_ = std::chrono::seconds(3);
        automaticRestoreFailure_ = record_.lastError;
        lastError_ = record_.lastError;
        normalReconnectReleased_ = false;
        normalTerminalReleaseDurable_.store(false, std::memory_order_release);
        result = snapshotLocked(reason);
        result.automaticRestoreDecision = static_cast<std::uint64_t>(cleanIdleClock
            ? WindowsProtectionAutomaticRestoreDecision::RetiredStale
            : WindowsProtectionAutomaticRestoreDecision::RetiredUnusable);
    }
    return result;
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::failConnectionRestoreLocked(
    const ProtectionError error, const WindowsProtectionStateStoreError storage, const std::uint64_t subreason)
{
    const auto failedSnapshot = [&](const ProtectionError failure, const WindowsProtectionStateStoreError storageError) {
        auto failed = snapshotLocked(failure, storageError); failed.automaticRestoreDecision = 10U;
        failed.automaticRestoreSubreason = subreason; return failed;
    };
    if (adoptFastOwnerReleaseLocked()) return snapshotLocked(lastError_, lastStorageError_);
    automaticRestoreFailure_ = error;
    lastError_ = error;
    if (storage != WindowsProtectionStateStoreError::None) lastStorageError_ = storage;
    if (config_.disarmConnectionDns) (void)config_.disarmConnectionDns();
    if (initialized_ && journalAuthorityValid_ && !authorityReadPending_.load(std::memory_order_acquire) &&
        !windowsProtectionOwnerStopRequested(record_)) {
        auto failed = record_; failed.lastError = error;
        if (failed.crash.incompleteRiskyStarts >= SafeModeFailureThreshold && retainsReconnectProtection(failed)) {
            failed.phase = ProtectionPhase::SafeModeProtected;
            failed.crash.markerOpen = false;
        }
        if (!protectionHasAutomaticRestoreAttempt(failed)) {
            const auto text = "automatic-service-restore-refused:" + std::to_string(failed.generation.value);
            const IdempotencyReceipt attempt{.idempotency = {
                    .keyDigest = digestText(text, 56U), .requestDigest = digestJournalRecord(record_)},
                .generation = failed.generation, .command = ProtectionCommandKind::StartupObserved,
                .result = error, .deadlineElapsedMs = AutomaticRestoreAttemptDeadline, .completed = true};
            if (!retainProtectionReceipt(failed, attempt)) return failedSnapshot(error, lastStorageError_);
        }
        const auto saved = saveRecord(failed, stamp_);
        if (saved.stamp) stamp_ = saved.stamp;
        if (adoptFastOwnerReleaseLocked()) return snapshotLocked(lastError_, lastStorageError_);
        if (saved.saved()) record_ = std::move(failed);
    }
    return failedSnapshot(error, lastStorageError_);
}

void WindowsProtectionCoordinator::failConnectionRestore(const Generation& expected, const ProtectionError error)
{
    std::lock_guard lock(mutex_);
    if (!initialized_ || !sameGeneration(record_.generation, expected) || adoptFastOwnerReleaseLocked() ||
        windowsProtectionOwnerStopRequested(record_) || windowsBootstrapProtectionHasNoConnectionRequest(record_)) return;
    (void)failConnectionRestoreLocked(error);
    publishFastSnapshotLocked();
}

bool WindowsProtectionCoordinator::recordOrderlyServiceStop(const bool systemShutdown)
{
    std::lock_guard lock(mutex_);
    if (adoptFastOwnerReleaseLocked() || !initialized_ || zeroPrincipal(record_.owner) ||
        windowsProtectionOwnerStopRequested(record_) || windowsBootstrapProtectionHasNoConnectionRequest(record_)) return true;
    if (!journalAuthorityValid_ || authorityReadPending_.load(std::memory_order_acquire)) return false;
    auto stopped = record_;
    if (systemShutdown && stopped.phase == ProtectionPhase::OnlineProtected && stopped.resumeSelection) {
        // The LAN command runs on a separate lane after primary Connect.
        // Capture its in-memory lease before this process can lose it. An SCM
        // stop during replacement must preserve any already captured proof.
        const auto observed = native_.originalSelectionProof(std::nullopt);
        if (observed.proof && observed.proof->lanRequested && observed.proof->lanSelectionPresent &&
            !observed.originalValidityExpired && !observed.originalSelectionRemoved &&
            !observed.lanRestoreProofMissing &&
            windowsProtectionPrimarySelection(*stopped.resumeSelection) ==
                windowsProtectionPrimarySelection(*observed.proof))
            stopped.resumeSelection = observed.proof;
    }
    stopped.crash.markerOpen = false;
    const auto text = "orderly-service-stop:" + std::to_string(stopped.generation.value);
    const IdempotencyReceipt receipt{.idempotency = {
            .keyDigest = digestText(text, 55U), .requestDigest = digestJournalRecord(record_)},
        .generation = stopped.generation, .command = ProtectionCommandKind::StartupObserved,
        .deadlineElapsedMs = OrderlyServiceStopDeadline, .completed = true};
    if (!retainProtectionReceipt(stopped, receipt)) return false;
    const auto saved = saveRecord(stopped, stamp_);
    if (saved.stamp) stamp_ = saved.stamp;
    if (!saved.saved()) return false;
    if (!adoptFastOwnerReleaseLocked()) record_ = std::move(stopped);
    publishFastSnapshotLocked();
    return true;
}

void WindowsProtectionCoordinator::setAuthorityReadPendingLocked(const bool pending)
{
    authorityReadPending_.store(pending, std::memory_order_release);
    // Stop and the already claimed terminal timer own independent release
    // authority. A failed journal read during their retirement must not close
    // that open transaction again through the bootstrap fence.
    if (config_.authorityReadBlocked) config_.authorityReadBlocked(pending &&
        !fastOwnerReleased_.load(std::memory_order_acquire) && !ownerReleaseCleanupPending_ &&
        !terminalNormalInterrupt_.load(std::memory_order_acquire));
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::initializeLocked(const bool allowBlockingRecovery)
{
    if (!startupRestoreGeneration_ && !startupRestoreBoot_.trusted) startupRestoreBoot_ = native_.trustedClock();
    const auto captureStartup = std::shared_ptr<void>(nullptr, [this](void*) {
        // Bind only the first authenticated startup initialization, including
        // its own durable startup reservation. A worker cannot recapture a
        // newer generation after an explicit user mutation.
        if (!startupRestoreGeneration_ && initialized_ && journalAuthorityValid_ &&
            !journalReloadPending_ && !authorityReadPending_.load(std::memory_order_acquire))
            startupRestoreGeneration_ = record_.generation;
    });
    if (pendingOwnerStop_.load(std::memory_order_acquire) ||
        pendingNormalTerminalCertificate_.load(std::memory_order_acquire))
        return retryPendingNegativeAuthorityLocked();
    const bool metadataOnlyOnlineStage = record_.pendingTransition && record_.pendingStage &&
        record_.pendingTransition->command == ProtectionCommandKind::Reattach && record_.pendingStage->stage == StageKind::Persist;
    const auto liveOnlineReload = initialized_ && journalReloadPending_ && !pendingModeDecision_ &&
        record_.phase == ProtectionPhase::OnlineProtected && !retainsReconnectProtection(record_) &&
        ((!record_.pendingStage && !record_.pendingTransition) || metadataOnlyOnlineStage)
        ? std::optional<JournalRecord>{record_} : std::nullopt;
    // Metadata/IPC reconciliation can settle the prior episode outside this
    // function. A later unrelated recovery must not inherit that old origin.
    if (initialized_ && !journalReloadPending_ && !authorityReadPending_.load(std::memory_order_acquire))
        initializationRecoveryStartedAt_.reset();
    if (!initializationRecoveryStartedAt_) {
        const auto now = config_.cleanupRetryNow();
        initializationRecoveryStartedAt_ = !initialized_ && config_.bootstrapRecoveryStartedAt
            ? std::min(*config_.bootstrapRecoveryStartedAt, now) : now;
    }
    const auto startupRemainingMilliseconds = [this] {
        const auto deadline = *initializationRecoveryStartedAt_ + std::chrono::milliseconds(NormalUnreadyWindowMilliseconds);
        const auto now = config_.cleanupRetryNow();
        return now >= deadline ? std::uint64_t{0U} : static_cast<std::uint64_t>(
            std::min<std::int64_t>(NormalUnreadyWindowMilliseconds,
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count()));
    };
    const auto carriedStartupRequest = initialized_ && journalReloadPending_ &&
        record_.mode == ProtectionMode::Normal && retainsReconnectProtection(record_) && record_.recoveryDeadlineElapsedMs
        ? std::optional<JournalRecord>{record_} : std::nullopt;
    const auto publish = std::shared_ptr<void>(nullptr, [this](void*) {
        publishFastSnapshotLocked();
        if (!journalReloadPending_ && (!authorityReadPending_.load(std::memory_order_acquire) ||
                normalReconnectReleased_ || ownerReleaseCleanupPending_ || windowsProtectionOwnerStopRequested(record_) ||
                windowsProtectionMaintenanceReleaseRequested(record_)))
            initializationRecoveryStartedAt_.reset();
    });
    // The main journal and the external relogon receipt form one admission
    // authority. A successful main-record read or metadata repair cannot thaw
    // native reconciliation while the separate receipt is still unknown.
    const bool metadataAlreadyInProgress = metadataReattachInProgress_.load(std::memory_order_acquire);
    const auto preserveMetadataBarrier = std::shared_ptr<void>(nullptr, [this, metadataAlreadyInProgress](void*) {
        metadataReattachInProgress_.store(metadataAlreadyInProgress, std::memory_order_release);
    });
    metadataReattachInProgress_.store(true, std::memory_order_release);
    setAuthorityReadPendingLocked(true);
    const auto externalAuthorityValidated = [this, metadataAlreadyInProgress] {
        metadataReattachInProgress_.store(metadataAlreadyInProgress, std::memory_order_release);
        if (!metadataAlreadyInProgress) setAuthorityReadPendingLocked(false);
    };
    // This independent leaf is read before any mode/selector restoration. A
    // journal writer may have been stopped between reservation and publication.
    const auto authority = readWindowsBootstrapProtectionAuthority(store_);
    const auto& loaded = authority.state;
    const auto& ownerStop = authority.ownerStop;
    if (!authority.authenticated()) {
        // Neither absence of Stop nor the current request is proven until all
        // authority reads succeed. Keep native policy and an existing live
        // monotonic lease untouched; retry the whole authenticated read.
        // Runtime observation may reconcile coexistence policy, so suspend it
        // before even asking for the current native projection.
        setAuthorityReadPendingLocked(true);
        observation_ = native_.observeProtection();
        if (!initialized_) {
            record_ = initialRecordLocked(WindowsProtectionObservation{
                .state = WindowsProtectionObservedState::LegacyProtected, .preexistingGuard = true}, native_.trustedClock());
            record_.phase = ProtectionPhase::RecoveryProtected;
            stamp_ = loaded.stamp;
        }
        initialized_ = true;
        journalAuthorityValid_ = false;
        journalReloadPending_ = true;
        lastStorageError_ = loaded.loaded() || loaded.error == WindowsProtectionStateStoreError::NotFound
            ? ownerStop.error : loaded.error;
        lastError_ = ProtectionError::RecoveryRequired;
        return snapshotLocked(lastError_, lastStorageError_);
    }
    const bool replayPendingMode = pendingModeDecision_ && loaded.loaded() &&
        loaded.record->owner == pendingModeDecision_->record.owner &&
        loaded.record->generation.machineSessionId == pendingModeDecision_->record.generation.machineSessionId &&
        loaded.record->generation.value <= pendingModeDecision_->record.generation.value &&
        !authority.ownerStopRequested();
    const bool deferPendingMode = replayPendingMode && !allowBlockingRecovery && record_.mode == ProtectionMode::Normal &&
        normalConnectDeadlineTicks_.load(std::memory_order_acquire) > 0;
    normalReconnectReleased_ = false;
    normalTerminalReleaseDurable_.store(false, std::memory_order_release);
    if (!replayPendingMode) pendingModeDecision_.reset();
    const bool restoreOwnerStop = loaded.loaded() && ownerStop.tombstone &&
        ownerStop.tombstone->matches(*loaded.record);
    journalAuthorityValid_ = loaded.loaded();
    journalReloadPending_ = false;
    if (loaded.loaded() || restoreOwnerStop) {
        record_ = restoreOwnerStop ? ownerStop.tombstone->releasedRecord : *loaded.record;
        const bool retiredProfile = (record_.phase == ProtectionPhase::IdleOpen && !record_.resumeSelection &&
            record_.lastError == ProtectionError::ProfileExpired) || signedValidityRenewalPending(record_);
        automaticRestoreFailure_ = (retiredProfile || (!windowsBootstrapProtectionHasNoConnectionRequest(record_) &&
            protectionHasAutomaticRestoreAttempt(record_)))
            ? (record_.lastError == ProtectionError::None ? ProtectionError::RecoveryRequired : record_.lastError)
            : ProtectionError::None;
        reconnectEpoch_ = {};
        const bool normalTerminal = windowsProtectionNormalTerminalRelease(record_);
        if (normalTerminal) {
            normalReconnectReleased_ = true;
            normalTerminalReleaseDurable_.store(true, std::memory_order_release);
        }
        if ((!restoreOwnerStop && retainsReconnectProtection(record_)) || normalTerminal) {
            if (record_.pendingTransition &&
                record_.pendingTransition->command == ProtectionCommandKind::DisconnectProtected &&
                record_.pendingTransition->releaseReason == ProtectionReleaseReason::AdministrativeRecovery)
                reconnectEpoch_ = record_.generation;
            std::uint64_t lastOnline = 0U;
            for (std::size_t i = 0U; i < record_.idempotencyReceiptCount; ++i) {
                const auto& receipt = record_.idempotencyReceipts[i];
                if (receipt.completed && receipt.result == ProtectionError::None &&
                    receipt.command == ProtectionCommandKind::ObserveConnection && receipt.deadlineElapsedMs == 0U)
                    lastOnline = std::max(lastOnline, receipt.generation.value);
            }
            for (std::size_t i = 0U; i < record_.idempotencyReceiptCount; ++i) {
                const auto& receipt = record_.idempotencyReceipts[i];
                if (receipt.command == ProtectionCommandKind::DisconnectProtected && receipt.completed &&
                    receipt.generation.value > lastOnline &&
                    receipt.deadlineElapsedMs == (normalTerminal ? ReleasedReconnectDeadline : RetainedReconnectDeadline) &&
                    receipt.generation.value > reconnectEpoch_.value)
                    reconnectEpoch_ = receipt.generation;
            }
        }
        config_.machineSessionId = record_.generation.machineSessionId;
        stamp_ = loaded.stamp;
        initialized_ = true;
        ownerAuthority_.store(std::make_shared<const WindowsProtectionCoordinatorSnapshot>(snapshotLocked(ProtectionError::None)), std::memory_order_release);
        lastStorageError_ = WindowsProtectionStateStoreError::None;
        lastError_ = ProtectionError::None;
        if (const auto normalized = normalTerminal ? std::nullopt : normalizeWindowsProtectionMaintenanceRelease(record_);
            normalized && digestJournalRecord(*normalized) != digestJournalRecord(record_)) {
            const auto saved = saveRecord(*normalized, stamp_);
            if (!saved.saved()) {
                journalReloadPending_ = true;
                return snapshotLocked(ProtectionError::RecoveryRequired, saved.error);
            }
            record_ = *normalized;
            stamp_ = saved.stamp;
        }
        if (restoreOwnerStop && !normalTerminal) {
            journalAuthorityValid_ = false;
            // This authenticated independent release retires its own latch;
            // it grants no connection/reconciliation authority from relogon.
            metadataReattachInProgress_.store(metadataAlreadyInProgress, std::memory_order_release);
            return initializeOwnerStopLocked();
        }
        if (restoreOwnerStop && normalTerminal && stamp_ && stamp_->recordDigest != digestJournalRecord(record_)) {
            // The terminal leaf won a race with the main journal. Complete
            // the authenticated open-only cleanup before any retry.
            return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
        }
        if (completedOwnerRelease(record_) && lastExplicitOwnerStopGeneration(record_) != record_.generation) {
            // Older schema-3 bytes already certify an ended explicit/legacy
            // Release. Pin their revocation before cleanup or any new Start
            // can supersede that exact-current-generation receipt. This is
            // negative authority only and asserts no native clean proof.
            const auto migrated = migrateCompletedOwnerStopMarkerLocked();
            if (migrated != ProtectionError::None) return snapshotLocked(migrated, lastStorageError_);
        }
        if (carriedStartupRequest && carriedStartupRequest->generation == record_.generation &&
            carriedStartupRequest->owner == record_.owner &&
            !record_.pendingTransition && !record_.pendingStage &&
            record_.phase == ProtectionPhase::OnlineProtected) {
            // Same-generation reattach-read reservation may still be only in
            // RAM after a failed write. Its first authenticated live budget
            // survives reloading the older Online bytes.
            record_ = *carriedStartupRequest;
        }
        if (carriedStartupRequest && carriedStartupRequest->owner == record_.owner &&
            carriedStartupRequest->generation.machineSessionId == record_.generation.machineSessionId &&
            record_.generation.value != (std::numeric_limits<std::uint64_t>::max)() &&
            carriedStartupRequest->generation.value == record_.generation.value + 1U &&
            carriedStartupRequest->generationFloor == record_.generation.value &&
            !record_.pendingTransition && !record_.pendingStage &&
            record_.phase == ProtectionPhase::OnlineProtected && normalUnreadyDeadline_ &&
            normalConnectDeadlineTicks_.load(std::memory_order_acquire) > 0) {
            // The first startup reservation may exist only in RAM while its
            // predecessor Online journal remains durable. Reuse that admitted
            // lease before requiring a fresh clock sample; retain the loaded
            // generation/phase so the same reservation is still retried below.
            record_.clockAnchor = carriedStartupRequest->clockAnchor;
            record_.recoveryDeadlineElapsedMs = carriedStartupRequest->recoveryDeadlineElapsedMs;
        }
        // load() has already authenticated the old bytes against the durable
        // floor. Only now may an implicit legacy default be migrated.
        const auto effectiveMode = effectiveProtectionMode(record_);
        const bool migrateMode = record_.schema != ProtectionJournalSchema || record_.mode != effectiveMode;
        if (migrateMode) {
            record_.schema = ProtectionJournalSchema;
            record_.mode = effectiveMode;
            record_.modeExplicitlyChosen = effectiveMode == ProtectionMode::Strict;
        }
        if (windowsProtectionOwnerStopRequested(record_) || windowsProtectionMaintenanceReleaseRequested(record_)) {
            metadataReattachInProgress_.store(metadataAlreadyInProgress, std::memory_order_release);
            return initializeOwnerStopLocked();
        }
        if (!startupRestoreGeneration_ && record_.crash.markerOpen && retainsReconnectProtection(record_)) {
            auto interrupted = record_;
            recordInterruptedProtectionStart(interrupted, native_.trustedClock());
            const auto saved = saveRecord(interrupted, stamp_);
            if (saved.stamp) stamp_ = saved.stamp;
            if (!saved.saved()) {
                journalReloadPending_ = true;
                return snapshotLocked(ProtectionError::RecoveryRequired, saved.error);
            }
            record_ = std::move(interrupted);
        }
        if (record_.phase == ProtectionPhase::SafeModeProtected &&
            nextSafeModeAttempt_ == std::chrono::steady_clock::time_point{}) {
            const auto now = native_.trustedClock();
            const auto elapsed = now.trusted && now.bootIdDigest == record_.clockAnchor.bootIdDigest &&
                now.bootElapsedMs >= record_.clockAnchor.bootElapsedMs
                    ? now.bootElapsedMs - record_.clockAnchor.bootElapsedMs : 0U;
            const auto remaining = SafeModeRetryMilliseconds - std::min(SafeModeRetryMilliseconds, elapsed);
            nextSafeModeAttempt_ = config_.cleanupRetryNow() + std::chrono::milliseconds(remaining);
        }
        if (record_.pendingTransition && record_.pendingTransition->command == ProtectionCommandKind::SetMode) {
            // A mode publication is not Stop. Recover its target connection
            // state before bootstrap interprets incomplete preference stages.
            // Idle preferences stay open; active targets remain requested.
            record_.phase = record_.pendingTransition->targetPhase;
            record_.pendingTransition.reset(); record_.pendingStage.reset();
            record_.lastError = ProtectionError::None;
            const auto saved = saveRecord(record_, stamp_);
            if (!saved.saved()) {
                if (saved.stamp) stamp_ = saved.stamp;
                journalReloadPending_ = true;
                return snapshotLocked(ProtectionError::RecoveryRequired, saved.error);
            }
            stamp_ = saved.stamp;
        }
        const bool idleOwnershipMetadata = record_.pendingTransition &&
            record_.pendingTransition->command == ProtectionCommandKind::Acquire &&
            record_.phase == ProtectionPhase::IdleOpen && record_.pendingTransition->targetPhase == ProtectionPhase::IdleOpen &&
            record_.pendingTransition->waitingFor == StageKind::Persist && !retainsReconnectProtection(record_) &&
            !record_.legacyUnmanagedSession && !record_.pause && !record_.resumeSelection && !record_.recoveryDeadlineElapsedMs;
        if (record_.pendingTransition &&
            (record_.pendingTransition->command == ProtectionCommandKind::Reattach || idleOwnershipMetadata)) {
            // The journal read authenticates this already persisted metadata
            // stage, including a preliminary idle owner acquisition. Complete
            // it without a native effect or another owner/generation change
            // before validating separate metadata authority. Acquire alone
            // grants no connection request and cannot resume its lost caller.
            if (!record_.pendingStage || record_.pendingStage->stage != StageKind::Persist)
                return snapshotLocked(ProtectionError::RecoveryRequired);
            ProtectionCommand committed{.kind = ProtectionCommandKind::PersistenceCommitted};
            committed.persistenceAck = PersistenceAcknowledgement{.expected = record_.generation,
                .stage = StageKind::Persist, .recordDigest = digestJournalRecord(record_), .committed = true};
            const auto completed = reduceProtection(record_, committed, native_.trustedClock());
            if (completed.error != ProtectionError::None || completed.effectCount != 0U ||
                completed.record.pendingStage || completed.record.pendingTransition ||
                completed.record.owner != record_.owner || completed.record.generation != record_.generation ||
                completed.record.mode != record_.mode || completed.record.phase != record_.phase)
                return snapshotLocked(ProtectionError::RecoveryRequired);
            const auto saved = saveRecord(completed.record, stamp_);
            if (!saved.saved()) {
                if (saved.stamp) stamp_ = saved.stamp;
                journalReloadPending_ = true;
                return snapshotLocked(ProtectionError::RecoveryRequired, saved.error);
            }
            record_ = completed.record;
            stamp_ = saved.stamp;
        }
        if (completedNormalRequestRelease(record_)) {
            normalTerminalReleaseDurable_.store(true, std::memory_order_release);
            for (std::size_t i = 0U; i < record_.idempotencyReceiptCount; ++i) {
                const auto& receipt = record_.idempotencyReceipts[i];
                if (receipt.command == ProtectionCommandKind::DisconnectProtected && receipt.completed &&
                    receipt.deadlineElapsedMs == ReleasedReconnectDeadline && receipt.generation.value > reconnectEpoch_.value)
                    reconnectEpoch_ = receipt.generation;
            }
            normalReconnectReleased_ = true;
        }
        const bool preserveLiveOnline = [&] {
            if (!liveOnlineReload || record_.owner != liveOnlineReload->owner ||
                record_.generation != liveOnlineReload->generation || record_.mode != liveOnlineReload->mode ||
                record_.phase != ProtectionPhase::OnlineProtected || retainsReconnectProtection(record_) ||
                record_.pendingStage || record_.pendingTransition || !stamp_ ||
                stamp_->recordDigest != digestJournalRecord(record_) ||
                terminalNormalInterrupt_.load(std::memory_order_acquire) ||
                nativeInterruptionPending_.load(std::memory_order_acquire)) return false;
            const auto ready = native_.readinessEvidence();
            return ready.engineAccepted && ready.nativeHandshakeFresh && (!ready.peerRxRequired || ready.peerRxObserved);
        }();
        if (preserveLiveOnline) {
            // This is metadata/read reconciliation in the live process, not
            // a crash. Positive exact Online authority also retires a lease
            // reserved by a child mutation that never reached the journal.
            normalUnreadyDeadline_.reset(); normalLeaseAuthority_.reset(); unknownReadinessSince_.reset();
            retireNormalDeadlineLocked();
        }
        if (!preserveLiveOnline && record_.mode == ProtectionMode::Normal && !record_.recoveryDeadlineElapsedMs &&
            !zeroPrincipal(record_.owner) &&
            (record_.phase == ProtectionPhase::OnlineProtected || record_.phase == ProtectionPhase::ConnectingProtected)) {
            // An interrupted fail-open retry carries intent without a lease.
            // Restart cannot turn that absence into fresh blocking authority.
            if (retainsReconnectProtection(record_))
                return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
            // A missing startup ledger does not start another 45 seconds when
            // a read eventually recovers. Bind the first recovery attempt's
            // remaining monotonic budget to one checked boot-clock sample.
            const bool liveLease = normalUnreadyDeadline_ &&
                normalConnectDeadlineTicks_.load(std::memory_order_acquire) > 0;
            const auto deadline = liveLease ? *normalUnreadyDeadline_ : *initializationRecoveryStartedAt_ +
                std::chrono::milliseconds(NormalUnreadyWindowMilliseconds);
            if (config_.cleanupRetryNow() >= deadline)
                return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
            const auto clock = native_.trustedClock();
            const auto remaining = static_cast<std::uint64_t>(std::max<std::int64_t>(0,
                std::chrono::duration_cast<std::chrono::milliseconds>(deadline - config_.cleanupRetryNow()).count()));
            if (remaining == 0U)
                return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
            if (!clock.trusted || isZeroDigest(clock.bootIdDigest) ||
                clock.bootElapsedMs > (std::numeric_limits<std::uint64_t>::max)() - remaining) {
                if (!liveLease)
                    return releaseNormalInternetLocked(ProtectionReleaseReason::ClockUntrusted, ProtectionError::ClockUntrusted);
                journalReloadPending_ = true;
                return snapshotLocked(ProtectionError::RecoveryRequired, lastStorageError_);
            }
            record_.clockAnchor = clock;
            record_.recoveryDeadlineElapsedMs = clock.bootElapsedMs + remaining;
            if (!liveLease) normalUnreadyDeadline_ = deadline;
            normalLeaseAuthority_ = record_;
            if (!publishNormalDeadlineLocked(*normalUnreadyDeadline_))
                return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
        }
        if (record_.mode == ProtectionMode::Normal && retainsReconnectProtection(record_) &&
            record_.recoveryDeadlineElapsedMs && !reconnectWindowValidLocked() &&
            !isNewStartupBoot(startupRestoreBoot_, native_.trustedClock(), record_.clockAnchor))
            return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
        // An unresolved owner reattach cannot reserve a newer connection
        // generation or restore native protection. Authenticate it before
        // converting an old Online record into the requested recovery ledger.
        publishFastSnapshotLocked();
        const bool reattachValid = native_.validateUserReattach(record_);
        if (adoptFastOwnerReleaseLocked()) return snapshotLocked(ProtectionError::None, lastStorageError_);
        if (!reattachValid || native_.userReattachRetryIntent() || native_.userReattachAuthorityUncertain()) {
            lastError_ = ProtectionError::RecoveryRequired;
            {
                // An authenticated unapplied reattach Intent also leaves the
                // old connection authoritative. Metadata admission refusal is
                // never Stop: retain its native policy and original budget
                // until an authenticated caller completes the metadata retry.
                if (carriedStartupRequest && carriedStartupRequest->owner == record_.owner &&
                    carriedStartupRequest->generation.machineSessionId == record_.generation.machineSessionId &&
                    (carriedStartupRequest->generation == record_.generation ||
                        (record_.generation.value != (std::numeric_limits<std::uint64_t>::max)() &&
                            carriedStartupRequest->generation.value == record_.generation.value + 1U &&
                            carriedStartupRequest->generationFloor == record_.generation.value))) {
                    record_.clockAnchor = carriedStartupRequest->clockAnchor;
                    record_.recoveryDeadlineElapsedMs = carriedStartupRequest->recoveryDeadlineElapsedMs;
                }
                // The main journal still authenticates its existing request.
                // Persist its first same-generation requested ledger while
                // the separate receipt is unreadable; no owner/generation or
                // native authority is advanced by this read uncertainty.
                if (!preserveLiveOnline && record_.mode == ProtectionMode::Normal &&
                    (retainsReconnectProtection(record_) || record_.phase == ProtectionPhase::OnlineProtected ||
                        record_.phase == ProtectionPhase::ConnectingProtected)) {
                    const auto clock = native_.trustedClock();
                    const bool liveLease = normalUnreadyDeadline_ &&
                        normalConnectDeadlineTicks_.load(std::memory_order_acquire) > 0;
                    if (!liveLease && (!clock.trusted || isZeroDigest(clock.bootIdDigest) ||
                        (record_.recoveryDeadlineElapsedMs &&
                            (clock.bootIdDigest != record_.clockAnchor.bootIdDigest ||
                                clock.bootElapsedMs < record_.clockAnchor.bootElapsedMs))))
                        return releaseNormalInternetLocked(ProtectionReleaseReason::ClockUntrusted, ProtectionError::ClockUntrusted);
                    if (!record_.recoveryDeadlineElapsedMs) {
                        if (!clock.trusted || isZeroDigest(clock.bootIdDigest) ||
                            clock.bootElapsedMs > (std::numeric_limits<std::uint64_t>::max)() - NormalUnreadyWindowMilliseconds) {
                            if (!liveLease)
                                return releaseNormalInternetLocked(ProtectionReleaseReason::ClockUntrusted, ProtectionError::ClockUntrusted);
                            // There is no new boot-clock authority to persist.
                            // Keep only the already admitted monotonic lease;
                            // publishing a retained record without its budget
                            // would let a future process invent another one.
                            setAuthorityReadPendingLocked(true);
                            journalReloadPending_ = true;
                            return snapshotLocked(lastError_, lastStorageError_);
                        } else {
                            const auto remaining = liveLease
                                ? static_cast<std::uint64_t>(std::max<std::int64_t>(0,
                                    std::chrono::duration_cast<std::chrono::milliseconds>(
                                        *normalUnreadyDeadline_ - config_.cleanupRetryNow()).count()))
                                : startupRemainingMilliseconds();
                            if (remaining == 0U)
                                return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
                            record_.clockAnchor = clock;
                            record_.recoveryDeadlineElapsedMs = clock.bootElapsedMs + remaining;
                            if (!liveLease) normalUnreadyDeadline_ = *initializationRecoveryStartedAt_ +
                                std::chrono::milliseconds(NormalUnreadyWindowMilliseconds);
                        }
                    }
                    if (!normalUnreadyDeadline_) {
                        const auto remaining = *record_.recoveryDeadlineElapsedMs > clock.bootElapsedMs
                            ? std::min(*record_.recoveryDeadlineElapsedMs - clock.bootElapsedMs, NormalUnreadyWindowMilliseconds) : 0U;
                        normalUnreadyDeadline_ = config_.cleanupRetryNow() + std::chrono::milliseconds(remaining);
                    }
                    if (!retainsReconnectProtection(record_)) {
                        // Update current-generation receipts in place: adding
                        // another receipt at the same generation would leave
                        // the prior Online receipt winning the latest tie.
                        bool marked = false;
                        for (std::size_t i = 0; i < record_.idempotencyReceiptCount; ++i) {
                            auto& receipt = record_.idempotencyReceipts[i];
                            if (receipt.completed && receipt.generation == record_.generation) {
                                receipt.deadlineElapsedMs = RetainedReconnectDeadline;
                                marked = true;
                            }
                        }
                        if (!marked) {
                            const auto text = "reattach-read-request:" + std::to_string(record_.generation.value);
                            const IdempotencyReceipt receipt{.idempotency = {
                                .keyDigest = digestText(text, 47U), .requestDigest = digestJournalRecord(record_)},
                                .generation = record_.generation, .command = ProtectionCommandKind::ConnectIntent,
                                .deadlineElapsedMs = RetainedReconnectDeadline, .completed = true};
                            if (!retainProtectionReceipt(record_, receipt))
                                return snapshotLocked(ProtectionError::RecoveryRequired, lastStorageError_);
                        }
                        record_.phase = ProtectionPhase::DisconnectedProtected;
                        const auto saved = saveRecord(record_, stamp_);
                        if (saved.stamp) stamp_ = saved.stamp;
                    }
                    normalLeaseAuthority_ = record_;
                    if (normalUnreadyDeadline_) (void)publishNormalDeadlineLocked(*normalUnreadyDeadline_);
                }
                setAuthorityReadPendingLocked(true);
                journalReloadPending_ = true;
                return snapshotLocked(lastError_, lastStorageError_);
            }
        }
        if (record_.mode == ProtectionMode::Normal && normalUnreadyDeadline_ &&
            config_.cleanupRetryNow() >= *normalUnreadyDeadline_)
            return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
        if (preserveLiveOnline) {
            // Observe while reconciliation is still physically fenced; lifting
            // that fence is the only authority change this recovery needs.
            observation_ = native_.observeProtection();
            externalAuthorityValidated();
            rememberNormalOnlineReadinessAuthorityLocked();
            return snapshotLocked(ProtectionError::None, lastStorageError_);
        }
        externalAuthorityValidated();
        observation_ = native_.observeProtection();
        if (replayPendingMode) {
            // An admitted preference remains immutable, but both durable
            // authority sources must be authenticated before replaying any
            // native effect of its suspended reducer stage.
            if (deferPendingMode) return snapshotLocked(lastError_, lastStorageError_);
            return persistAndRunEffectsLocked(*pendingModeDecision_, true);
        }
        if (record_.legacyUnmanagedSession && record_.mode == ProtectionMode::Normal &&
            (record_.phase == ProtectionPhase::IdleOpen || record_.phase == ProtectionPhase::DisconnectedProtected) &&
            !record_.pendingTransition && !record_.pendingStage) {
            // Older unmanaged Normal journals use this durable request flag.
            // They cannot accept protected reconnect or a global guard, but
            // their selected policy remains requested across a service crash.
            publishFastSnapshotLocked();
            if (config_.startupRecovery && !startupRecoveryComplete_) {
                const auto recovered = config_.startupRecovery();
                startupRecoveryComplete_ = recovered == ProtectionError::None;
                if (adoptFastOwnerReleaseLocked()) return snapshotLocked(ProtectionError::None, lastStorageError_);
                if (!startupRecoveryComplete_) return snapshotLocked(recovered, lastStorageError_);
            }
            const auto configured = configureNativeProtectionMode(ProtectionMode::NoBlocking);
            if (configured != ProtectionError::None) return snapshotLocked(configured, lastStorageError_);
            const auto begun = native_.beginConnectionProtection();
            if (adoptFastOwnerReleaseLocked()) return snapshotLocked(ProtectionError::None, lastStorageError_);
            observation_ = native_.observeProtection();
            lastError_ = begun;
            return snapshotLocked(begun, lastStorageError_);
        }
        ProtectionError startupRequestError = ProtectionError::None;
        if (!retainsReconnectProtection(record_) && !zeroPrincipal(record_.owner) &&
            !record_.pendingTransition && !record_.pendingStage &&
            (record_.phase == ProtectionPhase::OnlineProtected || record_.phase == ProtectionPhase::ConnectingProtected ||
                (record_.mode == ProtectionMode::NoBlocking && record_.legacyUnmanagedSession && record_.phase == ProtectionPhase::IdleOpen))) {
            // Online is still a requested connection. A service crash makes
            // the VPN unavailable; it cannot silently convert that authority
            // into Stop, including before selectors are configured later.
            // Reuse the request ledger without resuming any engine/profile.
            const bool carriedStartupBudget = record_.mode == ProtectionMode::Normal && record_.recoveryDeadlineElapsedMs.has_value();
            const auto now = carriedStartupRequest ? carriedStartupRequest->clockAnchor :
                carriedStartupBudget ? record_.clockAnchor : native_.trustedClock();
            if (record_.mode == ProtectionMode::Normal && (!now.trusted || isZeroDigest(now.bootIdDigest) ||
                    (!carriedStartupBudget && now.bootElapsedMs >
                        (std::numeric_limits<std::uint64_t>::max)() - NormalUnreadyWindowMilliseconds)))
                return releaseNormalInternetLocked(ProtectionReleaseReason::ClockUntrusted, ProtectionError::ClockUntrusted);
            if (record_.generation.value == (std::numeric_limits<std::uint64_t>::max)())
                return snapshotLocked(ProtectionError::Overflow);
            auto requested = record_;
            const auto before = digestJournalRecord(requested);
            ++requested.generation.value;
            requested.generationFloor = requested.generation.value - 1U;
            requested.phase = requested.mode == ProtectionMode::NoBlocking
                ? ProtectionPhase::IdleOpen : ProtectionPhase::DisconnectedProtected;
            requested.clockAnchor = now;
            requested.recoveryDeadlineElapsedMs = requested.mode == ProtectionMode::Normal
                ? carriedStartupBudget ? record_.recoveryDeadlineElapsedMs :
                    std::optional<std::uint64_t>{now.bootElapsedMs + NormalUnreadyWindowMilliseconds} : std::nullopt;
            if (carriedStartupRequest && carriedStartupRequest->owner == requested.owner &&
                carriedStartupRequest->generation == requested.generation &&
                carriedStartupRequest->generationFloor == record_.generation.value) {
                // Retrying the same authenticated Online reservation is not
                // another reconnect. Keep its first budget when journal IO
                // recovers, including if that repair is followed by a crash.
                requested.clockAnchor = carriedStartupRequest->clockAnchor;
                requested.recoveryDeadlineElapsedMs = carriedStartupRequest->recoveryDeadlineElapsedMs;
            }
            requested.lastError = ProtectionError::None;
            IdempotencyReceipt restored{.idempotency = {
                    .keyDigest = digestText("startup-request:" + std::to_string(requested.generation.value), 41U), .requestDigest = before},
                .generation = requested.generation,
                .command = requested.legacyUnmanagedSession ? ProtectionCommandKind::Acquire : ProtectionCommandKind::ConnectIntent,
                .result = ProtectionError::None, .deadlineElapsedMs = RetainedReconnectDeadline, .completed = true};
            if (!retainProtectionReceipt(requested, restored))
                return snapshotLocked(ProtectionError::RecoveryRequired);
            const auto saved = saveRecord(requested, stamp_);
            if (!saved.saved()) {
                if (saved.stamp) stamp_ = saved.stamp;
                journalReloadPending_ = true;
                // A readback failure can follow an already durable startup
                // reservation. Keep its exact stamp/request and first budget
                // for terminal compare-stamp repair, while the native fence
                // continues to forbid every restoration effect below.
                record_ = requested;
                if (saved.authorityReadFailed) {
                    lastError_ = ProtectionError::RecoveryRequired; lastStorageError_ = saved.error;
                    return snapshotLocked(lastError_, saved.error);
                }
                startupRequestError = storageToProtection(saved.error);
                lastError_ = startupRequestError; lastStorageError_ = saved.error;
                // The authenticated Online record already owns this request.
                // Failure to publish its crash recovery ledger cannot leave
                // it unguarded: continue through the same bounded native
                // recovery below, with the original in-process lease.
            } else {
                record_ = requested; stamp_ = saved.stamp;
            }
            reconnectEpoch_ = {};
        }
        if (record_.mode == ProtectionMode::Normal && retainsReconnectProtection(record_) && !reconnectWindowValidLocked())
            return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
        if (retainsReconnectProtection(record_)) {
            if (record_.mode == ProtectionMode::Normal) {
                // The second authenticated load can recover after bootstrap's
                // first read failed. Publish the original remaining lease
                // before the selector recovery callback can install any block.
                if (!ensureNormalReconnectDeadlineLocked(record_))
                    return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
            }
            // Stop must remain discoverable and independent of a slow startup
            // callback in every mode, including Strict and selected NoBlocking.
            // Normal's finite lease has already been published above.
            publishFastSnapshotLocked();
            if (record_.mode == ProtectionMode::Normal && !allowBlockingRecovery) {
                // The timer must remain free to execute this lease. The
                // authenticated record is now discoverable; an explicit
                // admitted Connect worker may resume its native recovery.
                journalReloadPending_ = true;
                return snapshotLocked(ProtectionError::RecoveryRequired, lastStorageError_);
            }
            if (config_.startupRecovery && !startupRecoveryComplete_) {
                const auto recovered = config_.startupRecovery();
                startupRecoveryComplete_ = recovered == ProtectionError::None;
                nextStartupRecoveryRetry_ = config_.cleanupRetryNow() + std::chrono::seconds(5);
                if (adoptFastOwnerReleaseLocked()) return snapshotLocked(ProtectionError::None, lastStorageError_);
                if (record_.mode == ProtectionMode::Normal && !reconnectWindowValidLocked())
                    return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
                if (!startupRecoveryComplete_) {
                    observation_ = native_.observeProtection();
                    lastError_ = recovered;
                    return snapshotLocked(recovered, lastStorageError_);
                }
            }
        }
        const auto startupMode = record_.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(record_)
            ? ProtectionMode::NoBlocking : record_.mode;
        if (const auto configured = configureNativeProtectionMode(startupMode); configured != ProtectionError::None)
            return nativeFailedRecoveryLocked(configured);
        if (migrateMode) {
            const auto saved = saveRecord(record_, stamp_);
            if (!saved.saved()) return nativeFailedRecoveryLocked(storageToProtection(saved.error));
            stamp_ = saved.stamp;
        }
        observation_ = native_.observeProtection();
        if (staleStartupHistory(record_) && windowsProtectionOpenAdmissionAllowed(ProtectionMode::NoBlocking, observation_))
            return snapshotLocked(ProtectionError::None);
        if (retainsReconnectProtection(record_)) {
            if (record_.mode == ProtectionMode::Normal && !reconnectWindowValidLocked())
                return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
            if (record_.mode == ProtectionMode::Normal) {
                if (!ensureNormalReconnectDeadlineLocked(record_))
                    return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
            }
            return retainReconnectFailureLocked(startupRequestError);
        }
        if (record_.mode == ProtectionMode::NoBlocking &&
            (record_.phase != ProtectionPhase::IdleOpen || record_.pendingStage || record_.pendingTransition ||
                observation_.legacyV1Journal || observation_.nativeOwnedGuard || observation_.preexistingGuard))
            return releaseNormalInternetLocked(ProtectionReleaseReason::ServiceStop, ProtectionError::None);
        // A clean disconnected owner grants no lease to the previous boot.
        // Refresh only after all native debts are positively proven clean;
        // neither Strict nor protected/pending state is reanchored here.
        const auto cleanClock = native_.trustedClock();
        if (record_.mode != ProtectionMode::Strict && record_.phase == ProtectionPhase::IdleOpen &&
            !completedNormalRequestRelease(record_) &&
            !record_.pendingStage && !record_.pendingTransition && !record_.pause &&
            windowsProtectionOpenAdmissionAllowed(record_.mode, observation_) && native_.cleanHandoffNativeProof() &&
            !zeroPrincipal(record_.owner) && cleanClock.trusted && !isZeroDigest(cleanClock.bootIdDigest) &&
            (record_.clockAnchor.bootIdDigest != cleanClock.bootIdDigest ||
                cleanClock.bootElapsedMs < record_.clockAnchor.bootElapsedMs || record_.resumeSelection ||
                record_.recoveryDeadlineElapsedMs || record_.crash.markerOpen || record_.crash.incompleteRiskyStarts != 0U)) {
            auto refreshed = record_;
            refreshed.clockAnchor = cleanClock; refreshed.resumeSelection.reset();
            refreshed.recoveryDeadlineElapsedMs.reset(); refreshed.crash = {};
            const auto saved = saveRecord(refreshed, stamp_);
            if (!saved.saved()) return snapshotLocked(ProtectionError::RecoveryRequired, saved.error);
            record_ = std::move(refreshed); stamp_ = saved.stamp;
        }
        if (native_.hasUserScopes() && zeroPrincipal(record_.owner) &&
            windowsProtectionOpenAdmissionAllowed(record_.mode, observation_) && native_.cleanHandoffNativeProof()) {
            // Older maintenance completed a verified cleanup at G=floor, but
            // published no handoff receipt. Fence that completed generation and
            // durably publish G+1 before admitting any new owner. Never repair
            // dirty, pending, Strict, or unproven empty-owner state.
            const auto now = native_.trustedClock();
            auto handoff = normalizeWindowsUserMaintenanceHandoff(record_, true, true);
            if (!handoff && record_.mode != ProtectionMode::Strict &&
                record_.lastError == ProtectionError::None && !record_.resumeSelection &&
                !record_.crash.markerOpen && canWindowsUserIdleHandoff(record_, true, true) &&
                record_.clockAnchor.trusted && !isZeroDigest(record_.clockAnchor.bootIdDigest) &&
                now.bootIdDigest != record_.clockAnchor.bootIdDigest) {
                // A previously canonical handoff can survive an OS reboot
                // without acquiring an owner. Rebind only its clean release
                // record's clock; keep its existing generation and floor.
                handoff = record_;
            }
            if (handoff && now.trusted && !isZeroDigest(now.bootIdDigest)) {
                // A clean unowned release grants no old session/clock lease.
                // Bind the new owner generation to this service boot only.
                handoff->clockAnchor = now;
                const auto saved = saveRecord(*handoff, stamp_);
                if (!saved.saved()) return snapshotLocked(ProtectionError::RecoveryRequired, saved.error);
                record_ = *handoff; stamp_ = saved.stamp;
            }
        }
        if (record_.phase == ProtectionPhase::IdleOpen && !windowsProtectionOpenAdmissionAllowed(record_.mode, observation_)) {
            if (record_.mode != ProtectionMode::Strict)
                return releaseNormalInternetLocked(ProtectionReleaseReason::ServiceStop, ProtectionError::RecoveryRequired);
            record_.phase = ProtectionPhase::RecoveryProtected;
            record_.lastError = ProtectionError::RecoveryRequired;
            const auto saved = saveRecord(record_, stamp_);
            if (!saved.saved()) return snapshotLocked(ProtectionError::RecoveryRequired, saved.error);
            stamp_ = saved.stamp;
            lastError_ = ProtectionError::RecoveryRequired;
            return snapshotLocked(lastError_);
        }
        const auto restartClock = native_.trustedClock();
        if (record_.phase == ProtectionPhase::PausedOpen && record_.pause && restartClock.trusted &&
            restartClock.bootIdDigest == record_.pause->issued.bootIdDigest &&
            restartClock.bootElapsedMs >= record_.pause->issued.bootElapsedMs &&
            restartClock.bootElapsedMs < record_.pause->deadlineElapsedMs)
            return snapshotLocked(ProtectionError::None);
        if (record_.mode != ProtectionMode::Strict &&
            (record_.phase != ProtectionPhase::IdleOpen || record_.pendingStage || record_.pendingTransition)) {
            // Normal's block belongs only to a live service/connection, never
            // to a prior process even within the same OS boot. Reconcile routes
            // and journals before admitting a fresh connection; do not re-arm
            // while waiting up to the old recovery grace period.
            return releaseNormalInternetLocked(ProtectionReleaseReason::ServiceStop, ProtectionError::None);
        }
        if (!zeroPrincipal(record_.owner) && record_.phase != ProtectionPhase::IdleOpen) {
            ProtectionCommand startup{.kind = ProtectionCommandKind::StartupObserved,
                .actor = {.identity = record_.owner, .processOwnerKey = digestText("service-startup", 3U), .authenticated = true},
                .expected = record_.generation,
                .idempotency = {.keyDigest = digestText("startup:" + std::to_string(record_.generation.value), 4U),
                    .requestDigest = digestText("startup-observed:" + std::to_string(record_.generation.value), 5U)}};
            return applyLocked(startup);
        }
        return snapshotLocked(ProtectionError::None);
    }

    if (loaded.error == WindowsProtectionStateStoreError::NotFound) {
        // Absence of the main journal is not absence of a relogon receipt.
        // Validate against a valid, unowned conservative candidate before a
        // native observation can reconcile policy or manufacture new rights.
        record_ = initialRecordLocked(WindowsProtectionObservation{
            .state = WindowsProtectionObservedState::LegacyProtected, .preexistingGuard = true}, native_.trustedClock());
        initialized_ = true;
        if (!native_.validateUserReattach(record_) || native_.userReattachRetryIntent() ||
            native_.userReattachAuthorityUncertain()) {
            journalReloadPending_ = true;
            lastError_ = ProtectionError::RecoveryRequired;
            lastStorageError_ = WindowsProtectionStateStoreError::None;
            return snapshotLocked(lastError_, lastStorageError_);
        }
        if (adoptFastOwnerReleaseLocked()) return snapshotLocked(ProtectionError::None, lastStorageError_);
        externalAuthorityValidated();
        observation_ = native_.observeProtection();
        record_ = initialRecordLocked(observation_, native_.trustedClock());
        const auto startupMode = record_.phase == ProtectionPhase::IdleOpen
            ? ProtectionMode::NoBlocking : record_.mode;
        if (const auto configured = configureNativeProtectionMode(startupMode); configured != ProtectionError::None) {
            initialized_ = true;
            return nativeFailedRecoveryLocked(configured);
        }
        observation_ = native_.observeProtection();
        if (native_.hasUserScopes() && windowsProtectionOpenAdmissionAllowed(record_.mode, observation_) &&
            native_.cleanHandoffNativeProof() && record_.clockAnchor.trusted &&
            !isZeroDigest(record_.clockAnchor.bootIdDigest)) {
            // Store absence is established by the strict reader above. Record
            // this freshly observed clean no-op release as explicit provenance;
            // ordinary admission still requires the existing release receipt.
            if (const auto handoff = initializeWindowsUserIdleHandoff(record_, true, true)) record_ = *handoff;
        }
        auto saved = saveRecord(record_, std::nullopt);
        if (!saved.saved()) {
            initialized_ = true;
            lastStorageError_ = saved.error;
            lastError_ = storageToProtection(saved.error);
            if (saved.authorityReadFailed) return snapshotLocked(ProtectionError::RecoveryRequired, saved.error);
            if (lastError_ == ProtectionError::RecoveryRequired && record_.mode == ProtectionMode::Strict)
                (void)native_.armAndObserveBlock(record_.generation);
            return snapshotLocked(lastError_, saved.error);
        }
        stamp_ = saved.stamp;
        journalAuthorityValid_ = true;
        initialized_ = true;
        lastStorageError_ = WindowsProtectionStateStoreError::None;
        lastError_ = record_.phase == ProtectionPhase::RecoveryProtected ? ProtectionError::RecoveryRequired : ProtectionError::None;
        if (record_.mode == ProtectionMode::NoBlocking &&
            (record_.phase != ProtectionPhase::IdleOpen || observation_.legacyV1Journal ||
                observation_.nativeOwnedGuard || observation_.preexistingGuard))
            return releaseNormalInternetLocked(ProtectionReleaseReason::ServiceStop, ProtectionError::None);
        return snapshotLocked(lastError_);
    }

    initialized_ = true;
    journalReloadPending_ = true;
    lastStorageError_ = loaded.error;
    lastError_ = ProtectionError::RecoveryRequired;
    record_ = initialRecordLocked(WindowsProtectionObservation{.state = WindowsProtectionObservedState::LegacyProtected,
        .preexistingGuard = true}, native_.trustedClock());
    record_.phase = ProtectionPhase::RecoveryProtected;
    // A read error authenticates neither Stop nor a connection. Preserve the
    // bootstrap/native state and retry the journal; do not sweep a potentially
    // newer connection on behalf of an obsolete independent Stop marker.
    stamp_ = loaded.stamp;
    return snapshotLocked(lastError_, lastStorageError_);
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::tick()
{
    // Native opening has priority over every journal/retirement retry, even
    // with a free coordinator. A failed Stop sweep must never queue behind a
    // later blocked writer or the slower cleanup backoff.
    if (fastOwnerReleased_.load(std::memory_order_acquire) && !newerJournalPending_.load(std::memory_order_acquire))
        (void)retryFastOwnerOpening();
    else if (pendingNormalTerminalCertificate_.load(std::memory_order_acquire) ||
        (terminalNormalInterrupt_.load(std::memory_order_acquire) &&
            !normalEmergencyOpened_.load(std::memory_order_acquire)))
        (void)openIndependentPolicy();
    std::unique_lock lock(mutex_, std::try_to_lock);
    if (!lock.owns_lock()) {
        (void)retryPendingNegativePublication();
        if (fastOwnerReleased_.load(std::memory_order_acquire) && !newerJournalPending_.load(std::memory_order_acquire)) {
            if (const auto released = retryFastOwnerOpening()) return *released;
        }
        // The emergency lane must not wait on modeControlMutex_ or the live
        // WFP guard: a stalled arm may own both. A positive lease is atomically
        // claimed as -1; explicit Strict atomically retires it before effects.
        const auto fast = fastSnapshot_.load(std::memory_order_acquire);
        auto deadline = normalConnectDeadlineTicks_.load(std::memory_order_acquire);
        if (fast && fast->initialized && fast->record.mode == ProtectionMode::Normal &&
            (retainsReconnectProtection(fast->record) || fast->record.phase == ProtectionPhase::ConnectingProtected ||
                fast->record.phase == ProtectionPhase::OnlineProtected) && deadline > 0 &&
            config_.cleanupRetryNow().time_since_epoch().count() >= deadline) {
            const auto terminal = normalTerminalRecord(fast->record);
            if (!terminal) return *fast;
            const auto publicationDeadline = std::chrono::steady_clock::now() + WindowsProtectionNegativePublicationWaitBudget;
            std::uint64_t epoch = 0U;
            {
                std::lock_guard authorityLock(authorityMutex_);
                if (!fastOwnerReleased_.load(std::memory_order_acquire))
                    epoch = claimIndependentRelease(deadline, fast->record.generation.value, publicationDeadline);
            }
            if (epoch == 0U) return *fast;
            (void)publishNormalTerminalCertificate(*terminal, fast->stamp, epoch);
            const auto certificateError = waitForNegativePublication(
                publicationDeadline, epoch);
            const auto sweep = completeIndependentRelease(epoch);
            // A Stop may supersede this timer while its native sweep is late.
            // Publish only inside the same epoch boundary used by reset/Start.
            std::lock_guard authorityLock(authorityMutex_);
            std::lock_guard sweepLock(sweepStateMutex_);
            if (sweep.opened && sweep.epoch == releaseEpoch_ && !fastOwnerReleased_.load(std::memory_order_acquire)) {
                auto released = *fast;
                released.record = *terminal;
                released.observation = {.state = WindowsProtectionObservedState::CleanOpen};
                released.error = certificateError == WindowsProtectionStateStoreError::None
                    ? ProtectionError::None : ProtectionError::DurableWriteRequired;
                released.storageError = certificateError;
                fastSnapshot_.store(std::make_shared<const WindowsProtectionCoordinatorSnapshot>(released), std::memory_order_release);
                return released;
            }
        }
        return fast ? *fast : WindowsProtectionCoordinatorSnapshot{};
    }
    if (!initialized_) return snapshotLocked(ProtectionError::Unavailable);
    const auto publish = std::shared_ptr<void>(nullptr, [this](void*) { publishFastSnapshotLocked(); });
    if (pendingOwnerStop_.load(std::memory_order_acquire) ||
        pendingNormalTerminalCertificate_.load(std::memory_order_acquire))
        return retryPendingNegativeAuthorityLocked();
    trackPendingNormalOnlineReadinessLocked();
    // The already admitted monotonic lease remains authority for its terminal
    // deadline even while a later journal/Stop read is unavailable. A reload
    // must neither replenish that lease nor starve its expiry on a free mutex.
    if (record_.mode == ProtectionMode::Normal && normalUnreadyDeadline_ &&
        normalConnectDeadlineTicks_.load(std::memory_order_acquire) > 0 &&
        config_.cleanupRetryNow() >= *normalUnreadyDeadline_ &&
        !fastOwnerReleased_.load(std::memory_order_acquire))
        return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
    if (journalReloadPending_ && !fastOwnerReleased_.load(std::memory_order_acquire)) return initializeLocked(false);
    if (newerJournalPending_.load(std::memory_order_acquire)) return retryOwnerReleaseCleanupLocked(true, false);
    (void)adoptFastOwnerReleaseLocked();
    if (fastOwnerReleased_.load(std::memory_order_acquire) && !fastOwnerRelease_.load(std::memory_order_acquire))
        return snapshotLocked(ProtectionError::CleanupRequired);
    if (record_.mode == ProtectionMode::Normal && !normalReconnectReleased_ &&
        retainsReconnectProtection(record_) && !reconnectWindowValidLocked())
        return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
    if (ownerReleaseCleanupPending_) {
        if (config_.cleanupRetryNow() < nextOwnerReleaseCleanupRetry_) return snapshotLocked(lastError_, lastStorageError_);
        return retryOwnerReleaseCleanupLocked(true, false);
    }
    // The timer is the executor of the independent 45-second release. A slow
    // dependency retry must not occupy that same executor during a live
    // Normal lease; an admitted Connect worker can retry it independently.
    const bool liveNormalLease = record_.mode == ProtectionMode::Normal &&
        normalConnectDeadlineTicks_.load(std::memory_order_acquire) > 0;
    if (config_.startupRecovery && !startupRecoveryComplete_ && !liveNormalLease &&
        config_.cleanupRetryNow() >= nextStartupRecoveryRetry_) {
        startupRecoveryAttempts_ = static_cast<std::uint8_t>(std::min<unsigned>(3U, startupRecoveryAttempts_ + 1U));
        const auto recovered = config_.startupRecovery();
        startupRecoveryComplete_ = recovered == ProtectionError::None;
        if (!startupRecoveryComplete_) {
            lastError_ = recovered;
            nextStartupRecoveryRetry_ = config_.cleanupRetryNow() +
                (startupRecoveryAttempts_ == 1U ? std::chrono::seconds(5) :
                    startupRecoveryAttempts_ == 2U ? std::chrono::seconds(15) : std::chrono::seconds(60));
        }
    }
    // Retry cleanup slowly after the initial burst. A transient driver/service
    // problem may disappear without a service restart; cleanup grants no new
    // blocking authority and the 60-second backoff prevents a busy loop.
    if (record_.mode != ProtectionMode::Strict &&
        (record_.phase == ProtectionPhase::RecoveryProtected || record_.phase == ProtectionPhase::IdleOpen) &&
        normalCleanupRetryAttempts_ != 0U) {
        if (config_.cleanupRetryNow() < nextNormalCleanupRetry_)
            return snapshotLocked(lastError_, lastStorageError_);
        // This is terminal cleanup debt, not a lease to resume an old tunnel.
        // Even a still-valid old selection must never re-arm Normal here.
        return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
    }
    if (zeroPrincipal(record_.owner)) return snapshotLocked(lastError_, lastStorageError_);
    if (record_.mode != ProtectionMode::Strict && !native_.validateUserReattach(record_)) {
        // A metadata Intent has not revoked the old connection. The same
        // preservation rule applies to a certain RetryIntent and an unreadable
        // receipt; the independent original Normal lease still expires first.
        setAuthorityReadPendingLocked(true);
        journalReloadPending_ = true;
        return snapshotLocked(ProtectionError::RecoveryRequired, lastStorageError_);
    }
    if (record_.mode == ProtectionMode::Normal && !normalReconnectReleased_ && !retainsReconnectProtection(record_) &&
        (record_.phase == ProtectionPhase::ConnectingProtected || record_.phase == ProtectionPhase::OnlineProtected)) {
        const auto readiness = native_.readinessEvidence();
        const bool ready = readiness.engineAccepted && readiness.nativeHandshakeFresh &&
            (!readiness.peerRxRequired || readiness.peerRxObserved);
        const auto now = config_.cleanupRetryNow();
        if (ready) {
            normalUnreadyDeadline_.reset();
            retireNormalDeadlineLocked();
        }
        else {
            if (!normalUnreadyDeadline_) normalUnreadyDeadline_ = now + std::chrono::milliseconds(NormalUnreadyWindowMilliseconds);
            (void)publishNormalDeadlineLocked(*normalUnreadyDeadline_);
            if (now >= *normalUnreadyDeadline_)
                return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal,
                    ProtectionError::RecoveryRequired);
        }
    } else if (!retainsReconnectProtection(record_)) {
        normalUnreadyDeadline_.reset();
        retireNormalDeadlineLocked();
    }
    if (pendingModeDecision_) {
        if (record_.mode == ProtectionMode::Normal && normalConnectDeadlineTicks_.load(std::memory_order_acquire) > 0)
            return snapshotLocked(lastError_, lastStorageError_);
        return persistAndRunEffectsLocked(*pendingModeDecision_, true);
    }
    if (record_.phase == ProtectionPhase::RecoveryProtected && !record_.pendingTransition && !record_.pendingStage) {
        if (retainsReconnectProtection(record_)) {
            const auto now = config_.cleanupRetryNow();
            if (reconnectEpoch_.value == 0U || now < nextReconnectCleanup_)
                return snapshotLocked(lastError_);
            // Retry only the existing owner's failed replacement cleanup.
            // Its original result stays immutable for exact receipt replay.
            nextReconnectCleanup_ = now + std::chrono::seconds(3);
            if (config_.disarmConnectionDns && !config_.disarmConnectionDns())
                return snapshotLocked(ProtectionError::CleanupRequired, lastStorageError_);
            return retainReconnectFailureLocked(ProtectionError::None);
        }
        const auto now = native_.trustedClock();
        const auto proof = native_.originalSelectionProof(std::nullopt);
        if (!now.trusted || now.bootIdDigest != record_.clockAnchor.bootIdDigest ||
            now.bootElapsedMs < record_.clockAnchor.bootElapsedMs || !record_.recoveryDeadlineElapsedMs ||
            now.bootElapsedMs >= *record_.recoveryDeadlineElapsedMs || !record_.resumeSelection ||
            !proof.proof || *proof.proof != *record_.resumeSelection || proof.originalValidityExpired) {
            if (record_.mode != ProtectionMode::Strict)
                return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
            return snapshotLocked(ProtectionError::RecoveryRequired);
        }
        const auto text = "bounded-recovery:" + std::to_string(record_.generation.value);
        ProtectionCommand recovery{.kind = ProtectionCommandKind::Resume,
            .actor = {.identity = record_.owner, .processOwnerKey = digestText("service-recovery", 35U), .authenticated = true},
            .expected = record_.generation,
            .idempotency = {.keyDigest = digestText(text, 36U), .requestDigest = digestText(text, 37U)},
            .releaseReason = ProtectionReleaseReason::StartupRecovery, .selection = *proof.proof};
        return applyLocked(recovery);
    }
    if (record_.phase != ProtectionPhase::PausedOpen || !record_.pause) return snapshotLocked(lastError_);
    const auto clock = native_.trustedClock();
    const bool sameClock = clock.trusted && clock.bootIdDigest == record_.pause->issued.bootIdDigest &&
        clock.bootElapsedMs >= record_.pause->issued.bootElapsedMs;
    if (sameClock && clock.bootElapsedMs < record_.pause->deadlineElapsedMs) return snapshotLocked(lastError_);
    const auto original = native_.originalSelectionProof(std::nullopt);
    if (record_.mode != ProtectionMode::Strict && !sameClock)
        return releaseNormalInternetLocked(ProtectionReleaseReason::NormalExpiredPause, ProtectionError::None);
    const auto generationText = std::to_string(record_.generation.value);
    ProtectionCommand command{.kind = sameClock ? ProtectionCommandKind::Resume : ProtectionCommandKind::RecoveryTick,
        .actor = {.identity = record_.owner, .processOwnerKey = digestText("service-tick", 6U), .authenticated = true},
        .expected = record_.generation,
        .idempotency = {.keyDigest = digestText("tick:" + generationText, 7U),
            .requestDigest = digestText("recovery-tick:" + generationText + ":" + std::to_string(static_cast<unsigned>(record_.phase)), 8U)},
        .releaseReason = original.originalValidityExpired ? ProtectionReleaseReason::ProfileExpired
            : sameClock ? ProtectionReleaseReason::NormalExpiredPause : ProtectionReleaseReason::ClockUntrusted};
    if (record_.pause) command.selection = record_.pause->resumeSelection;
    return applyLocked(command);
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::observeConnection()
{
    std::unique_lock lock(mutex_, std::try_to_lock);
    if (!lock.owns_lock()) {
        const auto fast = fastSnapshot_.load(std::memory_order_acquire);
        return fast ? *fast : WindowsProtectionCoordinatorSnapshot{};
    }
    const auto publish = std::shared_ptr<void>(nullptr, [this](void*) { publishFastSnapshotLocked(); });
    if (adoptFastOwnerReleaseLocked()) return snapshotLocked(lastError_, lastStorageError_);
    if (authorityReadPending_.load(std::memory_order_acquire)) {
        trackPendingNormalOnlineReadinessLocked();
        return snapshotLocked(ProtectionError::RecoveryRequired, lastStorageError_);
    }
    if (!initialized_ || zeroPrincipal(record_.owner)) return snapshotLocked(initialized_ ? ProtectionError::MachineBusy : ProtectionError::Unavailable);
    if (record_.phase != ProtectionPhase::ConnectingProtected && record_.phase != ProtectionPhase::OnlineProtected) {
        const bool dnsDisarmed = !config_.disarmConnectionDns || config_.disarmConnectionDns();
        return snapshotLocked(dnsDisarmed ? ProtectionError::None : ProtectionError::CleanupRequired);
    }
    const auto readiness = native_.readinessEvidence();
    const bool observingEstablishedRequest = record_.phase == ProtectionPhase::OnlineProtected ||
        onlineOutageGeneration_ == record_.generation;
    // A busy session lock is not evidence. Keep the phase (and its generation)
    // for at most 3 s, the session's own observation freshness window; a
    // longer gap is treated as before, as an unready path.
    const auto observedAt = config_.cleanupRetryNow();
    if (!readiness.unknown) {
        unknownReadinessSince_.reset();
    } else {
        if (!unknownReadinessSince_) unknownReadinessSince_ = observedAt;
        if (observedAt - *unknownReadinessSince_ < std::chrono::seconds(3)) return snapshotLocked(ProtectionError::None);
    }
    if (record_.mode == ProtectionMode::Normal && !normalReconnectReleased_ && !retainsReconnectProtection(record_)) {
        const bool ready = readiness.engineAccepted && readiness.nativeHandshakeFresh &&
            (!readiness.peerRxRequired || readiness.peerRxObserved);
        if (ready) {
            normalUnreadyDeadline_.reset();
            retireNormalDeadlineLocked();
        } else {
            if (!normalUnreadyDeadline_) normalUnreadyDeadline_ = config_.cleanupRetryNow() + std::chrono::milliseconds(NormalUnreadyWindowMilliseconds);
            (void)publishNormalDeadlineLocked(*normalUnreadyDeadline_);
        }
    }
    const auto generationText = std::to_string(record_.generation.value);
    const std::string readinessText = std::string(readiness.engineAccepted ? "1" : "0") +
        (readiness.nativeHandshakeFresh ? "1" : "0") + (readiness.peerRxObserved ? "1" : "0") +
        (readiness.peerRxRequired ? "1" : "0");
    ProtectionCommand command{.kind = ProtectionCommandKind::ObserveConnection,
        .actor = {.identity = record_.owner, .processOwnerKey = digestText("service-observe", 9U), .authenticated = true},
        .expected = record_.generation,
        .idempotency = {.keyDigest = digestText("observe:" + generationText, 10U),
            .requestDigest = digestText("readiness:" + generationText + ":" + readinessText, 11U)},
        .readiness = readiness};
    const auto observed = applyLocked(command);
    const bool ready = readiness.engineAccepted && readiness.nativeHandshakeFresh &&
        (!readiness.peerRxRequired || readiness.peerRxObserved);
    if (observingEstablishedRequest && !ready &&
        observed.record.phase == ProtectionPhase::ConnectingProtected && observed.error == ProtectionError::None &&
        observed.record.resumeSelection && !windowsProtectionOwnerStopRequested(observed.record))
        onlineOutageGeneration_ = observed.record.generation;
    else if (observed.record.phase == ProtectionPhase::OnlineProtected) onlineOutageGeneration_.reset();
    return observed;
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::snapshot() const
{
    std::lock_guard lock(mutex_);
    return snapshotLocked(lastError_);
}

bool WindowsProtectionCoordinator::allowsNoBlockingWarmStandby() const noexcept
{
    // Session operations run inside the coordinator's command lane. Use the
    // authenticated mode publication without taking that lane's mutex again.
    const auto current = fastSnapshot_.load(std::memory_order_acquire);
    return current && current->initialized &&
        effectiveProtectionMode(current->record) == ProtectionMode::NoBlocking &&
        !current->record.pendingTransition && !current->record.pendingStage &&
        (current->record.phase == ProtectionPhase::IdleOpen ||
            current->record.phase == ProtectionPhase::ConnectingProtected ||
            current->record.phase == ProtectionPhase::OnlineProtected) &&
        !authorityReadPending_.load(std::memory_order_acquire) &&
        !fastOwnerReleased_.load(std::memory_order_acquire) &&
        !nativeInterruptionPending_.load(std::memory_order_acquire);
}

void WindowsProtectionCoordinator::runSerializedNative(const std::function<void()>& operation)
{
    std::lock_guard lock(mutex_);
    if (initialized_ && !authorityReadPending_.load(std::memory_order_acquire) &&
        record_.phase != ProtectionPhase::PausedOpen && !record_.pendingTransition &&
        record_.phase != ProtectionPhase::SafeModeProtected) operation();
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::stopForService(const bool systemShutdown)
{
    std::lock_guard lock(mutex_);
    (void)systemShutdown;
    if (config_.disarmConnectionDns && !config_.disarmConnectionDns())
        return snapshotLocked(ProtectionError::CleanupRequired, lastStorageError_);
    if (protectionHasOrderlyServiceStop(record_) && !windowsProtectionOwnerStopRequested(record_) &&
        !windowsBootstrapProtectionHasNoConnectionRequest(record_)) {
        // SCM shutdown retires native payload without replacing the user's
        // saved selection or its authenticated connection generation.
        const auto cleaned = native_.stopAllAndProveClean(ProtectionReleaseReason::ServiceStop, record_.generation);
        return snapshotLocked(cleaned, lastStorageError_);
    }
    if (!serviceStopMayReleaseLocked()) return snapshotLocked(lastError_);
    const auto publish = std::shared_ptr<void>(nullptr, [this](void*) { publishFastSnapshotLocked(); });
    return releaseNormalInternetLocked(ProtectionReleaseReason::ServiceStop, ProtectionError::None);
}

bool WindowsProtectionCoordinator::serviceStopMayReleaseLocked() const noexcept
{
    return initialized_ && !authorityReadPending_.load(std::memory_order_acquire) &&
        record_.mode != ProtectionMode::Strict && !retainsReconnectProtection(record_) &&
        (record_.mode != ProtectionMode::NoBlocking || windowsBootstrapProtectionHasNoConnectionRequest(record_));
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::recoverAfterRuntimeFailure()
{
    std::lock_guard lock(mutex_);
    // An IPC or monitor exception cannot revoke DNS authorization for a
    // connection the coordinator will keep. Shutdown owns that separate path.
    if (ownerReleaseCleanupPending_ || fastOwnerReleased_.load(std::memory_order_acquire) ||
        !serviceStopMayReleaseLocked() || record_.phase == ProtectionPhase::OnlineProtected ||
        record_.phase == ProtectionPhase::ConnectingProtected || record_.pendingTransition || record_.pendingStage)
        return snapshotLocked(lastError_);
    const auto publish = std::shared_ptr<void>(nullptr, [this](void*) { publishFastSnapshotLocked(); });
    return releaseNormalInternetLocked(ProtectionReleaseReason::ServiceStop, ProtectionError::None);
}

WindowsProtectionReleasePermit WindowsProtectionCoordinator::releasePermit() const noexcept
{
    WindowsProtectionReleasePermit permit;
    permit.allowed = permitAllowed_.load(std::memory_order_acquire);
    permit.reason = static_cast<ProtectionReleaseReason>(permitReason_.load(std::memory_order_acquire));
    permit.generation.machineSessionId = config_.machineSessionId;
    permit.generation.value = permitGeneration_.load(std::memory_order_acquire);
    return permit;
}

bool WindowsProtectionCoordinator::allowsNativeRelease(
    const ProtectionReleaseReason reason) const noexcept
{
    if (!permitAllowed_.load(std::memory_order_acquire)) return false;
    return permitReason_.load(std::memory_order_acquire) == static_cast<std::uint8_t>(reason);
}

bool WindowsProtectionCoordinator::allowsNativeRelease(
    const ProtectionReleaseReason reason,
    const Generation generation) const noexcept
{
    if (!allowsNativeRelease(reason)) return false;
    if (permitGeneration_.load(std::memory_order_acquire) != generation.value) return false;
    return generation.machineSessionId == config_.machineSessionId;
}

Generation WindowsProtectionCoordinator::captureGeneration() const noexcept
{
    const auto current = fastSnapshot_.load(std::memory_order_acquire);
    return current ? current->record.generation : Generation{};
}

ProtectionSnapshot WindowsProtectionCoordinator::ownerReleaseStatus(const AuthenticatedDiagnosticActor& actor)
{
    const auto current = fastSnapshot_.load(std::memory_order_acquire);
    if (!current) return {};
    auto bounded = *current;
    // Discovery needs current owner/generation only. A cached native Open
    // cannot be a fresh proof while another worker changes selective policy.
    bounded.observation = {};
    LocalAgentWireRequest status;
    status.command = LocalAgentCommand::ProtectionStatus;
    const auto response = fastStatusResponse(actor, status, bounded);
    return response.protection.value_or(ProtectionSnapshot{});
}

ProtectionSnapshot WindowsProtectionCoordinator::reconnectStatus(const AuthenticatedDiagnosticActor& actor,
    const Generation& reconnectEpoch)
{
    LocalAgentWireRequest status;
    status.command = LocalAgentCommand::ProtectionStatus;
    std::unique_lock lock(mutex_, std::try_to_lock);
    WindowsProtectionCoordinatorSnapshot current;
    bool terminalReleaseProven = false;
    const auto proveTerminalRelease = [&] {
        // This is a terminal connection proof, never an inference from an
        // idle preference or owner discovery. The interruption fence prevents
        // an old in-flight Connect from publishing another BLOCK afterwards.
        const bool interruptedHere = terminalNormalInterrupt_.load(std::memory_order_acquire) &&
            nativeInterruptionPending_.load(std::memory_order_acquire);
        // After a crash no old worker survives. An authenticated completed
        // terminal certificate names the open-only request until a new Start
        // clears it. It still needs this serialized fresh native observation;
        // the busy branch never substitutes a cached Open for that proof.
        const bool durableTerminal = normalTerminalReleaseDurable_.load(std::memory_order_acquire) &&
            current.record.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(current.record) &&
            completedNormalRequestRelease(current.record) && !current.record.legacyUnmanagedSession;
        return (interruptedHere || durableTerminal) &&
            independentSweeps_.load(std::memory_order_acquire) == 0U &&
            !fastOwnerReleased_.load(std::memory_order_acquire) &&
            current.observation.state == WindowsProtectionObservedState::CleanOpen &&
            !current.observation.nativeOwnedGuard && !current.observation.preexistingGuard &&
            !current.observation.selectiveGuard;
    };
    if (lock.owns_lock()) {
        if (record_.mode == ProtectionMode::Normal && retainsReconnectProtection(record_) && !reconnectWindowValidLocked()) {
            (void)releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
            publishFastSnapshotLocked();
        }
        current = snapshotLocked(lastError_, lastStorageError_);
        // A serialized fresh native read is proof for this epoch. Stop's
        // bounded discovery path intentionally never makes this observation.
        current.observation = native_.observeProtection();
        std::lock_guard authorityLock(authorityMutex_);
        std::lock_guard sweepLock(sweepStateMutex_);
        terminalReleaseProven = proveTerminalRelease();
    } else {
        const auto fast = fastSnapshot_.load(std::memory_order_acquire);
        if (!fast) return {};
        current = *fast;
        current.observation = {};
        // The only lock-free Open proof is a completed independent deadline
        // sweep with its interruption still latched. That latch prevents every
        // old connection mutation from rearming selectors/global protection;
        // snapshot epoch and sweep state share the Stop/Start publication fence.
        std::lock_guard authorityLock(authorityMutex_);
        std::lock_guard sweepLock(sweepStateMutex_);
        const auto latest = fastSnapshot_.load(std::memory_order_acquire);
        if (latest) current = *latest;
        current.observation = {};
        if (latest && latest->record.mode == ProtectionMode::Normal &&
            latest->record.phase == ProtectionPhase::IdleOpen &&
            terminalNormalInterrupt_.load(std::memory_order_acquire) &&
            normalEmergencyOpened_.load(std::memory_order_acquire) &&
            nativeInterruptionPending_.load(std::memory_order_acquire) &&
            independentSweeps_.load(std::memory_order_acquire) == 0U &&
            !fastOwnerReleased_.load(std::memory_order_acquire))
            current.observation = {.state = WindowsProtectionObservedState::CleanOpen};
        terminalReleaseProven = proveTerminalRelease();
    }
    // Exact current-generation lookup discovers only a proven terminal
    // release. It covers an initial Connect without a command-39 receipt and
    // lets a fresh GUI retire a preexisting ended request before explicit
    // Start. It grants neither retained status nor mutation authority. Virgin
    // IdleOpen while waiting for underlay cannot match.
    const bool currentTerminalRelease = terminalReleaseProven && reconnectEpoch == current.record.generation;
    if (reconnectEpoch.value == 0U || (reconnectEpoch != current.reconnectEpoch && !currentTerminalRelease))
        return fastStatusResponse(actor, status, current, ProtectionError::StaleGeneration).protection.value_or(ProtectionSnapshot{});
    if (terminalReleaseProven) {
        current.record.phase = ProtectionPhase::IdleOpen;
        current.record.pendingStage.reset(); current.record.pendingTransition.reset();
        current.record.recoveryDeadlineElapsedMs.reset();
    }
    auto result = fastStatusResponse(actor, status, current).protection.value_or(ProtectionSnapshot{});
    if (result.available) result.reconnectEpoch = reconnectEpoch;
    const bool settledRetainedReady = lock.owns_lock() && result.available &&
        result.error == ProtectionError::CleanupRequired &&
        !authorityReadPending_.load(std::memory_order_acquire) &&
        !terminalNormalInterrupt_.load(std::memory_order_acquire) &&
        !nativeInterruptionPending_.load(std::memory_order_acquire) &&
        current.storageError == WindowsProtectionStateStoreError::None &&
        current.stamp && current.stamp->recordDigest == digestJournalRecord(current.record) &&
        !current.record.pendingStage && !current.record.pendingTransition &&
        retainsReconnectProtection(current.record) && !result.profileExpired && !result.lanRestoreRequired &&
        (current.record.mode != ProtectionMode::Normal || reconnectWindowValidLocked()) &&
        (current.record.mode == ProtectionMode::NoBlocking
            ? current.record.phase == ProtectionPhase::IdleOpen &&
                current.observation.state != WindowsProtectionObservedState::Unknown &&
                current.observation.state != WindowsProtectionObservedState::ForeignBusy && !current.observation.foreignGuard
            : current.record.phase == ProtectionPhase::DisconnectedProtected &&
                result.observed == ProtectionObservation::Protected);
    // The original mutation receipt keeps its cleanup error. This separate
    // serialized exact-epoch observation certifies that fallback cleanup has
    // since completed and replacement may use the existing retained request.
    if (settledRetainedReady) result.error = ProtectionError::None;
    // This attests the ended Normal request, independently of a later idle
    // mode preference. A live NoBlocking reconnect can also be IdleOpen/Open,
    // so phase/observation alone must never masquerade as this certificate.
    result.normalRequestReleased = terminalReleaseProven && result.available;
    // The independent deadline lane can finish opening while a stalled
    // primary writer still owes its terminal journal publication. A positive
    // fenced native proof ends the request now; that recovery error describes
    // cleanup debt, not a remaining protected connection.
    if (result.normalRequestReleased && result.error == ProtectionError::RecoveryRequired)
        result.error = ProtectionError::CleanupRequired;
    if (result.normalRequestReleased && !validProtectionSnapshot(result)) result.normalRequestReleased = false;
    return result;
}

LocalAgentWireResponse WindowsProtectionCoordinator::handle(
    const AuthenticatedDiagnosticActor& actor,
    const LocalAgentWireRequest& inputRequest,
    const Generation& inputCaptured,
    const std::function<LocalAgentWireResponse()>& legacy)
{
    diagnostics::DiagnosticSpan admissionSpan(diagnostics::SpanPhase::CoordinatorAdmission);
    const auto dispatchLegacy = [&] { admissionSpan.finish(); return legacy(); };
    const auto splitFailure = [](const LocalAgentWireRequest& request, const unsigned reason, const ProtectionError error) {
        if (error == ProtectionError::None ||
            (request.command != LocalAgentCommand::SetSplitTunnelPolicy &&
                request.command != LocalAgentCommand::ConnectSession && request.command != LocalAgentCommand::PrepareStandby)) return;
        diagnostics::record(diagnostics::Event::AgentCommandResult, {
            {diagnostics::Field::Operation, 760U},
            {diagnostics::Field::Command, static_cast<std::uint64_t>(request.command)},
            {diagnostics::Field::NativeSubstep, reason},
            {diagnostics::Field::AgentError, static_cast<std::uint64_t>(protectionToLocal(error))},
            {diagnostics::Field::ProtectionError, static_cast<std::uint64_t>(error)},
            {diagnostics::Field::Success, false},
        });
    };
    const auto splitSnapshotResponse = [&](const unsigned reason, const LocalAgentWireRequest& request,
        const WindowsProtectionCoordinatorSnapshot& snapshot) {
        splitFailure(request, reason, snapshot.error);
        return responseFromSnapshot(request, snapshot);
    };
    const auto splitSessionFailure = [&](const unsigned reason, const LocalAgentWireRequest& request, const ProtectionError error) {
        splitFailure(request, reason, error);
        return legacySessionFailure(request, error);
    };
    auto fast = fastSnapshot_.load(std::memory_order_acquire);
    std::unique_lock operationLock(mutex_, std::defer_lock);
    std::optional<diagnostics::DiagnosticSpan> lockHoldSpan;
    const auto acquireOperationLock = [&](const bool tryOnly = false) {
        diagnostics::DiagnosticSpan wait(diagnostics::SpanPhase::LeaseAcquire, diagnostics::Event::AgentRequestSpan);
        const bool acquired = tryOnly ? operationLock.try_lock() : (operationLock.lock(), true);
        wait.finish();
        if (acquired) lockHoldSpan.emplace(diagnostics::SpanPhase::CoordinatorLockHold);
        return acquired;
    };
    auto effectiveInputCaptured = inputCaptured;
    bool authorityReloadRebound = false;
    bool metadataRetryOnly = false;
    if (fast && fast->initialized && inputRequest.command == LocalAgentCommand::ReleaseOwnedProtection)
        return releaseOwnerFast(actor, inputRequest, inputCaptured, *fast);
    // The independent owner Stop already authenticated and fenced this exact
    // owner. Dormant preferences may cross its pending journal read without
    // turning that preference into native recovery or a new connection.
    const bool independentlyStoppedSplit = inputRequest.command == LocalAgentCommand::SetSplitTunnelPolicy &&
        fastOwnerReleased_.load(std::memory_order_acquire) && fast && fast->initialized &&
        windowsProtectionOwnerStopRequested(fast->record) &&
        !newerJournalPending_.load(std::memory_order_acquire);
    if (!independentlyStoppedSplit && authorityReadPending_.load(std::memory_order_acquire) &&
        inputRequest.command != LocalAgentCommand::ProtectionStatus &&
        inputRequest.command != LocalAgentCommand::Capabilities) {
        (void)acquireOperationLock();
        const auto failure = [&](const ProtectionError error) {
            if (inputRequest.command == LocalAgentCommand::ConnectSession ||
                inputRequest.command == LocalAgentCommand::DisconnectSession ||
                inputRequest.command == LocalAgentCommand::ReleaseProtection)
                return splitSessionFailure(200U, inputRequest, error);
            return splitSnapshotResponse(201U, inputRequest, snapshotLocked(error));
        };
        if (!actor.authenticated() || !actor.alive() || !actor.hasProtectionScope() ||
            (!zeroPrincipal(record_.owner) && record_.owner.principalDigest != actor.principalKey())) {
            splitFailure(inputRequest, 290U, ProtectionError::Unauthorized);
            return failure(ProtectionError::Unauthorized);
        }
        const auto before = record_.generation;
        const bool currentCaller = sameGeneration(inputCaptured, before) &&
            (!inputRequest.protectionMutation || sameGeneration(inputRequest.protectionMutation->expected, before));
        const auto reconciled = initializeLocked();
        if (reconciled.error != ProtectionError::None || authorityReadPending_.load(std::memory_order_acquire)) {
            const auto category = windowsUserCommandForAgentCommand(inputRequest.command);
            const bool newLogon = record_.owner.logonDigest != actor.logonKey() ||
                record_.owner.authorizationEpoch != actor.authorizationEpoch();
            metadataRetryOnly = journalAuthorityValid_ && native_.userReattachRetryIntent() &&
                !native_.userReattachAuthorityUncertain() && newLogon &&
                record_.owner.principalDigest == actor.principalKey() &&
                sameGeneration(inputCaptured, record_.generation) &&
                (!inputRequest.protectionMutation || sameGeneration(inputRequest.protectionMutation->expected, record_.generation)) &&
                !record_.pendingStage && !record_.pendingTransition &&
                !windowsProtectionOwnerStopRequested(record_) && !fastOwnerReleased_.load(std::memory_order_acquire) &&
                inputRequest.command != LocalAgentCommand::DisconnectSession &&
                inputRequest.command != LocalAgentCommand::ReleaseProtection &&
                (category == WindowsUserCommand::Connect || category == WindowsUserCommand::MutateNetwork ||
                    category == WindowsUserCommand::PrepareUpdate || inputRequest.command == LocalAgentCommand::ReattachProtectionOwner);
            if (!metadataRetryOnly) {
                splitFailure(inputRequest, 291U, ProtectionError::RecoveryRequired);
                return failure(ProtectionError::RecoveryRequired);
            }
        }
        // Only a request captured against our exact prior RAM reservation may
        // cross this internal authenticated replay. Command 39 retains its
        // immutable original body; its receipt lookup below authenticates it.
        if (currentCaller && record_.owner.principalDigest == actor.principalKey() &&
            !windowsProtectionOwnerStopRequested(record_) && !ownerReleaseCleanupPending_ &&
            !fastOwnerReleased_.load(std::memory_order_acquire) &&
            (inputRequest.command == LocalAgentCommand::ConnectSession ||
                inputRequest.command == LocalAgentCommand::SetProtectionMode ||
                inputRequest.command == LocalAgentCommand::DisconnectSession ||
                inputRequest.command == LocalAgentCommand::ReleaseProtection)) {
            effectiveInputCaptured = record_.generation;
            authorityReloadRebound = true;
        }
        fast = fastSnapshot_.load(std::memory_order_acquire);
    }
    if (fast && inputRequest.command == LocalAgentCommand::ProtectionStatus && !acquireOperationLock(true))
        return fastStatusResponse(actor, inputRequest, *fast);
    const bool immediateNoBlocking = !metadataRetryOnly && !authorityReloadRebound && fast && fast->initialized &&
        inputRequest.command == LocalAgentCommand::SetProtectionMode && inputRequest.protectionMutation &&
        inputRequest.protectionMutation->mode == ProtectionMode::NoBlocking;
    std::optional<IdempotencyKey> immediateNoBlockingRequest;
    bool deferNoBlockingRetirement = false;
    const auto retireCompletedNoBlockingCall = std::shared_ptr<void>(nullptr, [this, &immediateNoBlockingRequest,
        &deferNoBlockingRetirement](void*) {
        // A completed refused/native-failed RPC has no deferred publication.
        // Retire only its exact latch; a newer caller may already own it.
        if (immediateNoBlockingRequest && !deferNoBlockingRetirement)
            retirePendingNoBlockingRequest(*immediateNoBlockingRequest);
    });
    if (immediateNoBlocking) {
        const bool authenticated = actor.authenticated() && actor.alive() && actor.hasProtectionScope();
        const bool sameOwner = zeroPrincipal(fast->record.owner) || fast->record.owner.principalDigest == actor.principalKey();
        if (!authenticated || !sameOwner || !validProtectionMutation(ProtectionOperation::SetMode, *inputRequest.protectionMutation))
            return fastStatusResponse(actor, inputRequest, *fast, ProtectionError::Unauthorized);
        if (!sameGeneration(inputCaptured, fast->record.generation) ||
            !sameGeneration(inputRequest.protectionMutation->expected, fast->record.generation))
            return fastStatusResponse(actor, inputRequest, *fast, ProtectionError::StaleGeneration);
        const auto admitted = native_.admitUserCommand(actor, inputRequest, fast->record, inputCaptured);
        if (admitted != ProtectionError::None)
            return fastStatusResponse(actor, inputRequest, *fast, admitted);
        // This latch is observed by every old in-flight coordinator effect.
        // No ordinary Normal configuration can re-enable a block while the
        // authenticated request waits for the active connection to finish.
        {
            std::lock_guard modeLock(modeControlMutex_);
            // The preliminary admission can overlap a completed owner handoff.
            // Publication uses this same fence, so only its latest authenticated
            // owner/generation may authorize the native open operation.
            const auto current = fastSnapshot_.load(std::memory_order_acquire);
            if (!current || !current->initialized || !actor.authenticated() || !actor.alive() || !actor.hasProtectionScope())
                return fastStatusResponse(actor, inputRequest, *fast, ProtectionError::Unauthorized);
            if (!zeroPrincipal(current->record.owner) && current->record.owner.principalDigest != actor.principalKey())
                return fastStatusResponse(actor, inputRequest, *current, ProtectionError::MachineBusy);
            if (!sameGeneration(inputCaptured, current->record.generation) ||
                !sameGeneration(inputRequest.protectionMutation->expected, current->record.generation))
                return fastStatusResponse(actor, inputRequest, *current, ProtectionError::StaleGeneration);
            const auto currentAdmission = native_.admitUserCommand(actor, inputRequest, current->record, inputCaptured);
            if (currentAdmission != ProtectionError::None)
                return fastStatusResponse(actor, inputRequest, *current, currentAdmission);
            pendingNoBlockingPrincipal_ = actor.principalKey();
            immediateNoBlockingRequest = idempotencyFor(inputRequest, ProtectionCommandKind::SetMode, actor);
            pendingNoBlockingRequest_ = noBlockingRequestIdentity(*immediateNoBlockingRequest);
            pendingNoBlockingGeneration_ = inputCaptured;
            pendingNoBlocking_.store(true, std::memory_order_release);
            suppressBlocking_.store(true, std::memory_order_release);
            if (const auto opened = native_.configureProtectionMode(ProtectionMode::NoBlocking); opened != ProtectionError::None)
                return fastStatusResponse(actor, inputRequest, *fast, opened);
        }
    }
    if (!operationLock.owns_lock()) (void)acquireOperationLock();
    const auto publish = std::shared_ptr<void>(nullptr, [this](void*) { publishFastSnapshotLocked(); });
    {
        diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::CoordinatorAuthorityAdopt);
        (void)adoptFastOwnerReleaseLocked();
    }
    if (inputRequest.command == LocalAgentCommand::ProtectionStatus && inputRequest.explicitStartAuthorityRequest &&
        !zeroPrincipal(record_.owner) && record_.owner.principalDigest != actor.principalKey()) {
        // This is a separate explicit-Start negotiation, never ordinary status
        // or automatic reconnect. Keep every failure/private grant payload
        // neutral: the future owner learns no previous owner mode or session.
        const auto privateReply = [&](const ProtectionError error, const std::optional<Generation> grant = std::nullopt) {
            ProtectionSnapshot result;
            result.error = error;
            result.explicitStartAuthority = grant;
            return LocalAgentWireResponse{.requestId = inputRequest.context.requestId, .protection = result};
        };
        if (!actor.authenticated() || !actor.alive() || !actor.hasProtectionScope())
            return privateReply(ProtectionError::Unauthorized);
        LocalAgentWireRequest probe;
        probe.command = LocalAgentCommand::ProtectionStatus;
        probe.context = inputRequest.context;
        probe.context.idempotencyKey.clear();
        const auto enrolled = native_.admitUserCommand(actor, probe, record_, record_.generation);
        if (enrolled != ProtectionError::None) return privateReply(enrolled);
        if (!initialized_ || !native_.hasUserScopes() || !journalAuthorityValid_ || !stamp_ ||
            stamp_->recordDigest != digestJournalRecord(record_) || authorityReadPending_.load(std::memory_order_acquire) ||
            newerJournalPending_.load(std::memory_order_acquire) || ownerReleaseCleanupPending_ ||
            fastOwnerReleased_.load(std::memory_order_acquire) || nativeInterruptionPending_.load(std::memory_order_acquire) ||
            independentSweeps_.load(std::memory_order_acquire) != 0U)
            return privateReply(ProtectionError::RecoveryRequired);
        const auto observed = native_.observeProtection();
        const bool clean = windowsProtectionOpenAdmissionAllowed(record_.mode, observed);
        const bool debtsClean = clean && native_.cleanHandoffNativeProof() &&
            (!config_.connectionDnsCleanupComplete || config_.connectionDnsCleanupComplete()) &&
            (!config_.connectionAdmission || config_.connectionAdmission() == ProtectionError::None);
        if (!canWindowsUserIdleHandoff(record_, clean, debtsClean)) return privateReply(ProtectionError::MachineBusy);
        // The real runtime checks fresh enrollment, clean native journals and
        // all machine debts exactly as it will for Connect, without staging,
        // credential binding, owner mutation, engine effects or legacy IPC.
        probe.command = LocalAgentCommand::ConnectSession;
        const auto admitted = native_.admitUserCommand(actor, probe, record_, record_.generation);
        if (admitted != ProtectionError::None) return privateReply(admitted);
        if (lastExplicitOwnerStopGeneration(record_) != record_.generation) {
            const auto migrated = migrateCompletedOwnerStopMarkerLocked();
            if (migrated != ProtectionError::None) return privateReply(migrated);
        }
        // Independent Stop may have arrived during any fresh native/disk
        // proof. No grant crosses its pending publication; Connect repeats
        // revocation and the full owner-handoff admission in all cases.
        std::lock_guard authorityLock(authorityMutex_);
        if (fastOwnerReleased_.load(std::memory_order_acquire)) return privateReply(ProtectionError::RecoveryRequired);
        return privateReply(ProtectionError::None, record_.generation);
    }
    if (inputRequest.command == LocalAgentCommand::ConnectSession && inputRequest.connectAuthority &&
        !connectAuthorityAllowed(*inputRequest.connectAuthority, record_)) {
        // Revoked automatic intent may not reattach an owner, retire a clean
        // recipient or bind credentials before ordinary Connect admission.
        // The payload-free status probe validates current enrollment only;
        // the reply reveals no current owner, policy, phase or session epoch.
        if (!actor.authenticated() || !actor.alive() || !actor.hasProtectionScope())
            return splitSessionFailure(296U, inputRequest, ProtectionError::Unauthorized);
        LocalAgentWireRequest probe;
        probe.command = LocalAgentCommand::ProtectionStatus;
        probe.context = inputRequest.context;
        probe.context.idempotencyKey.clear();
        const auto admitted = native_.admitUserCommand(actor, probe, record_, record_.generation);
        if (admitted != ProtectionError::None)
            return splitSessionFailure(297U, inputRequest, admitted);
        splitFailure(inputRequest, 298U, ProtectionError::StaleGeneration);
        return {.requestId = inputRequest.context.requestId,
            .protection = minimalOwnerStopSnapshot(record_, ProtectionError::StaleGeneration)};
    }
    const auto admissionFlags = (fastOwnerReleased_.load(std::memory_order_acquire) ? 1U : 0U) |
        (fastOwnerReleaseAdopted_ ? 2U : 0U) | (journalAuthorityValid_ ? 4U : 0U) |
        (authorityReadPending_.load(std::memory_order_acquire) ? 8U : 0U) |
        (ownerReleaseCleanupPending_ ? 16U : 0U) |
        (nativeInterruptionPending_.load(std::memory_order_acquire) ? 32U : 0U);
    diagnostics::record(diagnostics::Event::ConnectPhase, {
        {diagnostics::Field::Operation, 771U}, {diagnostics::Field::Count, admissionFlags},
        {diagnostics::Field::ProtectionState, static_cast<std::uint64_t>(record_.phase)},
        {diagnostics::Field::Configured, static_cast<std::uint64_t>(record_.mode)},
        {diagnostics::Field::Ready, record_.owner.principalDigest == actor.principalKey()},
        {diagnostics::Field::Busy, independentSweeps_.load(std::memory_order_acquire)},
        {diagnostics::Field::Epoch, record_.generation.value},
        {diagnostics::Field::Command, static_cast<std::uint64_t>(inputRequest.command)},
        {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
        {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
    });
    if (fastOwnerReleased_.load(std::memory_order_acquire) && !fastOwnerRelease_.load(std::memory_order_acquire))
        return splitSnapshotResponse(202U, inputRequest, snapshotLocked(ProtectionError::CleanupRequired));
    if (inputRequest.command == LocalAgentCommand::SetSplitTunnelPolicy &&
        windowsProtectionOwnerStopRequested(record_) &&
        (fastOwnerReleased_.load(std::memory_order_acquire) || ownerReleaseCleanupPending_ ||
            nativeInterruptionPending_.load(std::memory_order_acquire)) &&
        (journalAuthorityValid_ || fastOwnerReleased_.load(std::memory_order_acquire))) {
        if (!actor.authenticated() || !actor.alive() || !actor.hasProtectionScope() ||
            zeroPrincipal(record_.owner) || record_.owner.principalDigest != actor.principalKey())
            return splitSnapshotResponse(281U, inputRequest, snapshotLocked(ProtectionError::Unauthorized));
        if (!sameGeneration(inputCaptured, record_.generation))
            return splitSnapshotResponse(282U, inputRequest, snapshotLocked(ProtectionError::StaleGeneration));
        if (newerJournalPending_.load(std::memory_order_acquire))
            return splitSnapshotResponse(283U, inputRequest, snapshotLocked(ProtectionError::RecoveryRequired));
        if (!inputRequest.splitTunnelPolicy || !isValidSplitTunnelPolicy(*inputRequest.splitTunnelPolicy)) {
            recordWindowsSplitPolicyResult(inputRequest.command, 284U, LocalAgentError::InvalidRequest);
            return {.requestId = inputRequest.context.requestId, .error = LocalAgentError::InvalidRequest};
        }
        // A payload-free ScopeStage admission probe refreshes user policy
        // under this mutation lease. ScopeIdentity would reuse the earlier
        // pipe snapshot and could miss enrollment/epoch revocation. There is
        // no profile body and no stage dispatch; native admission checks the
        // current actor without network cleanup, reattach or observations.
        // The exact stopped principal and generation were checked above. This
        // grants only preference staging: no owner reattach, journal write,
        // native observation/publication or interruption reset occurs here.
        LocalAgentWireRequest enrollmentProbe;
        enrollmentProbe.command = LocalAgentCommand::StageProfile;
        enrollmentProbe.context = inputRequest.context;
        enrollmentProbe.context.idempotencyKey.clear();
        const auto currentActor = native_.admitUserCommand(actor, enrollmentProbe, record_, inputCaptured);
        if (currentActor != ProtectionError::None)
            return splitSnapshotResponse(285U, inputRequest, snapshotLocked(currentActor));
        auto response = dispatchLegacy();
        recordWindowsSplitPolicyResult(inputRequest.command, 280U, response.error);
        return response;
    }
    if ((inputRequest.command == LocalAgentCommand::ConnectSession || inputRequest.command == LocalAgentCommand::SetProtectionMode) &&
        ownerReleaseCleanupPending_) {
        diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::CoordinatorOwnerCleanup);
        (void)retryOwnerReleaseCleanupLocked();
    }
    if (inputRequest.command == LocalAgentCommand::SetProtectionMode && ownerReleaseCleanupPending_)
        return splitSnapshotResponse(203U, inputRequest, snapshotLocked(ProtectionError::CleanupRequired, lastStorageError_));
    // Ordinary requests may contain move-only protected credentials. Rebind
    // only this public mode command; never clone unrelated private payloads.
    LocalAgentWireRequest reboundModeRequest;
    const bool publicModeRequest = inputRequest.command == LocalAgentCommand::SetProtectionMode;
    if (publicModeRequest) {
        reboundModeRequest.command = LocalAgentCommand::SetProtectionMode;
        reboundModeRequest.context = inputRequest.context;
        reboundModeRequest.protectionMutation = inputRequest.protectionMutation;
    }
    const auto& request = publicModeRequest ? reboundModeRequest : inputRequest;
    if (request.command == LocalAgentCommand::ConnectSession) nativeConnectFailureCode_.clear();
    auto captured = effectiveInputCaptured;
    if (publicModeRequest && authorityReloadRebound && reboundModeRequest.protectionMutation)
        reboundModeRequest.protectionMutation->expected = captured;
    if (immediateNoBlocking) {
        // Only the same authenticated principal may finish this already
        // admitted open-only operation after a connection advanced generation.
        if (!zeroPrincipal(record_.owner) && record_.owner.principalDigest != actor.principalKey())
            return splitSnapshotResponse(204U, request, snapshotLocked(ProtectionError::MachineBusy));
        captured = record_.generation;
        reboundModeRequest.protectionMutation->expected = captured;
        // Only this request may rebind its own latch. A newer same-principal
        // NoBlocking publication can already be waiting for the machine lock.
        const std::lock_guard modeLock(modeControlMutex_);
        if (pendingNoBlockingRequest_ == noBlockingRequestIdentity(idempotencyFor(inputRequest, ProtectionCommandKind::SetMode, actor))) {
            pendingNoBlockingRequest_ = noBlockingRequestIdentity(idempotencyFor(reboundModeRequest, ProtectionCommandKind::SetMode, actor));
            pendingNoBlockingGeneration_ = captured;
        }
        immediateNoBlockingRequest = idempotencyFor(reboundModeRequest, ProtectionCommandKind::SetMode, actor);
    }
    // Bootstrap metadata carries no mutation or session ownership authority.
    // A service readiness tick or a different client may advance generation
    // after the pipe captures it. Read current metadata under this lease so a
    // fresh GUI is not refused as AuthenticationRequired before it can stage
    // its authenticated cached profile. Native admission still checks the
    // held actor and current user policy; mutations keep their capture fence.
    const bool publicMetadataRead = request.command == LocalAgentCommand::Capabilities ||
        request.command == LocalAgentCommand::EgressProofCapabilities ||
        request.command == LocalAgentCommand::ExtensionCapabilities ||
        request.command == LocalAgentCommand::EncryptionIdentity;
    if (publicMetadataRead) captured = record_.generation;
    // A read-only network observation fences nothing. The service's 1 Hz
    // readiness observation can advance the generation while this request
    // waits for the lock; refusing the owner's health read as stale makes a
    // live tunnel look dead to the client. Read the current record instead.
    if (!immediateNoBlocking &&
        windowsUserCommandForAgentCommand(request.command) == WindowsUserCommand::ReadNetwork &&
        !zeroPrincipal(record_.owner) && record_.owner.principalDigest == actor.principalKey())
        captured = record_.generation;
    const auto automaticReattachIdentity = [&] {
        const auto original = idempotencyFor(request, ProtectionCommandKind::Reattach, actor);
        const std::string scopedKey(reinterpret_cast<const char*>(original.keyDigest.data()), original.keyDigest.size());
        return IdempotencyKey{.keyDigest = digestText(scopedKey, 41U),
            .requestDigest = digestText(std::to_string(static_cast<unsigned>(request.command)) + ":" +
                mutationBody(request, ProtectionCommandKind::Reattach), 42U)};
    }();
    const auto syntheticStartupReceipt = [](const IdempotencyReceipt& receipt, const std::uint64_t generation) {
        return receipt.completed && receipt.result == ProtectionError::None &&
            (receipt.command == ProtectionCommandKind::ConnectIntent || receipt.command == ProtectionCommandKind::Acquire) &&
            receipt.deadlineElapsedMs == RetainedReconnectDeadline &&
            receipt.idempotency.keyDigest == digestText("startup-request:" + std::to_string(generation), 41U);
    };
    const auto authenticatedMetadataLineage = [&](const IdempotencyReceipt* parent) {
        if (!journalAuthorityValid_ || !stamp_ || stamp_->recordDigest != digestJournalRecord(record_) ||
            !request.protectionMutation || request.context.idempotencyKey.empty() ||
            record_.pendingStage || record_.pendingTransition || windowsProtectionOwnerStopRequested(record_) ||
            completedNormalRequestRelease(record_) || fastOwnerReleased_.load(std::memory_order_acquire) ||
            request.protectionMutation->expected.machineSessionId != record_.generation.machineSessionId ||
            request.protectionMutation->expected.value >= record_.generation.value ||
            record_.generation.value - request.protectionMutation->expected.value >= MaxProtectionReceipts)
            return false;
        const auto originalGeneration = request.protectionMutation->expected.value;
        if (parent && (parent->generation.value <= originalGeneration || parent->generation.value > record_.generation.value))
            return false;
        // Every intervening generation must be present. Before this request's
        // exact parent, only the known synthetic startup reservation is safe;
        // after it, metadata reattach and startup may complete its lineage.
        // Missing bounded history never proves that no newer Start occurred.
        for (auto generation = originalGeneration; generation < record_.generation.value;) {
            ++generation;
            bool observed = false;
            for (std::size_t i = 0U; i < record_.idempotencyReceiptCount; ++i) {
                const auto& receipt = record_.idempotencyReceipts[i];
                if (!receipt.completed || receipt.generation.value != generation) continue;
                observed = true;
                if (parent && generation == parent->generation.value) {
                    if (&receipt != parent) return false;
                } else {
                    const bool metadata = parent && generation > parent->generation.value &&
                        receipt.command == ProtectionCommandKind::Reattach && receipt.result == ProtectionError::None;
                    if (!metadata && !syntheticStartupReceipt(receipt, generation)) return false;
                }
            }
            if (!observed) return false;
        }
        return true;
    };
    bool ownerReattached = false;
    if (request.protectionMutation && !request.context.idempotencyKey.empty() &&
        actor.authenticated() && actor.alive() && actor.hasProtectionScope() &&
        requestActor(actor).identity == record_.owner && !record_.pendingStage && !record_.pendingTransition &&
        !windowsProtectionOwnerStopRequested(record_) && !completedNormalRequestRelease(record_) &&
        !fastOwnerReleased_.load(std::memory_order_acquire) &&
        request.protectionMutation->expected.machineSessionId == record_.generation.machineSessionId &&
        request.protectionMutation->expected.value != (std::numeric_limits<std::uint64_t>::max)()) {
        const auto parent = std::find_if(record_.idempotencyReceipts.begin(),
            record_.idempotencyReceipts.begin() + record_.idempotencyReceiptCount, [&](const auto& receipt) {
                return protectionReceiptIsAutomaticReattachParent(receipt) &&
                    receipt.idempotency == automaticReattachIdentity;
            });
        const bool metadataLineage = parent != record_.idempotencyReceipts.begin() + record_.idempotencyReceiptCount &&
            authenticatedMetadataLineage(&*parent);
        if (metadataLineage && (record_.phase != ProtectionPhase::IdleOpen || retainsReconnectProtection(record_))) {
            captured = record_.generation;
            ownerReattached = true;
        }
    }
    if (request.command == LocalAgentCommand::DisconnectProtected && request.protectionMutation &&
        validProtectionMutation(ProtectionOperation::DisconnectProtected, *request.protectionMutation) &&
        actor.authenticated() && actor.alive() && actor.hasProtectionScope() &&
        requestActor(actor).identity == record_.owner) {
        const auto key = idempotencyFor(request, ProtectionCommandKind::DisconnectProtected, actor);
        for (std::size_t i = 0U; i < record_.idempotencyReceiptCount; ++i) {
            const auto& receipt = record_.idempotencyReceipts[i];
            if (receipt.idempotency.keyDigest != key.keyDigest) continue;
            if (receipt.command != ProtectionCommandKind::DisconnectProtected || receipt.idempotency != key)
                return splitSnapshotResponse(205U, request, snapshotLocked(ProtectionError::IdempotencyConflict));
            if (!receipt.completed) break;
            // A duplicate is authenticated by its original receipt, not the
            // generation captured before later preference mutations.
            // Revalidate current caller policy under the operation lease;
            // receipt replay does not preserve a revoked caller's admission.
            const auto duplicateAdmission = native_.admitUserCommand(actor, request, record_, record_.generation);
            if (duplicateAdmission != ProtectionError::None)
                return splitSnapshotResponse(206U, request, snapshotLocked(duplicateAdmission));
            observation_ = native_.observeProtection();
            auto response = splitSnapshotResponse(207U, request, snapshotLocked(receipt.result));
            if (response.protection && response.protection->available &&
                (receipt.deadlineElapsedMs == RetainedReconnectDeadline || receipt.deadlineElapsedMs == ReleasedReconnectDeadline))
                response.protection->reconnectEpoch = receipt.generation;
            return response;
        }
    }
    const bool publicObservation = publicMetadataRead || request.command == LocalAgentCommand::ProtectionStatus;
    const auto userCommand = windowsUserCommandForAgentCommand(request.command);
    const bool identityChanged = record_.owner.logonDigest != actor.logonKey() ||
        record_.owner.authorizationEpoch != actor.authorizationEpoch();
    const bool samePrincipalRelogon = !immediateNoBlocking && !publicObservation && identityChanged &&
        (userCommand == WindowsUserCommand::Connect || userCommand == WindowsUserCommand::ReadNetwork ||
         userCommand == WindowsUserCommand::MutateNetwork || userCommand == WindowsUserCommand::PrepareUpdate) &&
        actor.authenticated() && actor.alive() && actor.hasProtectionScope() &&
        record_.owner.principalDigest == actor.principalKey() &&
        canWindowsUserSamePrincipalRelogon(record_,
            record_.phase == ProtectionPhase::IdleOpen && windowsProtectionOpenAdmissionAllowed(record_.mode, native_.observeProtection()),
            record_.phase == ProtectionPhase::IdleOpen && native_.cleanHandoffNativeProof());
    const bool explicitMetadataRetry = metadataRetryOnly && request.command == LocalAgentCommand::ReattachProtectionOwner;
    if (explicitMetadataRetry || (samePrincipalRelogon && !publicObservation &&
        request.command != LocalAgentCommand::ReattachProtectionOwner && request.command != LocalAgentCommand::ReleaseOwnedProtection &&
        (userCommand == WindowsUserCommand::Connect || userCommand == WindowsUserCommand::MutateNetwork ||
            userCommand == WindowsUserCommand::PrepareUpdate))) {
        const auto metadataFailure = [&](const ProtectionError error) {
            if (request.command == LocalAgentCommand::ConnectSession || request.command == LocalAgentCommand::DisconnectSession ||
                request.command == LocalAgentCommand::ReleaseProtection) return splitSessionFailure(208U, request, error);
            return splitSnapshotResponse(209U, request, snapshotLocked(error));
        };
        const bool startupMetadataRebound = !explicitMetadataRetry && authenticatedMetadataLineage(nullptr) &&
            (sameGeneration(captured, record_.generation) ||
                sameGeneration(captured, request.protectionMutation->expected));
        if ((!sameGeneration(captured, record_.generation) && !startupMetadataRebound) ||
            (request.protectionMutation && !sameGeneration(request.protectionMutation->expected, captured) && !startupMetadataRebound)) {
            splitFailure(request, 292U, ProtectionError::RecoveryRequired);
            return metadataFailure(ProtectionError::RecoveryRequired);
        }
        LocalAgentWireRequest policyRead;
        policyRead.command = LocalAgentCommand::ProtectionStatus;
        policyRead.context = request.context;
        policyRead.context.idempotencyKey.clear();
        const auto policyAdmission = native_.admitUserCommand(actor, policyRead, record_, record_.generation);
        if (policyAdmission != ProtectionError::None) {
            splitFailure(request, 293U, policyAdmission);
            return metadataFailure(policyAdmission);
        }
        bool verifiedMetadata = false;
        const auto finishMetadata = std::shared_ptr<void>(nullptr, [this, &verifiedMetadata](void*) {
            metadataReattachInProgress_.store(false, std::memory_order_release);
            if (verifiedMetadata) {
                journalReloadPending_ = false;
                setAuthorityReadPendingLocked(false);
            } else {
                journalReloadPending_ = true;
                setAuthorityReadPendingLocked(true);
            }
        });
        metadataReattachInProgress_.store(true, std::memory_order_release);
        setAuthorityReadPendingLocked(true);
        // beginUserReattach revalidates the held actor against current local
        // policy. Only this metadata transaction may cross a positively read
        // RetryIntent; ordinary native admission follows its verified commit.
        if (!native_.beginUserReattach(actor, record_)) {
            splitFailure(request, 294U, ProtectionError::RecoveryRequired);
            return metadataFailure(ProtectionError::RecoveryRequired);
        }
        auto reattach = commandFromRequestLocked(actor, request, ProtectionCommandKind::Reattach);
        if (!explicitMetadataRetry) {
            reattach.idempotency = automaticReattachIdentity;
            reattach.releaseReason = ProtectionReleaseReason::AdministrativeRecovery;
            if (startupMetadataRebound) reattach.expected = record_.generation;
        }
        const auto restoring = startupRestoreRequestLocked();
        const auto applied = applyLocked(reattach, request.command);
        if (restoring && applied.commandError == ProtectionError::None)
            startupRestoreHandover_ = {.request = *restoring, .generation = record_.generation};
        if (applied.commandError != ProtectionError::None || !native_.completeUserReattach(record_) ||
            !native_.validateUserReattach(record_) || native_.userReattachRetryIntent() ||
            native_.userReattachAuthorityUncertain() || !stamp_ || stamp_->recordDigest != digestJournalRecord(record_)) {
            splitFailure(request, 295U, ProtectionError::RecoveryRequired);
            return metadataFailure(ProtectionError::RecoveryRequired);
        }
        if (adoptFastOwnerReleaseLocked()) {
            splitFailure(request, 296U, ProtectionError::CleanupRequired);
            return metadataFailure(ProtectionError::CleanupRequired);
        }
        journalAuthorityValid_ = true;
        lastStorageError_ = WindowsProtectionStateStoreError::None;
        verifiedMetadata = true;
        adoptStartupRestoreLocked(restoring);
        captured = record_.generation;
        ownerReattached = true;
        if (explicitMetadataRetry) {
            auto reattached = snapshotLocked(ProtectionError::None);
            reattached.error = ProtectionError::None;
            return splitSnapshotResponse(210U, request, reattached);
        }
    }
    if (metadataRetryOnly && !ownerReattached)
        return request.command == LocalAgentCommand::ConnectSession
            ? splitSessionFailure(211U, request, ProtectionError::RecoveryRequired)
            : splitSnapshotResponse(212U, request, snapshotLocked(ProtectionError::RecoveryRequired));
    if (ownerReattached && knownNormalOnlineRequestLocked()) rememberNormalOnlineReadinessAuthorityLocked();
    const auto admission = [&] {
        diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::CoordinatorUserAdmission);
        return native_.admitUserCommand(actor, request, record_, captured);
    }();
    if (admission != ProtectionError::None)
        return splitSnapshotResponse(213U, request, snapshotLocked(admission));
    if (request.command == LocalAgentCommand::SetProtectionMode && request.protectionMutation &&
        request.protectionMutation->mode != ProtectionMode::NoBlocking && config_.startupRecovery && !startupRecoveryComplete_ &&
        (retainsReconnectProtection(record_) || record_.phase == ProtectionPhase::OnlineProtected ||
            record_.phase == ProtectionPhase::ConnectingProtected)) {
        // A failed bootstrap readback can leave selector restoration pending
        // even after an open-only mode preference succeeded. Retry that exact
        // authenticated recovery before replaying/applying a blocking mode;
        // otherwise the wrapper must refuse every later arm indefinitely.
        if (!actor.authenticated() || !actor.alive() || !actor.hasProtectionScope() ||
            (!zeroPrincipal(record_.owner) && record_.owner.principalDigest != actor.principalKey()) ||
            !sameGeneration(captured, record_.generation))
            return splitSnapshotResponse(214U, request, snapshotLocked(ProtectionError::Unauthorized));
        const auto recovered = config_.startupRecovery();
        startupRecoveryComplete_ = recovered == ProtectionError::None;
        if (adoptFastOwnerReleaseLocked()) return splitSnapshotResponse(215U, request, snapshotLocked(ProtectionError::CleanupRequired));
        if (record_.mode == ProtectionMode::Normal && retainsReconnectProtection(record_) && !reconnectWindowValidLocked())
            (void)releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
        if (!startupRecoveryComplete_) return splitSnapshotResponse(216U, request, snapshotLocked(recovered));
    }
    if (request.command == LocalAgentCommand::ConnectSession && journalReloadPending_ &&
        actor.authenticated() && actor.alive() && actor.hasProtectionScope() &&
        (zeroPrincipal(record_.owner) || record_.owner.principalDigest == actor.principalKey()) &&
        sameGeneration(captured, record_.generation)) {
        const auto beforeRecovery = record_.generation;
        const bool priorAuthorityAuthenticated = journalAuthorityValid_;
        const auto recovered = initializeLocked();
        if (recovered.error != ProtectionError::None) return splitSessionFailure(217U, request, recovered.error);
        if (priorAuthorityAuthenticated && sameGeneration(captured, beforeRecovery) &&
            record_.owner.principalDigest == actor.principalKey()) captured = record_.generation;
    }
    if ((request.command == LocalAgentCommand::ConnectSession || request.command == LocalAgentCommand::SetProtectionMode) &&
        pendingModeDecision_) {
        if (!actor.authenticated() || !actor.alive() || !actor.hasProtectionScope() ||
            (!zeroPrincipal(record_.owner) && record_.owner.principalDigest != actor.principalKey()))
            return splitSnapshotResponse(218U, request, snapshotLocked(ProtectionError::Unauthorized));
        const auto beforeRetry = record_.generation;
        const auto retried = persistAndRunEffectsLocked(*pendingModeDecision_, true);
        if (pendingModeDecision_)
            return request.command == LocalAgentCommand::ConnectSession
                ? splitSessionFailure(219U, request, retried.error) : splitSnapshotResponse(220U, request, retried);
        if (sameGeneration(captured, beforeRetry)) {
            captured = record_.generation;
            if (publicModeRequest) {
                const auto beforeRebind = immediateNoBlockingRequest;
                reboundModeRequest.protectionMutation->expected = captured;
                if (immediateNoBlocking) {
                    immediateNoBlockingRequest = idempotencyFor(reboundModeRequest, ProtectionCommandKind::SetMode, actor);
                    const std::lock_guard modeLock(modeControlMutex_);
                    if (beforeRebind && pendingNoBlockingRequest_ == noBlockingRequestIdentity(*beforeRebind)) {
                        pendingNoBlockingRequest_ = noBlockingRequestIdentity(*immediateNoBlockingRequest);
                        pendingNoBlockingGeneration_ = captured;
                    }
                }
            }
        }
    }
    if (request.command == LocalAgentCommand::ConnectSession && store_.hasUnknownPublicationDebt())
        return splitSessionFailure(221U, request, ProtectionError::CleanupRequired);
    if (request.command == LocalAgentCommand::ConnectSession && failedRestoreCleanupGeneration_ == record_.generation) {
        if (!actor.authenticated() || !actor.alive() || !actor.hasProtectionScope() ||
            actor.principalKey() != record_.owner.principalDigest ||
            actor.authorizationEpoch() != record_.owner.authorizationEpoch || !sameGeneration(captured, record_.generation))
            return splitSessionFailure(221U, request, ProtectionError::CleanupRequired);
        const auto retried = retireUnusableStartupSelectionLocked(record_.lastError);
        if (retried.automaticRestoreAdmissionPending || !sameGeneration(captured, record_.generation) ||
            windowsProtectionOwnerStopRequested(record_) || fastOwnerReleased_.load(std::memory_order_acquire)) {
            auto response = splitSessionFailure(221U, request, ProtectionError::CleanupRequired);
            using Failure = WindowsProtectionAutomaticRestoreFailure;
            if (retried.automaticRestoreSubreason & Failure::RetiredDnsCleanup)
                response.session->adapterErrorCode = "protection_startup_dns_cleanup_required";
            else if (retried.automaticRestoreSubreason & Failure::RetiredGuardCleanup)
                response.session->adapterErrorCode = "protection_startup_guard_cleanup_required";
            else if (retried.automaticRestoreSubreason & Failure::RetiredTunnelCleanup)
                response.session->adapterErrorCode = "protection_startup_tunnel_cleanup_required";
            return response;
        }
    }
    if (request.command == LocalAgentCommand::ConnectSession && ownerReleaseCleanupPending_) {
        recordOwnerReleaseDebtLocked(221U);
        return splitSessionFailure(221U, request, ProtectionError::CleanupRequired);
    }
    // An idle mode change carries the exact release receipt forward. The
    // same owner can reset the retired Normal interruption in the new mode.
    const bool retryAfterTerminalRelease = request.command == LocalAgentCommand::ConnectSession && request.connectAuthority &&
        normalReconnectReleased_ && normalCleanupRetryAttempts_ == 0U &&
        ((completedNormalRequestRelease(record_) && normalTerminalReleaseDurable_.load(std::memory_order_acquire)) ||
            (record_.mode == ProtectionMode::Normal && record_.phase == ProtectionPhase::DisconnectedProtected && !record_.pendingStage &&
                !record_.pendingTransition && !record_.recoveryDeadlineElapsedMs && retainsReconnectProtection(record_))) &&
        record_.owner.principalDigest == actor.principalKey();
    const bool openNormalRetry = record_.mode == ProtectionMode::Normal && retryAfterTerminalRelease;
    if (request.command == LocalAgentCommand::ConnectSession && !fastOwnerReleased_.load(std::memory_order_acquire) &&
        (!normalReconnectReleased_ || retryAfterTerminalRelease) && !ownerReleaseCleanupPending_ &&
        record_.phase == ProtectionPhase::IdleOpen && journalAuthorityValid_ &&
        nativeInterruptionPending_.load(std::memory_order_acquire)) {
        // Bootstrap watcher joins before IPC. This proof also checks every
        // independent coordinator sweep and all native retirement/debt.
        (void)resetNativeInterruptionAfterQuiescence();
    }
    if (request.command == LocalAgentCommand::ConnectSession && nativeInterruptionPending_.load(std::memory_order_acquire))
        return splitSessionFailure(222U, request, ProtectionError::RecoveryRequired);
    if (request.command == LocalAgentCommand::ConnectSession && !journalAuthorityValid_)
        return splitSessionFailure(223U, request, ProtectionError::RecoveryRequired);
    if (request.command == LocalAgentCommand::ConnectSession && config_.connectionAdmission) {
        diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::CoordinatorStartupRecovery);
        auto ready = config_.connectionAdmission();
        if (ready == ProtectionError::CleanupRequired && config_.startupRecovery) {
            // An explicit Connect is also an explicit request to retry our own
            // stale cleanup; it never bypasses the normal caller admission.
            const auto recovered = config_.startupRecovery();
            startupRecoveryComplete_ = recovered == ProtectionError::None;
            nextStartupRecoveryRetry_ = config_.cleanupRetryNow() + std::chrono::seconds(60);
            ready = config_.connectionAdmission();
        }
        if (ready != ProtectionError::None) {
            if (record_.mode == ProtectionMode::Normal && retainsReconnectProtection(record_) && !reconnectWindowValidLocked())
                (void)releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ready);
            return splitSessionFailure(224U, request, ready);
        }
    }
    const auto scopedMutationKey = [&](const std::string& suffix) {
        const auto identity = actor.principalKey();
        return std::string(reinterpret_cast<const char*>(identity.data()), identity.size()) + ":" +
            std::to_string(actor.authorizationEpoch()) + ":" + request.context.idempotencyKey + suffix;
    };
    const bool scopedStage = native_.hasUserScopes() &&
        (request.command == LocalAgentCommand::StageProfile || request.command == LocalAgentCommand::StageLocalKeys ||
            request.command == LocalAgentCommand::EncryptionIdentity);
    if (scopedStage) return dispatchLegacy();
    const bool selectScope = native_.hasUserScopes() &&
        (request.command == LocalAgentCommand::ConnectSession || request.command == LocalAgentCommand::SetProtectionMode);
    if (request.command == LocalAgentCommand::ConnectSession && config_.validateConnectionSplitPolicy) {
        // The typed recovery signal belongs before ownership/ConnectIntent
        // publication, guard arming and native activation. Rejection cannot
        // create a reconnect request for a client that only needs explicit Off.
        if (!sameGeneration(captured, record_.generation))
            return splitSnapshotResponse(226U, request, snapshotLocked(ProtectionError::StaleGeneration));
        if (!actor.alive() || !actor.hasProtectionScope() || !request.sessionSelection)
            return splitSessionFailure(240U, request, ProtectionError::Unauthorized);
        const auto policy = config_.validateConnectionSplitPolicy(actor,
            request.splitTunnelPolicy.value_or(SplitTunnelPolicy{}));
        if (policy != LocalAgentError::None)
            return {.requestId = request.context.requestId, .error = policy};
    }
    if (selectScope) {
        if ((request.command == LocalAgentCommand::ConnectSession && !request.sessionSelection) ||
            (request.command == LocalAgentCommand::SetProtectionMode && (!request.protectionMutation ||
                (!ownerReattached && !sameGeneration(request.protectionMutation->expected, captured)))))
            return splitSnapshotResponse(225U, request, snapshotLocked(ProtectionError::StaleGeneration));
        if (!sameGeneration(captured, record_.generation))
            return splitSnapshotResponse(226U, request, snapshotLocked(ProtectionError::StaleGeneration));
        if (!zeroPrincipal(record_.owner) && record_.owner.principalDigest != actor.principalKey()) {
            // The native scoped admission has positively checked current
            // Release receipt, CleanOpen and every machine debt. Retire the
            // old owner durably before binding the new recipient.
            if (record_.generation.value == UINT64_MAX)
                return splitSnapshotResponse(227U, request, snapshotLocked(ProtectionError::RecoveryRequired));
            auto next = record_; next.owner = {}; ++next.generation.value;
            next.resumeSelection.reset(); next.pause.reset();
            next.generationFloor = record_.generation.value;
            const auto saved = saveRecord(next, stamp_);
            if (!saved.saved()) return splitSnapshotResponse(228U, request, snapshotLocked(storageToProtection(saved.error), saved.error));
            record_ = std::move(next); stamp_ = saved.stamp;
            publishFastSnapshotLocked();
        }
        // Blocking is machine policy. An authenticated open-only request must
        // be durable even when an optional engine cannot rebind credentials
        // because its previous cleanup is incomplete. Connect still binds and
        // validates that scope before touching any engine.
        if (!immediateNoBlocking) {
            diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::CoordinatorCallerScope);
            const auto bound = native_.prepareCallerScope(actor);
            if (bound != ProtectionError::None) return splitSnapshotResponse(229U, request, snapshotLocked(bound));
        }
    }
    if (request.command == LocalAgentCommand::ProtectionStatus) {
        if (!actor.alive() || !actor.hasProtectionScope()) {
            auto denied = snapshotLocked(ProtectionError::Unauthorized);
            return splitSnapshotResponse(230U, request, denied);
        }
        ProtectionCommand command{.kind = ProtectionCommandKind::Status, .actor = requestActor(actor), .expected = record_.generation};
        return splitSnapshotResponse(231U, request, applyLocked(command, request.command));
    }

    if ((request.command >= LocalAgentCommand::SetProtectionMode &&
        request.command <= LocalAgentCommand::ReattachProtectionOwner) || request.command == LocalAgentCommand::DisconnectProtected) {
        if (!actor.alive() || !actor.hasProtectionScope() || !request.protectionMutation ||
            !(selectScope || sameGeneration(captured, record_.generation))) {
            return splitSnapshotResponse(232U, request, snapshotLocked(ProtectionError::Unauthorized));
        }
        const auto operation = request.command == LocalAgentCommand::DisconnectProtected ? ProtectionOperation::DisconnectProtected
            : static_cast<ProtectionOperation>(static_cast<unsigned>(request.command) - static_cast<unsigned>(LocalAgentCommand::SetProtectionMode) + 1U);
        if (!validProtectionMutation(operation, *request.protectionMutation))
            return splitSnapshotResponse(233U, request, snapshotLocked(ProtectionError::CodecInvalid));
        if (operation == ProtectionOperation::DisconnectProtected &&
            lastExplicitOwnerStopGeneration(record_) == record_.generation)
            return splitSnapshotResponse(234U, request, snapshotLocked(ProtectionError::StaleGeneration));
        if (operation == ProtectionOperation::DisconnectProtected && record_.legacyUnmanagedSession && record_.mode != ProtectionMode::NoBlocking)
            return splitSnapshotResponse(234U, request, snapshotLocked(ProtectionError::Unavailable));
        auto command = commandFromRequestLocked(actor, request, kindForOperation(operation));
        if (selectScope || ownerReattached) command.expected = record_.generation;
        if (operation == ProtectionOperation::SetMode && request.protectionMutation->mode == ProtectionMode::Strict &&
            !native_.guardedEngineAvailable(std::nullopt))
            return splitSnapshotResponse(235U, request, snapshotLocked(ProtectionError::Unavailable));
        if (zeroPrincipal(record_.owner) &&
            (operation == ProtectionOperation::SetMode || operation == ProtectionOperation::Release)) {
            if (!sameGeneration(command.expected, record_.generation))
                return splitSnapshotResponse(236U, request, snapshotLocked(ProtectionError::StaleGeneration));
            auto acquire = commandFromRequestLocked(actor, request, ProtectionCommandKind::Acquire);
            acquire.idempotency.keyDigest = digestText(scopedMutationKey(":acquire-owner"), 31U);
            const auto acquired = applyLocked(acquire, request.command);
            if (acquired.error != ProtectionError::None) return splitSnapshotResponse(237U, request, acquired);
            command.expected = record_.generation;
        }
        if (operation == ProtectionOperation::SetMode) command.requestedMode = request.protectionMutation->mode;
        if (operation == ProtectionOperation::Pause) command.pauseSeconds = request.protectionMutation->pauseSeconds;
        if (operation == ProtectionOperation::Release) command.releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease;
        if (operation == ProtectionOperation::DisconnectProtected) command.releaseReason = ProtectionReleaseReason::AdministrativeRecovery;
        if (operation == ProtectionOperation::Reattach &&
            (!sameGeneration(command.expected, record_.generation) ||
             !native_.beginUserReattach(actor, record_)))
            return splitSnapshotResponse(238U, request, snapshotLocked(ProtectionError::RecoveryRequired));
        const auto restoring = startupRestoreRequestLocked();
        auto applied = applyLocked(command, request.command);
        if (immediateNoBlocking && pendingModeDecision_ && pendingModeDecision_->record.mode == ProtectionMode::NoBlocking) {
            const auto& pending = pendingModeDecision_->record;
            deferNoBlockingRetirement = pending.pendingTransition &&
                pending.pendingTransition->command == ProtectionCommandKind::SetMode &&
                pending.pendingTransition->idempotency == command.idempotency;
            for (std::size_t i = 0U; !deferNoBlockingRetirement && i < pending.idempotencyReceiptCount; ++i) {
                const auto& receipt = pending.idempotencyReceipts[i];
                deferNoBlockingRetirement = receipt.completed && receipt.command == ProtectionCommandKind::SetMode &&
                    receipt.generation == pending.generation && receipt.idempotency == command.idempotency;
            }
        }
        if (operation == ProtectionOperation::SetMode && command.requestedMode == ProtectionMode::NoBlocking &&
            applied.error == ProtectionError::None && applied.record.mode == ProtectionMode::NoBlocking &&
            applied.stamp && applied.stamp->recordDigest == digestJournalRecord(applied.record))
            retirePendingNoBlockingRequest(command.idempotency);
        if (operation == ProtectionOperation::Reattach && applied.commandError == ProtectionError::None) {
            if (restoring) startupRestoreHandover_ = {.request = *restoring, .generation = record_.generation};
            if (native_.completeUserReattach(record_)) {
                adoptStartupRestoreLocked(restoring);
                applied.error = ProtectionError::None;
            } else {
                lastError_ = ProtectionError::RecoveryRequired;
                applied = snapshotLocked(lastError_);
            }
        }
        auto response = splitSnapshotResponse(239U, request, applied);
        if (operation == ProtectionOperation::DisconnectProtected && response.protection && response.protection->available) {
            // The response is tied to the authenticated original key/body,
            // including after automatic Reattach or later journal mutations.
            for (std::size_t i = 0U; i < applied.record.idempotencyReceiptCount; ++i) {
                const auto& receipt = applied.record.idempotencyReceipts[i];
                if (receipt.command == ProtectionCommandKind::DisconnectProtected && receipt.completed &&
                    receipt.idempotency == command.idempotency &&
                    (receipt.deadlineElapsedMs == RetainedReconnectDeadline || receipt.deadlineElapsedMs == ReleasedReconnectDeadline)) {
                    response.protection->reconnectEpoch = receipt.generation;
                    break;
                }
            }
        }
        return response;
    }

    if (request.command == LocalAgentCommand::ConnectSession) {
        if (!actor.alive() || !actor.hasProtectionScope() || !request.sessionSelection || !(selectScope || sameGeneration(captured, record_.generation))) {
            return splitSessionFailure(240U, request, ProtectionError::Unauthorized);
        }
        if (request.connectAuthority && !connectAuthorityAllowed(*request.connectAuthority, record_))
            return splitSnapshotResponse(289U, request, snapshotLocked(ProtectionError::StaleGeneration));
        // The expired lease never re-arms from the old request, but the same
        // authenticated owner may retry after exact fail-open cleanup.
        if (record_.mode == ProtectionMode::Normal && normalReconnectReleased_ && !openNormalRetry)
            return splitSessionFailure(241U, request, ProtectionError::CleanupRequired);
        if (config_.isDuplicateActiveConnect && actor.authenticated() && sameGeneration(captured, record_.generation) &&
            record_.owner == requestActor(actor).identity && !record_.pendingStage && !record_.pendingTransition &&
            (record_.phase == ProtectionPhase::OnlineProtected || record_.phase == ProtectionPhase::ConnectingProtected ||
                record_.legacyUnmanagedSession)) {
            const auto operation = idempotencyFor(request, ProtectionCommandKind::ConnectIntent, actor);
            const auto end = record_.idempotencyReceipts.begin() + record_.idempotencyReceiptCount;
            const bool knownKey = std::any_of(record_.idempotencyReceipts.begin(), end,
                [&](const auto& receipt) { return receipt.idempotency.keyDigest == operation.keyDigest; });
            if (!knownKey && config_.isDuplicateActiveConnect(actor, request)) {
                if (adoptFastOwnerReleaseLocked())
                    return splitSessionFailure(250U, request, ProtectionError::CleanupRequired);
                if (terminalNormalInterrupt_.load(std::memory_order_acquire) ||
                    nativeInterruptionPending_.load(std::memory_order_acquire))
                    return splitSessionFailure(299U, request, ProtectionError::RecoveryRequired);
                return {.requestId = request.context.requestId,
                    .session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Connected,
                        .selection = request.sessionSelection}};
            }
        }
        const bool selectedGuarded = native_.guardedEngineAvailable(request.sessionSelection);
        if (!selectedGuarded) {
            if (record_.mode == ProtectionMode::Strict || !native_.unmanagedEngineAvailable(*request.sessionSelection))
                return splitSessionFailure(242U, request, ProtectionError::Unavailable);
            const auto proof = native_.originalSelectionProof(request.sessionSelection);
            if (!proof.proof || !proof.proof->stagedSelectionPresent || proof.originalValidityExpired)
                return splitSessionFailure(243U, request, ProtectionError::ProfileExpired);
            const auto nativeObservation = native_.observeProtection();
            const bool ownUnmanagedRequest =
                (record_.legacyUnmanagedSession || (record_.mode == ProtectionMode::NoBlocking && retainsReconnectProtection(record_))) &&
                actor.authenticated() && !nativeObservation.foreignGuard && !nativeObservation.legacyV1Journal &&
                nativeObservation.state != WindowsProtectionObservedState::ForeignBusy &&
                record_.owner == requestActor(actor).identity && sameGeneration(captured, record_.generation);
            const bool reconnectReady = record_.phase == ProtectionPhase::IdleOpen ||
                (record_.phase == ProtectionPhase::DisconnectedProtected &&
                    (record_.legacyUnmanagedSession || (record_.mode == ProtectionMode::NoBlocking && retainsReconnectProtection(record_))));
            if (!reconnectReady || record_.pendingStage || record_.pendingTransition ||
                (!windowsProtectionOpenAdmissionAllowed(record_.mode, nativeObservation) && !ownUnmanagedRequest))
                return splitSessionFailure(244U, request, ProtectionError::RecoveryRequired);
            auto owner = commandFromRequestLocked(actor, request, ProtectionCommandKind::Acquire);
            auto acquired = applyLocked(owner, request.command, request.connectAuthority);
            if (acquired.error != ProtectionError::None) return splitSessionFailure(245U, request, acquired.error);
            record_.capabilities.mode = false; record_.capabilities.normalPause = false;
            record_.capabilities.guardedEngineAvailable = false; record_.resumeSelection.reset();
            record_.phase = ProtectionPhase::IdleOpen;
            record_.legacyUnmanagedSession = true;
            if (record_.mode == ProtectionMode::NoBlocking) {
                // An admitted unmanaged request also owns independent Q. A
                // failed first begin must remain requested, not become the
                // preceding Stop when bootstrap reads canonical IdleOpen.
                for (std::size_t i = 0U; i < record_.idempotencyReceiptCount; ++i) {
                    auto& receipt = record_.idempotencyReceipts[i];
                    if (receipt.completed && receipt.command == ProtectionCommandKind::Acquire && receipt.generation == record_.generation)
                        receipt.deadlineElapsedMs = RetainedReconnectDeadline;
                }
            }
            const auto saved = saveRecord(record_, stamp_);
            if (!saved.saved()) return splitSessionFailure(246U, request, storageToProtection(saved.error));
            stamp_ = saved.stamp;
            if (const auto configured = configureNativeProtectionMode(record_.mode); configured != ProtectionError::None)
                return splitSessionFailure(247U, request, configured);
            if (const auto begun = native_.beginConnectionProtection(); begun != ProtectionError::None)
                return splitSessionFailure(248U, request, begun);
            if (fastOwnerReleased_.load(std::memory_order_acquire)) return splitSessionFailure(249U, request, ProtectionError::CleanupRequired);
            return dispatchLegacy();
        }
        auto command = commandFromRequestLocked(actor, request, ProtectionCommandKind::ConnectIntent);
        command.expected = record_.generation.value == 0U ? Generation{.machineSessionId = config_.machineSessionId, .value = config_.initialGeneration} : record_.generation;
        if (record_.phase == ProtectionPhase::SafeModeProtected) {
            const auto now = config_.cleanupRetryNow();
            if (now < nextSafeModeAttempt_ || !retainsReconnectProtection(record_))
                return splitSessionFailure(252U, request, ProtectionError::SafeModeActive);
            nextSafeModeAttempt_ = now + std::chrono::milliseconds(SafeModeRetryMilliseconds);
            command.releaseReason = ProtectionReleaseReason::StartupRecovery;
        } else if (openNormalRetry) {
            command.releaseReason = ProtectionReleaseReason::StartupRecovery;
        } else {
            command.releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease;
        }
        auto beforeLegacy = applyLocked(command, request.command, request.connectAuthority);
        if (fastOwnerReleased_.load(std::memory_order_acquire)) {
            (void)adoptFastOwnerReleaseLocked();
            return splitSessionFailure(250U, request, ProtectionError::CleanupRequired);
        }
        if (beforeLegacy.error != ProtectionError::None) {
            if (!nativeConnectFailureCode_.empty()) return splitSnapshotResponse(251U, request, beforeLegacy);
            return splitSessionFailure(252U, request, beforeLegacy.error);
        }
        // NoBlocking completes its durable ConnectIntent at Publish without a
        // native arm effect. Restore independent selectors before engine work.
        if (record_.mode == ProtectionMode::NoBlocking || openNormalRetry) {
            if (const auto begun = native_.beginConnectionProtection(); begun != ProtectionError::None) {
                // The user request was already durable. A failed selected
                // publication/readback must survive restart as requested,
                // just like an unavailable engine after publication.
                (void)retainReconnectFailureLocked(begun);
                return splitSessionFailure(253U, request, begun);
            }
            if (fastOwnerReleased_.load(std::memory_order_acquire)) return splitSessionFailure(254U, request, ProtectionError::CleanupRequired);
        }
        if (record_.mode == ProtectionMode::Normal && terminalNormalInterrupt_.load(std::memory_order_acquire)) {
            // The lease also covers the first native arm, before dispatchLegacy()
            // exists. A late successful native acknowledgement cannot start
            // a fresh engine after that arm exhausted the blocking budget.
            (void)releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::RecoveryRequired);
            return splitSessionFailure(255U, request, ProtectionError::RecoveryRequired);
        }
        normalCleanupRetryAttempts_ = 0U;
        nextNormalCleanupRetry_ = {};
        auto legacyResponse = dispatchLegacy();
        if (adoptFastOwnerReleaseLocked()) return splitSessionFailure(256U, request, ProtectionError::CleanupRequired);
        if (record_.mode == ProtectionMode::Normal && terminalNormalInterrupt_.load(std::memory_order_acquire)) {
            (void)releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::RecoveryRequired);
            return splitSessionFailure(257U, request, ProtectionError::RecoveryRequired);
        }
        if (legacyResponse.session && legacyResponse.session->succeeded()) {
            const auto readiness = native_.readinessEvidence();
            const std::string readinessText = std::string(readiness.engineAccepted ? "1" : "0") +
                (readiness.nativeHandshakeFresh ? "1" : "0") + (readiness.peerRxObserved ? "1" : "0") +
                (readiness.peerRxRequired ? "1" : "0");
            ProtectionCommand observed{.kind = ProtectionCommandKind::ObserveConnection,
                .actor = requestActor(actor), .expected = record_.generation,
                .idempotency = {.keyDigest = digestText(scopedMutationKey(":ready:" + std::to_string(record_.generation.value)), 21U),
                    .requestDigest = digestText("connect-readiness:" + readinessText, 22U)},
                .readiness = readiness};
            if (record_.phase == ProtectionPhase::ConnectingProtected || record_.phase == ProtectionPhase::OnlineProtected)
                (void)applyLocked(observed, request.command);
        } else {
            // Every admitted Connect carries requested intent until Online,
            // Stop or its Normal deadline. Failure keeps that same ledger;
            // it cannot turn selected policy into an idle preference on crash.
            (void)retainReconnectFailureLocked(ProtectionError::RecoveryRequired);
        }
        return legacyResponse;
    }

    if (request.command == LocalAgentCommand::DisconnectSession) {
        if (!actor.alive() || !actor.hasProtectionScope() || !(selectScope || sameGeneration(captured, record_.generation))) {
            return splitSessionFailure(258U, request, ProtectionError::Unauthorized);
        }
        if (ownerReleaseCleanupPending_ && windowsProtectionOwnerStopRequested(record_)) {
            // Legacy/explicit Stop may follow independent owner opening (28)
            // with serialized Disconnect (4). Finish that accepted Release here;
            // a new DisconnectProtected reducer command cannot cross its
            // interruption fence and would leave all cleanup for next Connect.
            // Current native admission above, the exact stopped owner and the
            // captured generation remain mandatory; automatic disconnects gain
            // no new release authority from this branch.
            return completePendingOwnerReleaseLocked(actor, request, captured);
        }
        if (lastExplicitOwnerStopGeneration(record_) == record_.generation &&
            record_.phase == ProtectionPhase::IdleOpen) {
            // A legacy disconnect from a late health result is already
            // satisfied. It cannot replace the owner's open terminal state.
            return {.requestId = request.context.requestId,
                .session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Disconnected}};
        }
        // Legacy disconnect also serves automatic replacement/network-loss
        // cleanup. Only the separate owner release authorises opening the
        // managed guard; Normal user Stop already sends that second command.
        if (!record_.legacyUnmanagedSession) {
            auto command = commandFromRequestLocked(actor, request, ProtectionCommandKind::DisconnectProtected);
            if (retainsReconnectProtection(record_) || record_.phase == ProtectionPhase::OnlineProtected ||
                record_.phase == ProtectionPhase::ConnectingProtected)
                command.releaseReason = ProtectionReleaseReason::AdministrativeRecovery;
            const auto cleanup = applyLocked(command, request.command);
            if (cleanup.error != ProtectionError::None) return splitSessionFailure(259U, request, cleanup.error);
            return {.requestId = request.context.requestId,
                .session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Disconnected}};
        }
        auto command = commandFromRequestLocked(actor, request, ProtectionCommandKind::DisconnectProtected);
        command.releaseReason = record_.mode == ProtectionMode::NoBlocking
            ? ProtectionReleaseReason::AdministrativeRecovery : ProtectionReleaseReason::NormalDisconnect;
        const auto cleanup = applyLocked(command, request.command);
        if (cleanup.error != ProtectionError::None) return splitSessionFailure(260U, request, cleanup.error);
        if (record_.mode == ProtectionMode::Normal) {
            // Preserve the older unsupported Normal request flag. Automatic
            // teardown is not user Stop and grants no protected 45s window.
            record_.phase = ProtectionPhase::IdleOpen;
            reconnectEpoch_ = {};
            const auto saved = saveRecord(record_, stamp_);
            if (!saved.saved()) return splitSessionFailure(261U, request, storageToProtection(saved.error));
            stamp_ = saved.stamp;
        }
        // The legacy engine still receives teardown, while the coordinator
        // retains independent selected intent until terminal Release/Stop.
        return dispatchLegacy();
    }

    if (request.command == LocalAgentCommand::ReleaseProtection) {
        if (!actor.alive() || !actor.hasProtectionScope() || !(selectScope || sameGeneration(captured, record_.generation))) {
            return splitSessionFailure(262U, request, ProtectionError::Unauthorized);
        }
        if (ownerReleaseCleanupPending_ && windowsProtectionOwnerStopRequested(record_)) {
            // CLI cleanup after failed Connect completes the already accepted
            // command 28. A fresh reducer Release would advance generation
            // beyond the frozen Stop authority and make every save conflict.
            return completePendingOwnerReleaseLocked(actor, request, captured);
        }
        // Legacy clients call this automatically after DisconnectSession.
        // Strict protection requires the separate explicit v2 owner action.
        if (record_.mode == ProtectionMode::Strict)
            return splitSessionFailure(263U, request, ProtectionError::RecoveryRequired);
        auto command = commandFromRequestLocked(actor, request, ProtectionCommandKind::Release);
        if (zeroPrincipal(record_.owner)) {
            auto acquire = commandFromRequestLocked(actor, request, ProtectionCommandKind::Acquire);
            acquire.idempotency.keyDigest = digestText(scopedMutationKey(":acquire-owner"), 31U);
            const auto acquired = applyLocked(acquire, request.command);
            if (acquired.error != ProtectionError::None) return splitSessionFailure(264U, request, acquired.error);
            command.expected = record_.generation;
        }
        command.releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease;
        const auto released = applyLocked(command, request.command);
        if (released.error != ProtectionError::None) return splitSessionFailure(265U, request, released.error);
        LocalAgentWireResponse response;
        response.requestId = request.context.requestId;
        response.error = LocalAgentError::None;
        response.session = LocalAgentSessionResult{.error = LocalAgentError::None,
            .sessionError = LocalAgentSessionError::None,
            .state = LocalAgentConnectionState::Disconnected};
        return response;
    }
    if (!actor.alive() || !actor.hasProtectionScope() || !(selectScope || sameGeneration(captured, record_.generation))) {
        recordWindowsSplitPolicyResult(request.command, 266U, LocalAgentError::AuthenticationRequired);
        return {.requestId = request.context.requestId, .error = LocalAgentError::AuthenticationRequired};
    }
    const bool publicRead = publicMetadataRead;
    if (!publicRead && !zeroPrincipal(record_.owner) &&
        (record_.owner.principalDigest != actor.principalKey() || record_.owner.logonDigest != actor.logonKey() ||
            record_.owner.authorizationEpoch != actor.authorizationEpoch()) && !samePrincipalRelogon) {
        recordWindowsSplitPolicyResult(request.command, 267U, LocalAgentError::AuthenticationRequired);
        return {.requestId = request.context.requestId, .error = LocalAgentError::AuthenticationRequired};
    }
    const bool readOnly = publicRead || request.command == LocalAgentCommand::SessionStatus ||
        request.command == LocalAgentCommand::SessionHealth || request.command == LocalAgentCommand::GetTunnelRoute ||
        request.command == LocalAgentCommand::OpenVpnLanStatus || request.command == LocalAgentCommand::StandbyHealth ||
        request.command == LocalAgentCommand::CounterHealth ||
        request.command == LocalAgentCommand::EgressHealth || request.command == LocalAgentCommand::StandbyHealthProof ||
        (request.command >= LocalAgentCommand::DiagnosticCapabilities && request.command <= LocalAgentCommand::DiagnosticTunnelRoute);
    if (!readOnly && (record_.phase == ProtectionPhase::PausedOpen || record_.phase == ProtectionPhase::PausePreparing ||
        record_.phase == ProtectionPhase::ResumePreparing || record_.phase == ProtectionPhase::SafeModeProtected ||
        record_.pendingTransition || record_.pendingStage)) {
        recordWindowsSplitPolicyResult(request.command, 268U);
        return {.requestId = request.context.requestId, .error = LocalAgentError::Rejected};
    }
    if (request.command == LocalAgentCommand::SessionStatus) {
        const auto reconnectPending = [] {
            return LocalAgentSessionResult{.error = LocalAgentError::Rejected,
                .sessionError = LocalAgentSessionError::RecoveryRequired,
                .adapterErrorCode = "service_reconnect_pending", .state = LocalAgentConnectionState::Disconnected};
        };
        const auto serviceRestorePending = [&] {
            if (record_.owner.principalDigest != actor.principalKey() ||
                record_.owner.authorizationEpoch != actor.authorizationEpoch() || !record_.resumeSelection ||
                windowsProtectionOwnerStopRequested(record_) || ownerReleaseCleanupPending_ ||
                fastOwnerReleased_.load(std::memory_order_acquire)) return false;
            if (onlineOutageGeneration_ == record_.generation) return true;
            return startupRestoreGeneration_ == record_.generation &&
                (retainsReconnectProtection(record_) || record_.phase == ProtectionPhase::ConnectingProtected ||
                    (normalReconnectReleased_ && completedNormalRequestRelease(record_) &&
                        normalTerminalReleaseDurable_.load(std::memory_order_acquire)));
        };
        const auto sanitizeEndedRequest = [&]() -> std::optional<LocalAgentWireResponse> {
            (void)adoptFastOwnerReleaseLocked();
            const bool dnsClean = !config_.connectionDnsCleanupComplete || config_.connectionDnsCleanupComplete();
            std::lock_guard authorityLock(authorityMutex_);
            const bool stopped = fastOwnerReleased_.load(std::memory_order_acquire);
            const bool noRequest = windowsBootstrapProtectionHasNoConnectionRequest(record_) ||
                windowsProtectionOwnerStopRequested(record_) || ownerReleaseCleanupPending_ || stopped;
            if (!noRequest) return std::nullopt;
            if (serviceRestorePending())
                return LocalAgentWireResponse{.requestId = request.context.requestId, .session = reconnectPending()};
            // Native status can lag a completed release or return an old
            // Connected snapshot after a Stop accepted during that read. It
            // cannot mint requested intent absent from durable authority.
            const bool clean = record_.phase == ProtectionPhase::IdleOpen &&
                !record_.pendingStage && !record_.pendingTransition && journalAuthorityValid_ &&
                !authorityReadPending_.load(std::memory_order_acquire) &&
                !newerJournalPending_.load(std::memory_order_acquire) &&
                !ownerReleaseCleanupPending_ && !stopped && normalCleanupRetryAttempts_ == 0U &&
                independentSweeps_.load(std::memory_order_acquire) == 0U && dnsClean &&
                observation_.state == WindowsProtectionObservedState::CleanOpen &&
                !observation_.nativeOwnedGuard && !observation_.preexistingGuard && !observation_.selectiveGuard;
            LocalAgentSessionResult session{.state = LocalAgentConnectionState::Disconnected};
            if (!clean) {
                // No selection is invented for pending cleanup. This is a
                // failed observation, never a successful clean Disconnect.
                session.error = LocalAgentError::Rejected;
                session.sessionError = LocalAgentSessionError::CleanupFailure;
                session.adapterErrorCode = "service_request_cleanup_pending";
            }
            return LocalAgentWireResponse{.requestId = request.context.requestId, .session = std::move(session)};
        };
        if (auto ended = sanitizeEndedRequest()) return std::move(*ended);
        auto response = dispatchLegacy();
        if (auto ended = sanitizeEndedRequest()) return std::move(*ended);
        if (response.session &&
            response.session->state == LocalAgentConnectionState::Disconnected && serviceRestorePending())
            response.session = reconnectPending();
        return response;
    }
    const bool attachLan = request.command == LocalAgentCommand::ConnectOpenVpnLan;
    if ((attachLan || request.command == LocalAgentCommand::DisconnectOpenVpnLan) &&
        record_.resumeSelection && !windowsBootstrapProtectionHasNoConnectionRequest(record_) &&
        journalAuthorityValid_ && requestActor(actor).identity == record_.owner) {
        auto response = dispatchLegacy();
        const auto& lan = response.openVpnLanStatus;
        if (response.error != LocalAgentError::None || !lan || lan->error != LocalAgentError::None ||
            !lan->available || lan->cleanupRequired || lan->connected != attachLan ||
            (attachLan && !lan->nativeAuthenticated)) return response;

        // A standalone operation changes only the LAN fields. Persist them
        // before reporting success so replacement can capture the same intent
        // even though service shutdown discards the in-memory credential.
        auto next = record_;
        next.resumeSelection = windowsProtectionPrimarySelection(*record_.resumeSelection);
        if (attachLan) {
            const auto observed = native_.originalSelectionProof(std::nullopt);
            if (!observed.lanConnected || !observed.proof || !observed.proof->lanRequested ||
                !observed.proof->lanSelectionPresent || isZeroDigest(observed.proof->lanSelectionDigest) ||
                observed.originalValidityExpired || observed.originalSelectionRemoved || observed.lanRestoreProofMissing ||
                windowsProtectionPrimarySelection(*observed.proof) != *next.resumeSelection) return response;
            next.resumeSelection = observed.proof;
        }
        if (next.resumeSelection == record_.resumeSelection) return response;

        const auto saved = saveRecord(next, stamp_);
        if (saved.stamp) stamp_ = saved.stamp;
        const bool ownerStopped = adoptFastOwnerReleaseLocked();
        if (!saved.saved() || ownerStopped)
            return {.requestId = request.context.requestId, .error = ownerStopped
                ? LocalAgentError::Rejected : protectionToLocal(storageToProtection(saved.error))};
        record_ = std::move(next);
        rememberNormalOnlineReadinessAuthorityLocked();
        return response;
    }
    return dispatchLegacy();
}

JournalRecord WindowsProtectionCoordinator::initialRecordLocked(
    const WindowsProtectionObservation& observation,
    const ClockSample& clock) const
{
    JournalRecord record;
    record.mode = config_.defaultMode;
    record.modeExplicitlyChosen = record.mode == ProtectionMode::Strict || record.mode == ProtectionMode::Normal;
    if (observation.legacyV1Journal || !windowsProtectionOpenAdmissionAllowed(record.mode, observation))
        record.phase = ProtectionPhase::RecoveryProtected;
    else record.phase = ProtectionPhase::IdleOpen;
    record.generation = {.machineSessionId = config_.machineSessionId, .value = std::max<std::uint64_t>(config_.initialGeneration, 1U)};
    record.generationFloor = record.generation.value - 1U;
    record.clockAnchor = clock;
    record.capabilities = currentCapabilitiesLocked(std::nullopt);
    return record;
}

ProtectionCapabilities WindowsProtectionCoordinator::currentCapabilitiesLocked(
    const std::optional<LocalAgentSessionSelection>& selection) const
{
    ProtectionCapabilities capabilities;
    capabilities.status = true;
    capabilities.mode = true;
    capabilities.normalPause = record_.mode != ProtectionMode::NoBlocking && native_.guardedEngineAvailable(selection);
    capabilities.strictPause = false;
    capabilities.ownerReattach = true;
    capabilities.guardedEngineAvailable = native_.guardedEngineAvailable(selection);
    return capabilities;
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::snapshotLocked(
    const ProtectionError error,
    const WindowsProtectionStateStoreError storageError) const
{
    WindowsProtectionCoordinatorSnapshot snapshot;
    snapshot.initialized = initialized_;
    snapshot.record = record_;
    snapshot.reconnectEpoch = reconnectEpoch_;
    snapshot.stamp = stamp_;
    snapshot.storageError = storageError == WindowsProtectionStateStoreError::None ? lastStorageError_ : storageError;
    snapshot.commandError = error;
    snapshot.error = error == ProtectionError::None && automaticRestoreFailure_ != ProtectionError::None &&
        !windowsProtectionOwnerStopRequested(record_) && record_.phase != ProtectionPhase::OnlineProtected
        ? automaticRestoreFailure_ : error;
    snapshot.observation = observation_;
    if (ownerReleaseCleanupPending_ && lastExplicitOwnerStopGeneration(record_) == record_.generation)
        snapshot.ownerStopCleanup = ownerReleaseRetryGeneration_ == record_.generation && ownerReleaseEscalation_ != OwnerStopCleanup::None
            ? ownerReleaseEscalation_ : OwnerStopCleanup::Retrying;
    return snapshot;
}

LocalAgentWireResponse WindowsProtectionCoordinator::responseFromSnapshot(
    const LocalAgentWireRequest& request,
    const WindowsProtectionCoordinatorSnapshot& snapshot) const
{
    if (request.command == LocalAgentCommand::ConnectSession && snapshot.error != ProtectionError::None &&
        !nativeConnectFailureCode_.empty()) {
        auto response = legacySessionFailure(request, snapshot.error);
        response.session->sessionError = LocalAgentSessionError::AdapterFailure;
        response.session->adapterErrorCode = nativeConnectFailureCode_;
        return response;
    }
    LocalAgentWireResponse response;
    response.requestId = request.context.requestId;
    // Modern responses carry their typed error inside the protection payload.
    response.error = LocalAgentError::None;
    ProtectionSnapshot publicSnapshot;
    if (snapshot.error == ProtectionError::Unauthorized || snapshot.error == ProtectionError::MachineBusy) {
        publicSnapshot = request.command == LocalAgentCommand::ProtectionStatus && snapshot.error == ProtectionError::MachineBusy
            ? minimalOwnerStopSnapshot(snapshot.record, snapshot.error) : ProtectionSnapshot{};
        publicSnapshot.error = snapshot.error;
        response.protection = publicSnapshot;
        return response;
    }
    publicSnapshot.available = snapshot.initialized && !isZeroSessionId(snapshot.record.generation.machineSessionId) && snapshot.record.generation.value != 0U;
    publicSnapshot.mode = snapshot.record.mode;
    publicSnapshot.phase = snapshot.record.phase;
    publicSnapshot.generation = snapshot.record.generation;
    publicSnapshot.lastOwnerStop = lastExplicitOwnerStopGeneration(snapshot.record);
    publicSnapshot.capabilities = snapshot.record.capabilities;
    const auto effectiveCapabilities = currentCapabilitiesLocked(std::nullopt);
    const bool fullResumeProof = snapshot.record.resumeSelection &&
        snapshot.record.resumeSelection->stagedSelectionPresent &&
        !isZeroDigest(snapshot.record.resumeSelection->stagedSelectionDigest) &&
        snapshot.record.resumeSelection->profileValidityAnchorPresent &&
        !isZeroDigest(snapshot.record.resumeSelection->profileValidityAnchorDigest) &&
        snapshot.record.resumeSelection->originalValidityProofPreserved &&
        (!snapshot.record.resumeSelection->lanRequested ||
            (snapshot.record.resumeSelection->lanSelectionPresent &&
                !isZeroDigest(snapshot.record.resumeSelection->lanSelectionDigest)));
    publicSnapshot.capabilities.normalPause = publicSnapshot.capabilities.normalPause && effectiveCapabilities.normalPause && fullResumeProof;
    publicSnapshot.capabilities.guardedEngineAvailable = publicSnapshot.capabilities.guardedEngineAvailable && effectiveCapabilities.guardedEngineAvailable;
    publicSnapshot.capabilities.strictPause = false;
    publicSnapshot.observed = toPublicObservation(snapshot.observation);
    if ((snapshot.record.mode == ProtectionMode::NoBlocking || completedOwnerRelease(snapshot.record) ||
            snapshot.record.phase == ProtectionPhase::IdleOpen) &&
        snapshot.observation.state == WindowsProtectionObservedState::CleanOpen &&
        (!snapshot.observation.foreignGuard || (snapshot.record.mode == ProtectionMode::Normal &&
            snapshot.record.phase == ProtectionPhase::IdleOpen)) &&
        !snapshot.observation.nativeOwnedGuard && !snapshot.observation.preexistingGuard && !snapshot.observation.selectiveGuard)
        publicSnapshot.observed = ProtectionObservation::Open;
    if ((snapshot.record.mode == ProtectionMode::NoBlocking || completedOwnerRelease(snapshot.record) ||
            snapshot.record.phase == ProtectionPhase::IdleOpen) &&
        snapshot.observation.state == WindowsProtectionObservedState::OpenUnverified && !snapshot.observation.foreignGuard &&
        !snapshot.observation.nativeOwnedGuard && !snapshot.observation.preexistingGuard && !snapshot.observation.selectiveGuard)
        publicSnapshot.observed = ProtectionObservation::Unknown;
    publicSnapshot.remainingPauseSeconds = static_cast<std::uint32_t>(remainingSeconds(snapshot.record, native_.trustedClock()));
    publicSnapshot.profileExpired = snapshot.error == ProtectionError::ProfileExpired ||
        (snapshot.error == ProtectionError::ClockUntrusted && signedValidityRenewalPending(snapshot.record));
    const auto original = native_.originalSelectionProof(std::nullopt);
    // In IdleOpen this pair identifies an authenticated startup renewal.
    // An unrelated clock error does not imply a pending connection request.
    if (snapshot.error != ProtectionError::ClockUntrusted || snapshot.record.phase != ProtectionPhase::IdleOpen)
        publicSnapshot.profileExpired = publicSnapshot.profileExpired || original.originalValidityExpired;
    publicSnapshot.lanRestoreRequired = original.lanRestoreProofMissing ||
        (!original.lanConnected && snapshot.record.resumeSelection && snapshot.record.resumeSelection->lanRequested &&
            (!original.proof || original.proof->lanSelectionDigest != snapshot.record.resumeSelection->lanSelectionDigest));
    // Pause must supply the same complete selection that the reducer would
    // save for Resume. A boot restored with only the primary cannot prove it.
    publicSnapshot.capabilities.normalPause = publicSnapshot.capabilities.normalPause &&
        original.proof == snapshot.record.resumeSelection && !original.originalValidityExpired &&
        !original.originalSelectionRemoved && !original.lanRestoreProofMissing;
    publicSnapshot.error = snapshot.error;
    if (request.command == LocalAgentCommand::ProtectionStatus) projectOwnerStopCleanup(publicSnapshot, snapshot);
    if (request.command == LocalAgentCommand::ProtectionStatus && ownerReleaseCleanupPending_ &&
        windowsProtectionOwnerStopRequested(snapshot.record) && publicSnapshot.error == ProtectionError::None)
        publicSnapshot.error = ProtectionError::CleanupRequired;
    const bool awaitingCleanupPass = request.command == LocalAgentCommand::ProtectionStatus &&
        config_.ownerReleaseCleanupRequested && publicSnapshot.ownerStopCleanup == OwnerStopCleanup::Retrying &&
        snapshot.observation.state == WindowsProtectionObservedState::CleanOpen &&
        (ownerReleaseRetryGeneration_ != snapshot.record.generation || ownerReleaseFailedPasses_ == 0U);
    if (awaitingCleanupPass) publicSnapshot.error = ProtectionError::DurableWriteRequired;
    if ((publicSnapshot.phase == ProtectionPhase::IdleOpen || windowsProtectionOwnerStopRequested(snapshot.record)) &&
        config_.connectionDnsCleanupComplete &&
        !config_.connectionDnsCleanupComplete()) {
        publicSnapshot.phase = ProtectionPhase::RecoveryProtected;
        if (!awaitingCleanupPass) publicSnapshot.error = ProtectionError::CleanupRequired;
    }
    projectOnlineProtection(publicSnapshot, snapshot.observation);
    response.protection = publicSnapshot;
    return response;
}

RequestActor WindowsProtectionCoordinator::requestActor(const AuthenticatedDiagnosticActor& actor) const noexcept
{
    return {.identity = {.principalDigest = actor.principalKey(), .logonDigest = actor.logonKey(), .authorizationEpoch = actor.authorizationEpoch()},
        .processOwnerKey = actor.ownerKey(), .authenticated = actor.authenticated() && actor.alive() && actor.hasProtectionScope()};
}

IdempotencyKey WindowsProtectionCoordinator::idempotencyFor(
    const LocalAgentWireRequest& request,
    const ProtectionCommandKind kind, const AuthenticatedDiagnosticActor& actor) const noexcept
{
    const auto key = request.context.idempotencyKey.empty()
        ? std::string{"status:"} + request.context.requestId
        : request.context.idempotencyKey;
    const auto principal = actor.principalKey(); const std::string scope(reinterpret_cast<const char*>(principal.data()), principal.size());
    return {.keyDigest = digestText(scope + std::to_string(actor.authorizationEpoch()) + ":" + key, 12U), .requestDigest = digestText(mutationBody(request, kind), 13U)};
}

ProtectionCommand WindowsProtectionCoordinator::commandFromRequestLocked(
    const AuthenticatedDiagnosticActor& actor,
    const LocalAgentWireRequest& request,
    const ProtectionCommandKind kind) const
{
    ProtectionCommand command;
    command.kind = kind;
    command.actor = requestActor(actor);
    command.expected = request.protectionMutation ? request.protectionMutation->expected : record_.generation;
    command.idempotency = idempotencyFor(request, kind, actor);
    command.requestedMode = request.protectionMutation ? request.protectionMutation->mode : ProtectionMode::NoBlocking;
    command.pauseSeconds = request.protectionMutation ? request.protectionMutation->pauseSeconds : 0U;
    const auto proof = native_.originalSelectionProof(request.sessionSelection);
    if (proof.proof) command.selection = *proof.proof;
    else if (proof.originalValidityExpired || proof.lanRestoreProofMissing) command.selection = SelectionReference{};
    command.readiness = native_.readinessEvidence();
    return command;
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::applyLocked(
    ProtectionCommand command, const LocalAgentCommand diagnosticCommand,
    const std::optional<Generation> connectAuthority)
{
    // The protection timer's poll can arrive here to resume or release.
    const WindowsPeriodicObservationScope fresh(false);
    if (!initialized_) {
        recordWindowsSplitPolicyResult(diagnosticCommand, 286U, protectionToLocal(ProtectionError::Unavailable));
        return snapshotLocked(ProtectionError::Unavailable);
    }
    if (!journalAuthorityValid_ && command.kind == ProtectionCommandKind::Status) {
        // Durability debt cannot reuse an earlier open observation after
        // native policy changed. Selective BLOCK still invalidates Open.
        observation_ = native_.observeProtection();
        return snapshotLocked(ProtectionError::RecoveryRequired, lastStorageError_);
    }
    const bool disableBlocking = command.kind == ProtectionCommandKind::SetMode &&
        command.requestedMode == ProtectionMode::NoBlocking;
    const bool explicitOwnerRelease = command.kind == ProtectionCommandKind::Release &&
        command.releaseReason == ProtectionReleaseReason::ExplicitOwnerRelease;
    const bool idleModePreference = command.kind == ProtectionCommandKind::SetMode &&
        record_.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(record_);
    const bool openNormalRecovery = record_.mode == ProtectionMode::Normal && normalReconnectReleased_;
    if (ownerReleaseCleanupPending_ && (command.kind == ProtectionCommandKind::ConnectIntent || command.kind == ProtectionCommandKind::SetMode)) {
        recordWindowsSplitPolicyResult(diagnosticCommand, 287U);
        return snapshotLocked(ProtectionError::CleanupRequired);
    }
    if (nativeInterruptionPending_.load(std::memory_order_acquire) &&
        command.kind != ProtectionCommandKind::Status && command.kind != ProtectionCommandKind::Release &&
        !disableBlocking && !idleModePreference) {
        recordWindowsSplitPolicyResult(diagnosticCommand, 288U);
        return snapshotLocked(ProtectionError::RecoveryRequired);
    }
    if (command.kind != ProtectionCommandKind::Status && command.kind != ProtectionCommandKind::Reattach &&
        !disableBlocking && !explicitOwnerRelease &&
        !native_.validateUserReattach(record_)) {
        recordWindowsSplitPolicyResult(diagnosticCommand, 289U);
        return snapshotLocked(ProtectionError::RecoveryRequired);
    }
    observation_ = native_.observeProtection();
    auto current = record_;
    // This private ConnectIntent path is reached only after the selected
    // engine positively advertised guarded support. It replaces the previous
    // unmanaged request instead of inheriting its reduced capabilities.
    if (command.kind == ProtectionCommandKind::ConnectIntent) current.legacyUnmanagedSession = false;
    if (command.kind != ProtectionCommandKind::Status)
        current.capabilities = currentCapabilitiesLocked(std::nullopt);
    if (current.legacyUnmanagedSession) {
        current.capabilities.mode = disableBlocking; current.capabilities.normalPause = false;
        current.capabilities.guardedEngineAvailable = false;
    }
    const bool priorKnownNormalOnline = knownNormalOnlineRequestLocked();
    const auto priorReconnectEpoch = reconnectEpoch_;
    const auto priorStamp = stamp_;
    auto decision = reduceProtection(current, command, native_.trustedClock());
    const bool positivelyObservedOnline = command.kind == ProtectionCommandKind::ObserveConnection &&
        !command.readiness.unknown && command.readiness.engineAccepted && command.readiness.nativeHandshakeFresh &&
        (!command.readiness.peerRxRequired || command.readiness.peerRxObserved);
    if (openNormalRecovery && positivelyObservedOnline && decision.error == ProtectionError::None &&
        decision.effectCount != 0U) {
        // A failed or unproven retry carries no blocking lease. Restore
        // Normal protection only for the replacement that proved readiness.
        {
            std::lock_guard modeLock(modeControlMutex_);
            if (pendingNoBlocking_.load(std::memory_order_acquire)) return snapshotLocked(ProtectionError::None);
            suppressBlocking_.store(false, std::memory_order_release);
        }
        const auto configured = configureNativeProtectionMode(ProtectionMode::Normal);
        const auto armed = configured == ProtectionError::None
            ? native_.armAndObserveBlock(record_.generation) : configured;
        if (adoptFastOwnerReleaseLocked()) return snapshotLocked(ProtectionError::None, lastStorageError_);
        if (armed != ProtectionError::None)
            return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, armed);
        normalReconnectReleased_ = false;
    }
    if (diagnosticCommand == LocalAgentCommand::ReleaseOwnedProtection && explicitOwnerRelease &&
        decision.error == ProtectionError::None && !decision.duplicateAccepted &&
        !retainExplicitOwnerStopMarker(decision.record))
        return snapshotLocked(ProtectionError::Overflow);
    if (decision.error == ProtectionError::None && decision.effectCount != 0U &&
        (command.kind == ProtectionCommandKind::ConnectIntent || explicitOwnerRelease))
        automaticRestoreFailure_ = ProtectionError::None;
    if (decision.error == ProtectionError::None && decision.effectCount != 0U &&
        (command.kind == ProtectionCommandKind::Acquire || command.kind == ProtectionCommandKind::ConnectIntent || command.kind == ProtectionCommandKind::DisconnectProtected ||
            command.kind == ProtectionCommandKind::Release))
        normalTerminalReleaseDurable_.store(false, std::memory_order_release);
    if (decision.error == ProtectionError::None && decision.effectCount != 0U) {
        if (command.kind == ProtectionCommandKind::DisconnectProtected)
            reconnectEpoch_ = decision.record.generation;
        else if ((command.kind == ProtectionCommandKind::ConnectIntent && !retainsReconnectProtection(current)) ||
            command.kind == ProtectionCommandKind::Acquire ||
            (command.kind == ProtectionCommandKind::Reattach && !retainsReconnectProtection(current)) ||
            explicitOwnerRelease)
            reconnectEpoch_ = {};
    }
    if (decision.error == ProtectionError::None && decision.effectCount != 0U) {
        if (current.mode == ProtectionMode::Normal && retainsReconnectProtection(current) &&
            command.kind == ProtectionCommandKind::Release)
            normalReconnectReleased_ = true;
    }
    if (command.kind == ProtectionCommandKind::Status) {
        lastError_ = decision.error;
        return snapshotLocked(decision.error);
    }
    if (decision.error != ProtectionError::None && decision.effectCount == 0U && !decision.duplicateAccepted) {
        if (command.kind == ProtectionCommandKind::DisconnectProtected && record_.mode == ProtectionMode::Normal &&
            command.releaseReason == ProtectionReleaseReason::AdministrativeRecovery &&
            retainsReconnectProtection(record_) && !reconnectWindowValidLocked())
            return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
        lastError_ = decision.error;
        return snapshotLocked(decision.error);
    }
    if (explicitOwnerRelease && decision.error == ProtectionError::None) {
        if (decision.duplicateAccepted && !ownerReleaseCleanupPending_) return snapshotLocked(ProtectionError::None);
        // ReleaseProtection is the legacy automatic cleanup operation. New
        // user Stop always enters releaseOwnerFast() before this machine lock.
        // Keep its existing retirement-isolation/receipt contract without
        // creating an independent native interruption or a second Stop lane.
        record_ = std::move(decision.record);
        if (!decision.duplicateAccepted) {
            const auto saved = saveRecord(record_, stamp_);
            if (saved.stamp) stamp_ = saved.stamp;
            lastStorageError_ = saved.error;
        }
        ownerReleaseCleanupPending_ = true;
        return retryOwnerReleaseCleanupLocked(false);
    }
    const bool resumeStrictAfterRelease = command.kind == ProtectionCommandKind::Resume &&
        current.mode == ProtectionMode::Strict && normalReconnectReleased_;
    if ((command.kind == ProtectionCommandKind::ConnectIntent || resumeStrictAfterRelease) &&
        !openNormalRecovery && decision.record.mode != ProtectionMode::NoBlocking &&
        decision.error == ProtectionError::None && decision.effectCount != 0U) {
        std::lock_guard modeLock(modeControlMutex_);
        if (!pendingNoBlocking_.load(std::memory_order_acquire)) suppressBlocking_.store(false, std::memory_order_release);
    }
    if (decision.error == ProtectionError::None && decision.effectCount != 0U &&
        command.kind == ProtectionCommandKind::SetMode && command.requestedMode == ProtectionMode::Strict && !idleModePreference) {
        // Explicit Strict wins only before the old Normal deadline is claimed.
        // This CAS is the handoff fence, independent of native/mode mutexes.
        auto lease = normalConnectDeadlineTicks_.load(std::memory_order_acquire);
        while (lease > 0 && !normalConnectDeadlineTicks_.compare_exchange_weak(lease, 0, std::memory_order_acq_rel)) {}
        if (lease < 0 || nativeInterruptionPending_.load(std::memory_order_acquire))
            return snapshotLocked(ProtectionError::RecoveryRequired);
        normalUnreadyDeadline_.reset();
    }
    if (decision.error == ProtectionError::None && decision.effectCount != 0U &&
        decision.record.mode != ProtectionMode::NoBlocking && command.kind != ProtectionCommandKind::Release &&
        normalConnectDeadlineTicks_.load(std::memory_order_acquire) < 0 && !idleModePreference)
        return snapshotLocked(ProtectionError::RecoveryRequired);
    if (disableBlocking && decision.error == ProtectionError::None && decision.effectCount != 0U) {
        // Disabling a block is effective immediately, even if the following
        // persistence step fails. Its failure remains visible to the caller.
        record_ = decision.record;
        if (const auto configured = configureNativeProtectionMode(ProtectionMode::NoBlocking); configured != ProtectionError::None)
            return nativeFailedRecoveryLocked(configured);
    }
    if (command.kind == ProtectionCommandKind::SetMode && !disableBlocking && decision.error == ProtectionError::None &&
        decision.effectCount != 0U) {
        std::lock_guard modeLock(modeControlMutex_);
        if (!pendingNoBlocking_.load(std::memory_order_acquire))
            suppressBlocking_.store(false, std::memory_order_release);
    }
    if (command.kind == ProtectionCommandKind::ConnectIntent && record_.mode == ProtectionMode::Normal &&
        decision.error == ProtectionError::None && decision.effectCount != 0U &&
        terminalNormalInterrupt_.load(std::memory_order_acquire)) {
        std::lock_guard modeLock(modeControlMutex_);
        if (!pendingNoBlocking_.load(std::memory_order_acquire))
            suppressBlocking_.store(false, std::memory_order_release);
        terminalNormalInterrupt_.store(false, std::memory_order_release);
    }
    if (!openNormalRecovery && ((command.kind == ProtectionCommandKind::DisconnectProtected &&
            command.releaseReason == ProtectionReleaseReason::AdministrativeRecovery) || command.kind == ProtectionCommandKind::SetMode ||
            command.kind == ProtectionCommandKind::ConnectIntent) &&
        decision.error == ProtectionError::None && retainsReconnectProtection(decision.record) &&
        decision.record.mode == ProtectionMode::Normal) {
        if (!ensureNormalReconnectDeadlineLocked(decision.record)) {
            record_ = decision.record;
            return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
        }
    }
    if (command.kind == ProtectionCommandKind::ConnectIntent && !openNormalRecovery && decision.record.mode == ProtectionMode::Normal &&
        !retainsReconnectProtection(decision.record) &&
        decision.error == ProtectionError::None && decision.effectCount != 0U) {
        // Start the continuous lease before persistence/native effects: the
        // first ArmAndObserveBlock may already install a block and then wait.
        // Publication advances its generation without extending this lease.
        if (!normalUnreadyDeadline_) normalUnreadyDeadline_ = config_.cleanupRetryNow() + std::chrono::milliseconds(NormalUnreadyWindowMilliseconds);
        if (!publishNormalDeadlineLocked(*normalUnreadyDeadline_))
            return snapshotLocked(ProtectionError::RecoveryRequired);
    }
    if (command.kind == ProtectionCommandKind::ConnectIntent && decision.error == ProtectionError::None &&
        decision.effectCount != 0U && decision.record.resumeSelection) {
        const auto continuity = native_.startupSelectionContinuity(*decision.record.resumeSelection);
        if (continuity && !retainStartupSelectionContinuity(decision.record, *continuity))
            return snapshotLocked(ProtectionError::DurableWriteRequired);
    }
    auto applied = persistAndRunEffectsLocked(decision, command.kind == ProtectionCommandKind::SetMode, connectAuthority);
    if (record_.mode != ProtectionMode::Normal && !completedNormalRequestRelease(record_) &&
        (command.kind == ProtectionCommandKind::ConnectIntent || command.kind == ProtectionCommandKind::Acquire ||
            command.kind == ProtectionCommandKind::Resume))
        normalReconnectReleased_ = false;
    const bool sameConnectionMetadata = priorKnownNormalOnline &&
        (command.kind == ProtectionCommandKind::Reattach ||
            (command.kind == ProtectionCommandKind::SetMode && command.requestedMode == ProtectionMode::Normal));
    if (applied.error == ProtectionError::None && (positivelyObservedOnline || sameConnectionMetadata))
        rememberNormalOnlineReadinessAuthorityLocked();
    const bool reconnectDurablyReserved = stamp_ && (!priorStamp || stamp_->revision > priorStamp->revision) &&
        stamp_->generationFloor == decision.record.generationFloor;
    if (command.kind == ProtectionCommandKind::DisconnectProtected &&
        authorityReadPending_.load(std::memory_order_acquire) && !reconnectDurablyReserved &&
        !fastOwnerReleased_.load(std::memory_order_acquire)) {
        // The new journal reservation has not been authenticated. Keep the
        // preceding admitted request's identity until reconciliation proves
        // whether the replacement command reached durable authority.
        reconnectEpoch_ = priorReconnectEpoch;
        applied.reconnectEpoch = priorReconnectEpoch;
    }
    return applied;
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::persistAndRunEffectsLocked(Decision decision, const bool modeOperation,
    const std::optional<Generation> connectAuthority)
{
    std::optional<IdempotencyKey> noBlockingCompletion;
    if (modeOperation && decision.record.mode == ProtectionMode::NoBlocking) {
        if (decision.record.pendingTransition && decision.record.pendingTransition->command == ProtectionCommandKind::SetMode)
            noBlockingCompletion = decision.record.pendingTransition->idempotency;
        else for (std::size_t i = 0U; i < decision.record.idempotencyReceiptCount; ++i) {
            const auto& receipt = decision.record.idempotencyReceipts[i];
            if (receipt.command == ProtectionCommandKind::SetMode && receipt.completed && receipt.generation == decision.record.generation)
                noBlockingCompletion = receipt.idempotency;
        }
    }
    const auto deferMode = [&](const ProtectionError error, const WindowsProtectionStateStoreError storageError) {
        if (adoptFastOwnerReleaseLocked()) return snapshotLocked(ProtectionError::None, lastStorageError_);
        pendingModeDecision_ = decision;
        record_ = decision.record;
        lastError_ = error; lastStorageError_ = storageError;
        observation_ = native_.observeProtection();
        return snapshotLocked(lastError_, lastStorageError_);
    };
    for (std::uint8_t guard = 0U; guard < 32U; ++guard) {
        if (adoptFastOwnerReleaseLocked()) return snapshotLocked(ProtectionError::None, lastStorageError_);
        if (record_.mode == ProtectionMode::Normal && terminalNormalInterrupt_.load(std::memory_order_acquire) &&
            (retainsReconnectProtection(record_) || record_.phase == ProtectionPhase::ConnectingProtected ||
                record_.phase == ProtectionPhase::OnlineProtected))
            return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
        const auto previous = record_;
        record_ = decision.record;
        if (decision.effectCount == 0U) {
            const bool replacementBecameOnline = retainsReconnectProtection(previous) && !retainsReconnectProtection(record_) &&
                record_.mode == ProtectionMode::Normal && record_.phase == ProtectionPhase::OnlineProtected;
            if ((decision.publishable || decision.duplicateAccepted) &&
                (!stamp_ || stamp_->recordDigest != digestJournalRecord(record_))) {
                const auto saved = saveRecord(record_, stamp_, connectAuthority);
                if (!saved.saved()) {
                    if (replacementBecameOnline) {
                        record_.recoveryDeadlineElapsedMs = previous.recoveryDeadlineElapsedMs;
                        for (std::size_t i = 0U; i < record_.idempotencyReceiptCount; ++i)
                            if (record_.idempotencyReceipts[i].generation == record_.generation)
                                record_.idempotencyReceipts[i].deadlineElapsedMs = RetainedReconnectDeadline;
                    }
                    if (saved.stamp) stamp_ = saved.stamp;
                    if (modeOperation) return deferMode(storageToProtection(saved.error), saved.error);
                    return nativeFailedRecoveryLocked(storageToProtection(saved.error));
                }
                stamp_ = saved.stamp;
            }
            if (replacementBecameOnline) {
                // Normal uses the same dynamic native lifetime throughout
                // its request. Positive durable Online needs no WFP mutation;
                // a transient configure failure must not stop a working VPN.
                normalUnreadyDeadline_.reset();
                retireNormalDeadlineLocked();
            }
            // An observation or a completed native stage grants no new mode
            // authority. Reapplying mode here made every one-second readiness
            // tick a WFP mutation, whose transient failure stopped the tunnel.
            lastError_ = decision.error;
            lastStorageError_ = WindowsProtectionStateStoreError::None;
            if (modeOperation) {
                pendingModeDecision_.reset();
                // Native mode effects may have changed Open to Protected (or
                // the reverse). Publish their fresh acknowledged projection;
                // the observation from before SetMode is no longer current.
                observation_ = native_.observeProtection();
            }
            if (noBlockingCompletion) retirePendingNoBlockingRequest(*noBlockingCompletion);
            publishFastSnapshotLocked();
            return snapshotLocked(decision.error);
        }

        const auto effect = decision.effects[0];
        if (effect.kind == EffectKind::PersistJournal) {
            auto saved = saveRecord(decision.record, stamp_, connectAuthority);
            if (!saved.saved()) {
                const bool firstRequestIntent = !retainsReconnectProtection(previous) && record_.pendingTransition &&
                    (record_.pendingTransition->command == ProtectionCommandKind::ConnectIntent ||
                        (record_.pendingTransition->command == ProtectionCommandKind::DisconnectProtected &&
                            record_.pendingTransition->releaseReason == ProtectionReleaseReason::AdministrativeRecovery));
                const bool ownRequestReservation = saved.stamp &&
                    saved.stamp->generationFloor == decision.record.generationFloor &&
                    saved.stamp->recordDigest == digestJournalRecord(decision.record);
                if (firstRequestIntent && !ownRequestReservation) {
                    // No durable request reservation exists. Refuse before
                    // selector restoration/cleanup; the preceding Stop or
                    // working tunnel keeps its exact native authority.
                    record_ = previous;
                    if (saved.stamp && saved.stamp != stamp_) {
                        // An older cleanup publication can have advanced the
                        // durable stamp without publishing this request. Do
                        // not adopt its unknown record or donate it admission.
                        journalAuthorityValid_ = false;
                        journalReloadPending_ = true;
                        setAuthorityReadPendingLocked(true);
                    }
                    if (record_.mode == ProtectionMode::Normal && record_.phase == ProtectionPhase::IdleOpen &&
                        stamp_ && stamp_->recordDigest == digestJournalRecord(record_)) {
                        normalUnreadyDeadline_.reset(); normalLeaseAuthority_.reset(); unknownReadinessSince_.reset();
                        retireNormalDeadlineLocked();
                    }
                    if (record_.mode == ProtectionMode::Normal && record_.phase == ProtectionPhase::OnlineProtected &&
                        !retainsReconnectProtection(record_) && !record_.pendingStage && !record_.pendingTransition &&
                        stamp_ && stamp_->recordDigest == digestJournalRecord(record_) &&
                        !fastOwnerReleased_.load(std::memory_order_acquire) &&
                        !terminalNormalInterrupt_.load(std::memory_order_acquire) &&
                        !nativeInterruptionPending_.load(std::memory_order_acquire)) {
                        const auto ready = native_.readinessEvidence();
                        if (ready.engineAccepted && ready.nativeHandshakeFresh && (!ready.peerRxRequired || ready.peerRxObserved)) {
                            // The child never acquired a durable reservation.
                            // Its provisional deadline cannot terminate the
                            // positively proven original Online connection.
                            normalUnreadyDeadline_.reset(); normalLeaseAuthority_.reset(); unknownReadinessSince_.reset();
                            retireNormalDeadlineLocked();
                        }
                    }
                    lastStorageError_ = saved.error;
                    lastError_ = storageToProtection(saved.error);
                    return snapshotLocked(lastError_, lastStorageError_);
                }
                if (saved.stamp) stamp_ = saved.stamp;
                if (modeOperation) return deferMode(storageToProtection(saved.error), saved.error);
                ProtectionCommand failed{.kind = ProtectionCommandKind::PersistenceFailed};
                failed.persistenceAck = PersistenceAcknowledgement{.expected = decision.record.generation,
                    .stage = StageKind::Persist, .recordDigest = digestJournalRecord(decision.record),
                    .committed = false, .error = storageToProtection(saved.error)};
                decision = reduceProtection(decision.record, failed, native_.trustedClock());
                return nativeFailedRecoveryLocked(storageToProtection(saved.error));
            }
            stamp_ = saved.stamp;
            record_ = decision.record;
            publishFastSnapshotLocked();
            ProtectionCommand ack{.kind = ProtectionCommandKind::PersistenceCommitted};
            ack.persistenceAck = PersistenceAcknowledgement{.expected = record_.generation,
                .stage = StageKind::Persist, .recordDigest = digestJournalRecord(record_), .committed = true};
            decision = reduceProtection(record_, ack, native_.trustedClock());
            continue;
        }

        auto stageSaved = saveRecord(decision.record, stamp_);
        if (!stageSaved.saved()) {
            if (stageSaved.stamp) stamp_ = stageSaved.stamp;
            if (modeOperation) return deferMode(storageToProtection(stageSaved.error), stageSaved.error);
            return nativeFailedRecoveryLocked(storageToProtection(stageSaved.error));
        }
        stamp_ = stageSaved.stamp;
        record_ = decision.record;
        publishFastSnapshotLocked();
        const auto nativeError = applyNativeEffectLocked(effect, record_);
        if (modeOperation && nativeError != ProtectionError::None) {
            clearPermit();
            return deferMode(nativeError, WindowsProtectionStateStoreError::None);
        }
        ProtectionCommand ack{.kind = nativeError == ProtectionError::None ? ProtectionCommandKind::NativeStageApplied : ProtectionCommandKind::NativeStageFailed};
        ack.nativeAck = NativeStageAcknowledgement{.expected = effect.expected, .stage = effect.stage,
            .stageDigest = effect.effectDigest, .applied = nativeError == ProtectionError::None,
            .error = nativeError, .observedClock = native_.trustedClock()};
        clearPermit();
        decision = reduceProtection(record_, ack, native_.trustedClock());
        if (nativeError != ProtectionError::None) { record_ = decision.record; return nativeFailedRecoveryLocked(nativeError); }
    }
    return nativeFailedRecoveryLocked(ProtectionError::Overflow);
}

ProtectionError WindowsProtectionCoordinator::applyNativeEffectLocked(
    const Effect& effect,
    const JournalRecord& record)
{
    if (fastOwnerReleased_.load(std::memory_order_acquire)) return ProtectionError::None;
    // This effect follows the durable ConnectIntent. Generic mode changes and
    // Stop cleanup must never restore selectors retired by the previous Stop.
    if (record.pendingTransition && record.pendingTransition->command == ProtectionCommandKind::ConnectIntent) {
        if (const auto begun = native_.beginConnectionProtection(); begun != ProtectionError::None) return begun;
    }
    if (effect.kind == EffectKind::PublishStatus || effect.kind == EffectKind::PersistJournal)
        return ProtectionError::None;
    if (const auto configured = configureNativeProtectionMode(record.mode); configured != ProtectionError::None) {
        nativeConnectFailureCode_ = knownWfpConflictDetailCode(config_.knownWfpConflictCode);
        return configured;
    }
    switch (effect.kind) {
    case EffectKind::ArmAndObserveBlock:
        if (record.mode == ProtectionMode::NoBlocking || suppressBlocking_.load(std::memory_order_acquire)) return ProtectionError::None;
        {
            const auto armed = native_.armAndObserveBlock(effect.expected);
            if (armed != ProtectionError::None)
                nativeConnectFailureCode_ = knownWfpConflictDetailCode(config_.knownWfpConflictCode);
            return armed;
        }
    case EffectKind::StopAllAndProveClean:
    {
        if (config_.disarmConnectionDns && !config_.disarmConnectionDns()) return ProtectionError::CleanupRequired;
        if (record.mode != ProtectionMode::Strict && record.pendingTransition &&
            record.pendingTransition->targetPhase == ProtectionPhase::IdleOpen &&
            nativeReleaseAllowedForMode(record.mode, effect.reason)) {
            if (record.pendingTransition->command == ProtectionCommandKind::Release)
                native_.stopConnectionProtection();
            // This accepted terminal release already has durable owner intent.
            // Open exact-owned WFP before engine teardown can wait or fail.
            publishPermit(Effect{.kind = EffectKind::ReleaseOwnedGuard, .stage = StageKind::ReleaseGuard,
                .expected = effect.expected, .reason = effect.reason}, true);
            (void)native_.configureProtectionMode(ProtectionMode::NoBlocking);
            (void)native_.releaseNormalFailureGuard(effect.reason, effect.expected);
        }
        const auto cleaned = native_.stopAllAndProveClean(effect.reason, effect.expected);
        if (cleaned != ProtectionError::None) return cleaned;
        if (record.legacyUnmanagedSession) {
            const auto nativeObservation = native_.observeProtection();
            const bool retainedSelectedCleanup = record.pendingTransition &&
                record.pendingTransition->command == ProtectionCommandKind::DisconnectProtected &&
                ((record.mode == ProtectionMode::NoBlocking && retainsReconnectProtection(record) &&
                    record.pendingTransition->releaseReason == ProtectionReleaseReason::AdministrativeRecovery) ||
                    (record.mode == ProtectionMode::Normal && record.pendingTransition->releaseReason == ProtectionReleaseReason::NormalDisconnect)) &&
                nativeObservation.selectiveGuard && !nativeObservation.foreignGuard && !nativeObservation.legacyV1Journal;
            if (nativeObservation.state != WindowsProtectionObservedState::CleanOpen && !retainedSelectedCleanup)
                return ProtectionError::RecoveryRequired;
        }
        return ProtectionError::None;
    }
    case EffectKind::ReleaseOwnedGuard:
        publishPermit(effect, nativeReleaseAllowedForMode(record.mode, effect.reason));
        return native_.releaseOwnedGuard(effect.reason, effect.expected);
    case EffectKind::ResumeStagedSelection:
        if (!record.resumeSelection) return ProtectionError::ProfileExpired;
        if (effect.reason == ProtectionReleaseReason::StartupRecovery && record.resumeSelection->lanRequested) {
            // Keep the intended LAN leg in the journal and recheck the exact
            // primary here. Native Resume checks the supplied proof again.
            const auto observed = native_.originalSelectionProof(std::nullopt);
            if (windowsProtectionMatchesPrimaryWithoutLan(*record.resumeSelection, observed))
                return native_.resumeOriginalSelection(*observed.proof, effect.expected);
        }
        return native_.resumeOriginalSelection(*record.resumeSelection, effect.expected);
    case EffectKind::PersistJournal:
    case EffectKind::PublishStatus:
        return ProtectionError::None;
    }
    return ProtectionError::NativeStageMismatch;
}

ProtectionError WindowsProtectionCoordinator::migrateCompletedOwnerStopMarkerLocked()
{
    if (lastExplicitOwnerStopGeneration(record_) == record_.generation) return ProtectionError::None;
    if (!completedOwnerRelease(record_)) return ProtectionError::RecoveryRequired;
    const auto release = std::find_if(record_.idempotencyReceipts.begin(),
        record_.idempotencyReceipts.begin() + record_.idempotencyReceiptCount, [&](const auto& receipt) {
            return receipt.completed && receipt.command == ProtectionCommandKind::Release &&
                receipt.result == ProtectionError::None && !protectionReceiptIsExplicitOwnerStopMarker(receipt) &&
                receipt.generation == record_.generation;
        });
    if (release == record_.idempotencyReceipts.begin() + record_.idempotencyReceiptCount)
        return ProtectionError::RecoveryRequired;
    const ProtectionCommand marker{.kind = ProtectionCommandKind::Release, .expected = release->generation,
        .idempotency = release->idempotency, .releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease};
    auto next = record_;
    const IdempotencyReceipt receipt{
        .idempotency = {.keyDigest = digestProtectionCommand(marker), .requestDigest = release->idempotency.requestDigest},
        .generation = release->generation, .command = ProtectionCommandKind::Release,
        .deadlineElapsedMs = ExplicitOwnerStopDeadline, .completed = true};
    if (!retainProtectionReceipt(next, receipt)) {
        // Bounded receipt pressure cannot leave an authenticated ended
        // request available to old automatic authority after a failed upgrade.
        journalAuthorityValid_ = false;
        journalReloadPending_ = true;
        setAuthorityReadPendingLocked(true);
        return ProtectionError::Overflow;
    }
    const auto saved = saveRecord(next, stamp_);
    // Preserve the newly established negative boundary in RAM even if the
    // journal/floor write only partly succeeded. No Start/grant is possible
    // until authenticated reload proves durability; native state is untouched.
    record_ = std::move(next);
    if (saved.stamp) stamp_ = saved.stamp;
    if (!saved.saved()) {
        lastStorageError_ = saved.error;
        journalAuthorityValid_ = false;
        journalReloadPending_ = true;
        setAuthorityReadPendingLocked(true);
        return storageToProtection(saved.error);
    }
    lastStorageError_ = WindowsProtectionStateStoreError::None;
    return ProtectionError::None;
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::initializeOwnerStopLocked()
{
    if (!windowsProtectionNormalTerminalRelease(record_)) reconnectEpoch_ = {};
    // The same full-sweep/fence/retry applies to a tombstone and a journal Stop.
    // No startup restore may grant either Strict or selectors fresh authority.
    native_.stopConnectionProtection();
    ownerReleaseCleanupPending_ = true;
    if (!config_.emergencyReleaseOwnedPolicy) return retryOwnerReleaseCleanupLocked();
    fastOwnerReleased_.store(true, std::memory_order_release);
    const auto sweep = completeIndependentRelease(claimIndependentRelease());
    observation_ = native_.observeProtection();
    if (!sweep.opened && observation_.state == WindowsProtectionObservedState::CleanOpen)
        observation_.state = WindowsProtectionObservedState::Unknown;
    const auto restored = std::make_shared<const WindowsProtectionCoordinatorSnapshot>(snapshotLocked(
        journalAuthorityValid_ ? ProtectionError::None : ProtectionError::DurableWriteRequired,
        journalAuthorityValid_ ? WindowsProtectionStateStoreError::None : WindowsProtectionStateStoreError::Unavailable));
    fastOwnerRelease_.store(restored, std::memory_order_release);
    fastSnapshot_.store(restored, std::memory_order_release);
    fastOwnerReleaseAdopted_ = true;
    automaticRestoreFailure_ = ProtectionError::None;
    return retryOwnerReleaseCleanupLocked();
}

LocalAgentWireResponse WindowsProtectionCoordinator::completePendingOwnerReleaseLocked(
    const AuthenticatedDiagnosticActor& actor, const LocalAgentWireRequest& request, const Generation& captured)
{
    if (!actor.authenticated() || !actor.alive() || !actor.hasProtectionScope() ||
        record_.owner.principalDigest != actor.principalKey() || !sameGeneration(captured, record_.generation))
        return legacySessionFailure(request, ProtectionError::Unauthorized);
    diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::CoordinatorOwnerCleanup);
    const auto cleanup = retryOwnerReleaseCleanupLocked();
    // A newer durable authority can be adopted during cleanup. Completing
    // that authority is never an acknowledgement of this captured Stop.
    if (!sameGeneration(captured, record_.generation))
        return legacySessionFailure(request, ProtectionError::StaleGeneration);
    if (record_.owner.principalDigest != actor.principalKey())
        return legacySessionFailure(request, ProtectionError::Unauthorized);
    if (ownerReleaseCleanupPending_ || cleanup.error != ProtectionError::None)
        return legacySessionFailure(request, cleanup.error != ProtectionError::None
            ? cleanup.error : ProtectionError::CleanupRequired);
    if (record_.phase != ProtectionPhase::IdleOpen || record_.pendingStage || record_.pendingTransition ||
        !completedOwnerRelease(record_))
        return legacySessionFailure(request, ProtectionError::RecoveryRequired);
    return {.requestId = request.context.requestId,
        .session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Disconnected}};
}

void WindowsProtectionCoordinator::recordOwnerReleaseDebtLocked(const unsigned leaf) const
{
    const auto released = fastOwnerRelease_.load(std::memory_order_acquire);
    const bool fast = fastOwnerReleased_.load(std::memory_order_acquire);
    const auto predicates = (ownerReleaseCleanupPending_ ? 1U : 0U) |
        (nativeInterruptionPending_.load(std::memory_order_acquire) ? 2U : 0U) |
        (!journalAuthorityValid_ ? 4U : 0U) |
        (fast && (!released || released->record.generation != record_.generation || released->record.owner != record_.owner) ? 8U : 0U) |
        (independentSweeps_.load(std::memory_order_acquire) != 0U ? 16U : 0U) |
        (observation_.nativeOwnedGuard || observation_.preexistingGuard || observation_.selectiveGuard ? 32U : 0U) |
        (observation_.foreignGuard ? 64U : 0U) |
        (record_.pendingTransition ? 128U : 0U) | (record_.pendingStage ? 256U : 0U) |
        (authorityReadPending_.load(std::memory_order_acquire) ? 512U : 0U) |
        (newerJournalPending_.load(std::memory_order_acquire) ? 1024U : 0U) |
        (journalReloadPending_ ? 2048U : 0U);
    diagnostics::record(diagnostics::Event::ConnectPhase, {
        {diagnostics::Field::Operation, 779U}, {diagnostics::Field::NativeSubstep, leaf},
        {diagnostics::Field::CleanupDebtKind, static_cast<std::uint64_t>(ownerReleaseDebt_)},
        {diagnostics::Field::CleanupDebtPredicate, predicates},
        {diagnostics::Field::ProtectionError, static_cast<std::uint64_t>(ownerReleaseDebtError_)},
        {diagnostics::Field::ProtectionStoreError, static_cast<std::uint64_t>(ownerReleaseDebtStorage_)},
        {diagnostics::Field::Epoch, record_.generation.value},
        {diagnostics::Field::RoleGeneration, released ? released->record.generation.value : 0U},
        {diagnostics::Field::Success, !ownerReleaseCleanupPending_},
        {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
        {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
        {diagnostics::Field::Command, diagnostics::currentRequestTrace.command},
    });
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::retryOwnerReleaseCleanupLocked(const bool requireNativeReset,
    const bool allowBlockingRecovery)
{
    auto result = runOwnerReleaseCleanupPassLocked(requireNativeReset, allowBlockingRecovery);
    if (!ownerReleaseCleanupPending_ || !sameGeneration(ownerReleaseRetryGeneration_, record_.generation)) {
        ownerReleaseRetryGeneration_ = record_.generation;
        ownerReleaseFailedPasses_ = 0U;
        ownerReleaseEscalation_ = OwnerStopCleanup::None;
    }
    if (!ownerReleaseCleanupPending_) {
        nextOwnerReleaseCleanupRetry_ = {};
        return result;
    }
    // A provisional Stop created during startup still needs authenticated
    // journal binding. Preserve that separate recovery cadence and budget;
    // the synthetic generation cannot authorize an escalation sweep.
    if (ownerStopNeedsJournalBinding_.load(std::memory_order_acquire)) return result;

    // Two retries leave time for ordinary notification/driver contention to
    // settle. Three failed passes warrant one independent sweep, even when
    // the initial Stop already proved that our WFP blocks were absent.
    constexpr std::uint8_t failedPassLimit = 3U;
    if (ownerReleaseFailedPasses_ < failedPassLimit) ++ownerReleaseFailedPasses_;
    if (ownerReleaseFailedPasses_ == failedPassLimit && ownerReleaseEscalation_ == OwnerStopCleanup::None &&
        lastExplicitOwnerStopGeneration(record_) == record_.generation) {
        std::uint64_t epoch = 0U;
        {
            std::lock_guard authorityLock(authorityMutex_);
            const auto stop = fastOwnerRelease_.load(std::memory_order_acquire);
            if (stop && stop->record.generation == record_.generation && stop->record.owner == record_.owner &&
                !newerJournalPending_.load(std::memory_order_acquire))
                epoch = claimIndependentRelease();
        }
        if (epoch != 0U) {
            const auto sweep = completeIndependentRelease(epoch);
            std::lock_guard authorityLock(authorityMutex_);
            std::lock_guard sweepLock(sweepStateMutex_);
            const auto stop = fastOwnerRelease_.load(std::memory_order_acquire);
            if (sweep.epoch == releaseEpoch_ && stop && stop->record.generation == record_.generation && stop->record.owner == record_.owner) {
                ownerReleaseEscalation_ = sweep.opened ? OwnerStopCleanup::EmergencySweepCompleted : OwnerStopCleanup::EmergencySweepFailed;
                auto published = *stop;
                published.ownerStopCleanup = ownerReleaseEscalation_;
                auto snapshot = std::make_shared<const WindowsProtectionCoordinatorSnapshot>(std::move(published));
                fastOwnerRelease_.store(snapshot, std::memory_order_release);
                fastSnapshot_.store(std::move(snapshot), std::memory_order_release);
            }
        }
    }
    const bool nativeResetRetry = ownerReleaseDebt_ == OwnerReleaseDebt::NativeReset && ownerReleaseFailedPasses_ < failedPassLimit;
    const auto delay = ownerReleaseEscalation_ != OwnerStopCleanup::None ? std::chrono::seconds(60)
        : nativeResetRetry ? std::chrono::seconds(1) : std::chrono::seconds(15);
    nextOwnerReleaseCleanupRetry_ = config_.cleanupRetryNow() + delay;
    if (lastExplicitOwnerStopGeneration(record_) == record_.generation)
        result.ownerStopCleanup = ownerReleaseEscalation_ == OwnerStopCleanup::None
            ? OwnerStopCleanup::Retrying : ownerReleaseEscalation_;
    return result;
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::runOwnerReleaseCleanupPassLocked(const bool requireNativeReset,
    const bool allowBlockingRecovery)
{
    ownerReleaseDebt_ = OwnerReleaseDebt::None;
    ownerReleaseDebtError_ = ProtectionError::None;
    ownerReleaseDebtStorage_ = WindowsProtectionStateStoreError::None;
    const auto reportDebt = std::shared_ptr<void>(nullptr, [this](void*) { recordOwnerReleaseDebtLocked(); });
    const auto pending = [&](const OwnerReleaseDebt kind, const ProtectionError error,
        const WindowsProtectionStateStoreError storage) {
        ownerReleaseDebt_ = kind;
        ownerReleaseDebtError_ = error;
        ownerReleaseDebtStorage_ = storage;
        return snapshotLocked(error, storage);
    };
    const bool maintenanceRelease = windowsProtectionMaintenanceReleaseRequested(record_);
    {
        // Stop's independent lane never waits for mode/native work. Its
        // serialized cleanup retires only intents authorized before this
        // release generation; a post-Stop preference keeps its newer latch.
        const std::lock_guard modeLock(modeControlMutex_);
        if (pendingNoBlocking_.load(std::memory_order_acquire) &&
            pendingNoBlockingGeneration_.machineSessionId == record_.generation.machineSessionId &&
            pendingNoBlockingGeneration_.value < record_.generation.value) {
            pendingNoBlocking_.store(false, std::memory_order_release);
            pendingNoBlockingPrincipal_ = {}; pendingNoBlockingRequest_ = {}; pendingNoBlockingGeneration_ = {};
        }
    }
    // Stop accepted while startup could not read its journal still opens
    // immediately. Once storage recovers, bind that already accepted request
    // to the exact authenticated owner's durable connection before persistence;
    // a reload must never reinterpret it as a later Start and rearm protection.
    if (ownerStopNeedsJournalBinding_.load(std::memory_order_acquire)) {
        const auto durable = store_.load();
        if (durable.loaded()) {
            if ((!zeroPrincipal(durable.record->owner) &&
                    durable.record->owner.principalDigest != ownerStopBindingActor_.identity.principalDigest) ||
                !record_.pendingTransition || record_.pendingTransition->command != ProtectionCommandKind::Release)
                return pending(OwnerReleaseDebt::BindingAuthority, ProtectionError::Unauthorized, lastStorageError_);
            auto authority = *durable.record;
            if (zeroPrincipal(authority.owner)) authority.owner = record_.owner;
            ProtectionCommand stop{.kind = ProtectionCommandKind::Release,
                .actor = ownerStopBindingActor_, .expected = authority.generation,
                .idempotency = record_.pendingTransition->idempotency,
                .releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease};
            auto decision = reduceProtection(authority, stop, native_.trustedClock());
            if (decision.error != ProtectionError::None)
                return pending(OwnerReleaseDebt::BindingAuthority, decision.error, lastStorageError_);
            if (!retainExplicitOwnerStopMarker(decision.record))
                return pending(OwnerReleaseDebt::Receipt, ProtectionError::Overflow, lastStorageError_);
            record_ = decision.record; stamp_ = durable.stamp;
            config_.machineSessionId = record_.generation.machineSessionId;
            journalAuthorityValid_ = false;
            journalReloadPending_ = false;
            ownerStopNeedsJournalBinding_.store(false, std::memory_order_release);
            auto rebound = snapshotLocked(ProtectionError::DurableWriteRequired, WindowsProtectionStateStoreError::Unavailable);
            {
                std::lock_guard authorityLock(authorityMutex_);
                fastOwnerRelease_.store(std::make_shared<const WindowsProtectionCoordinatorSnapshot>(rebound), std::memory_order_release);
                fastSnapshot_.store(std::make_shared<const WindowsProtectionCoordinatorSnapshot>(rebound), std::memory_order_release);
            }
            {
                const std::lock_guard authorityLock(authorityMutex_);
                pendingOwnerStop_.store(std::make_shared<const PendingOwnerStop>(PendingOwnerStop{
                    WindowsProtectionStopTombstone{.earliestConnection = authority.generation,
                        .latestConnection = authority.generation, .releasedRecord = record_}}), std::memory_order_release);
            }
        } else if (durable.error == WindowsProtectionStateStoreError::NotFound) {
            ownerStopNeedsJournalBinding_.store(false, std::memory_order_release);
            journalReloadPending_ = false;
        } else return pending(OwnerReleaseDebt::BindingAuthority, ProtectionError::DurableWriteRequired, durable.error);
    }
    // A failed save can reveal that another accepted durable authority already
    // superseded this release. Authenticate and adopt it before another sweep;
    // merely updating stamp_ would keep retrying an obsolete lower-floor Stop.
    if (newerJournalPending_.load(std::memory_order_acquire) || lastStorageError_ == WindowsProtectionStateStoreError::StampConflict) {
        const auto durable = store_.load();
        if (!durable.loaded() && newerJournalPending_.load(std::memory_order_acquire))
            return pending(OwnerReleaseDebt::NewerAuthority, ProtectionError::RecoveryRequired, durable.error);
        if (durable.loaded() && durable.record->generationFloor > record_.generationFloor &&
            durable.record->generation.value > record_.generation.value) {
            if (independentSweeps_.load(std::memory_order_acquire) != 0U)
                return pending(OwnerReleaseDebt::IndependentSweep, ProtectionError::CleanupRequired, lastStorageError_);
            if (nativeInterruptionPending_.load(std::memory_order_acquire) && !resetNativeInterruptionAfterQuiescence())
                return pending(OwnerReleaseDebt::NativeReset, ProtectionError::CleanupRequired, lastStorageError_);
            {
                std::lock_guard authorityLock(authorityMutex_);
                fastOwnerReleased_.store(false, std::memory_order_release);
                fastOwnerRelease_.store({}, std::memory_order_release);
                fastOwnerReleaseAdopted_ = false;
            }
            {
                std::lock_guard modeLock(modeControlMutex_);
                pendingNoBlocking_.store(false, std::memory_order_release);
                pendingNoBlockingPrincipal_ = {};
                pendingNoBlockingRequest_ = {}; pendingNoBlockingGeneration_ = {};
                suppressBlocking_.store(durable.record->mode == ProtectionMode::NoBlocking, std::memory_order_release);
            }
            ownerReleaseCleanupPending_ = false;
            normalReconnectReleased_ = false;
            normalCleanupRetryAttempts_ = 0U;
            nextNormalCleanupRetry_ = {};
            normalUnreadyDeadline_.reset(); unknownReadinessSince_.reset();
            newerJournalPending_.store(false, std::memory_order_release);
            return initializeLocked(allowBlockingRecovery);
        }
        newerJournalPending_.store(false, std::memory_order_release);
    }
    if (fastOwnerReleased_.load(std::memory_order_acquire)) {
        diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::CleanupFastOpen);
        const auto released = retryFastOwnerOpening();
        if (!released || released->observation.state != WindowsProtectionObservedState::CleanOpen ||
            released->observation.nativeOwnedGuard || released->observation.preexistingGuard || released->observation.selectiveGuard) {
            if (released) observation_ = released->observation;
            lastError_ = ProtectionError::RecoveryRequired;
            return pending(OwnerReleaseDebt::FastOpen, lastError_, lastStorageError_);
        }
    }
    clearPermit();
    const auto revokePermit = std::shared_ptr<void>(nullptr, [this](void*) { clearPermit(); });
    constexpr auto reason = ProtectionReleaseReason::ExplicitOwnerRelease;
    const Effect release{.kind = EffectKind::ReleaseOwnedGuard, .stage = StageKind::ReleaseGuard,
        .expected = record_.generation, .reason = reason};
    publishPermit(release, true);
    // This suppresses engine-local arm paths as well as global WFP. The
    // durable user's mode is preserved and is reapplied by a later Connect.
    // Legacy ReleaseProtection enters this cleanup directly, without the
    // fast owner Stop or native effect path that already revoke selectors.
    auto suppressed = ProtectionError::None;
    auto opened = ProtectionError::None;
    bool dnsDisarmed = !config_.disarmConnectionDns || config_.disarmConnectionDns();
    {
        diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::CleanupSelectors);
        native_.stopConnectionProtection();
        suppressed = configureNativeProtectionMode(ProtectionMode::NoBlocking);
        opened = native_.releaseNormalFailureGuard(reason, record_.generation);
    }
    observation_ = native_.observeProtection();
    const bool ownBlockGone = !observation_.nativeOwnedGuard && !observation_.preexistingGuard && !observation_.selectiveGuard &&
        (observation_.state == WindowsProtectionObservedState::CleanOpen ||
            observation_.state == WindowsProtectionObservedState::OpenUnverified);
    if (suppressed != ProtectionError::None || opened != ProtectionError::None || !ownBlockGone) {
        lastError_ = suppressed != ProtectionError::None ? suppressed : opened != ProtectionError::None ? opened : ProtectionError::RecoveryRequired;
        return pending(OwnerReleaseDebt::SelectorOpen, lastError_, lastStorageError_);
    }
    if (!journalAuthorityValid_) {
        // All owned BLOCK are already gone. Only now may durable cleanup wait
        // for the journal writer; engine retirement remains a separate debt.
        const auto saved = saveRecord(record_, stamp_);
        if (saved.stamp) stamp_ = saved.stamp;
        lastStorageError_ = saved.error;
        journalAuthorityValid_ = saved.saved();
        if (newerJournalPending_.load(std::memory_order_acquire))
            return pending(OwnerReleaseDebt::JournalAuthority, ProtectionError::RecoveryRequired, lastStorageError_);
    }
    auto cleaned = [&] {
        diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::CleanupStopAll);
        return record_.legacyUnmanagedSession
            ? native_.stopAllAndProveClean(reason, record_.generation)
            : native_.stopAllAndReleaseOwnedGuard(reason, record_.generation);
    }();
    // The fast Stop already revoked DNS answers. Removing the remaining
    // listeners and policy can depend on retiring the learned routing
    // projection with its tunnel. Allow all-role cleanup to make progress
    // even if the first DNS disarm failed, then require both proofs.
    if (!dnsDisarmed) dnsDisarmed = config_.disarmConnectionDns();
    if (!dnsDisarmed) {
        lastError_ = ProtectionError::CleanupRequired;
        return pending(OwnerReleaseDebt::ConnectionDns, lastError_, lastStorageError_);
    }
    if (cleaned != ProtectionError::None) {
        ownerReleaseDebt_ = OwnerReleaseDebt::StopAll;
        ownerReleaseDebtError_ = cleaned;
    }
    // Legacy automatic cleanup never sets an independent interruption and
    // keeps its existing isolated-retirement contract. Explicit owner Stop,
    // startup and every path that did set interruption require full reset.
    if (cleaned == ProtectionError::None && (requireNativeReset || nativeInterruptionPending_.load(std::memory_order_acquire)) &&
        !resetNativeInterruptionAfterQuiescence()) {
        cleaned = ProtectionError::CleanupRequired;
        ownerReleaseDebt_ = OwnerReleaseDebt::NativeReset;
        ownerReleaseDebtError_ = cleaned;
    }
    // Cleanup may have discovered a stale session/route journal. WFP release
    // is independent of that debt, and its exact-owned fallback is idempotent.
    opened = native_.releaseNormalFailureGuard(reason, record_.generation);
    observation_ = native_.observeProtection();
    if (observation_.foreignGuard) {
        // Foreign policy is outside the owner's release authority. Preserve
        // the native refusal and its own cleanup debt without touching it.
        if (!maintenanceRelease) record_.phase = ProtectionPhase::RecoveryProtected;
        lastError_ = cleaned != ProtectionError::None ? cleaned : ProtectionError::RecoveryRequired;
        record_.lastError = lastError_;
        return pending(OwnerReleaseDebt::ForeignGuard, lastError_, lastStorageError_);
    }
    if (opened != ProtectionError::None || observation_.nativeOwnedGuard || observation_.preexistingGuard || observation_.selectiveGuard ||
        observation_.foreignGuard || (observation_.state != WindowsProtectionObservedState::CleanOpen &&
            observation_.state != WindowsProtectionObservedState::OpenUnverified)) {
        lastError_ = opened != ProtectionError::None ? opened : ProtectionError::RecoveryRequired;
        return pending(OwnerReleaseDebt::OwnedGuard, lastError_, lastStorageError_);
    }
    if (cleaned != ProtectionError::None && !native_.userInternetReleased()) {
        // Exact-owned WFP is already open, but a failed route/DNS rollback can
        // still blackhole traffic. Do not present that as a completed Stop.
        // Keep its durable release intent for bounded background retries.
        if (!maintenanceRelease) record_.phase = ProtectionPhase::RecoveryProtected;
        record_.lastError = lastError_ = ProtectionError::CleanupRequired;
        const auto saved = saveRecord(record_, stamp_);
        if (saved.saved()) stamp_ = saved.stamp;
        else { if (saved.stamp) stamp_ = saved.stamp; lastStorageError_ = saved.error; }
        return pending(OwnerReleaseDebt::PayloadInternet, lastError_, lastStorageError_);
    }
    if (maintenanceRelease && cleaned == ProtectionError::None) {
        // Native cleanup has now supplied the proof required by the same
        // lifecycle completion used by the installer. Keep its typed intent
        // durable on any refusal; startup must never reinterpret it as Start.
        const auto complete = completeWindowsProtectionUninstallIntent(record_, true, false,
            WindowsProtectionMaintenanceOrigin::InternalCleanup);
        if (!complete) return pending(OwnerReleaseDebt::MaintenanceIntent, ProtectionError::RecoveryRequired, lastStorageError_);
        record_ = *complete;
    }
    if (record_.pendingTransition) {
        const auto transition = *record_.pendingTransition;
        IdempotencyReceipt receipt{.idempotency = transition.idempotency, .generation = record_.generation,
            .command = ProtectionCommandKind::Release, .result = ProtectionError::None,
            .responseDigest = digestJournalRecord(record_), .completed = true};
        if (!retainProtectionReceipt(record_, receipt))
            return pending(OwnerReleaseDebt::Receipt, ProtectionError::RecoveryRequired, lastStorageError_);
    }
    // IdleOpen is the user's completed Stop. The separate durable error and
    // native admission checks retain cleanup debt without claiming it is clean.
    record_.phase = ProtectionPhase::IdleOpen;
    record_.pause.reset(); record_.resumeSelection.reset();
    record_.pendingStage.reset(); record_.pendingTransition.reset();
    record_.recoveryDeadlineElapsedMs.reset(); record_.crash = {};
    if (cleaned == ProtectionError::None) record_.legacyUnmanagedSession = false;
    if (cleaned == ProtectionError::None) {
        const auto now = native_.trustedClock();
        if (now.trusted && !isZeroDigest(now.bootIdDigest)) record_.clockAnchor = now;
    }
    record_.lastError = cleaned == ProtectionError::None ? ProtectionError::None : ProtectionError::CleanupRequired;
    const auto saved = saveRecord(record_, stamp_);
    if (saved.saved()) { stamp_ = saved.stamp; lastStorageError_ = WindowsProtectionStateStoreError::None; }
    else { if (saved.stamp) stamp_ = saved.stamp; lastStorageError_ = saved.error; }
    journalAuthorityValid_ = saved.saved();
    ownerReleaseCleanupPending_ = cleaned != ProtectionError::None || !saved.saved();
    ownerReleaseDebtStorage_ = saved.error;
    if (cleaned == ProtectionError::None && !saved.saved()) {
        ownerReleaseDebt_ = OwnerReleaseDebt::FinalDurability;
        ownerReleaseDebtError_ = ProtectionError::DurableWriteRequired;
    }
    diagnostics::record(diagnostics::Event::ConnectPhase, {
        {diagnostics::Field::Operation, 778U}, {diagnostics::Field::Success, !ownerReleaseCleanupPending_},
        {diagnostics::Field::ProtectionError, static_cast<std::uint64_t>(cleaned != ProtectionError::None
            ? cleaned : saved.saved() ? ProtectionError::None : ProtectionError::DurableWriteRequired)},
        {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
        {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
        {diagnostics::Field::Command, diagnostics::currentRequestTrace.command},
    });
    normalUnreadyDeadline_.reset(); retireNormalDeadlineLocked();
    if (!ownerReleaseCleanupPending_) {
        // The full Stop is now durable. Retire its independent leaf before
        // dropping the fence, so a later Stop cannot race this retirement.
        // A failed retirement is harmless: a newer accepted Connect lies
        // outside the tombstone's authenticated generation interval.
        if (fastOwnerReleased_.load(std::memory_order_acquire) && !newerJournalPending_.load(std::memory_order_acquire)) {
            try { (void)store_.retireOwnerStop(); } catch (...) {}
        }
        std::lock_guard authorityLock(authorityMutex_);
        normalReconnectReleased_ = false;
        fastOwnerReleased_.store(false, std::memory_order_release);
        fastOwnerRelease_.store({}, std::memory_order_release);
        fastOwnerReleaseAdopted_ = false;
    }
    // Internet opening is complete, but a failed main negative save still
    // owes durable cleanup. Keep that refusal visible until its retry succeeds.
    lastError_ = ownerReleaseDebt_ == OwnerReleaseDebt::FinalDurability
        ? ProtectionError::DurableWriteRequired : ProtectionError::None;
    return snapshotLocked(lastError_, lastStorageError_);
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::nativeFailedRecoveryLocked(const ProtectionError error)
{
    if (adoptFastOwnerReleaseLocked()) return snapshotLocked(ProtectionError::None, lastStorageError_);
    clearPermit();
    if (authorityReadPending_.load(std::memory_order_acquire))
        return snapshotLocked(ProtectionError::RecoveryRequired, lastStorageError_);
    lastError_ = error == ProtectionError::None ? ProtectionError::RecoveryRequired : error;
    if (record_.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(record_)) {
        // A failed preference-only publication cannot turn the user's prior
        // Stop into Strict recovery. Reload an authenticated partial journal
        // on the next tick; Start remains available once storage recovers.
        (void)configureNativeProtectionMode(ProtectionMode::NoBlocking);
        journalReloadPending_ = true;
        return snapshotLocked(lastError_, lastStorageError_);
    }
    if (retainsReconnectProtection(record_) &&
        (record_.mode == ProtectionMode::Strict || record_.mode == ProtectionMode::NoBlocking ||
            record_.mode == ProtectionMode::Normal))
        return retainReconnectFailureLocked(lastError_);
    if (record_.mode != ProtectionMode::Strict)
        return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, lastError_);
    if (record_.mode == ProtectionMode::Strict || record_.phase != ProtectionPhase::IdleOpen) {
        record_.phase = ProtectionPhase::RecoveryProtected;
        record_.lastError = lastError_;
        const auto now = native_.trustedClock();
        const bool sameWindow = now.trusted && now.bootIdDigest == record_.clockAnchor.bootIdDigest &&
            now.bootElapsedMs >= record_.crash.windowStartElapsedMs &&
            now.bootElapsedMs - record_.crash.windowStartElapsedMs <= CrashWindowMilliseconds;
        if (!sameWindow) { record_.crash.windowStartElapsedMs = now.bootElapsedMs; record_.crash.incompleteRiskyStarts = 0U; }
        record_.crash.incompleteRiskyStarts = static_cast<std::uint8_t>(std::min<unsigned>(SafeModeFailureThreshold,
            record_.crash.incompleteRiskyStarts + 1U));
        record_.crash.markerOpen = false;
        if (record_.crash.incompleteRiskyStarts >= SafeModeFailureThreshold) {
            record_.phase = ProtectionPhase::SafeModeProtected; record_.lastError = ProtectionError::SafeModeActive;
        }
        auto saved = saveRecord(record_, stamp_);
        if (saved.saved()) stamp_ = saved.stamp;
        else lastStorageError_ = saved.error;
        if (saved.authorityReadFailed)
            return snapshotLocked(ProtectionError::RecoveryRequired, saved.error);
        (void)native_.armAndObserveBlock(record_.generation);
    }
    return snapshotLocked(lastError_);
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::retainReconnectFailureLocked(const ProtectionError cause)
{
    if (adoptFastOwnerReleaseLocked()) return snapshotLocked(ProtectionError::None, lastStorageError_);
    clearPermit();
    if (authorityReadPending_.load(std::memory_order_acquire))
        return snapshotLocked(ProtectionError::RecoveryRequired, lastStorageError_);
    if (record_.mode == ProtectionMode::Normal && !reconnectWindowValidLocked())
        return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
    normalCleanupRetryAttempts_ = 0U; nextNormalCleanupRetry_ = {};
    // A journal failure can occur after the accepted request was durable but
    // before its first native stage. Restore requested selectors here too;
    // keeping a ledger without Q would expose selected traffic until a retry.
    if (const auto begun = native_.beginConnectionProtection(); begun != ProtectionError::None) {
        lastError_ = begun;
        observation_ = native_.observeProtection();
        return snapshotLocked(begun, lastStorageError_);
    }
    if (adoptFastOwnerReleaseLocked()) return snapshotLocked(ProtectionError::None, lastStorageError_);
    const auto configured = configureNativeProtectionMode(record_.mode);
    if (configured != ProtectionError::None) {
        // Retain the old tunnel too when crash-safe ownership cannot be
        // established. Cleanup must not run ahead of native protection.
        lastError_ = configured;
        return snapshotLocked(configured, lastStorageError_);
    }
    const auto cleaned = native_.stopAllAndProveClean(ProtectionReleaseReason::NormalDisconnect, record_.generation);
    if (adoptFastOwnerReleaseLocked()) return snapshotLocked(ProtectionError::None, lastStorageError_);
    if (record_.mode == ProtectionMode::Normal && !reconnectWindowValidLocked())
        return releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
    const auto armed = record_.mode == ProtectionMode::NoBlocking || suppressBlocking_.load(std::memory_order_acquire)
        ? ProtectionError::None : native_.armAndObserveBlock(record_.generation);
    const auto error = cause != ProtectionError::None ? cause : configured != ProtectionError::None ? configured : cleaned != ProtectionError::None ? cleaned : armed;
    // Carry the lease into a completed receipt before retiring failed stages.
    // Every subsequent receipt carries it until online or an owner action.
    if (record_.pendingTransition) {
        IdempotencyReceipt receipt{.idempotency = record_.pendingTransition->idempotency,
            .generation = record_.generation, .command = record_.pendingTransition->command, .result = error,
            .deadlineElapsedMs = RetainedReconnectDeadline, .responseDigest = digestJournalRecord(record_), .completed = true};
        if (!retainProtectionReceipt(record_, receipt))
            return snapshotLocked(ProtectionError::RecoveryRequired, lastStorageError_);
    }
    record_.pendingStage.reset(); record_.pendingTransition.reset(); record_.pause.reset();
    // A mode detour does not replenish this replacement's first Normal
    // window. Strict/NoBlocking may carry its dormant deadline until Online.
    record_.crash.markerOpen = false;
    record_.phase = record_.crash.incompleteRiskyStarts >= SafeModeFailureThreshold
        ? ProtectionPhase::SafeModeProtected
        : cleaned == ProtectionError::None && armed == ProtectionError::None
            ? (record_.mode == ProtectionMode::NoBlocking ? ProtectionPhase::IdleOpen : ProtectionPhase::DisconnectedProtected)
            : ProtectionPhase::RecoveryProtected;
    record_.lastError = error;
    const auto saved = saveRecord(record_, stamp_);
    if (saved.saved()) { stamp_ = saved.stamp; lastStorageError_ = WindowsProtectionStateStoreError::None; }
    else { if (saved.stamp) stamp_ = saved.stamp; lastStorageError_ = saved.error; }
    observation_ = native_.observeProtection(); lastError_ = error;
    return snapshotLocked(error, lastStorageError_);
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::releaseNormalInternetLocked(
    const ProtectionReleaseReason reason, const ProtectionError cause, const bool preserveJournalAuthority)
{
    const WindowsPeriodicObservationScope fresh(false);
    if (adoptFastOwnerReleaseLocked()) return snapshotLocked(ProtectionError::CleanupRequired, lastStorageError_);
    // Another timer can acquire the main mutex while an emergency terminal
    // publisher is waiting. Its cleanup must respect the same opening gate.
    if (std::chrono::steady_clock::now().time_since_epoch().count() <
        negativePublicationOpeningDeadlineTicks_.load(std::memory_order_acquire))
        return snapshotLocked(ProtectionError::DurableWriteRequired, WindowsProtectionStateStoreError::Unavailable);
    // The window may end for the connection the service itself is restoring.
    const bool endsStartupRestore = reason == ProtectionReleaseReason::FailedConnectTerminal &&
        startupRestoreGeneration_ == record_.generation;
    bool terminalJournalPublished = false;
    std::shared_ptr<const PendingNormalTerminalCertificate> terminalPublication;
    const bool knownOnlineOutageLease = normalUnreadyDeadline_ &&
        normalConnectDeadlineTicks_.load(std::memory_order_acquire) > 0 && knownNormalOnlineRequestLocked();
    pendingModeDecision_.reset();
    if (retainsReconnectProtection(record_) && record_.mode == ProtectionMode::Strict &&
        reason != ProtectionReleaseReason::ExplicitOwnerRelease)
        return retainReconnectFailureLocked(cause);
    const bool endingNormalRequest = record_.mode == ProtectionMode::Normal &&
        (retainsReconnectProtection(record_) || record_.phase == ProtectionPhase::OnlineProtected ||
            record_.phase == ProtectionPhase::ConnectingProtected ||
            (normalReconnectReleased_ && record_.resumeSelection));
    const bool authenticatedTerminalLease = endingNormalRequest && stamp_ &&
        (liveNormalReconnectLeaseLocked(record_) || knownOnlineOutageLease);
    if (endingNormalRequest || (record_.mode == ProtectionMode::Normal &&
            terminalNormalInterrupt_.load(std::memory_order_acquire))) normalReconnectReleased_ = true;
    // Expiry/terminal failure revokes the replacement once. Cleanup failures,
    // later retries and generation changes carry no remaining arm authority.
    if (record_.mode != ProtectionMode::Strict && (retainsReconnectProtection(record_) || endingNormalRequest)) {
        const auto released = normalTerminalRecord(record_);
        if (!released) return snapshotLocked(ProtectionError::RecoveryRequired, lastStorageError_);
        record_ = *released;
    }
    if (endingNormalRequest) {
        const auto publicationDeadline = std::chrono::steady_clock::now() + WindowsProtectionNegativePublicationWaitBudget;
        std::uint64_t epoch = 0U;
        {
            std::lock_guard authorityLock(authorityMutex_);
            if (!fastOwnerReleased_.load(std::memory_order_acquire)) epoch = claimIndependentRelease(0, 0U, publicationDeadline);
        }
        if (epoch == 0U) {
            (void)adoptFastOwnerReleaseLocked();
            return snapshotLocked(ProtectionError::CleanupRequired, lastStorageError_);
        }
        // Give the exact negative certificate the same bounded head start as
        // owner Stop. No authority/sweep lease spans this wait or storage I/O.
        (void)publishNormalTerminalCertificate(record_, stamp_, epoch);
        terminalPublication = pendingNormalTerminalCertificate_.load(std::memory_order_acquire);
        (void)waitForNegativePublication(
            publicationDeadline, epoch);
        (void)completeIndependentRelease(epoch);
    }
    // The prior admitted lease independently authorizes this terminal release.
    // Its compare-stamp save reauthenticates every current authority leaf; a
    // later read failure cannot forbid retrying that durable terminal marker.
    const bool preserveAuthority = preserveJournalAuthority || (!journalAuthorityValid_ && !authenticatedTerminalLease &&
        !pendingNormalTerminalCertificate_.load(std::memory_order_acquire));
    // Every terminal/open-only result revokes the requested connection, not
    // just a protected replacement. Initial Normal deadlines/failures must
    // retire selected BLOCK too; a later Start explicitly begins it again.
    native_.stopConnectionProtection();
    const bool dnsDisarmed = !config_.disarmConnectionDns || config_.disarmConnectionDns();
    // Network release is independent of optional/damaged durability. Never
    // re-arm Normal after a terminal failure, including a failed journal write.
    // The exact-owned native fallback cannot touch foreign providers/adapters.
    clearPermit();
    const auto revokePermit = std::shared_ptr<void>(nullptr, [this](void*) { clearPermit(); });
    const Effect release{.kind = EffectKind::ReleaseOwnedGuard, .stage = StageKind::ReleaseGuard,
        .expected = record_.generation, .reason = reason};
    publishPermit(release, record_.mode != ProtectionMode::Strict && nativeReleaseAllowedForMode(record_.mode, reason));
    // Suppression must also cover engine/session legacy arm paths during the
    // cleanup below. A later authorized Connect configures its selected mode.
    const auto suppressed = native_.configureProtectionMode(ProtectionMode::NoBlocking);
    // Session cleanup may itself finish a deferred owned-policy release. This
    // terminal/open-only transition authorizes it for exactly this generation;
    // ordinary cleanup-only disconnect never publishes this permit.
    // Release first on every terminal branch, including ordinary startup and
    // shutdown. Native teardown may wait for an unavailable engine or journal.
    auto opened = native_.releaseNormalFailureGuard(reason, record_.generation);
    auto cleaned = native_.stopAllAndProveClean(reason, record_.generation);
    if (!dnsDisarmed) cleaned = ProtectionError::CleanupRequired;
    if (cleaned == ProtectionError::None) opened = native_.releaseOwnedGuard(reason, record_.generation);
    if (opened != ProtectionError::None) opened = native_.releaseNormalFailureGuard(reason, record_.generation);
    clearPermit();
    normalUnreadyDeadline_.reset();
    retireNormalDeadlineLocked();
    lastError_ = cause != ProtectionError::None ? cause : cleaned != ProtectionError::None ? cleaned :
        opened != ProtectionError::None ? opened : suppressed;
    if (!journalAuthorityValid_ && lastError_ == ProtectionError::None) lastError_ = ProtectionError::RecoveryRequired;
    if (cleaned == ProtectionError::None && opened == ProtectionError::None && !preserveAuthority) {
        // Supersede only our authenticated transient intent, retaining all
        // generation floors and completed history. A native release remains
        // effective even if publishing this receipt fails.
        const auto intent = prepareWindowsProtectionUninstallIntent(record_, ProtectionReleaseReason::AdministrativeRecovery,
            WindowsProtectionMaintenanceOrigin::InternalCleanup);
        const auto complete = intent ? completeWindowsProtectionUninstallIntent(*intent, true, false,
            WindowsProtectionMaintenanceOrigin::InternalCleanup) : std::nullopt;
        if (complete) {
            const auto selection = normalReconnectReleased_ ? record_.resumeSelection : std::nullopt;
            record_ = *complete; record_.clockAnchor = native_.trustedClock();
            if (selection) {
                record_.resumeSelection = selection;
                if (const auto terminal = normalTerminalRecord(record_)) record_ = *terminal;
            }
            record_.recoveryDeadlineElapsedMs.reset(); record_.crash = {};
            // An unowned completed maintenance release has G=floor. Publish
            // its canonical G+1 handoff now; waiting for a second service start
            // would make the first fresh connection regress the stored floor.
            if (zeroPrincipal(record_.owner) && native_.hasUserScopes() && native_.cleanHandoffNativeProof()) {
                if (const auto handoff = normalizeWindowsUserMaintenanceHandoff(record_, true, true)) {
                    record_ = *handoff;
                    record_.clockAnchor = native_.trustedClock();
                }
            }
            const auto saved = saveRecord(record_, stamp_);
            if (saved.saved()) {
                stamp_ = saved.stamp; lastStorageError_ = WindowsProtectionStateStoreError::None;
                journalAuthorityValid_ = true;
                terminalJournalPublished = true;
            }
            else { lastStorageError_ = saved.error; if (lastError_ == ProtectionError::None) lastError_ = storageToProtection(saved.error); }
        } else if (lastError_ == ProtectionError::None) lastError_ = ProtectionError::RecoveryRequired;
    } else if (!preserveAuthority) {
        record_.phase = ProtectionPhase::RecoveryProtected;
        record_.lastError = lastError_;
    }
    observation_ = native_.observeProtection();
    const bool normalInternetOpen = normalReconnectReleased_ && record_.mode == ProtectionMode::Normal && opened == ProtectionError::None &&
        !observation_.nativeOwnedGuard && !observation_.preexistingGuard && !observation_.selectiveGuard;
    if (normalInternetOpen && !preserveAuthority) {
        record_.phase = ProtectionPhase::IdleOpen;
        // Keep the debt in the record, while Stop/Disconnected stays usable.
        record_.lastError = lastError_;
        const auto saved = saveRecord(record_, stamp_);
        if (saved.saved()) {
            stamp_ = saved.stamp; lastStorageError_ = WindowsProtectionStateStoreError::None;
            journalAuthorityValid_ = true;
            terminalJournalPublished = true;
        }
        else { if (saved.stamp) stamp_ = saved.stamp; lastStorageError_ = saved.error; }
    }
    if (cleaned != ProtectionError::None || opened != ProtectionError::None ||
        lastStorageError_ != WindowsProtectionStateStoreError::None) {
        normalCleanupRetryAttempts_ = static_cast<std::uint8_t>(
            std::min<unsigned>(3U, normalCleanupRetryAttempts_ + 1U));
        nextNormalCleanupRetry_ = config_.cleanupRetryNow() +
            (normalCleanupRetryAttempts_ == 1U ? std::chrono::seconds(15) : std::chrono::seconds(60));
    } else {
        normalCleanupRetryAttempts_ = 0U;
        nextNormalCleanupRetry_ = {};
    }
    if (normalInternetOpen && !preserveAuthority) lastError_ = ProtectionError::None;
    const bool exactJournalPublished = stamp_ && stamp_->recordDigest == digestJournalRecord(record_);
    if (terminalJournalPublished && exactJournalPublished && (completedNormalRequestRelease(record_) ||
            windowsProtectionMaintenanceReleaseCompleted(record_) || windowsProtectionOwnerStopRequested(record_)))
        pendingNormalTerminalCertificate_.store({}, std::memory_order_release);
    if (endingNormalRequest) {
        // Preserve the independent terminal leaf used by internal replacement
        // readers, even when healthy main cleanup already superseded its debt.
        // Queue its original payload only in the still-current release epoch;
        // a later Stop must never be overwritten by this older certificate.
        if (terminalPublication && terminalJournalPublished && exactJournalPublished &&
            !pendingNormalTerminalCertificate_.load(std::memory_order_acquire))
            (void)publishNormalTerminalCertificate(terminalPublication->record, terminalPublication->stamp,
                terminalPublication->releaseEpoch);
        (void)retryPendingNegativePublication(2U);
        if (terminalJournalPublished && exactJournalPublished) {
            const std::lock_guard authorityLock(authorityMutex_);
            reconcileDurableNegativePublication(record_);
        }
    }
    if (const auto pending = pendingNormalTerminalCertificate_.load(std::memory_order_acquire)) {
        lastStorageError_ = pending->error;
        lastError_ = ProtectionError::DurableWriteRequired;
    }
    normalTerminalReleaseDurable_.store(completedNormalRequestRelease(record_) && exactJournalPublished,
        std::memory_order_release);
    // Only the block ends here. The release has its own generation, so the
    // worker follows it, or it would take this for a user's change and stop.
    if (endsStartupRestore && normalReconnectReleased_ && completedNormalRequestRelease(record_) && record_.resumeSelection)
        startupRestoreGeneration_ = record_.generation;
    return snapshotLocked(lastError_, lastStorageError_);
}

WindowsProtectionStateStoreError WindowsProtectionCoordinator::publishNormalTerminalCertificate(
    const JournalRecord& released, const std::optional<WindowsProtectionStateStamp>& stamp,
    const std::uint64_t releaseEpoch)
{
    {
        const std::lock_guard authorityLock(authorityMutex_);
        const std::lock_guard sweepLock(sweepStateMutex_);
        if (releaseEpoch == 0U || releaseEpoch != releaseEpoch_ || fastOwnerReleased_.load(std::memory_order_acquire))
            return WindowsProtectionStateStoreError::StampConflict;
        pendingNormalTerminalCertificate_.store(std::make_shared<const PendingNormalTerminalCertificate>(
            PendingNormalTerminalCertificate{released, stamp, releaseEpoch}), std::memory_order_release);
    }
    return WindowsProtectionStateStoreError::None;
}

WindowsProtectionStateStoreError WindowsProtectionCoordinator::waitForNegativePublication(
    const std::chrono::steady_clock::time_point deadline, const std::uint64_t releaseEpoch)
{
    const auto endWait = std::shared_ptr<void>(nullptr, [this, releaseEpoch](void*) {
        std::lock_guard sweepLock(sweepStateMutex_);
        if (releaseEpoch == releaseEpoch_)
            negativePublicationOpeningDeadlineTicks_.store(0, std::memory_order_release);
    });
    const auto stop = pendingOwnerStop_.load(std::memory_order_acquire);
    const auto normal = pendingNormalTerminalCertificate_.load(std::memory_order_acquire);
    if (!stop && !normal) return WindowsProtectionStateStoreError::None;
    try {
        const auto completion = enqueueNegativePublication(stop, normal, 1U, true);
        if (completion.valid() && completion.wait_until(deadline) == std::future_status::ready) return completion.get();
    } catch (...) {}
    // The immutable task may still be writing. Opening and the Stop reply
    // proceed; ticks/main publication reconcile this same negative debt later.
    return WindowsProtectionStateStoreError::Unavailable;
}

std::shared_future<WindowsProtectionStateStoreError> WindowsProtectionCoordinator::enqueueNegativePublication(
    const std::shared_ptr<const PendingOwnerStop>& stop,
    const std::shared_ptr<const PendingNormalTerminalCertificate>& normal, const unsigned attempts,
    const bool allowLeasedUnknown)
{
    // Borrowed adapters grant no asynchronous IO lifetime. Their callers keep
    // explicit persistence debt and retain the ordinary bounded open fallback.
    if (!publicationStore_) return {};
    std::shared_ptr<WindowsProtectionUnknownPublicationDebt> claimedDebt;
    if (stop && stop->tombstone.pendingBindingLeased) {
        if (!allowLeasedUnknown || !stop->unknownPublicationDebt ||
            !stop->unknownPublicationDebt->active() || !stop->unknownPublicationDebt->tryClaimWriter()) return {};
        claimedDebt = stop->unknownPublicationDebt;
    }
    const bool retryClaimed = !allowLeasedUnknown;
    if (retryClaimed) {
        bool expected = false;
        if (!negativePublicationState_->retryQueued.compare_exchange_strong(expected, true, std::memory_order_acq_rel)) return {};
    }
    bool posted = false;
    const UnknownPublicationDebtRelease enqueueDebt{claimedDebt, &posted};
    const RetryPublicationQueueRelease enqueueRetry{
        retryClaimed ? &negativePublicationState_->retryQueued : nullptr, &posted};
    try {
        auto& executor = negativePublicationExecutor();
        NegativePublicationExecutor::Task task([store = publicationStore_, state = negativePublicationState_,
            stop, normal, attempts, allowLeasedUnknown, retryClaimed, debt = claimedDebt] {
            // Release before future readiness, even if packaged_task retains
            // its callable. Only the one-shot claimant can release this debt.
            const UnknownPublicationDebtRelease releaseDebt{debt};
            const RetryPublicationQueueRelease releaseRetry{retryClaimed ? &state->retryQueued : nullptr};
            return publishNegativePublication(*store, state, stop, normal, attempts, allowLeasedUnknown);
        });
        auto completion = task.get_future().share();
        {
            std::lock_guard lock(negativePublicationTasksMutex_);
            std::erase_if(negativePublicationTasks_, [](const auto& previous) {
                return previous.wait_for(std::chrono::milliseconds::zero()) == std::future_status::ready;
            });
            negativePublicationTasks_.push_back(completion);
        }
        // Registration precedes enqueue. A failed enqueue readies the future
        // with broken_promise and the claimant guard releases admission debt.
        executor.post(std::move(task));
        posted = true;
        return completion;
    } catch (...) { return {}; }
}

WindowsProtectionStateStoreError WindowsProtectionCoordinator::retryPendingNegativePublication(const unsigned attempts)
{
    const auto stop = pendingOwnerStop_.load(std::memory_order_acquire);
    const auto normal = pendingNormalTerminalCertificate_.load(std::memory_order_acquire);
    if (!stop && !normal) return WindowsProtectionStateStoreError::None;
    // An unknown-floor leaf is one-shot under its original task fence. Main
    // reconciliation must bind it exactly before ordinary retries can publish.
    if (stop && stop->tombstone.pendingBindingLeased) return WindowsProtectionStateStoreError::Unavailable;
    const auto deadline = std::chrono::steady_clock::now() + WindowsProtectionNegativePublicationWaitBudget;
    try {
        const auto completion = enqueueNegativePublication(stop, normal, attempts, false);
        if (completion.valid() && completion.wait_until(deadline) == std::future_status::ready) return completion.get();
    } catch (...) {}
    // Timer/service callers never enter independent disk IO, even on retries.
    // This wait does not install or prolong a native-opening deadline gate.
    return WindowsProtectionStateStoreError::Unavailable;
}

WindowsProtectionStateStoreError WindowsProtectionCoordinator::publishNegativePublication(
    WindowsProtectionStateStore& store, const std::shared_ptr<NegativePublicationState>& state,
    const std::shared_ptr<const PendingOwnerStop>& stop,
    const std::shared_ptr<const PendingNormalTerminalCertificate>& normal, const unsigned attempts,
    const bool allowLeasedUnknown)
{
    // A wedged independent writer cannot queue native opening or another
    // durable lane behind its mutex. Retry exact payloads; a sweep epoch alone
    // never proves durable supersession of one of these publication tokens.
    std::unique_lock certificateLock(state->independentCertificateMutex, std::try_to_lock);
    if (!certificateLock.owns_lock()) return WindowsProtectionStateStoreError::Unavailable;
    if (!stop && !normal) return WindowsProtectionStateStoreError::None;
    // Repeating an unscoped write after releasing its original admission
    // fence could hit a later Start accepted through another Store instance.
    // Its healthy main binding must first turn it into an exact scoped Stop.
    if (stop && stop->tombstone.pendingBindingLeased &&
        (!allowLeasedUnknown || !stop->unknownPublicationDebt || !stop->unknownPublicationDebt->active()))
        return WindowsProtectionStateStoreError::Unavailable;
    auto error = WindowsProtectionStateStoreError::Unavailable;
    for (unsigned attempt = 0U; attempt < (stop ? 1U : attempts); ++attempt) {
        // A successful concurrent main publication may already have retired
        // this token. Do not recreate it after that durable supersession.
        if (stop ? stop != state->stop.load(std::memory_order_acquire)
                 : normal != state->normal.load(std::memory_order_acquire) ||
                    state->ownerReleased.load(std::memory_order_acquire)) return WindowsProtectionStateStoreError::Unavailable;
        auto publicationError = WindowsProtectionStateFileIoError::None;
        try {
            error = stop ? store.writeOwnerStop(stop->tombstone, &publicationError)
                : writeNormalTerminalCertificate(store, normal->record, normal->stamp, &publicationError);
        } catch (...) { error = WindowsProtectionStateStoreError::Unavailable; }
        if (!retryableIndependentPublication(publicationError)) break;
    }
    const std::lock_guard completionLock(state->completionMutex);
    if (stop) {
        auto expected = stop;
        if (error == WindowsProtectionStateStoreError::None) {
            if (state->stop.compare_exchange_strong(expected, {}, std::memory_order_acq_rel))
                reconcileDurableNegativePublication(state, stop->tombstone.releasedRecord);
        } else {
            auto failed = std::make_shared<const PendingOwnerStop>(PendingOwnerStop{
                stop->tombstone, error, stop->unknownPublicationDebt});
            (void)state->stop.compare_exchange_strong(expected, failed, std::memory_order_acq_rel);
        }
    } else {
        auto expected = normal;
        auto failed = error == WindowsProtectionStateStoreError::None ? std::shared_ptr<const PendingNormalTerminalCertificate>{}
            : std::make_shared<const PendingNormalTerminalCertificate>(PendingNormalTerminalCertificate{
                normal->record, normal->stamp, normal->releaseEpoch, error});
        (void)state->normal.compare_exchange_strong(expected, failed, std::memory_order_acq_rel);
    }
    return error;
}

void WindowsProtectionCoordinator::reconcileDurableNegativePublication(const JournalRecord& durable)
{
    reconcileDurableNegativePublication(negativePublicationState_, durable);
}

void WindowsProtectionCoordinator::reconcileDurableNegativePublication(
    const std::shared_ptr<NegativePublicationState>& state, const JournalRecord& durable)
{
    const bool negative = windowsProtectionOwnerStopRequested(durable) || completedNormalRequestRelease(durable) ||
        windowsProtectionMaintenanceReleaseRequested(durable) || windowsProtectionMaintenanceReleaseCompleted(durable);
    if (!negative) return;
    const auto covers = [&](const JournalRecord& pending) {
        return durable.generation.machineSessionId == pending.generation.machineSessionId &&
            durable.generation.value >= pending.generation.value && durable.generationFloor >= pending.generationFloor &&
            (durable.owner == pending.owner || (zeroPrincipal(durable.owner) && windowsProtectionMaintenanceReleaseCompleted(durable)));
    };
    auto normal = state->normal.load(std::memory_order_acquire);
    if (normal && covers(normal->record))
        (void)state->normal.compare_exchange_strong(normal, {}, std::memory_order_acq_rel);
    auto stop = state->stop.load(std::memory_order_acquire);
    // Terminal Normal deliberately does not revoke an MSI capture. Only an
    // applicable explicit Stop watermark can discharge the stronger Stop debt.
    const auto watermark = lastExplicitOwnerStopGeneration(durable);
    if (stop && covers(stop->tombstone.releasedRecord) && watermark &&
        watermark->machineSessionId == stop->tombstone.releasedRecord.generation.machineSessionId &&
        watermark->value >= stop->tombstone.releasedRecord.generation.value)
        (void)state->stop.compare_exchange_strong(stop, {}, std::memory_order_acq_rel);
}

WindowsProtectionCoordinatorSnapshot WindowsProtectionCoordinator::retryPendingNegativeAuthorityLocked()
{
    // Never reload the older Online while a known negative publication is
    // unconfirmed. Both open-only cleanup and healthy main writes still run.
    // An interrupted or external negative publication can already have
    // advanced the authenticated floor. Reconcile that fact, including a
    // Prepared Floor, without ever adopting a positive Online/Start image.
    if (lastStorageError_ == WindowsProtectionStateStoreError::StampConflict) {
        const auto durable = store_.loadReadOnly();
        if (durable.loaded()) {
            const auto normal = pendingNormalTerminalCertificate_.load(std::memory_order_acquire);
            const std::lock_guard authorityLock(authorityMutex_);
            reconcileDurableNegativePublication(*durable.record);
            if (normal && !pendingNormalTerminalCertificate_.load(std::memory_order_acquire) &&
                !fastOwnerReleased_.load(std::memory_order_acquire)) {
                record_ = *durable.record; stamp_ = durable.stamp;
                journalAuthorityValid_ = true;
                lastStorageError_ = WindowsProtectionStateStoreError::None;
                lastError_ = ProtectionError::None;
            }
        }
    }
    if (fastOwnerReleased_.load(std::memory_order_acquire)) {
        (void)adoptFastOwnerReleaseLocked();
        if (fastOwnerRelease_.load(std::memory_order_acquire) &&
            ((ownerReleaseDebt_ != OwnerReleaseDebt::ConnectionDns && ownerReleaseEscalation_ == OwnerStopCleanup::None) ||
                config_.cleanupRetryNow() >= nextOwnerReleaseCleanupRetry_))
            (void)retryOwnerReleaseCleanupLocked(true, false);
        if (const auto stop = pendingOwnerStop_.load(std::memory_order_acquire);
            stop && !stop->tombstone.pendingJournalBinding) {
            // A temporarily failing native release does not veto a durable
            // owner revocation through the healthy main lane. A synthetic
            // startup Stop first needs its authenticated journal binding.
            const auto saved = saveRecord(stop->tombstone.releasedRecord, stamp_);
            if (saved.stamp) stamp_ = saved.stamp;
            if (saved.saved()) {
                journalAuthorityValid_ = true;
                lastStorageError_ = WindowsProtectionStateStoreError::None;
            } else lastStorageError_ = saved.error;
        }
    } else if (const auto normal = pendingNormalTerminalCertificate_.load(std::memory_order_acquire)) {
        if (retainsReconnectProtection(record_) || record_.phase == ProtectionPhase::OnlineProtected ||
            record_.phase == ProtectionPhase::ConnectingProtected) record_ = normal->record;
        normalReconnectReleased_ = true;
        (void)openIndependentPolicy();
        (void)releaseNormalInternetLocked(ProtectionReleaseReason::FailedConnectTerminal, ProtectionError::None);
        // Native debt cannot starve durable revocation either. Publish the
        // exact certificate's negative record even if teardown still fails.
        // Use the latest compare stamp: cleanup may have advanced the floor.
        if (pendingNormalTerminalCertificate_.load(std::memory_order_acquire)) {
            const auto saved = saveRecord(normal->record, stamp_);
            if (saved.stamp) stamp_ = saved.stamp;
            if (saved.saved()) {
                journalAuthorityValid_ = true;
                lastStorageError_ = WindowsProtectionStateStoreError::None;
            } else lastStorageError_ = saved.error;
        }
    }
    (void)retryPendingNegativePublication(2U);
    const auto stop = pendingOwnerStop_.load(std::memory_order_acquire);
    const auto normal = pendingNormalTerminalCertificate_.load(std::memory_order_acquire);
    if (stop || normal) {
        lastError_ = ProtectionError::DurableWriteRequired;
        lastStorageError_ = stop ? stop->error : normal->error;
    }
    publishFastSnapshotLocked();
    return snapshotLocked(lastError_, lastStorageError_);
}

WindowsProtectionStateSaveResult WindowsProtectionCoordinator::saveRecord(
    const JournalRecord& record, const std::optional<WindowsProtectionStateStamp>& expected,
    const std::optional<Generation> connectAuthority)
{
    std::lock_guard lock(journalWriteMutex_);
    const auto provisionalStop = pendingOwnerStop_.load(std::memory_order_acquire);
    const auto permitted = [&] {
        if (connectAuthority) {
            if (store_.hasUnknownPublicationDebt()) return false;
            const auto current = ownerAuthority_.load(std::memory_order_acquire);
            if (!connectAuthorityAllowed(*connectAuthority, current ? current->record : record)) return false;
        }
        if (!fastOwnerReleased_.load(std::memory_order_acquire)) return true;
        const auto released = fastOwnerRelease_.load(std::memory_order_acquire);
        if (released) return record.generation == released->record.generation && record.owner == released->record.owner &&
            (interruptedOwnerRelease(record) || completedOwnerRelease(record) || record.phase == ProtectionPhase::IdleOpen);
        // Main negative publication may beat the bounded leaf attempt. This
        // admits only the exact immutable Stop, without claiming native Open.
        const auto currentStop = pendingOwnerStop_.load(std::memory_order_acquire);
        return provisionalStop && digestJournalRecord(record) == digestJournalRecord(provisionalStop->tombstone.releasedRecord) &&
            (!currentStop || digestJournalRecord(currentStop->tombstone.releasedRecord) == digestJournalRecord(record));
    };
    {
        std::lock_guard authorityLock(authorityMutex_);
        if (!permitted()) return {.error = WindowsProtectionStateStoreError::StampConflict};
        // Reserve this authority before slow I/O. A Stop of the old owner must
        // never touch a recipient whose ownership write is already in flight.
        auto authority = std::make_shared<WindowsProtectionCoordinatorSnapshot>();
        authority->initialized = true; authority->record = record; authority->stamp = expected;
        ownerAuthority_.store(std::move(authority), std::memory_order_release);
    }
    const auto saved = store_.saveRecord(record, expected);
    if (saved.authorityReadFailed) {
        setAuthorityReadPendingLocked(true);
        journalAuthorityValid_ = false;
        journalReloadPending_ = true;
        lastStorageError_ = saved.error;
    }
    if (saved.error == WindowsProtectionStateStoreError::StampConflict && saved.stamp &&
        saved.stamp->generationFloor > record.generationFloor)
        newerJournalPending_.store(true, std::memory_order_release);
    {
        std::lock_guard authorityLock(authorityMutex_);
        // A late write can complete on disk after Stop. It grants no native
        // authority; its current stamp is reconciled by background release.
        if (!permitted()) return {.stamp = saved.stamp, .error = WindowsProtectionStateStoreError::StampConflict};
        if (saved.saved()) {
            reconcileDurableNegativePublication(record);
            if (!metadataReattachInProgress_.load(std::memory_order_acquire))
                setAuthorityReadPendingLocked(false);
            auto authority = std::make_shared<WindowsProtectionCoordinatorSnapshot>();
            authority->initialized = true; authority->record = record; authority->stamp = saved.stamp;
            ownerAuthority_.store(std::move(authority), std::memory_order_release);
        }
    }
    return saved;
}

bool WindowsProtectionCoordinator::adoptFastOwnerReleaseLocked()
{
    if (!fastOwnerReleased_.load(std::memory_order_acquire)) return false;
    if (fastOwnerReleaseAdopted_) return true;
    const auto released = fastOwnerRelease_.load(std::memory_order_acquire);
    if (!released) return true; // Native release publication is still in flight.
    fastOwnerReleaseAdopted_ = true;
    pendingModeDecision_.reset();
    record_ = released->record;
    reconnectEpoch_ = {};
    stamp_ = released->stamp;
    lastStorageError_ = released->storageError;
    journalAuthorityValid_ = released->storageError == WindowsProtectionStateStoreError::None;
    observation_ = released->observation;
    lastError_ = released->error;
    ownerReleaseCleanupPending_ = true;
    nextOwnerReleaseCleanupRetry_ = {};
    normalUnreadyDeadline_.reset();
    return true;
}

bool WindowsProtectionCoordinator::knownNormalOnlineRequestLocked() const
{
    if (!normalOnlineReadinessAuthority_ || !normalOnlineReadinessAuthority_->stamp || !stamp_ ||
        !initialized_ || fastOwnerReleased_.load(std::memory_order_acquire) || ownerReleaseCleanupPending_ ||
        terminalNormalInterrupt_.load(std::memory_order_acquire) || nativeInterruptionPending_.load(std::memory_order_acquire))
        return false;
    const auto& known = normalOnlineReadinessAuthority_->record;
    const auto& knownStamp = *normalOnlineReadinessAuthority_->stamp;
    if (known.mode != ProtectionMode::Normal || known.phase != ProtectionPhase::OnlineProtected ||
        zeroPrincipal(known.owner) || known.pendingStage || known.pendingTransition || retainsReconnectProtection(known) ||
        knownStamp.recordDigest != digestJournalRecord(known) || record_.mode != ProtectionMode::Normal ||
        record_.phase != ProtectionPhase::OnlineProtected || retainsReconnectProtection(record_) ||
        record_.owner.principalDigest != known.owner.principalDigest ||
        record_.generation.machineSessionId != known.generation.machineSessionId ||
        record_.resumeSelection != known.resumeSelection || record_.legacyUnmanagedSession != known.legacyUnmanagedSession ||
        stamp_->revision < knownStamp.revision || stamp_->generationFloor < knownStamp.generationFloor ||
        stamp_->generationFloor > record_.generationFloor)
        return false;
    if (record_.generation == known.generation)
        return record_.owner == known.owner && !record_.pendingStage && !record_.pendingTransition;
    if (known.generation.value == (std::numeric_limits<std::uint64_t>::max)() ||
        record_.generation.value != known.generation.value + 1U || record_.generationFloor != known.generation.value)
        return false;
    // The only permitted successor is our exact metadata-only transaction.
    // Neither a later Start/39 nor broad same-principal history inherits this
    // release authority from the previous working connection.
    if (record_.pendingTransition && record_.pendingStage &&
        record_.pendingTransition->command == ProtectionCommandKind::Reattach && record_.pendingStage->stage == StageKind::Persist)
        return true;
    if (pendingModeDecision_ && pendingModeDecision_->record.mode == ProtectionMode::Normal &&
        pendingModeDecision_->record.owner == known.owner && record_.owner == known.owner &&
        pendingModeDecision_->record.generation == record_.generation && pendingModeDecision_->record.pendingTransition &&
        pendingModeDecision_->record.pendingTransition->command == ProtectionCommandKind::SetMode &&
        (!record_.pendingTransition || record_.pendingTransition->idempotency == pendingModeDecision_->record.pendingTransition->idempotency))
        return true;
    if (record_.pendingStage || record_.pendingTransition || stamp_->recordDigest != digestJournalRecord(record_)) return false;
    for (std::size_t i = 0U; i < record_.idempotencyReceiptCount; ++i) {
        const auto& receipt = record_.idempotencyReceipts[i];
        if (receipt.generation == record_.generation && receipt.completed && receipt.result == ProtectionError::None &&
            receipt.command == ProtectionCommandKind::Reattach) return true;
    }
    return false;
}

void WindowsProtectionCoordinator::rememberNormalOnlineReadinessAuthorityLocked()
{
    if (initialized_ && journalAuthorityValid_ && !authorityReadPending_.load(std::memory_order_acquire) &&
        stamp_ && stamp_->recordDigest == digestJournalRecord(record_) && record_.mode == ProtectionMode::Normal &&
        record_.phase == ProtectionPhase::OnlineProtected && !zeroPrincipal(record_.owner) &&
        !record_.pendingStage && !record_.pendingTransition && !retainsReconnectProtection(record_) &&
        !fastOwnerReleased_.load(std::memory_order_acquire) && !terminalNormalInterrupt_.load(std::memory_order_acquire))
        normalOnlineReadinessAuthority_ = snapshotLocked(ProtectionError::None, WindowsProtectionStateStoreError::None);
}

void WindowsProtectionCoordinator::trackPendingNormalOnlineReadinessLocked()
{
    if (!authorityReadPending_.load(std::memory_order_acquire) || !knownNormalOnlineRequestLocked() ||
        normalConnectDeadlineTicks_.load(std::memory_order_acquire) != 0)
        return;
    const auto ready = native_.readinessEvidence();
    const auto now = config_.cleanupRetryNow();
    if (!ready.unknown && ready.engineAccepted && ready.nativeHandshakeFresh && (!ready.peerRxRequired || ready.peerRxObserved)) {
        unknownReadinessSince_.reset();
        return;
    }
    auto origin = now;
    if (ready.unknown) {
        if (!unknownReadinessSince_) unknownReadinessSince_ = now;
        origin = *unknownReadinessSince_;
        if (now - origin < std::chrono::seconds(3)) return;
    } else unknownReadinessSince_.reset();
    if (!normalUnreadyDeadline_) normalUnreadyDeadline_ = origin + std::chrono::milliseconds(NormalUnreadyWindowMilliseconds);
    normalLeaseAuthority_ = normalOnlineReadinessAuthority_->record;
    (void)publishNormalDeadlineLocked(*normalUnreadyDeadline_);
}

bool WindowsProtectionCoordinator::liveNormalReconnectLeaseLocked(const JournalRecord& request) const
{
    // The live process already admitted this request with one monotonic
    // deadline. A later profile/boot-clock read failure cannot shorten or
    // extend that window. Restart and mode detours without a live lease still
    // require the authenticated original boot-clock budget below.
    if (request.mode == ProtectionMode::Normal && retainsReconnectProtection(request) && normalUnreadyDeadline_ &&
        normalConnectDeadlineTicks_.load(std::memory_order_acquire) > 0) {
        if (normalLeaseAuthority_ &&
            normalLeaseAuthority_->owner.principalDigest == request.owner.principalDigest &&
            normalLeaseAuthority_->generation.machineSessionId == request.generation.machineSessionId &&
            normalLeaseAuthority_->generation.value <= request.generation.value &&
            normalLeaseAuthority_->clockAnchor == request.clockAnchor &&
            normalLeaseAuthority_->recoveryDeadlineElapsedMs == request.recoveryDeadlineElapsedMs)
            return true;
        const auto published = fastSnapshot_.load(std::memory_order_acquire);
        const bool sameOwnerSession = published && published->initialized && published->record.owner == request.owner &&
            published->record.generation.machineSessionId == request.generation.machineSessionId &&
            normalConnectDeadlineGeneration_.load(std::memory_order_acquire) == published->record.generation.value;
        const bool sameRequest = sameOwnerSession && (published->record.generation == request.generation ||
            (published->record.generation.value < request.generation.value && retainsReconnectProtection(published->record) &&
                published->record.clockAnchor == request.clockAnchor &&
                published->record.recoveryDeadlineElapsedMs == request.recoveryDeadlineElapsedMs));
        // A failed first write can leave the next receipt generation only in
        // RAM. The original request keeps its lease; the independent timer
        // remains fenced to the last published generation throughout that IO.
        if (sameRequest) return true;
    }
    return false;
}

bool WindowsProtectionCoordinator::ensureNormalReconnectDeadlineLocked(const JournalRecord& request)
{
    if (!liveNormalReconnectLeaseLocked(request)) {
        // Sample once: validating one clock and subtracting another (possibly
        // failed/zero) sample must never create a fresh or longer lease.
        const auto clock = native_.trustedClock();
        if (!normalReconnectWindowValid(request, clock)) return false;
        normalUnreadyDeadline_ = config_.cleanupRetryNow() +
            std::chrono::milliseconds(*request.recoveryDeadlineElapsedMs - clock.bootElapsedMs);
    }
    normalLeaseAuthority_ = request;
    return config_.cleanupRetryNow() < *normalUnreadyDeadline_ &&
        publishNormalDeadlineLocked(*normalUnreadyDeadline_);
}

bool WindowsProtectionCoordinator::reconnectWindowValidLocked()
{
    if (liveNormalReconnectLeaseLocked(record_)) return config_.cleanupRetryNow() < *normalUnreadyDeadline_;
    return normalReconnectWindowValid(record_, native_.trustedClock());
}

std::uint64_t WindowsProtectionCoordinator::claimIndependentRelease(
    const std::int64_t deadline, const std::uint64_t generation,
    const std::chrono::steady_clock::time_point publicationDeadline)
{
    std::lock_guard sweepLock(sweepStateMutex_);
    if (deadline > 0) {
        auto expected = deadline;
        if (fastOwnerReleased_.load(std::memory_order_acquire) ||
            normalConnectDeadlineGeneration_.load(std::memory_order_acquire) != generation ||
            !normalConnectDeadlineTicks_.compare_exchange_strong(expected, -1, std::memory_order_acq_rel)) return 0U;
    }
    negativePublicationOpeningDeadlineTicks_.store(publicationDeadline.time_since_epoch().count(), std::memory_order_release);
    const auto epoch = ++releaseEpoch_;
    independentSweeps_.fetch_add(1U, std::memory_order_acq_rel);
    suppressBlocking_.store(true, std::memory_order_release);
    terminalNormalInterrupt_.store(true, std::memory_order_release);
    nativeInterruptionPending_.store(true, std::memory_order_release);
    normalConnectDeadlineTicks_.store(-1, std::memory_order_release);
    return epoch;
}

WindowsProtectionCoordinator::IndependentRelease WindowsProtectionCoordinator::completeIndependentRelease(const std::uint64_t epoch)
{
    if (epoch == 0U) return {};
    const auto step = [&](const unsigned substep, const auto& operation) {
        const auto started = std::chrono::steady_clock::now();
        bool succeeded = false;
        try { succeeded = operation(); } catch (...) {}
        diagnostics::record(diagnostics::Event::ConnectPhase, {
            {diagnostics::Field::Operation, 787U}, {diagnostics::Field::NativeSubstep, substep},
            {diagnostics::Field::Success, succeeded},
            {diagnostics::Field::DurationMicroseconds, diagnostics::spanMicroseconds(std::chrono::steady_clock::now() - started)},
            {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
            {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
        });
        return succeeded;
    };
    // Fence all old native arms first, without waking session teardown. Its
    // route removals and WFP transactions must not compete with this opening
    // before the caller receives a fresh exact-owned absence proof.
    const bool interrupted = step(1U, [&] {
        if (config_.interruptOwnedProtection) config_.interruptOwnedProtection();
        else if (config_.cancelUnreadyConnect) config_.cancelUnreadyConnect();
        return true;
    });
    const bool sweepOpened = step(2U, [&] {
        return config_.emergencyReleaseOwnedPolicy && config_.emergencyReleaseOwnedPolicy();
    });
    // Still attempt opening if interruption throws, so a broken signal cannot
    // strand the owner's internet block. Only a completed fence plus fresh
    // absence proof can confirm Open against an old in-flight publication.
    const bool opened = interrupted && sweepOpened;
    // This signal is still atomic-only. Native teardown and the bounded State
    // reset lease belong to the session watchdog/serialized cleanup executor.
    if (config_.interruptOwnedProtection) (void)step(3U, [&] {
        if (config_.cancelUnreadyConnect) config_.cancelUnreadyConnect();
        return true;
    });
    {
        std::lock_guard sweepLock(sweepStateMutex_);
        independentSweeps_.fetch_sub(1U, std::memory_order_acq_rel);
        if (epoch == releaseEpoch_) normalEmergencyOpened_.store(opened, std::memory_order_release);
    }
    return {epoch, opened};
}

WindowsProtectionCoordinator::IndependentRelease WindowsProtectionCoordinator::openIndependentPolicy(
    const std::int64_t deadline, const std::uint64_t generation)
{
    std::unique_lock authorityLock(authorityMutex_);
    // An old terminal path that passed its entry check before Stop may not
    // supersede the owner's provisional publication with another epoch.
    if (fastOwnerReleased_.load(std::memory_order_acquire)) return {};
    // A concurrent tick must respect the first certificate's bounded head
    // start too. It may open after timeout even if its waiting caller is late.
    if (std::chrono::steady_clock::now().time_since_epoch().count() <
        negativePublicationOpeningDeadlineTicks_.load(std::memory_order_acquire)) return {};
    const auto epoch = claimIndependentRelease(deadline, generation);
    authorityLock.unlock();
    return completeIndependentRelease(epoch);
}

bool WindowsProtectionCoordinator::resetNativeInterruptionAfterQuiescence()
{
    diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::CoordinatorInterruptionReset);
    std::uint64_t epoch;
    {
        std::lock_guard authorityLock(authorityMutex_);
        std::lock_guard sweepLock(sweepStateMutex_);
        if (independentSweeps_.load(std::memory_order_acquire) != 0U ||
            (fastOwnerReleased_.load(std::memory_order_acquire) && !fastOwnerRelease_.load(std::memory_order_acquire))) return false;
        epoch = ++releaseEpoch_;
        // Reset itself owns a lease: native proof/BFE work must never hold
        // Stop's short publication boundary, or admit a new connection early.
        independentSweeps_.fetch_add(1U, std::memory_order_acq_rel);
    }
    bool reset = false;
    try { reset = native_.resetAfterCompletedOwnerRelease(); } catch (...) {}
    {
        std::lock_guard sweepLock(sweepStateMutex_);
        if (reset && epoch == releaseEpoch_ && independentSweeps_.load(std::memory_order_acquire) == 1U) {
            independentSweeps_.fetch_sub(1U, std::memory_order_acq_rel);
            normalConnectDeadlineTicks_.store(0, std::memory_order_release);
            nativeInterruptionPending_.store(false, std::memory_order_release);
            terminalNormalInterrupt_.store(false, std::memory_order_release);
            normalEmergencyOpened_.store(false, std::memory_order_release);
            return true;
        }
    }
    // A newer Stop may have interrupted while reset was in native I/O. Restore
    // that latch before retiring this lease; no Connect can pass in between.
    if (reset) {
        try { if (config_.interruptOwnedProtection) config_.interruptOwnedProtection(); } catch (...) {}
        try { if (config_.cancelUnreadyConnect) config_.cancelUnreadyConnect(); } catch (...) {}
    }
    {
        std::lock_guard sweepLock(sweepStateMutex_);
        independentSweeps_.fetch_sub(1U, std::memory_order_acq_rel);
    }
    return false;
}

std::shared_ptr<const WindowsProtectionCoordinatorSnapshot> WindowsProtectionCoordinator::retryFastOwnerOpening()
{
    std::unique_lock authorityLock(authorityMutex_);
    const auto pending = fastOwnerRelease_.load(std::memory_order_acquire);
    if (!pending || !fastOwnerReleased_.load(std::memory_order_acquire)) return {};
    if (pending->observation.state == WindowsProtectionObservedState::CleanOpen &&
        !pending->observation.nativeOwnedGuard && !pending->observation.preexistingGuard && !pending->observation.selectiveGuard)
        return pending;
    const auto epoch = claimIndependentRelease();
    authorityLock.unlock();
    const auto sweep = completeIndependentRelease(epoch);
    std::lock_guard publicationLock(authorityMutex_);
    std::lock_guard sweepLock(sweepStateMutex_);
    if (sweep.epoch != releaseEpoch_ || !fastOwnerReleased_.load(std::memory_order_acquire) ||
        pending != fastOwnerRelease_.load(std::memory_order_acquire)) return fastOwnerRelease_.load(std::memory_order_acquire);
    auto released = *pending;
    if (sweep.opened) {
        released.observation = {.state = WindowsProtectionObservedState::CleanOpen,
            .foreignGuard = pending->observation.foreignGuard};
        released.error = ProtectionError::DurableWriteRequired;
    }
    auto result = std::make_shared<const WindowsProtectionCoordinatorSnapshot>(released);
    fastOwnerRelease_.store(result, std::memory_order_release);
    fastSnapshot_.store(result, std::memory_order_release);
    return result;
}

LocalAgentWireResponse WindowsProtectionCoordinator::releaseOwnerFast(
    const AuthenticatedDiagnosticActor& actor, const LocalAgentWireRequest& request,
    const Generation& captured, const WindowsProtectionCoordinatorSnapshot& original)
{
    // The independent lane owns acceptance and opening. DNS and route
    // retirement stay with the cleanup executor. Observe DNS confirmation
    // after opening and leave the transport time for the response and ACK.
    const auto started = std::chrono::steady_clock::now();
    const auto wallNow = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::system_clock::now().time_since_epoch()).count();
    const auto remaining = std::chrono::milliseconds(request.context.deadlineUnixMilliseconds > wallNow
        ? request.context.deadlineUnixMilliseconds - wallNow : 0);
    const auto confirmationBudget = (std::min)(remaining, LocalAgentOwnerReleaseBudget);
    const auto responseDeadline = (std::min)(localAgentResponseDeadline, started + confirmationBudget);
    const auto reply = [&](const WindowsProtectionCoordinatorSnapshot& released, const bool cleanupNotified = false) {
        if (released.record.phase == ProtectionPhase::IdleOpen &&
            released.observation.state == WindowsProtectionObservedState::CleanOpen &&
            config_.connectionDnsCleanupComplete) {
            const auto waitingSince = std::chrono::steady_clock::now();
            const auto limit = responseDeadline - std::chrono::milliseconds(250);
            bool complete = config_.connectionDnsCleanupComplete();
            const bool waited = !complete;
            while (!complete && std::chrono::steady_clock::now() < limit) {
                std::this_thread::sleep_until((std::min)(limit,
                    std::chrono::steady_clock::now() + std::chrono::milliseconds(10)));
                complete = config_.connectionDnsCleanupComplete();
            }
            if (waited) diagnostics::record(diagnostics::Event::ConnectPhase, {
                {diagnostics::Field::Operation, 787U}, {diagnostics::Field::NativeSubstep, 4U},
                {diagnostics::Field::Success, complete},
                {diagnostics::Field::DurationMicroseconds,
                    diagnostics::spanMicroseconds(std::chrono::steady_clock::now() - waitingSince)},
            });
        }
        const auto settled = fastSnapshot_.load(std::memory_order_acquire);
        if (settled && settled->record.generation == released.record.generation &&
            settled->error == ProtectionError::None && settled->ownerStopCleanup == OwnerStopCleanup::None &&
            completedOwnerRelease(settled->record))
            return fastStatusResponse(actor, request, *settled);

        auto response = fastStatusResponse(actor, request, released, released.error);
        if (cleanupNotified && released.error == ProtectionError::DurableWriteRequired &&
            response.protection && response.protection->error == ProtectionError::CleanupRequired &&
            response.protection->lastOwnerStop == released.record.generation) {
            // DNS still needs positive readback. A worker that is queued or
            // running owes the existing durable release receipt. Only a
            // completed failed pass supplies evidence of an actual failure.
            const std::unique_lock lock(mutex_, std::try_to_lock);
            const bool failed = lock.owns_lock() && ownerReleaseRetryGeneration_ == released.record.generation &&
                ownerReleaseFailedPasses_ != 0U;
            if (!failed) response.protection->error = ProtectionError::DurableWriteRequired;
        }
        return response;
    };
    if (!actor.authenticated() || !actor.alive() || !actor.hasProtectionScope() ||
        (!zeroPrincipal(original.record.owner) && original.record.owner.principalDigest != actor.principalKey()) ||
        !request.protectionMutation || !validProtectionMutation(ProtectionOperation::Release, *request.protectionMutation))
        return fastStatusResponse(actor, request, original, ProtectionError::Unauthorized);
    if (!sameGeneration(captured, original.record.generation) ||
        !sameGeneration(request.protectionMutation->expected, original.record.generation))
        return fastStatusResponse(actor, request, original, ProtectionError::StaleGeneration);
    const auto admitted = native_.admitUserCommand(actor, request, original.record, captured);
    if (admitted != ProtectionError::None) return fastStatusResponse(actor, request, original, admitted);
    // This lease never covers disk/native work. Reserved ownership and Stop
    // publication share it, so opening needs no journal read or writer wait.
    std::unique_lock authorityLock(authorityMutex_);
    const auto authority = ownerAuthority_.load(std::memory_order_acquire);
    const auto& current = authority ? *authority : original;
    if ((!zeroPrincipal(current.record.owner) && current.record.owner.principalDigest != actor.principalKey()) ||
        current.record.generation.machineSessionId != original.record.generation.machineSessionId)
        return fastStatusResponse(actor, request, original, ProtectionError::MachineBusy);
    LocalAgentWireRequest rebound;
    rebound.command = LocalAgentCommand::ReleaseOwnedProtection;
    rebound.context = request.context;
    rebound.protectionMutation = request.protectionMutation;
    rebound.protectionMutation->expected = current.record.generation;
    authorityLock.unlock();
    const auto currentAdmission = native_.admitUserCommand(actor, rebound, current.record, current.record.generation);
    if (currentAdmission != ProtectionError::None) return fastStatusResponse(actor, request, original, currentAdmission);
    const auto clock = native_.trustedClock();
    authorityLock.lock();
    if (authority != ownerAuthority_.load(std::memory_order_acquire)) {
        authorityLock.unlock();
        return fastStatusResponse(actor, request, original, ProtectionError::StaleGeneration);
    }
    if (fastOwnerReleased_.load(std::memory_order_acquire)) {
        authorityLock.unlock();
        const auto pending = retryFastOwnerOpening();
        if (pending) {
            auto completed = *pending;
            if (!completed.observation.nativeOwnedGuard && !completed.observation.preexistingGuard &&
                !completed.observation.selectiveGuard && completed.observation.state == WindowsProtectionObservedState::CleanOpen)
                completed.record.phase = ProtectionPhase::IdleOpen;
            return reply(completed);
        }
        return fastStatusResponse(actor, request, original, ProtectionError::CleanupRequired);
    }
    auto command = ProtectionCommand{.kind = ProtectionCommandKind::Release,
        .actor = requestActor(actor), .expected = current.record.generation,
        .idempotency = idempotencyFor(rebound, ProtectionCommandKind::Release, actor),
        .releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease};
    auto owned = current.record;
    // A clean unowned machine accepts an authenticated open-only release too.
    // It acquires no connection/mode rights and persists the same owner receipt.
    if (zeroPrincipal(owned.owner)) owned.owner = command.actor.identity;
    auto decision = reduceProtection(owned, command, clock);
    if (decision.error != ProtectionError::None) return fastStatusResponse(actor, request, original, decision.error);
    if (decision.duplicateAccepted && !completedOwnerRelease(current.record)) {
        authorityLock.unlock();
        // In particular the legacy request digest has no generation field.
        // Replaying its old receipt may never sweep a later connection.
        return fastStatusResponse(actor, request, original, ProtectionError::StaleGeneration);
    }
    if (!decision.duplicateAccepted && !retainExplicitOwnerStopMarker(decision.record))
        return fastStatusResponse(actor, request, original, ProtectionError::Overflow);
    auto released = original;
    released.reconnectEpoch = {};
    ownerStopBindingActor_ = requestActor(actor);
    ownerStopNeedsJournalBinding_.store(zeroPrincipal(original.record.owner) &&
        original.storageError != WindowsProtectionStateStoreError::None &&
        original.error == ProtectionError::RecoveryRequired, std::memory_order_release);
    released.record = decision.record;
    released.error = ProtectionError::DurableWriteRequired;
    released.ownerStopCleanup = OwnerStopCleanup::Retrying;
    released.storageError = WindowsProtectionStateStoreError::Unavailable;
    released.stamp = current.stamp;
    // Keep only the fence until native opening finishes. Old effects may
    // abandon their work, but cannot adopt/rewrite a provisional stamp.
    fastOwnerRelease_.store({}, std::memory_order_release);
    normalTerminalReleaseDurable_.store(false, std::memory_order_release);
    fastOwnerReleased_.store(true, std::memory_order_release);
    auto earliest = original.record.generation;
    if (original.stamp && original.stamp->generationFloor < (std::numeric_limits<std::uint64_t>::max)())
        earliest.value = std::min(earliest.value, original.stamp->generationFloor + 1U);
    // Capture the newest floor already authenticated by this process. No disk
    // read is allowed on the fast lane, and the worker must never retarget this
    // scope by consulting a later journal after a fresh Start was accepted.
    auto bindingFloor = store_.lastAuthenticatedFloor();
    if (original.stamp && (!bindingFloor || original.stamp->generationFloor > *bindingFloor))
        bindingFloor = original.stamp->generationFloor;
    std::shared_ptr<WindowsProtectionUnknownPublicationDebt> unknownDebt;
    if (ownerStopNeedsJournalBinding_.load(std::memory_order_acquire) && !bindingFloor) {
        // Acquire before publishing the token or releasing authorityMutex_. A
        // healthy main binding can then finish while this task is queued, but
        // no Store sharing this IO may accept Start until the writer returns.
        try { unknownDebt = store_.acquireUnknownPublicationDebt(); } catch (...) {}
    }
    pendingOwnerStop_.store(std::make_shared<const PendingOwnerStop>(PendingOwnerStop{
        WindowsProtectionStopTombstone{.earliestConnection = earliest,
            .latestConnection = current.record.generation, .releasedRecord = released.record,
            .pendingJournalBinding = ownerStopNeedsJournalBinding_.load(std::memory_order_acquire),
            .pendingBindingFloor = ownerStopNeedsJournalBinding_.load(std::memory_order_acquire)
                ? bindingFloor : std::nullopt, .pendingBindingLeased = unknownDebt != nullptr},
        WindowsProtectionStateStoreError::Unavailable, std::move(unknownDebt)}), std::memory_order_release);
    const auto publicationDeadline = (std::min)(localAgentResponseDeadline, started + WindowsProtectionNegativePublicationWaitBudget);
    const auto epoch = claimIndependentRelease(0, 0U, publicationDeadline);
    authorityLock.unlock();
    if (config_.interruptConnectionDns) { try { config_.interruptConnectionDns(); } catch (...) {} }
    // The first immutable negative publication gets at most 350 ms, counted
    // inside this Stop's existing response deadline. Its owned task continues
    // after timeout; no post-opening write/retry can delay this reply.
    (void)waitForNegativePublication(publicationDeadline, epoch);
    // A confirmed independent leaf closes the crash cut, but serialized
    // journal/native cleanup still owns the existing DurableWriteRequired debt.
    const auto sweep = completeIndependentRelease(epoch);
    released.observation = sweep.opened ? WindowsProtectionObservation{.state = WindowsProtectionObservedState::CleanOpen,
                                          .foreignGuard = original.observation.foreignGuard}
                                      : original.observation;
    if (!sweep.opened) {
        released.error = ProtectionError::RecoveryRequired;
        // The immutable snapshot may precede an in-flight native arm. A
        // failed sweep cannot reuse that earlier CleanOpen as fresh proof.
        if (released.observation.state == WindowsProtectionObservedState::CleanOpen)
            released.observation.state = WindowsProtectionObservedState::Unknown;
    }
    {
        std::lock_guard publicationLock(authorityMutex_);
        std::lock_guard sweepLock(sweepStateMutex_);
        if (sweep.epoch == releaseEpoch_ && fastOwnerReleased_.load(std::memory_order_acquire)) {
            fastOwnerRelease_.store(std::make_shared<const WindowsProtectionCoordinatorSnapshot>(released), std::memory_order_release);
            fastSnapshot_.store(std::make_shared<const WindowsProtectionCoordinatorSnapshot>(released), std::memory_order_release);
        }
    }
    if (config_.retainedReconnectChanged) { try { config_.retainedReconnectChanged(false); } catch (...) {} }
    bool cleanupNotified = false;
    if (config_.ownerReleaseCleanupRequested) {
        try { config_.ownerReleaseCleanupRequested(); cleanupNotified = true; } catch (...) {}
    }
    // Cleanup and exact publication retries run independently after opening.
    // The reply never takes their lease or waits for their next retry pass.
    auto publicReleased = released;
    if (sweep.opened) publicReleased.record.phase = ProtectionPhase::IdleOpen;
    return reply(publicReleased, cleanupNotified);
}

void WindowsProtectionCoordinator::publishPermit(const Effect& effect, const bool allowed) noexcept
{
    permitGeneration_.store(effect.expected.value, std::memory_order_release);
    permitReason_.store(static_cast<std::uint8_t>(effect.reason), std::memory_order_release);
    permitAllowed_.store(allowed, std::memory_order_release);
}

void WindowsProtectionCoordinator::clearPermit() noexcept
{
    permitAllowed_.store(false, std::memory_order_release);
    permitReason_.store(0U, std::memory_order_release);
    permitGeneration_.store(0U, std::memory_order_release);
}

void WindowsProtectionCoordinator::retireNormalDeadlineLocked() noexcept
{
    auto lease = normalConnectDeadlineTicks_.load(std::memory_order_acquire);
    while (lease > 0 && !normalConnectDeadlineTicks_.compare_exchange_weak(lease, 0, std::memory_order_acq_rel)) {}
    // Negative values belong to the emergency path. Only explicit, fully
    // proven owner cleanup may retire that native interruption fence.
}

bool WindowsProtectionCoordinator::publishNormalDeadlineLocked(
    const std::chrono::steady_clock::time_point deadline) noexcept
{
    auto lease = normalConnectDeadlineTicks_.load(std::memory_order_acquire);
    if (lease == 0) {
        const auto ticks = deadline.time_since_epoch().count();
        (void)normalConnectDeadlineTicks_.compare_exchange_strong(lease, ticks, std::memory_order_acq_rel);
    }
    if (lease < 0 || nativeInterruptionPending_.load(std::memory_order_acquire)) return false;
    // Generation changes only with immutable snapshot publication. Moving it
    // before a potentially slow durable write would hide the old live lease.
    return true;
}

void WindowsProtectionCoordinator::publishFastSnapshotLocked()
{
    if (fastOwnerReleased_.load(std::memory_order_acquire)) {
        (void)adoptFastOwnerReleaseLocked();
        return;
    }
    std::lock_guard modeLock(modeControlMutex_);
    // A recipient can finish its durable owner write before this publication.
    // An old caller admitted in that interval must not donate a suppression
    // latch to the new owner's next native arm/configuration stage.
    if (pendingNoBlocking_.load(std::memory_order_acquire) && !zeroPrincipal(record_.owner) &&
        record_.owner.principalDigest != pendingNoBlockingPrincipal_) {
        pendingNoBlocking_.store(false, std::memory_order_release);
        pendingNoBlockingPrincipal_ = {};
        pendingNoBlockingRequest_ = {}; pendingNoBlockingGeneration_ = {};
        suppressBlocking_.store(record_.mode == ProtectionMode::NoBlocking, std::memory_order_release);
    }
    auto published = snapshotLocked(lastError_, lastStorageError_);
    if (record_.mode == ProtectionMode::Normal && terminalNormalInterrupt_.load(std::memory_order_acquire) &&
        normalEmergencyOpened_.load(std::memory_order_acquire)) {
        published.record.phase = ProtectionPhase::IdleOpen;
        published.record.pendingStage.reset(); published.record.pendingTransition.reset();
        published.record.recoveryDeadlineElapsedMs.reset();
        for (auto& receipt : published.record.idempotencyReceipts)
            if (receipt.deadlineElapsedMs == RetainedReconnectDeadline) receipt.deadlineElapsedMs = ReleasedReconnectDeadline;
        published.record.lastError = ProtectionError::CleanupRequired;
        published.observation = {.state = WindowsProtectionObservedState::CleanOpen};
        const auto pending = pendingNormalTerminalCertificate_.load(std::memory_order_acquire);
        published.error = pending ? ProtectionError::DurableWriteRequired : ProtectionError::None;
        if (pending) published.storageError = pending->error;
    }
    std::unique_lock authorityLock(authorityMutex_);
    if (fastOwnerReleased_.load(std::memory_order_acquire)) {
        (void)adoptFastOwnerReleaseLocked();
        return;
    }
    fastSnapshot_.store(std::make_shared<const WindowsProtectionCoordinatorSnapshot>(published), std::memory_order_release);
    // Generation advancement in a reconnect does not grant another 45 seconds
    // of continuous blocking. The lease follows the same unready episode.
    if (normalConnectDeadlineTicks_.load(std::memory_order_acquire) != 0)
        normalConnectDeadlineGeneration_.store(record_.generation.value, std::memory_order_release);
    authorityLock.unlock();
    if (config_.retainedReconnectChanged) {
        try { config_.retainedReconnectChanged(authorityReadPending_.load(std::memory_order_acquire) ||
            (record_.mode != ProtectionMode::NoBlocking && retainsReconnectProtection(record_))); }
        catch (...) {} // Status publication cannot revoke owned protection.
    }
}

ProtectionError WindowsProtectionCoordinator::configureNativeProtectionMode(const ProtectionMode mode)
{
    std::lock_guard modeLock(modeControlMutex_);
    if (fastOwnerReleased_.load(std::memory_order_acquire)) return native_.configureProtectionMode(ProtectionMode::NoBlocking);
    if (authorityReadPending_.load(std::memory_order_acquire) && !ownerReleaseCleanupPending_)
        return ProtectionError::RecoveryRequired;
    if (mode == ProtectionMode::NoBlocking || record_.legacyUnmanagedSession)
        suppressBlocking_.store(true, std::memory_order_release);
    // Normal retains dynamic native lifetime during replacement too. A dead
    // service cannot leave a persistent block beyond the bounded window.
    return native_.configureProtectionMode(suppressBlocking_.load(std::memory_order_acquire) ? ProtectionMode::NoBlocking : mode);
}

void WindowsProtectionCoordinator::retirePendingNoBlockingRequest(const IdempotencyKey& request)
{
    const std::lock_guard modeLock(modeControlMutex_);
    if (pendingNoBlocking_.load(std::memory_order_acquire) &&
        pendingNoBlockingRequest_ == noBlockingRequestIdentity(request)) {
        pendingNoBlocking_.store(false, std::memory_order_release);
        pendingNoBlockingPrincipal_ = {}; pendingNoBlockingRequest_ = {}; pendingNoBlockingGeneration_ = {};
    }
}

LocalAgentWireResponse WindowsProtectionCoordinator::fastStatusResponse(const AuthenticatedDiagnosticActor& actor,
    const LocalAgentWireRequest& request, const WindowsProtectionCoordinatorSnapshot& snapshot, const ProtectionError overrideError)
{
    ProtectionSnapshot result;
    if (overrideError == ProtectionError::Unauthorized ||
        (overrideError == ProtectionError::MachineBusy && request.command != LocalAgentCommand::ProtectionStatus)) {
        result.error = overrideError;
        return {.requestId = request.context.requestId, .protection = result};
    }
    const bool sameOwner = zeroPrincipal(snapshot.record.owner) || snapshot.record.owner.principalDigest == actor.principalKey();
    LocalAgentWireRequest statusRequest;
    statusRequest.command = LocalAgentCommand::ProtectionStatus;
    statusRequest.context = request.context;
    statusRequest.context.idempotencyKey.clear();
    const bool enrollmentRead = request.command == LocalAgentCommand::ProtectionStatus;
    const auto admitted = actor.authenticated() && actor.alive() && actor.hasProtectionScope() && (sameOwner || enrollmentRead)
        ? native_.admitUserCommand(actor, statusRequest, snapshot.record, snapshot.record.generation) : ProtectionError::Unauthorized;
    if (admitted != ProtectionError::None) {
        result.error = admitted;
        return {.requestId = request.context.requestId, .protection = result};
    }
    if (!sameOwner || overrideError == ProtectionError::MachineBusy)
        return {.requestId = request.context.requestId,
            .protection = minimalOwnerStopSnapshot(snapshot.record, ProtectionError::MachineBusy)};
    result.available = snapshot.initialized && !isZeroSessionId(snapshot.record.generation.machineSessionId) && snapshot.record.generation.value != 0U;
    result.mode = snapshot.record.mode; result.phase = snapshot.record.phase; result.generation = snapshot.record.generation;
    result.lastOwnerStop = lastExplicitOwnerStopGeneration(snapshot.record);
    result.capabilities = snapshot.record.capabilities; result.capabilities.strictPause = false;
    if (snapshot.record.resumeSelection && snapshot.record.resumeSelection->lanRequested)
        result.capabilities.normalPause = false;
    result.observed = toPublicObservation(snapshot.observation);
    if ((snapshot.record.mode == ProtectionMode::NoBlocking || completedOwnerRelease(snapshot.record) ||
            snapshot.record.phase == ProtectionPhase::IdleOpen) &&
        snapshot.observation.state == WindowsProtectionObservedState::CleanOpen &&
        !snapshot.observation.nativeOwnedGuard && !snapshot.observation.preexistingGuard && !snapshot.observation.selectiveGuard &&
        (!snapshot.observation.foreignGuard || (snapshot.record.mode == ProtectionMode::Normal &&
            snapshot.record.phase == ProtectionPhase::IdleOpen)))
        result.observed = ProtectionObservation::Open;
    if ((snapshot.record.mode == ProtectionMode::NoBlocking || completedOwnerRelease(snapshot.record) ||
            snapshot.record.phase == ProtectionPhase::IdleOpen) &&
        snapshot.observation.state == WindowsProtectionObservedState::OpenUnverified && !snapshot.observation.foreignGuard &&
        !snapshot.observation.nativeOwnedGuard && !snapshot.observation.preexistingGuard && !snapshot.observation.selectiveGuard)
        result.observed = ProtectionObservation::Unknown;
    result.error = overrideError != ProtectionError::None ? overrideError : snapshot.error;
    result.profileExpired = result.error == ProtectionError::ProfileExpired ||
        (result.error == ProtectionError::ClockUntrusted && signedValidityRenewalPending(snapshot.record));
    if (request.command == LocalAgentCommand::ProtectionStatus && overrideError == ProtectionError::None)
        projectOwnerStopCleanup(result, snapshot);
    if (request.command == LocalAgentCommand::ProtectionStatus && fastOwnerReleased_.load(std::memory_order_acquire) &&
        windowsProtectionOwnerStopRequested(snapshot.record) && result.error == ProtectionError::None)
        result.error = ProtectionError::CleanupRequired;
    if ((result.phase == ProtectionPhase::IdleOpen || windowsProtectionOwnerStopRequested(snapshot.record)) &&
        config_.connectionDnsCleanupComplete &&
        !config_.connectionDnsCleanupComplete()) {
        const bool awaitingCleanupPass = request.command == LocalAgentCommand::ProtectionStatus &&
            config_.ownerReleaseCleanupRequested && result.ownerStopCleanup == OwnerStopCleanup::Retrying &&
            result.error == ProtectionError::DurableWriteRequired &&
            snapshot.observation.state == WindowsProtectionObservedState::CleanOpen;
        result.phase = ProtectionPhase::RecoveryProtected;
        if (!awaitingCleanupPass) result.error = ProtectionError::CleanupRequired;
    }
    projectOnlineProtection(result, snapshot.observation);
    // The snapshot is bounded and immutable. No clock/profile/native session
    // reads are needed while the main connection operation owns its mutex.
    return {.requestId = request.context.requestId, .protection = result};
}

} // namespace devour::agent






