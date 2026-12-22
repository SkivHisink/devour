#pragma once
#ifdef _WIN32
#include "agent/ProtectionJournalCodec.h"
#include "agent/ProtectionState.h"
#include "agent/windows/WindowsProtectionCoordinator.h"
#include "agent/windows/WindowsProtectionLifecycleGate.h"
#include "agent/windows/WindowsProtectionStateStore.h"
#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"
#include <atomic>
#include <chrono>
#include <functional>
#include <utility>

namespace devour::agent {
// Cache the complete startup cleanup proof, including the final native
// observation. The session's recoveryCompleted() flag precedes that proof.
template <typename Recover>
[[nodiscard]] bool recoverWindowsBootstrapSession(Recover&& recover,
    std::atomic<bool>& completed) noexcept
{
    if (completed.load(std::memory_order_acquire)) return true;
    try {
        if (!std::forward<Recover>(recover)().succeeded()) return false;
        completed.store(true, std::memory_order_release);
        return true;
    } catch (...) { return false; }
}

// Journal/floor and the independent Stop leaf form one authority. In particular
// an unreadable leaf (or its floor check) is not authenticated absence of Stop.
// Callers must retain native state until all reads authenticate together.
struct WindowsBootstrapProtectionAuthority {
    WindowsProtectionStateLoadResult state;
    WindowsProtectionStopLoadResult ownerStop;

    [[nodiscard]] bool authenticated() const noexcept
    {
        return (state.loaded() || state.error == WindowsProtectionStateStoreError::NotFound) &&
            (ownerStop.error == WindowsProtectionStateStoreError::None ||
                ownerStop.error == WindowsProtectionStateStoreError::NotFound);
    }

    [[nodiscard]] bool ownerStopRequested() const noexcept
    {
        return authenticated() && state.loaded() && ownerStop.tombstone &&
            ownerStop.tombstone->matches(*state.record);
    }
};

[[nodiscard]] inline WindowsProtectionStopLoadResult importWindowsOfflineOwnerStop(
    WindowsProtectionStateStore& store, const protection::JournalRecord& active,
    const std::function<std::optional<protection::Generation>(const protection::JournalRecord&)>& offlineStop = {})
{
    if (windowsProtectionOwnerStopRequested(active) ||
        (offlineStop ? offlineStop(active) : store.offlineOwnerStop(active)) != active.generation)
        return {.error = WindowsProtectionStateStoreError::NotFound};

    // The mailbox authenticates only the negative request for this exact
    // journal owner and generation. Commit through the ordinary Stop leaf
    // before native bootstrap can decide to retain or rearm protection.
    protection::ProtectionCommand command{.kind = protection::ProtectionCommandKind::Release,
        .actor = {.identity = active.owner, .authenticated = true}, .expected = active.generation,
        .releaseReason = protection::ProtectionReleaseReason::ExplicitOwnerRelease};
    command.idempotency.requestDigest = protection::digestJournalRecord(active);
    command.idempotency.keyDigest = protection::digestProtectionCommand(command);
    command.actor.processOwnerKey = command.idempotency.keyDigest;
    auto decision = protection::reduceProtection(active, command, active.clockAnchor);
    if (decision.error != protection::ProtectionError::None || decision.duplicateAccepted ||
        !protection::retainExplicitOwnerStopMarker(decision.record))
        return {.error = WindowsProtectionStateStoreError::RecoveryRequired};
    const WindowsProtectionStopTombstone tombstone{.earliestConnection = active.generation,
        .latestConnection = active.generation, .releasedRecord = std::move(decision.record)};
    const auto error = store.writeOwnerStop(tombstone);
    if (error != WindowsProtectionStateStoreError::None) return {.error = error};
    auto imported = store.loadOwnerStop();
    if (!imported.tombstone || !imported.tombstone->matches(active)) {
        // A matched inbox request may only disappear after its durable leaf
        // has been authenticated against the journal.
        if (imported.error == WindowsProtectionStateStoreError::None ||
            imported.error == WindowsProtectionStateStoreError::NotFound)
            return {.error = WindowsProtectionStateStoreError::RecoveryRequired};
    }
    return imported;
}

[[nodiscard]] inline WindowsBootstrapProtectionAuthority readWindowsBootstrapProtectionAuthority(
    WindowsProtectionStateStore& store, const bool readOnly = false,
    const std::function<std::optional<protection::Generation>(const protection::JournalRecord&)>& offlineStop = {})
{
    auto state = readOnly ? store.loadReadOnly() : store.load();
    auto ownerStop = store.loadOwnerStop();
    WindowsBootstrapProtectionAuthority authority{.state = std::move(state), .ownerStop = std::move(ownerStop)};
    if (readOnly || !authority.authenticated() || !authority.state.loaded()) return authority;
    if (authority.ownerStopRequested() &&
        protection::lastExplicitOwnerStopGeneration(authority.ownerStop.tombstone->releasedRecord) ==
            authority.ownerStop.tombstone->releasedRecord.generation) return authority;
    auto imported = importWindowsOfflineOwnerStop(store, *authority.state.record, offlineStop);
    if (imported.error != WindowsProtectionStateStoreError::NotFound) authority.ownerStop = std::move(imported);
    return authority;
}

[[nodiscard]] inline bool windowsBootstrapProtectionHasNoConnectionRequest(
    const protection::JournalRecord& record) noexcept
{
    return windowsProtectionMaintenanceReleaseRequested(record) || windowsProtectionMaintenanceReleaseCompleted(record) ||
        (!record.legacyUnmanagedSession && !protection::retainsReconnectProtection(record) &&
        (record.phase == protection::ProtectionPhase::IdleOpen ||
            (record.pendingTransition && record.pendingTransition->command == protection::ProtectionCommandKind::SetMode &&
                record.pendingTransition->targetPhase == protection::ProtectionPhase::IdleOpen)));
}

[[nodiscard]] inline std::optional<std::chrono::steady_clock::time_point> windowsBootstrapNormalRecoveryDeadline(
    const protection::JournalRecord& record, const std::chrono::steady_clock::time_point firstReadStartedAt) noexcept
{
    if (protection::effectiveProtectionMode(record) != protection::ProtectionMode::Normal ||
        windowsBootstrapProtectionHasNoConnectionRequest(record) || protection::retainsReconnectProtection(record) ||
        record.recoveryDeadlineElapsedMs ||
        (record.phase != protection::ProtectionPhase::OnlineProtected &&
            record.phase != protection::ProtectionPhase::ConnectingProtected)) return std::nullopt;
    return firstReadStartedAt + std::chrono::milliseconds(protection::NormalUnreadyWindowMilliseconds);
}

struct WindowsBootstrapProtectionRestorePlan {
    bool stopConnection{false};
    bool openGlobal{true};
    bool persistent{false};
    bool globalProtectionRequested{false};
    protection::ProtectionMode mode{protection::ProtectionMode::NoBlocking};
};

[[nodiscard]] inline WindowsBootstrapProtectionRestorePlan makeWindowsBootstrapProtectionRestorePlan(
    const protection::JournalRecord* authenticatedRecord, const bool authenticatedJournalMissing,
    const bool authenticatedOwnerStop, const bool ownedBlocksPositivelyAbsent,
    const bool retainedReconnect) noexcept
{
    WindowsBootstrapProtectionRestorePlan plan;
    if (authenticatedRecord) plan.mode = protection::effectiveProtectionMode(*authenticatedRecord);
    plan.stopConnection = authenticatedOwnerStop ||
        (authenticatedRecord && windowsBootstrapProtectionHasNoConnectionRequest(*authenticatedRecord)) ||
        (authenticatedJournalMissing && ownedBlocksPositivelyAbsent);
    plan.persistent = !plan.stopConnection && plan.mode == protection::ProtectionMode::Strict;
    const bool normalPause = authenticatedRecord && plan.mode == protection::ProtectionMode::Normal &&
        (authenticatedRecord->phase == protection::ProtectionPhase::PausedOpen ||
            (authenticatedRecord->pendingTransition &&
                authenticatedRecord->pendingTransition->command == protection::ProtectionCommandKind::Pause &&
                authenticatedRecord->pendingTransition->targetPhase == protection::ProtectionPhase::PausedOpen));
    plan.globalProtectionRequested = authenticatedRecord && !plan.stopConnection &&
        (plan.mode == protection::ProtectionMode::Strict ||
            (plan.mode == protection::ProtectionMode::Normal && retainedReconnect)) && !normalPause;
    // An unreadable journal supplies no mode/release authority. In particular
    // its default NoBlocking value cannot open a persisted Strict guard.
    plan.openGlobal = plan.stopConnection || ((authenticatedRecord || authenticatedJournalMissing) &&
        plan.mode != protection::ProtectionMode::Strict && !retainedReconnect);
    return plan;
}

// ownerStop must already be authenticated against the loaded journal. The
// ordering is shared by production bootstrap and deterministic lifecycle tests.
// A missing/refused selector record grants no authority to release old Q.
template <typename Guard>
void beginWindowsBootstrapProtectionRestore(Guard& guard, const bool ownerStop) noexcept
{
    guard.deferSelectivePolicyRestoration();
    if (ownerStop) guard.stopConnectionProtection();
}

template <typename Guard, typename Restore>
[[nodiscard]] bool restoreWindowsBootstrapSelectivePolicy(Guard& guard, Restore&& restore) noexcept
{
    try {
        if (!std::forward<Restore>(restore)()) return false;
        guard.completeSelectivePolicyRestoration();
        return true;
    } catch (...) { return false; }
}

template <typename Guard, typename Restore>
[[nodiscard]] bool restoreWindowsBootstrapSelectivePolicy(Guard& guard,
    const bool authenticatedGlobalRequested, Restore&& restore) noexcept
{
    guard.setBootstrapGlobalProtectionRequested(authenticatedGlobalRequested);
    return restoreWindowsBootstrapSelectivePolicy(guard, std::forward<Restore>(restore));
}

template <typename Guard, typename Restore>
[[nodiscard]] bool restoreWindowsBootstrapSelectivePolicy(Guard& guard,
    const bool authenticatedGlobalRequested, const bool authenticatedPersistent,
    Restore&& restore) noexcept
{
    if (!guard.setBootstrapGlobalProtectionRequested(authenticatedGlobalRequested, authenticatedPersistent)) return false;
    return restoreWindowsBootstrapSelectivePolicy(guard, std::forward<Restore>(restore));
}

template <typename Guard, typename Restore>
[[nodiscard]] bool restoreWindowsBootstrapSelectivePolicy(Guard& guard,
    const WindowsBootstrapProtectionAuthority& authority,
    const bool authenticatedGlobalRequested, const bool authenticatedPersistent,
    Restore&& restore) noexcept
{
    return authority.authenticated() && restoreWindowsBootstrapSelectivePolicy(guard,
        authenticatedGlobalRequested, authenticatedPersistent, std::forward<Restore>(restore));
}

template <typename Guard, typename Restore>
[[nodiscard]] bool restoreWindowsBootstrapSelectivePolicy(Guard& guard,
    const WindowsBootstrapProtectionAuthority& authority, const WindowsBootstrapProtectionRestorePlan& plan,
    Restore&& restore) noexcept
{
    return authority.authenticated() && guard.setBootstrapGlobalProtectionRequested(
        plan.globalProtectionRequested, plan.persistent, plan.mode == protection::ProtectionMode::NoBlocking) &&
        restoreWindowsBootstrapSelectivePolicy(guard, std::forward<Restore>(restore));
}

// The first bootstrap read is only an observation, never a permanent process
// veto. Clearing its denial requires another authenticated ownership+scope
// check; normal coordinator caller admission remains mandatory afterwards.
template <typename Reauthenticate>
[[nodiscard]] protection::ProtectionError revalidateWindowsBootstrapConnectionAdmission(
    std::atomic<bool>& authorizationBlocked, const bool cleanupPending,
    Reauthenticate&& reauthenticate) noexcept
{
    try {
        if (authorizationBlocked.load(std::memory_order_acquire)) {
            if (!std::forward<Reauthenticate>(reauthenticate)())
                return protection::ProtectionError::RecoveryRequired;
            authorizationBlocked.store(false, std::memory_order_release);
        }
        return cleanupPending ? protection::ProtectionError::CleanupRequired : protection::ProtectionError::None;
    } catch (...) { return protection::ProtectionError::RecoveryRequired; }
}

// RuntimeFailure operation 37 native substeps.
enum class WindowsProtectionRecoveryReleaseFailure : std::uint8_t {
    None = 0U,
    UnknownObservation = 1U,
    PermitUnavailable = 2U,
    NativeReleaseFailed = 3U,
};

// Startup proves session cleanup without changing live WFP policy. If owned
// blocks remain, the coordinator decides their lifetime from current authority.
template <typename Observe>
[[nodiscard]] WindowsProtectionRecoveryReleaseFailure completeWindowsBootstrapProtectionCleanup(
    Observe&& observe) noexcept
{
    using Failure = WindowsProtectionRecoveryReleaseFailure;
    try {
        const auto observed = std::forward<Observe>(observe)();
        if (observed == WindowsWfpOwnedBlockObservation::Absent || observed == WindowsWfpOwnedBlockObservation::Present)
            return Failure::None;
    } catch (...) {}
    return Failure::UnknownObservation;
}

template <typename Release>
[[nodiscard]] WindowsProtectionRecoveryReleaseFailure completeWindowsProtectionRecoveryRelease(
    const bool permitted, Release&& release) noexcept
{
    using Failure = WindowsProtectionRecoveryReleaseFailure;
    if (!permitted) return Failure::PermitUnavailable;
    try { if (std::forward<Release>(release)()) return Failure::None; } catch (...) {}
    return Failure::NativeReleaseFailed;
}
} // namespace devour::agent
#endif
