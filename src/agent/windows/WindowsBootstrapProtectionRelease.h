#pragma once
#ifdef _WIN32
#include "agent/ProtectionState.h"
#include "agent/windows/WindowsProtectionLifecycleGate.h"
#include "agent/windows/WindowsProtectionStateStore.h"
#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"
#include <atomic>
#include <chrono>
#include <utility>

namespace devour::agent {
// The initial session recovery runs before coordinator publication. A later
// selector/journal retry must not repeat that successful destructive recovery:
// its final global-release callback now requires the coordinator's permit,
// which a still-requested saved connection deliberately does not grant. Cache
// only the complete succeeded() outcome, never recoveryCompleted() (that lower
// level flag is set before the final release callback). This latch belongs to
// this startup session only; owner Stop and ordinary recovery never use it.
template <typename Session>
[[nodiscard]] bool recoverWindowsBootstrapSession(Session& session,
    std::atomic<bool>& completed) noexcept
{
    if (completed.load(std::memory_order_acquire)) return true;
    try {
        if (!session.recover().succeeded()) return false;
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

[[nodiscard]] inline WindowsBootstrapProtectionAuthority readWindowsBootstrapProtectionAuthority(
    WindowsProtectionStateStore& store, const bool readOnly = false)
{
    auto state = readOnly ? store.loadReadOnly() : store.load();
    auto ownerStop = store.loadOwnerStop();
    return {.state = std::move(state), .ownerStop = std::move(ownerStop)};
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

// Startup constructs the session before the coordinator. Without a published
// coordinator there can be no release permit. Positively observed owned policy
// may remain held until the coordinator decides its Normal/Strict lifecycle;
// recovery success here means native cleanup completed, not that WFP was opened.
// Unknown policy still refuses; failed startup independently removes only ours.
// Once published, the coordinator's permit remains mandatory for every release.
template <typename Observe, typename Release>
[[nodiscard]] bool completeWindowsProtectionRecoveryRelease(
    const bool coordinatorAvailable, const bool permitted,
    Observe&& observe, Release&& release) noexcept
{
    try {
        if (coordinatorAvailable) return permitted && std::forward<Release>(release)();
        const auto observed = std::forward<Observe>(observe)();
        return observed == WindowsWfpProtectionObservation::Absent ||
            observed == WindowsWfpProtectionObservation::OwnedOpen ||
            observed == WindowsWfpProtectionObservation::Protected;
    } catch (...) { return false; }
}
} // namespace devour::agent
#endif
