#pragma once

#ifdef _WIN32

#include "agent/windows/WindowsWireGuardNetworkPolicy.h"
#include "agent/windows/WindowsWireGuardNtAdapter.h"
#include "agent/windows/WindowsWireGuardSessionJournal.h"
#include "agent/windows/WindowsWireGuardStandbyJournal.h"

#include <filesystem>
#include <array>
#include <functional>

namespace devour::agent {

// Recovery of an untrusted legacy namespace imports no journal/authority.
// The callback must enumerate live state and prove exact product ownership.
[[nodiscard]] bool removeWindowsLegacyNamespaceOwnedGuard(
    bool elevatedAdministrator, bool servicesStopped,
    const std::function<bool()>& removeExactlyOwnedLivePolicy) noexcept;

enum class WindowsStandbyRollbackCleanupError {
    None,
    InvalidEnvironment,
    ServiceBarrierFailed,
    WireGuardUnavailable,
    StandbyJournalFailure,
    AdapterRecoveryFailure,
    NetworkJournalFailure,
    ChildBackendRecoveryFailure,
    LegacySessionJournalFailure,
    WfpCleanupFailure,
};

struct WindowsStandbyRollbackCleanupResult {
    WindowsStandbyRollbackCleanupError error{
        WindowsStandbyRollbackCleanupError::None};
    WindowsWireGuardAdapterError adapterError{
        WindowsWireGuardAdapterError::None};
    WindowsWireGuardStandbyJournalError standbyJournalError{
        WindowsWireGuardStandbyJournalError::None};
    WindowsWireGuardSessionJournalError sessionJournalError{
        WindowsWireGuardSessionJournalError::None};
    WindowsWireGuardNetworkJournalError networkJournalError{
        WindowsWireGuardNetworkJournalError::None};
    bool standbyJournalPresent{false};
    bool networkCleanupRequired{false};
    bool legacySessionJournalPresent{false};
    bool adapterRecovered{false};
    bool legacySessionAcknowledged{false};
    bool legacySessionNormalized{false};
    bool allNetworkJournalsEmptyConfirmed{false};
    bool childBackendsRecovered{false};
    bool wfpOwnedPolicyRemoved{false};
    bool standbyJournalFinalized{false};

    [[nodiscard]] bool succeeded() const noexcept
    {
        return error == WindowsStandbyRollbackCleanupError::None;
    }
};

struct WindowsStandbyRollbackCleanupDependencies {
    bool requireWireGuardRecovery{false};
    std::function<bool()> environmentReady;
    std::function<bool()> wireGuardAvailable;
    std::function<WindowsWireGuardAdapterResult()> recoverWireGuard;
    std::function<WindowsWireGuardStandbyJournalLoad()> loadStandbyJournal;
    std::function<WindowsWireGuardStandbyJournalError()>
        finalizeStandbyJournal;
    std::function<WindowsWireGuardNetworkJournalLoad()> loadNetworkJournal;
    std::function<WindowsWireGuardSessionJournalLoad()> loadSessionJournal;
    std::function<WindowsWireGuardSessionJournalError(const std::string&)>
        markSessionRecovered;
    std::function<WindowsWireGuardSessionJournalError(const std::string&)>
        markSessionAcknowledged;
    std::function<WindowsWireGuardSessionJournalError(const std::string&)>
        normalizeSessionForRollback;
    // Exact Xray, OpenVPN, OpenVPN LAN recovery; never a delete-journal shortcut.
    std::array<std::function<bool()>,3> recoverChildBackends;
    // Required fresh proof for every backend root immediately before removing
    // the shared WFP policy. Stopped services do not prove network cleanup.
    std::function<bool()> confirmAllNetworkJournalsEmpty;
    std::function<bool()> removeOwnedWfpPolicy;
    // Version-2 standby roles can belong to independent engines. A non-WG
    // role must be recovered through its exact registered protocol before
    // cleanup may release the shared guard or finalize the role journal.
    std::function<VpnAdapterResult(std::string_view)> recoverProtocol;
};

[[nodiscard]] bool confirmEmptyWindowsRollbackNetworkJournals(
    const std::filesystem::path& identityDirectory) noexcept;

[[nodiscard]] WindowsStandbyRollbackCleanupResult
prepareWindowsStandbyRollbackState(
    const WindowsStandbyRollbackCleanupDependencies& dependencies) noexcept;

} // namespace devour::agent

#endif
