#pragma once

#include "agent/windows/WindowsProtectionStateStore.h"

namespace devour::agent {
enum class WindowsProtectionLifecycleOperation : std::uint8_t { RawPolicyRemoval = 1, Rollback = 2, Uninstall = 3, Update = 4, MachineMaintenance = 5, AdministrativeRecovery = 6 };
enum class WindowsProtectionLifecycleAdmission : std::uint8_t { Allowed = 0, ExplicitReleaseRequired = 1, RecoveryRequired = 2 };
bool windowsProtectionScopeSelectionRequired(WindowsProtectionLifecycleOperation, bool scopedUsers) noexcept;
// Only after native code proves absent registry/services and either clean
// native state or fully recognized debt that privileged cleanup completes
// before retirement. Grants no owner/connection authority or write itself.
[[nodiscard]] bool canRetireWindowsUninstalledProtectionOwnerReadOnly(const protection::JournalRecord&) noexcept;
// A durable, exact typed maintenance cleanup cancels the old request before
// native teardown. It authorizes release only, never a reconstructed Start.
[[nodiscard]] bool windowsProtectionMaintenanceReleaseRequested(const protection::JournalRecord&) noexcept;
[[nodiscard]] bool windowsProtectionMaintenanceReleaseCompleted(const protection::JournalRecord&) noexcept;
// Retire stale retained markers in authenticated pending/completed releases
// produced by older builds, without inventing a new owner or generation.
[[nodiscard]] std::optional<protection::JournalRecord> normalizeWindowsProtectionMaintenanceRelease(
    const protection::JournalRecord&) noexcept;
// Full-admin and stopped-service barriers belong to the native caller. This
// gate never treats damaged protected state as an absent legacy installation.
[[nodiscard]] WindowsProtectionLifecycleAdmission admitWindowsProtectionLifecycle(
    WindowsProtectionLifecycleOperation, const WindowsProtectionStateLoadResult&) noexcept;
// The shared publication helper also serves internal terminal/startup cleanup.
// Only an external administrator revokes earlier explicit Start authority;
// internal opening before crash restoration must preserve that authority.
enum class WindowsProtectionMaintenanceOrigin : std::uint8_t { InternalCleanup = 0, ExternalAdministrative = 1 };
[[nodiscard]] std::optional<protection::JournalRecord> prepareWindowsProtectionUninstallIntent(
    const protection::JournalRecord&, protection::ProtectionReleaseReason reason = protection::ProtectionReleaseReason::Uninstall,
    WindowsProtectionMaintenanceOrigin origin = WindowsProtectionMaintenanceOrigin::InternalCleanup) noexcept;
[[nodiscard]] std::optional<protection::JournalRecord> completeWindowsProtectionUninstallIntent(
    const protection::JournalRecord&, bool cleanupAndPolicyAbsenceVerified,
    bool retireUninstalledOwner = false,
    WindowsProtectionMaintenanceOrigin origin = WindowsProtectionMaintenanceOrigin::InternalCleanup) noexcept;
struct WindowsProtectionAdministrativeProof {
    bool fullAdministrator{false}, servicesStopped{false};
    bool exactlyOwnedPolicyRecognized{false}, machineDebtRecognized{false};
};
// Explicit administrative cleanup only; never promote corrupt owner authority.
[[nodiscard]] WindowsProtectionStateLoadResult recoverWindowsProtectionLifecycle(
    WindowsProtectionLifecycleOperation, WindowsProtectionStateStore&,
    const WindowsProtectionAdministrativeProof&);
} // namespace devour::agent
