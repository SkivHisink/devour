#pragma once
#ifdef _WIN32
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <span>
#include <string_view>
#include <vector>

namespace devour::agent {
struct WindowsProtectionStateLoadResult;
struct WindowsUserspaceAdapterCleanupResult;
enum class WindowsRuntimeRecoveryObject : std::uint8_t {
    Complete, NetworkPrimary, NetworkAwgReserve, NetworkHysteria, NetworkHysteriaReserve,
    NetworkXray, NetworkXrayReserve, NetworkOpenVpn, NetworkOpenVpnLan,
    AwgPrimary, AwgReserve, HysteriaPrimaryAdapter, HysteriaReserveAdapter,
    XrayPrimaryAdapter, XrayReserveAdapter, AwgPrimaryAdapter, AwgReserveAdapter,
    BootstrapProtectionRelease, Inspection,
};
enum class WindowsRuntimeRecoveryOperation : std::uint8_t {
    Complete, JournalSnapshot, PrivateRootInitialization, PhaseLockRead, PhaseRecordRead, PhaseFloorRead,
    PhaseDecode, AdapterAbsence, BootstrapReleaseAdmission, Inspection,
};
enum class WindowsRuntimeRecoveryObservationState : std::uint8_t { Clear, NeedsRecovery, Refused };
struct WindowsRuntimeRecoveryObservation {
    WindowsRuntimeRecoveryObject object{WindowsRuntimeRecoveryObject::Complete};
    WindowsRuntimeRecoveryOperation operation{WindowsRuntimeRecoveryOperation::Complete};
    WindowsRuntimeRecoveryObservationState state{WindowsRuntimeRecoveryObservationState::Clear};
    std::uint32_t storeError{0U};
    std::uint32_t failureStage{0U};
    std::uint32_t win32Error{0U};
    bool wouldInitialize{false};
};
inline constexpr std::size_t MaximumWindowsRuntimeRecoveryObservations = 25U;
struct WindowsRuntimeRecoveryInspection {
    bool predictedSuccess{false};
    bool needsRecovery{false};
    WindowsRuntimeRecoveryObservation detail{};
    std::vector<WindowsRuntimeRecoveryObservation> observations;
};
// Pure bounded projection: no caller-supplied paths, state bodies or credentials
// are accepted for diagnostic output. Nonempty journals never predict success.
[[nodiscard]] WindowsRuntimeRecoveryInspection evaluateWindowsRuntimeRecoveryInspection(
    std::span<const WindowsRuntimeRecoveryObservation>) noexcept;
[[nodiscard]] WindowsRuntimeRecoveryObservation windowsRuntimeUserspaceAdapterRecoveryObservation(
    WindowsRuntimeRecoveryObject, const WindowsUserspaceAdapterCleanupResult&) noexcept;
// Isolation is not absence: only fully revalidated fixed phantom Wintun
// binding debt may coexist with otherwise clean journals and open protection.
[[nodiscard]] bool hasOnlyWindowsOwnedAdapterRetirementDebtReadOnly(
    const WindowsRuntimeRecoveryInspection&) noexcept;
[[nodiscard]] bool canRestartWindowsBaselineWithOwnedAdapterDebtReadOnly(
    const WindowsRuntimeRecoveryInspection&, const WindowsProtectionStateLoadResult&) noexcept;
// A restart may not turn an empty/default installation into a protected
// recovery. Explicit Strict requires a same-generation completed cleanup
// receipt in IdleOpen. This is classification, not service-start authority.
[[nodiscard]] bool canRestartWindowsBaselineReadOnly(
    const WindowsRuntimeRecoveryInspection&, const WindowsProtectionStateLoadResult&) noexcept;
// For the elevated fresh-install retire command only, after namespace/pins,
// absent service/registry and old-owner provenance have been verified. This
// admits recognized cleanup debt to privileged recovery, never to Connect.
[[nodiscard]] bool canRecoverWindowsUninstalledRuntimeDebtReadOnly(
    const WindowsRuntimeRecoveryInspection&) noexcept;
// No directory/lock creation, ACL updates, registry writes, service starts or
// network operations. It grants no cleanup or policy-release authority.
[[nodiscard]] WindowsRuntimeRecoveryInspection inspectWindowsRuntimeRecoveryReadOnly(
    const std::filesystem::path& identityDirectory, bool legacyLockSemantics = false) noexcept;
[[nodiscard]] std::string_view windowsRuntimeRecoveryObjectName(WindowsRuntimeRecoveryObject) noexcept;
[[nodiscard]] std::string_view windowsRuntimeRecoveryOperationName(WindowsRuntimeRecoveryOperation) noexcept;
} // namespace devour::agent
#endif
