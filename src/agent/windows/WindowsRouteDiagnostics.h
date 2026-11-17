#pragma once

#include <atomic>
#include <cstdint>

namespace devour::agent {

// Fixed public reasons only. Epoch is the native instance handle when one is
// available, otherwise a process-local network-leg generation. Zero means an
// unbound low-level caller; it must never be mistaken for current ownership.
enum class WindowsRouteReason : std::uint64_t {
    Unbound = 0U, PolicyRollback = 1U, PolicyRelease = 2U,
    SuspendActive = 3U, ResumeReconcile = 4U, PromoteProbe = 5U,
    UserspaceRetirement = 6U, InverseRefresh = 7U,
    AdapterDestroy = 8U, ActivationFailure = 9U,
    SessionFailure = 10U, EnvironmentChange = 11U,
    NativeObservation = 12U, StandbyPrimaryObservation = 13U,
    StartupRecovery = 14U,
};

struct WindowsRouteDiagnosticContext {
    WindowsRouteReason reason{WindowsRouteReason::Unbound};
    std::uint64_t generation{0U};
    std::uint64_t roleGeneration{0U};
};
inline thread_local WindowsRouteDiagnosticContext windowsRouteDiagnosticContext;
inline std::atomic<std::uint64_t> windowsRouteDiagnosticGeneration{0U};

[[nodiscard]] inline std::uint64_t nextWindowsRouteDiagnosticGeneration() noexcept
{ return windowsRouteDiagnosticGeneration.fetch_add(1U, std::memory_order_relaxed) + 1U; }

// Synchronous route work keeps the exact caller reason and generation through
// policy/native boundaries. Nested cleanup restores its caller on every exit.
class WindowsRouteDiagnosticScope final {
public:
    WindowsRouteDiagnosticScope(WindowsRouteReason reason, std::uint64_t generation = 0U,
        std::uint64_t roleGeneration = 0U, bool inheritGeneration = false) noexcept
        : previous_(windowsRouteDiagnosticContext)
    {
        const bool terminalOrigin = previous_.reason == WindowsRouteReason::SessionFailure ||
            previous_.reason == WindowsRouteReason::AdapterDestroy ||
            previous_.reason == WindowsRouteReason::EnvironmentChange ||
            previous_.reason == WindowsRouteReason::ActivationFailure ||
            previous_.reason == WindowsRouteReason::StartupRecovery;
        windowsRouteDiagnosticContext = {
            terminalOrigin && reason != WindowsRouteReason::NativeObservation ? previous_.reason : reason,
            inheritGeneration && previous_.generation != 0U ? previous_.generation
                : generation != 0U ? generation : previous_.generation,
            roleGeneration != 0U ? roleGeneration : previous_.roleGeneration};
    }
    ~WindowsRouteDiagnosticScope() { windowsRouteDiagnosticContext = previous_; }
    WindowsRouteDiagnosticScope(const WindowsRouteDiagnosticScope&) = delete;
    WindowsRouteDiagnosticScope& operator=(const WindowsRouteDiagnosticScope&) = delete;
private:
    WindowsRouteDiagnosticContext previous_;
};

} // namespace devour::agent
