#pragma once

#include <cstdint>

namespace devour::agent {

// Numeric IDs are diagnostic wire values: never renumber or reuse them.
// 1000-1999: endpoint permit; 2000-2999: global guard;
// 3000-3999: payload policy/native network; 4000-4999: start orchestration.
// 5000-5999: protected journals/file IO; 6000-6999: coexistence dependencies.
// 7000-7099: held helper process/native image hashing.
enum class WindowsManagedAwgDiagnosticStep : std::uint32_t {
    None = 0,
    GlobalGuard = 4000,
    GlobalGuardJournal = 4001,
    EndpointArm = 4010,
    EndpointDigest = 4011,
    EndpointObserve = 4012,
    EndpointJournal = 4013,
    EndpointRegister = 4020,
    PayloadPrepare = 4030,
    PayloadCommit = 4031,
    PayloadStandbyPrepare = 4032,
    PayloadHelperAlive = 4033,
    PayloadEndpointObserve = 4034,
    PayloadPlan = 4035,
    PayloadNetworkProof = 4036,
    PayloadPolicyObserve = 4037,
    TunnelInstall = 4038,
    TunnelObserve = 4039,
    FinalEndpointObserve = 4040,
    TunnelJournal = 4041,
    JournalReplace = 4050,
    JournalReadback = 4051,
    AdapterPresenceUnknown = 4060,
    AdapterStillPresent = 4061,
};

struct WindowsManagedAwgDiagnosticDetail {
    WindowsManagedAwgDiagnosticStep step{WindowsManagedAwgDiagnosticStep::None};
    // Zero means a policy/proof failure with no failing native API. A returned
    // DWORD (or an immediately captured GetLastError) is preserved verbatim.
    std::uint32_t status{0};
};

namespace managedAwgDiagnostic {
inline thread_local bool active{false};
inline thread_local WindowsManagedAwgDiagnosticDetail detail{};
}

inline WindowsManagedAwgDiagnosticDetail windowsManagedAwgDiagnosticDetail() noexcept
{
    return managedAwgDiagnostic::detail;
}

inline void windowsManagedAwgDiagnosticReset() noexcept
{
    managedAwgDiagnostic::detail = {};
}

inline bool windowsManagedAwgDiagnosticFailure(const WindowsManagedAwgDiagnosticStep step,
    const std::uint32_t status = 0) noexcept
{
    if (managedAwgDiagnostic::active &&
        managedAwgDiagnostic::detail.step == WindowsManagedAwgDiagnosticStep::None) {
        managedAwgDiagnostic::detail = {step, status};
    }
    return false;
}

// Optional probes and rejected candidates may fail during an otherwise
// successful operation. Retain their diagnostic only if that operation fails.
class WindowsManagedAwgDiagnosticCheckpoint final {
public:
    WindowsManagedAwgDiagnosticCheckpoint() noexcept : previous_(managedAwgDiagnostic::detail) {}
    ~WindowsManagedAwgDiagnosticCheckpoint()
    {
        if (!retained_) managedAwgDiagnostic::detail = previous_;
    }
    void retain() noexcept { retained_ = true; }
    WindowsManagedAwgDiagnosticCheckpoint(const WindowsManagedAwgDiagnosticCheckpoint&) = delete;
    WindowsManagedAwgDiagnosticCheckpoint& operator=(const WindowsManagedAwgDiagnosticCheckpoint&) = delete;
private:
    WindowsManagedAwgDiagnosticDetail previous_;
    bool retained_{false};
};

// Scope diagnostics to one managed start on this thread. Nested scopes restore
// their caller, so unrelated WG/health/recovery work cannot supply stale errors.
class WindowsManagedAwgDiagnosticScope final {
public:
    WindowsManagedAwgDiagnosticScope() noexcept
        : previousActive_(managedAwgDiagnostic::active), previousDetail_(managedAwgDiagnostic::detail)
    {
        managedAwgDiagnostic::active = true;
        windowsManagedAwgDiagnosticReset();
    }
    ~WindowsManagedAwgDiagnosticScope()
    {
        managedAwgDiagnostic::active = previousActive_;
        managedAwgDiagnostic::detail = previousDetail_;
    }
    WindowsManagedAwgDiagnosticScope(const WindowsManagedAwgDiagnosticScope&) = delete;
    WindowsManagedAwgDiagnosticScope& operator=(const WindowsManagedAwgDiagnosticScope&) = delete;
private:
    bool previousActive_;
    WindowsManagedAwgDiagnosticDetail previousDetail_;
};

} // namespace devour::agent
