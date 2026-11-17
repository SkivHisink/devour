#pragma once

#ifdef _WIN32

#include "agent/windows/WindowsAmneziaWireGuardRuntime.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"

#include <chrono>
#include <cstdint>
#include <atomic>

namespace devour::agent {

struct WindowsBootstrapFailureCleanupResult {
    std::uint32_t helperStopWin32{0U};
    std::uint32_t ownedPolicyRemovalWin32{0U};
    bool attempted{false};
};

class IWindowsBootstrapFailureCleanupApi {
public:
    virtual std::uint32_t stopOwnedHelpers() = 0;
    virtual std::uint32_t removeOwnedPolicy() = 0;
    virtual ~IWindowsBootstrapFailureCleanupApi() = default;
};

// Bootstrap failure and ordinary service exit are not explicit inverse Off.
// Read uncertainty must never become authority to erase selected-address
// protection. The elevated stopped-service maintenance path is separate.
[[nodiscard]] inline std::uint32_t removeWindowsBootstrapFailurePolicy(
    IWindowsWfpNativeApi& native) noexcept
{
    const auto inverse = native.inversePolicyPresent();
    if (!inverse) return 31U; // ERROR_GEN_FAILURE: keep uncertain protection
    if (!*inverse) return removeWindowsWfpOwnedPolicy(native) ? 0U : 31U;
    if (!native.removeOwnedGlobalBlocks() || !native.observeOwnedGlobalBlocksAbsent()) return 31U;
    const auto retained = native.inversePolicyPresent();
    return retained && *retained ? 0U : 31U;
}

class WindowsSystemBootstrapFailureCleanupApi final
    : public IWindowsBootstrapFailureCleanupApi {
public:
    std::uint32_t stopOwnedHelpers() override
    {
        const auto image = currentProcessImagePath();
        const auto digest = currentProcessImageSha256();
        if (!image || !digest) return 13U; // ERROR_INVALID_DATA
        WindowsSystemAmneziaWireGuardRuntimeApi api(*image, *digest);
        const auto deadline = std::chrono::steady_clock::now() +
            std::chrono::seconds(5);
        bool stopped = true;
        for (const auto name : {WindowsAmneziaWireGuardServiceName,
                               WindowsAmneziaWireGuardReserveServiceName}) {
            const auto now = std::chrono::steady_clock::now();
            const auto remaining = now < deadline
                ? std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now)
                : std::chrono::milliseconds(0);
            // The existing native stop validates the complete SCM contract and
            // the live SYSTEM helper's image before controlling that service.
            // A colliding name or foreign process is refused, never stopped.
            if (!api.stopService(name, remaining)) stopped = false;
        }
        return stopped ? 0U : 31U; // ERROR_GEN_FAILURE (bounded refusal)
    }

    std::uint32_t removeOwnedPolicy() override
    {
        WindowsSystemWfpNativeApi native;
        return removeWindowsBootstrapFailurePolicy(native);
    }
};

// Declare before all runtime/protection owners so their destructors run first.
// Explicit cleanup must run before SERVICE_STOPPED is published. A successful
// intentional Strict stop may accept its protected lifecycle; all failures keep
// this guard armed. Cleanup never invokes journal recovery or starts a helper.
class WindowsBootstrapFailureCleanupGuard final {
public:
    explicit WindowsBootstrapFailureCleanupGuard(
        IWindowsBootstrapFailureCleanupApi& api) noexcept : api_(api) {}
    WindowsBootstrapFailureCleanupGuard(const WindowsBootstrapFailureCleanupGuard&) = delete;
    WindowsBootstrapFailureCleanupGuard& operator=(const WindowsBootstrapFailureCleanupGuard&) = delete;
    ~WindowsBootstrapFailureCleanupGuard() noexcept { (void)cleanup(); }

    void acceptProtectedShutdown() noexcept { armed_ = false; }
    // A retained reconnect is an owner-authorized block even when bootstrap
    // or runtime cleanup fails. Helpers still receive bounded teardown.
    void retainOwnedProtection(const bool retain) noexcept { retainOwnedProtection_.store(retain, std::memory_order_release); }
    [[nodiscard]] bool retainingOwnedProtection() const noexcept { return retainOwnedProtection_.load(std::memory_order_acquire); }

    const WindowsBootstrapFailureCleanupResult& cleanup() noexcept
    {
        if (!armed_) return result_;
        armed_ = false;
        result_.attempted = true;
        // Restore the owner's Internet before waiting for a helper. A helper
        // stop can be slow or refused; it must not prolong a persistent block.
        // Independent of the helper result: recovery failure must not prevent
        // removal of exactly recognised ordinary Devour WFP blockers. Inverse
        // selections survive; foreign objects are excluded by native ownership.
        try { if (!retainingOwnedProtection()) result_.ownedPolicyRemovalWin32 = api_.removeOwnedPolicy(); }
        catch (...) { result_.ownedPolicyRemovalWin32 = 574U; }
        try { result_.helperStopWin32 = api_.stopOwnedHelpers(); }
        catch (...) { result_.helperStopWin32 = 574U; } // ERROR_UNHANDLED_EXCEPTION
        // A helper already inside a native operation could have republished
        // owned objects during its stop. The final sweep runs after it stopped.
        try { if (!retainingOwnedProtection()) result_.ownedPolicyRemovalWin32 = api_.removeOwnedPolicy(); }
        catch (...) { result_.ownedPolicyRemovalWin32 = 574U; }
        return result_;
    }

    const WindowsBootstrapFailureCleanupResult& result() const noexcept
    { return result_; }

private:
    IWindowsBootstrapFailureCleanupApi& api_;
    WindowsBootstrapFailureCleanupResult result_;
    bool armed_{true};
    std::atomic<bool> retainOwnedProtection_{false};
};

} // namespace devour::agent

#endif
