#include "agent/windows/WindowsBootstrapFailureCleanup.h"
#include "agent/windows/WindowsAgentServiceLifetime.h"

#include <iostream>
#include <stdexcept>
#include <string_view>
#include <vector>
#include <optional>

using namespace devour::agent;

namespace {
void expect(bool value, const char* message)
{
    if (!value) throw std::runtime_error(message);
}

class Api final : public IWindowsBootstrapFailureCleanupApi {
public:
    std::vector<int> calls;
    bool throwStop{false};
    bool throwRemove{false};
    std::uint32_t stopResult{0U};
    std::uint32_t stopOwnedHelpers() override
    {
        calls.push_back(1);
        if (throwStop) throw std::runtime_error("helper stop refused");
        return stopResult;
    }
    std::uint32_t removeOwnedPolicy() override
    {
        calls.push_back(2);
        if (throwRemove) throw std::runtime_error("owned policy removal refused");
        return 0U;
    }
};

class InverseNative final : public IWindowsWfpNativeApi {
public:
    std::optional<bool> inverse{true};
    bool selectedBlocked{true}, ordinaryBlocked{true}, narrowAllowed{true};
    bool globalAbsenceReadable{true};
    unsigned fullRemovals{0U}, blockRemovals{0U}, globalRemovals{0U};
    unsigned inverseReads{0U}, inverseReadFailureAt{0U};
    bool reconcileAtomically(const WindowsWfpGuardDesiredState&, bool) noexcept override { return false; }
    bool observeExactly(const WindowsWfpGuardDesiredState&) noexcept override { return false; }
    bool disableGlobally() noexcept override { return false; }
    bool removeOwnedPolicy() noexcept override
    { ++fullRemovals; selectedBlocked = ordinaryBlocked = false; inverse = false; return true; }
    bool removeOwnedBlocks() noexcept override
    { ++blockRemovals; selectedBlocked = ordinaryBlocked = false; return true; }
    bool removeOwnedGlobalBlocks() noexcept override
    { ++globalRemovals; if (!narrowAllowed) return false; ordinaryBlocked = false; return true; }
    bool observeOwnedBlocksAbsent() noexcept override { return !ordinaryBlocked && !selectedBlocked; }
    bool observeOwnedGlobalBlocksAbsent() noexcept override { return globalAbsenceReadable && !ordinaryBlocked; }
    std::optional<bool> inversePolicyPresent() noexcept override
    { return ++inverseReads == inverseReadFailureAt ? std::nullopt : inverse; }
};

class InverseApi final : public IWindowsBootstrapFailureCleanupApi {
public:
    InverseNative native;
    std::uint32_t stopOwnedHelpers() override { native.ordinaryBlocked = true; return 0U; }
    std::uint32_t removeOwnedPolicy() override { return removeWindowsBootstrapFailurePolicy(native); }
};
}

int main()
try {
    const auto startup = WindowsAgentStartupBudget::Clock::time_point{};
    const WindowsAgentStartupBudget startupBudget(startup);
    expect(!startupBudget.expired(startup + std::chrono::seconds(89)) &&
        startupBudget.expired(startup + std::chrono::seconds(90)),
        "SCM startup checkpoints can extend the startup deadline indefinitely");
    const auto callbackThread = std::this_thread::get_id();
    bool workerCompleted = false;
    bool unwindCompleted = false;
    try {
        runWindowsAgentServiceWorker([&] {
            expect(std::this_thread::get_id() != callbackThread,
                "runtime/PnP recovery ran inside the SCM callback thread");
            WindowsAgentServiceCompletion completion([&] { unwindCompleted = true; });
            workerCompleted = true;
            throw std::runtime_error("worker startup refused");
        });
        expect(false, "worker exception was lost");
    } catch (const std::runtime_error& error) {
        expect(std::string_view(error.what()) == "worker startup refused", "worker error changed");
    }
    expect(workerCompleted && unwindCompleted,
        "SCM callback returned before failed worker cleanup completed");
    Api api;
    { WindowsBootstrapFailureCleanupGuard guard(api); }
    expect(api.calls == std::vector<int>{2, 1, 2}, "failed bootstrap must remove owned policy before and after waiting for helpers");
    api.calls.clear();
    { WindowsBootstrapFailureCleanupGuard guard(api); guard.acceptProtectedShutdown(); }
    expect(api.calls.empty(), "successful intentional Strict stop must retain its protection lifecycle");
    for (const bool throwStop : {false, true}) {
        Api retainedApi;
        retainedApi.throwStop = throwStop;
        retainedApi.stopResult = 5U;
        {
            WindowsBootstrapFailureCleanupGuard guard(retainedApi);
            guard.retainOwnedProtection(true);
            const auto retained = guard.cleanup();
            expect(retained.attempted && retained.ownedPolicyRemovalWin32 == 0U &&
                retained.helperStopWin32 == (throwStop ? 574U : 5U),
                "retained reconnect failure skipped helper cleanup or erased owned protection");
        }
        expect(retainedApi.calls == std::vector<int>{1}, "retained reconnect ran an early or final owned-policy sweep");
    }
    {
        Api retainedApi;
        try {
            WindowsBootstrapFailureCleanupGuard guard(retainedApi);
            guard.retainOwnedProtection(true);
            throw std::runtime_error("later startup scope failed");
        } catch (const std::runtime_error&) {}
        expect(retainedApi.calls == std::vector<int>{1}, "startup exception discarded retained reconnect protection");
        retainedApi.calls.clear();
        {
            WindowsBootstrapFailureCleanupGuard guard(retainedApi);
            guard.retainOwnedProtection(true);
            guard.retainOwnedProtection(false); // completed explicit owner Stop
        }
        expect(retainedApi.calls == std::vector<int>{2, 1, 2}, "owner release failed to restore ordinary bootstrap cleanup");
    }
    api.stopResult = 5U;
    {
        WindowsBootstrapFailureCleanupGuard guard(api);
        const auto result = guard.cleanup();
        expect(result.attempted && result.helperStopWin32 == 5U && result.ownedPolicyRemovalWin32 == 0U,
            "helper failure suppressed independent owned policy cleanup");
        (void)guard.cleanup();
    }
    expect(api.calls == std::vector<int>{2, 1, 2}, "cleanup must run once without restart or broader recovery");
    api.calls.clear(); api.throwStop = true;
    {
        WindowsBootstrapFailureCleanupGuard guard(api);
        const auto result = guard.cleanup();
        expect(result.helperStopWin32 == 574U && result.ownedPolicyRemovalWin32 == 0U,
            "helper exception suppressed narrow owned policy removal");
    }
    expect(api.calls == std::vector<int>{2, 1, 2}, "exception changed cleanup order");
    api.calls.clear(); api.throwRemove = true;
    {
        WindowsBootstrapFailureCleanupGuard guard(api);
        expect(guard.cleanup().ownedPolicyRemovalWin32 == 574U,
            "policy removal exception escaped failure guard");
    }
    expect(api.calls == std::vector<int>{2, 1, 2}, "policy removal exception skipped owned helper cleanup");

    InverseApi inverse;
    { WindowsBootstrapFailureCleanupGuard guard(inverse); }
    expect(inverse.native.selectedBlocked && !inverse.native.ordinaryBlocked &&
        inverse.native.fullRemovals == 0U && inverse.native.blockRemovals == 0U &&
        inverse.native.globalRemovals == 2U,
        "service failure/exit removed durable inverse protection or failed ordinary cleanup around helper stop");
    InverseNative unknown; unknown.inverse.reset();
    expect(removeWindowsBootstrapFailurePolicy(unknown) == 31U && unknown.selectedBlocked &&
        unknown.fullRemovals == 0U && unknown.blockRemovals == 0U && unknown.globalRemovals == 0U,
        "unavailable inverse inventory authorized full bootstrap erasure");
    InverseNative refused; refused.narrowAllowed = false;
    expect(removeWindowsBootstrapFailurePolicy(refused) == 31U && refused.selectedBlocked &&
        refused.fullRemovals == 0U && refused.blockRemovals == 0U,
        "narrow inverse cleanup failure fell back to full erasure");
    InverseNative unreadableProof; unreadableProof.globalAbsenceReadable = false;
    expect(removeWindowsBootstrapFailurePolicy(unreadableProof) == 31U && unreadableProof.selectedBlocked &&
        unreadableProof.fullRemovals == 0U && unreadableProof.blockRemovals == 0U,
        "global-only observation refusal fell back to selected erasure");
    for (const auto failedRead : {1U, 2U}) {
        InverseNative readError; readError.inverseReadFailureAt = failedRead;
        expect(removeWindowsBootstrapFailurePolicy(readError) == 31U && readError.selectedBlocked &&
            readError.fullRemovals == 0U && readError.blockRemovals == 0U,
            "inverse inventory read error authorized selected erasure during bootstrap cleanup");
    }
    InverseNative ordinary; ordinary.inverse = false; ordinary.selectedBlocked = false;
    expect(removeWindowsBootstrapFailurePolicy(ordinary) == 0U && ordinary.fullRemovals == 1U &&
        ordinary.blockRemovals == 0U && ordinary.globalRemovals == 0U,
        "positively noninverse bootstrap changed its existing full cleanup");
    // Contract witness: production's ordinary BLOCK remover is a full scope
    // release. Keeping Q in this fake would hide an unsafe production call.
    InverseNative contract;
    expect(!contract.observeOwnedBlocksAbsent() && !contract.observeOwnedGlobalBlocksAbsent(),
        "native fake claimed initial global or full BLOCK absence");
    expect(contract.removeOwnedGlobalBlocks() && contract.selectedBlocked &&
        contract.observeOwnedGlobalBlocksAbsent() && !contract.observeOwnedBlocksAbsent(),
        "global-only fake proof accidentally certified selected BLOCK absence");
    expect(contract.removeOwnedBlocks() && !contract.selectedBlocked && contract.observeOwnedBlocksAbsent(),
        "native fake full BLOCK release diverges from production selector removal");
    // NoBlocking, Normal and Strict crash failures all use the same cleanup
    // authority. A mode preference cannot turn a startup failure into Stop.
    for (const auto mode : {"NoBlocking", "Normal", "Strict"}) {
        (void)mode;
        InverseApi crashed;
        { WindowsBootstrapFailureCleanupGuard guard(crashed); }
        expect(crashed.native.selectedBlocked && !crashed.native.ordinaryBlocked &&
            crashed.native.globalRemovals == 2U && crashed.native.blockRemovals == 0U &&
            crashed.native.fullRemovals == 0U,
            "bootstrap failure after crash released requested selected traffic");
    }

    // Real service exit order: scope unwind, ordered native cleanup, emergency
    // owned-policy cleanup, then SCM STOPPED. No return/catch may publish early.
    std::vector<int> lifetime;
    {
        WindowsAgentServiceCompletion completion([&] { lifetime.push_back(8); });
        WindowsAgentServiceCompletion nativeOwners([&] { lifetime.push_back(7); });
        WindowsAgentOrderedShutdown shutdown(
            [&] { lifetime.push_back(1); return true; },
            [&] { lifetime.push_back(2); throw std::runtime_error("timer failure"); return true; },
            [&] { lifetime.push_back(3); return true; },
            [&] { lifetime.push_back(4); return false; },
            [&] { lifetime.push_back(5); return true; },
            [&] { lifetime.push_back(6); return true; });
        expect(!shutdown.cleanup(), "failed worker/optional LAN cleanup became success");
        expect(!shutdown.cleanup(), "shutdown did not retain the first result");
    }
    expect(lifetime == std::vector<int>{1, 2, 3, 4, 5, 6, 7, 8},
        "service exception skipped cleanup or session ran before protection authorization");
    lifetime.clear();
    try {
        WindowsAgentServiceCompletion completion([&] { lifetime.push_back(8); });
        WindowsAgentOrderedShutdown shutdown(
            [&] { lifetime.push_back(1); return true; }, {}, {}, {},
            [&] { lifetime.push_back(5); return true; },
            [&] { lifetime.push_back(6); return true; });
        throw std::runtime_error("worker iteration failed");
    } catch (const std::runtime_error&) {}
    expect(lifetime == std::vector<int>{1, 5, 6, 8},
        "worker exception published STOPPED before ordered shutdown");

    // Windows refuses service control during its own shutdown. The next boot
    // finishes the tunnel stop; anything else left behind is never excused.
    expect(windowsAgentTeardownWaitsForNextBoot(WindowsAgentTeardown::TunnelStop, true),
        "system shutdown was reported as a failed Devour service");
    expect(!windowsAgentTeardownWaitsForNextBoot(WindowsAgentTeardown::Other, true) &&
        !windowsAgentTeardownWaitsForNextBoot(WindowsAgentTeardown::TunnelStop, false) &&
        !windowsAgentTeardownWaitsForNextBoot(WindowsAgentTeardown::Other, false),
        "an ordinary stop or a surviving block hid its cleanup failure");

    unsigned unavailable = 0U;
    const auto quarantined = loadWindowsIndependentEngine<std::optional<int>>(
        []() -> std::optional<int> { throw std::runtime_error("engine quarantined"); },
        [&] { ++unavailable; });
    const auto healthy = loadWindowsIndependentEngine<std::optional<int>>(
        [] { return std::optional<int>{42}; }, [&] { ++unavailable; });
    expect(!quarantined && healthy == 42 && unavailable == 1U,
        "one quarantined engine prevented an independent healthy engine");
    (void)loadWindowsIndependentEngine<std::optional<int>>(
        [] { return std::optional<int>{}; }, [] { throw std::runtime_error("logging failed"); });
    std::cout << "PASS failed bootstrap always attempts independent owned WFP cleanup\n";
    return 0;
} catch (const std::exception& error) {
    std::cerr << error.what() << '\n';
    return 1;
}
