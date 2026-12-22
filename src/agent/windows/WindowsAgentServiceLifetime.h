#pragma once

#include <functional>
#include <exception>
#include <thread>
#include <utility>
#include <chrono>

namespace devour::agent {

class WindowsAgentStartupBudget final {
public:
    using Clock = std::chrono::steady_clock;
    explicit WindowsAgentStartupBudget(const Clock::time_point started) noexcept
        : deadline_(started + std::chrono::seconds(90)) {}
    [[nodiscard]] bool expired(const Clock::time_point now) const noexcept { return now >= deadline_; }
private:
    Clock::time_point deadline_;
};

// SCM callbacks must not run Configuration Manager install-event queries.
// Keep every runtime owner (including shutdown destructors) on this worker;
// join before the callback returns so SCM cannot outlive service cleanup.
template <typename Work>
void runWindowsAgentServiceWorker(Work&& work)
{
    std::exception_ptr failure;
    std::thread worker([&] {
        try { std::forward<Work>(work)(); }
        catch (...) { failure = std::current_exception(); }
    });
    worker.join();
    if (failure) std::rethrow_exception(failure);
}

// The same sequence serves normal stop and exception unwinding. Each owner
// gets its cleanup even when an earlier owner refuses or throws. Protection
// authorizes release before session recovery attempts the native release.
class WindowsAgentOrderedShutdown final {
public:
    using Step = std::function<bool()>;
    WindowsAgentOrderedShutdown(Step stopDiagnostics, Step stopProtectionTimer,
        Step stopLanWorker, Step stopLan, Step stopProtection, Step recoverSession)
        : steps_{std::move(stopDiagnostics), std::move(stopProtectionTimer),
              std::move(stopLanWorker), std::move(stopLan),
              std::move(stopProtection), std::move(recoverSession)} {}
    WindowsAgentOrderedShutdown(const WindowsAgentOrderedShutdown&) = delete;
    WindowsAgentOrderedShutdown& operator=(const WindowsAgentOrderedShutdown&) = delete;
    ~WindowsAgentOrderedShutdown() noexcept { (void)cleanup(); }

    [[nodiscard]] bool cleanup() noexcept
    {
        if (completed_) return succeeded_;
        completed_ = true;
        for (auto& step : steps_) {
            try { if (step && !step()) succeeded_ = false; }
            catch (...) { succeeded_ = false; }
        }
        return succeeded_;
    }
private:
    Step steps_[6];
    bool completed_{false};
    bool succeeded_{true};
};

// Once a system shutdown begins, Windows refuses every service-control request
// (ERROR_SHUTDOWN_IN_PROGRESS), so tunnels and their helpers cannot be stopped.
// Their protected journals carry that work into the next boot, and Windows is
// ending the processes anyway: this is not a failed service. Everything else
// (an unreadable journal, our own image, a firewall block that stayed) outlives
// the boot and is always a failure.
enum class WindowsAgentTeardown { TunnelStop, Other };
[[nodiscard]] constexpr bool windowsAgentTeardownWaitsForNextBoot(
    const WindowsAgentTeardown unfinished, const bool systemShutdown) noexcept
{ return systemShutdown && unfinished == WindowsAgentTeardown::TunnelStop; }

// Declared outside the service's runtime scope. Sessions/native runtime owners
// and their workers are destroyed before STOPPED is published. A coordinator's
// immutable negative writer may retain only its own store/IO and completion
// state after the finite drain; it cannot access these service runtime owners.
template <typename Complete>
class WindowsAgentServiceCompletion final {
public:
    explicit WindowsAgentServiceCompletion(Complete complete)
        : complete_(std::move(complete)) {}
    WindowsAgentServiceCompletion(const WindowsAgentServiceCompletion&) = delete;
    WindowsAgentServiceCompletion& operator=(const WindowsAgentServiceCompletion&) = delete;
    ~WindowsAgentServiceCompletion() noexcept
    { try { complete_(); } catch (...) {} }
private:
    Complete complete_;
};

// Configuration, hashing and construction of a supplemental engine form one
// isolation boundary. Failure means this engine is unavailable, never success
// with relaxed identity checks and never loss of another engine.
template <typename Value, typename Load, typename Unavailable>
[[nodiscard]] Value loadWindowsIndependentEngine(Load&& load, Unavailable&& unavailable) noexcept
{
    try {
        auto value = std::forward<Load>(load)();
        if (value) return value;
    } catch (...) {}
    try { std::forward<Unavailable>(unavailable)(); } catch (...) {}
    return {};
}

} // namespace devour::agent
