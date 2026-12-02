#pragma once

#include "app/ResponsiveTunnelAgent.h"

#include <QCoreApplication>
#include <QObject>
#include <QTimer>

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <algorithm>
#include <chrono>
#include <cstdlib>
#include <functional>
#include <thread>
#include <utility>

namespace devour::app {

class WindowsDesktopQuit final : public QObject {
public:
    WindowsDesktopQuit(std::function<void()> stop, std::function<bool()> stopping)
        : stop_(std::move(stop)), stopping_(std::move(stopping)) {}

    [[nodiscard]] bool pending() const noexcept { return pending_; }

    void request()
    {
        if (std::exchange(pending_, true)) {
            if (!std::exchange(repeated_, true) && stopDispatched_) armDeadline(RepeatBudget);
            finishIfStopped();
            return;
        }
        started_ = Clock::now();
        // The controller syncs the revoked intent and dispatches owner Stop on
        // its independent protection lane before this callback returns.
        stop_();
        stopDispatched_ = true;
        armDeadline(repeated_ ? RepeatBudget : QuitBudget);
        finishIfStopped();
    }

    void finishIfStopped()
    {
        if (!stopDispatched_ || stopping_()) return;
        if (agentCallInFlight()) {
            (void)diagnostics::flushForCrash();
            abandonProcess();
        }
        QCoreApplication::quit();
    }

private:
    using Clock = std::chrono::steady_clock;
    static constexpr std::chrono::milliseconds QuitBudget{1850};
    // Let the independent status and Release exchange start even on a quick
    // second click. Never extend the deadline on a later Quit.
    static constexpr std::chrono::milliseconds RepeatBudget{1200};
    static constexpr std::chrono::milliseconds DiagnosticFlushLead{250};
    static constexpr std::chrono::milliseconds DiagnosticFlushBudget{200};

    [[noreturn]] static void abandonProcess() noexcept
    {
        // A responsive worker can own references to the suspended GUI stack.
        // End the entire process before unwinding either side or running DLL
        // detach callbacks while those workers still hold resources.
        ::TerminateProcess(::GetCurrentProcess(), EXIT_SUCCESS);
        std::_Exit(EXIT_SUCCESS);
    }

    void armDeadline(const std::chrono::milliseconds budget)
    {
        const auto expires = started_ + budget;
        if (expires <= Clock::now()) abandonProcess();
        try {
            // The watchdog has no GUI references. It also bounds final
            // teardown if it enters a join after Qt stops delivering timers.
            std::thread([expires] {
                std::this_thread::sleep_until(expires - DiagnosticFlushLead);
                if (Clock::now() + DiagnosticFlushBudget <= expires)
                    (void)diagnostics::flushForCrash();
                std::this_thread::sleep_until(expires);
                abandonProcess();
            }).detach();
        } catch (...) {
            // Keep the bound in the nested RPC event loop if a watchdog
            // thread cannot be created.
            const auto remaining = std::chrono::ceil<std::chrono::milliseconds>(expires - Clock::now());
            QTimer::singleShot((std::max)(std::chrono::milliseconds::zero(), remaining),
                Qt::PreciseTimer, this, [] { abandonProcess(); });
        }
    }

    std::function<void()> stop_;
    std::function<bool()> stopping_;
    Clock::time_point started_;
    bool pending_{false};
    bool stopDispatched_{false};
    bool repeated_{false};
};

} // namespace devour::app
