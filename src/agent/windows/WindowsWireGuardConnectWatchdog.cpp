#include "agent/windows/WindowsWireGuardConnectWatchdog.h"

#ifdef _WIN32

#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <optional>
#include <stdexcept>
#include <stop_token>
#include <thread>
#include <utility>

namespace devour::agent {
namespace {

using SteadyClock = std::chrono::steady_clock;

} // namespace

struct WindowsWireGuardConnectWatchdog::State {
    explicit State(
        const SteadyClock::duration pollIntervalValue)
        : pollInterval(pollIntervalValue),
          worker([this](const std::stop_token token) {
              run(token);
          })
    {
    }

    ~State()
    {
        {
            // Publish the wait predicate under the waiter's mutex. An atomic
            // stop token alone cannot prevent notify from falling between a
            // false predicate observation and condition_variable::wait.
            std::scoped_lock lock(mutex);
            worker.request_stop();
        }
        condition.notify_all();
    }

    void run(const std::stop_token token) noexcept
    {
        std::unique_lock lock(mutex);
        while (!token.stop_requested()) {
            condition.wait(lock, [this, token] {
                return token.stop_requested() ||
                    callback != nullptr;
            });
            if (token.stop_requested()) {
                return;
            }

            const std::uint64_t currentGeneration = generation;
            const auto wakeAt = nextEvaluation;
            if (SteadyClock::now() < wakeAt) {
                condition.wait_until(
                    lock,
                    wakeAt,
                    [this, token, currentGeneration] {
                        return token.stop_requested() ||
                            generation != currentGeneration ||
                            callback == nullptr;
                    });
                continue;
            }

            const auto currentCallback = callback;
            const bool deadlineReached =
                SteadyClock::now() >= *deadline;
            callbackInFlight = true;
            lock.unlock();

            WindowsWireGuardConnectWatchdogDecision decision =
                WindowsWireGuardConnectWatchdogDecision::Continue;
            try {
                decision = (*currentCallback)(deadlineReached);
            } catch (...) {
            }

            lock.lock();
            callbackInFlight = false;
            condition.notify_all();
            if (generation != currentGeneration ||
                callback == nullptr) {
                continue;
            }
            if (decision ==
                WindowsWireGuardConnectWatchdogDecision::Stop) {
                callback.reset();
                deadline.reset();
                ++generation;
                continue;
            }

            const auto now = SteadyClock::now();
            nextEvaluation = now + pollInterval;
            if (now < *deadline &&
                nextEvaluation > *deadline) {
                nextEvaluation = *deadline;
            }
        }
    }

    SteadyClock::duration pollInterval;
    std::mutex mutex;
    std::condition_variable condition;
    std::optional<SteadyClock::time_point> deadline;
    std::shared_ptr<WindowsWireGuardConnectWatchdogCallback>
        callback;
    SteadyClock::time_point nextEvaluation{};
    std::uint64_t generation{0U};
    bool callbackInFlight{false};
    std::jthread worker;
};

WindowsWireGuardConnectWatchdog::
    WindowsWireGuardConnectWatchdog(
        const SteadyClock::duration pollInterval)
{
    if (pollInterval <= SteadyClock::duration::zero()) {
        throw std::invalid_argument(
            "invalid WireGuard connect-watchdog interval");
    }
    state_ = std::make_unique<State>(pollInterval);
}

WindowsWireGuardConnectWatchdog::
    ~WindowsWireGuardConnectWatchdog() = default;

bool WindowsWireGuardConnectWatchdog::arm(
    const SteadyClock::duration grace,
    WindowsWireGuardConnectWatchdogCallback callback)
{
    if (grace <= SteadyClock::duration::zero() || !callback) {
        return false;
    }
    try {
        auto storedCallback = std::make_shared<
            WindowsWireGuardConnectWatchdogCallback>(
            std::move(callback));
        std::scoped_lock lock(state_->mutex);
        state_->deadline = SteadyClock::now() + grace;
        state_->callback = std::move(storedCallback);
        state_->nextEvaluation = SteadyClock::now();
        ++state_->generation;
        state_->condition.notify_all();
        return true;
    } catch (...) {
        return false;
    }
}

void WindowsWireGuardConnectWatchdog::stop() noexcept
{
    try {
        std::unique_lock lock(state_->mutex);
        state_->callback.reset();
        state_->deadline.reset();
        ++state_->generation;
        state_->condition.notify_all();
        state_->condition.wait(lock, [this] {
            return !state_->callbackInFlight;
        });
    } catch (...) {
    }
}

} // namespace devour::agent

#endif
