#pragma once

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <memory>
#include <mutex>
#include <optional>
#include <thread>
#include <utility>

namespace devour::agent::detail {

// A dependent exact-handle operation must wait for the native call itself,
// rather than for its caller's deadline. In particular, a queued close must
// never overtake a timed-out DOWN that has not yet acquired its native lease.
class WindowsNativeOperationCompletion final {
public:
    void wait()
    {
        std::unique_lock lock(mutex_);
        changed_.wait(lock, [&] { return completed_.load(); });
    }

    void finish() noexcept
    {
        {
            std::lock_guard lock(mutex_);
            completed_.store(true);
        }
        changed_.notify_all();
    }

    [[nodiscard]] bool completed() const noexcept { return completed_.load(); }

private:
    std::mutex mutex_;
    std::condition_variable changed_;
    std::atomic<bool> completed_{false};
};

struct WindowsNativeOperationNoopFinalize {
    void operator()() const noexcept {}
};

// The caller's deadline never terminates Windows PnP. Work and its cleanup own
// all their native inputs. A late result is cleaned by the same worker, while
// its serialization/DLL leases are still held. Nothing references the caller.
template<class Result, class Work, class LateCleanup, class Finalize = WindowsNativeOperationNoopFinalize>
[[nodiscard]] std::optional<Result> runWindowsBoundedNativeOperation(
    Work work, LateCleanup lateCleanup, const std::chrono::milliseconds timeout, Finalize finalize = {})
{
    struct State {
        std::mutex mutex;
        std::condition_variable changed;
        std::optional<Result> result;
        bool completed{false};
        bool abandoned{false};
    };
    const auto state = std::make_shared<State>();
    std::thread([state, work = std::move(work), cleanup = std::move(lateCleanup),
                 finalize = std::move(finalize)]() mutable {
        std::optional<Result> result;
        try { result = work(); } catch (...) {}
        std::unique_lock lock(state->mutex);
        if (state->abandoned) {
            lock.unlock();
            if (result) { try { cleanup(*result); } catch (...) {} }
            try { finalize(); } catch (...) {}
            return;
        }
        // Native mutexes are thread-owned. Release the worker's leases here,
        // never by moving an owning guard into the caller's result.
        try { finalize(); } catch (...) {}
        state->result = std::move(result);
        state->completed = true;
        lock.unlock();
        state->changed.notify_one();
    }).detach();
    std::unique_lock lock(state->mutex);
    if (!state->changed.wait_for(lock, timeout, [&] { return state->completed; })) {
        state->abandoned = true;
        return std::nullopt;
    }
    return std::move(state->result);
}

// Work whose exact-handle predecessor already exceeded its caller deadline is
// queued without spending a second foreground window on the same native stall.
// The worker, its cleanup and finalizer retain the predecessor until it finishes.
template<class Result, class Work, class LateCleanup, class Finalize = WindowsNativeOperationNoopFinalize>
[[nodiscard]] std::optional<Result> runWindowsBoundedNativeOperationAfter(
    std::shared_ptr<WindowsNativeOperationCompletion> predecessor,
    Work work, LateCleanup lateCleanup, const std::chrono::milliseconds timeout, Finalize finalize = {})
{
    const auto callerBudget = predecessor && !predecessor->completed()
        ? std::chrono::milliseconds(0) : timeout;
    return runWindowsBoundedNativeOperation<Result>(
        [predecessor = std::move(predecessor), work = std::move(work)]() mutable {
            if (predecessor) predecessor->wait();
            return work();
        }, std::move(lateCleanup), callerBudget, std::move(finalize));
}

} // namespace devour::agent::detail
