#pragma once

#include <algorithm>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <functional>
#include <mutex>

namespace devour::agent::detail {

// This queue schedules only requests which have not opened the ordinary pipe.
// An accepted request keeps its full authentication/environment/ACK transaction.
// Independent Stop, cancellation and protection lanes never enter this queue.
class WindowsNamedPipeRequestQueue final {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr unsigned MaximumProofBypasses = 4U;
    static constexpr auto MaximumFifoWait = std::chrono::seconds(2);

    class Reservation final {
    public:
        Reservation(WindowsNamedPipeRequestQueue& queue, const Clock::time_point deadline,
            const bool firstProof, const std::function<bool()>& canceled = {},
            const bool recovery = false) : queue_(queue)
        {
            Waiter waiter{firstProof, recovery, Clock::now()};
            std::unique_lock lock(queue_.mutex_);
            if (waiter.queued >= deadline) return;
            queue_.pending_.push_back(&waiter);
            queue_.changed_.notify_all();
            try {
                while (Clock::now() < deadline) {
                    if (canceled && canceled()) break;
                    if (!queue_.active_ && queue_.nextLocked() == &waiter) {
                        const bool bypass = queue_.pending_.front() != &waiter;
                        queue_.pending_.erase(std::find(queue_.pending_.begin(), queue_.pending_.end(), &waiter));
                        queue_.proofBypasses_ = bypass ? queue_.proofBypasses_ + 1U : 0U;
                        queue_.active_ = true;
                        admitted_ = true;
                        return;
                    }
                    // Local Stop can overtake a Connect before the service sees it.
                    // Recheck its operation flag within 10 ms; do not depend on the
                    // service's shorter pending-cancellation latch surviving a long
                    // accepted request ahead of this one.
                    const auto wake = canceled ? (std::min)(deadline, Clock::now() + std::chrono::milliseconds(10))
                        : deadline;
                    queue_.changed_.wait_until(lock, wake);
                }
            } catch (...) {
                // A canceled-operation predicate may throw. Its stack waiter
                // must never remain in the shared queue after unwinding.
                queue_.pending_.erase(std::find(queue_.pending_.begin(), queue_.pending_.end(), &waiter));
                queue_.changed_.notify_all();
                throw;
            }
            queue_.pending_.erase(std::find(queue_.pending_.begin(), queue_.pending_.end(), &waiter));
            queue_.changed_.notify_all();
        }
        ~Reservation()
        {
            if (!admitted_) return;
            std::lock_guard lock(queue_.mutex_);
            queue_.active_ = false;
            queue_.changed_.notify_all();
        }
        Reservation(const Reservation&) = delete;
        Reservation& operator=(const Reservation&) = delete;
        [[nodiscard]] bool admitted() const noexcept { return admitted_; }
    private:
        WindowsNamedPipeRequestQueue& queue_;
        bool admitted_{false};
    };

    // Read-only synchronization aid: tests wait for queue admission rather than
    // assuming a newly created thread has reached a particular instruction.
    [[nodiscard]] std::size_t pending() const
    {
        std::lock_guard lock(mutex_);
        return pending_.size();
    }

    // The verified service process seen on this pipe a moment ago, shared by
    // every client of the pipe. A request that ran out of time then met a busy
    // service, not a missing one. The window covers one full request that
    // waited in line.
    static constexpr auto EndpointPresence = std::chrono::seconds(8);
    void observeEndpoint(const std::uint64_t process)
    {
        std::lock_guard lock(endpointMutex_);
        endpointProcess_ = process;
        endpointSeenAt_ = Clock::now();
    }
    // Every pipe instance is taken, so nothing could be verified. The known
    // process counts as seen only while it is still running.
    void refreshEndpoint(bool (*running)(std::uint64_t))
    {
        std::lock_guard lock(endpointMutex_);
        if (endpointProcess_ != 0U && !running(endpointProcess_)) endpointProcess_ = 0U;
        endpointSeenAt_ = Clock::now();
    }
    // Zero once the process is gone or has not been seen lately.
    [[nodiscard]] std::uint64_t endpoint() const
    {
        std::lock_guard lock(endpointMutex_);
        return Clock::now() - endpointSeenAt_ <= EndpointPresence ? endpointProcess_ : 0U;
    }

private:
    struct Waiter { bool firstProof; bool recovery; Clock::time_point queued; };
    [[nodiscard]] Waiter* nextLocked() const
    {
        if (pending_.empty()) return nullptr;
        const auto recovery = std::find_if(pending_.begin(), pending_.end(),
            [](const Waiter* waiter) { return waiter->recovery; });
        if (recovery != pending_.end()) return *recovery;
        if (proofBypasses_ < MaximumProofBypasses &&
            Clock::now() - pending_.front()->queued < MaximumFifoWait) {
            const auto proof = std::find_if(pending_.begin(), pending_.end(),
                [](const Waiter* waiter) { return waiter->firstProof; });
            if (proof != pending_.end()) return *proof;
        }
        return pending_.front();
    }
    mutable std::mutex mutex_;
    std::condition_variable changed_;
    std::deque<Waiter*> pending_;
    bool active_{false};
    unsigned proofBypasses_{0U};
    mutable std::mutex endpointMutex_;
    std::uint64_t endpointProcess_{0U};
    Clock::time_point endpointSeenAt_{};
};

} // namespace devour::agent::detail
