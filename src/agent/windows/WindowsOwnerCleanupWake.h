#pragma once

#include <chrono>
#include <condition_variable>
#include <mutex>
#include <stop_token>

namespace devour::agent {

// The existing protection timer also executes owner cleanup. Publish its wake
// under the same mutex as the wait predicate, without holding that mutex across
// native cleanup. Requests during a tick remain pending for the next wait.
class WindowsOwnerCleanupWake final {
public:
    void request()
    {
        { const std::lock_guard lock(mutex_); pending_ = true; }
        wake_.notify_all();
    }

    void wait(const std::stop_token stop, const std::chrono::milliseconds interval)
    {
        std::unique_lock lock(mutex_);
        (void)wake_.wait_for(lock, stop, interval, [this] { return pending_; });
        pending_ = false;
    }

private:
    std::mutex mutex_;
    std::condition_variable_any wake_;
    bool pending_{false};
};

} // namespace devour::agent
