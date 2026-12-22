#pragma once

namespace devour::agent {

// Marks status polling on the current thread. The GUI, the DNS supervisor and
// the protection timer ask about the same installed state within the same
// second; only these callers may share one native read. Connect, Disconnect,
// Stop and every mutation read Windows anew: they run outside a scope, or open
// one with `false` where a poll itself goes on to change something.
class WindowsPeriodicObservationScope final {
public:
    explicit WindowsPeriodicObservationScope(const bool periodic = true) noexcept
        : previous_(active_) { active_ = periodic; }
    ~WindowsPeriodicObservationScope() { active_ = previous_; }
    WindowsPeriodicObservationScope(const WindowsPeriodicObservationScope&) = delete;
    WindowsPeriodicObservationScope& operator=(const WindowsPeriodicObservationScope&) = delete;

    [[nodiscard]] static bool active() noexcept { return active_; }

private:
    bool previous_;
    inline static thread_local bool active_{false};
};

} // namespace devour::agent
