#pragma once

#include <atomic>
#include <memory>
#include <utility>

namespace devour::agent {

// Connect publishes one gate to its native instance. Proving readiness and
// expiring the instance compete for the same Pending state, so an observation
// can run outside the backend lock without admitting routes after retirement.
class LinuxReadinessAdmission final {
public:
    class Scope final {
    public:
        explicit Scope(const std::shared_ptr<LinuxReadinessAdmission>& admission) noexcept
            : previous_(std::exchange(current_, admission)) {}
        ~Scope() { current_ = std::move(previous_); }
        Scope(const Scope&) = delete;
        Scope& operator=(const Scope&) = delete;

    private:
        std::shared_ptr<LinuxReadinessAdmission> previous_;
    };

    [[nodiscard]] static std::shared_ptr<LinuxReadinessAdmission> current() noexcept { return current_; }

    template <class Commit>
    [[nodiscard]] static bool publish(const std::shared_ptr<LinuxReadinessAdmission>& admission,
        Commit&& commit) noexcept
    {
        if (admission) {
            auto expected = State::Pending;
            if (!admission->state_.compare_exchange_strong(expected, State::Committing)) {
                return expected == State::Ready;
            }
        }
        bool ready = false;
        try {
            ready = commit();
        } catch (...) {
        }
        if (admission) {
            if (ready) {
                admission->state_.store(State::Ready);
            } else {
                auto expected = State::Committing;
                if (!admission->state_.compare_exchange_strong(expected, State::Pending)) {
                    // This transaction already had proof when the deadline
                    // passed. A failed commit grants no second admission.
                    admission->state_.store(State::Expired);
                }
            }
        }
        return ready;
    }

    [[nodiscard]] bool ready() const noexcept { return state_.load() == State::Ready; }
    [[nodiscard]] bool expire() noexcept
    {
        auto expected = state_.load();
        while (expected == State::Pending || expected == State::Committing) {
            const auto next = expected == State::Pending ? State::Expired : State::DeadlineDuringCommit;
            if (state_.compare_exchange_strong(expected, next)) return next == State::Expired;
        }
        return expected == State::Expired;
    }

private:
    enum class State { Pending, Committing, DeadlineDuringCommit, Ready, Expired };
    std::atomic<State> state_{State::Pending};
    inline static thread_local std::shared_ptr<LinuxReadinessAdmission> current_;
};

} // namespace devour::agent
