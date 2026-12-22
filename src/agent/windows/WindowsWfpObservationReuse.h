#pragma once

#ifdef _WIN32

#include "agent/windows/WindowsPeriodicObservation.h"
#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"

#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <vector>

namespace devour::agent {

// Recent positive proofs only, guarded by the native API's own state lock. A
// refused proof or any mutation clears everything, so reuse can postpone the
// discovery of outside interference by one second but never hide our change.
class WindowsWfpObservationReuse final {
public:
    using Clock = std::chrono::steady_clock;
    static constexpr auto MaximumAge = std::chrono::seconds(1);
    static constexpr std::size_t MaximumEntries = 4U;

    void clear() noexcept
    {
        exact_.clear();
        policy_.reset();
    }

    // provedAt is taken before the native read and a hit never extends it.
    void rememberMatch(const WindowsWfpGuardDesiredState& desired, const std::uint64_t epoch,
        const Clock::time_point provedAt) noexcept
    {
        try {
            std::erase_if(exact_, [&](const Match& entry) {
                return !fresh(entry.stamp, epoch, provedAt) || entry.desired == desired;
            });
            if (exact_.size() >= MaximumEntries) exact_.erase(exact_.begin());
            exact_.push_back({desired, {epoch, provedAt}});
        } catch (...) { exact_.clear(); }
    }

    [[nodiscard]] bool matches(const WindowsWfpGuardDesiredState& desired, const std::uint64_t epoch,
        const Clock::time_point now) const noexcept
    {
        for (const auto& entry : exact_)
            if (fresh(entry.stamp, epoch, now) && entry.desired == desired) return true;
        return false;
    }

    void rememberPolicy(const WindowsWfpProtectionObservation observed, const std::uint64_t epoch,
        const Clock::time_point provedAt) noexcept
    {
        policy_ = Policy{observed, {epoch, provedAt}};
    }

    [[nodiscard]] std::optional<WindowsWfpProtectionObservation> policy(const std::uint64_t epoch,
        const Clock::time_point now) const noexcept
    {
        return policy_ && fresh(policy_->stamp, epoch, now)
            ? std::optional{policy_->observed} : std::nullopt;
    }

private:
    struct Stamp {
        std::uint64_t interruptionEpoch{0U};
        Clock::time_point provedAt{};
    };
    struct Match {
        WindowsWfpGuardDesiredState desired;
        Stamp stamp;
    };
    struct Policy {
        WindowsWfpProtectionObservation observed;
        Stamp stamp;
    };

    [[nodiscard]] static bool fresh(const Stamp& stamp, const std::uint64_t epoch,
        const Clock::time_point now) noexcept
    {
        return stamp.interruptionEpoch == epoch && now >= stamp.provedAt && now - stamp.provedAt < MaximumAge;
    }

    std::vector<Match> exact_;
    std::optional<Policy> policy_;
};

} // namespace devour::agent

#endif
