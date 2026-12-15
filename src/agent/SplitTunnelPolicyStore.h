#pragma once

#include "agent/LocalAgentContract.h"

#include <mutex>
#include <array>
#include <algorithm>
#include <utility>

namespace devour::agent {

// Bound by an admitted Connect under the machine connection lease; Prepare
// verifies it. Network commit reads that snapshot; a legacy Connect binds Off.
class SplitTunnelPolicyStore final {
public:
    void set(SplitTunnelPolicy policy)
    {
        const std::lock_guard lock(mutex_);
        policy_ = std::move(policy);
        owner_ = {}; epoch_ = 0U;
    }

    [[nodiscard]] bool bindConnection(SplitTunnelPolicy policy,
        const std::array<std::uint8_t, 32U>& principal, const std::uint64_t epoch)
    {
        if (!isValidSplitTunnelPolicy(policy) || epoch == 0U ||
            std::ranges::all_of(principal, [](auto byte) { return byte == 0U; })) return false;
        const std::lock_guard lock(mutex_);
        policy_ = std::move(policy); owner_ = principal; epoch_ = epoch;
        return true;
    }

    [[nodiscard]] bool replaceConnection(const SplitTunnelPolicy& previous, SplitTunnelPolicy next,
        const std::array<std::uint8_t, 32U>& principal, const std::uint64_t epoch)
    {
        if (!isValidSplitTunnelPolicy(next)) return false;
        const std::lock_guard lock(mutex_);
        if (epoch == 0U || epoch_ != epoch || owner_ != principal || policy_ != previous) return false;
        policy_ = std::move(next);
        return true;
    }

    [[nodiscard]] bool ownedBy(const std::array<std::uint8_t, 32U>& principal,
        const std::uint64_t epoch) const
    {
        const std::lock_guard lock(mutex_);
        return epoch != 0U && epoch_ == epoch && owner_ == principal;
    }

    // Empty before any connection admission; otherwise tests this exact owner.
    [[nodiscard]] std::optional<bool> connectionOwnership(
        const std::array<std::uint8_t, 32U>& principal, const std::uint64_t epoch) const
    {
        const std::lock_guard lock(mutex_);
        if (epoch_ == 0U) return std::nullopt;
        return epoch_ == epoch && owner_ == principal;
    }

    [[nodiscard]] bool matchesConnection(const SplitTunnelPolicy& policy,
        const std::array<std::uint8_t, 32U>& principal, const std::uint64_t epoch) const
    {
        const std::lock_guard lock(mutex_);
        return epoch != 0U && epoch_ == epoch && owner_ == principal && policy_ == policy;
    }

    [[nodiscard]] SplitTunnelPolicy snapshot() const
    {
        const std::lock_guard lock(mutex_);
        return policy_;
    }

    [[nodiscard]] std::pair<SplitTunnelMode, bool> captureRoutingModes() const
    {
        const std::lock_guard lock(mutex_);
        return {policy_.applicationsMode, policy_.routingRulesEnabled};
    }

private:
    mutable std::mutex mutex_;
    SplitTunnelPolicy policy_;
    std::array<std::uint8_t, 32U> owner_{};
    std::uint64_t epoch_{0U};
};

} // namespace devour::agent
