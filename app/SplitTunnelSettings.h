#pragma once

#include "agent/LocalAgentContract.h"

#include <mutex>
#include <cstdint>
#include <string>
#include <utility>

namespace devour::app {

// The split-tunnel policy the app hands the VPN service before every connect:
// exclusions contain resolved IPv4 addresses; inverse policies also contain
// canonical domains for agent tunnel DNS and dual-stack prefixes. Written on
// the UI thread, read where connects are issued.
class SplitTunnelSettings final {
public:
    struct Snapshot {
        agent::SplitTunnelPolicy policy;
        std::string validationError;
        // Off alone cannot distinguish disabled preferences from enabled
        // exclusions whose DNS has not resolved. Only the controller that
        // owns all enabled and pending preferences can grant this permission.
        bool noIntentReleaseAllowed{false};
    };

    void set(agent::SplitTunnelPolicy policy, std::string validationError = {},
        const bool noIntentReleaseAllowed = false)
    {
        const std::lock_guard lock(mutex_);
        policy_ = std::move(policy);
        validationError_ = std::move(validationError);
        noIntentReleaseAllowed_ = noIntentReleaseAllowed;
    }

    [[nodiscard]] Snapshot snapshot() const
    {
        const std::lock_guard lock(mutex_);
        return {policy_, validationError_, noIntentReleaseAllowed_};
    }

    [[nodiscard]] agent::SplitTunnelPolicy policy() const
    {
        const std::lock_guard lock(mutex_);
        return policy_;
    }

    [[nodiscard]] std::string validationError() const
    {
        const std::lock_guard lock(mutex_);
        return validationError_;
    }

    void noteConnectedPolicy(const agent::SplitTunnelPolicy& policy)
    {
        const std::lock_guard lock(mutex_);
        connectedPolicy_ = policy;
        ++connectedPolicyRevision_;
    }

    [[nodiscard]] std::uint64_t connectedPolicyRevision() const
    {
        const std::lock_guard lock(mutex_);
        return connectedPolicyRevision_;
    }

    [[nodiscard]] bool connectedWithPolicyAfter(const agent::SplitTunnelPolicy& policy, std::uint64_t revision) const
    {
        const std::lock_guard lock(mutex_);
        return connectedPolicyRevision_ != revision && connectedPolicy_ == policy;
    }

private:
    mutable std::mutex mutex_;
    agent::SplitTunnelPolicy policy_;
    std::string validationError_;
    bool noIntentReleaseAllowed_{false};
    agent::SplitTunnelPolicy connectedPolicy_;
    std::uint64_t connectedPolicyRevision_{0U};
};

} // namespace devour::app
