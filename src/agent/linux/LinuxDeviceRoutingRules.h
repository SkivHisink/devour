#pragma once

#include "agent/LocalAgentContract.h"

#include <mutex>
#include <optional>
#include <utility>

namespace devour::agent {

// Device routing rules (ROADMAP 19) of the one primary Linux session. The
// backend binds them, under its own lock, before it creates the session and
// clears them when the session ends; the Xray runtime reads them at render.
// Nothing here is persisted: a restarted agent starts without rules.
class LinuxDeviceRoutingRules final {
public:
    static void set(std::optional<SplitTunnelPolicy> policy)
    {
        auto& self = instance();
        const std::scoped_lock lock(self.mutex_);
        self.policy_ = std::move(policy);
    }

    [[nodiscard]] static std::optional<SplitTunnelPolicy> current()
    {
        auto& self = instance();
        const std::scoped_lock lock(self.mutex_);
        return self.policy_;
    }

private:
    [[nodiscard]] static LinuxDeviceRoutingRules& instance()
    {
        static LinuxDeviceRoutingRules rules;
        return rules;
    }

    std::mutex mutex_;
    std::optional<SplitTunnelPolicy> policy_;
};

} // namespace devour::agent
