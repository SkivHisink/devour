#pragma once

#include "agent/linux/LinuxTunnelLinkOwnership.h"

#include <chrono>

#if defined(__linux__)

#include "agent/linux/LinuxWireGuardRuntime.h"

#include <memory>

namespace devour::agent {

// Clear only the key and peers bound to this link's creation receipt.
[[nodiscard]] bool retireLinuxWireGuardConfiguration(const LinuxOwnedLink& link,
    std::chrono::steady_clock::time_point deadline, bool* foreign = nullptr);

[[nodiscard]] std::shared_ptr<ILinuxWireGuardNetlinkApi>
makeLinuxWireGuardNetlinkApi();

} // namespace devour::agent

#endif
