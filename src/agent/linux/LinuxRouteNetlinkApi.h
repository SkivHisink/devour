#pragma once

#if defined(__linux__)

#include "agent/linux/LinuxNetworkConfigurationApi.h"
#include "agent/linux/LinuxUserspaceTunnelRuntime.h"

#include <memory>

namespace devour::agent {

[[nodiscard]] std::shared_ptr<ILinuxRouteConfigurationApi>
makeLinuxRouteNetlinkApi();

// Hysteria2/sing-tun owns a fixed, recognizable Linux policy-rule shape but
// chooses its routing table dynamically. This adapter observes that entire
// shape after startup and removes only exact owned rules during disconnect or
// crash recovery; it never flushes an arbitrary table or priority range.
[[nodiscard]] std::shared_ptr<ILinuxUserspaceNetworkApi>
makeLinuxHysteria2RouteNetworkApi();

} // namespace devour::agent

#endif
