#pragma once

#if defined(__linux__)

#include "agent/linux/LinuxUserspaceTunnelRuntime.h"

#include <memory>

namespace devour::agent {

[[nodiscard]] std::shared_ptr<ILinuxTunnelInterfaceApi>
makeLinuxTunnelInterfaceApi();

} // namespace devour::agent

#endif
