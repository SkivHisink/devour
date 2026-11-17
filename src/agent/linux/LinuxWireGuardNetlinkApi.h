#pragma once

#if defined(__linux__)

#include "agent/linux/LinuxWireGuardRuntime.h"

#include <memory>

namespace devour::agent {

[[nodiscard]] std::shared_ptr<ILinuxWireGuardNetlinkApi>
makeLinuxWireGuardNetlinkApi();

} // namespace devour::agent

#endif
