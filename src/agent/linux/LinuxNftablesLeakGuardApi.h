#pragma once

#if defined(__linux__)

#include "agent/linux/LinuxWireGuardRuntime.h"

#include <memory>

namespace devour::agent {

[[nodiscard]] std::shared_ptr<ILinuxNftablesLeakGuardApi>
// Enable global handover only with the serialized single-session backend.
makeLinuxNftablesLeakGuardApi(bool singleSessionHandover = false);

} // namespace devour::agent

#endif
