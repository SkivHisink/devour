#pragma once

#if defined(__linux__)

#include "agent/linux/LinuxUserspaceTunnelRuntime.h"

#include <memory>

namespace devour::agent {

[[nodiscard]] std::shared_ptr<ILinuxUserspaceLeakGuardApi>
// Enable global handover only with the serialized single-session backend.
makeLinuxUserspaceNftablesLeakGuardApi(bool singleSessionHandover = false);

} // namespace devour::agent

#endif
