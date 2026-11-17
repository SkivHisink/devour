#pragma once

#include "agent/linux/LinuxTunnelRouteApi.h"

#include <memory>

namespace devour::agent {

[[nodiscard]] std::shared_ptr<ILinuxTunnelRouteApi> makeQtLinuxTunnelRouteApi();

} // namespace devour::agent
