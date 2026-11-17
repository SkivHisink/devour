#pragma once

#include "agent/linux/LinuxXrayEndpointUnderlayApi.h"

#include <memory>

namespace devour::agent {

[[nodiscard]] std::shared_ptr<ILinuxXrayHostnameResolutionApi>
makeQtLinuxResolvedHostnameApi();

} // namespace devour::agent
