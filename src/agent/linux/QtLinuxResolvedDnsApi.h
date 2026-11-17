#pragma once

#include "agent/linux/LinuxNetworkConfigurationApi.h"
#include "agent/linux/LinuxHysteria2NetworkApi.h"

#include <memory>

namespace devour::agent {

[[nodiscard]] std::shared_ptr<ILinuxDnsConfigurationApi>
makeQtLinuxResolvedDnsApi();

[[nodiscard]] std::shared_ptr<ILinuxHysteria2DnsApi>
makeQtLinuxHysteria2DnsApi();

} // namespace devour::agent
