#pragma once

#include "agent/linux/LinuxNetworkConfigurationApi.h"
#include "agent/linux/LinuxUserspaceTunnelRuntime.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace devour::agent {

struct LinuxUserspaceHostNetworkConfiguration {
    std::string interfaceName;
    std::uint32_t firewallMark{0U};
    std::uint32_t routingTable{0U};
    bool configureInterfaceAddresses{true};
    std::vector<WireGuardIpPrefix> interfaceAddresses;
    std::vector<WireGuardIpAddress> dnsServers;
    std::vector<WireGuardIpPrefix> routes;
};

[[nodiscard]] bool isValidLinuxUserspaceHostNetworkConfiguration(
    const LinuxUserspaceHostNetworkConfiguration& configuration) noexcept;

// Adapts the already hardened netlink/resolved transaction to a userspace TUN
// engine. A non-secret deterministic placeholder occupies the WireGuard-only
// peer field; it is validation metadata and is never sent to a kernel device.
class LinuxUserspaceNetworkConfigurationApi final :
    public ILinuxUserspaceNetworkApi {
public:
    LinuxUserspaceNetworkConfigurationApi(
        LinuxUserspaceHostNetworkConfiguration configuration,
        std::shared_ptr<ILinuxNetworkConfigurationApi> network);

    [[nodiscard]] bool prepareLink(const LinuxUserspaceTunnelPlan& plan) override;
    [[nodiscard]] bool apply(
        const LinuxUserspaceTunnelPlan& plan) override;
    [[nodiscard]] bool observe(
        const LinuxUserspaceTunnelPlan& plan) override;
    [[nodiscard]] bool remove(
        const LinuxUserspaceTunnelPlan& plan) override;

private:
    [[nodiscard]] std::optional<LinuxWireGuardNetworkPlan> makePlan(
        const LinuxUserspaceTunnelPlan& plan) const noexcept;

    LinuxUserspaceHostNetworkConfiguration configuration_;
    std::shared_ptr<ILinuxNetworkConfigurationApi> network_;
};

} // namespace devour::agent
