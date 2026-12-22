#pragma once

#include "agent/linux/LinuxWireGuardRuntime.h"

#include <memory>

namespace devour::agent {

class ILinuxRouteConfigurationApi {
public:
    [[nodiscard]] virtual bool prepareLink(const LinuxWireGuardNetworkPlan&) { return false; }
    [[nodiscard]] virtual bool apply(
        const LinuxWireGuardNetworkPlan& plan) = 0;
    [[nodiscard]] virtual bool observe(
        const LinuxWireGuardNetworkPlan& plan) = 0;
    [[nodiscard]] virtual bool remove(
        const LinuxWireGuardNetworkPlan& plan) = 0;
    virtual ~ILinuxRouteConfigurationApi() = default;
};

class ILinuxDnsConfigurationApi {
public:
    [[nodiscard]] virtual bool apply(
        const LinuxWireGuardNetworkPlan& plan) = 0;
    [[nodiscard]] virtual bool observe(
        const LinuxWireGuardNetworkPlan& plan) = 0;
    [[nodiscard]] virtual bool remove(
        const LinuxWireGuardNetworkPlan& plan) = 0;
    virtual ~ILinuxDnsConfigurationApi() = default;
};

class LinuxNetworkConfigurationApi final :
    public ILinuxNetworkConfigurationApi {
public:
    LinuxNetworkConfigurationApi(
        std::shared_ptr<ILinuxRouteConfigurationApi> routes,
        std::shared_ptr<ILinuxDnsConfigurationApi> dns);

    [[nodiscard]] bool prepareLink(const LinuxWireGuardNetworkPlan& plan) override;

    [[nodiscard]] bool apply(
        const LinuxWireGuardNetworkPlan& plan) override;
    [[nodiscard]] bool observe(
        const LinuxWireGuardNetworkPlan& plan) override;
    [[nodiscard]] bool remove(
        const LinuxWireGuardNetworkPlan& plan) override;

private:
    std::shared_ptr<ILinuxRouteConfigurationApi> routes_;
    std::shared_ptr<ILinuxDnsConfigurationApi> dns_;
};

[[nodiscard]] std::shared_ptr<ILinuxNetworkConfigurationApi>
makeLinuxNetworkConfigurationApi(
    std::shared_ptr<ILinuxRouteConfigurationApi> routes,
    std::shared_ptr<ILinuxDnsConfigurationApi> dns);

} // namespace devour::agent
