#include "agent/linux/LinuxNetworkConfigurationApi.h"

#include <cstdio>
#include <stdexcept>
#include <utility>

namespace devour::agent {

LinuxNetworkConfigurationApi::LinuxNetworkConfigurationApi(
    std::shared_ptr<ILinuxRouteConfigurationApi> routes,
    std::shared_ptr<ILinuxDnsConfigurationApi> dns)
    : routes_(std::move(routes)), dns_(std::move(dns))
{
    if (!routes_ || !dns_) {
        throw std::invalid_argument(
            "Linux network configuration requires routes and DNS");
    }
}

bool LinuxNetworkConfigurationApi::prepareLink(const LinuxWireGuardNetworkPlan& plan)
{
    return isValidLinuxWireGuardNetworkPlan(plan) && routes_->prepareLink(plan);
}

bool LinuxNetworkConfigurationApi::apply(
    const LinuxWireGuardNetworkPlan& plan)
{
    if (!isValidLinuxWireGuardNetworkPlan(plan)) {
        return false;
    }
    try {
        if (!routes_->apply(plan)) {
            std::fprintf(
                stderr,
                "Devour Linux network configuration failed: "
                "step=routes_apply\n");
            return false;
        }
        const bool dnsApplied = dns_->apply(plan);
        const bool routesObserved =
            dnsApplied && routes_->observe(plan);
        const bool dnsObserved =
            routesObserved && dns_->observe(plan);
        if (dnsApplied && routesObserved && dnsObserved) {
            return true;
        }
        std::fprintf(
            stderr,
            "Devour Linux network configuration failed: dns_apply=%d "
            "routes_observe=%d dns_observe=%d\n",
            dnsApplied ? 1 : 0,
            routesObserved ? 1 : 0,
            dnsObserved ? 1 : 0);
        (void)dns_->remove(plan);
        (void)routes_->remove(plan);
        return false;
    } catch (...) {
        try {
            (void)dns_->remove(plan);
        } catch (...) {
        }
        try {
            (void)routes_->remove(plan);
        } catch (...) {
        }
        return false;
    }
}

bool LinuxNetworkConfigurationApi::observe(
    const LinuxWireGuardNetworkPlan& plan)
{
    if (!isValidLinuxWireGuardNetworkPlan(plan)) {
        return false;
    }
    try {
        return routes_->observe(plan) && dns_->observe(plan);
    } catch (...) {
        return false;
    }
}

bool LinuxNetworkConfigurationApi::remove(
    const LinuxWireGuardNetworkPlan& plan)
{
    if (!isValidLinuxWireGuardNetworkPlan(plan)) {
        return false;
    }
    bool dnsRemoved = false;
    bool routesRemoved = false;
    try {
        dnsRemoved = dns_->remove(plan);
    } catch (...) {
    }
    try {
        routesRemoved = routes_->remove(plan);
    } catch (...) {
    }
    return dnsRemoved && routesRemoved;
}

std::shared_ptr<ILinuxNetworkConfigurationApi>
makeLinuxNetworkConfigurationApi(
    std::shared_ptr<ILinuxRouteConfigurationApi> routes,
    std::shared_ptr<ILinuxDnsConfigurationApi> dns)
{
    return std::make_shared<LinuxNetworkConfigurationApi>(
        std::move(routes), std::move(dns));
}

} // namespace devour::agent
