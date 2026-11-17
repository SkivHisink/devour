#include "agent/linux/LinuxHysteria2NetworkApi.h"

#include <cstdio>
#include <stdexcept>
#include <utility>

namespace devour::agent {

bool isValidLinuxHysteria2NetworkPlan(
    const LinuxUserspaceTunnelPlan& plan) noexcept
{
    return isValidLinuxUserspaceTunnelPlan(plan) && plan.guardId == "hy2" &&
        plan.interfaceName == "DevourHy2" &&
        plan.transport == LinuxUserspaceEndpointTransport::Udp;
}

std::array<WireGuardIpAddress, 1U> linuxHysteria2DnsServers() noexcept
{
    return {{
        {.family = WireGuardAddressFamily::Ipv4,
         .bytes = {1U, 1U, 1U, 1U}},
    }};
}

LinuxHysteria2NetworkApi::LinuxHysteria2NetworkApi(
    std::shared_ptr<ILinuxUserspaceNetworkApi> routes,
    std::shared_ptr<ILinuxHysteria2DnsApi> dns)
    : routes_(std::move(routes)), dns_(std::move(dns))
{
    if (!routes_ || !dns_) {
        throw std::invalid_argument("Hysteria2 requires native routes and per-link DNS");
    }
}

bool LinuxHysteria2NetworkApi::apply(const LinuxUserspaceTunnelPlan& plan)
{
    if (!isValidLinuxHysteria2NetworkPlan(plan)) {
        return false;
    }
    // The runtime owns rollback under its output barrier. Do not withdraw
    // engine-owned routes here while the engine is still running.
    // Fixed step numbers only (stderr reaches the agent journal).
    const auto failed = [](const unsigned step) {
        std::fprintf(stderr, "Devour Hysteria network apply failed: step=%u\n", step);
        return false;
    };
    try {
        if (!routes_->apply(plan)) return failed(1U);
        if (!routes_->observe(plan)) return failed(2U);
        if (!dns_->apply(plan)) return failed(3U);
        // DNS mutation must not mask a disappearing/replaced dynamic route.
        if (!routes_->observe(plan)) return failed(4U);
        if (!dns_->observe(plan)) return failed(5U);
        return true;
    } catch (...) {
        return failed(6U);
    }
}

bool LinuxHysteria2NetworkApi::observe(const LinuxUserspaceTunnelPlan& plan)
{
    if (!isValidLinuxHysteria2NetworkPlan(plan)) {
        return false;
    }
    bool routesObserved = false;
    bool dnsObserved = false;
    try {
        routesObserved = routes_->observe(plan);
    } catch (...) {
    }
    try {
        dnsObserved = dns_->observe(plan);
    } catch (...) {
    }
    return routesObserved && dnsObserved;
}

bool LinuxHysteria2NetworkApi::remove(const LinuxUserspaceTunnelPlan& plan)
{
    if (!isValidLinuxHysteria2NetworkPlan(plan)) {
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

std::shared_ptr<ILinuxUserspaceNetworkApi> makeLinuxHysteria2NetworkApi(
    std::shared_ptr<ILinuxUserspaceNetworkApi> routes,
    std::shared_ptr<ILinuxHysteria2DnsApi> dns)
{
    return std::make_shared<LinuxHysteria2NetworkApi>(std::move(routes), std::move(dns));
}

} // namespace devour::agent
