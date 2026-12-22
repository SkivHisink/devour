#include "agent/linux/LinuxUserspaceNetworkConfigurationApi.h"

#include <array>
#include <stdexcept>
#include <utility>

namespace devour::agent {
namespace {

[[nodiscard]] WireGuardEndpoint validationEndpoint() noexcept
{
    WireGuardEndpoint endpoint;
    endpoint.address.family = WireGuardAddressFamily::Ipv4;
    endpoint.address.bytes[0] = 192U;
    endpoint.address.bytes[1] = 0U;
    endpoint.address.bytes[2] = 2U;
    endpoint.address.bytes[3] = 1U;
    endpoint.port = 1U;
    return endpoint;
}

[[nodiscard]] LinuxWireGuardNetworkPlan networkPlan(
    const LinuxUserspaceHostNetworkConfiguration& configuration,
    const WireGuardEndpoint& endpoint,
    const std::uint16_t mtu)
{
    LinuxWireGuardNetworkPlan result{
        .interfaceName = configuration.interfaceName,
        .firewallMark = configuration.firewallMark,
        .routingTable = configuration.routingTable,
        .listenPort = 0U,
        .mtu = mtu,
        .endpoint = endpoint,
        .configureInterfaceAddresses =
            configuration.configureInterfaceAddresses,
        .interfaceAddresses = configuration.interfaceAddresses,
        .dnsServers = configuration.dnsServers,
        .routes = configuration.routes,
    };
    result.peerPublicKey[0] = 1U;
    return result;
}

} // namespace

bool isValidLinuxUserspaceHostNetworkConfiguration(
    const LinuxUserspaceHostNetworkConfiguration& configuration) noexcept
{
    try {
        return !isCanonicalLinuxWireGuardInterfaceName(
                   configuration.interfaceName) &&
            isCanonicalLinuxManagedTunnelInterfaceName(
                configuration.interfaceName) &&
            isValidLinuxWireGuardNetworkPlan(
                networkPlan(configuration, validationEndpoint(), 1500U));
    } catch (...) {
        return false;
    }
}

LinuxUserspaceNetworkConfigurationApi::LinuxUserspaceNetworkConfigurationApi(
    LinuxUserspaceHostNetworkConfiguration configuration,
    std::shared_ptr<ILinuxNetworkConfigurationApi> network)
    : configuration_(std::move(configuration))
    , network_(std::move(network))
{
    if (!network_ ||
        !isValidLinuxUserspaceHostNetworkConfiguration(configuration_)) {
        throw std::invalid_argument(
            "invalid Linux userspace host network composition");
    }
}

std::optional<LinuxWireGuardNetworkPlan>
LinuxUserspaceNetworkConfigurationApi::makePlan(
    const LinuxUserspaceTunnelPlan& plan) const noexcept
{
    try {
        if (!isValidLinuxUserspaceTunnelPlan(plan) ||
            plan.interfaceName != configuration_.interfaceName) {
            return std::nullopt;
        }
        auto result = networkPlan(configuration_, plan.endpoint, plan.mtu);
        return isValidLinuxWireGuardNetworkPlan(result)
            ? std::optional(std::move(result))
            : std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

bool LinuxUserspaceNetworkConfigurationApi::prepareLink(const LinuxUserspaceTunnelPlan& plan)
{
    const auto value = makePlan(plan);
    return value && network_->prepareLink(*value);
}

bool LinuxUserspaceNetworkConfigurationApi::apply(
    const LinuxUserspaceTunnelPlan& plan)
{
    const auto value = makePlan(plan);
    return value.has_value() && network_->apply(*value);
}

bool LinuxUserspaceNetworkConfigurationApi::observe(
    const LinuxUserspaceTunnelPlan& plan)
{
    const auto value = makePlan(plan);
    return value.has_value() && network_->observe(*value);
}

bool LinuxUserspaceNetworkConfigurationApi::remove(
    const LinuxUserspaceTunnelPlan& plan)
{
    const auto value = makePlan(plan);
    return value.has_value() && network_->remove(*value);
}

} // namespace devour::agent
