#include "agent/linux/LinuxUserspaceNetworkConfigurationApi.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>

namespace {

using namespace devour::agent;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

WireGuardIpAddress ipv4(const std::array<std::uint8_t, 4U>& bytes)
{
    WireGuardIpAddress result{.family = WireGuardAddressFamily::Ipv4};
    std::copy(bytes.begin(), bytes.end(), result.bytes.begin());
    return result;
}

WireGuardIpAddress ipv6(const std::array<std::uint8_t, 16U>& bytes)
{
    WireGuardIpAddress result{.family = WireGuardAddressFamily::Ipv6};
    result.bytes = bytes;
    return result;
}

LinuxUserspaceHostNetworkConfiguration configuration()
{
    return {
        .interfaceName = "rbxr0",
        .firewallMark = 0x00525801U,
        .routingTable = 51801U,
        .interfaceAddresses = {
            {.address = ipv4({100U, 100U, 100U, 105U}), .prefixLength = 30U},
            {.address = ipv6({
                 0x20U, 0x01U, 0U, 0U, 0U, 0U, 0U, 0U,
                 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xffU, 0xf5U}),
             .prefixLength = 126U},
        },
        .dnsServers = {
            ipv4({1U, 1U, 1U, 1U}),
            ipv6({
                0x26U, 0x06U, 0x47U, 0U, 0x47U, 0U, 0U, 0U,
                0U, 0U, 0U, 0U, 0U, 0U, 0x11U, 0x11U}),
        },
        .routes = {
            {.address = ipv4({0U, 0U, 0U, 0U}), .prefixLength = 0U},
            {.address = ipv6({}), .prefixLength = 0U},
        },
    };
}

LinuxUserspaceTunnelPlan tunnelPlan()
{
    return {
        .guardId = "xray",
        .interfaceName = "rbxr0",
        .endpoint = {
            .address = ipv4({203U, 0U, 113U, 9U}),
            .port = 443U,
        },
        .transport = LinuxUserspaceEndpointTransport::Tcp,
        .mtu = 1500U,
    };
}

class FakeNetwork final : public ILinuxNetworkConfigurationApi {
public:
    bool apply(const LinuxWireGuardNetworkPlan& plan) override
    {
        applied = plan;
        return succeeds;
    }

    bool observe(const LinuxWireGuardNetworkPlan& plan) override
    {
        observed = plan;
        return succeeds;
    }

    bool remove(const LinuxWireGuardNetworkPlan& plan) override
    {
        removed = plan;
        return succeeds;
    }

    bool succeeds{true};
    std::optional<LinuxWireGuardNetworkPlan> applied;
    std::optional<LinuxWireGuardNetworkPlan> observed;
    std::optional<LinuxWireGuardNetworkPlan> removed;
};

void mappingIsExactAndIdempotent()
{
    const auto policy = configuration();
    expect(
        isValidLinuxUserspaceHostNetworkConfiguration(policy),
        "valid userspace network policy rejected");
    auto fake = std::make_shared<FakeNetwork>();
    LinuxUserspaceNetworkConfigurationApi api(policy, fake);
    const auto plan = tunnelPlan();
    expect(
        api.apply(plan) && api.observe(plan) && api.remove(plan),
        "userspace network transaction failed");
    expect(
        fake->applied && fake->observed && fake->removed &&
            *fake->applied == *fake->observed &&
            *fake->applied == *fake->removed,
        "userspace network mapping changed between phases");
    expect(
        fake->applied->interfaceName == "rbxr0" &&
            fake->applied->firewallMark == 0x00525801U &&
            fake->applied->routingTable == 51801U &&
            fake->applied->endpoint == plan.endpoint &&
            fake->applied->mtu == plan.mtu &&
            fake->applied->routes.size() == 2U,
        "userspace network mapping lost security-critical fields");
}

void foreignNamesFailClosed()
{
    auto policy = configuration();
    policy.interfaceName = "rbwg0";
    expect(
        !isValidLinuxUserspaceHostNetworkConfiguration(policy),
        "WireGuard interface accepted as userspace network owner");
    policy.interfaceName = "foreign0";
    expect(
        !isValidLinuxUserspaceHostNetworkConfiguration(policy),
        "foreign interface accepted as userspace network owner");
}

void negotiatedInterfaceAddressesCanRemainEngineOwned()
{
    LinuxUserspaceHostNetworkConfiguration policy{
        .interfaceName = "rbov0",
        .firewallMark = 51803U,
        .routingTable = 51803U,
        .configureInterfaceAddresses = false,
        .interfaceAddresses = {},
        .dnsServers = {ipv4({1U, 1U, 1U, 1U})},
        .routes = {
            {.address = ipv4({0U, 0U, 0U, 0U}), .prefixLength = 0U},
        },
    };
    expect(
        isValidLinuxUserspaceHostNetworkConfiguration(policy),
        "engine-owned negotiated address policy was rejected");
    auto fake = std::make_shared<FakeNetwork>();
    LinuxUserspaceNetworkConfigurationApi api(policy, fake);
    auto plan = tunnelPlan();
    plan.guardId = "openvpn";
    plan.interfaceName = "rbov0";
    plan.transport = LinuxUserspaceEndpointTransport::Udp;
    plan.endpoint.port = 1194U;
    plan.mtu = 1400U;
    expect(api.apply(plan), "OpenVPN host network mapping failed");
    expect(
        fake->applied && !fake->applied->configureInterfaceAddresses &&
            fake->applied->interfaceAddresses.empty() &&
            fake->applied->routes.size() == 1U,
        "OpenVPN host network attempted to own negotiated addresses");

    policy.configureInterfaceAddresses = true;
    expect(
        !isValidLinuxUserspaceHostNetworkConfiguration(policy),
        "empty host-owned address set was accepted");
}

} // namespace

int main()
{
    try {
        mappingIsExactAndIdempotent();
        foreignNamesFailClosed();
        negotiatedInterfaceAddressesCanRemainEngineOwned();
    } catch (const std::exception& error) {
        std::cerr << "Linux userspace network configuration test failed: "
                  << error.what() << '\n';
        return 1;
    }
    std::cout << "Linux userspace network configuration tests passed\n";
    return 0;
}
