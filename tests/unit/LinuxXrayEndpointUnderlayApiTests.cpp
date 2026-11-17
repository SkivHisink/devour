#include "agent/linux/LinuxXrayEndpointUnderlayApi.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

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
    return {.family = WireGuardAddressFamily::Ipv6, .bytes = bytes};
}

ProtocolEndpoint hostnameEndpoint()
{
    return {
        .address = {.port = 443U},
        .hostname = "vpn.example.com",
    };
}

class FakeHostnameResolutionApi final :
    public ILinuxXrayHostnameResolutionApi {
public:
    std::optional<std::vector<WireGuardIpAddress>> resolveFresh(
        const std::string_view hostname) noexcept override
    {
        ++calls;
        received = std::string(hostname);
        return result;
    }

    std::optional<std::vector<WireGuardIpAddress>> result;
    std::string received;
    int calls{0};
};

class FakeBestRouteApi final : public ILinuxXrayBestRouteApi {
public:
    std::optional<LinuxXrayBestRoute> resolve(
        const WireGuardIpAddress& address) noexcept override
    {
        requested.push_back(address);
        const auto found = std::find_if(
            routes.begin(), routes.end(), [&](const auto& route) {
                return route.address == address;
            });
        return found == routes.end()
            ? std::nullopt
            : std::optional<LinuxXrayBestRoute>(*found);
    }

    std::vector<LinuxXrayBestRoute> routes;
    std::vector<WireGuardIpAddress> requested;
};

struct Fixture {
    Fixture()
        : hostname(std::make_shared<FakeHostnameResolutionApi>())
        , routes(std::make_shared<FakeBestRouteApi>())
        , api(hostname, routes)
    {
    }

    std::shared_ptr<FakeHostnameResolutionApi> hostname;
    std::shared_ptr<FakeBestRouteApi> routes;
    LinuxXrayEndpointUnderlayApi api;
};

void choosesTheBestFreshResolvedRouteDeterministically()
{
    Fixture fixture;
    const auto v4 = ipv4({203U, 0U, 113U, 9U});
    const auto v6 = ipv6({
        0x20U, 0x01U, 0x0dU, 0xb8U, 0U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U, 0U, 0U, 0U, 9U});
    fixture.hostname->result = std::vector{v6, v4};
    fixture.routes->routes = {
        {.address = v6,
         .interfaceName = "wlan0",
         .interfaceIndex = 3U,
         .effectiveMetric = 500U},
        {.address = v4,
         .interfaceName = "eth0",
         .interfaceIndex = 2U,
         .effectiveMetric = 100U},
    };

    const auto selected = fixture.api.resolve(hostnameEndpoint());
    expect(selected.has_value(), "valid hostname endpoint was not resolved");
    expect(
        selected->endpoint.address == v4 && selected->endpoint.port == 443U &&
            selected->interfaceName == "eth0" &&
            selected->interfaceIndex == 2U,
        "the lowest-metric fresh underlay route was not selected");
    expect(
        fixture.hostname->calls == 1 &&
            fixture.hostname->received == "vpn.example.com" &&
            fixture.routes->requested == std::vector{v6, v4},
        "endpoint selection did not inspect every fresh resolved address");
}

void literalAddressBypassesHostnameResolution()
{
    Fixture fixture;
    const auto literal = ipv4({198U, 51U, 100U, 7U});
    fixture.routes->routes = {{
        .address = literal,
        .interfaceName = "enp1s0",
        .interfaceIndex = 4U,
        .effectiveMetric = 25U,
    }};
    ProtocolEndpoint endpoint{
        .address = {.address = literal, .port = 8443U},
    };

    const auto selected = fixture.api.resolve(endpoint);
    expect(
        selected.has_value() && selected->endpoint.address == literal &&
            selected->endpoint.port == 8443U && fixture.hostname->calls == 0,
        "literal endpoint incorrectly used hostname resolution");
}

void rejectsAmbiguousOrOwnedResolution()
{
    Fixture fixture;
    const auto address = ipv4({203U, 0U, 113U, 11U});
    fixture.hostname->result = std::vector{address, address};
    fixture.routes->routes = {{
        .address = address,
        .interfaceName = "eth0",
        .interfaceIndex = 2U,
        .effectiveMetric = 10U,
    }};
    expect(
        !fixture.api.resolve(hostnameEndpoint()).has_value(),
        "duplicate DNS addresses were accepted");

    fixture.hostname->result = std::vector{address};
    fixture.routes->routes.front().interfaceName = "rbxr0";
    expect(
        !fixture.api.resolve(hostnameEndpoint()).has_value(),
        "the Xray-owned TUN was accepted as endpoint underlay");

    fixture.routes->routes.front().interfaceName = "eth0";
    fixture.routes->routes.front().address = ipv4({203U, 0U, 113U, 12U});
    expect(
        !fixture.api.resolve(hostnameEndpoint()).has_value(),
        "a best-route response for a different address was accepted");
}

void rejectsInvalidBoundsAndDependencies()
{
    const auto hostname = std::make_shared<FakeHostnameResolutionApi>();
    const auto routes = std::make_shared<FakeBestRouteApi>();
    bool missingHostnameRejected = false;
    bool missingRouteRejected = false;
    try {
        LinuxXrayEndpointUnderlayApi api(nullptr, routes);
    } catch (const std::invalid_argument&) {
        missingHostnameRejected = true;
    }
    try {
        LinuxXrayEndpointUnderlayApi api(hostname, nullptr);
    } catch (const std::invalid_argument&) {
        missingRouteRejected = true;
    }
    expect(
        missingHostnameRejected && missingRouteRejected,
        "missing endpoint resolver dependency was accepted");

    LinuxXrayEndpointUnderlayApi api(hostname, routes);
    hostname->result = std::vector<WireGuardIpAddress>(
        MaximumLinuxXrayEndpointAddresses + 1U,
        ipv4({203U, 0U, 113U, 1U}));
    expect(
        !api.resolve(hostnameEndpoint()).has_value(),
        "oversized hostname result set was accepted");

    auto endpoint = hostnameEndpoint();
    endpoint.address.port = 0U;
    expect(
        !api.resolve(endpoint).has_value(),
        "zero endpoint port was accepted");
}

} // namespace

int main()
{
    try {
        choosesTheBestFreshResolvedRouteDeterministically();
        literalAddressBypassesHostnameResolution();
        rejectsAmbiguousOrOwnedResolution();
        rejectsInvalidBoundsAndDependencies();
    } catch (const std::exception& error) {
        std::cerr << "Linux Xray endpoint underlay test failed: "
                  << error.what() << '\n';
        return 1;
    }
    std::cout << "Linux Xray endpoint underlay tests passed\n";
    return 0;
}
