#include "agent/linux/LinuxNetworkConfigurationApi.h"

#include <cstdint>
#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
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

[[nodiscard]] WireGuardIpAddress ipv4(
    const std::uint8_t a,
    const std::uint8_t b,
    const std::uint8_t c,
    const std::uint8_t d)
{
    WireGuardIpAddress value;
    value.bytes[0] = a;
    value.bytes[1] = b;
    value.bytes[2] = c;
    value.bytes[3] = d;
    return value;
}

[[nodiscard]] LinuxWireGuardNetworkPlan plan()
{
    LinuxWireGuardNetworkPlan value{
        .interfaceName = "rbwg0",
        .firewallMark = 51820U,
        .routingTable = 51820U,
        .listenPort = 51821U,
        .mtu = 1280U,
        .endpoint = {
            .address = ipv4(198U, 51U, 100U, 9U),
            .port = 51820U,
        },
        .interfaceAddresses = {{
            .address = ipv4(10U, 66U, 0U, 2U),
            .prefixLength = 32U,
        }},
        .dnsServers = {ipv4(1U, 1U, 1U, 1U)},
        .routes = {{
            .address = ipv4(0U, 0U, 0U, 0U),
            .prefixLength = 0U,
        }},
    };
    value.peerPublicKey.fill(0x22U);
    return value;
}

struct Behavior {
    bool apply{true};
    bool observe{true};
    bool remove{true};
    bool throwOnApply{false};
};

class FakeRoutes final : public ILinuxRouteConfigurationApi {
public:
    FakeRoutes(std::vector<std::string>& events, Behavior behavior = {})
        : events_(events), behavior_(behavior)
    {
    }

    bool apply(const LinuxWireGuardNetworkPlan&) override
    {
        events_.push_back("routes+");
        if (behavior_.throwOnApply) {
            throw std::runtime_error("routes apply");
        }
        return behavior_.apply;
    }
    bool observe(const LinuxWireGuardNetworkPlan&) override
    {
        events_.push_back("routes?");
        return behavior_.observe;
    }
    bool remove(const LinuxWireGuardNetworkPlan&) override
    {
        events_.push_back("routes-");
        return behavior_.remove;
    }

private:
    std::vector<std::string>& events_;
    Behavior behavior_;
};

class FakeDns final : public ILinuxDnsConfigurationApi {
public:
    FakeDns(std::vector<std::string>& events, Behavior behavior = {})
        : events_(events), behavior_(behavior)
    {
    }

    bool apply(const LinuxWireGuardNetworkPlan&) override
    {
        events_.push_back("dns+");
        if (behavior_.throwOnApply) {
            throw std::runtime_error("dns apply");
        }
        return behavior_.apply;
    }
    bool observe(const LinuxWireGuardNetworkPlan&) override
    {
        events_.push_back("dns?");
        return behavior_.observe;
    }
    bool remove(const LinuxWireGuardNetworkPlan&) override
    {
        events_.push_back("dns-");
        return behavior_.remove;
    }

private:
    std::vector<std::string>& events_;
    Behavior behavior_;
};

void constructorRejectsMissingDependency()
{
    std::vector<std::string> events;
    bool rejected = false;
    try {
        LinuxNetworkConfigurationApi value(
            nullptr, std::make_shared<FakeDns>(events));
        static_cast<void>(value);
    } catch (const std::invalid_argument&) {
        rejected = true;
    }
    expect(rejected, "missing route dependency was accepted");
}

void applyObservesExactState()
{
    std::vector<std::string> events;
    LinuxNetworkConfigurationApi value(
        std::make_shared<FakeRoutes>(events),
        std::make_shared<FakeDns>(events));
    expect(value.apply(plan()), "valid composition apply failed");
    expect(
        events == std::vector<std::string>{
            "routes+", "dns+", "routes?", "dns?"},
        "apply did not verify both native layers in order");
}

void dnsFailureRollsBackBothLayers()
{
    std::vector<std::string> events;
    Behavior dns;
    dns.apply = false;
    LinuxNetworkConfigurationApi value(
        std::make_shared<FakeRoutes>(events),
        std::make_shared<FakeDns>(events, dns));
    expect(!value.apply(plan()), "DNS failure was accepted");
    expect(
        events == std::vector<std::string>{
            "routes+", "dns+", "dns-", "routes-"},
        "DNS failure did not roll back both layers");
}

void exceptionRollsBackFailClosed()
{
    std::vector<std::string> events;
    Behavior dns;
    dns.throwOnApply = true;
    LinuxNetworkConfigurationApi value(
        std::make_shared<FakeRoutes>(events),
        std::make_shared<FakeDns>(events, dns));
    expect(!value.apply(plan()), "DNS exception was accepted");
    expect(
        events == std::vector<std::string>{
            "routes+", "dns+", "dns-", "routes-"},
        "exception path did not attempt complete rollback");
}

void removeAttemptsBothLayers()
{
    std::vector<std::string> events;
    Behavior dns;
    dns.remove = false;
    LinuxNetworkConfigurationApi value(
        std::make_shared<FakeRoutes>(events),
        std::make_shared<FakeDns>(events, dns));
    expect(!value.remove(plan()), "partial removal reported success");
    expect(
        events == std::vector<std::string>{"dns-", "routes-"},
        "removal stopped before attempting both layers");
}

void invalidPlanStopsBeforeAdapters()
{
    std::vector<std::string> events;
    LinuxNetworkConfigurationApi value(
        std::make_shared<FakeRoutes>(events),
        std::make_shared<FakeDns>(events));
    auto invalid = plan();
    invalid.firewallMark = 0U;
    expect(!value.apply(invalid), "invalid plan was applied");
    expect(events.empty(), "invalid plan reached native adapters");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"missing dependency rejected", constructorRejectsMissingDependency},
        {"apply verifies exact layers", applyObservesExactState},
        {"dns failure rolls back", dnsFailureRollsBackBothLayers},
        {"exception rolls back", exceptionRollsBackFailClosed},
        {"remove attempts both", removeAttemptsBothLayers},
        {"invalid plan stops early", invalidPlanStopsBeforeAdapters},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
