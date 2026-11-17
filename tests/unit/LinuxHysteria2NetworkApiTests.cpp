#include "agent/linux/LinuxHysteria2NetworkApi.h"
#include "agent/linux/LinuxNetworkConfigurationApi.h"

#include <array>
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

LinuxUserspaceTunnelPlan tunnelPlan()
{
    return {
        .guardId = "hy2",
        .interfaceName = "DevourHy2",
        .endpoint = {
            .address = {.family = WireGuardAddressFamily::Ipv4,
                        .bytes = {203U, 0U, 113U, 9U}},
            .port = 443U,
        },
        .transport = LinuxUserspaceEndpointTransport::Udp,
        .mtu = 1400U,
    };
}

struct Operation {
    bool succeeds{true};
    bool throws{false};
};

template <typename Interface>
class FakeApi final : public Interface {
public:
    FakeApi(std::string label, std::vector<std::string>& events)
        : label_(std::move(label)), events_(events) {}

    bool apply(const LinuxUserspaceTunnelPlan& plan) override
    {
        return invoke("apply", plan, applyOperation);
    }
    bool observe(const LinuxUserspaceTunnelPlan& plan) override
    {
        return invoke("observe", plan, observeOperation);
    }
    bool remove(const LinuxUserspaceTunnelPlan& plan) override
    {
        return invoke("remove", plan, removeOperation);
    }

    Operation applyOperation;
    Operation observeOperation;
    Operation removeOperation;
    std::vector<LinuxUserspaceTunnelPlan> plans;

private:
    bool invoke(const std::string& operation, const LinuxUserspaceTunnelPlan& plan,
                const Operation& behavior)
    {
        events_.push_back(label_ + "." + operation);
        plans.push_back(plan);
        if (behavior.throws) {
            throw std::runtime_error("injected failure");
        }
        return behavior.succeeds;
    }

    std::string label_;
    std::vector<std::string>& events_;
};

struct Fixture {
    std::vector<std::string> events;
    std::shared_ptr<FakeApi<ILinuxUserspaceNetworkApi>> routes =
        std::make_shared<FakeApi<ILinuxUserspaceNetworkApi>>("routes", events);
    std::shared_ptr<FakeApi<ILinuxHysteria2DnsApi>> dns =
        std::make_shared<FakeApi<ILinuxHysteria2DnsApi>>("dns", events);
    LinuxHysteria2NetworkApi api{routes, dns};
};

void exactPlanAndTransactionalOrdering()
{
    Fixture fixture;
    const auto plan = tunnelPlan();
    expect(fixture.api.apply(plan), "valid Hy2 plan failed");
    expect(fixture.events == std::vector<std::string>{
        "routes.apply", "routes.observe", "dns.apply", "routes.observe", "dns.observe"},
        "routes were not validated before DNS or both resources were not read back");
    expect(fixture.api.observe(plan) && fixture.api.remove(plan), "observe/cleanup failed");
    for (const auto& captured : fixture.routes->plans) {
        expect(captured == plan, "dynamic route plan was synthesized or modified");
    }
    for (const auto& captured : fixture.dns->plans) {
        expect(captured == plan, "DNS was not bound to the exact Hy2 plan");
    }
    expect(fixture.events[fixture.events.size() - 2U] == "dns.remove" &&
        fixture.events.back() == "routes.remove", "cleanup did not remove DNS before routes");
}

void foreignAndMalformedPlansNeverReachNativeApis()
{
    Fixture fixture;
    std::vector<LinuxUserspaceTunnelPlan> invalid;
    for (const auto* name : {"rbwg0", "rbawg0", "rbxr0", "rbov0", "devourhy2", "DevourHy20", "lo", "1"}) {
        auto plan = tunnelPlan();
        plan.interfaceName = name;
        invalid.push_back(plan);
    }
    for (const auto* guard : {"xray", "openvpn", "HY2", "hy20", ""}) {
        auto plan = tunnelPlan();
        plan.guardId = guard;
        invalid.push_back(plan);
    }
    auto plan = tunnelPlan();
    plan.transport = LinuxUserspaceEndpointTransport::Tcp;
    invalid.push_back(plan);
    plan = tunnelPlan();
    plan.endpoint.port = 0U;
    invalid.push_back(plan);
    plan = tunnelPlan();
    plan.endpoint.address.bytes = {};
    invalid.push_back(plan);
    plan = tunnelPlan();
    plan.mtu = 0U;
    invalid.push_back(plan);
    for (const auto& candidate : invalid) {
        expect(!isValidLinuxHysteria2NetworkPlan(candidate) &&
            !fixture.api.apply(candidate) && !fixture.api.observe(candidate) &&
            !fixture.api.remove(candidate), "foreign or malformed plan was accepted");
    }
    expect(fixture.events.empty(), "invalid plan reached a native API");
    expect(!isCanonicalLinuxManagedTunnelInterfaceName("DevourHy2"),
        "Hy2 DNS broadened the shared kernel-managed route policy");
}

void applyFailuresRemainFailClosedAndLeaveRollbackToRuntime()
{
    for (const bool throws : {false, true}) {
        for (int stage = 0; stage < 4; ++stage) {
            Fixture fixture;
            Operation* operation = stage == 0 ? &fixture.routes->applyOperation :
                stage == 1 ? &fixture.routes->observeOperation :
                stage == 2 ? &fixture.dns->applyOperation : &fixture.dns->observeOperation;
            *operation = {.succeeds = false, .throws = throws};
            expect(!fixture.api.apply(tunnelPlan()), "failed dependency produced success");
            for (const auto& event : fixture.events) {
                expect(event != "routes.remove" && event != "dns.remove",
                    "apply withdrew resources before protected runtime cleanup");
            }
            if (stage < 2) {
                expect(fixture.dns->plans.empty(), "unverified routes allowed a DNS mutation");
            }
        }
    }
}

void observeChecksBothDependenciesWithoutMutation()
{
    for (const bool throws : {false, true}) {
        Fixture fixture;
        fixture.routes->observeOperation = {.succeeds = false, .throws = throws};
        expect(!fixture.api.observe(tunnelPlan()), "route observation failure ignored");
        expect(fixture.events == std::vector<std::string>{"routes.observe", "dns.observe"},
            "observe skipped DNS or mutated resources after a route failure");
    }
    Fixture fixture;
    fixture.dns->observeOperation.succeeds = false;
    expect(!fixture.api.observe(tunnelPlan()), "DNS observation failure ignored");
}

void cleanupAlwaysAttemptsBothAndIsIdempotent()
{
    for (const bool dnsFails : {false, true}) {
        for (const bool routesFail : {false, true}) {
            for (const bool throws : {false, true}) {
                Fixture fixture;
                fixture.dns->removeOperation = {.succeeds = !dnsFails, .throws = dnsFails && throws};
                fixture.routes->removeOperation = {.succeeds = !routesFail, .throws = routesFail && throws};
                expect(fixture.api.remove(tunnelPlan()) == (!dnsFails && !routesFail),
                    "cleanup result did not retain both resource failures");
                expect(fixture.events == std::vector<std::string>{"dns.remove", "routes.remove"},
                    "cleanup skipped the other resource after a failure");
                fixture.dns->removeOperation = {};
                fixture.routes->removeOperation = {};
                expect(fixture.api.remove(tunnelPlan()) && fixture.api.remove(tunnelPlan()),
                    "protected cleanup retry was not idempotent");
            }
        }
    }
}

void dnsPolicyIsPinnedNumericAndDependenciesAreRequired()
{
    const auto servers = linuxHysteria2DnsServers();
    expect(servers.size() == 1U,
        "IPv4-only Hy2 exit advertised an unusable IPv6 DNS resolver");
    expect(servers[0].family == WireGuardAddressFamily::Ipv4 &&
        servers[0].bytes == std::array<std::uint8_t, 16U>{1U, 1U, 1U, 1U},
        "IPv4 DNS policy is not the pinned numeric address");
    Fixture fixture;
    for (const bool omitRoutes : {false, true}) {
        bool rejected = false;
        try {
            LinuxHysteria2NetworkApi invalid(
                omitRoutes ? nullptr : fixture.routes, omitRoutes ? fixture.dns : nullptr);
        } catch (const std::invalid_argument&) {
            rejected = true;
        }
        expect(rejected, "a missing native dependency was accepted");
    }
}

} // namespace

int main()
{
    try {
        exactPlanAndTransactionalOrdering();
        foreignAndMalformedPlansNeverReachNativeApis();
        applyFailuresRemainFailClosedAndLeaveRollbackToRuntime();
        observeChecksBothDependenciesWithoutMutation();
        cleanupAlwaysAttemptsBothAndIsIdempotent();
        dnsPolicyIsPinnedNumericAndDependenciesAreRequired();
    } catch (const std::exception& error) {
        std::cerr << "Linux Hysteria2 network API test failed: " << error.what() << '\n';
        return 1;
    }
    std::cout << "Linux Hysteria2 network API tests passed (6 groups)\n";
    return 0;
}
