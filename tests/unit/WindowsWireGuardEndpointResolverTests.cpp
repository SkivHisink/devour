#include "agent/windows/WindowsWireGuardEndpointResolver.h"

#define NOMINMAX
#include <winsock2.h>
#include <windows.h>
#include <ipifcons.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <iostream>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using devour::agent::IWindowsWireGuardEndpointResolutionApi;
using devour::agent::MaximumWindowsWireGuardEndpointAddresses;
using devour::agent::WindowsWireGuardEndpointResolver;
using devour::agent::WindowsWireGuardEndpointResolverConfiguration;
using devour::agent::WindowsWireGuardEndpointRoute;
using devour::agent::WindowsWireGuardEndpointInterface;
using devour::agent::WindowsWireGuardInterfaceLookup;
using devour::agent::WireGuardAddressFamily;
using devour::agent::WireGuardIpAddress;

void expect(
    const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] WireGuardIpAddress ipv4(
    const std::uint8_t last)
{
    WireGuardIpAddress address{
        .family = WireGuardAddressFamily::Ipv4,
    };
    address.bytes[0] = 203U;
    address.bytes[1] = 0U;
    address.bytes[2] = 113U;
    address.bytes[3] = last;
    return address;
}

[[nodiscard]] WireGuardIpAddress ipv6(
    const std::uint8_t last)
{
    WireGuardIpAddress address{
        .family = WireGuardAddressFamily::Ipv6,
    };
    address.bytes[0] = 0x20U;
    address.bytes[1] = 0x01U;
    address.bytes[2] = 0x0dU;
    address.bytes[3] = 0xb8U;
    address.bytes[15] = last;
    return address;
}

[[nodiscard]] WindowsWireGuardEndpointResolverConfiguration configuration()
{
    WindowsWireGuardEndpointResolverConfiguration result;
    result.excludedAdapterGuids = {
        {
            0x10U,
            0x32U,
            0x54U,
            0x76U,
            0x98U,
            0xbaU,
            0xdcU,
            0xfeU,
            0x01U,
            0x23U,
            0x45U,
            0x67U,
            0x89U,
            0xabU,
            0xcdU,
            0xefU,
        },
    };
    return result;
}

class FakeDnsQueries final : public devour::agent::IWindowsEndpointDnsQueryApi {
public:
    using Result = devour::agent::WindowsEndpointDnsQueryResult;
    using Status = devour::agent::WindowsEndpointDnsQueryStatus;
    struct Completion {
        std::optional<std::chrono::milliseconds> at;
        Result answer{.status = Status::Failure};
        bool submitted{true};
    };
    struct Wait {
        std::vector<WireGuardAddressFamily> pending;
        std::chrono::milliseconds timeout;
    };
    std::array<Completion, 2U> completions;
    std::vector<Wait> waits;
    std::vector<WireGuardAddressFamily> started;
    std::vector<WireGuardAddressFamily> canceled;
    std::chrono::milliseconds elapsed{0};
    bool reportTimeoutAtCompletion{false};

    static std::size_t index(const WireGuardAddressFamily family)
    { return family == WireGuardAddressFamily::Ipv4 ? 0U : 1U; }
    bool start(std::string_view, const WireGuardAddressFamily family) noexcept override
    { started.push_back(family); return completions[index(family)].submitted; }
    Result result(const WireGuardAddressFamily family) noexcept override
    {
        const auto& completion = completions[index(family)];
        return completion.at && elapsed >= *completion.at ? completion.answer : Result{};
    }
    bool waitForAny(const std::span<const WireGuardAddressFamily> pending,
        const std::chrono::milliseconds timeout) noexcept override
    {
        waits.push_back({{pending.begin(), pending.end()}, timeout});
        std::optional<std::chrono::milliseconds> first;
        for (const auto family : pending) {
            const auto at = completions[index(family)].at;
            if (at && *at >= elapsed && *at <= elapsed + timeout && (!first || *at < *first)) first = at;
        }
        if (!first) { elapsed += timeout; return false; }
        elapsed = *first;
        return !reportTimeoutAtCompletion;
    }
    std::chrono::steady_clock::time_point now() const noexcept override
    { return std::chrono::steady_clock::time_point{} + elapsed; }
    void cancelPending() noexcept override
    {
        for (const auto family : started) {
            const auto& completion = completions[index(family)];
            if (completion.submitted && (!completion.at || *completion.at > elapsed)) canceled.push_back(family);
        }
    }
};

void nativeDnsFirstFamilySuccessDoesNotWaitForSibling()
{
    using Status = FakeDnsQueries::Status;
    using namespace std::chrono_literals;
    for (const auto family : {WireGuardAddressFamily::Ipv4, WireGuardAddressFamily::Ipv6}) {
        for (const bool siblingFailed : {false, true}) {
            FakeDnsQueries api;
            const auto index = FakeDnsQueries::index(family);
            const auto address = family == WireGuardAddressFamily::Ipv4 ? ipv4(10U) : ipv6(1U);
            api.completions[index] = {.at = 25ms, .answer = {.status = Status::Success, .addresses = {address}}};
            if (siblingFailed) api.completions[1U - index] = {.at = 0ms, .answer = {.status = Status::Failure}};
            const auto answer = devour::agent::resolveWindowsEndpointDns(api, "wg-enx-01.example.net", 2000ms);
            expect(answer == std::optional<std::vector<WireGuardIpAddress>>{{address}} &&
                api.elapsed == 25ms && api.waits.size() == 1U && api.waits.front().timeout == 2000ms,
                "native DNS discarded the first usable family or waited for its failing/pending sibling");
            expect(siblingFailed ? api.canceled.empty() : api.canceled.size() == 1U,
                "native DNS failed to cancel only the pending losing query");
            expect(api.waits.front().pending.size() == (siblingFailed ? 1U : 2U),
                "native wait included a completed failing family");
        }
    }
}

void nativeDnsUsesOneBudgetAndObservesDeadlineCompletion()
{
    using Status = FakeDnsQueries::Status;
    using namespace std::chrono_literals;
    FakeDnsQueries failures;
    failures.completions[0] = {.at = 10ms, .answer = {.status = Status::Failure}};
    failures.completions[1] = {.at = 20ms, .answer = {.status = Status::Failure}};
    expect(!devour::agent::resolveWindowsEndpointDns(failures, "wg-enx-01.example.net", 2000ms) &&
        failures.elapsed == 20ms && failures.waits.size() == 2U && failures.waits[1].timeout == 1990ms,
        "DNS failure path restarted the shared timeout budget or retained completed failure events");
    FakeDnsQueries timeout;
    expect(!devour::agent::resolveWindowsEndpointDns(timeout, "wg-enx-01.example.net", 2000ms) &&
        timeout.elapsed == 2000ms && timeout.waits.size() == 1U && timeout.canceled.size() == 2U,
        "pending DNS families escaped the bounded timeout/cancellation");
    FakeDnsQueries boundary;
    boundary.completions[0] = {.at = 2000ms, .answer = {.status = Status::Success, .addresses = {ipv4(10U)}}};
    boundary.reportTimeoutAtCompletion = true;
    expect(devour::agent::resolveWindowsEndpointDns(boundary, "wg-enx-01.example.net", 2000ms) ==
        std::optional<std::vector<WireGuardIpAddress>>{{ipv4(10U)}} && boundary.canceled.size() == 1U,
        "completion concurrent with wait timeout discarded a usable A answer");
}

void nativeDnsSubmissionFailureAndMalformedSiblingAreIndependent()
{
    using Status = FakeDnsQueries::Status;
    using namespace std::chrono_literals;
    FakeDnsQueries submission;
    submission.completions[0].submitted = false;
    submission.completions[1] = {.at = 30ms, .answer = {.status = Status::Success, .addresses = {ipv6(1U)}}};
    expect(devour::agent::resolveWindowsEndpointDns(submission, "wg-enx-01.example.net", 2000ms) ==
        std::optional<std::vector<WireGuardIpAddress>>{{ipv6(1U)}} && submission.waits.front().pending.size() == 1U,
        "one DNS submission failure suppressed the other family's success");
    FakeDnsQueries malformed;
    malformed.completions[0] = {.at = 0ms, .answer = {.status = Status::Success, .addresses = {ipv4(10U), ipv4(10U)}}};
    malformed.completions[1] = {.at = 0ms, .answer = {.status = Status::Success, .addresses = {ipv6(1U)}}};
    expect(devour::agent::resolveWindowsEndpointDns(malformed, "wg-enx-01.example.net", 2000ms) ==
        std::optional<std::vector<WireGuardIpAddress>>{{ipv6(1U)}} && malformed.waits.empty(),
        "malformed DNS sibling destroyed an independently valid completed family");
    FakeDnsQueries both;
    both.completions[0] = {.at = 25ms, .answer = {.status = Status::Success, .addresses = {ipv4(10U)}}};
    both.completions[1] = {.at = 25ms, .answer = {.status = Status::Success, .addresses = {ipv6(1U)}}};
    expect(devour::agent::resolveWindowsEndpointDns(both, "wg-enx-01.example.net", 2000ms) ==
        std::optional<std::vector<WireGuardIpAddress>>{{ipv4(10U), ipv6(1U)}} && both.elapsed == 25ms,
        "simultaneously completed DNS families were not combined deterministically");
}

class FakeApi final : public IWindowsWireGuardEndpointResolutionApi {
public:
    [[nodiscard]] WindowsWireGuardInterfaceLookup interfaceForGuid(
        const std::array<std::uint8_t, 16>& guid) noexcept override
    {
        events.emplace_back("interface");
        observedGuid = guid;
        observedGuids.push_back(guid);
        const auto found = std::ranges::find(
            interfaceLookups, guid, &GuidLookup::guid);
        return found == interfaceLookups.end() ? interfaceLookup
                                               : found->lookup;
    }

    [[nodiscard]] std::optional<std::vector<WireGuardIpAddress>> resolveFresh(
        const std::string_view hostname,
        const std::chrono::milliseconds timeout) noexcept override
    {
        events.emplace_back("dns");
        hostnames.emplace_back(hostname);
        timeouts.push_back(timeout);
        if (nextDns >= dnsResults.size()) {
            return std::nullopt;
        }
        return dnsResults[nextDns++];
    }

    [[nodiscard]] std::optional<std::vector<WireGuardIpAddress>> resolveFreshRoutable(
        const std::string_view hostname, const std::chrono::milliseconds timeout,
        const std::function<bool(const WireGuardIpAddress&)>& acceptsAddress) noexcept override
    {
        return asynchronousDns ? devour::agent::resolveWindowsEndpointDns(
            *asynchronousDns, hostname, timeout, acceptsAddress) : resolveFresh(hostname, timeout);
    }

    [[nodiscard]] std::optional<WindowsWireGuardEndpointRoute> bestRoute(
        const WireGuardIpAddress& address) noexcept override
    {
        events.emplace_back("route-global");
        for (const auto& route : routes) {
            if (route.address == address) {
                return route;
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] std::optional<WindowsWireGuardEndpointRoute>
    bestRouteExcluding(
        const WireGuardIpAddress& address,
        const std::span<const std::uint64_t> excludedInterfaceLuids) noexcept
        override
    {
        events.emplace_back("route");
        observedRouteExclusions.emplace_back(
            excludedInterfaceLuids.begin(), excludedInterfaceLuids.end());
        const auto& candidates = routesExcluding.empty()
                                     ? routes
                                     : routesExcluding;
        for (const auto& route : candidates) {
            const auto uplink = std::ranges::find(
                interfaces, route.interfaceLuid,
                &WindowsWireGuardEndpointInterface::interfaceLuid);
            if (route.address == address &&
                std::ranges::find(
                    excludedInterfaceLuids, route.interfaceLuid) ==
                    excludedInterfaceLuids.end() &&
                (uplink == interfaces.end() ||
                 devour::agent::isAvailableWindowsWireGuardEndpointInterface(
                     *uplink, excludedInterfaceLuids))) {
                return route;
            }
        }
        return std::nullopt;
    }

    struct GuidLookup {
        std::array<std::uint8_t, 16> guid{};
        WindowsWireGuardInterfaceLookup lookup;
    };

    WindowsWireGuardInterfaceLookup interfaceLookup{
        .reliable = true,
    };
    std::shared_ptr<FakeDnsQueries> asynchronousDns;
    std::vector<GuidLookup> interfaceLookups;
    std::vector<std::array<std::uint8_t, 16>> observedGuids;
    std::vector<std::optional<std::vector<WireGuardIpAddress>>> dnsResults;
    std::vector<WindowsWireGuardEndpointRoute> routes;
    std::vector<WindowsWireGuardEndpointRoute> routesExcluding;
    std::vector<WindowsWireGuardEndpointInterface> interfaces;
    std::vector<std::string> events;
    std::vector<std::string> hostnames;
    std::vector<std::chrono::milliseconds> timeouts;
    std::array<std::uint8_t, 16> observedGuid{};
    std::vector<std::vector<std::uint64_t>> observedRouteExclusions;
    std::size_t nextDns{0U};
};

void firstDnsSuccessMustHaveAnAvailableNonOwnedRoute()
{
    using namespace std::chrono_literals;
    using Status = FakeDnsQueries::Status;
    for (const bool ipv6Routable : {false, true}) {
        auto api = std::make_shared<FakeApi>();
        api->asynchronousDns = std::make_shared<FakeDnsQueries>();
        auto& dns = *api->asynchronousDns;
        dns.completions[0] = {.at = 20ms, .answer = {.status = Status::Success, .addresses = {ipv4(10U)}}};
        dns.completions[1] = {.at = 5ms, .answer = {.status = Status::Success, .addresses = {ipv6(1U)}}};
        api->routes = {{.address = ipv4(10U), .interfaceLuid = 100U, .effectiveMetric = 10U}};
        if (ipv6Routable)
            api->routes.push_back({.address = ipv6(1U), .interfaceLuid = 100U, .effectiveMetric = 10U});
        WindowsWireGuardEndpointResolver resolver(configuration(), api);
        expect(resolver.resolve("wg-enx-01.example.net") ==
                std::optional<WireGuardIpAddress>{ipv6Routable ? ipv6(1U) : ipv4(10U)} &&
            dns.elapsed == (ipv6Routable ? 5ms : 20ms),
            "unroutable early AAAA cancelled usable A, or routable AAAA waited for A");
        expect(ipv6Routable ? dns.canceled == std::vector{WireGuardAddressFamily::Ipv4} : dns.canceled.empty(),
            "pending DNS sibling was cancelled before a routable family was found");
    }
    auto owned = std::make_shared<FakeApi>();
    owned->interfaceLookup = {.reliable = true, .interfaceLuid = 77U};
    owned->asynchronousDns = std::make_shared<FakeDnsQueries>();
    owned->asynchronousDns->completions[1] = {.at = 5ms,
        .answer = {.status = Status::Success, .addresses = {ipv6(1U)}}};
    owned->asynchronousDns->completions[0] = {.at = 20ms,
        .answer = {.status = Status::Success, .addresses = {ipv4(10U)}}};
    owned->routes = {{.address = ipv6(1U), .interfaceLuid = 77U, .effectiveMetric = 0U},
        {.address = ipv4(10U), .interfaceLuid = 100U, .effectiveMetric = 10U}};
    WindowsWireGuardEndpointResolver resolver(configuration(), owned);
    expect(resolver.resolve("wg-enx-01.example.net") == std::optional{ipv4(10U)} &&
        owned->asynchronousDns->elapsed == 20ms,
        "early DNS family routed only through an owned adapter cancelled the underlay family");
    FakeDnsQueries unreachable;
    unreachable.completions[1] = {.at = 5ms,
        .answer = {.status = Status::Success, .addresses = {ipv6(1U)}}};
    expect(!devour::agent::resolveWindowsEndpointDns(unreachable, "wg-enx-01.example.net", 250ms,
            [](const auto&) { return false; }) && unreachable.elapsed == 250ms &&
        unreachable.canceled == std::vector{WireGuardAddressFamily::Ipv4},
        "unroutable first answer restarted the shared budget or left its pending sibling alive");
}

void configurationIsStrict()
{
    auto valid = configuration();
    expect(devour::agent::isValidWindowsWireGuardEndpointResolverConfiguration(
               valid),
           "valid resolver configuration was rejected");

    auto zeroGuid = valid;
    zeroGuid.excludedAdapterGuids.front().fill(0U);
    expect(!devour::agent::isValidWindowsWireGuardEndpointResolverConfiguration(
               zeroGuid),
           "zero excluded-adapter GUID was accepted");

    auto noGuids = valid;
    noGuids.excludedAdapterGuids.clear();
    expect(!devour::agent::isValidWindowsWireGuardEndpointResolverConfiguration(
               noGuids),
           "resolver with nothing excluded was accepted");

    auto duplicateGuids = valid;
    duplicateGuids.excludedAdapterGuids.push_back(
        duplicateGuids.excludedAdapterGuids.front());
    expect(!devour::agent::isValidWindowsWireGuardEndpointResolverConfiguration(
               duplicateGuids),
           "duplicate excluded-adapter GUIDs were accepted");

    auto tooManyGuids = valid;
    for (std::size_t slot = 1U;
         slot <= devour::agent::MaximumWireGuardTunnelLegs;
         ++slot) {
        tooManyGuids.excludedAdapterGuids.push_back(
            devour::agent::wireGuardTunnelSlotGuid(
                valid.excludedAdapterGuids.front(), slot));
    }
    expect(!devour::agent::isValidWindowsWireGuardEndpointResolverConfiguration(
               tooManyGuids),
           "more excluded adapters than the pool can hold were accepted");

    auto shortTimeout = valid;
    shortTimeout.timeout = std::chrono::milliseconds(249);
    expect(!devour::agent::isValidWindowsWireGuardEndpointResolverConfiguration(
               shortTimeout),
           "unbounded short timeout was accepted");

    bool threw = false;
    try {
        WindowsWireGuardEndpointResolver resolver(zeroGuid,
                                                  std::make_shared<FakeApi>());
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    expect(threw, "invalid resolver constructor did not fail");
}

void selectionIsRouteAwareAndDeterministic()
{
    auto api = std::make_shared<FakeApi>();
    api->dnsResults = {
        std::vector<WireGuardIpAddress>{ipv6(1U), ipv4(20U), ipv4(10U)},
    };
    api->routes = {
        {
            .address = ipv6(1U),
            .interfaceLuid = 100U,
            .effectiveMetric = 5U,
        },
        {
            .address = ipv4(20U),
            .interfaceLuid = 101U,
            .effectiveMetric = 5U,
        },
        {
            .address = ipv4(10U),
            .interfaceLuid = 102U,
            .effectiveMetric = 10U,
        },
    };
    WindowsWireGuardEndpointResolver resolver(configuration(), api);
    expect(resolver.resolve("wg-enx-01.example.net") ==
               std::optional<WireGuardIpAddress>{ipv4(20U)},
           "route metric/family tie-break did not select one endpoint");
    expect(api->events ==
                   std::vector<std::string>{
                       "interface", "dns", "route", "route", "route"} &&
               api->observedGuid ==
                   configuration().excludedAdapterGuids.front() &&
               api->timeouts ==
                   std::vector<std::chrono::milliseconds>{
                       std::chrono::milliseconds(2000)},
           "resolver did not use the exact bounded native request");
}

void ownedAdapterRouteIsExcluded()
{
    auto api = std::make_shared<FakeApi>();
    api->interfaceLookup = {
        .reliable = true,
        .interfaceLuid = 42U,
    };
    api->dnsResults = {
        std::vector<WireGuardIpAddress>{ipv4(10U), ipv6(1U)},
    };
    api->routes = {
        {
            .address = ipv4(10U),
            .interfaceLuid = 42U,
            .effectiveMetric = 1U,
        },
        {
            .address = ipv6(1U),
            .interfaceLuid = 43U,
            .effectiveMetric = 20U,
        },
    };
    WindowsWireGuardEndpointResolver resolver(configuration(), api);
    expect(resolver.resolve("wg-enx-01.example.net") ==
               std::optional<WireGuardIpAddress>{ipv6(1U)},
           "owned WireGuard adapter route was not excluded");
}

// The warm-standby slot is ours too. A route through it is a route through our
// own tunnel, and resolving the endpoint that way is the covert-leak case.
void everyOwnedSlotIsExcluded()
{
    auto configured = configuration();
    const auto pinned = configured.excludedAdapterGuids.front();
    configured.excludedAdapterGuids.push_back(
        devour::agent::wireGuardTunnelSlotGuid(pinned, 1U));

    auto api = std::make_shared<FakeApi>();
    api->interfaceLookups = {
        {.guid = pinned, .lookup = {.reliable = true, .interfaceLuid = 42U}},
        {
            .guid = configured.excludedAdapterGuids.back(),
            .lookup = {.reliable = true, .interfaceLuid = 43U},
        },
    };
    api->dnsResults = {
        std::vector<WireGuardIpAddress>{ipv4(10U), ipv6(1U), ipv4(20U)},
    };
    api->routes = {
        {.address = ipv4(10U), .interfaceLuid = 42U, .effectiveMetric = 1U},
        {.address = ipv6(1U), .interfaceLuid = 43U, .effectiveMetric = 2U},
        {.address = ipv4(20U), .interfaceLuid = 44U, .effectiveMetric = 20U},
    };
    WindowsWireGuardEndpointResolver resolver(configured, api);
    expect(resolver.resolve("wg-enx-01.example.net") ==
               std::optional<WireGuardIpAddress>{ipv4(20U)},
           "a route through the second owned adapter was accepted");
    expect(api->observedGuids == configured.excludedAdapterGuids,
           "the resolver did not ask about every owned slot");

    // One unanswerable slot means we cannot prove a route avoids our own
    // adapters, so there is no endpoint to return.
    auto unreliable = std::make_shared<FakeApi>();
    unreliable->interfaceLookups = api->interfaceLookups;
    unreliable->interfaceLookups.back().lookup.reliable = false;
    unreliable->dnsResults = api->dnsResults;
    unreliable->routes = api->routes;
    WindowsWireGuardEndpointResolver strict(configured, unreliable);
    expect(!strict.resolve("wg-enx-01.example.net").has_value() &&
               std::ranges::find(unreliable->events, "dns") ==
                   unreliable->events.end(),
           "an unreliable slot lookup still reached DNS");
}

void physicalRouteCanBeUsedWhenGlobalRouteUsesOwnedAdapter()
{
    auto configured = configuration();
    const auto pinned = configured.excludedAdapterGuids.front();
    configured.excludedAdapterGuids.push_back(
        devour::agent::wireGuardTunnelSlotGuid(pinned, 1U));

    auto api = std::make_shared<FakeApi>();
    api->interfaceLookups = {
        {.guid = pinned, .lookup = {.reliable = true, .interfaceLuid = 42U}},
        {
            .guid = configured.excludedAdapterGuids.back(),
            .lookup = {.reliable = true, .interfaceLuid = 43U},
        },
    };
    api->dnsResults = {
        std::vector<WireGuardIpAddress>{ipv4(10U)},
    };
    api->routes = {
        {.address = ipv4(10U), .interfaceLuid = 42U, .effectiveMetric = 1U},
    };
    api->routesExcluding = {
        {.address = ipv4(10U), .interfaceLuid = 77U, .effectiveMetric = 2U},
    };

    WindowsWireGuardEndpointResolver resolver(configured, api);
    expect(resolver.resolve("wg-enx-01.example.net") ==
               std::optional<WireGuardIpAddress>{ipv4(10U)},
           "physical endpoint route was rejected after global route used WG");
    expect(api->observedRouteExclusions ==
               std::vector<std::vector<std::uint64_t>>{{42U, 43U}},
           "resolver did not pass every owned interface to native routing");
    expect(std::ranges::find(api->events, "route-global") ==
               api->events.end(),
           "resolver used global route selection for a standby endpoint");
}

void unreliableOrUnboundedInputFailsClosed()
{
    {
        auto api = std::make_shared<FakeApi>();
        api->interfaceLookup.reliable = false;
        WindowsWireGuardEndpointResolver resolver(configuration(), api);
        expect(!resolver.resolve("wg-enx-01.example.net").has_value() &&
                   api->events == std::vector<std::string>{"interface"},
               "ambiguous interface lookup reached DNS");
    }
    {
        auto api = std::make_shared<FakeApi>();
        api->dnsResults = {
            std::vector<WireGuardIpAddress>(
                MaximumWindowsWireGuardEndpointAddresses + 1U, ipv4(10U)),
        };
        WindowsWireGuardEndpointResolver resolver(configuration(), api);
        expect(!resolver.resolve("wg-enx-01.example.net").has_value() &&
                   api->events == std::vector<std::string>{"interface", "dns"},
               "overlong DNS answer reached route selection");
    }
    {
        auto api = std::make_shared<FakeApi>();
        api->dnsResults = {
            std::vector<WireGuardIpAddress>{ipv4(10U), ipv4(10U)},
        };
        WindowsWireGuardEndpointResolver resolver(configuration(), api);
        expect(!resolver.resolve("wg-enx-01.example.net").has_value(),
               "duplicate DNS address was accepted");
    }
}

void availableUplinkHostnameResolution(const std::uint32_t interfaceType)
{
    for (const auto& address : {ipv4(10U), ipv6(1U)}) {
        auto api = std::make_shared<FakeApi>();
        api->dnsResults = {std::vector<WireGuardIpAddress>{address}};
        api->routes = {{.address = address,
                        .interfaceLuid = 77U,
                        .effectiveMetric = 20U}};
        api->interfaces = {{.interfaceLuid = 77U,
                            .interfaceType = interfaceType,
                            .operational = true}};
        WindowsWireGuardEndpointResolver resolver(configuration(), api);
        expect(resolver.resolve("wg-enx-01.example.net") ==
                   std::optional<WireGuardIpAddress>{address},
               "available WWAN/PPP hostname endpoint was rejected");
        expect(api->events ==
                   std::vector<std::string>{"interface", "dns", "route"},
               "hostname resolution bypassed the route exclusion policy");
    }
}

void wwanHostnameEndpointUsesAvailableRoute()
{
    availableUplinkHostnameResolution(IF_TYPE_WWANPP);
    availableUplinkHostnameResolution(IF_TYPE_WWANPP2);
}

void pppHostnameEndpointUsesAvailableRoute()
{
    availableUplinkHostnameResolution(IF_TYPE_PPP);
}

void availableUplinkStillExcludesOwnedDownAndLoopbackInterfaces()
{
    const std::array<std::uint64_t, 2U> owned{42U, 43U};
    for (const std::uint32_t type :
         {IF_TYPE_WWANPP, IF_TYPE_WWANPP2, IF_TYPE_PPP}) {
        expect(!devour::agent::isAvailableWindowsWireGuardEndpointInterface(
                   {.interfaceLuid = 42U, .interfaceType = type,
                    .operational = true}, owned) &&
                   !devour::agent::isAvailableWindowsWireGuardEndpointInterface(
                       {.interfaceLuid = 43U, .interfaceType = type,
                        .operational = true}, owned),
               "an owned slot was accepted as an available endpoint route");
        expect(!devour::agent::isAvailableWindowsWireGuardEndpointInterface(
                   {.interfaceLuid = 77U, .interfaceType = type,
                    .operational = false}, owned),
               "a down WWAN/PPP uplink was accepted");
    }
    expect(!devour::agent::isAvailableWindowsWireGuardEndpointInterface(
               {.interfaceLuid = 0U, .interfaceType = IF_TYPE_PPP,
                .operational = true}, owned) &&
               !devour::agent::isAvailableWindowsWireGuardEndpointInterface(
                   {.interfaceLuid = 77U,
                    .interfaceType = IF_TYPE_SOFTWARE_LOOPBACK,
                    .operational = true}, owned),
           "a zero-LUID or loopback endpoint route was accepted");

    auto api = std::make_shared<FakeApi>();
    api->interfaceLookup = {.reliable = true, .interfaceLuid = owned.front()};
    api->dnsResults = {std::vector<WireGuardIpAddress>{ipv4(10U)}};
    api->routes = {
        {.address = ipv4(10U), .interfaceLuid = owned.front(),
         .effectiveMetric = 1U},
        {.address = ipv4(10U), .interfaceLuid = 77U, .effectiveMetric = 20U},
    };
    api->interfaces = {
        {.interfaceLuid = owned.front(), .interfaceType = IF_TYPE_PPP,
         .operational = true},
        {.interfaceLuid = 77U, .interfaceType = IF_TYPE_PPP,
         .operational = true},
    };
    WindowsWireGuardEndpointResolver resolver(configuration(), api);
    expect(resolver.resolve("wg-enx-01.example.net") ==
               std::optional<WireGuardIpAddress>{ipv4(10U)} &&
               api->observedRouteExclusions ==
                   std::vector<std::vector<std::uint64_t>>{{owned.front()}},
           "available uplink lookup did not exclude the owned tunnel");
}

void hostnameAndAddressPolicyFailClosed()
{
    auto api = std::make_shared<FakeApi>();
    WindowsWireGuardEndpointResolver resolver(configuration(), api);
    expect(!resolver.resolve("WG.example.net").has_value() &&
               api->events.empty(),
           "non-canonical hostname reached native DNS");

    WireGuardIpAddress linkLocal = ipv4(10U);
    linkLocal.bytes[0] = 169U;
    linkLocal.bytes[1] = 254U;
    api->dnsResults = {
        std::vector<WireGuardIpAddress>{linkLocal},
    };
    expect(!resolver.resolve("wg-enx-01.example.net").has_value() &&
               api->events == std::vector<std::string>{"interface", "dns"},
           "link-local endpoint reached route selection");
}

void everyAttemptResolvesFresh()
{
    auto api = std::make_shared<FakeApi>();
    api->dnsResults = {
        std::vector<WireGuardIpAddress>{ipv4(10U)},
        std::vector<WireGuardIpAddress>{ipv4(11U)},
    };
    api->routes = {
        {
            .address = ipv4(10U),
            .interfaceLuid = 100U,
            .effectiveMetric = 10U,
        },
        {
            .address = ipv4(11U),
            .interfaceLuid = 100U,
            .effectiveMetric = 10U,
        },
    };
    WindowsWireGuardEndpointResolver resolver(configuration(), api);
    expect(resolver.resolve("wg-enx-01.example.net") ==
                   std::optional<WireGuardIpAddress>{ipv4(10U)} &&
               resolver.resolve("wg-enx-01.example.net") ==
                   std::optional<WireGuardIpAddress>{ipv4(11U)} &&
               api->hostnames.size() == 2U,
           "resolver cached an endpoint across activation attempts");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"first routable DNS family with own adapter exclusion", firstDnsSuccessMustHaveAnAvailableNonOwnedRoute},
        {"native DNS first-family success ignores failing or pending sibling", nativeDnsFirstFamilySuccessDoesNotWaitForSibling},
        {"native DNS shared budget and deadline completion", nativeDnsUsesOneBudgetAndObservesDeadlineCompletion},
        {"native DNS submission and malformed sibling independence", nativeDnsSubmissionFailureAndMalformedSiblingAreIndependent},
        {"strict configuration", configurationIsStrict},
        {
            "route-aware deterministic selection",
            selectionIsRouteAwareAndDeterministic,
        },
        {"owned adapter exclusion", ownedAdapterRouteIsExcluded},
        {"every owned slot excluded", everyOwnedSlotIsExcluded},
        {
            "physical route despite owned global route",
            physicalRouteCanBeUsedWhenGlobalRouteUsesOwnedAdapter,
        },
        {
            "unreliable bounded input",
            unreliableOrUnboundedInputFailsClosed,
        },
        {"hostname and address policy", hostnameAndAddressPolicyFailClosed},
        {"fresh every attempt", everyAttemptResolvesFresh},
        {"WWAN active hostname endpoint", wwanHostnameEndpointUsesAvailableRoute},
        {"PPP active hostname endpoint", pppHostnameEndpointUsesAvailableRoute},
        {"available uplink excludes owned down and loopback",
         availableUplinkStillExcludesOwnedDownAndLoopbackInterfaces},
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
