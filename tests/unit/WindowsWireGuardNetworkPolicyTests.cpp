#include "agent/ProtocolConfiguration.h"
#include "agent/windows/WindowsWireGuardNetworkPolicy.h"
#include "agent/windows/WindowsPeriodicObservation.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"
#include "agent/windows/WindowsWireGuardNetworkJournal.h"
#include "agent/windows/WindowsAmneziaWireGuardRuntime.h"
#include "agent/windows/WindowsInverseDns.h"
#include "agent/windows/WindowsInversePolicyService.h"
#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"
#include "agent/windows/WindowsWireGuardRoutingRules.h"
#include "diagnostics/DiagnosticLog.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <latch>
#include <limits>
#include <map>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
#include <utility>
#include <vector>

namespace {

using devour::agent::IWindowsWireGuardNetworkApi;
using devour::agent::IWindowsWireGuardNetworkJournal;
using devour::agent::WindowsWireGuardNetworkJournalError;
using devour::agent::WindowsWireGuardNetworkJournal;
using devour::agent::WindowsWireGuardNetworkJournalLoad;
using devour::agent::WindowsWireGuardNetworkJournalRecord;
using devour::agent::WindowsWireGuardNetworkPlan;
using devour::agent::WindowsWireGuardNetworkPlanRole;
using devour::agent::WindowsWireGuardNetworkPolicy;
using devour::agent::WindowsWireGuardNetworkSnapshot;
using devour::agent::WindowsLanUnderlayCreateResult;
using devour::agent::WindowsLanUnderlayRoute;
using devour::agent::WindowsOwnedRouteCreateResult;
using devour::agent::WindowsOwnedRouteReceipt;
using devour::agent::WindowsRouteInterfaceGuid;
using devour::agent::WireGuardAddressFamily;
using devour::agent::WireGuardConfiguration;
using devour::agent::WireGuardEndpoint;
using devour::agent::WireGuardIpAddress;
using devour::agent::WireGuardIpPrefix;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] SecretBytes wireGuardPlaintext(
    const std::uint8_t privateMarker = 0x11U,
    const std::uint8_t dnsLast = 1U)
{
    using Json = nlohmann::json;
    const auto binary =
        [](std::vector<std::uint8_t> bytes) {
            return Json::binary(std::move(bytes));
        };
    const Json value = Json::array({
        1U,
        Json::array({
            binary(std::vector<std::uint8_t>(
                32U, privateMarker)),
            0U,
            Json::array({
                Json::array({
                    4U,
                    binary(std::vector<std::uint8_t>{
                        10U, 66U, 0U, 2U}),
                    32U,
                }),
            }),
            Json::array({
                Json::array({
                    4U,
                    binary(std::vector<std::uint8_t>{
                        1U, 1U, 1U, dnsLast}),
                }),
            }),
            1280U,
        }),
        Json::array({
            binary(std::vector<std::uint8_t>(32U, 0x22U)),
            binary(std::vector<std::uint8_t>(32U, 0x33U)),
            Json::array({
                4U,
                binary(std::vector<std::uint8_t>{
                    198U, 51U, 100U, 9U}),
                51820U,
            }),
            Json::array({
                Json::array({
                    4U,
                    binary(std::vector<std::uint8_t>(4U, 0U)),
                    0U,
                }),
                Json::array({
                    6U,
                    binary(std::vector<std::uint8_t>(16U, 0U)),
                    0U,
                }),
            }),
            25U,
        }),
    });
    return SecretBytes(Json::to_cbor(value));
}

[[nodiscard]] WireGuardConfiguration configuration(
    const std::uint8_t privateMarker = 0x11U,
    const std::uint8_t dnsLast = 1U)
{
    auto parsed =
        devour::agent::parseWireGuardConfigurationV1(
            wireGuardPlaintext(privateMarker, dnsLast));
    expect(parsed.parsed(), "test configuration invalid");
    return std::move(*parsed.configuration);
}

[[nodiscard]] std::string familySuffix(
    const WireGuardAddressFamily family)
{
    return family == WireGuardAddressFamily::Ipv4
        ? "4"
        : "6";
}

[[nodiscard]] WireGuardIpAddress ipv4(
    const std::uint8_t a, const std::uint8_t b,
    const std::uint8_t c, const std::uint8_t d)
{
    WireGuardIpAddress value;
    value.bytes[0] = a;
    value.bytes[1] = b;
    value.bytes[2] = c;
    value.bytes[3] = d;
    return value;
}

[[nodiscard]] WireGuardIpAddress ipv6(
    const std::array<std::uint8_t, 16>& bytes)
{
    WireGuardIpAddress value;
    value.family = WireGuardAddressFamily::Ipv6;
    value.bytes = bytes;
    return value;
}

[[nodiscard]] WireGuardConfiguration lanConfiguration(const std::uint8_t subnet)
{
    auto value = configuration();
    value.interfaceConfiguration.dnsServers.clear();
    value.peer.allowedNetworks = {
        {.address = ipv4(192U, 168U, subnet, 0U), .prefixLength = 24U},
        {.address = ipv4(10U, subnet, 0U, 0U), .prefixLength = 16U},
    };
    return value;
}

constexpr std::uint64_t BootstrapLuid =
    (std::numeric_limits<std::uint64_t>::max)() - 4U;

[[nodiscard]] WindowsLanUnderlayRoute underlayRoute(const WireGuardEndpoint& endpoint)
{
    return {.interfaceLuid = 43U, .destination = endpoint.address,
        .source = ipv4(192U, 168U, 1U, 23U),
        .nextHop = ipv4(192U, 168U, 1U, 1U), .metric = 17U};
}

class FakeNetworkApi
    : public IWindowsWireGuardNetworkApi {
public:
    bool setDirectLanChoice(const std::optional<WireGuardEndpoint>& endpoint) override
    { directLanChoices.push_back(endpoint); return directLanWorks; }
    bool directLanWorks{true};
    std::vector<std::optional<WireGuardEndpoint>> directLanChoices;
    [[nodiscard]] bool addStandbyProbeAddress(const std::uint64_t luid,
        const WireGuardIpPrefix& address) override { return addAddress(luid, address); }
    [[nodiscard]] bool standbyProbeRouteSafe(std::uint64_t, const WireGuardAddressFamily family) override
    { return standbySafe && family != unsafeProbeFamily && operation("probe-route-safe"); }
    [[nodiscard]] bool standbyProbeActiveRoutesPreferred(const std::uint64_t activeLuid,
        const std::uint64_t probeLuid, const std::vector<WireGuardIpPrefix>& routes) override
    {
        preferredActive = activeLuid; preferredProbe = probeLuid; preferredRoutes = routes;
        return activeRoutesPreferred && operation("probe-active-preferred");
    }
    bool activeRoutesPreferred{true};
    std::uint64_t preferredActive{0U}, preferredProbe{0U};
    std::vector<WireGuardIpPrefix> preferredRoutes;
    [[nodiscard]] WindowsOwnedRouteCreateResult createOwnedStandbyProbeRoute(const std::uint64_t luid,
        const WireGuardIpPrefix& route, const WindowsRouteInterfaceGuid& guid) override
    { probeRoutesCreated.push_back(route); return createOwnedRoute(luid, route, guid); }
    [[nodiscard]] bool finalizeOwnedStandbyProbeRoute(const std::uint64_t luid,
        const WireGuardIpPrefix& route, const WindowsRouteInterfaceGuid& guid) override
    { return finalizeOwnedRoute(luid, route, guid); }
    [[nodiscard]] bool removeOwnedStandbyProbeRoute(const std::uint64_t luid,
        const WireGuardIpPrefix& route, const WindowsRouteInterfaceGuid& guid) noexcept override
    { probeRoutesRemoved.push_back(route); return removeOwnedRoute(luid, route, guid); }
    [[nodiscard]] bool observePromotingStandbyProbe(const std::uint64_t luid,
        const WindowsWireGuardNetworkPlan& plan, const WindowsRouteInterfaceGuid& guid) override
    { return guid == currentRouteGuid && observe(luid, plan); }
    bool standbySafe{true};
    std::optional<WireGuardAddressFamily> unsafeProbeFamily;
    std::vector<WireGuardIpPrefix> probeRoutesCreated, probeRoutesRemoved;
    struct LanRouteCall {
        std::uint64_t luid;
        WireGuardIpPrefix route;
        std::optional<WireGuardIpAddress> gateway;
        [[nodiscard]] bool operator==(const LanRouteCall&) const noexcept = default;
    };

    explicit FakeNetworkApi(std::vector<std::string>& events)
        : events_(events)
    {
    }
    [[nodiscard]] std::optional<WindowsRouteInterfaceGuid> routeInterfaceGuid(std::uint64_t) noexcept override
    { return !failRouteGuidObservation && interfacePresence && *interfacePresence ? std::optional<WindowsRouteInterfaceGuid>{currentRouteGuid} : std::nullopt; }
    bool failRouteGuidObservation{false};
    [[nodiscard]] std::optional<bool> ownedRouteInterfaceExists(std::uint64_t, const WindowsRouteInterfaceGuid& guid) noexcept override
    { return interfacePresence ? std::optional<bool>{*interfacePresence && guid == currentRouteGuid} : std::nullopt; }

    [[nodiscard]] bool registerAgentManagedEndpoint(
        const std::uint64_t luid, const WireGuardEndpoint& endpoint) override
    {
        managedEndpointRegistrations.emplace_back(luid, endpoint);
        return operation("managed-register");
    }

    [[nodiscard]] bool installUserspaceLeakGuard(const std::uint64_t,
        const WireGuardEndpoint&, const bool endpointOnly) override
    { return operation(endpointOnly ? "userspace-endpoint-guard+" : "userspace-guard+"); }
    [[nodiscard]] bool observeUserspaceLeakGuard(const std::uint64_t,
        const WireGuardEndpoint&, const bool endpointOnly) override
    { return operation(endpointOnly ? "userspace-endpoint-guard-observe" : "userspace-guard-observe"); }

    [[nodiscard]] std::optional<WindowsLanUnderlayRoute> selectBypassUnderlay() override
    { return bypassUnderlay; }
    [[nodiscard]] WindowsLanUnderlayCreateResult addBypassRoute(
        const devour::agent::WindowsBypassRoute& route) override
    {
        bypassAttempts.push_back(route);
        return bypassAttempts.size() <= bypassCreateResults.size()
            ? bypassCreateResults[bypassAttempts.size() - 1U] : WindowsLanUnderlayCreateResult::Failure;
    }
    [[nodiscard]] bool removeBypassRoute(const devour::agent::WindowsBypassRoute& route) noexcept override
    { bypassRemoved.push_back(route); return true; }
    [[nodiscard]] bool observeBypassRoute(const devour::agent::WindowsBypassRoute&) override
    { return operation("bypass-observe"); }
    [[nodiscard]] bool setBypassPermits(std::uint64_t, const std::vector<WireGuardIpPrefix>& prefixes) override
    { ++bypassPermitCalls; bypassPermitted = prefixes; return operation("bypass-permits"); }
    void sweepBypassRoutes() noexcept override { ++bypassSweepCalls; }
    [[nodiscard]] bool setInversePolicy(const bool enabled,
        const std::vector<WireGuardIpPrefix>& prefixes) override
    {
        inverseEnabled = enabled; inversePrefixes = prefixes;
        return operation("inverse-guard");
    }

    [[nodiscard]] std::optional<bool> interfaceExists(
        const std::uint64_t) noexcept override
    {
        events_.push_back("interface-exists");
        return interfacePresence;
    }

    [[nodiscard]] bool installLeakGuard(
        const std::uint64_t,
        const WireGuardEndpoint&) override
    {
        return operation("guard+");
    }

    [[nodiscard]] bool removeLeakGuard(
        const std::uint64_t) noexcept override
    {
        return operation("guard-");
    }

    [[nodiscard]] bool installEndpointOnlyLeakGuard(
        const std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint,
        const bool endpointTcp = false) override
    {
        endpointGuardLuids.push_back(interfaceLuid);
        endpointGuardEndpoints.push_back(endpoint);
        endpointGuardTcp.push_back(endpointTcp);
        return operation("endpoint-guard+");
    }

    [[nodiscard]] bool observeEndpointOnlyLeakGuard(
        const std::uint64_t interfaceLuid,
        const WireGuardEndpoint& endpoint,
        const bool endpointTcp = false) override
    {
        endpointGuardObserveLuids.push_back(interfaceLuid);
        endpointGuardObserveEndpoints.push_back(endpoint);
        endpointGuardObserveTcp.push_back(endpointTcp);
        return operation("endpoint-guard-observe");
    }

    [[nodiscard]] bool installLanLeakGuard(const std::uint64_t interfaceLuid,
        const WindowsWireGuardNetworkPlan& plan) override
    {
        if (beforeLanGuard) beforeLanGuard();
        lanGuardLuids.push_back(interfaceLuid);
        lanGuardPlans.push_back(plan);
        return operation("lan-guard+");
    }

    [[nodiscard]] bool lanRoutesConflictFree(const std::uint64_t interfaceLuid,
        const std::vector<WireGuardIpPrefix>& routes) override
    {
        conflictLuid = interfaceLuid;
        conflictRoutes = routes;
        return operation("lan-conflicts") && lanConflictFree;
    }

    [[nodiscard]] std::optional<WindowsLanUnderlayRoute> selectLanUnderlay(
        const WireGuardEndpoint& endpoint,
        const std::vector<std::array<std::uint8_t, 16U>>& excluded) override
    {
        selectedEndpoint = endpoint;
        excludedAdapterGuids = excluded;
        return operation("underlay-select") ? selectedUnderlay : std::nullopt;
    }

    [[nodiscard]] WindowsLanUnderlayCreateResult addLanUnderlayRoute(
        const WindowsLanUnderlayRoute& route) override
    {
        if (beforeUnderlayCreate) beforeUnderlayCreate();
        attemptedUnderlays.push_back(route);
        return operation("underlay+") ? underlayCreateResult
                                     : WindowsLanUnderlayCreateResult::Failure;
    }

    [[nodiscard]] bool removeLanUnderlayRoute(
        const WindowsLanUnderlayRoute& route) noexcept override
    {
        removedUnderlays.push_back(route);
        return operation("underlay-");
    }

    [[nodiscard]] bool observeLanUnderlayRoute(
        const WindowsLanUnderlayRoute& route) override
    {
        if (beforeUnderlayObserve) beforeUnderlayObserve();
        observedUnderlays.push_back(route);
        return operation("underlay-observe");
    }

    [[nodiscard]] std::optional<WindowsLanUnderlayRoute> selectPhysicalEndpointUnderlay(
        const WireGuardEndpoint& endpoint,
        const std::vector<std::array<std::uint8_t, 16U>>& excluded) override
    {
        selectedPhysicalEndpoint = endpoint;
        excludedPhysicalAdapterGuids = excluded;
        return operation("physical-select") ? selectedPhysicalUnderlay : std::nullopt;
    }

    [[nodiscard]] WindowsLanUnderlayCreateResult addPhysicalEndpointRoute(
        const WindowsLanUnderlayRoute& route) override
    {
        if (beforePhysicalRouteCreate) beforePhysicalRouteCreate();
        attemptedPhysicalRoutes.push_back(route);
        return operation("physical+") ? physicalCreateResult
            : WindowsLanUnderlayCreateResult::Failure;
    }

    [[nodiscard]] bool removePhysicalEndpointRoute(
        const WindowsLanUnderlayRoute& route) noexcept override
    {
        removedPhysicalRoutes.push_back(route);
        return operation("physical-");
    }

    [[nodiscard]] bool observePhysicalEndpointRoute(
        const WindowsLanUnderlayRoute& route) override
    {
        if (beforePhysicalRouteObserve) beforePhysicalRouteObserve();
        observedPhysicalRoutes.push_back(route);
        return operation("physical-observe");
    }

    [[nodiscard]] bool releaseGlobalGuard() noexcept override
    {
        return operation("guard-off");
    }

    [[nodiscard]] std::optional<
        WindowsWireGuardNetworkSnapshot>
    capture(const std::uint64_t) override
    {
        if (!operation("snapshot")) {
            return std::nullopt;
        }
        WireGuardIpAddress priorDns;
        priorDns.family = WireGuardAddressFamily::Ipv4;
        priorDns.bytes[0] = 9U;
        priorDns.bytes[1] = 9U;
        priorDns.bytes[2] = 9U;
        priorDns.bytes[3] = 9U;
        return WindowsWireGuardNetworkSnapshot{
            .ipv4Mtu = 1500U,
            .ipv6Mtu = 1500U,
            .dnsServers = {priorDns},
        };
    }

    [[nodiscard]] bool addAddress(
        const std::uint64_t,
        const WireGuardIpPrefix& address) override
    {
        return operation(
            "address" + familySuffix(address.address.family) +
            "+");
    }

    [[nodiscard]] bool claimAddress(
        const std::uint64_t,
        const WireGuardIpPrefix& address) override
    {
        return operation(
            "address" + familySuffix(address.address.family) +
                "=");
    }

    [[nodiscard]] bool claimUserspaceAddress(
        const std::uint64_t luid, const WireGuardIpPrefix& address) override
    { return claimAddress(luid, address); }

    [[nodiscard]] bool removeAddress(
        const std::uint64_t,
        const WireGuardIpPrefix& address) noexcept override
    {
        return operation(
            "address" + familySuffix(address.address.family) +
            "-");
    }

    [[nodiscard]] bool setMtu(
        const std::uint64_t,
        const WireGuardAddressFamily family,
        const std::uint32_t) override
    {
        return operation("mtu" + familySuffix(family) + "+");
    }

    [[nodiscard]] bool restoreMtu(
        const std::uint64_t,
        const WireGuardAddressFamily family,
        const std::optional<std::uint32_t>) noexcept override
    {
        return operation("mtu" + familySuffix(family) + "-");
    }

    [[nodiscard]] bool addRoute(
        const std::uint64_t,
        const WireGuardIpPrefix& route) override
    {
        return operation(
            "route" + familySuffix(route.address.family) +
            "+");
    }

    [[nodiscard]] bool removeRoute(
        const std::uint64_t,
        const WireGuardIpPrefix& route) noexcept override
    {
        return operation(
            "route" + familySuffix(route.address.family) +
            "-");
    }

    [[nodiscard]] bool addLanRoute(const std::uint64_t luid, const WireGuardIpPrefix& route,
        const std::optional<WireGuardIpAddress>& gateway) override
    {
        if (beforeLanRouteAdd) beforeLanRouteAdd();
        addedLanRoutes.push_back({luid, route, gateway});
        return addRoute(luid, route);
    }

    [[nodiscard]] devour::agent::WindowsOwnedRouteCreateResult createOwnedRoute(
        const std::uint64_t luid, const WireGuardIpPrefix& route, const WindowsRouteInterfaceGuid&) override
    {
        if (beforeOwnedRouteCreate) beforeOwnedRouteCreate();
        const auto index = ownedRouteAttempts.size();
        ownedRouteAttempts.push_back({luid, route, {}});
        const auto result = index < ownedRouteResults.size() ? ownedRouteResults[index]
            : devour::agent::WindowsOwnedRouteCreateResult::Created;
        return result == devour::agent::WindowsOwnedRouteCreateResult::Created && !addRoute(luid, route)
            ? devour::agent::WindowsOwnedRouteCreateResult::Failure : result;
    }
    [[nodiscard]] bool finalizeOwnedRoute(const std::uint64_t luid, const WireGuardIpPrefix& route,
        const WindowsRouteInterfaceGuid& guid) override
    {
        if (beforeOwnedRouteFinalize) beforeOwnedRouteFinalize();
        if (onOwnedRouteFinalize) onOwnedRouteFinalize(luid, route, guid);
        ownedRouteFinalizations.push_back({luid, route, {}});
        return ownedFinalizeSucceeds;
    }
    [[nodiscard]] bool removeOwnedRoute(const std::uint64_t luid,
        const WireGuardIpPrefix& route, const WindowsRouteInterfaceGuid&) noexcept override
    {
        ownedRouteRemovals.push_back({luid, route, {}});
        return removeRoute(luid, route);
    }
    [[nodiscard]] WindowsLanUnderlayCreateResult createOwnedPhysicalEndpointRoute(
        const WindowsLanUnderlayRoute& route, const WindowsRouteInterfaceGuid&) override
    { return addPhysicalEndpointRoute(route); }
    [[nodiscard]] bool finalizeOwnedPhysicalEndpointRoute(const WindowsLanUnderlayRoute&, const WindowsRouteInterfaceGuid&) override
    { if (beforeOwnedPhysicalFinalize) beforeOwnedPhysicalFinalize(); return ownedFinalizeSucceeds; }
    [[nodiscard]] bool canBorrowPermanentPhysicalEndpointRoute(const WindowsLanUnderlayRoute& route, const WindowsRouteInterfaceGuid& guid) override
    { ++borrowObservations; return borrowPermanent && guid == currentRouteGuid && selectedPhysicalUnderlay == route; }
    bool borrowPermanent{false};
    unsigned borrowObservations{0U};
    bool ownedFinalizeSucceeds{true};
    [[nodiscard]] bool removeOwnedPhysicalEndpointRoute(const WindowsLanUnderlayRoute& route, const WindowsRouteInterfaceGuid&) noexcept override
    { return removePhysicalEndpointRoute(route); }
    [[nodiscard]] bool physicalEndpointRouteAbsent(const WindowsLanUnderlayRoute&) noexcept override
    { return ownedPhysicalAbsent; }

    [[nodiscard]] bool removeLanRoute(const std::uint64_t luid, const WireGuardIpPrefix& route,
        const std::optional<WireGuardIpAddress>& gateway) noexcept override
    {
        removedLanRoutes.push_back({luid, route, gateway});
        return removeRoute(luid, route);
    }

    [[nodiscard]] bool setDns(
        const std::uint64_t,
        const std::span<const WireGuardIpAddress>) override
    {
        return operation("dns+");
    }

    [[nodiscard]] bool restoreDns(
        const std::uint64_t,
        const WindowsWireGuardNetworkSnapshot&) noexcept override
    {
        return operation("dns-");
    }

    [[nodiscard]] bool observe(
        const std::uint64_t luid,
        const WindowsWireGuardNetworkPlan& plan) override
    {
        if (beforeObserve) beforeObserve();
        observedLuids.push_back(luid);
        observedPlans.push_back(plan);
        return operation("observe");
    }

    std::optional<std::string> failOnce;
    std::optional<WindowsLanUnderlayRoute> bypassUnderlay;
    std::vector<WindowsLanUnderlayCreateResult> bypassCreateResults;
    std::vector<devour::agent::WindowsBypassRoute> bypassAttempts;
    std::vector<devour::agent::WindowsBypassRoute> bypassRemoved;
    std::size_t bypassPermitCalls{0U};
    std::vector<WireGuardIpPrefix> bypassPermitted;
    std::size_t bypassSweepCalls{0U};
    bool inverseEnabled{false};
    std::vector<WireGuardIpPrefix> inversePrefixes;
    std::vector<std::pair<std::uint64_t, WireGuardEndpoint>> managedEndpointRegistrations;
    std::optional<std::string> failAlways;
    std::optional<bool> interfacePresence{true};
    bool lanConflictFree{true};
    std::uint64_t conflictLuid{0U};
    std::vector<WireGuardIpPrefix> conflictRoutes;
    std::vector<std::uint64_t> lanGuardLuids;
    std::vector<WindowsWireGuardNetworkPlan> lanGuardPlans;
    std::vector<std::uint64_t> endpointGuardLuids;
    std::vector<WireGuardEndpoint> endpointGuardEndpoints;
    std::vector<bool> endpointGuardTcp;
    std::vector<std::uint64_t> endpointGuardObserveLuids;
    std::vector<WireGuardEndpoint> endpointGuardObserveEndpoints;
    std::vector<bool> endpointGuardObserveTcp;
    std::optional<WindowsLanUnderlayRoute> selectedUnderlay;
    WireGuardEndpoint selectedEndpoint;
    std::vector<std::array<std::uint8_t, 16U>> excludedAdapterGuids;
    WindowsLanUnderlayCreateResult underlayCreateResult{
        WindowsLanUnderlayCreateResult::Created};
    std::vector<WindowsLanUnderlayRoute> attemptedUnderlays;
    std::vector<WindowsLanUnderlayRoute> observedUnderlays;
    std::vector<WindowsLanUnderlayRoute> removedUnderlays;
    std::optional<WindowsLanUnderlayRoute> selectedPhysicalUnderlay;
    WireGuardEndpoint selectedPhysicalEndpoint;
    std::vector<std::array<std::uint8_t, 16U>> excludedPhysicalAdapterGuids;
    WindowsLanUnderlayCreateResult physicalCreateResult{
        WindowsLanUnderlayCreateResult::Created};
    std::vector<WindowsLanUnderlayRoute> attemptedPhysicalRoutes;
    std::vector<WindowsLanUnderlayRoute> observedPhysicalRoutes;
    std::vector<WindowsLanUnderlayRoute> removedPhysicalRoutes;
    std::function<void()> beforeLanGuard;
    std::function<void()> beforeUnderlayCreate;
    std::function<void()> beforeUnderlayObserve;
    std::function<void()> beforePhysicalRouteCreate;
    std::function<void()> beforePhysicalRouteObserve;
    std::function<void()> beforeLanRouteAdd;
    std::function<void()> beforeObserve;
    std::vector<LanRouteCall> addedLanRoutes;
    std::vector<LanRouteCall> removedLanRoutes;
    std::function<void()> beforeOwnedRouteCreate, beforeOwnedRouteFinalize, beforeOwnedPhysicalFinalize;
    std::function<void(std::uint64_t, const WireGuardIpPrefix&, const WindowsRouteInterfaceGuid&)> onOwnedRouteFinalize;
    std::vector<devour::agent::WindowsOwnedRouteCreateResult> ownedRouteResults;
    std::vector<LanRouteCall> ownedRouteAttempts, ownedRouteRemovals, ownedRouteFinalizations;
    bool ownedPhysicalAbsent{false};
    WindowsRouteInterfaceGuid currentRouteGuid{0x11U};
    std::vector<std::uint64_t> observedLuids;
    std::vector<WindowsWireGuardNetworkPlan> observedPlans;

protected:
    [[nodiscard]] bool operation(const std::string& name)
    {
        events_.push_back(name);
        if (failAlways == name) {
            return false;
        }
        if (failOnce == name) {
            failOnce.reset();
            return false;
        }
        return true;
    }

private:
    std::vector<std::string>& events_;
};

class TrackedNetworkApi final : public FakeNetworkApi {
public:
    using FakeNetworkApi::FakeNetworkApi;

    struct Payload {
        std::vector<WireGuardIpPrefix> addresses;
        std::vector<WireGuardIpPrefix> routes;
        std::vector<WireGuardIpAddress> dns;
        std::uint32_t ipv4Mtu{1500U};
        std::uint32_t ipv6Mtu{1500U};
        bool activeGuard{false};
        bool endpointGuard{false};
        bool probeGuard{false};
        [[nodiscard]] bool operator==(const Payload&) const noexcept = default;
    };

    bool installLeakGuard(const std::uint64_t luid,
        const WireGuardEndpoint& endpoint) override
    {
        if (!FakeNetworkApi::installLeakGuard(luid, endpoint)) return false;
        payloads[luid].activeGuard = true;
        payloads[luid].endpointGuard = false;
        return true;
    }
    bool removeLeakGuard(const std::uint64_t luid) noexcept override
    {
        if (beforeGuardRemove) beforeGuardRemove();
        if (!FakeNetworkApi::removeLeakGuard(luid)) return false;
        payloads[luid].activeGuard = false;
        payloads[luid].endpointGuard = false;
        payloads[luid].probeGuard = false;
        return true;
    }
    bool installEndpointOnlyLeakGuard(const std::uint64_t luid,
        const WireGuardEndpoint& endpoint, const bool tcp = false) override
    {
        if (!FakeNetworkApi::installEndpointOnlyLeakGuard(luid, endpoint, tcp)) return false;
        payloads[luid].activeGuard = false;
        payloads[luid].endpointGuard = true;
        return true;
    }
    bool observeEndpointOnlyLeakGuard(const std::uint64_t luid,
        const WireGuardEndpoint& endpoint, const bool tcp = false) override
    {
        return FakeNetworkApi::observeEndpointOnlyLeakGuard(luid, endpoint, tcp) &&
            payloads[luid].endpointGuard && !payloads[luid].activeGuard;
    }
    bool supportsStandbyProbeGuard() const noexcept override { return probeGuardSupported; }
    bool installStandbyProbeGuard(const std::uint64_t luid, const WireGuardEndpoint& endpoint,
        const std::uint64_t, std::span<const WireGuardIpAddress>) override
    {
        if (!installEndpointOnlyLeakGuard(luid, endpoint) || !operation("probe-guard+")) return false;
        payloads[luid].probeGuard = true;
        return true;
    }
    bool removeStandbyProbeGuard(const std::uint64_t luid) noexcept override
    {
        payloads[luid].probeGuard = false;
        return true;
    }
    WindowsLanUnderlayCreateResult addPhysicalEndpointRoute(
        const WindowsLanUnderlayRoute& route) override
    {
        const auto result = FakeNetworkApi::addPhysicalEndpointRoute(route);
        if (result != WindowsLanUnderlayCreateResult::Created) return result;
        if (std::ranges::find(physicalRoutes, route) != physicalRoutes.end()) {
            return WindowsLanUnderlayCreateResult::AlreadyExists;
        }
        physicalRoutes.push_back(route);
        return result;
    }
    bool removePhysicalEndpointRoute(const WindowsLanUnderlayRoute& route) noexcept override
    {
        if (beforePhysicalRemove) beforePhysicalRemove();
        if (!FakeNetworkApi::removePhysicalEndpointRoute(route)) return false;
        std::erase(physicalRoutes, route);
        return true;
    }
    bool observePhysicalEndpointRoute(const WindowsLanUnderlayRoute& route) override
    {
        return FakeNetworkApi::observePhysicalEndpointRoute(route) &&
            std::ranges::find(physicalRoutes, route) != physicalRoutes.end();
    }
    bool addAddress(const std::uint64_t luid, const WireGuardIpPrefix& value) override
    {
        if (!FakeNetworkApi::addAddress(luid, value)) return false;
        payloads[luid].addresses.push_back(value);
        return true;
    }
    bool removeAddress(const std::uint64_t luid,
        const WireGuardIpPrefix& value) noexcept override
    {
        if (!FakeNetworkApi::removeAddress(luid, value)) return false;
        std::erase(payloads[luid].addresses, value);
        return true;
    }
    bool setMtu(const std::uint64_t luid, const WireGuardAddressFamily family,
        const std::uint32_t value) override
    {
        if (!FakeNetworkApi::setMtu(luid, family, value)) return false;
        mtu(luid, family) = value;
        return true;
    }
    bool restoreMtu(const std::uint64_t luid, const WireGuardAddressFamily family,
        const std::optional<std::uint32_t> value) noexcept override
    {
        if (!FakeNetworkApi::restoreMtu(luid, family, value)) return false;
        mtu(luid, family) = value.value_or(1500U);
        return true;
    }
    bool addRoute(const std::uint64_t luid, const WireGuardIpPrefix& value) override
    {
        if (!FakeNetworkApi::addRoute(luid, value)) return false;
        payloads[luid].routes.push_back(value);
        return true;
    }
    bool removeRoute(const std::uint64_t luid,
        const WireGuardIpPrefix& value) noexcept override
    {
        if (!FakeNetworkApi::removeRoute(luid, value)) return false;
        std::erase(payloads[luid].routes, value);
        return true;
    }
    bool setDns(const std::uint64_t luid,
        const std::span<const WireGuardIpAddress> value) override
    {
        if (!FakeNetworkApi::setDns(luid, value)) return false;
        payloads[luid].dns.assign(value.begin(), value.end());
        return true;
    }
    bool restoreDns(const std::uint64_t luid,
        const WindowsWireGuardNetworkSnapshot& value) noexcept override
    {
        if (!FakeNetworkApi::restoreDns(luid, value)) return false;
        payloads[luid].dns = value.dnsServers;
        return true;
    }
    bool observe(const std::uint64_t luid,
        const WindowsWireGuardNetworkPlan& value) override
    {
        const auto& state = payloads[luid];
        if (value.role == WindowsWireGuardNetworkPlanRole::Standby && value.endpointOnly)
            return FakeNetworkApi::observe(luid, value) && state.endpointGuard && !state.activeGuard &&
                !state.probeGuard && state.addresses.empty() && state.routes.empty() && state.dns.empty();
        const bool probe = value.role == WindowsWireGuardNetworkPlanRole::ProbeStandby;
        return FakeNetworkApi::observe(luid, value) && (probe ? state.endpointGuard && state.probeGuard : state.activeGuard) &&
            state.addresses == value.interfaceAddresses &&
            state.routes == value.routes && (value.role == WindowsWireGuardNetworkPlanRole::ProbeStandby || state.dns == value.dnsServers) &&
            state.ipv4Mtu == value.mtu && state.ipv6Mtu == value.mtu;
    }
    bool releaseGlobalGuard() noexcept override
    {
        if (beforeGlobalGuardRelease) beforeGlobalGuardRelease();
        return FakeNetworkApi::releaseGlobalGuard();
    }

    std::map<std::uint64_t, Payload> payloads;
    bool probeGuardSupported{false};
    std::vector<WindowsLanUnderlayRoute> physicalRoutes;
    std::function<void()> beforePhysicalRemove;
    std::function<void()> beforeGuardRemove;
    std::function<void()> beforeGlobalGuardRelease;

private:
    std::uint32_t& mtu(const std::uint64_t luid, const WireGuardAddressFamily family)
    {
        return family == WireGuardAddressFamily::Ipv4
            ? payloads[luid].ipv4Mtu : payloads[luid].ipv6Mtu;
    }
};

class TemporaryNetworkDirectory final {
public:
    TemporaryNetworkDirectory()
    {
        static std::atomic<std::uint64_t> sequence{0U};
        // The test runner supplies an item-local TEMP/TMP. Journal admission
        // intentionally requires this canonical temporary root.
        path_ = std::filesystem::temp_directory_path() /
            ("DevourNetworkPolicyTests-" + std::to_string(GetCurrentProcessId()) +
             "-" + std::to_string(sequence.fetch_add(1U)));
        expect(std::filesystem::create_directory(path_), "temporary directory unavailable");
    }
    ~TemporaryNetworkDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }
    const std::filesystem::path& path() const noexcept { return path_; }
private:
    std::filesystem::path path_;
};

class ObservedFileJournal final : public IWindowsWireGuardNetworkJournal {
public:
    explicit ObservedFileJournal(const std::filesystem::path& root) : root_(root), file_(root) {}
    WindowsWireGuardNetworkJournalLoad load() override
    {
        auto result = file_.load();
        const DWORD lastErrorSnapshot = GetLastError();
        recordError("load", result.error, lastErrorSnapshot);
        if (!result.loaded()) {
            failure += " load_stage=" + std::to_string(static_cast<int>(result.failureStage)) +
                directoryMetadata();
        }
        ++loadCalls;
        lastLoad = result;
        if (afterLoad) afterLoad(result);
        return result;
    }
    WindowsWireGuardNetworkJournalError save(
        const WindowsWireGuardNetworkJournalRecord& value) override
    {
        const auto result = file_.save(value);
        const DWORD lastErrorSnapshot = GetLastError();
        recordError("save luid=" + std::to_string(value.interfaceLuid) + " role=" +
            std::to_string(static_cast<int>(value.plan.role)) + " committed=" +
            std::to_string(value.committed) + " addresses=" +
            std::to_string(value.addressesAdded.size()) + " routes=" +
            std::to_string(value.routesAdded.size()) + " dns=" +
            std::to_string(value.dnsChanged) + " physical=" +
            std::to_string(value.physicalHostRouteAdded), result, lastErrorSnapshot);
        return result;
    }
    WindowsWireGuardNetworkJournalError clear(
        const WindowsWireGuardNetworkJournalRecord& expectedRecord) override
    {
        ++clearCalls;
        devour::agent::WindowsWireGuardNetworkJournalClearDiagnostics diagnostics;
        const auto result = file_.clearWithDiagnostics(expectedRecord, diagnostics);
        const DWORD lastErrorSnapshot = GetLastError();
        recordError("clear luid=" + std::to_string(expectedRecord.interfaceLuid),
            result, lastErrorSnapshot);
        if (result != WindowsWireGuardNetworkJournalError::None) {
            failure += " clear_site=" + std::to_string(static_cast<int>(diagnostics.site)) +
                " clear_stage=" + std::to_string(static_cast<int>(diagnostics.loadStage));
            const auto state = file_.load();
            failure += " clear_failure_snapshot_error=" + std::to_string(static_cast<int>(state.error)) +
                " clear_failure_snapshot_stage=" + std::to_string(static_cast<int>(state.failureStage)) +
                " clear_failure_snapshot_records=" + std::to_string(state.records.size()) + directoryMetadata();
        }
        return result;
    }
    std::filesystem::path journalPath(const std::uint64_t luid) const
    { return file_.journalPath(luid); }
    std::string failure;
    std::size_t loadCalls{0U};
    std::size_t clearCalls{0U};
    std::optional<WindowsWireGuardNetworkJournalLoad> lastLoad;
    std::function<void(const WindowsWireGuardNetworkJournalLoad&)> afterLoad;
private:
    std::string directoryMetadata() const
    {
        std::string result = " directory_metadata=";
        WIN32_FIND_DATAW data{};
        const auto pattern = root_ / L"*";
        const HANDLE handle = FindFirstFileW(pattern.c_str(), &data);
        if (handle == INVALID_HANDLE_VALUE) {
            return result + "find_error=" + std::to_string(GetLastError());
        }
        do {
            const std::wstring_view name(data.cFileName);
            if (name == L"." || name == L"..") continue;
            const auto bytes = (static_cast<std::uint64_t>(data.nFileSizeHigh) << 32U) |
                data.nFileSizeLow;
            result += "[name=" + std::filesystem::path(data.cFileName).string() +
                " attrs=" + std::to_string(data.dwFileAttributes) +
                " bytes=" + std::to_string(bytes) + "]";
        } while (FindNextFileW(handle, &data));
        const DWORD enumerationError = GetLastError();
        FindClose(handle);
        return result + " find_end_error=" + std::to_string(enumerationError);
    }
    void recordError(const std::string& operation, const WindowsWireGuardNetworkJournalError error,
        const DWORD lastErrorSnapshot)
    {
        if (error != WindowsWireGuardNetworkJournalError::None) {
            failure = std::string(operation) + " journal_error=" +
                std::to_string(static_cast<int>(error)) + " last_error_snapshot=" +
                std::to_string(lastErrorSnapshot);
        }
    }
    std::filesystem::path root_;
    WindowsWireGuardNetworkJournal file_;
};

void expectFileStep(const bool succeeded, const std::string& step,
    const ObservedFileJournal& journal, const std::vector<std::string>& events)
{
    if (succeeded) return;
    std::string message = step + " failed: " + journal.failure + " native_tail=";
    const auto start = events.size() > 24U ? events.size() - 24U : 0U;
    for (std::size_t index = start; index < events.size(); ++index) {
        message += events[index] + ",";
    }
    throw std::runtime_error(message);
}

void releaseFileLeg(WindowsWireGuardNetworkPolicy& policy, const std::uint64_t luid,
    ObservedFileJournal& journal, const std::vector<std::string>& events,
    const std::string& scenario)
{
    journal.failure.clear();
    const bool released = policy.release(luid);
    expectFileStep(released, scenario + " release luid=" + std::to_string(luid), journal, events);
}

void releaseFileGuard(WindowsWireGuardNetworkPolicy& policy,
    ObservedFileJournal& journal, const std::vector<std::string>& events,
    const std::string& scenario)
{
    journal.failure.clear();
    const bool released = policy.releaseGlobalGuard();
    expectFileStep(released, scenario + " global release", journal, events);
}

class FakeJournal final
    : public IWindowsWireGuardNetworkJournal {
public:
    explicit FakeJournal(
        std::vector<std::string>* events = nullptr)
        : events_(events)
    {
    }

    [[nodiscard]] WindowsWireGuardNetworkJournalLoad
    load() override
    {
        event("journal-load");
        if (failLoad) {
            return {
                .error =
                    WindowsWireGuardNetworkJournalError::
                        StorageFailure,
            };
        }
        return {
            .records = records,
            .error =
                WindowsWireGuardNetworkJournalError::None,
        };
    }

    [[nodiscard]] WindowsWireGuardNetworkJournalError
    save(
        const WindowsWireGuardNetworkJournalRecord&
            value) override
    {
        event("journal-save");
        ++saveCalls;
        if (conflictSaveAtCall == saveCalls) {
            return WindowsWireGuardNetworkJournalError::Conflict;
        }
        if (failSave || failSaveAtCall == saveCalls) {
            return WindowsWireGuardNetworkJournalError::
                StorageFailure;
        }
        const auto found = std::ranges::find(
            records,
            value.interfaceLuid,
            &WindowsWireGuardNetworkJournalRecord::
                interfaceLuid);
        if (found == records.end()) {
            records.push_back(value);
        } else {
            *found = value;
        }
        return WindowsWireGuardNetworkJournalError::None;
    }

    [[nodiscard]] WindowsWireGuardNetworkJournalError
    clear(const WindowsWireGuardNetworkJournalRecord& expectedRecord) override
    {
        const auto interfaceLuid = expectedRecord.interfaceLuid;
        event("journal-clear");
        ++clearCalls;
        if (failClear) {
            return WindowsWireGuardNetworkJournalError::
                StorageFailure;
        }
        const auto found = std::ranges::find(records, interfaceLuid,
            &WindowsWireGuardNetworkJournalRecord::interfaceLuid);
        if (found != records.end() && *found != expectedRecord) {
            return WindowsWireGuardNetworkJournalError::Conflict;
        }
        std::erase_if(
            records,
            [interfaceLuid](
                const WindowsWireGuardNetworkJournalRecord&
                    value) {
                return value.interfaceLuid == interfaceLuid;
            });
        return WindowsWireGuardNetworkJournalError::None;
    }

    // Convenience for fixtures that only ever describe one leg.
    void seed(WindowsWireGuardNetworkJournalRecord value)
    {
        records.assign(1U, std::move(value));
    }

    bool failLoad{false};
    bool failSave{false};
    std::optional<std::size_t> failSaveAtCall;
    std::optional<std::size_t> conflictSaveAtCall;
    bool failClear{false};
    std::size_t saveCalls{0U};
    std::size_t clearCalls{0U};
    std::vector<WindowsWireGuardNetworkJournalRecord>
        records;

private:
    void event(const std::string& value)
    {
        if (events_ != nullptr) {
            events_->push_back(value);
        }
    }

    std::vector<std::string>* events_{nullptr};
};

void lanRoutesAndTransportPreserveMainDns()
{
    for (const bool tcp : {false, true}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        WindowsWireGuardNetworkPolicy policy(api, journal);
        const auto main = configuration();
        expect(policy.prepare(7U, main) && policy.commit(7U, main),
            "main tunnel fixture failed");
        const auto mainRecord = journal->records.front();
        events.clear();
        const auto lan = lanConfiguration(tcp ? 71U : 42U);
        expect(policy.prepareLanAdoptingAddresses(8U, lan, tcp), "LAN prepare failed");
        expect(api->conflictLuid == 8U && api->conflictRoutes == lan.peer.allowedNetworks &&
                api->lanGuardLuids == std::vector<std::uint64_t>{8U} &&
                api->lanGuardPlans.size() == 1U && api->lanGuardPlans.front().lanOnly &&
                api->lanGuardPlans.front().endpointTcp == tcp &&
                api->lanGuardPlans.front().routes == lan.peer.allowedNetworks,
            "LAN guard did not receive the dynamic route/transport policy");
        const auto beforeWrongTransport = events.size();
        expect(!policy.commitLan(8U, lan, !tcp) && events.size() == beforeWrongTransport,
            "mismatched LAN transport mutated prepared state");
        expect(policy.commitLan(8U, lan, tcp) && policy.observeCurrent(8U),
            "LAN commit/observation failed");
        expect(journal->records.size() == 2U &&
                journal->records.back().routesAdded == lan.peer.allowedNetworks &&
                !journal->records.back().dnsChanged &&
                std::ranges::count(events, "route4+") == 2 &&
                std::ranges::find(events, "address4=") != events.end() &&
                std::ranges::find(events, "guard+") == events.end(),
            "LAN routes or address-adoption/guard dispatch changed");
        expect(policy.rollback(8U) && policy.release(8U), "LAN cleanup failed");
        expect(std::ranges::find(events, "dns+") == events.end() &&
                std::ranges::find(events, "dns-") == events.end() &&
                std::ranges::find(events, "guard-off") == events.end() &&
                std::ranges::count(events, "route4-") == 2 &&
                journal->records.size() == 1U && journal->records.front() == mainRecord &&
                policy.observeCurrent(7U),
            "LAN cleanup changed main DNS, global protection or the surviving leg");
    }
}

void lanConflictAndInvalidRoutesFailBeforeMutation()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    WindowsWireGuardNetworkPolicy policy(api, journal);
    api->lanConflictFree = false;
    expect(!policy.prepareLanAdoptingAddresses(8U, lanConfiguration(42U), true) &&
            events == std::vector<std::string>{"lan-conflicts"} &&
            journal->saveCalls == 0U && journal->records.empty(),
        "LAN route conflict reached snapshot, journal intent or network mutation");
    for (const auto& route : std::vector<WireGuardIpPrefix>{
             {.address = ipv4(0U, 0U, 0U, 0U), .prefixLength = 0U},
             {.address = ipv4(198U, 51U, 100U, 0U), .prefixLength = 24U}}) {
        auto invalid = lanConfiguration(42U);
        invalid.peer.allowedNetworks = {route};
        events.clear();
        expect(!policy.prepareLanAdoptingAddresses(8U, invalid, false) &&
                events.empty() && journal->saveCalls == 0U,
            "non-LAN route reached the native API or durable journal");
    }
}

void bootstrapIntentPrecedesWritesAndCleanupUsesExactUnderlay()
{
    for (const bool tcp : {false, true}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>(&events);
        WindowsWireGuardNetworkPolicy policy(api, journal);
        const auto lan = lanConfiguration(42U);
        const auto selected = underlayRoute(lan.peer.endpoint);
        api->selectedUnderlay = selected;
        bool guardIntent = false;
        bool routeIntent = false;
        bool observeBeforeCommit = false;
        api->beforeLanGuard = [&] {
            guardIntent = journal->records.size() == 1U &&
                journal->records.front().guardInstalled &&
                !journal->records.front().underlayRouteAdded;
        };
        api->beforeUnderlayCreate = [&] {
            routeIntent = journal->records.size() == 1U &&
                journal->records.front().guardInstalled &&
                journal->records.front().underlayRouteAdded &&
                journal->records.front().plan.underlayRoute == selected;
        };
        api->beforeUnderlayObserve = [&] {
            observeBeforeCommit = journal->records.size() == 1U &&
                journal->records.front().underlayRouteAdded &&
                !journal->records.front().committed;
        };
        std::vector<std::array<std::uint8_t, 16U>> excluded(1U);
        excluded.front()[0U] = 0x55U;
        events.clear();
        const auto prepared = policy.prepareLanEndpoint(BootstrapLuid, lan.peer.endpoint,
            lan.peer.allowedNetworks, tcp, excluded);
        expect(prepared == selected && guardIntent && routeIntent && observeBeforeCommit &&
                api->selectedEndpoint == lan.peer.endpoint && api->excludedAdapterGuids == excluded &&
                api->attemptedUnderlays == std::vector{selected} &&
                api->observedUnderlays == std::vector{selected} &&
                api->lanGuardPlans.size() == 1U && api->lanGuardPlans.front().endpointOnly &&
                api->lanGuardPlans.front().endpointTcp == tcp && journal->records.front().committed,
            "bootstrap did not persist intent, bind exact underlay or verify before commit");
        expect(events == std::vector<std::string>{"underlay-select", "journal-save",
                "journal-save", "lan-guard+", "journal-save", "underlay+",
                "underlay-observe", "journal-save"},
            "bootstrap write-ahead/create/readback ordering changed");
        events.clear();
        expect(policy.rollback(BootstrapLuid), "bootstrap rollback failed");
        expect(api->removedUnderlays == std::vector{selected} &&
                events == std::vector<std::string>{"underlay-", "journal-save"} &&
                !journal->records.front().underlayRouteAdded && !journal->records.front().committed &&
                journal->records.front().guardInstalled,
            "bootstrap rollback lost exact route ownership or withdrew its guard early");
        expect(policy.release(BootstrapLuid) && journal->records.empty(),
            "bootstrap release retained completed obligations");
    }
}

void bootstrapReadbackFailureRetainsOwnedRouteForCleanup()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto lan = lanConfiguration(42U);
    const auto selected = underlayRoute(lan.peer.endpoint);
    api->selectedUnderlay = selected;
    api->failOnce = "underlay-observe";
    expect(!policy.prepareLanEndpoint(BootstrapLuid, lan.peer.endpoint,
            lan.peer.allowedNetworks, true, {}) && journal->records.size() == 1U &&
            journal->records.front().underlayRouteAdded && !journal->records.front().committed &&
            api->removedUnderlays.empty(),
        "failed readback committed or forgot the owned endpoint route");
    expect(policy.release(BootstrapLuid) && api->removedUnderlays == std::vector{selected} &&
            journal->records.empty(),
        "readback failure could not remove its exact endpoint route");
}

void recoveredBootstrapRemovesPhysicalRouteDespiteMissingSyntheticInterface()
{
    std::vector<std::string> events;
    auto journal = std::make_shared<FakeJournal>(&events);
    const auto lan = lanConfiguration(42U);
    const auto selected = underlayRoute(lan.peer.endpoint);
    {
        auto firstApi = std::make_shared<FakeNetworkApi>(events);
        firstApi->selectedUnderlay = selected;
        WindowsWireGuardNetworkPolicy first(firstApi, journal);
        expect(first.prepareLanEndpoint(BootstrapLuid, lan.peer.endpoint,
            lan.peer.allowedNetworks, false, {}).has_value(), "bootstrap restart fixture failed");
    }
    auto api = std::make_shared<FakeNetworkApi>(events);
    api->interfacePresence = false;
    WindowsWireGuardNetworkPolicy recovered(api, journal);
    events.clear();
    expect(recovered.recoveryRequired() && recovered.releaseMissingInterface(BootstrapLuid),
        "synthetic bootstrap record could not be recovered");
    expect(api->removedUnderlays == std::vector{selected} &&
            events == std::vector<std::string>{"underlay-", "journal-save",
                "interface-exists", "guard-", "journal-clear"} &&
            journal->records.empty() && !recovered.recoveryRequired(),
        "missing synthetic LUID caused physical route cleanup to be skipped");
}

void bootstrapCollisionNeverAdoptsOrDeletesForeignRoute()
{
    std::vector<std::string> events;
    auto journal = std::make_shared<FakeJournal>();
    const auto lan = lanConfiguration(42U);
    const auto selected = underlayRoute(lan.peer.endpoint);
    {
        auto api = std::make_shared<FakeNetworkApi>(events);
        api->selectedUnderlay = selected;
        api->underlayCreateResult = WindowsLanUnderlayCreateResult::AlreadyExists;
        WindowsWireGuardNetworkPolicy policy(api, journal);
        expect(!policy.prepareLanEndpoint(BootstrapLuid, lan.peer.endpoint,
                lan.peer.allowedNetworks, true, {}) && journal->records.size() == 1U &&
                !journal->records.front().underlayRouteAdded && !journal->records.front().committed &&
                api->observedUnderlays.empty() && api->removedUnderlays.empty(),
            "colliding endpoint row became owned or was used without creation");
    }
    auto api = std::make_shared<FakeNetworkApi>(events);
    api->interfacePresence = false;
    WindowsWireGuardNetworkPolicy recovered(api, journal);
    events.clear();
    expect(recovered.releaseMissingInterface(BootstrapLuid) && journal->records.empty() &&
            api->removedUnderlays.empty() &&
            std::ranges::find(events, "underlay-") == events.end(),
        "recovery deleted an AlreadyExists endpoint row belonging to another owner");
}

void bootstrapInitialStorageFailurePreventsNativeWrites()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>(&events);
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto lan = lanConfiguration(42U);
    api->selectedUnderlay = underlayRoute(lan.peer.endpoint);
    journal->failSave = true;
    events.clear();
    expect(!policy.prepareLanEndpoint(BootstrapLuid, lan.peer.endpoint,
            lan.peer.allowedNetworks, true, {}) &&
            events == std::vector<std::string>{"underlay-select", "journal-save"} &&
            journal->records.empty() && policy.pendingInterfaceLuids().empty(),
        "bootstrap storage failure reached a native guard or route write");
}

[[nodiscard]] WireGuardConfiguration net30LanConfiguration()
{
    auto result = lanConfiguration(42U);
    result.interfaceConfiguration.addresses = {
        {.address = ipv4(10U, 8U, 0U, 13U), .prefixLength = 30U}};
    return result;
}

void net30GatewayAndPrimaryModeStayDurableThroughExactCleanup()
{
    for (const bool viaPrimary : {false, true}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        WindowsWireGuardNetworkPolicy policy(api, journal);
        const auto primary = configuration();
        expect(policy.prepare(7U, primary) && policy.commit(7U, primary),
            "net30 primary fixture failed");
        const auto primaryRecord = journal->records.front();
        const auto lan = net30LanConfiguration();
        const auto gateway = ipv4(10U, 8U, 0U, 14U);
        bool guardIntent = false;
        api->beforeLanGuard = [&] {
            guardIntent = journal->records.size() == 2U && journal->records.back().guardInstalled &&
                journal->records.back().plan.lanGateway == gateway &&
                journal->records.back().plan.viaPrimary == viaPrimary;
        };
        events.clear();
        expect(policy.prepareLanAdoptingAddresses(8U, lan, true, gateway, viaPrimary) && guardIntent &&
            journal->records.back().plan.lanGateway == gateway &&
            journal->records.back().plan.viaPrimary == viaPrimary &&
            api->lanGuardPlans.back() == journal->records.back().plan,
            "net30 gateway or nested mode was not durable before LAN guard installation");
        const auto preparedRecord = journal->records.back();
        const auto beforeMismatch = events.size();
        expect(!policy.commitLan(8U, lan, true, ipv4(10U, 8U, 0U, 13U), viaPrimary) &&
            !policy.commitLan(8U, lan, true, {}, viaPrimary) &&
            !policy.commitLan(8U, lan, true, gateway, !viaPrimary) &&
            !policy.commitLan(8U, lan, false, gateway, viaPrimary) &&
            events.size() == beforeMismatch && journal->records.back() == preparedRecord,
            "a changed gateway, primary mode or transport mutated prepared LAN state");
        std::size_t routeIntents = 0U;
        api->beforeLanRouteAdd = [&] {
            ++routeIntents;
            expect(journal->records.back().routesAdded.size() == routeIntents &&
                journal->records.back().plan.lanGateway == gateway &&
                journal->records.back().plan.viaPrimary == viaPrimary,
                "LAN route creation preceded its exact durable gateway intent");
        };
        expect(policy.commitLan(8U, lan, true, gateway, viaPrimary) && policy.observeCurrent(8U) &&
            journal->records.back().committed && !journal->records.back().dnsChanged &&
            api->observedPlans.back() == journal->records.back().plan,
            "net30 LAN commit or exact current-plan observation failed");
        std::vector<FakeNetworkApi::LanRouteCall> additions;
        for (const auto& route : lan.peer.allowedNetworks) additions.push_back({8U, route, gateway});
        expect(api->addedLanRoutes == additions, "LAN routes lost their exact gateway or LUID");
        auto removals = additions;
        std::ranges::reverse(removals);
        expect(policy.rollback(8U) && policy.release(8U) && api->removedLanRoutes == removals &&
            journal->records.size() == 1U && journal->records.front() == primaryRecord &&
            std::ranges::find(events, "dns+") == events.end() &&
            std::ranges::find(events, "dns-") == events.end() &&
            std::ranges::find(events, "guard-off") == events.end() && policy.observeCurrent(7U),
            "net30 cleanup changed primary state, DNS or the exact LAN gateway binding");
    }
}

void invalidNet30GatewayFailsBeforePolicyMutation()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto lan = net30LanConfiguration();
    for (const auto& gateway : std::vector<WireGuardIpAddress>{
        ipv4(10U, 8U, 0U, 13U), ipv4(10U, 8U, 0U, 12U), ipv4(10U, 8U, 0U, 15U),
        ipv4(10U, 8U, 0U, 18U)}) {
        expect(!policy.prepareLanAdoptingAddresses(8U, lan, true, gateway, true) && events.empty() &&
            journal->saveCalls == 0U && journal->records.empty(),
            "self, network, broadcast or foreign-net30 gateway reached policy mutation");
    }
    auto wrongPrefix = net30LanConfiguration();
    wrongPrefix.interfaceConfiguration.addresses.front().prefixLength = 24U;
    expect(!policy.prepareLanAdoptingAddresses(8U, wrongPrefix, true, ipv4(10U, 8U, 0U, 14U), false) &&
        events.empty() && journal->records.empty(), "non-net30 TAP gateway reached native policy");
}

void primaryBootstrapPersistsBlockIntentBeforeGuardAndReadback()
{
    for (const bool tcp : {false, true}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>(&events);
        WindowsWireGuardNetworkPolicy policy(api, journal);
        const auto primary = configuration();
        expect(policy.prepare(7U, primary) && policy.commit(7U, primary),
            "primary bootstrap fixture failed");
        const auto primaryRecord = journal->records.front();
        const auto lan = lanConfiguration(42U);
        bool guardIntent = false;
        bool observedBeforeCommit = false;
        api->beforeLanGuard = [&] {
            const auto& record = journal->records.back();
            guardIntent = record.interfaceLuid == BootstrapLuid && record.guardInstalled &&
                record.plan.endpointOnly && record.plan.viaPrimary && !record.plan.underlayRoute &&
                !record.underlayRouteAdded && !record.committed;
        };
        api->beforeObserve = [&] {
            observedBeforeCommit = journal->records.back().guardInstalled &&
                !journal->records.back().committed;
        };
        events.clear();
        expect(policy.prepareLanPrimaryEndpoint(BootstrapLuid, lan.peer.endpoint, lan.peer.allowedNetworks, tcp) &&
            guardIntent && observedBeforeCommit && journal->records.size() == 2U &&
            journal->records.back().committed && api->lanGuardPlans.back().endpointTcp == tcp &&
            api->observedLuids.back() == BootstrapLuid &&
            api->observedPlans.back() == journal->records.back().plan &&
            events == std::vector<std::string>{"journal-save", "journal-save", "lan-guard+", "observe", "journal-save"},
            "nested bootstrap did not persist block-only intent before guard/readback/commit");
        expect(api->attemptedUnderlays.empty() && api->observedUnderlays.empty() &&
            api->removedUnderlays.empty() && api->excludedAdapterGuids.empty() &&
            journal->records.back().snapshot == WindowsWireGuardNetworkSnapshot{} &&
            journal->records.back().addressesAdded.empty() && journal->records.back().routesAdded.empty(),
            "nested bootstrap acquired physical interface or underlay obligations");
        api->beforeObserve = {};
        events.clear();
        expect(policy.rollback(BootstrapLuid) && policy.release(BootstrapLuid) &&
            journal->records.size() == 1U && journal->records.front() == primaryRecord &&
            events == std::vector<std::string>{"journal-save", "interface-exists", "guard-", "journal-clear"} &&
            api->removedUnderlays.empty() && policy.observeCurrent(7U),
            "nested block cleanup changed primary state or touched physical routes/DNS");
    }
}

void primaryBootstrapGuardAndReadbackFailuresRetainRecoverableBlock()
{
    for (const auto& failure : {std::string("lan-guard+"), std::string("observe")}) {
        std::vector<std::string> events;
        auto journal = std::make_shared<FakeJournal>(&events);
        const auto lan = lanConfiguration(42U);
        {
            auto api = std::make_shared<FakeNetworkApi>(events);
            WindowsWireGuardNetworkPolicy policy(api, journal);
            api->failOnce = failure;
            events.clear();
            expect(!policy.prepareLanPrimaryEndpoint(BootstrapLuid, lan.peer.endpoint,
                lan.peer.allowedNetworks, true) && journal->records.size() == 1U &&
                journal->records.front().guardInstalled && !journal->records.front().committed &&
                journal->records.front().plan.viaPrimary && journal->records.front().plan.endpointOnly &&
                !journal->records.front().plan.underlayRoute && !policy.observeCurrent(BootstrapLuid) &&
                api->attemptedUnderlays.empty() && api->removedUnderlays.empty(),
                "failed nested guard/readback committed or discarded recovery obligations");
            expect(std::ranges::count(events, "observe") == (failure == "observe" ? 1 : 0),
                "nested readback ran after failed guard or repeated a failed observation");
        }
        auto recoveryApi = std::make_shared<FakeNetworkApi>(events);
        recoveryApi->interfacePresence = false;
        WindowsWireGuardNetworkPolicy recovered(recoveryApi, journal);
        expect(recovered.recoveryRequired(), "nested failed block was not loaded as recovery-required");
        events.clear();
        expect(recovered.releaseMissingInterface(BootstrapLuid) && !recovered.recoveryRequired() &&
            journal->records.empty() && events == std::vector<std::string>{
                "interface-exists", "guard-", "journal-clear"} && recoveryApi->removedUnderlays.empty(),
            "nested failed block could not recover without touching physical routes");
    }
}

void primaryBootstrapStorageFailuresDoNotOutrunDurableIntent()
{
    for (const std::size_t failedSave : {1U, 2U, 3U}) {
        std::vector<std::string> events;
        auto journal = std::make_shared<FakeJournal>(&events);
        const auto lan = lanConfiguration(42U);
        {
            auto api = std::make_shared<FakeNetworkApi>(events);
            WindowsWireGuardNetworkPolicy policy(api, journal);
            journal->failSaveAtCall = failedSave;
            events.clear();
            expect(!policy.prepareLanPrimaryEndpoint(BootstrapLuid, lan.peer.endpoint,
                lan.peer.allowedNetworks, true) && journal->saveCalls == failedSave &&
                api->attemptedUnderlays.empty() && api->removedUnderlays.empty(),
                "nested bootstrap ignored a durable checkpoint failure");
            expect(std::ranges::count(events, "lan-guard+") == (failedSave == 3U ? 1 : 0) &&
                std::ranges::count(events, "observe") == (failedSave == 3U ? 1 : 0),
                "nested guard or readback ran before its durable intent");
            if (failedSave == 1U) {
                expect(journal->records.empty() && policy.pendingInterfaceLuids().empty(),
                    "initial nested checkpoint failure retained an unjournaled leg");
            } else {
                expect(journal->records.size() == 1U && !journal->records.front().committed &&
                    journal->records.front().guardInstalled == (failedSave == 3U) &&
                    !journal->records.front().underlayRouteAdded,
                    "nested checkpoint failure lost its exact durable recovery stage");
            }
        }
        if (failedSave == 1U) continue;
        journal->failSaveAtCall.reset();
        auto recoveryApi = std::make_shared<FakeNetworkApi>(events);
        recoveryApi->interfacePresence = false;
        WindowsWireGuardNetworkPolicy recovered(recoveryApi, journal);
        expect(recovered.recoveryRequired(), "nested checkpoint failure was not recoverable");
        events.clear();
        expect(recovered.releaseMissingInterface(BootstrapLuid) && journal->records.empty() &&
            !recovered.recoveryRequired() && recoveryApi->removedUnderlays.empty() &&
            std::ranges::count(events, "guard-") == (failedSave == 3U ? 1 : 0) &&
            std::ranges::find(events, "dns-") == events.end(),
            "nested checkpoint recovery removed an unowned guard or physical/DNS state");
    }
}

void signedLanPolicySurvivesPromotionResumeAndClearsOnNormalProfile()
{
    std::vector<std::string> events;
    auto api = std::make_shared<TrackedNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    WindowsWireGuardNetworkPolicy policy(api,journal);
    auto normal = configuration();
    auto lan = configuration();
    const auto routes = devour::agent::wireGuardLanAllowedNetworks();
    lan.peer.allowedNetworks.assign(routes.begin(),routes.end());
    const auto dns = ipv4(10U,66U,0U,1U);
    lan.interfaceConfiguration.dnsServers = {dns};
    lan.peer.allowedNetworks.push_back({dns,32U});
    const auto member = ipv4(10U,66U,0U,3U);
    lan.localNetworkMemberAddresses = {member};
    lan.peer.allowedNetworks.push_back({member,32U});
    api->selectedPhysicalUnderlay = underlayRoute(lan.peer.endpoint);
    expect(policy.prepare(6U,normal) && policy.commit(6U,normal) &&
        !api->directLanChoices.back(),"normal profile acquired direct LAN permission");
    const auto normalDns = policy.activeProfileDnsTunnel(true);
    expect(normalDns && normalDns->interfaceLuid == 6U && !normalDns->lanAccess &&
        normalDns->lanUnderlayLuid == api->selectedPhysicalUnderlay->interfaceLuid &&
        normalDns->dnsServers == normal.interfaceConfiguration.dnsServers, "ordinary native profile did not own its DNS");
    const auto openDns = policy.activeProfileDnsTunnel(false);
    expect(openDns && openDns->lanAccess && openDns->lanUnderlayLuid == normalDns->lanUnderlayLuid &&
        openDns->lanTunnelRoutes == normal.peer.allowedNetworks,
        "NoBlocking full-tunnel DNS did not inspect the selected physical underlay");
    const auto beforeStandby = api->directLanChoices.size();
    expect(policy.prepareProbeStandby(7U,lan,{}) && policy.observeStandby(7U,lan) &&
        api->directLanChoices.size() == beforeStandby,"LAN reserve changed active direct LAN choice");
    expect(policy.activeProfileDnsTunnel(true)->interfaceLuid == 6U && policy.suspendActive(6U) &&
        !policy.activeProfileDnsTunnel(true) && policy.promoteStandby(7U,lan) &&
        api->directLanChoices.back() == std::optional<WireGuardEndpoint>{lan.peer.endpoint} &&
        api->payloads.at(7U).routes == lan.peer.allowedNetworks && policy.observe(7U,lan),
        "LAN promotion lost exact Internet complement, tunnel DNS or current underlay choice");
    const auto promotedDns = policy.activeProfileDnsTunnel(true);
    expect(promotedDns && promotedDns->interfaceLuid == 7U && promotedDns->lanAccess &&
        promotedDns->lanUnderlayLuid == api->selectedPhysicalUnderlay->interfaceLuid &&
        promotedDns->dnsServers == lan.interfaceConfiguration.dnsServers,
        "LAN DNS did not follow the committed reserve's profile and underlay");
    auto changedUnderlay = *api->selectedPhysicalUnderlay;
    changedUnderlay.interfaceLuid = 50U;
    api->selectedPhysicalUnderlay = changedUnderlay;
    expect(policy.activeProfileDnsTunnel(true)->lanUnderlayLuid == changedUnderlay.interfaceLuid,
        "DNS binding retained a stale underlay after a physical network change");
    {
        const auto selections = [&] { return std::ranges::count(events, "physical-select"); };
        const auto before = selections();
        const devour::agent::WindowsPeriodicObservationScope poll;
        for (unsigned index = 0U; index < 4U; ++index)
            expect(policy.activeProfileDnsTunnel(true)->lanUnderlayLuid == changedUnderlay.interfaceLuid,
                "a repeated DNS poll lost its physical underlay");
        expect(selections() == before, "every DNS poll walked the whole routing table again");
        const devour::agent::WindowsPeriodicObservationScope command(false);
        expect(policy.activeProfileDnsTunnel(true).has_value() && selections() == before + 1,
            "a promotion reused the underlay of an earlier poll");
    }
    const auto expectedGuid = api->currentRouteGuid;
    api->currentRouteGuid.front() ^= 0x42U;
    expect(!policy.activeProfileDnsTunnel(true), "a replacement adapter inherited the prior DNS binding");
    api->currentRouteGuid = expectedGuid;
    expect(policy.suspendActive(7U) && policy.resumeActive(7U,lan) &&
        api->directLanChoices.back() == std::optional<WireGuardEndpoint>{lan.peer.endpoint},
        "LAN resume lost physical permission policy");
    expect(policy.release(7U) && policy.release(6U),"LAN promotion cleanup failed");
    expect(!policy.activeProfileDnsTunnel(true), "disconnected leg retained profile DNS ownership");
    expect(api->payloads.at(7U).routes.empty(), "released network retained a member route");
    expect(policy.prepare(8U,normal) && policy.commit(8U,normal) && !api->directLanChoices.back(),
        "normal profile inherited previous LAN choice");
    expect(policy.release(8U),"normal cleanup after LAN failed");
    api->directLanWorks = false;
    expect(!policy.prepare(9U,lan) && api->payloads[9U].addresses.empty() &&
        api->payloads[9U].routes.empty(),"unavailable LAN guard configured unprotected payload");
    expect(policy.rollback(9U) && policy.release(9U),"refused LAN policy lost recoverable cleanup");
}

void planCopiesOnlyNetworkMaterial()
{
    const auto first = configuration(0x11U);
    const auto second = configuration(0x44U);
    const auto firstPlan =
        devour::agent::makeWindowsWireGuardNetworkPlan(first);
    const auto secondPlan =
        devour::agent::makeWindowsWireGuardNetworkPlan(second);
    expect(
        firstPlan == secondPlan,
        "private material affected public network plan");
    expect(
        firstPlan.interfaceAddresses.size() == 1U &&
            firstPlan.dnsServers.size() == 1U &&
            firstPlan.routes.size() == 2U &&
            firstPlan.mtu == 1280U &&
            firstPlan.endpoint.port == 51820U,
        "network plan mapping incomplete");
}

void probeStandbyKeepsDefaultTrafficAndDnsOnActiveUntilOwnedPromotion()
{
    std::vector<std::string> events;
    auto api = std::make_shared<TrackedNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    WindowsWireGuardNetworkPolicy policy(api, journal);
    auto config = configuration();
    config.interfaceConfiguration.addresses.front().prefixLength = 24U;
    api->probeGuardSupported = true;
    api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
    expect(policy.prepare(6U, config) && policy.commit(6U, config), "active fixture failed");
    const auto activeBefore = api->payloads.at(6U);
    const auto dnsWritesBefore = std::count(events.begin(), events.end(), "dns+");
    expect(policy.prepareOwnedStandby(7U, config, {}), "owned standby did not prepare bound probe payload");
    expect(api->payloads.at(6U) == activeBefore &&
        api->payloads.at(7U).addresses.front().address == activeBefore.addresses.front().address &&
        api->payloads.at(7U).addresses.front().prefixLength == 32U &&
        api->payloads.at(7U).probeGuard && api->payloads.at(7U).endpointGuard && !api->payloads.at(7U).activeGuard &&
        api->payloads.at(7U).dns.empty() &&
        std::count(events.begin(), events.end(), "dns+") == dnsWritesBefore,
        "standby touched active payload, published DNS, or retained a connected subnet");
    expect(api->probeRoutesCreated.size() == 1U && api->probeRoutesCreated.front().prefixLength == 0U &&
        policy.observeStandby(7U, config) && policy.observeCurrent(7U),
        "standby diagnostic rows were incomplete or not observable");
    expect(!policy.promoteStandby(7U, config), "probe standby promoted without suspended owned active");
    // Rejected admission remains recoverable; no payload has changed yet.
    expect(policy.rollback(7U) && policy.release(7U), "rejected promotion cleanup failed");
    expect(policy.prepareProbeStandby(7U, config, {}) && policy.suspendActive(6U) &&
        policy.promoteStandby(7U, config), "owned handover did not replace dormant rows");
    expect(api->payloads.at(7U).addresses == config.interfaceConfiguration.addresses &&
        api->payloads.at(7U).routes == config.peer.allowedNetworks &&
        api->payloads.at(7U).dns == config.interfaceConfiguration.dnsServers &&
        api->payloads.at(7U).activeGuard && !api->payloads.at(7U).probeGuard &&
        policy.observe(7U, config), "promoted payload retained host-only standby configuration");
    expect(!api->probeRoutesRemoved.empty() && policy.release(6U) && policy.release(7U) &&
        journal->records.empty(), "promotion or final cleanup lost dormant route receipts");
}

void probeStandbyDefersReadinessButKeepsPreparationSafetyProofs()
{
    for (const std::string failure : {"observe", "identity", "physical-observe", "route-safety", "probe-guard+"}) {
        std::vector<std::string> events;
        auto api = std::make_shared<TrackedNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        const auto config = configuration();
        api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
        if (failure == "identity" || failure == "route-safety") {
            api->beforeOwnedRouteFinalize = [&, failure] {
                if (failure == "identity") ++api->currentRouteGuid[0];
                else api->standbySafe = false;
            };
        } else api->failAlways = failure;
        WindowsWireGuardNetworkPolicy policy(api, journal);
        const bool prepared = policy.prepareProbeStandby(7U, config, {});
        if (failure == "observe") {
            expect(prepared && api->observedPlans.empty(),
                "full address readiness ran while the adapter was still Down");
            expect(!policy.observeStandby(7U, config), "failed post-Up readiness was hidden");
            api->failAlways.reset();
            expect(policy.observeStandby(7U, config), "successful post-Up readback could not certify reserve");
        } else expect(!prepared, "deferring readiness weakened preparation's " + failure + " check");
    }
}

void ownedStandbyFallsBackOnlyAfterProbeCleanup()
{
    std::vector<std::string> events;
    const auto api = std::make_shared<TrackedNetworkApi>(events);
    const auto journal = std::make_shared<FakeJournal>();
    const auto config = configuration();
    api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
    api->probeGuardSupported = true;
    api->failAlways = "probe-guard+";
    WindowsWireGuardNetworkPolicy policy(api, journal);
    expect(policy.prepareOwnedStandby(7U, config, {}) && policy.observeStandby(7U, config),
        "refused probe isolation prevented route-free transport readiness");
    const auto refused = std::ranges::find(events, "probe-guard+");
    const auto removed = std::ranges::find(events, "guard-");
    expect(refused < removed && removed < events.end() && api->probeRoutesCreated.empty() &&
        journal->records.size() == 1U &&
        journal->records.front().plan.role == WindowsWireGuardNetworkPlanRole::Standby,
        "probe fallback left isolated route authority or skipped cleanup");
    expect(policy.release(7U), "transport fallback could not be retired");
}

void probeStandbyRejectsUnsafeDefaultsAndRecoversJournaledPayload()
{
    auto config = configuration();
    for (const bool safe : {false, true}) {
        std::vector<std::string> events;
        auto api = std::make_shared<TrackedNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
        api->standbySafe = safe;
        {
            WindowsWireGuardNetworkPolicy first(api, journal);
            expect(first.prepareProbeStandby(7U, config, {}) == safe, "unsafe standby default admission mismatch");
            if (!safe) {
                expect(journal->records.empty() && api->probeRoutesCreated.empty() && api->payloads.empty(),
                    "unsafe standby mutated payload before default preference proof");
                continue;
            }
            expect(journal->records.front().routeCreationReceipts ==
                std::optional<std::vector<WindowsOwnedRouteReceipt>>{{WindowsOwnedRouteReceipt::Created}} &&
                journal->records.front().plan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby &&
                !journal->records.front().dnsChanged, "bound standby lacks durable exact cleanup authority");
        }
        WindowsWireGuardNetworkPolicy recovered(api, journal);
        expect(recovered.recoveryRequired() && recovered.rollback(7U) && recovered.release(7U) &&
            journal->records.empty() && api->payloads.at(7U).addresses.empty() &&
            api->payloads.at(7U).routes.empty() && api->probeRoutesRemoved.size() == 1U,
            "restart did not undo exactly the dormant payload");
    }
    config.peer.allowedNetworks = {{.address = ipv4(10U, 0U, 0U, 0U), .prefixLength = 8U}};
    expect(devour::agent::makeWindowsWireGuardProbeStandbyPlan(config).routes.empty(),
        "narrow AllowedIPs silently gained an internet default");
}

void failedDiagnosticPromotionRetainsExactDebtAndRestoresOwnedActive()
{
    for (const std::string failure : {"route4-", "dns+"}) {
        std::vector<std::string> events;
        auto api = std::make_shared<TrackedNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        WindowsWireGuardNetworkPolicy policy(api, journal);
        auto config = configuration();
        config.interfaceConfiguration.addresses.front().prefixLength = 24U;
        api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
        expect(policy.prepare(6U, config) && policy.commit(6U, config), "failure active fixture failed");
        const auto originalActive = api->payloads.at(6U);
        expect(policy.prepareProbeStandby(7U, config, {}) && policy.suspendActive(6U), "failure standby fixture failed");
        api->failOnce = failure;
        expect(!policy.promoteStandby(7U, config) && !journal->records.empty(),
            "failed diagnostic promotion erased cleanup debt");
        expect(policy.rollback(7U) && policy.release(7U) && policy.resumeActive(6U, config) &&
            api->payloads.at(6U) == originalActive && policy.observe(6U, config),
            "promotion failure could not clean the reserve and restore the owned active payload");
        expect(api->payloads.at(7U).addresses.empty() && api->payloads.at(7U).routes.empty() &&
            policy.release(6U) && journal->records.empty(), "failed promotion leaked a dormant/promoted payload");
    }
}

void ownedRouteFinalizersKeepExactTuplesAcrossRecordReplacement()
{
    std::vector<std::string> events;
    auto api = std::make_shared<TrackedNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    WindowsWireGuardNetworkPolicy policy(api, journal);
    auto config = configuration();
    config.interfaceConfiguration.addresses.push_back({.address = ipv6({0xfd, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2}), .prefixLength = 64U});
    config.peer.allowedNetworks = {
        {.address = ipv4(0U, 0U, 0U, 0U), .prefixLength = 1U},
        {.address = ipv4(128U, 0U, 0U, 0U), .prefixLength = 1U},
        {.address = ipv6({}), .prefixLength = 1U},
        {.address = ipv6({0x80}), .prefixLength = 1U},
    };
    api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
    api->onOwnedRouteFinalize = [&](const std::uint64_t luid, const WireGuardIpPrefix& route,
                                   const WindowsRouteInterfaceGuid& guid) {
        const auto record = std::ranges::find(journal->records, luid, &WindowsWireGuardNetworkJournalRecord::interfaceLuid);
        expect(record != journal->records.end() && !record->routesAdded.empty() &&
            record->routeInterfaceGuid == std::optional<WindowsRouteInterfaceGuid>{guid} &&
            record->routeCreationReceipts && !record->routeCreationReceipts->empty() &&
            record->routeCreationReceipts->back() == WindowsOwnedRouteReceipt::Created &&
            route == record->routesAdded.back() && route == api->ownedRouteAttempts.back().route,
            "route finalization tuple changed after its durable Created checkpoint replaced the record");
    };
    expect(policy.registerAgentManagedEndpoint(7U, config.peer.endpoint) && policy.prepare(7U, config) &&
        policy.commit(7U, config) && policy.observe(7U, config), "managed route checkpoint fixture failed");
    expect(api->ownedRouteFinalizations.size() == 4U && policy.suspendActive(7U) && policy.resumeActive(7U, config) &&
        policy.observe(7U, config) && api->ownedRouteFinalizations.size() == 8U,
        "resume lost a route iterator across durable record replacement");
    expect(policy.prepareProbeStandby(8U, config, {}) && policy.observeStandby(8U, config) &&
        api->ownedRouteFinalizations.size() == 10U && policy.suspendActive(7U) &&
        policy.promoteStandby(8U, config) && policy.observe(8U, config) &&
        api->ownedRouteFinalizations.size() == 14U,
        "diagnostic preparation/promotion lost a route iterator across durable record replacement");
    expect(policy.release(7U) && policy.release(8U) && journal->records.empty(), "route finalizer regression cleanup failed");
}

void probeStandbyFileJournalRetainsVersionSixReceipts()
{
    TemporaryNetworkDirectory temporary;
    auto config = configuration();
    std::vector<std::string> events;
    auto api = std::make_shared<TrackedNetworkApi>(events);
    api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
    auto journal = std::make_shared<ObservedFileJournal>(temporary.path());
    {
        WindowsWireGuardNetworkPolicy first(api, journal);
        expect(first.prepareProbeStandby(7U, config, {}), "file journal probe standby preparation failed");
    }
    const auto loaded = journal->load();
    expect(loaded.loaded() && loaded.records.size() == 1U && loaded.records.front().committed &&
        loaded.records.front().plan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby &&
        loaded.records.front().routeCreationReceipts->front() == WindowsOwnedRouteReceipt::Created,
        "version-six probe standby lost typed role or ownership receipt");
    WindowsWireGuardNetworkPolicy recovered(api, journal);
    expect(recovered.rollback(7U) && recovered.release(7U) && journal->load().records.empty(),
        "persisted probe standby could not be retired after restart");
    config.interfaceConfiguration.addresses.front().prefixLength = 24U;
    expectFileStep(recovered.prepare(6U, config), "active preparation after recovery", *journal, events);
    expectFileStep(recovered.commit(6U, config), "active commit after recovery", *journal, events);
    expectFileStep(recovered.prepareProbeStandby(7U, config, {}), "replacement diagnostic standby", *journal, events);
    expectFileStep(recovered.suspendActive(6U), "active suspension before diagnostic promotion", *journal, events);
    expectFileStep(recovered.promoteStandby(7U, config), "fully discharged host/default promotion generation", *journal, events);
    const bool promotedObserved = recovered.observe(7U, config);
    if (!promotedObserved) {
        const auto state = journal->load();
        const auto found = std::ranges::find(state.records, 7U, &WindowsWireGuardNetworkJournalRecord::interfaceLuid);
        const auto& native = api->payloads.at(7U);
        const auto expected = devour::agent::makeWindowsWireGuardNetworkPlan(config);
        std::string details = "promoted observation native_addresses=" + std::to_string(native.addresses == expected.interfaceAddresses) +
            " native_routes=" + std::to_string(native.routes == expected.routes) + " native_dns=" +
            std::to_string(native.dns == expected.dnsServers) + " native_guard=" + std::to_string(native.activeGuard) +
            " mtu4=" + std::to_string(native.ipv4Mtu) + " mtu6=" + std::to_string(native.ipv6Mtu) +
            " physical_count=" + std::to_string(api->physicalRoutes.size()) + " journal_loaded=" + std::to_string(state.loaded());
        if (found != state.records.end()) {
            auto stored = found->plan; stored.physicalHostRoute.reset();
            details += " plan_match=" + std::to_string(stored == expected) + " committed=" + std::to_string(found->committed) +
                " journal_role=" + std::to_string(static_cast<unsigned>(found->plan.role)) +
                " physical_added=" + std::to_string(found->physicalHostRouteAdded) +
                " physical_match=" + std::to_string(found->plan.physicalHostRoute &&
                    std::ranges::find(api->physicalRoutes, *found->plan.physicalHostRoute) != api->physicalRoutes.end());
        }
        expectFileStep(false, details, *journal, events);
    }
    expect(recovered.release(6U) && recovered.release(7U) && journal->load().records.empty(),
        "file journal promoted generation could not be retired");
}

void diagnosticStandbyAdmitsIpv4WithNoLosingIpv6Route()
{
    TemporaryNetworkDirectory temporary;
    auto config = configuration();
    config.interfaceConfiguration.addresses.push_back({.address = ipv6({0xfdU, 1U}), .prefixLength = 64U});
    std::vector<std::string> events;
    const auto api = std::make_shared<TrackedNetworkApi>(events);
    const auto journal = std::make_shared<ObservedFileJournal>(temporary.path());
    api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
    api->probeGuardSupported = true;
    api->unsafeProbeFamily = WireGuardAddressFamily::Ipv6;

    WindowsWireGuardNetworkPolicy policy(api, journal);
    expectFileStep(policy.prepare(6U, config) && policy.commit(6U, config), "dual-stack active", *journal, events);
    expectFileStep(policy.prepareOwnedStandby(7U, config, {}) && policy.observeStandby(7U, config),
        "IPv4 diagnostic requires no IPv6 alternate default", *journal, events);
    const auto saved = policy.currentPayloadPlan(7U);
    expect(saved && saved->role == WindowsWireGuardNetworkPlanRole::ProbeStandby &&
        saved->interfaceAddresses.size() == 1U && saved->routes.size() == 1U &&
        saved->interfaceAddresses.front().address.family == WireGuardAddressFamily::Ipv4 &&
        saved->routes.front().address.family == WireGuardAddressFamily::Ipv4,
        "reserve assigned address or losing route from unproved family");
    auto& source = config.interfaceConfiguration.addresses.front().address;
    const auto originalSource = source;
    source = ipv4(10U, 5U, 8U, 9U);
    expect(!policy.observeStandby(7U, config), "selected-family readback accepted another source address");
    source = originalSource;
    expectFileStep(policy.suspendActive(6U) && policy.promoteStandby(7U, config) && policy.observe(7U, config),
        "promotion restores full signed dual-stack configuration", *journal, events);
    expect(api->payloads.at(7U).addresses == config.interfaceConfiguration.addresses &&
        api->payloads.at(7U).routes == config.peer.allowedNetworks,
        "promoted tunnel omitted non-probe family payload");
    expectFileStep(policy.release(6U) && policy.release(7U), "dual-stack cleanup", *journal, events);
}

void successfulTransactionIsOrderedAndIdempotent()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    WindowsWireGuardNetworkPolicy policy(
        api, std::make_shared<FakeJournal>());
    const auto config = configuration();

    expect(policy.prepare(7U, config), "prepare failed");
    const auto afterPrepare = events.size();
    expect(
        policy.prepare(7U, config) &&
            events.size() == afterPrepare,
        "idempotent prepare repeated mutations");
    expect(policy.commit(7U, config), "commit failed");
    const auto afterCommit = events.size();
    expect(
        policy.commit(7U, config) &&
            events.size() == afterCommit,
        "idempotent commit repeated mutations");
    expect(policy.observe(7U, config), "observation failed");
    expect(
        policy.observeCurrent(7U),
        "current-plan observation failed");
    expect(policy.rollback(7U), "rollback failed");
    expect(policy.rollback(7U), "idempotent rollback failed");
    expect(policy.release(7U), "release failed");
    expect(policy.release(7U), "idempotent release failed");

    // The mutation order is the one `contracts/windows-wireguard-network-policy-v1.md`
    // fixes and must not be touched: DNS restore, routes in reverse, then IPv6
    // before IPv4 MTU, then addresses in reverse, and `guard-` strictly last so
    // the endpoint exemption never outlives the block that needs it.
    //
    // `interface-exists` is a read, not a mutation. Each cleanup phase asks it
    // once and may skip only interface-scoped undo on a positive "gone" — a
    // `nullopt` still runs the real calls and fails closed. Do not delete these
    // entries to "restore" the old sequence: their positions are what proves
    // the question is asked before the undo it guards, and never before a
    // forward write.
    expect(
        events == std::vector<std::string>{
            "snapshot", "guard+", "address4+",
            "mtu4+", "mtu6+", "route4+", "route6+",
            "dns+", "observe", "observe",
            "interface-exists", "dns-", "route6-", "route4-",
            // Idempotent rollback, then release retrying rollback and probing
            // again for its own phase.
            "interface-exists", "interface-exists", "interface-exists",
            "mtu6-", "mtu4-", "address4-",
            "guard-"},
        "network transaction ordering changed");
}

void userspaceAddressesRequireExplicitAdoption()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    WindowsWireGuardNetworkPolicy policy(
        api, std::make_shared<FakeJournal>());
    const auto config = configuration();
    expect(
        policy.prepareAdoptingAddresses(7U, config),
        "exact userspace address adoption failed");
    expect(
        std::ranges::find(events, "address4=") != events.end() &&
            std::ranges::find(events, "address4+") == events.end(),
        "userspace adoption created a competing address");
    expect(
        policy.rollback(7U) && policy.release(7U) &&
            std::ranges::find(events, "address4-") != events.end(),
        "adopted address was not journaled for teardown");
}

void prepareFailuresRemainGuardedUntilRelease()
{
    const std::vector<std::string> failures{
        "guard+", "address4+", "mtu4+", "mtu6+"};
    for (const auto& failure : failures) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        api->failOnce = failure;
        WindowsWireGuardNetworkPolicy policy(
            api, std::make_shared<FakeJournal>());
        const auto config = configuration();
        expect(
            !policy.prepare(7U, config),
            "prepare failure was accepted");
        expect(
            policy.rollback(7U),
            "partial prepare rollback failed");
        expect(
            policy.release(7U),
            "partial prepare release failed");
        expect(
            events.back() == "guard-" ||
                failure == "guard+",
            "guard was not retained until release");
    }
}

void snapshotFailurePerformsNoMutation()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    api->failOnce = "snapshot";
    WindowsWireGuardNetworkPolicy policy(
        api, std::make_shared<FakeJournal>());
    const auto config = configuration();
    expect(!policy.prepare(7U, config), "snapshot failure accepted");
    expect(policy.release(7U), "empty release failed");
    expect(
        events == std::vector<std::string>{"snapshot"},
        "snapshot failure mutated network");
}

void routeAndDnsFailuresRollBackBeforeGuardRelease()
{
    for (const auto& failure :
         std::vector<std::string>{"route6+", "dns+"}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        WindowsWireGuardNetworkPolicy policy(
            api, std::make_shared<FakeJournal>());
        const auto config = configuration();
        expect(policy.prepare(7U, config), "prepare failed");
        api->failOnce = failure;
        expect(
            !policy.commit(7U, config),
            "commit failure was accepted");
        expect(policy.rollback(7U), "rollback failed");
        const auto guardBeforeRelease =
            std::ranges::find(events, "guard-") == events.end();
        expect(
            guardBeforeRelease,
            "rollback removed guard before adapter close");
        expect(policy.release(7U), "release failed");
        expect(
            events.back() == "guard-",
            "guard was not the final cleanup operation");
    }
}

void observationFailureDoesNotChangeTrackedState()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    WindowsWireGuardNetworkPolicy policy(
        api, std::make_shared<FakeJournal>());
    const auto config = configuration();
    expect(policy.prepare(7U, config), "prepare failed");
    expect(policy.commit(7U, config), "commit failed");
    api->failOnce = "observe";
    expect(
        !policy.observe(7U, config),
        "observation failure accepted");
    expect(policy.rollback(7U), "rollback failed");
    expect(policy.release(7U), "release failed");
    expect(events.back() == "guard-", "guard cleanup missing");
}

void cleanupFailureRetainsGuardForRetry()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    WindowsWireGuardNetworkPolicy policy(
        api, std::make_shared<FakeJournal>());
    const auto config = configuration();
    expect(policy.prepare(7U, config), "prepare failed");
    expect(policy.commit(7U, config), "commit failed");
    api->failAlways = "route4-";
    expect(!policy.rollback(7U), "cleanup failure hidden");
    expect(!policy.release(7U), "unsafe release accepted");
    expect(
        std::ranges::find(events, "guard-") == events.end(),
        "guard removed while route cleanup was incomplete");
    api->failAlways.reset();
    expect(policy.release(7U), "cleanup retry failed");
    expect(events.back() == "guard-", "guard was not removed last");
}

void mismatchedStateIsRejectedWithoutMutation()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    WindowsWireGuardNetworkPolicy policy(
        api, std::make_shared<FakeJournal>());
    const auto config = configuration();
    const auto changed = configuration(0x11U, 8U);
    expect(policy.prepare(7U, config), "prepare failed");
    const auto before = events.size();
    // A plan that is not the one this leg was prepared with is rejected, and
    // naming a leg the policy does not hold changes nothing. Cleanup of a leg
    // that does not exist succeeds: that is what makes every teardown path
    // able to end.
    expect(
        !policy.commit(7U, changed) &&
            !policy.observe(7U, changed) &&
            !policy.observeCurrent(8U) &&
            policy.rollback(8U) &&
            policy.release(8U) &&
            events.size() == before,
        "mismatched policy state reached network API");
    expect(policy.release(7U), "final release failed");
}

void ipv6StandbyEndpointUsesPhysicalHostRoute()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>(&events);
    WindowsWireGuardNetworkPolicy policy(api, journal);
    auto config = configuration();
    config.peer.endpoint.address = ipv6({0x20U, 0x01U, 0x0dU, 0xb8U, 0U, 0U, 0U, 0U,
                                         0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x09U});
    const WindowsLanUnderlayRoute physical{
        .interfaceLuid = 43U,
        .destination = config.peer.endpoint.address,
        .source = ipv6({0x20U, 0x01U, 0x0dU, 0xb8U, 0x12U, 0x34U, 0U, 0U,
                        0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x02U}),
        .nextHop = ipv6({0xfeU, 0x80U, 0U, 0U, 0U, 0U, 0U, 0U,
                         0x02U, 0U, 0U, 0xffU, 0xfeU, 0U, 0U, 0x01U}),
        .metric = 0x5242U,
    };
    api->selectedPhysicalUnderlay = physical;
    events.clear();

    expect(policy.prepareStandby(7U, config, {}),
        "IPv6 standby endpoint was refused despite an exact physical host route");
    expect(journal->records.size() == 1U &&
            journal->records.front().plan.endpointOnly &&
            journal->records.front().plan.role == WindowsWireGuardNetworkPlanRole::Standby &&
            journal->records.front().plan.physicalHostRoute == physical &&
            journal->records.front().physicalHostRouteAdded &&
            journal->records.front().routesAdded.empty() &&
            !journal->records.front().dnsChanged &&
            api->attemptedPhysicalRoutes == std::vector{physical} &&
            api->observedPhysicalRoutes == std::vector{physical},
        "IPv6 standby endpoint did not stay endpoint-only on the physical host route");
}

void promotedActiveObservationRequiresPhysicalHostRoute()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>(&events);
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto config = configuration();
    const auto physical = underlayRoute(config.peer.endpoint);
    api->selectedPhysicalUnderlay = physical;

    expect(policy.prepareStandby(7U, config, {}) && policy.promoteStandby(7U, config),
        "promoted active fixture failed");
    api->observedPhysicalRoutes.clear();
    events.clear();
    const auto observedBeforeFailure = api->observedPlans.size();
    expect(policy.observe(7U, config) && api->observedPhysicalRoutes == std::vector{physical} &&
            api->observedPlans.size() == observedBeforeFailure + 1U,
        "promoted active observation skipped its physical host route");

    api->failAlways = "physical-observe";
    events.clear();
    const auto observedBefore = api->observedPlans.size();
    expect(!policy.observe(7U, config) && api->observedPlans.size() == observedBefore &&
            events == std::vector<std::string>{"physical-observe"},
        "promoted active observation accepted a missing physical host route");
}

void recoveredPromotedActiveMissingInterfaceRemovesPhysicalRouteBeforeJournalClear()
{
    for (const bool failRemoval : {false, true}) {
        std::vector<std::string> events;
        auto journal = std::make_shared<FakeJournal>(&events);
        const auto config = configuration();
        const auto physical = underlayRoute(config.peer.endpoint);
        {
            auto firstApi = std::make_shared<FakeNetworkApi>(events);
            firstApi->selectedPhysicalUnderlay = physical;
            WindowsWireGuardNetworkPolicy first(firstApi, journal);
            expect(first.registerAgentManagedEndpoint(7U, config.peer.endpoint) &&
                    first.prepareStandby(7U, config, {}) && first.promoteStandby(7U, config),
                "promoted active recovery fixture failed");
            expect(journal->records.size() == 1U &&
                    journal->records.front().plan.role == WindowsWireGuardNetworkPlanRole::Active &&
                    !journal->records.front().plan.endpointOnly &&
                    journal->records.front().plan.physicalHostRoute == physical &&
                    journal->records.front().physicalHostRouteAdded,
                "promoted active fixture lost its physical host-route obligation");
        }

        auto api = std::make_shared<FakeNetworkApi>(events);
        api->interfacePresence = false;
        if (failRemoval) api->failAlways = "physical-";
        WindowsWireGuardNetworkPolicy recovered(api, journal);
        events.clear();
        const bool released = recovered.releaseMissingInterface(7U);
        expect(api->removedPhysicalRoutes == std::vector{physical},
            "missing-interface cleanup did not target the exact physical host route");
        if (failRemoval) {
            expect(!released && recovered.recoveryRequired() && journal->records.size() == 1U &&
                    journal->records.front().physicalHostRouteAdded &&
                    events == std::vector<std::string>{"interface-exists", "physical-"},
                "physical-route removal failure cleared protected recovery state");
        } else {
            expect(released && !recovered.recoveryRequired() && journal->records.empty() &&
                    events == std::vector<std::string>{"interface-exists", "physical-",
                        "journal-save", "guard-", "journal-clear"},
                "missing-interface cleanup did not remove physical route before guard and journal clear");
        }
    }
}


void xrayNativeUdpLeaseNeverInstallsGenericEndpointExemption()
{
    constexpr auto maximum = (std::numeric_limits<std::uint64_t>::max)();
    for (const auto key : {maximum - 1U, maximum - 6U}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        WindowsWireGuardNetworkPolicy policy(api, journal);
        const auto config = configuration();
        api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
        expect(policy.prepareUserspaceEndpointLease(key, config.peer.endpoint, false, {}) &&
            policy.observeCurrent(key) && api->endpointGuardTcp.empty() &&
            api->endpointGuardObserveTcp.empty() &&
            std::ranges::find(events, "userspace-endpoint-guard+") != events.end() &&
            std::ranges::find(events, "userspace-endpoint-guard-observe") != events.end() &&
            policy.userspaceEndpointLeaseUnderlayLuid(key) == std::optional<std::uint64_t>{43U},
            "native UDP Xray bootstrap granted a generic endpoint hole or lost its exact physical lease");
        expect(policy.prepareUserspaceStandby(7U, config, key) &&
            policy.promoteStandby(7U, config) && policy.observeCurrent(7U) &&
            policy.suspendActive(7U) && policy.resumeActive(7U, config) &&
            policy.observeCurrent(7U) && api->endpointGuardTcp.empty() &&
            api->endpointGuardObserveTcp.empty(),
            "native UDP Xray promotion or resume synthesized an unbound endpoint permit");
        events.clear();
        WindowsWireGuardNetworkPolicy recovered(api, journal);
        expect(recovered.recoveryRequired() && recovered.release(7U) && recovered.release(key) &&
            journal->records.empty() && api->endpointGuardTcp.empty() &&
            std::ranges::find(events, "endpoint-guard+") == events.end(),
            "native UDP Xray recovery recreated a generic exemption instead of retiring its journal");
    }
}

void userspaceLeaseOwnsEndpointAcrossAdoptingPromotionAndSuspendResume()
{
    constexpr auto key = (std::numeric_limits<std::uint64_t>::max)();
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto config = configuration();
    api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
    expect(policy.prepareUserspaceEndpointLease(key, config.peer.endpoint, false, {}) &&
            policy.observeCurrent(key), "userspace endpoint lease was not ready before child start");
    expect(std::ranges::find(events, "snapshot") == events.end() &&
            api->attemptedPhysicalRoutes.size() == 1U &&
            api->endpointGuardTcp == std::vector<bool>{false},
        "synthetic lease touched an interface or lost exact transport");
    events.emplace_back("child-start");
    events.clear();
    expect(policy.prepareUserspaceStandby(7U, config, key) && policy.observeStandby(7U, config) &&
            policy.observeCurrent(7U) &&
            policy.userspaceEndpointLeaseInterfaceLuids(key) == std::vector<std::uint64_t>{7U},
        "real standby did not bind its exact lease");
    for (const auto& forbidden : {"address4+", "address4=", "mtu4+", "route4+", "dns+", "physical+"}) {
        expect(std::ranges::find(events, forbidden) == events.end(),
            std::string("userspace standby changed payload or duplicated lease: ") + forbidden);
    }
    events.clear();
    expect(!policy.rollback(key) && !policy.release(key) && events.empty(),
        "lease could be withdrawn while a real leg referenced it");
    expect(policy.promoteStandbyAdoptingAddresses(7U, config) && policy.observe(7U, config),
        "Hy2 exact-address adopting promotion failed");
    expect(std::ranges::find(events, "address4=") != events.end() &&
            std::ranges::find(events, "address4+") == events.end() &&
            std::ranges::find(events, "physical+") == events.end(),
        "adopting promotion created an address or another endpoint row");
    events.clear();
    expect(policy.suspendActive(7U) && policy.observeCurrent(7U) &&
            policy.observeCurrent(key) && policy.resumeActive(7U, config) && policy.observeCurrent(7U),
        "userspace child could not suspend/resume its retained exact payload plan");
    expect(std::ranges::find(events, "physical-") == events.end() &&
            std::ranges::find(events, "physical+") == events.end() &&
            std::ranges::find(events, "address4+") != events.end() &&
            api->attemptedPhysicalRoutes.size() == 1U,
        "suspend/resume transferred the endpoint lease or failed to restore removed addresses");
    expect(policy.rollback(7U) && policy.release(7U) && policy.observeCurrent(key),
        "real payload cleanup destroyed its lifetime lease");
    events.clear();
    expect(policy.rollback(key) && policy.release(key) && journal->records.empty() &&
            api->removedPhysicalRoutes.size() == 1U &&
            std::ranges::find(events, "physical-") < std::ranges::find(events, "guard-"),
        "lease teardown lost exact host-row ownership or guard ordering");
}

void userspaceRetirementClearsInterfaceDebtButRetainsBothGuardsAndLease()
{
    constexpr auto key = (std::numeric_limits<std::uint64_t>::max)();
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto config = configuration();
    api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
    expect(policy.prepareUserspaceEndpointLease(key, config.peer.endpoint, false, {}) &&
        policy.prepareUserspaceStandby(7U, config, key) &&
        policy.promoteStandbyAdoptingAddresses(7U, config), "userspace retirement fixture failed");
    const auto findRecord = [&](const std::uint64_t luid) {
        return std::ranges::find(journal->records, luid, &WindowsWireGuardNetworkJournalRecord::interfaceLuid);
    };
    expect(!findRecord(7U)->addressesAdded.empty() && findRecord(7U)->ipv4MtuChanged,
        "userspace fixture did not hold the interface obligations that block native TUN removal");
    events.clear();
    api->failOnce = "address4-";
    expect(!policy.prepareUserspaceAdapterRetirement(7U) &&
        !findRecord(7U)->addressesAdded.empty() && findRecord(7U)->guardInstalled &&
        findRecord(key)->physicalHostRouteAdded &&
        std::ranges::find(events, "guard-") == events.end() &&
        std::ranges::find(events, "physical-") == events.end(),
        "failed interface retirement erased its debt or released a child-lifetime guard");
    events.clear();
    expect(policy.prepareUserspaceAdapterRetirement(7U) &&
        policy.prepareUserspaceAdapterRetirement(7U), "interface retirement was not retriable/idempotent");
    const auto payload = findRecord(7U);
    expect(payload != journal->records.end() && payload->addressesAdded.empty() &&
        payload->routesAdded.empty() && !payload->ipv4MtuChanged && !payload->ipv6MtuChanged &&
        !payload->dnsChanged && !payload->committed && payload->guardInstalled &&
        findRecord(key)->physicalHostRouteAdded && api->removedPhysicalRoutes.empty() &&
        std::ranges::find(events, "guard-") == events.end() &&
        std::ranges::find(events, "physical-") == events.end() &&
        !policy.release(key),
        "native retirement still sees interface debt or lost a guard/endpoint lease before child stop");
    // The real runtime proves child termination between these two phases.
    expect(policy.release(7U) && policy.observeCurrent(key) &&
        policy.rollback(key) && policy.release(key) && journal->records.empty(),
        "post-child payload and lifetime-lease release did not finish");
    expect(policy.prepare(8U, config), "ordinary WG refusal fixture failed");
    const auto before = events;
    expect(!policy.prepareUserspaceAdapterRetirement(8U) && events == before,
        "userspace retirement API touched a normal WireGuard interface");
    expect(policy.release(8U), "ordinary WG refusal fixture cleanup failed");
}

void userspaceLeaseCollisionAndFailedAdoptionNeverOwnForeignRows()
{
    constexpr auto key = (std::numeric_limits<std::uint64_t>::max)() - 1U;
    const auto config = configuration();
    {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        WindowsWireGuardNetworkPolicy policy(api, journal);
        api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
        api->physicalCreateResult = WindowsLanUnderlayCreateResult::AlreadyExists;
        expect(!policy.prepareUserspaceEndpointLease(key, config.peer.endpoint, true, {}) &&
                policy.rollback(key) && policy.release(key) && api->removedPhysicalRoutes.empty(),
            "colliding endpoint row was adopted or deleted");
    }
    {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        WindowsWireGuardNetworkPolicy policy(api, journal);
        api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
        expect(policy.prepareUserspaceEndpointLease(key, config.peer.endpoint, true, {}) &&
                policy.prepareUserspaceStandby(7U, config, key), "adoption refusal fixture failed");
        expect(!policy.prepareUserspaceStandby(8U, config, key) &&
                !policy.prepareUserspaceStandby(key - 2U, config, key),
            "duplicate lease reference or synthetic TUN LUID was accepted");
        api->failOnce = "address4=";
        events.clear();
        expect(!policy.promoteStandbyAdoptingAddresses(7U, config) &&
                policy.rollback(7U) && policy.release(7U) &&
                std::ranges::find(events, "address4-") == events.end() &&
                api->removedPhysicalRoutes.empty(),
            "failed exact-address proof authorized deletion of the foreign row or lifetime lease");
        expect(policy.rollback(key) && policy.release(key), "adoption refusal lease cleanup failed");
    }
}

void userspacePermanentEndpointBorrowNeverGainsOwnership()
{
    constexpr auto key = (std::numeric_limits<std::uint64_t>::max)();
    for (const bool proven : {false, true}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        const auto config = configuration();
        api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
        api->physicalCreateResult = WindowsLanUnderlayCreateResult::AlreadyExists;
        api->borrowPermanent = proven;
        unsigned finalizations = 0U;
        api->beforeOwnedPhysicalFinalize = [&] { ++finalizations; };
        WindowsWireGuardNetworkPolicy policy(api, journal);
        expect(policy.prepareUserspaceEndpointLease(key, config.peer.endpoint, true, {}) == proven,
            "userspace old host route ignored permanent/GUID proof");
        expect(journal->records.front().physicalRouteCreationReceipt == WindowsOwnedRouteReceipt::Unowned &&
            finalizations == 0U, "existing endpoint route was modified or gained Created authority");
        if (proven) {
            expect(policy.prepareUserspaceEndpointLease(key - 1U, config.peer.endpoint, false, {}) &&
                policy.release(key) && policy.observeCurrent(key - 1U) && api->removedPhysicalRoutes.empty() &&
                policy.release(key - 1U), "one borrowed endpoint teardown invalidated the other engine's row");
        } else expect(policy.release(key), "refused borrow cleanup failed");
        expect(journal->records.empty() && api->removedPhysicalRoutes.empty() && finalizations == 0U,
            "borrowed endpoint route was modified or deleted");
    }
}

void userspaceSharedEndpointTransfersOnlyPositiveCreatedReceipt()
{
    constexpr auto first = (std::numeric_limits<std::uint64_t>::max)();
    constexpr auto second = first - 1U;
    for (const bool crashBetweenTransferAndRelinquish : {false, true}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        const auto config = configuration();
        api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
        WindowsWireGuardNetworkPolicy policy(api, journal);
        expect(policy.prepareUserspaceEndpointLease(first, config.peer.endpoint, false, {}),
            "first userspace host route fixture failed");
        api->physicalCreateResult = WindowsLanUnderlayCreateResult::AlreadyExists;
        api->borrowPermanent = true;
        expect(policy.prepareUserspaceEndpointLease(second, config.peer.endpoint, true, {}),
            "second engine could not share the first engine's endpoint row");
        if (crashBetweenTransferAndRelinquish) {
            // Recipient is durable first. Crash before the creator can write
            // relinquishment leaves two receipts, never zero ownership.
            journal->failSaveAtCall = journal->saveCalls + 2U;
            expect(!policy.rollback(first) && api->removedPhysicalRoutes.empty(),
                "failed transfer checkpoint deleted a route still used by another engine");
            journal->failSaveAtCall.reset();
            WindowsWireGuardNetworkPolicy restarted(api, journal);
            expect(restarted.journalHealthy() && restarted.release(first) && api->removedPhysicalRoutes.empty() &&
                restarted.release(second) && journal->records.empty() && api->removedPhysicalRoutes.size() == 1U,
                "restart with duplicate Created receipts removed a shared row early or twice");
        } else {
            journal->failSaveAtCall = journal->saveCalls + 1U;
            expect(!policy.release(first) && api->removedPhysicalRoutes.empty(),
                "failed recipient receipt publication allowed creator deletion");
            journal->failSaveAtCall.reset();
            expect(policy.release(first) && api->removedPhysicalRoutes.empty() && journal->records.size() == 1U &&
                journal->records.front().physicalRouteCreationReceipt == WindowsOwnedRouteReceipt::Created,
                "first Stop deleted the second engine's row or lost its positive receipt");
            expect(policy.observeCurrent(second) && policy.release(second) && journal->records.empty() &&
                api->removedPhysicalRoutes.size() == 1U, "last shared endpoint did not delete its exact Created row");
        }
    }
}

void userspaceSharedNativeHostRowSurvivesSourceAddressChange()
{
    constexpr auto first = (std::numeric_limits<std::uint64_t>::max)();
    constexpr auto second = first - 1U;
    for (const bool sameMetric : {false, true}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        const auto config = configuration();
        const auto original = underlayRoute(config.peer.endpoint);
        api->selectedPhysicalUnderlay = original;
        WindowsWireGuardNetworkPolicy policy(api, journal);
        expect(policy.prepareUserspaceEndpointLease(first, config.peer.endpoint, false, {}),
            "native host-row source fixture failed");
        auto changed = original;
        changed.source = ipv4(192U, 168U, 1U, 101U);
        if (!sameMetric) ++changed.metric;
        api->selectedPhysicalUnderlay = changed;
        api->physicalCreateResult = WindowsLanUnderlayCreateResult::AlreadyExists;
        api->borrowPermanent = true;
        expect(policy.prepareUserspaceEndpointLease(second, config.peer.endpoint, true, {}),
            "second endpoint could not borrow its native row after a source change");
        if (sameMetric) {
            expect(policy.release(first) && api->removedPhysicalRoutes.empty() &&
                policy.observeCurrent(second) && policy.release(second) &&
                api->removedPhysicalRoutes == std::vector{changed} && journal->records.empty(),
                "source change hid the borrower or lost exact Created ownership transfer");
        } else {
            expect(!policy.release(first) && api->removedPhysicalRoutes.empty() &&
                policy.observeCurrent(second), "changed metric hid a native-key sibling and permitted early deletion");
            expect(policy.release(second) && api->removedPhysicalRoutes.empty() &&
                policy.release(first) && api->removedPhysicalRoutes == std::vector{original} && journal->records.empty(),
                "ambiguous metric transfer invented Created ownership or lost the original exact receipt");
        }
    }
}

void isolatedUserspaceRetirementCannotHideLivePayloadOrUnknownJournal()
{
    constexpr auto key = (std::numeric_limits<std::uint64_t>::max)();
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    const auto config = configuration();
    api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
    WindowsWireGuardNetworkPolicy policy(api, journal);
    expect(policy.prepareUserspaceEndpointLease(key, config.peer.endpoint, false, {}) &&
        policy.prepareUserspaceStandby(7U, config, key), "isolated retirement fixture failed");
    expect(!policy.retirementDebtIsolatedToUserspaceLeases({key}) &&
        policy.isIsolatedUserspaceRetirementLuid(key) && !policy.isIsolatedUserspaceRetirementLuid(7U),
        "an untouched live standby masqueraded as detached retirement");
    expect(policy.promoteStandbyAdoptingAddresses(7U, config) &&
        !policy.retirementDebtIsolatedToUserspaceLeases({key}), "active payload debt admitted another engine");
    expect(policy.prepareUserspaceAdapterRetirement(7U) &&
        policy.retirementDebtIsolatedToUserspaceLeases({key}) &&
        policy.isIsolatedUserspaceRetirementLuid(key) && policy.isIsolatedUserspaceRetirementLuid(7U) &&
        !policy.isIsolatedUserspaceRetirementLuid(999U), "fully detached owned retirement was globally blocking");
    expect(!policy.retirementDebtIsolatedToUserspaceLeases({key - 1U}) &&
        !policy.retirementDebtIsolatedToUserspaceLeases({}) &&
        !policy.retirementDebtIsolatedToUserspaceLeases({key, key}) &&
        !policy.retirementDebtIsolatedToUserspaceLeases({7U}), "unproved or duplicate slot keys admitted debt");
    journal->failLoad = true;
    expect(!policy.retirementDebtIsolatedToUserspaceLeases({key}) &&
        !policy.isIsolatedUserspaceRetirementLuid(key) && !policy.isIsolatedUserspaceRetirementLuid(7U),
        "unreadable journal was isolated optimistically");
    journal->failLoad = false;
    auto mismatch = journal->records.front();
    journal->records.front().guardInstalled = false;
    expect(!policy.retirementDebtIsolatedToUserspaceLeases({key}) &&
        !policy.isIsolatedUserspaceRetirementLuid(key) && !policy.isIsolatedUserspaceRetirementLuid(7U),
        "durable mismatch admitted independent connection");
    journal->records.front() = mismatch;
    expect(policy.prepare(8U, config) && !policy.retirementDebtIsolatedToUserspaceLeases({key}) &&
        policy.isIsolatedUserspaceRetirementLuid(key) && policy.isIsolatedUserspaceRetirementLuid(7U) &&
        !policy.isIsolatedUserspaceRetirementLuid(8U),
        "independent WG payload was hidden by userspace isolation");
    expect(policy.release(8U) && policy.release(7U) && policy.release(key), "isolation fixture cleanup failed");
}

void userspaceRecoveredReferencesAreExactAndPayloadPrecedesLeaseCleanup()
{
    constexpr auto key = (std::numeric_limits<std::uint64_t>::max)() - 5U;
    auto journal = std::make_shared<FakeJournal>();
    const auto config = configuration();
    {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
        WindowsWireGuardNetworkPolicy policy(api, journal);
        expect(policy.prepareUserspaceEndpointLease(key, config.peer.endpoint, false, {}) &&
                policy.prepareUserspaceStandby(7U, config, key) &&
                policy.promoteStandby(7U, config), "userspace restart fixture failed");
    }
    const auto crashRecords = journal->records;
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    api->interfacePresence = false;
    WindowsWireGuardNetworkPolicy recovered(api, journal);
    expect(recovered.journalHealthy() && recovered.recoveryRequired() &&
            recovered.userspaceEndpointLeaseInterfaceLuids(key) == std::vector<std::uint64_t>{7U} &&
            recovered.userspaceEndpointLeaseInterfaceLuids(key + 1U).empty() &&
            !recovered.release(key) && !recovered.observeCurrent(key),
        "recovered references were cross-slot or permitted premature lease teardown/activation");
    expect(recovered.releaseMissingInterface(7U) &&
            recovered.userspaceEndpointLeaseInterfaceLuids(key).empty() &&
            recovered.rollback(key) && recovered.release(key) && journal->records.empty() &&
            api->removedPhysicalRoutes.size() == 1U,
        "vanished real TUN did not clean before its exact synthetic endpoint lease");
    auto orphanJournal = std::make_shared<FakeJournal>();
    orphanJournal->records = crashRecords;
    std::erase_if(orphanJournal->records, [key](const auto& record) { return record.interfaceLuid == key; });
    events.clear();
    WindowsWireGuardNetworkPolicy orphaned(api, orphanJournal);
    expect(!orphaned.journalHealthy() && !orphaned.release(7U) && !orphaned.releaseGlobalGuard() &&
            !orphanJournal->records.empty() && events.empty(),
        "missing lease authority was silently reconstructed or its cleanup evidence discarded");
}

void userspacePayloadRouteBoundPreservesSignedRoutes()
{
    constexpr auto key = (std::numeric_limits<std::uint64_t>::max)();
    auto config = configuration();
    config.peer.allowedNetworks.clear();
    constexpr auto routeCount = static_cast<std::uint8_t>(devour::agent::MaximumWireGuardAllowedNetworks + 1U);
    for (std::uint8_t index = 1U; index <= routeCount; ++index) {
        config.peer.allowedNetworks.push_back({.address = ipv4(100U, 64U, index, 0U), .prefixLength = 24U});
    }
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    WindowsWireGuardNetworkPolicy policy(api, journal);
    api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
    expect(policy.prepareUserspaceEndpointLease(key, config.peer.endpoint, false, {}) &&
            policy.prepareUserspaceStandby(7U, config, key) &&
            policy.promoteStandbyAdoptingAddresses(7U, config) &&
            policy.suspendActive(7U) && policy.resumeActive(7U, config) && policy.observe(7U, config),
        "bounded userspace route list did not survive promotion/suspend/resume");
    const auto real = std::ranges::find(journal->records, 7U, &WindowsWireGuardNetworkJournalRecord::interfaceLuid);
    expect(real != journal->records.end() && real->plan.routes == config.peer.allowedNetworks &&
            real->routesAdded == config.peer.allowedNetworks, "userspace route normalization changed supplied CIDRs");
    auto excessive = *real;
    for (std::uint8_t index = routeCount + 1U; index <= 97U; ++index) {
        excessive.plan.routes.push_back({.address = ipv4(100U, 64U, index, 0U), .prefixLength = 24U});
    }
    expect(!devour::agent::isValidWindowsWireGuardNetworkJournalRecord(excessive),
        "userspace payload accepted more than 96 routes");
    excessive = *real;
    excessive.plan.userspaceEndpointLease.reset();
    expect(!devour::agent::isValidWindowsWireGuardNetworkJournalRecord(excessive),
        "userspace route cap widened ordinary WireGuard/AWG records");
}

void standbyWithWideInnerPrefixesDoesNotTouchRoutePlane()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>(&events);
    WindowsWireGuardNetworkPolicy policy(api, journal);
    auto config = configuration();
    config.interfaceConfiguration.addresses = {
        {.address = ipv4(10U, 9U, 1U, 2U), .prefixLength = 24U},
        {.address = ipv6({0xfdU, 0x42U, 0U, 0U, 0U, 0U, 0U, 0U,
                         0U, 0U, 0U, 0U, 0U, 0U, 0U, 0x02U}), .prefixLength = 64U},
    };
    config.interfaceConfiguration.mtu = 1420U;
    const auto physical = underlayRoute(config.peer.endpoint);
    api->selectedPhysicalUnderlay = physical;

    events.clear();
    expect(policy.prepareStandby(7U, config, {}),
        "wide-prefix standby prepare failed");
    expect(journal->records.size() == 1U &&
            journal->records.front().plan.interfaceAddresses ==
                config.interfaceConfiguration.addresses &&
            journal->records.front().plan.mtu == config.interfaceConfiguration.mtu &&
            journal->records.front().addressesAdded.empty() &&
            !journal->records.front().ipv4MtuChanged &&
            !journal->records.front().ipv6MtuChanged &&
            journal->records.front().routesAdded.empty() &&
            !journal->records.front().dnsChanged &&
            !journal->records.front().committed,
        "standby did not preserve signed address metadata inertly");
    for (const auto& forbidden : {"address4+", "address6+", "mtu4+", "mtu6+",
             "route4+", "route6+", "dns+", "guard+"}) {
        expect(std::ranges::find(events, forbidden) == events.end(),
            std::string("standby touched payload route-plane operation ") + forbidden);
    }
    expect(std::ranges::find(events, "endpoint-guard+") != events.end() &&
            std::ranges::find(events, "physical+") != events.end() &&
            policy.observeStandby(7U, config),
        "standby did not keep only endpoint guard and physical host route");
    events.clear();
    expect(policy.observeCurrent(7U) && events == std::vector<std::string>{
            "endpoint-guard-observe", "physical-observe"},
        "current standby observation required committed payload or skipped exact endpoint proof");
    api->failOnce = "physical-observe";
    expect(!policy.observeCurrent(7U), "current standby observation accepted a missing physical route");
}

void suspendAndResumeMoveInterfaceConfigurationAroundPayloadState()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>(&events);
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto config = configuration();
    expect(policy.prepare(7U, config) && policy.commit(7U, config),
        "active suspend fixture failed");

    events.clear();
    expect(policy.suspendActive(7U), "active suspend failed");
    expect(journal->records.size() == 1U &&
            journal->records.front().plan.role == WindowsWireGuardNetworkPlanRole::SuspendedActive &&
            journal->records.front().plan.endpointOnly &&
            journal->records.front().addressesAdded.empty() &&
            !journal->records.front().ipv4MtuChanged &&
            !journal->records.front().ipv6MtuChanged &&
            journal->records.front().routesAdded.empty() &&
            !journal->records.front().dnsChanged &&
            !journal->records.front().committed,
        "suspended active retained payload addresses, MTU, routes or DNS");
    const auto dnsRestore = std::ranges::find(events, "dns-");
    const auto routeRestore = std::ranges::find(events, "route4-");
    const auto mtuRestore = std::ranges::find(events, "mtu4-");
    const auto addressRemove = std::ranges::find(events, "address4-");
    expect(dnsRestore != events.end() && routeRestore != events.end() &&
            mtuRestore != events.end() && addressRemove != events.end() &&
            dnsRestore < mtuRestore && routeRestore < mtuRestore &&
            mtuRestore < addressRemove,
        "suspend did not remove payload routes/DNS before MTU/address artifacts");
    expect(std::ranges::find(events, "endpoint-guard+") < dnsRestore &&
            std::ranges::find(events, "endpoint-guard+") < routeRestore &&
            std::ranges::find(events, "endpoint-guard-observe") != events.end(),
        "suspend did not revoke payload permits before native withdrawal");

    events.clear();
    expect(policy.observeCurrent(7U) && events == std::vector<std::string>{"endpoint-guard-observe"},
        "current suspended observation required payload state or skipped endpoint-only proof");
    api->failOnce = "endpoint-guard-observe";
    expect(!policy.observeCurrent(7U), "suspended observation accepted absent endpoint-only protection");

    events.clear();
    expect(policy.resumeActive(7U, config) && policy.observe(7U, config),
        "active resume failed");
    const auto addressAdd = std::ranges::find(events, "address4+");
    const auto mtuAdd = std::ranges::find(events, "mtu4+");
    const auto routeAdd = std::ranges::find(events, "route4+");
    const auto dnsAdd = std::ranges::find(events, "dns+");
    expect(addressAdd != events.end() && mtuAdd != events.end() &&
            routeAdd != events.end() && dnsAdd != events.end() &&
            addressAdd < routeAdd && mtuAdd < routeAdd && routeAdd < dnsAdd,
        "resume did not apply addresses/MTU before payload routes/DNS");
}

[[nodiscard]] WindowsWireGuardNetworkJournalRecord fileRecord(
    const std::filesystem::path& root, const std::uint64_t luid)
{
    const auto loaded = WindowsWireGuardNetworkJournal(root).load();
    expect(loaded.loaded(), "fresh file-journal reader failed journal_error=" +
        std::to_string(static_cast<int>(loaded.error)) + " last_error_snapshot=" +
        std::to_string(GetLastError()) + " load_stage=" +
        std::to_string(static_cast<int>(loaded.failureStage)));
    const auto found = std::ranges::find(loaded.records, luid,
        &WindowsWireGuardNetworkJournalRecord::interfaceLuid);
    expect(found != loaded.records.end(), "file-journal leg is absent");
    return *found;
}

void fileJournalUserspaceSharedEndpointReceiptsSurviveRestart()
{
    constexpr auto first = (std::numeric_limits<std::uint64_t>::max)();
    constexpr auto second = first - 1U;
    TemporaryNetworkDirectory temporary;
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<WindowsWireGuardNetworkJournal>(temporary.path());
    const auto config = configuration();
    api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
    {
        WindowsWireGuardNetworkPolicy policy(api, journal);
        expect(policy.prepareUserspaceEndpointLease(first, config.peer.endpoint, false, {}),
            "file journal first v6 endpoint receipt failed");
        api->physicalCreateResult = WindowsLanUnderlayCreateResult::AlreadyExists;
        api->borrowPermanent = true;
        expect(policy.prepareUserspaceEndpointLease(second, config.peer.endpoint, true, {}) &&
            policy.release(first) && api->removedPhysicalRoutes.empty(),
            "file journal endpoint receipt transfer failed");
        const auto saved = fileRecord(temporary.path(), second);
        expect(saved.routeCreationReceipts && saved.routeCreationReceipts->empty() &&
            saved.physicalRouteCreationReceipt == WindowsOwnedRouteReceipt::Created &&
            saved.physicalRouteInterfaceGuid == api->currentRouteGuid,
            "native v6 serializer lost the endpoint receipt/GUID");
    }
    WindowsWireGuardNetworkPolicy recovered(api, journal);
    expect(recovered.journalHealthy() && recovered.release(second) &&
        api->removedPhysicalRoutes.size() == 1U && journal->load().records.empty(),
        "native v6 parser or restart cleanup lost the last endpoint owner");
}

void fileJournalSuccessivePromotionsPreserveHostRouteGeneration()
{
    TemporaryNetworkDirectory temporary;
    std::vector<std::string> events;
    auto api = std::make_shared<TrackedNetworkApi>(events);
    auto journal = std::make_shared<ObservedFileJournal>(temporary.path());
    WindowsWireGuardNetworkPolicy policy(api, journal);
    auto a = configuration();
    auto b = configuration();
    auto c = configuration();
    b.peer.endpoint.address = ipv4(198U, 51U, 100U, 10U);
    c.peer.endpoint.address = ipv4(198U, 51U, 100U, 11U);
    const auto hostB = underlayRoute(b.peer.endpoint);
    const auto hostC = underlayRoute(c.peer.endpoint);

    expectFileStep(policy.prepare(7U, a), "A-to-B-to-C prepare A", *journal, events);
    expectFileStep(policy.commit(7U, a), "A-to-B-to-C commit A", *journal, events);
    expectFileStep(policy.observe(7U, a), "A-to-B-to-C observe A", *journal, events);
    api->selectedPhysicalUnderlay = hostB;
    expectFileStep(policy.prepareStandby(8U, b, {}), "A-to-B prepare reserve B", *journal, events);
    expectFileStep(policy.observeStandby(8U, b), "A-to-B observe reserve B", *journal, events);
    expectFileStep(policy.suspendActive(7U), "A-to-B suspend A", *journal, events);
    expectFileStep(policy.promoteStandby(8U, b), "A-to-B promote B", *journal, events);
    expectFileStep(policy.observe(8U, b), "A-to-B observe B", *journal, events);
    releaseFileLeg(policy, 7U, *journal, events, "A-to-B");
    expect(fileRecord(temporary.path(), 8U).plan.physicalHostRoute == hostB &&
            api->physicalRoutes == std::vector{hostB},
        "promoted B lost its inherited exact host route");

    api->selectedPhysicalUnderlay = hostC;
    expectFileStep(policy.prepareStandby(9U, c, {}), "B-to-C prepare reserve C", *journal, events);
    expectFileStep(policy.observeStandby(9U, c), "B-to-C observe reserve C", *journal, events);
    expectFileStep(policy.suspendActive(8U), "B-to-C suspend B", *journal, events);
    const auto suspendedB = fileRecord(temporary.path(), 8U);
    expect(suspendedB.plan.role == WindowsWireGuardNetworkPlanRole::SuspendedActive &&
            suspendedB.plan.physicalHostRoute == hostB && !suspendedB.physicalHostRouteAdded &&
            suspendedB.addressesAdded.empty() && suspendedB.routesAdded.empty() &&
            !suspendedB.dnsChanged && !suspendedB.committed &&
            api->payloads[8U].addresses.empty() && api->payloads[8U].routes.empty() &&
            api->payloads[8U].ipv4Mtu == 1500U && api->payloads[8U].endpointGuard &&
            api->physicalRoutes == std::vector{hostC},
        "suspended B changed generation identity or retained native payload/host state");
    expectFileStep(policy.promoteStandby(9U, c), "B-to-C promote C", *journal, events);
    expectFileStep(policy.observe(9U, c), "B-to-C observe C", *journal, events);
    releaseFileLeg(policy, 8U, *journal, events, "B-to-C");
    const auto activeC = fileRecord(temporary.path(), 9U);
    expect(activeC.committed && activeC.plan.role == WindowsWireGuardNetworkPlanRole::Active &&
            activeC.plan.physicalHostRoute == hostC && activeC.physicalHostRouteAdded &&
            api->physicalRoutes == std::vector{hostC} && policy.observeCurrent(9U),
        "active C or B cleanup lost the surviving payload/physical route");
    expect(!policy.releaseGlobalGuard() &&
            std::ranges::find(events, "guard-off") == events.end(),
        "global protection was released while C was active");
    releaseFileLeg(policy, 9U, *journal, events, "A-to-B-to-C final Stop");
    expectFileStep(devour::agent::confirmEmptyWindowsWireGuardNetworkJournal(*journal),
        "A-to-B-to-C final strict empty proof", *journal, events);
    expect(journal->lastLoad.has_value() && journal->lastLoad->loaded() &&
            journal->lastLoad->records.empty(),
        "A-to-B-to-C cleanup retained durable records");
    expect(api->physicalRoutes.empty() && api->payloads[9U].addresses.empty() &&
            api->payloads[9U].routes.empty() && !api->payloads[9U].activeGuard,
        "A-to-B-to-C cleanup retained native payload/physical state");
    releaseFileGuard(policy, *journal, events, "A-to-B-to-C final Stop");
    expect(std::ranges::count(events, "guard-off") == 1,
        "global protection changed during the promotion chain");
}

void fileJournalPartialSuspendRequiresProvenResume()
{
    for (const auto failure : {"dns-", "route6-", "physical-", "mtu6-",
             "address4-", "endpoint-guard-observe"}) {
        TemporaryNetworkDirectory temporary;
        std::vector<std::string> events;
        auto api = std::make_shared<TrackedNetworkApi>(events);
        auto journal = std::make_shared<ObservedFileJournal>(temporary.path());
        WindowsWireGuardNetworkPolicy policy(api, journal);
        const auto config = configuration();
        const auto physical = underlayRoute(config.peer.endpoint);
        api->selectedPhysicalUnderlay = physical;
        expectFileStep(policy.prepareStandby(7U, config, {}), "partial suspend prepare", *journal, events);
        expectFileStep(policy.promoteStandby(7U, config), "partial suspend promote", *journal, events);
        expectFileStep(policy.observe(7U, config), "partial suspend observe", *journal, events);
        api->failOnce = failure;
        expect(!policy.suspendActive(7U) && !policy.observeCurrent(7U),
            std::string("partial suspend was reported healthy at ") + failure);
        expectFileStep(!api->failOnce.has_value(),
            std::string("partial suspend injection not reached: ") + failure, *journal, events);
        expect(fileRecord(temporary.path(), 7U).plan.physicalHostRoute == physical &&
                !policy.releaseGlobalGuard(), "partial suspend lost durable route identity/protection");
        expectFileStep(policy.resumeActive(7U, config),
            std::string("partial suspend resume ") + failure, *journal, events);
        expectFileStep(policy.observe(7U, config),
            std::string("partial suspend resume readback ") + failure, *journal, events);
        expect(api->physicalRoutes == std::vector{physical},
            "partial suspend resume did not retain one exact native physical row");
        const auto restored = fileRecord(temporary.path(), 7U);
        expect(restored.plan.role == WindowsWireGuardNetworkPlanRole::Active && restored.committed &&
                restored.plan.physicalHostRoute == physical && restored.physicalHostRouteAdded &&
                restored.routesAdded == config.peer.allowedNetworks && restored.dnsChanged &&
                api->payloads[7U].addresses == config.interfaceConfiguration.addresses &&
                api->payloads[7U].dns == config.interfaceConfiguration.dnsServers &&
                std::ranges::find(events, "guard-off") == events.end(),
            "partial suspend resume did not prove full restored state under protection");
        releaseFileLeg(policy, 7U, *journal, events, std::string("partial suspend ") + failure);
        releaseFileGuard(policy, *journal, events, std::string("partial suspend ") + failure);
    }
}

void fileJournalSuspendCheckpointFailureRetainsRecoverableIdentity()
{
    TemporaryNetworkDirectory temporary;
    std::vector<std::string> events;
    auto api = std::make_shared<TrackedNetworkApi>(events);
    auto journal = std::make_shared<ObservedFileJournal>(temporary.path());
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto config = configuration();
    const auto physical = underlayRoute(config.peer.endpoint);
    api->selectedPhysicalUnderlay = physical;
    expectFileStep(policy.prepareStandby(7U, config, {}), "checkpoint prepare", *journal, events);
    expectFileStep(policy.promoteStandby(7U, config), "checkpoint promote", *journal, events);
    struct FileLock {
        HANDLE handle{INVALID_HANDLE_VALUE};
        ~FileLock() { if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle); }
    } locked;
    api->beforePhysicalRemove = [&] {
        if (locked.handle == INVALID_HANDLE_VALUE) {
            locked.handle = CreateFileW(journal->journalPath(7U).c_str(), GENERIC_READ,
                FILE_SHARE_READ, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        }
    };
    expect(!policy.suspendActive(7U) && api->physicalRoutes.empty() &&
            locked.handle != INVALID_HANDLE_VALUE &&
            !policy.observeCurrent(7U) && !policy.releaseGlobalGuard(),
        "failed checkpoint after native removal claimed a retained working active");
    api->beforePhysicalRemove = {};
    CloseHandle(locked.handle);
    locked.handle = INVALID_HANDLE_VALUE;
    const auto retained = fileRecord(temporary.path(), 7U);
    expect(retained.plan.physicalHostRoute == physical && retained.physicalHostRouteAdded,
        "failed checkpoint discarded the outstanding physical route obligation");
    expectFileStep(policy.resumeActive(7U, config), "checkpoint resume", *journal, events);
    expectFileStep(policy.observe(7U, config), "checkpoint resume readback", *journal, events);
    expect(api->physicalRoutes == std::vector{physical},
        "checkpoint resume did not restore the one exact physical row");
    releaseFileLeg(policy, 7U, *journal, events, "suspend checkpoint recovery");
    releaseFileGuard(policy, *journal, events, "suspend checkpoint recovery");
}

void fileJournalResumeReadbackFailureStaysProtectedAndRetryable()
{
    for (const auto failure : {"physical-observe", "observe"}) {
        TemporaryNetworkDirectory temporary;
        std::vector<std::string> events;
        auto api = std::make_shared<TrackedNetworkApi>(events);
        auto journal = std::make_shared<ObservedFileJournal>(temporary.path());
        WindowsWireGuardNetworkPolicy policy(api, journal);
        const auto config = configuration();
        const auto physical = underlayRoute(config.peer.endpoint);
        api->selectedPhysicalUnderlay = physical;
        expectFileStep(policy.prepareStandby(7U, config, {}), "readback prepare", *journal, events);
        expectFileStep(policy.promoteStandby(7U, config), "readback promote", *journal, events);
        expectFileStep(policy.suspendActive(7U), "readback suspend", *journal, events);
        api->failOnce = failure;
        expect(!policy.resumeActive(7U, config) && !policy.observe(7U, config) &&
                !policy.releaseGlobalGuard() &&
                fileRecord(temporary.path(), 7U).plan.physicalHostRoute == physical,
            "failed resume readback claimed health or lost protected durable identity");
        expectFileStep(!api->failOnce.has_value(),
            std::string("resume readback injection not reached: ") + failure, *journal, events);
        expectFileStep(policy.resumeActive(7U, config),
            std::string("resume readback retry ") + failure, *journal, events);
        expectFileStep(policy.observe(7U, config),
            std::string("resume readback retry observe ") + failure, *journal, events);
        expect(api->physicalRoutes == std::vector{physical} &&
                std::ranges::find(events, "guard-off") == events.end(),
            "resume readback retry lost physical state or global protection");
        releaseFileLeg(policy, 7U, *journal, events, std::string("resume readback ") + failure);
        releaseFileGuard(policy, *journal, events, std::string("resume readback ") + failure);
    }
}

void fileJournalDeletePendingKeepsGlobalGuardUntilFreshRead()
{
    TemporaryNetworkDirectory temporary;
    std::vector<std::string> events;
    auto api = std::make_shared<TrackedNetworkApi>(events);
    auto journal = std::make_shared<ObservedFileJournal>(temporary.path());
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto config = configuration();
    expectFileStep(policy.prepare(7U, config), "delete pending prepare", *journal, events);
    expectFileStep(policy.commit(7U, config), "delete pending commit", *journal, events);
    struct AttributeHandle {
        HANDLE handle{INVALID_HANDLE_VALUE};
        ~AttributeHandle() { if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle); }
    } holder;
    // Open only after every rollback/interface checkpoint, immediately before
    // the per-leg guard removal and clear. An earlier holder can interfere with
    // checkpoint replacement and would test a different failure boundary.
    api->beforeGuardRemove = [&] {
        holder.handle = CreateFileW(journal->journalPath(7U).c_str(), 0U,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
            FILE_ATTRIBUTE_NORMAL, nullptr);
    };
    const bool releasedWhileHeld = policy.release(7U);
    api->beforeGuardRemove = {};
    expect(holder.handle != INVALID_HANDLE_VALUE, "delete pending holder could not open file");
    FILE_STANDARD_INFO state{};
    expect(GetFileInformationByHandleEx(holder.handle, FileStandardInfo, &state, sizeof(state)) &&
            state.DeletePending && !releasedWhileHeld,
        "delete pending clear did not retain debt until strict absence proof");
    expect(api->payloads[7U].addresses.empty() && api->payloads[7U].routes.empty() &&
            !api->payloads[7U].activeGuard &&
            policy.pendingInterfaceLuids() == std::vector<std::uint64_t>{7U},
        "delete pending cleanup lost debt or retained native payload/per-leg guard");
    const auto pending = journal->load();
    std::cout << "[DIAG] delete pending file journal_error=" << static_cast<int>(pending.error)
              << " " << journal->failure << '\n';
    expect(!pending.loaded() && !policy.releaseGlobalGuard() &&
            std::ranges::find(events, "guard-off") == events.end(),
        "delete pending journal did not retain global protection until positive empty read");
    CloseHandle(holder.handle);
    holder.handle = INVALID_HANDLE_VALUE;
    releaseFileLeg(policy, 7U, *journal, events, "delete pending holder closed Stop retry");
    const auto empty = journal->load();
    expectFileStep(empty.loaded(), "delete pending holder closed load", *journal, events);
    expect(empty.records.empty(), "delete pending holder close retained journal entry");
    releaseFileGuard(policy, *journal, events, "delete pending holder closed retry");
}

enum class PostClearCase {
    TransientName, PersistentName, CorruptSurvivor, NewGeneration, MissingInterfaceNewGeneration,
};

void fileJournalPostClearProof(const PostClearCase scenario)
{
    TemporaryNetworkDirectory temporary;
    std::vector<std::string> events;
    auto api = std::make_shared<TrackedNetworkApi>(events);
    auto journal = std::make_shared<ObservedFileJournal>(temporary.path());
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto config = configuration();
    expectFileStep(policy.prepare(7U, config), "post-clear prepare", *journal, events);
    expectFileStep(policy.commit(7U, config), "post-clear commit", *journal, events);
    if (scenario == PostClearCase::CorruptSurvivor) {
        expectFileStep(policy.prepare(8U, config), "post-clear survivor prepare", *journal, events);
        expectFileStep(policy.commit(8U, config), "post-clear survivor commit", *journal, events);
    }
    auto replacement = fileRecord(temporary.path(), 7U);
    replacement.plan.endpoint.address = ipv4(198U, 51U, 100U, 42U);
    std::vector<std::uint8_t> replacementBytes;
    if (scenario == PostClearCase::NewGeneration ||
        scenario == PostClearCase::MissingInterfaceNewGeneration) {
        WindowsWireGuardNetworkJournal staged(temporary.path() / "replacement");
        expect(staged.save(replacement) == WindowsWireGuardNetworkJournalError::None,
            "could not stage a valid replacement generation");
        std::ifstream input(staged.journalPath(7U), std::ios::binary);
        replacementBytes.assign(std::istreambuf_iterator<char>(input),
            std::istreambuf_iterator<char>());
        expect(!replacementBytes.empty(), "replacement generation bytes unavailable");
    }
    std::unique_ptr<WindowsWireGuardNetworkPolicy> recovered;
    auto* owner = &policy;
    if (scenario == PostClearCase::MissingInterfaceNewGeneration) {
        recovered = std::make_unique<WindowsWireGuardNetworkPolicy>(api, journal);
        owner = recovered.get();
        expect(owner->recoveryRequired(), "missing-interface fixture was not recovered");
        api->interfacePresence = false;
        api->payloads[7U] = {.activeGuard = true};
    }
    const auto stub = temporary.path() / L"WIREGUARD-NETWORK-LEG.V1.0000000000000007.tmp";
    std::atomic<bool> deletePendingObserved{false};
    std::atomic<bool> allowTransientRemoval{false};
    std::atomic<int> workerError{0};
    std::atomic<int> observedStage{0};
    std::jthread worker;
    api->beforeGuardRemove = [&] {
        const HANDLE held = CreateFileW(journal->journalPath(7U).c_str(), 0U,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
            OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        if (held == INVALID_HANDLE_VALUE) { workerError = 1; return; }
        worker = std::jthread([&, held](const std::stop_token stop) {
            struct Holder {
                HANDLE handle;
                ~Holder() { if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle); }
                void close() { CloseHandle(handle); handle = INVALID_HANDLE_VALUE; }
            } holder{held};
            try {
                const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds{2};
                FILE_STANDARD_INFO state{};
                while (!stop.stop_requested() && std::chrono::steady_clock::now() < deadline) {
                    if (!GetFileInformationByHandleEx(held, FileStandardInfo, &state, sizeof(state))) {
                        workerError = 2; return;
                    }
                    if (state.DeletePending) break;
                    std::this_thread::sleep_for(std::chrono::milliseconds{1});
                }
                if (!state.DeletePending) { workerError = 3; return; }
                deletePendingObserved = true;
                WindowsWireGuardNetworkJournal fresh(temporary.path());
                if (scenario == PostClearCase::TransientName || scenario == PostClearCase::PersistentName) {
                    const HANDLE created = CreateFileW(stub.c_str(), GENERIC_WRITE, 0U,
                        nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
                    if (created == INVALID_HANDLE_VALUE) { workerError = 4; return; }
                    CloseHandle(created);
                    const auto rejected = fresh.load();
                    observedStage = static_cast<int>(rejected.failureStage);
                    if (rejected.error != WindowsWireGuardNetworkJournalError::InvalidRecord ||
                        rejected.failureStage != devour::agent::WindowsWireGuardNetworkJournalLoadFailureStage::UnreadableFileName) {
                        workerError = 5; return;
                    }
                    holder.close();
                    if (scenario == PostClearCase::TransientName) {
                        // Keep namespace debt until the first explicit Stop
                        // has refused. A later retry must establish clean state.
                        while (!allowTransientRemoval && !stop.stop_requested() &&
                            std::chrono::steady_clock::now() < deadline)
                            std::this_thread::sleep_for(std::chrono::milliseconds{1});
                        if (!allowTransientRemoval) { workerError = 15; return; }
                        if (!DeleteFileW(stub.c_str())) workerError = 6;
                    }
                } else if (scenario == PostClearCase::CorruptSurvivor) {
                    const HANDLE corrupted = CreateFileW(journal->journalPath(8U).c_str(),
                        GENERIC_WRITE, 0U, nullptr, TRUNCATE_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
                    if (corrupted == INVALID_HANDLE_VALUE) { workerError = 7; return; }
                    const std::uint8_t byte{0U};
                    DWORD written = 0U;
                    const bool changed = WriteFile(corrupted, &byte, 1U, &written, nullptr) && written == 1U;
                    CloseHandle(corrupted);
                    if (!changed) { workerError = 8; return; }
                    holder.close();
                } else {
                    // Keep a strict name blocker until the new same-LUID
                    // generation is durable, so clear cannot prove absence in
                    // the interval after releasing the old holder.
                    const HANDLE created = CreateFileW(stub.c_str(), GENERIC_WRITE, 0U,
                        nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
                    if (created == INVALID_HANDLE_VALUE) { workerError = 9; return; }
                    CloseHandle(created);
                    struct WriterLock {
                        HANDLE handle{INVALID_HANDLE_VALUE};
                        OVERLAPPED overlapped{};
                        bool locked{false};
                        ~WriterLock() {
                            if (locked) UnlockFileEx(handle, 0U, 1U, 0U, &overlapped);
                            if (handle != INVALID_HANDLE_VALUE) CloseHandle(handle);
                        }
                    } lock;
                    const auto lockPath = temporary.path() / L".wireguard-network-journal.lock";
                    lock.handle = CreateFileW(lockPath.c_str(), GENERIC_READ | GENERIC_WRITE,
                        FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_EXISTING,
                        FILE_ATTRIBUTE_NORMAL, nullptr);
                    if (lock.handle == INVALID_HANDLE_VALUE ||
                        !LockFileEx(lock.handle, LOCKFILE_EXCLUSIVE_LOCK, 0U, 1U, 0U, &lock.overlapped)) {
                        workerError = 10; return;
                    }
                    lock.locked = true;
                    holder.close();
                    if (!DeleteFileW(stub.c_str())) { workerError = 12; return; }
                    const HANDLE replaced = CreateFileW(journal->journalPath(7U).c_str(),
                        GENERIC_WRITE, 0U, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
                    if (replaced == INVALID_HANDLE_VALUE) { workerError = 13; return; }
                    DWORD written = 0U;
                    const bool saved = WriteFile(replaced, replacementBytes.data(),
                        static_cast<DWORD>(replacementBytes.size()), &written, nullptr) &&
                        written == replacementBytes.size() && FlushFileBuffers(replaced);
                    CloseHandle(replaced);
                    if (!saved) { workerError = 14; return; }
                }
            } catch (...) { workerError = 11; }
        });
    };
    const bool released = scenario == PostClearCase::MissingInterfaceNewGeneration
        ? owner->releaseMissingInterface(7U) : owner->release(7U);
    api->beforeGuardRemove = {};
    allowTransientRemoval = true;
    worker.request_stop();
    if (worker.joinable()) worker.join();
    expectFileStep(workerError == 0 && deletePendingObserved,
        "post-clear worker error=" + std::to_string(workerError.load()), *journal, events);
    if (scenario == PostClearCase::TransientName) {
        expectFileStep(!released && std::ranges::find(events, "guard-off") == events.end(),
            "post-clear unknown-name protected refusal", *journal, events);
        expect(observedStage == 4 && !std::filesystem::exists(stub) &&
                policy.pendingInterfaceLuids() == std::vector<std::uint64_t>{7U},
            "transient unknown name was ignored or cleanup debt was forgotten");
        releaseFileLeg(policy, 7U, *journal, events, "transient name removed explicit Stop retry");
        releaseFileGuard(policy, *journal, events, "post-clear transient name");
        return;
    }
    expect(!released && !owner->releaseGlobalGuard() &&
            std::ranges::find(events, "guard-off") == events.end(),
        "persistent or replaced post-clear evidence did not retain protection/debt");
    if (scenario == PostClearCase::PersistentName) {
        expect(observedStage == 4 && std::filesystem::exists(stub) &&
                policy.pendingInterfaceLuids() == std::vector<std::uint64_t>{7U},
            "persistent unknown name was removed or forgotten by clear");
        expect(DeleteFileW(stub.c_str()), "could not remove the owned test stub");
        releaseFileLeg(policy, 7U, *journal, events, "persistent name removed explicit Stop");
        releaseFileGuard(policy, *journal, events, "persistent name removed explicit Stop");
    } else if (scenario == PostClearCase::CorruptSurvivor) {
        expect(std::filesystem::file_size(journal->journalPath(8U)) == 1U &&
                api->payloads[8U].routes == config.peer.allowedNetworks &&
                api->payloads[8U].activeGuard,
            "corrupt surviving evidence was deleted or its native leg changed");
    } else {
        const auto observed = fileRecord(temporary.path(), 7U);
        expect(observed == replacement &&
                journal->failure.find("journal_error=3") != std::string::npos &&
                owner->hasReplacementDebt() && owner->recoveryRequired(),
            "same-LUID replacement was deleted or not reported as conflict");
        // The replacement's durable receipt now describes another native
        // generation. Repeated Stop must not withdraw its payload or permit.
        api->payloads[7U] = {
            .addresses = replacement.plan.interfaceAddresses,
            .routes = replacement.plan.routes,
            .dns = replacement.plan.dnsServers,
            .ipv4Mtu = replacement.plan.mtu,
            .ipv6Mtu = replacement.plan.mtu,
            .activeGuard = true,
        };
        api->interfacePresence = true;
        const auto replacementPayload = api->payloads[7U];
        const auto eventCount = events.size();
        const auto clearCalls = journal->clearCalls;
        for (const auto stop : {2U, 3U}) {
            expect(!owner->rollback(7U) && !owner->release(7U) &&
                    !owner->releaseMissingInterface(7U) &&
                    !owner->canReleaseGlobalGuard() && !owner->releaseGlobalGuard(),
                "repeated Stop accepted stale cleanup debt: " + std::to_string(stop));
            std::ifstream input(journal->journalPath(7U), std::ios::binary);
            const std::vector<std::uint8_t> bytes{
                std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
            expect(bytes == replacementBytes && api->payloads[7U] == replacementPayload &&
                    events.size() == eventCount && journal->clearCalls == clearCalls &&
                    owner->pendingInterfaceLuids() == std::vector<std::uint64_t>{7U},
                "repeated Stop changed replacement bytes/resources/permit or debt: " +
                    std::to_string(stop));
        }
    }
}

void fileJournalTransientUnknownNameRequiresStrictClearProof()
{ fileJournalPostClearProof(PostClearCase::TransientName); }
void fileJournalPersistentUnknownNameRetainsDebt()
{ fileJournalPostClearProof(PostClearCase::PersistentName); }
void fileJournalCorruptSurvivorRetainsEvidenceAndProtection()
{ fileJournalPostClearProof(PostClearCase::CorruptSurvivor); }
void fileJournalNewGenerationIsNeverAutomaticallyDeleted()
{ fileJournalPostClearProof(PostClearCase::NewGeneration); }
void fileJournalMissingInterfaceReplacementBlocksRepeatedCleanup()
{ fileJournalPostClearProof(PostClearCase::MissingInterfaceNewGeneration); }

void saveConflictStopsCleanupAndLatchesReplacementDebt()
{
    std::vector<std::string> events;
    auto api = std::make_shared<TrackedNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>(&events);
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto config = configuration();
    expect(policy.prepare(7U, config) && policy.commit(7U, config),
        "save-conflict fixture could not activate");
    journal->conflictSaveAtCall = journal->saveCalls + 1U;
    events.clear();
    expect(!policy.release(7U) && policy.hasReplacementDebt() &&
            std::ranges::find(events, "dns-") != events.end() &&
            std::ranges::find(events, "route4-") == events.end() &&
            std::ranges::find(events, "route6-") == events.end() &&
            std::ranges::find(events, "guard-") == events.end(),
        "save conflict did not stop the current native cleanup before later obligations");
    const auto before = events;
    const auto remainingPayload = api->payloads[7U];
    const auto clearCalls = journal->clearCalls;
    for (const auto retry : {2U, 3U}) {
        expect(!policy.rollback(7U) && !policy.release(7U) &&
                !policy.releaseGlobalGuard() && events == before &&
                api->payloads[7U] == remainingPayload && journal->clearCalls == clearCalls,
            "save-conflicted old owner repeated destructive cleanup: " + std::to_string(retry));
    }
}

void createOwnedUnknownName(const std::filesystem::path& stub)
{
    const HANDLE created = CreateFileW(stub.c_str(), GENERIC_WRITE, 0U, nullptr,
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(created != INVALID_HANDLE_VALUE, "unknown-name test fixture unavailable");
    CloseHandle(created);
}

void globalReleaseTransientNameRequiresIndependentFreshProof()
{
    TemporaryNetworkDirectory temporary;
    std::vector<std::string> events;
    auto api = std::make_shared<TrackedNetworkApi>(events);
    auto journal = std::make_shared<ObservedFileJournal>(temporary.path());
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto stub = temporary.path() / L"WIREGUARD-NETWORK-LEG.V1.0000000000000007.tmp";
    std::size_t rejected = 0U;
    std::size_t consecutiveEmpty = 0U;
    bool removed = true;
    bool protectedAtRejection = true;
    journal->afterLoad = [&](const WindowsWireGuardNetworkJournalLoad& result) {
        if (result.failureStage == devour::agent::WindowsWireGuardNetworkJournalLoadFailureStage::UnreadableFileName) {
            ++rejected;
            consecutiveEmpty = 0U;
            protectedAtRejection = protectedAtRejection &&
                std::ranges::find(events, "guard-off") == events.end();
            removed = removed && DeleteFileW(stub.c_str());
        } else if (result.loaded() && result.records.empty()) {
            ++consecutiveEmpty;
        }
    };
    createOwnedUnknownName(stub);
    expectFileStep(policy.canReleaseGlobalGuard(), "global transient-name capability proof", *journal, events);
    expect(rejected == 1U && consecutiveEmpty >= 2U && removed &&
            std::ranges::find(events, "guard-off") == events.end(),
        "capability proof ignored a name or released native guard");
    createOwnedUnknownName(stub);
    const auto before = journal->loadCalls;
    bool nativeSawFreshProof = false;
    api->beforeGlobalGuardRelease = [&] {
        nativeSawFreshProof = rejected == 2U && consecutiveEmpty >= 2U &&
            journal->lastLoad.has_value() && journal->lastLoad->loaded() &&
            journal->lastLoad->records.empty();
    };
    releaseFileGuard(policy, *journal, events, "global transient-name release proof");
    expect(nativeSawFreshProof && protectedAtRejection && removed &&
            journal->loadCalls >= before + 3U && std::ranges::count(events, "guard-off") == 1,
        "release reused capability proof or called native before fresh strict empty observations");
}

void globalReleasePersistentNameRetainsGuardAndFile()
{
    TemporaryNetworkDirectory temporary;
    std::vector<std::string> events;
    auto api = std::make_shared<TrackedNetworkApi>(events);
    auto journal = std::make_shared<ObservedFileJournal>(temporary.path());
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto stub = temporary.path() / L"WIREGUARD-NETWORK-LEG.V1.0000000000000007.tmp";
    createOwnedUnknownName(stub);
    expect(!policy.canReleaseGlobalGuard() && !policy.releaseGlobalGuard() &&
            !devour::agent::confirmEmptyWindowsWireGuardNetworkJournal(*journal) &&
            std::filesystem::exists(stub) && std::filesystem::file_size(stub) == 0U &&
            std::ranges::find(events, "guard-off") == events.end(),
        "persistent unknown evidence was ignored/deleted or allowed native release");
    expect(DeleteFileW(stub.c_str()), "could not remove owned persistent-name fixture");
    releaseFileGuard(policy, *journal, events, "persistent name removed explicit release");
}

void globalReleaseReappearingValidRecordRefusesCachedEmpty()
{
    TemporaryNetworkDirectory temporary;
    std::vector<std::string> events;
    auto api = std::make_shared<TrackedNetworkApi>(events);
    auto journal = std::make_shared<ObservedFileJournal>(temporary.path());
    WindowsWireGuardNetworkPolicy policy(api, journal);
    expect(policy.canReleaseGlobalGuard(), "valid-record global fixture was not initially empty");
    const auto config = configuration();
    const auto plan = devour::agent::makeWindowsWireGuardNetworkPlan(config);
    const WindowsWireGuardNetworkJournalRecord record{
        .interfaceLuid = 7U, .plan = plan,
        .snapshot = {.ipv4Mtu = 1500U, .ipv6Mtu = 1500U},
        .guardInstalled = true, .addressesAdded = plan.interfaceAddresses,
        .ipv4MtuChanged = true, .ipv6MtuChanged = true, .routesAdded = plan.routes,
        .dnsChanged = true, .committed = true,
    };
    bool inserted = false;
    bool saved = false;
    journal->afterLoad = [&](const WindowsWireGuardNetworkJournalLoad& result) {
        if (!inserted && result.loaded() && result.records.empty()) {
            inserted = true;
            saved = WindowsWireGuardNetworkJournal(temporary.path()).save(record) ==
                WindowsWireGuardNetworkJournalError::None;
        }
    };
    expect(!policy.releaseGlobalGuard() && inserted && saved &&
            std::ranges::find(events, "guard-off") == events.end(),
        "a valid obligation appearing between strict observations allowed release");
    journal->afterLoad = {};
    expect(!policy.canReleaseGlobalGuard() &&
            !devour::agent::confirmEmptyWindowsWireGuardNetworkJournal(*journal) &&
            fileRecord(temporary.path(), 7U) == record,
        "valid surviving obligation was ignored or modified at global release");
}

void globalReleaseCorruptRecordRefusesImmediatelyAndPreservesEvidence()
{
    TemporaryNetworkDirectory temporary;
    std::vector<std::string> events;
    auto api = std::make_shared<TrackedNetworkApi>(events);
    auto journal = std::make_shared<ObservedFileJournal>(temporary.path());
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto path = journal->journalPath(7U);
    const HANDLE corrupted = CreateFileW(path.c_str(), GENERIC_WRITE, 0U, nullptr,
        CREATE_NEW, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(corrupted != INVALID_HANDLE_VALUE, "corrupt global fixture unavailable");
    const std::uint8_t byte{0U};
    DWORD written = 0U;
    const bool created = WriteFile(corrupted, &byte, 1U, &written, nullptr) && written == 1U;
    CloseHandle(corrupted);
    expect(created, "corrupt global fixture write failed");
    const auto before = journal->loadCalls;
    expect(!policy.canReleaseGlobalGuard() && !policy.releaseGlobalGuard() &&
            !devour::agent::confirmEmptyWindowsWireGuardNetworkJournal(*journal) &&
            journal->loadCalls == before + 3U && std::filesystem::file_size(path) == 1U &&
            std::ranges::find(events, "guard-off") == events.end(),
        "corrupt global evidence was retried/removed or allowed native release");
}

void fileJournalResumeNeverAdoptsForeignPhysicalRoute()
{
    TemporaryNetworkDirectory temporary;
    std::vector<std::string> events;
    auto api = std::make_shared<TrackedNetworkApi>(events);
    auto journal = std::make_shared<ObservedFileJournal>(temporary.path());
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto config = configuration();
    const auto physical = underlayRoute(config.peer.endpoint);
    api->selectedPhysicalUnderlay = physical;
    expectFileStep(policy.prepareStandby(7U, config, {}), "foreign route prepare", *journal, events);
    expectFileStep(policy.promoteStandby(7U, config), "foreign route promote", *journal, events);
    expectFileStep(policy.suspendActive(7U), "foreign route suspend", *journal, events);
    api->physicalRoutes.push_back(physical);
    const auto priorRemovals = api->removedPhysicalRoutes.size();
    expect(!policy.resumeActive(7U, config) && !policy.observeCurrent(7U) &&
            !fileRecord(temporary.path(), 7U).physicalHostRouteAdded &&
            !policy.releaseGlobalGuard(), "resume adopted a foreign endpoint route");
    releaseFileLeg(policy, 7U, *journal, events, "foreign route resume");
    expect(api->physicalRoutes == std::vector{physical} &&
            api->removedPhysicalRoutes.size() == priorRemovals,
        "failed resume deleted an unowned physical route during cleanup");
    releaseFileGuard(policy, *journal, events, "foreign route resume");
}

void standbyEndpointOnlyLifecycleKeepsPayloadClosedUntilPromotion()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>(&events);
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto config = configuration();
    const auto physical = underlayRoute(config.peer.endpoint);
    std::vector<std::array<std::uint8_t, 16U>> excluded(2U);
    excluded[0][0] = 0x10U;
    excluded[1][0] = 0x20U;
    api->selectedPhysicalUnderlay = physical;

    bool routeIntent = false;
    api->beforePhysicalRouteCreate = [&] {
        routeIntent = journal->records.size() == 1U &&
            journal->records.front().plan.endpointOnly &&
            journal->records.front().plan.role == WindowsWireGuardNetworkPlanRole::Standby &&
            journal->records.front().physicalHostRouteAdded &&
            journal->records.front().plan.physicalHostRoute == physical &&
            journal->records.front().routesAdded.empty() &&
            !journal->records.front().dnsChanged;
    };
    events.clear();
    expect(policy.prepareStandby(7U, config, excluded), "standby prepare failed");
    expect(routeIntent && api->selectedPhysicalEndpoint == config.peer.endpoint &&
            api->excludedPhysicalAdapterGuids == excluded &&
            api->endpointGuardLuids == std::vector<std::uint64_t>{7U} &&
            api->endpointGuardEndpoints == std::vector<WireGuardEndpoint>{config.peer.endpoint} &&
            api->attemptedPhysicalRoutes == std::vector{physical} &&
            api->observedPhysicalRoutes == std::vector{physical} &&
            journal->records.size() == 1U &&
            journal->records.front().plan.role == WindowsWireGuardNetworkPlanRole::Standby &&
            journal->records.front().plan.endpointOnly &&
            journal->records.front().physicalHostRouteAdded &&
            journal->records.front().addressesAdded.empty() &&
            !journal->records.front().ipv4MtuChanged &&
            !journal->records.front().ipv6MtuChanged &&
            journal->records.front().routesAdded.empty() &&
            !journal->records.front().dnsChanged && !journal->records.front().committed,
        "standby prepare installed payload state or lost exact endpoint underlay");
    expect(std::ranges::find(events, "address4+") == events.end() &&
            std::ranges::find(events, "mtu4+") == events.end() &&
            std::ranges::find(events, "mtu6+") == events.end() &&
            std::ranges::find(events, "route4+") == events.end() &&
            std::ranges::find(events, "dns+") == events.end() &&
            std::ranges::find(events, "guard+") == events.end() &&
            std::ranges::find(events, "endpoint-guard-observe") != events.end() &&
            std::ranges::find(events, "physical-observe") != events.end(),
        "standby prepare used active guard/routes/DNS or skipped readback");
    expect(policy.observeStandby(7U, config), "standby readback failed");

    events.clear();
    expect(policy.promoteStandby(7U, config) && policy.observe(7U, config),
        "standby promotion failed");
    expect(journal->records.front().plan.role == WindowsWireGuardNetworkPlanRole::Active &&
            !journal->records.front().plan.endpointOnly &&
            journal->records.front().physicalHostRouteAdded &&
            journal->records.front().routesAdded == config.peer.allowedNetworks &&
            journal->records.front().dnsChanged && journal->records.front().committed &&
            std::ranges::find(events, "guard+") != events.end() &&
            std::ranges::find(events, "address4+") != events.end() &&
            std::ranges::find(events, "mtu4+") != events.end() &&
            std::ranges::find(events, "route4+") != events.end() &&
            std::ranges::find(events, "dns+") != events.end() &&
            std::ranges::find(events, "address4+") < std::ranges::find(events, "route4+") &&
            std::ranges::find(events, "mtu4+") < std::ranges::find(events, "route4+"),
        "promotion did not transfer standby into an active payload plan");

    events.clear();
    expect(policy.rollback(7U), "promoted standby rollback failed");
    const auto routeRemoval = std::ranges::find(events, "route6-");
    const auto physicalRemoval = std::ranges::find(events, "physical-");
    expect(routeRemoval != events.end() && physicalRemoval != events.end() &&
            routeRemoval < physicalRemoval && api->removedPhysicalRoutes == std::vector{physical},
        "promoted host route was not retained until payload rollback finished");
    expect(policy.release(7U) && journal->records.empty(),
        "promoted standby release failed");
}
// A second leg is not a mismatch. Preparing one while the first is committed
// is the handover, and it must reach the OS on its own interface without
// disturbing what the first leg already installed.
void secondLegIsPreparedAlongsideTheFirst()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto config = configuration();
    expect(
        policy.prepare(7U, config) && policy.commit(7U, config),
        "first leg failed");
    expect(
        policy.prepare(8U, config) && policy.commit(8U, config),
        "second leg was refused while the first was live");
    expect(
        policy.pendingInterfaceLuids() ==
            std::vector<std::uint64_t>{7U, 8U},
        "both legs were not tracked");
    expect(
        journal->records.size() == 2U,
        "the second leg did not get its own durable record");

    expect(policy.release(7U), "releasing the first leg failed");
    expect(
        policy.pendingInterfaceLuids() ==
                std::vector<std::uint64_t>{8U} &&
            journal->records.size() == 1U &&
            journal->records.front().interfaceLuid == 8U,
        "releasing one leg took the other's state with it");
    expect(
        policy.observeCurrent(8U),
        "the surviving leg stopped observing its own plan");
    expect(policy.release(8U), "releasing the second leg failed");
}

// The cap exists because the leak guard cannot protect more tunnels than it
// can describe. A leg past it must be refused before the first OS write.
void legCountIsCapped()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    WindowsWireGuardNetworkPolicy policy(
        api, std::make_shared<FakeJournal>());
    const auto config = configuration();
    for (std::uint64_t luid = 1U;
         luid <= devour::agent::MaximumWindowsWireGuardNetworkLegs;
         ++luid) {
        expect(policy.prepare(luid, config), "capped leg was refused early");
    }
    const auto before = events.size();
    expect(
        !policy.prepare(
            devour::agent::MaximumWindowsWireGuardNetworkLegs + 1U, config) &&
            events.size() == before,
        "a leg past the cap mutated the machine");
}

void mutationIntentIsDurableBeforeEveryForwardWrite()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>(&events);
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto config = configuration();
    expect(policy.prepare(7U, config), "prepare failed");
    expect(policy.commit(7U, config), "commit failed");
    expect(policy.observe(7U, config), "observe failed");
    expect(policy.rollback(7U), "rollback failed");
    expect(policy.release(7U), "release failed");

    const std::vector<std::string> forwardWrites{
        "guard+", "address4+", "mtu4+", "mtu6+",
        "route4+", "route6+", "dns+",
    };
    for (const auto& write : forwardWrites) {
        const auto iterator =
            std::ranges::find(events, write);
        expect(
            iterator != events.end() &&
                iterator != events.begin() &&
                *(iterator - 1) == "journal-save",
            write + " was not preceded by durable intent");
    }

    const std::vector<std::string> cleanupWrites{
        "dns-", "route6-", "route4-", "mtu6-",
        "mtu4-", "address4-",
    };
    for (const auto& write : cleanupWrites) {
        const auto iterator =
            std::ranges::find(events, write);
        expect(
            iterator != events.end() &&
                iterator + 1 != events.end() &&
                *(iterator + 1) == "journal-save",
            write + " completion was not checkpointed");
    }
    const auto guardRemoval =
        std::ranges::find(events, "guard-");
    expect(
        guardRemoval != events.end() &&
            guardRemoval + 1 != events.end() &&
            *(guardRemoval + 1) == "journal-clear" &&
            journal->records.empty(),
        "guard removal did not clear the durable generation");
}

void managedAwgRouteReceiptsNeverAdoptForeignRows()
{
    for (const auto collision : {WindowsOwnedRouteCreateResult::AlreadyExists, WindowsOwnedRouteCreateResult::Failure}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        WindowsWireGuardNetworkPolicy policy(api, journal);
        const auto config = configuration();
        expect(policy.registerAgentManagedEndpoint(7U, config.peer.endpoint) && policy.prepare(7U, config), "managed prepare failed");
        api->ownedRouteResults = {WindowsOwnedRouteCreateResult::Created, collision};
        api->beforeOwnedRouteCreate = [&] {
            expect(journal->records.front().routeCreationReceipts->back() == WindowsOwnedRouteReceipt::Pending &&
                journal->records.front().routeInterfaceGuid == std::optional<WindowsRouteInterfaceGuid>{api->currentRouteGuid},
                "native create outran durable Pending intent");
        };
        api->beforeOwnedRouteFinalize = [&] {
            expect(journal->records.front().routeCreationReceipts->back() == WindowsOwnedRouteReceipt::Created,
                "lasting route outran durable Created receipt");
        };
        expect(!policy.commit(7U, config) && *journal->records.front().routeCreationReceipts ==
            std::vector<WindowsOwnedRouteReceipt>{WindowsOwnedRouteReceipt::Created, WindowsOwnedRouteReceipt::Unowned},
            "collision or failed creation acquired ownership");
        expect(policy.rollback(7U) && api->ownedRouteRemovals ==
            std::vector<FakeNetworkApi::LanRouteCall>{{7U, config.peer.allowedNetworks.front(), {}}},
            "rollback deleted a route without its Created receipt");
        expect(policy.release(7U) && journal->records.empty() && api->bypassSweepCalls == 0U,
            "managed cleanup left journal debt or swept by metric");
    }
}

void managedAwgPendingCreateRequiresAdapterAbsence()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    const auto config = configuration();
    {
        WindowsWireGuardNetworkPolicy first(api, journal);
        expect(first.registerAgentManagedEndpoint(7U, config.peer.endpoint) && first.prepare(7U, config), "managed setup failed");
        api->beforeOwnedRouteCreate = [&] { journal->failSaveAtCall = journal->saveCalls + 1U; };
        expect(!first.commit(7U, config) && journal->records.front().routeCreationReceipts->front() == WindowsOwnedRouteReceipt::Pending,
            "failed receipt checkpoint lost Pending crash evidence");
    }
    api->beforeOwnedRouteCreate = {};
    journal->failSaveAtCall.reset();
    WindowsWireGuardNetworkPolicy recovered(api, journal);
    expect(recovered.registerAgentManagedEndpoint(7U, config.peer.endpoint) && !recovered.rollback(7U) &&
        api->ownedRouteRemovals.empty() && recovered.recoveryRequired(), "Pending create authorized live-row deletion");
    api->interfacePresence = false;
    expect(recovered.release(7U) && journal->records.empty() && api->ownedRouteRemovals.empty(),
        "adapter disappearance did not retire ambiguous interface-bound intent");
}

void managedAwgLegacyRecoveryDoesNotInventCreatedReceipts()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    const auto config = configuration();
    { WindowsWireGuardNetworkPolicy old(api, journal); expect(old.prepare(7U, config) && old.commit(7U, config), "legacy fixture failed"); }
    WindowsWireGuardNetworkPolicy recovered(api, journal);
    auto wrong = config.peer.endpoint; ++wrong.port;
    expect(!recovered.registerAgentManagedEndpoint(7U, wrong) && !journal->records.front().routeCreationReceipts,
        "wrong endpoint changed durable generation");
    expect(recovered.registerAgentManagedEndpoint(7U, config.peer.endpoint) &&
        journal->records.front().routeCreationReceipts->size() == config.peer.allowedNetworks.size() &&
        !recovered.rollback(7U) && api->ownedRouteRemovals.empty(), "legacy intent became Created cleanup authority");
    api->interfacePresence = false;
    expect(recovered.release(7U) && journal->records.empty(), "legacy AWG debt did not clear after helper adapter disappeared");
}

void legacyAwgExactAdapterProofRetiresRoutesWithoutNewPhaseReceipt()
{
    for (const bool present : {true, false}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        const auto config = configuration();
        { WindowsWireGuardNetworkPolicy old(api, journal);
          expect(old.prepare(7U, config) && old.commit(7U, config), "0.3.89 legacy fixture failed"); }
        api->interfacePresence = present;
        WindowsWireGuardNetworkPolicy recovered(api, journal);
        expect(recovered.registerAgentManagedRecoveryEndpoint(7U, config, false, api->currentRouteGuid) &&
            recovered.rollback(7U) && recovered.release(7U) && journal->records.empty(),
            "legacy AWG row became eternal debt without a newer managed-phase receipt");
        expect(api->ownedRouteRemovals.size() == (present ? config.peer.allowedNetworks.size() : 0U),
            "legacy recovery did not bind route deletion to the exact present AWG adapter");
    }
}

void legacyStandbyCannotDeleteAnUnownedPhysicalRoute()
{
    for (const bool exactAwg : {false, true}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        const auto config = configuration();
        api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
        {
            WindowsWireGuardNetworkPolicy old(api, journal);
            expect(old.prepareStandby(7U, config, {}), "legacy unpromoted standby fixture failed");
        }
        api->currentRouteGuid = exactAwg
            ? *devour::agent::windowsAmneziaWireGuardAdapterGuid(devour::agent::WindowsAmneziaWireGuardServiceName)
            : WindowsRouteInterfaceGuid{0x41U};
        WindowsWireGuardNetworkPolicy recovered(api, journal);
        expect(recovered.rollback(7U) && recovered.release(7U) && journal->records.empty() &&
            api->removedPhysicalRoutes.empty(),
            "unpromoted legacy standby deleted a physical row without durable creation/GUID proof");
    }
}

void managedAwgCanUseAnExistingPermanentHostRouteWithoutOwningIt()
{
    for (const bool permanentProof : {false, true}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        const auto config = configuration();
        api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
        api->physicalCreateResult = WindowsLanUnderlayCreateResult::AlreadyExists;
        api->borrowPermanent = permanentProof;
        WindowsWireGuardNetworkPolicy policy(api, journal);
        expect(policy.registerAgentManagedEndpoint(7U, config.peer.endpoint), "managed borrow registration failed");
        expect(policy.prepareStandby(7U, config, {}) == permanentProof && api->borrowObservations == 1U &&
            journal->records.front().physicalRouteCreationReceipt == WindowsOwnedRouteReceipt::Unowned,
            "existing row became ownership or bypassed permanent-route proof");
        if (permanentProof) expect(policy.observeCurrent(7U), "borrowed permanent route cannot prove ready standby");
        expect(policy.rollback(7U) && policy.release(7U) && journal->records.empty() &&
            api->removedPhysicalRoutes.empty(), "borrowed or unverified existing row was deleted on Stop");
    }
}

void routeLifetimePromotionFailureCannotCommitOnlinePayloadOrStandby()
{
    for (const bool standby : {false, true}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        const auto config = configuration();
        api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
        api->ownedFinalizeSucceeds = false;
        WindowsWireGuardNetworkPolicy policy(api, journal);
        expect(policy.registerAgentManagedEndpoint(7U, config.peer.endpoint), "managed registration failed");
        if (standby) expect(!policy.prepareStandby(7U, config, {}), "failed host-route promotion admitted standby");
        else expect(policy.prepare(7U, config) && !policy.commit(7U, config), "failed payload-route promotion admitted Online");
        expect(!journal->records.empty() && !journal->records.front().committed &&
            policy.rollback(7U) && policy.release(7U) && journal->records.empty(),
            "route lifetime failure lost the Created cleanup obligation");
    }
}

void legacyRecycledLuidNeverDeletesTapMainPcOrLanRoutes()
{
    for (const unsigned foreign : {1U, 2U, 3U}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        const auto config = configuration();
        const auto awgGuid = api->currentRouteGuid;
        api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
        { WindowsWireGuardNetworkPolicy old(api, journal);
          expect(old.prepareStandby(7U, config, {}) && old.promoteStandby(7U, config), "legacy foreign fixture failed"); }
        api->currentRouteGuid[0] ^= static_cast<std::uint8_t>(foreign);
        events.clear();
        WindowsWireGuardNetworkPolicy recovered(api, journal);
        expect(recovered.registerAgentManagedRecoveryEndpoint(7U, config, false, awgGuid) &&
            recovered.rollback(7U) && recovered.release(7U) && journal->records.empty() &&
            api->ownedRouteRemovals.empty() && api->removedPhysicalRoutes.empty() &&
            std::ranges::find(events, "route4-") == events.end() &&
            std::ranges::find(events, "route6-") == events.end(),
            "legacy LUID reuse deleted foreign TAP, MainPC or LAN routes or retained eternal debt");
    }
}

void serviceStartupRetiresLegacyAwgWithoutManagedPhaseJournal()
{
    for (const unsigned kind : {0U, 1U, 2U, 3U, 4U}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        const auto config = configuration();
        api->currentRouteGuid = *devour::agent::windowsAmneziaWireGuardAdapterGuid(devour::agent::WindowsAmneziaWireGuardServiceName);
        api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
        { WindowsWireGuardNetworkPolicy old(api, journal);
          expect(old.prepareStandby(7U, config, {}) && old.promoteStandby(7U, config), "0.3.89 startup fixture failed"); }
        if (kind == 1U) api->interfacePresence = false;
        if (kind > 1U) api->currentRouteGuid[0] ^= static_cast<std::uint8_t>(kind);
        events.clear();
        WindowsWireGuardNetworkPolicy serviceStartup(api, journal);
        expect(serviceStartup.journalHealthy() && serviceStartup.rollback(7U) && serviceStartup.release(7U) &&
            journal->records.empty() && !serviceStartup.recoveryRequired() && api->removedPhysicalRoutes.empty(),
            "startup without a new phase receipt retained legacy debt or removed a foreign physical row");
        expect(api->ownedRouteRemovals.size() == (kind == 0U ? config.peer.allowedNetworks.size() : 0U),
            "startup route deletion lacked the exact existing AWG GUID and journal prefix proof");
    }
}

void legacyUnknownInterfaceIdentityRetainsDebtWithoutForeignMutation()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    const auto config = configuration();
    { WindowsWireGuardNetworkPolicy old(api, journal);
      expect(old.prepare(7U, config) && old.commit(7U, config), "legacy unknown-identity fixture failed"); }
    api->failRouteGuidObservation = true;
    events.clear();
    WindowsWireGuardNetworkPolicy recovered(api, journal);
    expect(!recovered.rollback(7U) && !recovered.release(7U) && !journal->records.empty() &&
        api->ownedRouteRemovals.empty() && std::ranges::find(events, "route4-") == events.end() &&
        std::ranges::find(events, "address4-") == events.end() && std::ranges::find(events, "dns-") == events.end(),
        "unknown legacy interface identity authorized native cleanup or discarded its obligation");
}

void managedAwgLegacyPositiveProofAndAmbiguousPhysicalIsolationAreDistinct()
{
    const auto config = configuration();
    {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        { WindowsWireGuardNetworkPolicy old(api, journal); expect(old.prepare(7U, config) && old.commit(7U, config), "old committed fixture failed"); }
        WindowsWireGuardNetworkPolicy recovered(api, journal);
        expect(recovered.registerAgentManagedRecoveryEndpoint(7U, config, true, api->currentRouteGuid) &&
            *journal->records.front().routeCreationReceipts ==
                std::vector<WindowsOwnedRouteReceipt>(config.peer.allowedNetworks.size(), WindowsOwnedRouteReceipt::Created),
            "matching phase receipt and committed old journal lost positive Created proof");
        expect(recovered.rollback(7U) && api->ownedRouteRemovals.size() == config.peer.allowedNetworks.size() && recovered.release(7U),
            "proven old successful AWG could not clean exact Created rows");
    }
    {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
        { WindowsWireGuardNetworkPolicy old(api, journal); expect(old.prepareStandby(7U, config, {}), "old standby fixture failed"); }
        WindowsWireGuardNetworkPolicy recovered(api, journal);
        expect(recovered.registerAgentManagedRecoveryEndpoint(7U, config, false, api->currentRouteGuid) &&
            journal->records.front().physicalRouteCreationReceipt == WindowsOwnedRouteReceipt::LegacyUnowned &&
            recovered.unownedLegacyManagedRoute(7U) == api->selectedPhysicalUnderlay,
            "ambiguous old physical intent acquired ownership or lost its exact tuple");
        expect(recovered.rollback(7U) && recovered.unownedLegacyManagedRoute(7U) == api->selectedPhysicalUnderlay &&
            api->removedPhysicalRoutes.empty() && recovered.release(7U) && journal->records.empty(),
            "isolated unowned legacy host row was deleted or continued blocking shared network policy");
    }
}

void managedAwgRecycledLuidsPreserveForeignInterfacesAndRows()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    const auto config = configuration();
    const auto originalGuid = api->currentRouteGuid;
    api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
    {
        WindowsWireGuardNetworkPolicy first(api, journal);
        expect(first.registerAgentManagedEndpoint(7U, config.peer.endpoint) && first.prepareStandby(7U, config, {}) &&
            first.promoteStandby(7U, config), "recycle fixture could not commit owned payload/host routes");
        expect(journal->records.front().routeInterfaceGuid == std::optional<WindowsRouteInterfaceGuid>{originalGuid} &&
            journal->records.front().physicalRouteInterfaceGuid == std::optional<WindowsRouteInterfaceGuid>{originalGuid},
            "Created receipts lacked durable interface identities");
    }
    api->currentRouteGuid[0] ^= 0x7fU;
    events.clear();
    WindowsWireGuardNetworkPolicy recovered(api, journal);
    expect(recovered.registerAgentManagedRecoveryEndpoint(7U, config, true, originalGuid) &&
        recovered.unownedLegacyManagedRoute(7U) == api->selectedPhysicalUnderlay && recovered.rollback(7U) &&
        api->ownedRouteRemovals.empty() && api->removedPhysicalRoutes.empty(),
        "reused LUID promoted current foreign identity to historical ownership");
    expect(recovered.release(7U) && journal->records.empty() &&
        std::ranges::none_of(events, [](const auto& event) {
            return event == "address4-" || event == "mtu4-" || event == "mtu6-" || event == "dns-";
        }), "original adapter absence mutated the replacement interface or retained shared AWG debt");
}

void managedAwgPhysicalRouteRequiresReceiptAndPendingExpiryProof()
{
    for (const auto created : {WindowsLanUnderlayCreateResult::Created, WindowsLanUnderlayCreateResult::AlreadyExists}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        const auto config = configuration();
        api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
        api->physicalCreateResult = created;
        api->beforeOwnedPhysicalFinalize = [&] {
            expect(journal->records.front().physicalRouteCreationReceipt == WindowsOwnedRouteReceipt::Created &&
                journal->records.front().physicalRouteInterfaceGuid == std::optional<WindowsRouteInterfaceGuid>{api->currentRouteGuid},
                "physical route became lasting before its Created receipt");
        };
        WindowsWireGuardNetworkPolicy policy(api, journal);
        expect(policy.registerAgentManagedEndpoint(7U, config.peer.endpoint), "managed registration failed");
        expect(policy.prepareStandby(7U, config, {}) == (created == WindowsLanUnderlayCreateResult::Created),
            "standby collision was accepted or valid create refused");
        expect(policy.rollback(7U) && api->removedPhysicalRoutes.size() ==
            (created == WindowsLanUnderlayCreateResult::Created ? 1U : 0U), "foreign physical route was deleted");
    }
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    const auto config = configuration();
    api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
    {
        WindowsWireGuardNetworkPolicy first(api, journal);
        expect(first.registerAgentManagedEndpoint(7U, config.peer.endpoint), "crash registration failed");
        api->beforePhysicalRouteCreate = [&] { journal->failSaveAtCall = journal->saveCalls + 1U; };
        expect(!first.prepareStandby(7U, config, {}) && journal->records.front().physicalRouteCreationReceipt == WindowsOwnedRouteReceipt::Pending,
            "physical create crash fixture lost intent");
    }
    journal->failSaveAtCall.reset();
    api->interfacePresence = false;
    WindowsWireGuardNetworkPolicy recovered(api, journal);
    expect(!recovered.release(7U) && api->removedPhysicalRoutes.empty(),
        "vanished AWG adapter granted ownership of a Pending physical route");
    api->ownedPhysicalAbsent = true;
    expect(recovered.release(7U) && journal->records.empty() && api->removedPhysicalRoutes.empty(),
        "positive expiry/absence proof did not retire Pending host route");
}

void recoveredGenerationBlocksActivationUntilCleanup()
{
    using namespace devour::agent;
    auto journal = std::make_shared<FakeJournal>();
    const auto config = configuration();
    {
        std::vector<std::string> firstEvents;
        auto firstApi =
            std::make_shared<FakeNetworkApi>(firstEvents);
        WindowsWireGuardNetworkPolicy first(
            firstApi, journal);
        expect(first.prepare(7U, config), "prepare failed");
        expect(first.commit(7U, config), "commit failed");
    }
    expect(
        !journal->records.empty(),
        "crash fixture lost its durable generation");

    std::vector<std::string> recoveryEvents;
    auto recoveryApi =
        std::make_shared<FakeNetworkApi>(recoveryEvents);
    const auto store = std::make_shared<SplitTunnelPolicyStore>();
    WindowsWireGuardNetworkPolicy recovered(
        recoveryApi, journal, store);
    for (const auto mode : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        store->set({.mode = mode, .applicationsMode = mode, .executables = {R"(C:\Apps\qbittorrent.exe)"}});
        expect(!recovered.nativePayloadPolicySupported() && recoveryEvents.empty(),
            "restored executable policy allowed native forward activation");
    }
    expect(
        recovered.journalHealthy() &&
            recovered.recoveryRequired() &&
            recovered.pendingInterfaceLuids() ==
                std::vector<std::uint64_t>{7U},
        "pending generation was not exposed for recovery");
    expect(
        !recovered.prepare(7U, config) &&
            !recovered.commit(7U, config) &&
            !recovered.observe(7U, config) &&
            recoveryEvents.empty(),
        "recovered generation resumed forward mutation");

    expect(
        recovered.rollback(7U),
        "restart rollback failed");
    // The recovery owner must drive the adapter down and close it here.
    expect(
        recovered.release(7U),
        "post-adapter-close release failed");
    // This legacy record has no durable interface identity. The currently
    // live foreign GUID cannot authorize route/DNS/MTU/address mutations.
    expect(
        recoveryEvents == std::vector<std::string>{
            "interface-exists", "interface-exists", "interface-exists", "guard-"},
        "restart cleanup order changed");
    expect(
        !recovered.recoveryRequired() &&
            recovered.pendingInterfaceLuids().empty() &&
            journal->records.empty(),
        "restart cleanup did not clear durable state");
    expect(!recovered.nativePayloadPolicySupported(),
        "retiring the native journal implicitly dropped the executable policy");
    store->set({});
    expect(recovered.nativePayloadPolicySupported(), "explicit Off did not allow a native start");
    expect(
        recovered.prepare(7U, config),
        "new activation remained blocked after recovery");
    expect(
        recovered.release(7U),
        "post-recovery fixture cleanup failed");
}

// A positively gone interface took its routes, interface-bound DNS, MTU and
// addresses with it. Undoing them one by one would have IP Helper answer "not
// found", which this layer cannot tell from a genuine failure, so the leg would
// be quarantined forever. Only the endpoint permit -- which is not interface
// state -- still has to be withdrawn, and it is still withdrawn last.
void vanishedInterfaceSkipsOnlyInterfaceScopedUndo()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    WindowsWireGuardNetworkPolicy policy(
        api, std::make_shared<FakeJournal>());
    const auto config = configuration();
    expect(policy.prepare(7U, config), "prepare failed");
    expect(policy.commit(7U, config), "commit failed");
    events.clear();
    api->interfacePresence = false;
    expect(
        policy.rollback(7U) && policy.release(7U),
        "cleanup could not complete over a vanished interface");
    expect(
        events == std::vector<std::string>{
            "interface-exists", "interface-exists", "interface-exists",
            "guard-"},
        "vanished-interface cleanup mutated interface state");
    expect(
        policy.pendingInterfaceLuids().empty(),
        "vanished-interface cleanup retained the leg");
}

// `nullopt` is not permission to skip. An interface that could not be observed
// at all might still be up and carrying traffic, so every real undo has to run
// and a failure has to stay a failure.
void uncertainInterfacePresenceStillPerformsEveryUndo()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    WindowsWireGuardNetworkPolicy policy(
        api, std::make_shared<FakeJournal>());
    const auto config = configuration();
    expect(policy.prepare(7U, config), "prepare failed");
    expect(policy.commit(7U, config), "commit failed");
    events.clear();
    api->interfacePresence = std::nullopt;
    expect(
        policy.rollback(7U) && policy.release(7U),
        "cleanup failed");
    expect(
        events == std::vector<std::string>{
            "interface-exists", "dns-", "route6-", "route4-",
            "interface-exists", "interface-exists",
            "mtu6-", "mtu4-", "address4-", "guard-"},
        "an unobservable interface was treated as gone");
}

void recoveredMissingInterfaceClearsOnlyGuardAndJournal()
{
    std::vector<std::string> events;
    auto journal = std::make_shared<FakeJournal>(&events);
    const auto config = configuration();
    {
        std::vector<std::string> firstEvents;
        auto firstApi = std::make_shared<FakeNetworkApi>(firstEvents);
        WindowsWireGuardNetworkPolicy first(firstApi, journal);
        expect(first.prepare(7U, config), "prepare failed");
        expect(first.commit(7U, config), "commit failed");
    }

    auto api = std::make_shared<FakeNetworkApi>(events);
    api->interfacePresence = false;
    WindowsWireGuardNetworkPolicy recovered(api, journal);
    events.clear();
    expect(
        recovered.releaseMissingInterface(7U),
        "a positively missing recovered interface was not released");
    expect(
        events == std::vector<std::string>{
            "interface-exists", "guard-", "journal-clear"},
        "missing-interface cleanup mutated nonexistent interface state");
    expect(
        recovered.pendingInterfaceLuids().empty() &&
            journal->records.empty(),
        "missing-interface cleanup retained durable state");
}

void loadFailureBlocksAllNetworkOperations()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    journal->failLoad = true;
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto config = configuration();
    expect(
        !policy.journalHealthy() &&
            !policy.prepare(7U, config) &&
            !policy.commit(7U, config) &&
            !policy.observe(7U, config) &&
            !policy.rollback(7U) &&
            !policy.release(7U) &&
            events.empty(),
        "unreadable journal did not fail closed");
}

void initialCheckpointFailurePreventsFirstMutation()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    journal->failSave = true;
    WindowsWireGuardNetworkPolicy policy(api, journal);
    expect(
        !policy.prepare(7U, configuration()) &&
            events == std::vector<std::string>{"snapshot"} &&
            journal->records.empty(),
        "failed initial checkpoint allowed network mutation");
}

void cleanupCheckpointFailureRetainsGuardForRetry()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto config = configuration();
    expect(policy.prepare(7U, config), "prepare failed");
    expect(policy.commit(7U, config), "commit failed");

    journal->failSave = true;
    expect(
        !policy.rollback(7U) &&
            !policy.release(7U) &&
            std::ranges::find(events, "guard-") ==
                events.end() &&
            !journal->records.empty(),
        "checkpoint failure released the guard");
    journal->failSave = false;
    expect(
        policy.release(7U) &&
            events.back() == "guard-" &&
            journal->records.empty(),
        "cleanup retry did not clear the guard/journal");
}

void clearFailureMakesGuardRemovalRetriable()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    WindowsWireGuardNetworkPolicy policy(api, journal);
    expect(policy.prepare(7U, configuration()), "prepare failed");
    journal->failClear = true;
    expect(
        !policy.release(7U) &&
            events.back() == "guard-" &&
            !journal->records.empty(),
        "failed clear discarded retry evidence");
    journal->failClear = false;
    expect(
        policy.release(7U) &&
            std::ranges::count(events, "guard-") == 2 &&
            journal->records.empty(),
        "guard removal/clear retry was not idempotent");
}

void explicitGuardReleaseRequiresFreshEmptyDurableState()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    WindowsWireGuardNetworkPolicy policy(api, journal);
    expect(policy.prepare(7U, configuration()), "prepare failed");
    const auto retained = journal->records;
    expect(!policy.canReleaseGlobalGuard() && !policy.releaseGlobalGuard(),
           "active network obligations allowed global release");
    journal->failClear = true;
    expect(!policy.release(7U) && !policy.releaseGlobalGuard(),
           "failed cleanup allowed global release");
    journal->failClear = false;
    expect(policy.release(7U), "cleanup retry failed");
    journal->failLoad = true;
    expect(!policy.canReleaseGlobalGuard() && !policy.releaseGlobalGuard(),
           "unreadable durable state allowed global release");
    journal->failLoad = false;
    journal->records = retained;
    expect(!policy.releaseGlobalGuard(),
           "durable obligations absent from memory allowed global release");
    journal->records.clear();
    api->failAlways = "guard-off";
    expect(policy.canReleaseGlobalGuard() && !policy.releaseGlobalGuard(),
           "native release failure was hidden");
    api->failAlways.reset();
    expect(policy.releaseGlobalGuard() && policy.releaseGlobalGuard(),
           "explicit release was not retriable and idempotent");
}

void bypassCollisionNeverAdoptsForeignRowsOrSweepsByMetric()
{
    for (const bool createOneBeforeCollision : {false, true}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        auto split = std::make_shared<devour::agent::SplitTunnelPolicyStore>();
        split->set({.mode = devour::agent::SplitTunnelMode::Exclude,
            .prefixes = {{.address = 0x08080800U, .length = 24U}, {.address = 0x01010100U, .length = 24U}}});
        api->bypassUnderlay = WindowsLanUnderlayRoute{.interfaceLuid = 900U, .nextHop = ipv4(192U, 0U, 2U, 1U)};
        if (createOneBeforeCollision) api->bypassCreateResults.push_back(WindowsLanUnderlayCreateResult::Created);
        api->bypassCreateResults.push_back(WindowsLanUnderlayCreateResult::AlreadyExists);
        WindowsWireGuardNetworkPolicy policy(api, journal, split);
        const auto config = configuration();
        expect(api->bypassSweepCalls == 0U, "startup delegated a machine-wide metric route sweep");
        expect(policy.prepare(7U, config) && policy.commit(7U, config),
            "optional bypass collision blocked the base tunnel");
        expect(api->bypassPermitCalls == 0U &&
            api->bypassRemoved.size() == (createOneBeforeCollision ? 1U : 0U),
            "an AlreadyExists bypass row was adopted, permitted or removed");
        if (createOneBeforeCollision) {
            expect(api->bypassRemoved.front() == api->bypassAttempts.front() &&
                api->bypassRemoved.front() != api->bypassAttempts.back(),
                "bypass collision cleanup removed the unowned row");
        }
        const auto removedBeforeDisconnect = api->bypassRemoved;
        expect(policy.rollback(7U) && policy.release(7U) && api->bypassRemoved == removedBeforeDisconnect,
            "disconnect later deleted the unowned collided bypass row");
    }
}

} // namespace

void inverseRoutesGuardBeforeAnswersAndSurviveDisconnect()
{
    using namespace devour::agent;
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>(&events);
    auto store = std::make_shared<SplitTunnelPolicyStore>();
    SplitTunnelPolicy selected{.mode = SplitTunnelMode::Include};
    selected.prefixes.push_back({0x08080800U, 24U});
    selected.ipv6Prefixes.push_back({{0x20U, 0x01U, 0x48U, 0x60U}, 32U});
    selected.domains.push_back("example.org");
    store->set(selected);
    WindowsWireGuardNetworkPolicy policy(api, journal, store);
    expect(policy.synchronizeInversePolicy() && api->inverseEnabled,
        "inverse policy was not protected before the first adapter");
    const auto config = configuration();
    expect(policy.prepare(7U, config) && policy.commit(7U, config), "inverse prepare/commit failed");
    const auto committedPlan = policy.currentPayloadPlan(7U);
    expect(committedPlan && *committedPlan == journal->records.front().plan && !policy.currentPayloadPlan(99U),
        "committed payload accessor returned peer intent or an unknown leg");
    const auto& record = journal->records.front();
    expect(record.plan.inverseMode && !record.dnsChanged && record.plan.routes.size() == 3U &&
        std::ranges::none_of(record.plan.routes, [](const auto& route) { return route.prefixLength == 0U; }) &&
        std::ranges::find(events, "dns+") == events.end(),
        "inverse installed a default route or global tunnel DNS");
    const WireGuardIpPrefix learned{ipv4(9U, 9U, 9U, 9U), 32U};
    events.clear();
    expect(policy.setInverseResolvedPrefixes({learned}), "learned inverse route publication failed");
    expect(!events.empty() && events.front() == "inverse-guard" &&
        journal->records.front().plan.routes.size() == 4U && policy.observe(7U, config),
        "DNS learned route was published before guard or broke observation");
    const auto learnedPlan = policy.currentPayloadPlan(7U);
    expect(learnedPlan && *learnedPlan == journal->records.front().plan && *learnedPlan != *committedPlan,
        "committed payload accessor kept a stale route snapshot after DNS learning");
    const auto binding = policy.activeInverseTunnel();
    expect(binding && binding->interfaceLuid == 7U && binding->dnsServers ==
        config.interfaceConfiguration.dnsServers, "inverse DNS tunnel binding missing");
    const WireGuardIpPrefix infrastructure{ipv4(1U, 0U, 0U, 1U), 32U};
    expect(policy.setInverseInfrastructurePrefixes({infrastructure}) &&
        std::ranges::find(journal->records.front().routesAdded, infrastructure) != journal->records.front().routesAdded.end() &&
        std::ranges::find(api->inversePrefixes, infrastructure) == api->inversePrefixes.end(),
        "source-bound health infrastructure missing its route or became a selected-address block");
    expect(policy.setInverseInfrastructurePrefixes({}) &&
        std::ranges::find(journal->records.front().routesAdded, infrastructure) == journal->records.front().routesAdded.end(),
        "expired health infrastructure route was not retired exactly");
    const auto guardBeforeConflict = api->inversePrefixes;
    expect(!policy.setInverseResolvedPrefixes({{config.peer.endpoint.address, 32U}}) &&
        api->inversePrefixes == guardBeforeConflict && policy.observe(7U, config),
        "learned entry endpoint was blocked/rerouted and broke the running tunnel");
    expect(policy.rollback(7U) && policy.release(7U) && api->inverseEnabled &&
        std::ranges::find(api->inversePrefixes, learned) != api->inversePrefixes.end(),
        "tunnel cleanup removed selected-address protection");
    expect(std::ranges::none_of(api->inversePrefixes, [&](const auto& prefix) {
            return prefix.address == config.interfaceConfiguration.dnsServers.front();
        }), "unselected tunnel DNS stayed blocked after disconnect");
    store->set({});
    expect(policy.setInverseResolvedPrefixes({}) && !api->inverseEnabled,
        "explicit Off did not release inverse protection");
}

void inverseSelectionRefusesDirectLanEndpointInsideIt()
{
    using namespace devour::agent;
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>(&events);
    auto store = std::make_shared<SplitTunnelPolicyStore>();
    SplitTunnelPolicy selected{.mode = SplitTunnelMode::Include};
    selected.prefixes.push_back({0xcb007100U, 24U}); // 203.0.113.0/24
    store->set(selected);
    WindowsWireGuardNetworkPolicy policy(api, journal, store);
    const auto config = configuration();
    expect(policy.synchronizeInversePolicy() && policy.prepare(7U, config) && policy.commit(7U, config),
        "inverse primary fixture failed");
    auto lan = lanConfiguration(42U);
    lan.peer.endpoint.address = ipv4(203U, 0U, 113U, 10U);
    api->selectedUnderlay = underlayRoute(lan.peer.endpoint);
    const auto records = journal->records.size();
    expect(!policy.prepareLanEndpoint(BootstrapLuid, lan.peer.endpoint, lan.peer.allowedNetworks, false, {}) &&
            journal->records.size() == records && api->lanGuardPlans.empty(),
        "direct LAN transport inside the selection was admitted behind a selected-destination block");
    lan.peer.endpoint.address = ipv4(198U, 51U, 100U, 77U);
    api->selectedUnderlay = underlayRoute(lan.peer.endpoint);
    expect(policy.prepareLanEndpoint(BootstrapLuid, lan.peer.endpoint, lan.peer.allowedNetworks, false, {})
            .has_value(),
        "unrelated direct LAN transport was refused");
}

void inverseFailedRouteRefreshNeverAcknowledgesLaterDnsAnswers()
{
    using namespace devour::agent;
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    auto store = std::make_shared<SplitTunnelPolicyStore>();
    store->set({.mode = SplitTunnelMode::Include, .domains = {"example.org"}});
    WindowsWireGuardNetworkPolicy policy(api, journal, store);
    const auto config = configuration();
    expect(policy.prepare(7U, config) && policy.commit(7U, config), "inverse base connection failed");
    api->failOnce = "route4+";
    const WireGuardIpPrefix learned{ipv4(9U, 9U, 9U, 9U), 32U};
    expect(!policy.setInverseResolvedPrefixes({learned}) && !policy.activeInverseTunnel() &&
        !policy.setInverseResolvedPrefixes({learned}),
        "failed/uncommitted inverse refresh later acknowledged an unrouted DNS answer");
    expect(api->inverseEnabled && std::ranges::find(api->inversePrefixes, learned) != api->inversePrefixes.end(),
        "failed DNS route update dropped the selected-address block");
    expect(policy.rollback(7U) && policy.release(7U), "failed route update left uncleanable fake state");
}

void inverseFailedReadbackNeverAcknowledgesARepeatAnswer()
{
    using namespace devour::agent;
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    auto store = std::make_shared<SplitTunnelPolicyStore>();
    store->set({.mode = SplitTunnelMode::Include, .domains = {"example.org"}});
    WindowsWireGuardNetworkPolicy policy(api, journal, store);
    const auto config = configuration();
    expect(policy.prepare(7U, config) && policy.commit(7U, config), "inverse connection failed");
    api->failOnce = "observe";
    const WireGuardIpPrefix learned{ipv4(9U, 9U, 9U, 9U), 32U};
    expect(!policy.setInverseResolvedPrefixes({learned}) && !policy.setInverseResolvedPrefixes({learned}),
        "failed route readback was bypassed by the unchanged-route fast path");
    expect(policy.rollback(7U) && policy.release(7U), "readback failure cleanup failed");
}

void inverseFileJournalPreservesTypedPlanAndLiveRouteRefresh()
{
    using namespace devour::agent;
    TemporaryNetworkDirectory temporary;
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<ObservedFileJournal>(temporary.path());
    auto store = std::make_shared<SplitTunnelPolicyStore>();
    SplitTunnelPolicy selected{.mode = SplitTunnelMode::Include, .domains = {"example.org"}};
    for (std::uint32_t host = 0U; host < MaximumSplitTunnelPrefixes - 1U; ++host)
        selected.prefixes.push_back({0x08080800U + host, 32U});
    store->set(selected);
    const auto config = configuration();
    {
        WindowsWireGuardNetworkPolicy policy(api, journal, store);
        expectFileStep(policy.prepare(7U, config), "inverse version-seven prepare", *journal, events);
        expectFileStep(policy.commit(7U, config), "inverse version-seven commit", *journal, events);
        expectFileStep(policy.setInverseResolvedPrefixes({{ipv4(9U, 9U, 9U, 9U), 32U}}),
            "inverse durable learned route refresh", *journal, events);
    }
    const auto loaded = journal->load();
    expect(loaded.loaded() && loaded.records.size() == 1U && loaded.records.front().plan.inverseMode &&
        loaded.records.front().committed && !loaded.records.front().dnsChanged &&
        loaded.records.front().routesAdded.size() == MaximumSplitTunnelPrefixes + 1U,
        "version-seven inverse journal lost mode, receipts or learned route");
    api->interfacePresence = false;
    WindowsWireGuardNetworkPolicy recovered(api, journal, store);
    expectFileStep(recovered.rollback(7U) && recovered.release(7U),
        "inverse journal recovery cleanup", *journal, events);
}

void inverseProbeStandbyUsesOnlySelectiveRoutesThroughPromotion()
{
    using namespace devour::agent;
    TemporaryNetworkDirectory temporary;
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<ObservedFileJournal>(temporary.path());
    auto store = std::make_shared<SplitTunnelPolicyStore>();
    store->set({.mode = SplitTunnelMode::Include, .prefixes = {{0x08080800U, 24U}}});
    auto config = configuration();
    config.interfaceConfiguration.addresses.front().prefixLength = 24U;
    api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
    WindowsWireGuardNetworkPolicy policy(api, journal, store);
    expectFileStep(policy.prepare(6U, config) && policy.commit(6U, config),
        "inverse active fixture", *journal, events);
    api->activeRoutesPreferred = false;
    expect(!policy.prepareProbeStandby(7U, config, {}) && api->probeRoutesCreated.empty(),
        "selective policy prepared a route without exact preference for the active owner");
    api->activeRoutesPreferred = true;
    expectFileStep(policy.prepareProbeStandby(7U, config, {}), "inverse selective standby", *journal, events);
    expect(!api->probeRoutesCreated.empty() && std::ranges::none_of(api->probeRoutesCreated,
        [](const auto& prefix) { return prefix.prefixLength == 0U; }) &&
        policy.inverseTunnelBinding(7U) && policy.observeStandby(7U, config),
        "inverse probe installed a default or lacked an identity-checked DNS binding");
    const WireGuardIpPrefix infrastructure{ipv4(1U, 0U, 0U, 1U), 32U};
    api->activeRoutesPreferred = false;
    expect(!policy.observeStandby(7U, config) && !policy.inverseTunnelBinding(7U) &&
        !policy.setInverseInfrastructurePrefixes({infrastructure}) &&
        std::ranges::find(api->probeRoutesCreated, infrastructure) == api->probeRoutesCreated.end(),
        "selective standby kept probe authority or added a host route without active preference");
    api->activeRoutesPreferred = true;
    expectFileStep(policy.setInverseInfrastructurePrefixes({infrastructure}),
        "inverse probe infrastructure refresh", *journal, events);
    expect(std::ranges::find(api->probeRoutesCreated, infrastructure) != api->probeRoutesCreated.end(),
        "bound standby probe did not acquire its exact infrastructure route");
    expectFileStep(policy.suspendActive(6U) &&
        policy.setInverseResolvedPrefixes({{ipv4(9U, 9U, 9U, 9U), 32U}}) && policy.promoteStandby(7U, config),
        "inverse owned probe promotion", *journal, events);
    expect(policy.observe(7U, config), "promoted inverse selective plan mismatched its profile");
    expectFileStep(policy.rollback(7U) && policy.release(7U) && policy.release(6U),
        "inverse selective probe cleanup", *journal, events);
}

devour::agent::SplitTunnelPolicy applicationSelection(const devour::agent::SplitTunnelMode mode)
{
    devour::agent::SplitTunnelPolicy selected{.mode = mode};
    selected.applicationsMode = mode;
    selected.executables = {"C:\\Programs\\Browser\\browser.exe"};
    return selected;
}

void inverseApplicationsCaptureBothFamiliesButPublishOnlySelectors()
{
    using namespace devour::agent;
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    auto store = std::make_shared<SplitTunnelPolicyStore>();
    auto selected = applicationSelection(SplitTunnelMode::Include);
    selected.prefixes = {{0x08080800U, 24U}};
    selected.ipv6Prefixes = {{{0x20U, 0x01U, 0x48U, 0x60U}, 32U}};
    store->set(selected);
    WindowsWireGuardNetworkPolicy policy(api, journal, store);
    std::vector<std::vector<WireGuardIpPrefix>> publications;
    policy.setInverseRoutingPublisher([&](const auto& prefixes) {
        events.push_back("routing-snapshot"); publications.push_back(prefixes); return true;
    });
    expect(policy.synchronizeInversePolicy() && api->inverseEnabled && api->inversePrefixes.size() == 2U,
        "disconnected application Include did not arm selected-address protection");
    const auto config = configuration();
    events.clear();
    expect(policy.prepare(7U, config) && policy.commit(7U, config), "application Include prepare/commit failed");
    const auto capture = journal->records.front().plan.routes;
    expect(journal->records.front().plan.inverseMode && !journal->records.front().dnsChanged && capture.size() == 7U &&
        std::ranges::count_if(capture, [](const auto& prefix) {
            return prefix.prefixLength == 1U && prefix.address.family == WireGuardAddressFamily::Ipv4;
        }) == 2U &&
        std::ranges::count_if(capture, [](const auto& prefix) {
            return prefix.prefixLength == 1U && prefix.address.family == WireGuardAddressFamily::Ipv6;
        }) == 2U &&
        std::ranges::find(capture, WireGuardIpPrefix{ipv4(8U, 8U, 8U, 0U), 24U}) != capture.end() &&
        std::ranges::none_of(capture, [](const auto& prefix) { return prefix.prefixLength == 0U; }) &&
        std::ranges::find(events, "dns+") == events.end(),
        "application Include failed to capture both address families without replacing system DNS");
    const WireGuardIpPrefix tunnelDns{config.interfaceConfiguration.dnsServers.front(), 32U};
    expect(!publications.empty() && publications.back().size() == 3U &&
        std::ranges::find(publications.back(), tunnelDns) != publications.back().end() &&
        std::ranges::none_of(publications.back(), [](const auto& prefix) { return prefix.prefixLength <= 1U; }) &&
        std::ranges::find(events, "routing-snapshot") < std::ranges::find(events, "inverse-guard"),
        "routing projection included capture halves or was published after native protection");
    const auto actualRoutes = policy.inversePlannedRoutes();
    expect(actualRoutes && *actualRoutes == capture && policy.observe(7U, config),
        "application capture readiness compared against selector-only engine routes");
    const WireGuardIpPrefix learned{ipv4(9U, 9U, 9U, 9U), 32U};
    const WireGuardIpPrefix infrastructure{ipv4(1U, 0U, 0U, 1U), 32U};
    events.clear();
    expect(policy.setInverseInfrastructurePrefixes({infrastructure}) && policy.setInverseResolvedPrefixes({learned}),
        "application Include dynamic projection failed");
    expect(policy.observe(7U, config),
        "active configuration proof rejected current learned and infrastructure capture routes");
    const auto refreshed = journal->records.front().plan.routes;
    expect(refreshed.size() == capture.size() + 2U && publications.back().size() == 5U &&
        std::ranges::all_of(capture, [&](const auto& prefix) { return std::ranges::find(refreshed, prefix) != refreshed.end(); }) &&
        std::ranges::find(refreshed, infrastructure) != refreshed.end() &&
        std::ranges::find(refreshed, learned) != refreshed.end() &&
        std::ranges::find(publications.back(), infrastructure) != publications.back().end() &&
        std::ranges::find(publications.back(), learned) != publications.back().end() &&
        std::ranges::find(publications.back(), tunnelDns) != publications.back().end() &&
        std::ranges::find(api->inversePrefixes, learned) != api->inversePrefixes.end() &&
        std::ranges::find(api->inversePrefixes, infrastructure) == api->inversePrefixes.end() &&
        std::ranges::count(events, "route4+") == 2 &&
        std::ranges::find(events, "route6+") == events.end(),
        "dynamic selectors lost capture/exact routes, blocked probe infrastructure, or missed engine publication");
    expect(policy.rollback(7U) && policy.release(7U) && api->inverseEnabled &&
        std::ranges::find(api->inversePrefixes, learned) != api->inversePrefixes.end(),
        "application disconnect removed durable selected-address protection");
    store->set({});
    expect(policy.setInverseResolvedPrefixes({}) && !api->inverseEnabled && publications.back().empty(),
        "explicit Off did not withdraw engine selectors and native inverse guard");
}

void applicationOnlyInverseNeedsPublisherAndHasNoDestinationDefaultGuard()
{
    using namespace devour::agent;
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    auto store = std::make_shared<SplitTunnelPolicyStore>();
    store->set(applicationSelection(SplitTunnelMode::Include));
    WindowsWireGuardNetworkPolicy policy(api, journal, store);
    expect(!policy.synchronizeInversePolicy() && !api->inverseEnabled,
        "application Include acknowledged without an engine routing publisher");
    std::vector<WireGuardIpPrefix> projection;
    policy.setInverseRoutingPublisher([&](const auto& prefixes) { projection = prefixes; return true; });
    expect(policy.synchronizeInversePolicy() && api->inverseEnabled && api->inversePrefixes.empty() && projection.empty(),
        "application-only Include invented selected destination defaults while VPN was down");
    const auto config = configuration();
    expect(policy.prepare(7U, config) && policy.commit(7U, config) &&
        journal->records.front().plan.routes.size() == 5U && api->inversePrefixes.empty() &&
        projection == std::vector<WireGuardIpPrefix>{{config.interfaceConfiguration.dnsServers.front(), 32U}},
        "application-only connected policy lost capture or turned capture halves into destination blocks");
    expect(policy.rollback(7U) && policy.release(7U) && api->inverseEnabled && api->inversePrefixes.empty(),
        "application-only disconnected guard was implicitly released");

    store->set(applicationSelection(SplitTunnelMode::Exclude));
    expect(policy.synchronizeInversePolicy() && !api->inverseEnabled && projection.empty(),
        "excluded programs enabled inverse selected-address defaults");
    expect(policy.prepare(8U, config) && policy.commit(8U, config) &&
        !journal->records.front().plan.inverseMode && journal->records.front().dnsChanged &&
        journal->records.front().plan.routes == config.peer.allowedNetworks &&
        std::ranges::all_of(journal->records.front().plan.routes,
            [](const auto& prefix) { return prefix.prefixLength == 0U; }),
        "excluded programs replaced ordinary VPN default routes with inverse destinations");
    expect(policy.rollback(8U) && policy.release(8U), "excluded application fake cleanup failed");
}

void inversePublisherFailureCannotAcknowledgeAnUnselectedDnsAnswer()
{
    using namespace devour::agent;
    for (const bool withApplications : {false, true}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        auto store = std::make_shared<SplitTunnelPolicyStore>();
        auto selected = withApplications ? applicationSelection(SplitTunnelMode::Include)
            : SplitTunnelPolicy{.mode = SplitTunnelMode::Include};
        selected.domains = {"example.org"}; store->set(selected);
        WindowsWireGuardNetworkPolicy policy(api, journal, store);
        bool publishAllowed = true;
        std::vector<WireGuardIpPrefix> engineSelection;
        policy.setInverseRoutingPublisher([&](const auto& prefixes) {
            events.push_back("routing-snapshot");
            if (!publishAllowed) return false;
            engineSelection = prefixes; return true;
        });
        const auto config = configuration();
        expect(policy.prepare(7U, config) && policy.commit(7U, config), "publisher failure fixture");
        const auto routes = journal->records.front().routesAdded;
        const auto guard = api->inversePrefixes;
        const auto snapshot = engineSelection;
        publishAllowed = false; events.clear();
        const WireGuardIpPrefix learned{ipv4(9U, 9U, 9U, 9U), 32U};
        expect(!policy.setInverseResolvedPrefixes({learned}) && !policy.setInverseResolvedPrefixes({learned}) &&
            engineSelection == snapshot && api->inversePrefixes == guard &&
            journal->records.front().routesAdded == routes &&
            events == std::vector<std::string>{"routing-snapshot", "routing-snapshot"},
            "failed engine publication mutated guard/routes or acknowledged a repeat DNS answer");
        publishAllowed = true; events.clear();
        expect(policy.setInverseResolvedPrefixes({learned}) && !events.empty() &&
            events.front() == "routing-snapshot" &&
            std::ranges::find(engineSelection, learned) != engineSelection.end() &&
            std::ranges::find(api->inversePrefixes, learned) != api->inversePrefixes.end(),
            "successful retry returned DNS before engine selection and native protection");
        expect(std::ranges::find(journal->records.front().routesAdded, learned) !=
            journal->records.front().routesAdded.end() &&
            std::ranges::all_of(routes, [&](const auto& prefix) {
                return std::ranges::find(journal->records.front().routesAdded, prefix) != journal->records.front().routesAdded.end();
            }), "publisher retry lost capture routes or acknowledged an unrouted DNS answer");
        expect(policy.rollback(7U) && policy.release(7U), "publisher failure fake cleanup failed");
    }
}

void inverseApplicationProbeKeepsCaptureSeparateFromEngineProjection()
{
    using namespace devour::agent;
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    auto store = std::make_shared<SplitTunnelPolicyStore>();
    store->set(applicationSelection(SplitTunnelMode::Include));
    auto config = configuration();
    config.interfaceConfiguration.addresses.front().prefixLength = 24U;
    config.interfaceConfiguration.addresses.push_back({.address = ipv6({0xfdU, 2U}), .prefixLength = 64U});
    api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
    WindowsWireGuardNetworkPolicy policy(api, journal, store);
    std::vector<WireGuardIpPrefix> projection;
    policy.setInverseRoutingPublisher([&](const auto& prefixes) { projection = prefixes; return true; });
    expect(policy.prepare(6U, config) && policy.commit(6U, config) &&
        policy.prepareProbeStandby(7U, config, {}), "application inverse probe fixture");
    expect(api->probeRoutesCreated.size() == 5U && std::ranges::count_if(api->probeRoutesCreated,
        [](const auto& prefix) { return prefix.prefixLength == 1U; }) == 4 &&
        std::ranges::none_of(projection, [](const auto& prefix) { return prefix.prefixLength <= 1U; }) &&
        policy.inverseTunnelBinding(7U) && policy.observeStandby(7U, config),
        "application probe copied capture halves into engine selectors or lacked guarded readiness");
    expect(api->preferredActive == 6U && api->preferredProbe == 7U &&
        api->preferredRoutes == api->probeRoutesCreated,
        "application probe lacked exact active route and strict metric proof");
    const WireGuardIpPrefix infrastructure{ipv4(1U, 0U, 0U, 1U), 32U};
    expect(policy.setInverseInfrastructurePrefixes({infrastructure}) &&
        std::ranges::find(projection, infrastructure) != projection.end() &&
        api->probeRoutesCreated.size() == 6U &&
        std::ranges::find(api->probeRoutesCreated, infrastructure) != api->probeRoutesCreated.end(),
        "application probe infrastructure missed engine projection or exact route while retaining capture");
    const auto probeRoutes = api->probeRoutesCreated;
    api->activeRoutesPreferred = false;
    expect(!policy.observeStandby(7U, config) && !policy.observeCurrent(7U) && api->probeRoutesCreated == probeRoutes,
        "application probe readiness retained an expired active metric proof or rewrote routes during observation");
    const WireGuardIpPrefix newInfrastructure{ipv4(10U, 9U, 8U, 7U), 32U};
    expect(!policy.setInverseInfrastructurePrefixes({infrastructure, newInfrastructure}) &&
        api->probeRoutesCreated == probeRoutes &&
        std::ranges::find(api->preferredRoutes, newInfrastructure) != api->preferredRoutes.end(),
        "application route refresh acknowledged an unproved or prematurely published exact probe route");
    const auto active = std::ranges::find(journal->records, 6U, &WindowsWireGuardNetworkJournalRecord::interfaceLuid);
    expect(active != journal->records.end() && std::ranges::find(active->routesAdded, newInfrastructure) !=
        active->routesAdded.end(), "application route refresh did not update active exact coverage before checking the probe");
    api->activeRoutesPreferred = true;
    expect(policy.setInverseInfrastructurePrefixes({infrastructure, newInfrastructure}) &&
        std::ranges::find(api->probeRoutesCreated, newInfrastructure) != api->probeRoutesCreated.end() &&
        policy.observeStandby(7U, config) && policy.observeCurrent(7U),
        "restored application probe metric proof did not complete exact routes and recover read-only readiness");
    // Explicit promotion has its own owned-handoff proof after suspension;
    // it must not require a still-running active leg or the old metric proof.
    api->activeRoutesPreferred = false;
    expect(policy.suspendActive(6U) && policy.promoteStandby(7U, config) && policy.observe(7U, config),
        "application inverse probe promotion lost capture readiness");
    expect(policy.rollback(7U) && policy.release(7U) && policy.release(6U),
        "application inverse probe fake cleanup failed");
}

void inverseApplicationProbeRefusesMissingStaleOrNonpreferredActiveBeforeMutation()
{
    using namespace devour::agent;
    // No active, uncommitted active, failed native readback, metric tie/loss,
    // and a newly selected DNS host absent from the active exact routes.
    for (const unsigned scenario : {0U, 1U, 2U, 3U, 4U}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        auto store = std::make_shared<SplitTunnelPolicyStore>();
        auto selected = applicationSelection(SplitTunnelMode::Include);
        selected.prefixes = {{0xc0a8214dU, 32U}}; store->set(selected);
        auto config = configuration();
        config.interfaceConfiguration.addresses.front().prefixLength = 24U;
        api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
        WindowsWireGuardNetworkPolicy policy(api, journal, store);
        policy.setInverseRoutingPublisher([](const auto&) { return true; });
        if (scenario != 0U) {
            expect(policy.prepare(6U, config), "application preferred active fixture prepare");
            if (scenario != 1U) expect(policy.commit(6U, config), "application preferred active fixture commit");
        }
        if (scenario == 2U) api->failOnce = "observe";
        if (scenario == 3U) api->activeRoutesPreferred = false;
        auto probeConfig = configuration();
        probeConfig.interfaceConfiguration.addresses.front().prefixLength = 24U;
        if (scenario == 4U) probeConfig.interfaceConfiguration.dnsServers.front().bytes[3] = 2U;
        events.clear();
        expect(!policy.prepareProbeStandby(7U, probeConfig, {}) && api->probeRoutesCreated.empty() &&
            journal->records.size() == (scenario == 0U ? 0U : 1U) &&
            std::ranges::find(events, "address4+") == events.end() &&
            std::ranges::find(events, "route4+") == events.end() &&
            std::ranges::find(events, "route6+") == events.end() &&
            std::ranges::find(events, "inverse-guard") == events.end(),
            "unproved application standby captured payload routes or mutated protection before refusal");
        if (scenario != 0U)
            expect(policy.rollback(6U) && policy.release(6U), "application preferred active fixture cleanup");
    }
}

void inverseApplicationGuardFailureKeepsCompleteCaptureAndWithholdsAnswer()
{
    using namespace devour::agent;
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    auto store = std::make_shared<SplitTunnelPolicyStore>();
    store->set(applicationSelection(SplitTunnelMode::Include));
    WindowsWireGuardNetworkPolicy policy(api, journal, store);
    std::vector<WireGuardIpPrefix> projection;
    policy.setInverseRoutingPublisher([&](const auto& prefixes) {
        events.push_back("routing-snapshot"); projection = prefixes; return true;
    });
    const auto config = configuration();
    expect(policy.prepare(7U, config) && policy.commit(7U, config), "application guard failure fixture");
    const auto capture = journal->records.front().routesAdded;
    const WireGuardIpPrefix learned{ipv4(9U, 9U, 9U, 9U), 32U};
    events.clear(); api->failOnce = "inverse-guard";
    expect(!policy.setInverseResolvedPrefixes({learned}) &&
        events == std::vector<std::string>{"routing-snapshot", "inverse-guard"} &&
        journal->records.front().routesAdded == capture && api->inverseEnabled &&
        std::ranges::find(projection, learned) != projection.end(),
        "failed application guard acknowledged DNS, released capture or published selectors too late");
    expect(policy.setInverseResolvedPrefixes({learned}) && journal->records.front().routesAdded.size() == capture.size() + 1U &&
        std::ranges::all_of(capture, [&](const auto& prefix) {
            return std::ranges::find(journal->records.front().routesAdded, prefix) != journal->records.front().routesAdded.end();
        }) &&
        std::ranges::find(journal->records.front().routesAdded, learned) != journal->records.front().routesAdded.end() &&
        std::ranges::find(api->inversePrefixes, learned) != api->inversePrefixes.end(),
        "application guard retry could not protect the already selected engine destination");
    expect(policy.rollback(7U) && policy.release(7U), "application guard failure fake cleanup failed");
}

void inverseApplicationsKeepExactPrivateSelectionsAndDurableRouteReceipts()
{
    using namespace devour::agent;
    TemporaryNetworkDirectory temporary;
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<ObservedFileJournal>(temporary.path());
    auto store = std::make_shared<SplitTunnelPolicyStore>();
    auto selected = applicationSelection(SplitTunnelMode::Include);
    selected.domains = {"internal.example"};
    for (std::uint32_t host = 0U; host < MaximumSplitTunnelPrefixes - 2U; ++host)
        selected.prefixes.push_back({0xc0a82100U + host, 32U});
    const auto privateV6 = ipv6({0xfdU, 0x33U, 0U, 0U, 0U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U, 0U, 0U, 0U, 77U});
    selected.ipv6Prefixes = {{privateV6.bytes, 128U}};
    store->set(selected);
    auto config = configuration();
    config.interfaceConfiguration.addresses.push_back({ipv6({0xfdU, 0x66U, 0U, 0U, 0U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U, 0U, 0U, 0U, 2U}), 128U});
    WindowsWireGuardNetworkPolicy policy(api, journal, store);
    std::vector<WireGuardIpPrefix> projection;
    policy.setInverseRoutingPublisher([&](const auto& prefixes) { projection = prefixes; return true; });
    expectFileStep(policy.registerAgentManagedEndpoint(7U, config.peer.endpoint) &&
        policy.prepare(7U, config) && policy.commit(7U, config),
        "application private selectors and capture prepare/commit", *journal, events);
    const WireGuardIpPrefix privateV4{ipv4(192U, 168U, 33U, 77U), 32U};
    const WireGuardIpPrefix selectedV6{privateV6, 128U};
    const WireGuardIpPrefix learnedV4{ipv4(192U, 168U, 99U, 250U), 32U};
    const WireGuardIpPrefix learnedV6{ipv6({0xfdU, 0x44U, 0U, 0U, 0U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U, 0U, 0U, 0U, 250U}), 128U};
    const WireGuardIpPrefix infrastructure{ipv4(10U, 9U, 8U, 7U), 32U};
    expectFileStep(policy.setInverseResolvedPrefixes({learnedV4, learnedV6}) &&
        policy.setInverseInfrastructurePrefixes({infrastructure}),
        "application private DNS and infrastructure exact route refresh", *journal, events);
    const auto loaded = journal->load();
    expect(loaded.loaded() && loaded.records.size() == 1U, "application mixed route journal cannot be decoded");
    const auto& record = loaded.records.front();
    // These host routes beat physical on-link /24 and /64 routes. Capture
    // halves alone would never take an explicitly selected private site.
    for (const auto& prefix : {privateV4, selectedV6, learnedV4, learnedV6, infrastructure})
        expect(std::ranges::find(record.routesAdded, prefix) != record.routesAdded.end() &&
            std::ranges::find(projection, prefix) != projection.end(),
            "application Include lost an exact private site, learned DNS or infrastructure route");
    expect(record.committed && record.plan.inverseMode && !record.dnsChanged &&
        record.routesAdded == record.plan.routes && record.plan.routes.size() > 255U &&
        record.routeCreationReceipts && record.routeCreationReceipts->size() == record.routesAdded.size() &&
        std::ranges::all_of(*record.routeCreationReceipts, [](const auto receipt) {
            return receipt == WindowsOwnedRouteReceipt::Created;
        }) && std::ranges::count_if(record.routesAdded, [](const auto& prefix) {
            return prefix.prefixLength == 1U;
        }) == 4 && std::ranges::none_of(projection, [](const auto& prefix) {
            return prefix.prefixLength <= 1U;
        }) && policy.inversePlannedRoutes() == std::optional{record.plan.routes} && policy.observe(7U, config),
        "mixed application capture and exact routes exceeded durable bounds, lost receipts or broke readiness");
    expectFileStep(policy.rollback(7U) && policy.release(7U),
        "application mixed route journal fake cleanup", *journal, events);
}

void inverseApplicationExactRouteFailuresWithholdRepeatedDnsAnswers()
{
    using namespace devour::agent;
    for (const auto* failure : {"route4+", "observe"}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        auto store = std::make_shared<SplitTunnelPolicyStore>();
        auto selected = applicationSelection(SplitTunnelMode::Include);
        selected.domains = {"internal.example"}; store->set(selected);
        WindowsWireGuardNetworkPolicy policy(api, journal, store);
        policy.setInverseRoutingPublisher([](const auto&) { return true; });
        const auto config = configuration();
        expect(policy.prepare(7U, config) && policy.commit(7U, config), "application exact route failure fixture");
        const auto capture = journal->records.front().routesAdded;
        const WireGuardIpPrefix learned{ipv4(192U, 168U, 99U, 250U), 32U};
        api->failOnce = failure;
        expect(!policy.setInverseResolvedPrefixes({learned}) && !policy.setInverseResolvedPrefixes({learned}) &&
            !policy.activeInverseTunnel() && api->inverseEnabled &&
            std::ranges::find(api->inversePrefixes, learned) != api->inversePrefixes.end() &&
            std::ranges::all_of(capture, [&](const auto& prefix) {
                return std::ranges::find(journal->records.front().plan.routes, prefix) !=
                    journal->records.front().plan.routes.end();
            }), "failed application private route/writeback acknowledged DNS or removed capture/protection");
        expect(policy.rollback(7U) && policy.release(7U), "application exact route failure fake cleanup failed");
    }
}

void managedAwgPolicyFailuresHaveStableDistinctSubsteps()
{
    using namespace devour::agent;
    struct FailureCase { const char* operation; std::uint32_t step; unsigned action; };
    const std::array cases{
        FailureCase{"", 3001U, 0U}, FailureCase{"snapshot", 3033U, 1U},
        FailureCase{"guard+", 3037U, 1U}, FailureCase{"address4+", 3039U, 1U},
        FailureCase{"", 3045U, 2U}, FailureCase{"route4+", 3048U, 3U},
        FailureCase{"dns+", 3050U, 3U}, FailureCase{"observe", 3085U, 4U},
        FailureCase{"probe-route-safe", 3020U, 5U},
    };
    for (const auto& failure : cases) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        WindowsWireGuardNetworkPolicy policy(api, journal);
        const auto config = configuration();
        if (failure.action == 5U)
            api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
        if (failure.action == 3U || failure.action == 4U)
            expect(policy.prepare(7U, config), "policy diagnostic prepare setup failed");
        if (failure.action == 4U)
            expect(policy.commit(7U, config), "policy diagnostic commit setup failed");
        WindowsManagedAwgDiagnosticScope scope;
        if (*failure.operation) api->failOnce = failure.operation;
        SetLastError(ERROR_ACCESS_DENIED);
        bool failed = false;
        switch (failure.action) {
        case 0U: failed = !policy.registerAgentManagedEndpoint(0U, config.peer.endpoint); break;
        case 1U: failed = !policy.prepare(7U, config); break;
        case 2U: case 3U: failed = !policy.commit(7U, config); break;
        case 4U: failed = !policy.observeCurrent(7U); break;
        case 5U: failed = !policy.prepareProbeStandby(8U, config, {}); break;
        }
        expect(failed && !api->failOnce, std::string("policy diagnostic failure was not reached: ") + failure.operation);
        const auto detail = windowsManagedAwgDiagnosticDetail();
        expect(static_cast<std::uint32_t>(detail.step) == failure.step && detail.status == 0U,
            std::string("policy failure lost substep or invented a native error: ") + failure.operation);
        (void)policy.release(7U);
        expect(windowsManagedAwgDiagnosticDetail().step == detail.step &&
            windowsManagedAwgDiagnosticDetail().status == detail.status,
            "policy cleanup replaced the triggering substep");
    }
}

void excludedDomainActualDnsAnswersPublishRoutesAndPermitsBeforeReply()
{
    using namespace devour::agent;
    class NativeGuard final : public IWindowsWfpNativeApi {
    public:
        bool refuseWholeGuard{false};
        unsigned foreignInventoryRefusals{0U};
        bool reconcileAtomically(const WindowsWfpGuardDesiredState& desired, bool = true) noexcept override {
            if (refuseWholeGuard && windowsWfpGuardNeedsForeignVpnInventory(desired)) {
                ++foreignInventoryRefusals; return false;
            }
            return true;
        }
        bool observeExactly(const WindowsWfpGuardDesiredState&) noexcept override { return true; }
        bool disableGlobally() noexcept override { return true; }
        bool removeOwnedPolicy() noexcept override { return true; }
        bool removeOwnedGlobalBlocks() noexcept override { return true; }
        bool observeOwnedGlobalBlocksAbsent() noexcept override { return true; }
        WindowsWfpProtectionObservation observeProtectionPolicy() noexcept override { return WindowsWfpProtectionObservation::OwnedOpen; }
    };
    auto nativeGuard = std::make_shared<NativeGuard>();
    auto guard = std::make_shared<WindowsWireGuardWfpLeakGuard>(nativeGuard);
    expect(guard->setBlockingEnabled(false), "NoBlocking DNS fixture did not open the native guard");
    class NetworkWithGuard final : public FakeNetworkApi {
    public:
        std::shared_ptr<WindowsWireGuardWfpLeakGuard> guard;
        std::vector<std::string>& events;
        NetworkWithGuard(std::vector<std::string>& events, std::shared_ptr<WindowsWireGuardWfpLeakGuard> value)
            : FakeNetworkApi(events), guard(std::move(value)), events(events) { }
        WindowsLanUnderlayCreateResult addBypassRoute(const WindowsBypassRoute& route) override {
            events.push_back("bypass-create"); return FakeNetworkApi::addBypassRoute(route);
        }
        bool installLeakGuard(const std::uint64_t luid, const WireGuardEndpoint& endpoint) override {
            return FakeNetworkApi::installLeakGuard(luid, endpoint) && guard->install(luid, endpoint);
        }
        bool removeLeakGuard(const std::uint64_t luid) noexcept override {
            return FakeNetworkApi::removeLeakGuard(luid) && guard->remove(luid);
        }
        bool setInversePolicy(const bool enabled, const std::vector<WireGuardIpPrefix>& prefixes) override {
            return FakeNetworkApi::setInversePolicy(enabled, prefixes) && guard->setInversePolicy(enabled, prefixes);
        }
        bool setBypassPermits(const std::uint64_t luid, const std::vector<WireGuardIpPrefix>& prefixes) override {
            return FakeNetworkApi::setBypassPermits(luid, prefixes) && guard->setBypass(luid, prefixes);
        }
    };
    std::vector<std::string> events;
    auto api = std::make_shared<NetworkWithGuard>(events, guard);
    auto journal = std::make_shared<FakeJournal>(&events);
    auto store = std::make_shared<SplitTunnelPolicyStore>();
    store->set({.mode = SplitTunnelMode::Exclude, .domains = {"api.ipify.org"}});
    api->bypassUnderlay = WindowsLanUnderlayRoute{.interfaceLuid = 900U, .nextHop = ipv4(192U, 0U, 2U, 1U)};
    api->bypassCreateResults.assign(8U, WindowsLanUnderlayCreateResult::Created);
    WindowsWireGuardNetworkPolicy policy(api, journal, store);
    const auto config = configuration();
    std::vector<WireGuardIpPrefix> engineProjection;
    policy.setInverseRoutingPublisher([&](const auto& prefixes) { engineProjection = prefixes; return true; });
    store->set({.mode = SplitTunnelMode::Include, .domains = {"previous.test"}});
    expect(policy.setInverseResolvedPrefixes({{ipv4(8U, 8U, 4U, 4U), 32U}}) && policy.prepare(7U, config) &&
        policy.commit(7U, config) && policy.rollback(7U) && policy.release(7U) && api->inverseEnabled &&
        !engineProjection.empty(), "previous Include ordinary Stop fixture lost retained selectors");
    store->set({.mode = SplitTunnelMode::Exclude, .domains = {"api.ipify.org"}});
    expect(policy.setInverseResolvedPrefixes({}) && !api->inverseEnabled && api->inversePrefixes.empty() &&
        engineProjection.empty() && policy.prepare(7U, config) && policy.commit(7U, config) &&
        policy.activeInverseTunnel().has_value(), "Exclude full-tunnel DNS binding not proved");
    class DnsBackend final : public IWindowsInverseDnsBackend {
    public:
        std::uint8_t marker{8U};
        std::vector<std::uint8_t> exchange(const WindowsInverseDnsNetwork&,
            std::span<const std::uint8_t> request, bool) override
        {
            std::vector<std::uint8_t> reply(request.begin(), request.end());
            reply[2] = 0x81U; reply[3] = 0x80U; reply[7] = 2U;
            for (const auto last : {marker, std::uint8_t{9U}}) {
                const std::vector<std::uint8_t> record{0xc0U, 0x0cU, 0U, 1U, 0U, 1U,
                    0U, 0U, 0U, 1U, 0U, 4U, 8U, 8U, 8U, last};
                reply.insert(reply.end(), record.begin(), record.end());
            }
            return reply;
        }
    };
    class PolicyState final : public IWindowsInversePolicyState {
    public:
        WindowsInversePolicyRecord record;
        std::vector<std::string>& events;
        explicit PolicyState(std::vector<std::string>& output) : events(output) { }
        WindowsInversePolicyLoad load() override { return {WindowsInversePolicyLoadStatus::Loaded, record}; }
        bool save(const WindowsInversePolicyRecord& value) override {
            events.push_back("inverse-save"); record = value; return true;
        }
    };
    auto state = std::make_shared<PolicyState>(events);
    state->record.principal[0] = 1U;
    state->record.policy = store->snapshot();
    WindowsInversePolicyService inverse(store, state, WindowsInversePolicyOperations{
        .protect = [&](const auto& prefixes) { return policy.setInverseResolvedPrefixes(prefixes); },
        .configureDns = [](const auto&) { return true; },
        .dnsConnectionAvailable = [&] { return policy.activeInverseTunnel().has_value(); },
        .noOrphanDns = [] { return true; },
        .publishLearned = [&](const auto& prefixes) {
            expect(state->record.learned == prefixes, "native bypass publication preceded durable actual DNS answer");
            return policy.setInverseResolvedPrefixes(prefixes, true);
        },
    });
    expect(inverse.restore(), "production inverse policy restore before DNS answer failed");
    nativeGuard->refuseWholeGuard = true; // The owner's unproved foreign VPN refuses ProtectedTunnel admission.
    auto backend = std::make_shared<DnsBackend>();
    WindowsInverseDnsController dns(backend, [&](const auto& prefixes) { return inverse.learn(prefixes); });
    expect(dns.setDomains({"api.ipify.org"}, true), "Exclude DNS setup");
    dns.setNetwork(WindowsInverseDnsNetwork{7U, config.interfaceConfiguration.dnsServers, 7U,
        {config.interfaceConfiguration.addresses.front().address}});
    const std::vector<std::uint8_t> query{0x12U, 0x34U, 1U, 0U, 0U, 1U, 0U, 0U, 0U, 0U, 0U, 0U,
        3U, 'a', 'p', 'i', 5U, 'i', 'p', 'i', 'f', 'y', 3U, 'o', 'r', 'g', 0U, 0U, 1U, 0U, 1U};
    events.clear();
    const auto first = dns.answer(query, WindowsInverseDnsTime{});
    const auto saved = std::ranges::find(events, "inverse-save");
    const auto created = std::ranges::find(events, "bypass-create");
    const auto permitted = std::ranges::find(events, "bypass-permits");
    expect(!first.empty() && (first[3] & 15U) == 0U && api->bypassAttempts.size() == 2U &&
        api->bypassPermitted.size() == 2U && events.back() == "bypass-permits" &&
        std::ranges::count(events, "bypass-observe") == 2 && saved != events.end() &&
        created != events.end() && permitted != events.end() && saved < created && created < permitted &&
        state->record.learned.size() == 2U && policy.observe(7U, config),
        "multi-IP DNS reply preceded exact routes/readback/WFP ACK or changed full plan");
    expect(nativeGuard->foreignInventoryRefusals == 0U,
        "DNS Exclude escalated NoBlocking into whole-PC foreign VPN admission");
    backend->marker = 10U;
    api->failAlways = "bypass-observe";
    const auto failed = dns.answer(query, WindowsInverseDnsTime{});
    expect((failed[3] & 15U) == 2U && api->bypassPermitted.size() == 2U,
        "changed CDN destination escaped failed bypass route readback");
    api->failAlways = "bypass-permits";
    expect((dns.answer(query, WindowsInverseDnsTime{})[3] & 15U) == 2U,
        "changed CDN destination escaped failed WFP publication");
    api->failAlways.reset();
    expect((dns.answer(query, WindowsInverseDnsTime{})[3] & 15U) == 0U && api->bypassPermitted.size() == 3U &&
        api->bypassAttempts.size() == 3U, "repeat answer did not retry exact Created receipt without adopting collision");
    expect(policy.rollback(7U) && policy.release(7U) && api->bypassRemoved.size() == 3U,
        "ordinary Stop did not withdraw exact owned dynamic bypass rows");
    expect((dns.answer(query, WindowsInverseDnsTime{})[3] & 15U) == 2U,
        "stale DNS network snapshot returned bypass answer after its active leg retired");
}

void routingRulesDnsPublishesBeforeAnswerOnNativeWireGuardAndAwg(
    const unsigned regression = 0U, const std::filesystem::path& assets = {})
{
    using namespace devour::agent;
    using Action = RoutingRuleAction;
    using Network = RoutingRuleNetwork;
    class NetworkApi final : public FakeNetworkApi {
    public:
        explicit NetworkApi(std::vector<std::string>& events) : FakeNetworkApi(events), events_(events) {}
        std::vector<WindowsBypassRoute> physicalRoutes;
        std::vector<WireGuardIpPrefix> direct, proxy;
        std::vector<WindowsRoutingRuleBlock> blocks;
        std::size_t bypassAdds{}, bypassReads{}, bypassDeletes{};
        std::uint64_t ruleLuid{0U};
        bool rulesActive{false};
        bool failNextRules{false};
        bool failNextDefaultPreference{false};
        bool ownerStopFence{false};
        bool nativeOpeningConfirmed{false};
        unsigned refusedStopPublications{0U};
        std::vector<std::uint64_t> stoppedRoutingOwners;
        std::map<std::uint64_t, std::vector<WireGuardIpAddress>> adapterDns;
        bool supportsStandbyProbeGuard() const noexcept override { return true; }
        bool installStandbyProbeGuard(std::uint64_t luid, const WireGuardEndpoint& endpoint,
            std::uint64_t, std::span<const WireGuardIpAddress>) override
        { return installEndpointOnlyLeakGuard(luid, endpoint); }
        bool setDns(std::uint64_t luid, std::span<const WireGuardIpAddress> servers) override
        {
            adapterDns[luid].assign(servers.begin(), servers.end());
            return FakeNetworkApi::setDns(luid, servers);
        }
        bool restoreDns(std::uint64_t luid, const WindowsWireGuardNetworkSnapshot& snapshot) noexcept override
        {
            adapterDns.erase(luid);
            return FakeNetworkApi::restoreDns(luid, snapshot);
        }
        bool observe(std::uint64_t luid, const WindowsWireGuardNetworkPlan& plan) override
        {
            const auto dns = adapterDns.find(luid);
            return FakeNetworkApi::observe(luid, plan) &&
                (plan.endpointOnly || (plan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby
                    ? dns == adapterDns.end() : dns != adapterDns.end() && dns->second == plan.dnsServers));
        }
        bool observeRoutingRoutePreference(std::uint64_t, std::span<const WireGuardIpPrefix> routes) override
        {
            return !std::exchange(failNextDefaultPreference, false) &&
                std::ranges::any_of(routes, [](const auto& route) { return route.prefixLength == 0U; });
        }
        bool addRoutingRulesBypassRoutes(const std::vector<WindowsBypassRoute>& routes) override
        {
            bypassAdds += routes.size();
            physicalRoutes.insert(physicalRoutes.end(), routes.begin(), routes.end());
            return record("rule-route-create");
        }
        bool observeRoutingRulesBypassRoutes(const std::vector<WindowsBypassRoute>& routes) override
        {
            bypassReads += routes.size();
            auto installed = physicalRoutes;
            const auto byIdentity = [](const auto& route) { return windowsBypassRouteIdentity(route); };
            std::ranges::sort(installed, {}, byIdentity);
            return std::ranges::all_of(routes, [&](const auto& route) {
                return std::ranges::binary_search(installed, byIdentity(route), {}, byIdentity);
            }) && record("rule-route-readback");
        }
        bool removeRoutingRulesBypassRoutes(const std::vector<WindowsBypassRoute>& routes) override
        {
            bypassDeletes += routes.size();
            auto removed = routes;
            const auto byIdentity = [](const auto& route) { return windowsBypassRouteIdentity(route); };
            std::ranges::sort(removed, {}, byIdentity);
            std::erase_if(physicalRoutes, [&](const auto& route) {
                return std::ranges::binary_search(removed, byIdentity(route), {}, byIdentity);
            });
            return record("rule-route-remove");
        }
        bool setRoutingRules(std::uint64_t luid, const std::vector<WireGuardIpPrefix>& nextDirect,
            const std::vector<WireGuardIpPrefix>& nextProxy, const std::vector<WindowsRoutingRuleBlock>& nextBlocks,
            std::uint64_t underlay, bool active, bool) override
        {
            expect((luid == 7U || luid == 8U) && (nextDirect.empty() ? underlay == 0U : underlay == 900U),
                "rules published to the wrong adapter");
            if (active && ownerStopFence) {
                ++refusedStopPublications;
                return false;
            }
            if (!record("rule-filters") || std::exchange(failNextRules, false)) return false;
            if (!active && ruleLuid != luid) return true;
            ruleLuid = luid;
            rulesActive = active;
            direct = nextDirect;
            proxy = nextProxy;
            blocks = nextBlocks;
            return true;
        }
        bool updateRoutingRules(std::uint64_t luid, const std::vector<WireGuardIpPrefix>& nextDirect,
            const std::vector<WireGuardIpPrefix>& nextProxy, const std::vector<WindowsRoutingRuleBlock>& nextBlocks,
            std::uint64_t underlay, bool) override
        {
            if (ownerStopFence || !rulesActive || ruleLuid != luid ||
                (nextDirect.empty() ? underlay != 0U : underlay != 900U)) return false;
            if (!record("rule-filter-delta") || std::exchange(failNextRules, false)) return false;
            direct = nextDirect;
            proxy = nextProxy;
            blocks = nextBlocks;
            return true;
        }
        bool routingRulesPublicationStopped() const noexcept override { return ownerStopFence; }
        bool retireRoutingRulesForStop(std::uint64_t luid) noexcept override
        {
            if (!ownerStopFence || !nativeOpeningConfirmed || luid != ruleLuid) return false;
            stoppedRoutingOwners.push_back(luid);
            rulesActive = false;
            direct.clear();
            proxy.clear();
            blocks.clear();
            return true;
        }
    private:
        bool record(const std::string& event)
        {
            events_.push_back(event);
            return failAlways != event;
        }
        std::vector<std::string>& events_;
    };
    class DnsBackend final : public IWindowsInverseDnsBackend {
    public:
        std::uint8_t lastOctet{8U};
        std::array<std::uint8_t, 3U> firstOctets{8U, 8U, 8U};
        std::optional<std::array<std::uint8_t, 4U>> secondAddress;
        std::uint64_t lastLuid{0U};
        bool returnNxDomain{false};
        bool unavailable{false};
        std::vector<std::uint8_t> exchange(const WindowsInverseDnsNetwork& network,
            std::span<const std::uint8_t> query, bool) override
        {
            lastLuid = network.interfaceLuid;
            if (unavailable) return {};
            std::vector<std::uint8_t> reply(query.begin(), query.end());
            if (returnNxDomain) {
                reply[2] = 0x81U; reply[3] = 0x83U;
                return reply;
            }
            reply[2] = 0x81U; reply[3] = 0x80U; reply[7] = 1U;
            if (query[query.size() - 3U] == 65U && secondAddress) {
                // HTTPS ServiceMode record with two ipv4hint addresses.
                reply.insert(reply.end(), {0xc0U, 0x0cU, 0U, 65U, 0U, 1U, 0U, 0U, 0U, 60U,
                    0U, 15U, 0U, 1U, 0U, 0U, 4U, 0U, 8U, firstOctets[0], firstOctets[1], firstOctets[2], lastOctet});
                reply.insert(reply.end(), secondAddress->begin(), secondAddress->end());
                return reply;
            }
            const std::array<std::uint8_t, 16U> answer{0xc0U, 0x0cU, 0U, 1U, 0U, 1U,
                0U, 0U, 0U, 60U, 0U, 4U, firstOctets[0], firstOctets[1], firstOctets[2], lastOctet};
            reply.insert(reply.end(), answer.begin(), answer.end());
            if (secondAddress) {
                reply[7] = 2U;
                reply.insert(reply.end(), answer.begin(), answer.end() - 4);
                reply.insert(reply.end(), secondAddress->begin(), secondAddress->end());
            }
            return reply;
        }
    };
    SplitTunnelPolicy rules{.routingRulesEnabled = true, .routingRules = {
        {.action = Action::Proxy, .domains = {"domain:api.anthropic.com", "domain:chatgpt.com"}},
        {.action = Action::Direct, .domains = {"domain:desktop.app.music.yandex.net"}},
        {.action = Action::Proxy, .domains = {"full:proxy.test"}},
        {.action = Action::Block, .domains = {"full:tcp.test"}, .network = Network::Tcp},
        {.action = Action::Block, .domains = {"full:udp.test"}, .network = Network::Udp},
        {.action = Action::Block, .domains = {"full:deny.test"}},
        {.action = Action::Direct, .domains = {"domain:test"}},
        {.action = Action::Direct, .ips = {"8.8.8.0/24"}},
    }};
    if (regression == 1U) rules.routingRules.push_back({.action = Action::Direct, .ips = {"geoip:ru"}});
    if (regression == 5U) rules.routingRules = {
        {.action = Action::Proxy, .ips = {"11.55.66.0/24"}},
        {.action = Action::Direct, .domains = {"full:files.example"}},
        {.action = Action::Direct, .ips = {"11.55.67.0/24"}},
        {.action = Action::Proxy, .domains = {"full:cdn.example"}},
        {.action = Action::Block, .ips = {"11.55.68.0/24"}},
        {.action = Action::Direct, .domains = {"full:blocked.example", "full:exception.example"}},
        {.action = Action::Block, .ips = {"11.55.69.0/24"}},
        {.action = Action::Block, .domains = {"full:permitted.example", "full:denied.example", "full:denied.lan.test",
            "full:mixed.example"}},
        {.action = Action::Direct, .ips = {"11.55.70.0/24"}},
        {.action = Action::Direct, .domains = {"full:tcp-exception.example", "full:early-direct.example"}},
        {.action = Action::Block, .ips = {"11.55.71.0/24"}, .network = Network::Tcp},
        {.action = Action::Direct, .domains = {"full:tcp-denied.example"}},
        {.action = Action::Proxy, .ips = {"11.55.72.0/24"}},
    };
    if (regression == 6U) {
        rules.routingFinal = Action::Direct;
        rules.routingRules = {
            {.action = Action::Block, .ips = {"11.55.69.0/24"}},
            {.action = Action::Proxy, .domains = {"full:proxy.example"}},
        };
    }
    const auto compiled = WindowsWireGuardRoutingRules::compile(rules, assets);
    expect(compiled.has_value(), "rules integration policy compilation");
    const auto program = std::make_shared<WindowsWireGuardRoutingRules>(*compiled);
    const auto config = configuration();
    const auto upstreams = config.interfaceConfiguration.dnsServers;
    for (const bool managedAwg : {false, true}) {
        std::vector<std::string> events;
        const auto api = std::make_shared<NetworkApi>(events);
        const auto journal = std::make_shared<FakeJournal>(&events);
        const auto store = std::make_shared<SplitTunnelPolicyStore>();
        store->set(rules);
        WindowsWireGuardNetworkPolicy policy(api, journal, store);
        api->bypassUnderlay = WindowsLanUnderlayRoute{.interfaceLuid = 900U, .nextHop = ipv4(192U, 0U, 2U, 1U)};
        if (managedAwg) {
            api->selectedPhysicalUnderlay = underlayRoute(config.peer.endpoint);
            expect(policy.registerAgentManagedEndpoint(7U, config.peer.endpoint), "AWG endpoint admission");
        }
        expect(policy.configureRoutingRules(rules, program) && policy.prepare(7U, config) &&
            policy.commit(7U, config) && policy.activeInverseTunnel().has_value(), "rules activation and DNS binding");
        const auto binding = policy.activeInverseTunnel();
        const auto profileDns = policy.activeProfileDnsTunnel(true);
        expect(profileDns && profileDns->routingRulesNeedDns && api->adapterDns.at(7U) == upstreams &&
            binding->dnsServers == upstreams &&
            journal->records.front().plan.dnsServers == upstreams,
            "rules activation lost authenticated adapter DNS before resolver admission");
        if (regression == 4U) {
            using Clock = std::chrono::steady_clock;
            const auto replace = [&](const SplitTunnelPolicy& next, const WindowsWireGuardRoutingRules& compiled) {
                return policy.replaceRoutingRules(next, std::make_shared<WindowsWireGuardRoutingRules>(compiled));
            };
            const auto makePolicy = [](const bool sparse) {
                SplitTunnelPolicy result{.routingRulesEnabled = true};
                for (std::size_t i = 0; i < MaximumRoutingMatchersTotal; ++i) {
                    if (i % MaximumRoutingRuleMatchers == 0U)
                        result.routingRules.push_back({.action = Action::Direct});
                    const auto address = i * (sparse ? 2U : 1U);
                    result.routingRules.back().ips.push_back("198.18." + std::to_string(address / 256U) +
                        "." + std::to_string(address % 256U));
                }
                return result;
            };
            const auto contiguous = makePolicy(false);
            const auto compact = WindowsWireGuardRoutingRules::compile(contiguous, {});
            expect(compact && compact->direct().size() == 1U &&
                compact->direct().front() == WireGuardIpPrefix{ipv4(198U, 18U, 0U, 0U), 18U} &&
                replace(contiguous, *compact) == LocalAgentError::None,
                "adjacent rules with identical decisions did not collapse to one route");
            const auto previousRoutes = api->physicalRoutes;
            const auto previousDirect = api->direct;

            const auto sparse = makePolicy(true);
            const auto compileStart = Clock::now();
            const auto uncompressed = WindowsWireGuardRoutingRules::compile(sparse, {});
            const auto compileTime = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - compileStart);
            expect(uncompressed && uncompressed->direct().size() == MaximumRoutingMatchersTotal &&
                uncompressed->addressAction(ipv4(198U, 18U, 0U, 1U)) == Action::Proxy,
                "sparse full-size rule list widened coverage or exceeded native limits");
            api->failNextRules = true;
            expect(replace(sparse, *uncompressed) == LocalAgentError::RoutingRulesApplyFailed &&
                api->physicalRoutes == previousRoutes && api->direct == previousDirect,
                "sparse full-size WFP failure did not restore the compact policy");

            api->bypassAdds = api->bypassReads = api->bypassDeletes = 0;
            events.clear();
            const auto applyStart = Clock::now();
            expect(replace(sparse, *uncompressed) == LocalAgentError::None && policy.observe(7U, config),
                "sparse full-size live apply did not verify");
            const auto applyTime = std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - applyStart);
            expect(api->bypassAdds == MaximumRoutingMatchersTotal && api->bypassDeletes == 1U &&
                api->physicalRoutes.size() == MaximumRoutingMatchersTotal &&
                std::ranges::count(events, "rule-filter-delta") == 1 &&
                std::ranges::find(events, "rule-filters") == events.end(),
                "sparse policy did not use one WFP delta and the expected route batches");
            const WindowsWfpGuardTunnel tunnel{.interfaceLuid = 7U, .endpoint = config.peer.endpoint,
                .agentManagedEndpoint = managedAwg, .routingRulesActive = true, .routingDirectUnderlayLuid = 900U,
                .routingDirect = api->direct};
            const auto wfp = makeWindowsWfpGuardDesiredState(std::span(&tunnel, 1U), {}, false);
            expect(wfp.has_value(), "full-size rule list cannot be projected as a native WFP policy");
            const auto directFilters = std::ranges::count_if(wfp->filters, [](const auto& filter) {
                return filter.role == WindowsWfpGuardFilterRole::RoutingDirectIpv4 ||
                    filter.role == WindowsWfpGuardFilterRole::RoutingDirectResponseIpv4 ||
                    filter.role == WindowsWfpGuardFilterRole::RoutingDirectDnsBlockIpv4;
            });
            expect(directFilters == static_cast<std::ptrdiff_t>(3U * MaximumRoutingMatchersTotal),
                "sparse WFP projection lost an outbound/response/DNS filter");
            std::cout << (managedAwg ? "AWG" : "WG") << " routing scale: compile=" << compileTime.count()
                << " ms, fake live apply=" << applyTime.count() << " ms, routes add/read/delete="
                << api->bypassAdds << '/' << api->bypassReads << '/' << api->bypassDeletes
                << ", WFP filter add/delete=" << directFilters << "/3\n";
            expect(compileTime + applyTime < std::chrono::seconds(10), "fake live apply exceeded existing IPC deadline");
            expect(replace(contiguous, *compact) == LocalAgentError::None && api->physicalRoutes == previousRoutes &&
                api->direct == previousDirect && policy.release(7U), "full-size live removal lost the original policy");
            continue;
        }
        const auto backend = std::make_shared<DnsBackend>();
        WindowsInverseDnsController dns(backend, {}, {}, [&](const auto name, const auto hosts, auto now, auto tunnelLuid,
                bool allowPartial) {
            return policy.publishRoutingAnswers(name, hosts, now, tunnelLuid, allowPartial);
        }, [&](auto name, const bool lan) {
            return policy.routingDnsNameBlocked(name, lan);
        });
        expect(dns.setRoutingRules(), "rules DNS setup");
        dns.setNetwork(WindowsInverseDnsNetwork{7U, binding->dnsServers, binding->interfaceLuid, binding->sourceAddresses});
        dns.setLanNamespace(WindowsInverseDnsLanNamespace{
            {900U, {ipv4(192U, 168U, 77U, 3U)}, 900U, {ipv4(192U, 168U, 77U, 140U)}}, {"lan.test"}});
        const auto clock = std::chrono::steady_clock::now();
        std::vector<std::uint8_t> reply;
        const auto resolveName = [&](std::string_view name, WindowsInverseDnsTime now = WindowsInverseDnsTime{},
                std::uint8_t type = 1U) {
            std::vector<std::uint8_t> query{0x12U, 0x34U, 1U, 0U, 0U, 1U, 0U, 0U, 0U, 0U, 0U, 0U,
            };
            while (!name.empty()) {
                const auto dot = name.find('.');
                const auto label = name.substr(0U, dot);
                query.push_back(static_cast<std::uint8_t>(label.size()));
                query.insert(query.end(), label.begin(), label.end());
                if (dot == std::string_view::npos) break;
                name.remove_prefix(dot + 1U);
            }
            query.insert(query.end(), {0U, 0U, type, 0U, 1U});
            reply = dns.answer(query, now == WindowsInverseDnsTime{} ? clock : now);
            expect(reply.size() >= 12U, "rules DNS reply");
            return reply[3] & 15U;
        };
        if (regression == 1U) {
            backend->firstOctets = {11U, 55U, 66U};
            const WireGuardIpPrefix first{ipv4(11U, 55U, 66U, 1U), 32U};
            const WireGuardIpPrefix second{ipv4(11U, 55U, 66U, 2U), 32U};
            expect(compiled->direct().size() > 5'000U, "geoip fixture has too few Direct prefixes");
            std::vector<std::int64_t> times;
            events.clear();
            for (unsigned i = 1U; i <= MaximumWindowsRoutingRuleHosts + 1U; ++i) {
                if (i == MaximumWindowsRoutingRuleHosts + 1U) {
                    backend->firstOctets[2] = 66U;
                    backend->lastOctet = 1U;
                    expect(resolveName("learn1.test") == 0U, "LRU touch failed");
                }
                backend->firstOctets[2] = static_cast<std::uint8_t>(66U + i / 254U);
                backend->lastOctet = static_cast<std::uint8_t>(1U + (i - 1U) % 254U);
                const auto started = std::chrono::steady_clock::now();
                if (resolveName("learn" + std::to_string(i) + ".test") != 0U) {
                    std::cerr << "Rules DNS refused answer " << i << '\n';
                    expect(false, "long-running routing DNS reached a hard refusal");
                }
                times.push_back(std::chrono::duration_cast<std::chrono::microseconds>(
                    std::chrono::steady_clock::now() - started).count());
            }
            expect(std::ranges::find(api->direct, first) != api->direct.end(),
                "LRU evicted the refreshed answer");
            expect(std::ranges::find(api->direct, second) == api->direct.end(),
                "LRU retained the oldest unused answer");
            dns.refresh(clock + std::chrono::seconds(61));
            expect(std::ranges::find(api->direct, first) == api->direct.end(), "expired DNS route survived its TTL");
            std::ranges::sort(times);
            std::cout << "rules DNS geoip Direct prefixes=" << compiled->direct().size()
                << " answers=" << times.size() << " p50_us=" << times[times.size() / 2U]
                << " p95_us=" << times[times.size() * 95U / 100U]
                << " full reconciles=" << std::ranges::count(events, "rule-filters") << '\n';
            expect(std::ranges::find(events, "rule-filters") == events.end(),
                "DNS answers called the full filter reconciler");
            return;
        }
        if (regression == 2U) {
            backend->firstOctets = {11U, 55U, 66U};
            const WireGuardIpPrefix shared{ipv4(11U, 55U, 66U, 8U), 32U};
            expect(resolveName("direct.test") == 0U && std::ranges::find(api->direct, shared) != api->direct.end(),
                "Direct DNS rule did not publish");
            expect(resolveName("unmatched.example") == 0U &&
                std::ranges::find(api->direct, shared) == api->direct.end() &&
                std::ranges::find(api->proxy, shared) != api->proxy.end(),
                "a proxied CDN neighbour inherited a learned Direct route");
            backend->lastOctet = 9U;
            const WireGuardIpPrefix reverse{ipv4(11U, 55U, 66U, 9U), 32U};
            expect(resolveName("another.example") == 0U && resolveName("reverse.test") == 0U &&
                std::ranges::find(api->direct, reverse) == api->direct.end() &&
                std::ranges::find(api->proxy, reverse) != api->proxy.end(),
                "a later Direct name moved an already-proxied CDN address to the underlay");
            return;
        }
        if (regression == 3U) {
            const auto before = backend->lastLuid;
            expect(resolveName("deny.test") == 3U && backend->lastLuid == before &&
                std::ranges::none_of(api->blocks, [&](const auto& block) {
                    return block.prefix == WireGuardIpPrefix{ipv4(8U, 8U, 8U, 8U), 32U};
                }), "domain Block did not stay in DNS");
            return;
        }
        if (regression == 5U) {
            const auto open = [&](const std::string_view name, const std::uint8_t subnet) {
                backend->firstOctets = {11U, 55U, subnet};
                backend->lastOctet = 9U;
                expect(resolveName(name) == 0U, "mixed name and IP rules did not return a guarded DNS answer");
                return ipv4(11U, 55U, subnet, 9U);
            };
            const auto usesPhysical = [&](const auto& address) {
                return std::ranges::any_of(api->physicalRoutes, [&](const auto& route) {
                    return windowsWireGuardRoutingPrefixContains(route.prefix, address);
                });
            };
            const auto proxy = [&](const auto& address) {
                return std::ranges::any_of(api->proxy, [&](const auto& prefix) {
                    return windowsWireGuardRoutingPrefixContains(prefix, address);
                });
            };
            const auto blocked = [&](const auto& address, const Network network = Network::Any) {
                return std::ranges::any_of(api->blocks, [&](const auto& block) {
                    return block.network == network && windowsWireGuardRoutingPrefixContains(block.prefix, address);
                });
            };
            const auto files = open("files.example", 66U);
            expect(proxy(files) && !usesPhysical(files) && !blocked(files) &&
                policy.routingRulesTunnelTarget("files.example", files), "earlier Proxy IP lost to a later Direct name");
            const auto cdn = open("cdn.example", 67U);
            expect(usesPhysical(cdn) && !proxy(cdn) && !blocked(cdn), "earlier Direct IP lost to a later Proxy name");
            backend->firstOctets = {11U, 55U, 68U};
            const auto deniedIp = ipv4(11U, 55U, 68U, 9U);
            expect(resolveName("blocked.example") == 3U && blocked(deniedIp) && !usesPhysical(deniedIp),
                "earlier Block IP lost to a later Direct name");
            backend->firstOctets = {11U, 55U, 69U};
            const auto stillBlocked = ipv4(11U, 55U, 69U, 9U);
            const auto permitsDirect = [&](const auto& address) {
                return std::ranges::any_of(api->direct, [&](const auto& prefix) {
                    return windowsWireGuardRoutingPrefixContains(prefix, address);
                });
            };
            expect(resolveName("exception.example") == 3U && blocked(stillBlocked) && !usesPhysical(stillBlocked) &&
                !permitsDirect(stillBlocked), "earlier Direct name opened an explicit numeric Block");
            const auto permittedIp = open("permitted.example", 67U);
            expect(usesPhysical(permittedIp) && !blocked(permittedIp), "earlier Direct IP lost to a later Block name");
            backend->firstOctets = {11U, 55U, 70U};
            expect(resolveName("denied.example") == 3U && backend->lastLuid == 7U &&
                dns.lastDiagnostic().reason == WindowsInverseDnsReason::PolicyDenied && !blocked(ipv4(11U, 55U, 70U, 9U)),
                "earlier Block name did not withhold the resolved address from the caller");
            expect(resolveName("denied.lan.test") == 3U && backend->lastLuid == 7U,
                "blocked LAN name was disclosed to the physical resolver");
            for (const auto* name : {"tcp-denied.example", "tcp-exception.example"}) {
                const auto tcpDenied = open(name, 71U);
                expect(!usesPhysical(tcpDenied) && !permitsDirect(tcpDenied) && blocked(tcpDenied, Network::Tcp) &&
                    !blocked(tcpDenied, Network::Udp) && !blocked(tcpDenied),
                    "numeric TCP Block was lost, widened, or opened a physical Direct route");
            }
            backend->firstOctets = {11U, 55U, 72U};
            api->failNextRules = true;
            expect(resolveName("early-direct.example") == 2U && !usesPhysical(ipv4(11U, 55U, 72U, 9U)) &&
                !permitsDirect(ipv4(11U, 55U, 72U, 9U)), "failed WFP publication left a new name-based bypass");
            const auto earlyDirect = open("early-direct.example", 72U);
            expect(usesPhysical(earlyDirect) && permitsDirect(earlyDirect) && !proxy(earlyDirect),
                "earlier Direct name lost to a later Proxy IP");
            backend->firstOctets = {11U, 55U, 70U};
            backend->secondAddress = std::array<std::uint8_t, 4U>{11U, 55U, 66U, 19U};
            expect(resolveName("mixed.example") == 0U && reply[7] == 1U &&
                std::ranges::equal(std::span(reply).last(4U), *backend->secondAddress),
                "a denied answer removed the usable address or escaped in the reply");
            expect(resolveName("mixed.example", clock, 255U) == 0U && reply[7] == 0U,
                "opaque mixed reply should fall back to ordinary guarded address lookups");
            expect(resolveName("mixed.example", clock, 65U) == 0U && reply[7] == 0U,
                "an HTTPS record exposed a denied address through an ipv4hint");
            backend->firstOctets = {11U, 55U, 69U};
            expect(resolveName("mixed.lan.test") == 0U && backend->lastLuid == 900U && reply[7] == 1U &&
                std::ranges::equal(std::span(reply).last(4U), *backend->secondAddress),
                "LAN address reply lost the allowed address or returned a blocked address");
            expect(resolveName("mixed.lan.test", clock, 65U) == 0U && reply[7] == 0U,
                "opaque LAN reply exposed a denied hint");
            backend->secondAddress = std::array<std::uint8_t, 4U>{11U, 55U, 69U, 19U};
            expect(resolveName("mixed.lan.test") == 3U && backend->lastLuid == 900U && reply[7] == 0U,
                "LAN address reply retained an answer when all addresses were blocked");
            expect(policy.release(7U), "ordered name and address projection was not retired");
            continue;
        }
        if (regression == 6U) {
            expect(!policy.routingDnsNameBlocked("example.com", true), "health probe canary was blocked by name");
            bool loopback = false;
            WindowsRoutingDnsWatchdog watchdog;
            const WindowsRoutingDnsWatchdog::Operations operations{
                [&] { loopback = false; return true; },
                [&] { policy.resumeRoutingAnswers(); return true; },
                [&] {
                    const auto query = windowsInverseDnsHealthQuery(7U);
                    for (const bool tcp : {false, true}) {
                        const auto response = dns.answer(query, clock, tcp);
                        if (!windowsInverseDnsHealthAnswer(query, response, dns.lastDiagnostic().reason)) return false;
                    }
                    return true;
                },
                [&] { loopback = true; return true; },
                [&] { expect(policy.suspendRoutingAnswers(), "could not retire DNS host routes"); }};
            const auto selectDeniedAddresses = [&] {
                backend->firstOctets = {11U, 55U, 69U};
                backend->secondAddress = std::array<std::uint8_t, 4U>{11U, 55U, 69U, 19U};
            };
            const WireGuardIpPrefix proxyHost{ipv4(11U, 55U, 73U, 8U), 32U};
            const auto learnProxy = [&] {
                backend->firstOctets = {11U, 55U, 73U};
                backend->secondAddress.reset();
                expect(resolveName("proxy.example") == 0U && std::ranges::find(api->proxy, proxyHost) != api->proxy.end(),
                    "could not learn the Via VPN host route");
            };
            selectDeniedAddresses();
            watchdog.poll(clock, operations);
            expect(watchdog.active() && loopback, "numeric canary Block prevented guarded DNS admission");
            learnProxy();
            selectDeniedAddresses();
            watchdog.poll(clock + std::chrono::seconds(3), operations);
            expect(watchdog.active() && loopback && std::ranges::find(api->proxy, proxyHost) != api->proxy.end(),
                "numeric canary Block withdrew guarded DNS or its learned Via VPN route");
            backend->returnNxDomain = true;
            watchdog.poll(clock + std::chrono::seconds(6), operations);
            expect(!watchdog.active() && !loopback && std::ranges::find(api->proxy, proxyHost) == api->proxy.end(),
                "an upstream NXDOMAIN was mistaken for a locally synthesized denial");
            backend->returnNxDomain = false;
            watchdog.poll(clock + std::chrono::seconds(9), operations);
            expect(watchdog.active() && loopback, "guarded DNS did not re-arm");
            learnProxy();
            backend->unavailable = true;
            watchdog.poll(clock + std::chrono::seconds(12), operations);
            expect(!watchdog.active() && !loopback && std::ranges::find(api->proxy, proxyHost) == api->proxy.end(),
                "an unavailable upstream did not trigger guarded DNS fallback");
            expect(policy.release(7U), "canary guard policy was not retired");
            continue;
        }
        const auto resolve = [&](const std::string_view label) {
            return resolveName(std::string(label) + ".test");
        };
        const WireGuardIpPrefix proxyHost{ipv4(8U, 8U, 8U, 8U), 32U};
        backend->firstOctets = {192U, 168U, 10U};
        expect(resolve("lan") == 0U && backend->lastLuid == 900U && api->physicalRoutes.size() == 1U &&
            policy.activeProfileDnsTunnel(false)->lanAccess, "LAN DNS used the routing rules tunnel projection");
        backend->firstOctets = {8U, 8U, 8U};
        events.clear();
        expect(resolve("proxy") == 0U && std::ranges::find(api->proxy, proxyHost) != api->proxy.end() &&
            std::ranges::find(journal->records.front().routesAdded, proxyHost) != journal->records.front().routesAdded.end() &&
            std::ranges::find(events, "route4+") < std::ranges::find(events, "rule-filter-delta") &&
            events.back() == "observe",
            "Proxy DNS host must beat the broader underlay prefix before its answer");
        const auto learnedPlan = policy.currentPayloadPlan(7U);
        expect(learnedPlan && learnedPlan->dnsServers == upstreams &&
            learnedPlan->routingBaseRouteCount == config.peer.allowedNetworks.size() &&
            std::ranges::equal(learnedPlan->baseRoutes(), config.peer.allowedNetworks) && policy.observe(7U, config),
            "learned host route changed the authenticated peer route plan");
        backend->lastOctet = 9U;
        const WireGuardIpPrefix sharedHost{ipv4(8U, 8U, 8U, 9U), 32U};
        const auto hasBlock = [&](const auto network) {
            return std::ranges::find(api->blocks, WindowsRoutingRuleBlock{sharedHost, network}) != api->blocks.end();
        };
        expect(resolve("other") == 0U && std::ranges::find(api->direct, sharedHost) != api->direct.end(),
            "Direct neighbour was not learned");
        expect(resolve("tcp") == 3U && resolve("udp") == 3U && resolve("deny") == 3U &&
            !hasBlock(Network::Tcp) && !hasBlock(Network::Udp) && !hasBlock(Network::Any) &&
            std::ranges::find(api->direct, sharedHost) != api->direct.end(), "DNS Block affected a shared IP");
        const auto apply = [&](const SplitTunnelPolicy& next) {
            std::shared_ptr<const WindowsWireGuardRoutingRules> projection;
            if (next.routingRulesEnabled) {
                const auto parsed = WindowsWireGuardRoutingRules::compile(next, {});
                expect(parsed.has_value(), "live rules did not compile");
                projection = std::make_shared<WindowsWireGuardRoutingRules>(*parsed);
            }
            const auto result = policy.replaceRoutingRules(next, std::move(projection));
            if (result == LocalAgentError::None) store->set(next);
            return result;
        };
        auto reordered = rules;
        std::swap(reordered.routingRules[1], reordered.routingRules[reordered.routingRules.size() - 2U]);
        expect(apply(reordered) == LocalAgentError::None &&
            std::ranges::find(api->proxy, proxyHost) == api->proxy.end() && policy.observe(7U, config),
            "reorder failed to reclassify an already learned answer");
        const auto oldBypass = api->physicalRoutes;
        const auto oldBlocks = api->blocks;
        api->failNextRules = true;
        auto extra = reordered;
        extra.routingRules.push_back({.action = Action::Direct, .ips = {"1.1.1.2"}});
        expect(apply(extra) == LocalAgentError::RoutingRulesApplyFailed && api->physicalRoutes == oldBypass &&
            api->blocks == oldBlocks && policy.observe(7U, config), "failed live apply changed the committed policy");
        api->failNextDefaultPreference = true;
        expect(apply(extra) == LocalAgentError::RoutingRulesApplyFailed && api->physicalRoutes == oldBypass &&
            api->blocks == oldBlocks && policy.observe(7U, config), "losing default did not roll back the staged policy");
        expect(apply(extra) == LocalAgentError::None && api->physicalRoutes.size() == oldBypass.size() + 1U &&
            apply(reordered) == LocalAgentError::None && api->physicalRoutes == oldBypass, "add/delete did not replace routes live");
        events.clear();
        for (unsigned cycle = 0; cycle < 5U; ++cycle) {
            expect(apply({}) == LocalAgentError::None && !api->rulesActive && api->physicalRoutes.empty() &&
                api->adapterDns.at(7U) == upstreams &&
                !policy.activeInverseTunnel() && !policy.activeProfileDnsTunnel(true)->routingRulesNeedDns &&
                policy.observe(7U, config), "turning rules off did not restore the original tunnel");
            expect(apply(rules) == LocalAgentError::None && api->rulesActive && !hasBlock(Network::Any) &&
                api->adapterDns.at(7U) == upstreams && policy.activeProfileDnsTunnel(true)->routingRulesNeedDns &&
                std::ranges::find(api->proxy, proxyHost) != api->proxy.end(),
                "turning rules back on lost known host decisions or profile DNS");
        }
        expect(std::ranges::find(events, "dns+") == events.end() &&
            std::ranges::find(events, "dns-") == events.end(), "a rules toggle rewrote adapter DNS");
        auto defaultDirect = rules;
        defaultDirect.routingFinal = Action::Direct;
        expect(apply(defaultDirect) == LocalAgentError::None &&
            std::ranges::any_of(api->direct, [](const auto& prefix) {
                return windowsWireGuardRoutingPrefixContains(prefix, ipv4(1U, 1U, 1U, 2U));
            }) && std::ranges::none_of(api->direct, [&](const auto& prefix) {
                return windowsWireGuardRoutingPrefixContains(prefix, upstreams.front());
            }) && std::ranges::find(journal->records.front().routesAdded, WireGuardIpPrefix{upstreams.front(), 32U}) !=
                journal->records.front().routesAdded.end() &&
            !policy.routingRulesTunnelTarget("unmatched.example", ipv4(1U, 1U, 1U, 2U)) &&
            policy.routingRulesTunnelTarget("proxy.test", proxyHost.address) &&
            !policy.routingRulesTunnelTarget("tcp.test", sharedHost.address) &&
            std::ranges::find(api->proxy, proxyHost) != api->proxy.end() && policy.observe(7U, config) &&
            apply(rules) == LocalAgentError::None, "live final Direct overwrote a known explicit Proxy or stopped the tunnel");
        std::latch observationEntered{1}, finishObservation{1};
        api->beforeObserve = [&] { observationEntered.count_down(); finishObservation.wait(); };
        bool observed = false;
        std::thread observing([&] { observed = policy.observe(7U, config); });
        observationEntered.wait();
        bool busy = false;
        const auto busyBinding = policy.activeProfileDnsTunnel(true, &busy);
        const bool deferred = !policy.suspendRoutingAnswers();
        finishObservation.count_down();
        observing.join();
        api->beforeObserve = {};
        expect(observed && deferred && busy && !busyBinding && resolve("other") == 2U,
            "busy native transaction stalled the watchdog or left publication open");
        expect(policy.suspendRoutingAnswers() && policy.suspendRoutingAnswers() && !hasBlock(Network::Any) &&
            std::ranges::find(api->proxy, proxyHost) == api->proxy.end() &&
            std::ranges::find(api->direct, WireGuardIpPrefix{ipv4(8U, 8U, 8U, 0U), 24U}) != api->direct.end() &&
            api->adapterDns.at(7U) == upstreams,
            "pausing name rules did not retire learned projections while preserving static rules and profile DNS");
        policy.resumeRoutingAnswers();
        expect(resolve("other") == 0U && !hasBlock(Network::Any), "rearmed resolver could not relearn a rule");
        auto reserve = configuration();
        reserve.peer.endpoint.address = ipv4(203U, 0U, 113U, 47U);
        api->selectedPhysicalUnderlay = underlayRoute(reserve.peer.endpoint);
        if (!managedAwg) expect(policy.registerAgentManagedEndpoint(8U, reserve.peer.endpoint), "reserve AWG admission");
        events.clear();
        expect(policy.prepareOwnedStandby(8U, reserve, {}) && policy.observeStandby(8U, reserve) &&
            policy.currentPayloadPlan(8U)->role == WindowsWireGuardNetworkPlanRole::ProbeStandby &&
            !api->probeRoutesCreated.empty() &&
            !api->adapterDns.contains(8U) &&
            api->ruleLuid == 7U && std::ranges::find(events, "rule-filters") == events.end() &&
            policy.activeInverseTunnel()->interfaceLuid == 7U, "native standby changed live rules or DNS ownership");
        // Stop closes routing publication while the active leg still owns
        // learned rules and the reserve is Ready. DNS retirement may defer,
        // but must never stage or roll back a live WFP projection.
        TemporaryNetworkDirectory diagnosticDirectory;
        using namespace devour::diagnostics;
        const auto diagnosticPath = diagnosticDirectory.path() / "diagnostics";
        expect(start({diagnosticPath, Role::Agent}), "routing diagnostics capture could not start");
        api->ownerStopFence = true;
        backend->lastOctet = 20U;
        const auto answer = resolve("other");
        const auto activePlan = policy.currentPayloadPlan(7U);
        const auto nativeAttempts = api->refusedStopPublications;
        auto fencedRules = rules;
        fencedRules.routingRules.push_back({.action = Action::Block, .ips = {"192.168.77.65"}});
        const auto liveEdit = apply(fencedRules);
        const bool paused = policy.suspendRoutingAnswers();
        stop();
        std::ifstream diagnosticFile(diagnosticPath / "diagnostic-current.jsonl");
        expect(diagnosticFile.is_open(), "routing diagnostics capture could not be read");
        bool replacementOrRollbackRecorded = false;
        for (std::string line; std::getline(diagnosticFile, line);) {
            const auto event = nlohmann::json::parse(line);
            const auto step = event.value("native_substep", 0U);
            replacementOrRollbackRecorded |= event.value("operation", 0U) == 760U &&
                (step == 504U || step == 512U);
        }
        expect(answer == 2U && nativeAttempts == 0U && activePlan &&
            !replacementOrRollbackRecorded, "DNS answer after Stop crossed the WFP fence or left cleanup debt");
        expect(liveEdit != LocalAgentError::None && !paused &&
            api->refusedStopPublications == 0U &&
            policy.currentPayloadPlan(8U) &&
            policy.currentPayloadPlan(8U)->role == WindowsWireGuardNetworkPlanRole::ProbeStandby,
            "owner Stop allowed a live edit or DNS retirement to publish rules");
        api->ownerStopFence = false;
        policy.resumeRoutingAnswers();
        expect(apply({}) == LocalAgentError::None && api->adapterDns.at(7U) == upstreams &&
            policy.observeStandby(8U, reserve) && !api->adapterDns.contains(8U) &&
            apply(rules) == LocalAgentError::None && api->adapterDns.at(7U) == upstreams &&
            policy.observeStandby(8U, reserve) && !api->adapterDns.contains(8U),
            "live rules toggle rewrote or displaced the ready native reserve");
        backend->firstOctets = {160U, 79U, 104U};
        backend->lastOctet = 10U;
        expect(resolveName("api.anthropic.com") == 0U, "Via VPN Anthropic answer failed");
        backend->firstOctets = {104U, 18U, 32U};
        backend->lastOctet = 47U;
        expect(resolveName("chatgpt.com") == 0U, "Via VPN ChatGPT answer failed");
        backend->firstOctets = {37U, 9U, 64U};
        backend->lastOctet = 225U;
        const WireGuardIpPrefix musicHost{ipv4(37U, 9U, 64U, 225U), 32U};
        const auto routedByPolicy = [&](const std::uint64_t luid) {
            const auto current = policy.currentPayloadPlan(luid);
            return current && std::ranges::find(current->routes, WireGuardIpPrefix{ipv4(0U, 0U, 0U, 0U), 0U}) != current->routes.end() &&
                std::ranges::find(current->routes, WireGuardIpPrefix{ipv4(160U, 79U, 104U, 10U), 32U}) != current->routes.end() &&
                std::ranges::find(current->routes, WireGuardIpPrefix{ipv4(104U, 18U, 32U, 47U), 32U}) != current->routes.end() &&
                std::ranges::any_of(api->physicalRoutes, [&](const auto& row) {
                    return row.interfaceLuid == 900U && row.prefix == musicHost;
                });
        };
        expect(resolveName("desktop.app.music.yandex.net") == 0U && routedByPolicy(7U) &&
            policy.observe(7U, config) && policy.observeStandby(8U, reserve),
            "NoBlocking default, Via VPN or Direct routing failed on the active/reserve pair");
        backend->firstOctets = {8U, 8U, 8U};
        backend->lastOctet = 9U;
        auto reservePolicy = rules;
        const WireGuardIpPrefix lanHost{ipv4(192U, 168U, 77U, 66U), 32U};
        reservePolicy.routingRules.push_back({.action = Action::Block, .ips = {"192.168.77.66"}});
        expect(apply(reservePolicy) == LocalAgentError::None && policy.observeStandby(8U, reserve),
            "live edit interrupted the prepared reserve");
        expect(policy.suspendActive(7U) && !policy.activeInverseTunnel() && resolve("other") == 2U,
            "DNS accepted a routed answer between payload owners");
        events.clear();
        api->ownerStopFence = true;
        expect(!policy.promoteStandby(8U, reserve) && events.empty() && policy.observeStandby(8U, reserve),
            "owner Stop allowed a prepared promotion to mutate the route or WFP policy");
        api->ownerStopFence = false;
        events.clear();
        expect(policy.promoteStandby(8U, reserve) && api->ruleLuid == 8U && !hasBlock(Network::Any) &&
            api->adapterDns.at(8U) == upstreams && !api->adapterDns.contains(7U) &&
            std::ranges::find(api->blocks, WindowsRoutingRuleBlock{lanHost, Network::Any}) != api->blocks.end() &&
            policy.activeInverseTunnel()->interfaceLuid == 8U && routedByPolicy(8U) && policy.observe(8U, reserve),
            "policy did not follow the promoted owner");
        expect(std::ranges::find(events, "route4+") < std::ranges::find(events, "guard+") &&
            std::ranges::find(events, "guard+") != events.end(), "promotion granted payload before staging its routes");
        expect(resolve("other") == 2U, "a stale DNS binding published to the promoted owner");
        dns.setNetwork(WindowsInverseDnsNetwork{8U, reserve.interfaceConfiguration.dnsServers, 8U,
            {reserve.interfaceConfiguration.addresses.front().address}});
        backend->lastOctet = 9U;
        expect(resolve("other") == 0U && api->ruleLuid == 8U, "promoted DNS publication did not bind to the new owner");
        expect(apply({}) == LocalAgentError::None && api->physicalRoutes.empty() &&
            !api->rulesActive && policy.observe(8U, reserve) &&
            policy.currentPayloadPlan(8U)->routes == reserve.peer.allowedNetworks,
            "disable after promotion did not restore the new active full tunnel");
        expect(apply(reservePolicy) == LocalAgentError::None && routedByPolicy(8U) && policy.release(7U),
            "re-enabling rules after promotion lost the retained route decisions");
        backend->lastOctet = 10U;
        const WireGuardIpPrefix refusedHost{ipv4(8U, 8U, 8U, 10U), 32U};
        api->failNextRules = true;
        expect(resolve("other") == 2U && std::ranges::find(api->direct, refusedHost) == api->direct.end() &&
            std::ranges::none_of(api->physicalRoutes, [&](const auto& route) { return route.prefix == refusedHost; }),
            "DNS acknowledged a failed incremental transaction or retained its route");
        api->ownerStopFence = true;
        expect(resolve("other") == 2U &&
            std::ranges::find(api->blocks, WindowsRoutingRuleBlock{lanHost, Network::Any}) != api->blocks.end(),
            "DNS acknowledged a fenced publication or retired the explicit IP block");
        const auto refusedBeforeRollback = api->refusedStopPublications;
        expect(!policy.rollback(8U) && api->stoppedRoutingOwners.empty() &&
            api->refusedStopPublications == refusedBeforeRollback,
            "terminal route cleanup bypassed opening proof or tried to publish a new filter");
        api->nativeOpeningConfirmed = true;
        expect(policy.rollback(8U) && policy.release(8U) && api->physicalRoutes.empty() &&
            !api->stoppedRoutingOwners.empty() &&
            std::ranges::all_of(api->stoppedRoutingOwners, [](auto luid) { return luid == 8U; }) &&
            policy.suspendRoutingAnswers() && resolve("other") == 2U,
            "terminal cleanup republished WFP, left owned routes or acknowledged stale DNS");
        expect(std::ranges::find(api->direct, refusedHost) == api->direct.end(),
            "cleanup retained a host whose projection was refused");
    }
}

void excludedDomainInitialBypassFailureCannotCommitOnlineOrAdoptForeignRows()
{
    using namespace devour::agent;
    for (const bool collide : {false, true}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeNetworkApi>(events);
        auto journal = std::make_shared<FakeJournal>();
        auto store = std::make_shared<SplitTunnelPolicyStore>();
        store->set({.mode = SplitTunnelMode::Exclude, .domains = {"api.ipify.org"}});
        if (collide) {
            api->bypassUnderlay = WindowsLanUnderlayRoute{.interfaceLuid = 900U, .nextHop = ipv4(192U, 0U, 2U, 1U)};
            api->bypassCreateResults = {WindowsLanUnderlayCreateResult::AlreadyExists};
        }
        WindowsWireGuardNetworkPolicy policy(api, journal, store);
        const auto config = configuration();
        const WireGuardIpPrefix priorAnswer{ipv4(8U, 8U, 8U, 8U), 32U};
        expect(policy.setInverseResolvedPrefixes({priorAnswer}) && policy.prepare(7U, config) && !policy.commit(7U, config),
            "needed initial domain bypass failure was ignored as optional");
        expect(api->bypassPermitted.empty() && api->bypassRemoved.empty() && !policy.observe(7U, config),
            "failed initial domain bypass permitted/adopted a foreign row or proved Online");
    }
}

void managedAwgPolicyKeepsLowerNativeFailureAcrossFallbackAndCleanup()
{
    using namespace devour::agent;
    std::vector<std::string> events;
    auto api = std::make_shared<FakeNetworkApi>(events);
    auto journal = std::make_shared<FakeJournal>();
    WindowsWireGuardNetworkPolicy policy(api, journal);
    const auto config = configuration();
    WindowsManagedAwgDiagnosticScope scope;
    (void)windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(3232U), ERROR_ACCESS_DENIED);
    api->failOnce = "address4+";
    expect(!policy.prepare(7U, config), "failure fallback was not reached");
    journal->failSave = true;
    (void)policy.release(7U);
    const auto detail = windowsManagedAwgDiagnosticDetail();
    expect(static_cast<std::uint32_t>(detail.step) == 3232U && detail.status == ERROR_ACCESS_DENIED,
        "policy wrapper or failed cleanup overwrote the lower native return code");
}

int main(int argc, char** argv)
{
    const std::vector<std::pair<
        std::string,
        std::function<void()>>> tests{
        {"managed AWG policy substeps are distinct and keep zero for policy failures", managedAwgPolicyFailuresHaveStableDistinctSubsteps},
        {"managed AWG lower native diagnostics survive fallback and cleanup", managedAwgPolicyKeepsLowerNativeFailureAcrossFallbackAndCleanup},
        {"public plan", planCopiesOnlyNetworkMaterial},
        {"inverse route DNS guard ordering and disconnect retention", inverseRoutesGuardBeforeAnswersAndSurviveDisconnect},
        {"inverse selection refuses a direct LAN endpoint inside it", inverseSelectionRefusesDirectLanEndpointInsideIt},
        {"inverse failed route refresh refuses repeated DNS answer", inverseFailedRouteRefreshNeverAcknowledgesLaterDnsAnswers},
        {"inverse failed readback refuses repeated DNS answer", inverseFailedReadbackNeverAcknowledgesARepeatAnswer},
        {"inverse durable plan and dynamic route journal", inverseFileJournalPreservesTypedPlanAndLiveRouteRefresh},
        {"inverse selective standby routes and promotion", inverseProbeStandbyUsesOnlySelectiveRoutesThroughPromotion},
        {"application inverse capture versus engine selectors", inverseApplicationsCaptureBothFamiliesButPublishOnlySelectors},
        {"application-only inverse publisher and excluded defaults", applicationOnlyInverseNeedsPublisherAndHasNoDestinationDefaultGuard},
        {"inverse failed engine publication refuses DNS answers", inversePublisherFailureCannotAcknowledgeAnUnselectedDnsAnswer},
        {"application inverse probe capture and projection", inverseApplicationProbeKeepsCaptureSeparateFromEngineProjection},
        {"application inverse probe rejects unproved active before mutation", inverseApplicationProbeRefusesMissingStaleOrNonpreferredActiveBeforeMutation},
        {"application inverse guard failure keeps capture", inverseApplicationGuardFailureKeepsCompleteCaptureAndWithholdsAnswer},
        {"application inverse exact private selections and durable receipts", inverseApplicationsKeepExactPrivateSelectionsAndDurableRouteReceipts},
        {"application inverse exact route failures refuse DNS answers", inverseApplicationExactRouteFailuresWithholdRepeatedDnsAnswers},
        {"signed LAN promotion resume and normal reset", signedLanPolicySurvivesPromotionResumeAndClearsOnNormalProfile},
        {"probe standby payload and owned promotion", probeStandbyKeepsDefaultTrafficAndDnsOnActiveUntilOwnedPromotion},
        {"probe standby defers readiness and keeps safety proofs", probeStandbyDefersReadinessButKeepsPreparationSafetyProofs},
        {"owned standby falls back after isolated probe cleanup", ownedStandbyFallsBackOnlyAfterProbeCleanup},
        {"probe standby safe admission and crash cleanup", probeStandbyRejectsUnsafeDefaultsAndRecoversJournaledPayload},
        {"probe standby durable version-six role", probeStandbyFileJournalRetainsVersionSixReceipts},
        {"probe standby admits IPv4 independently and restores full dual-stack payload", diagnosticStandbyAdmitsIpv4WithNoLosingIpv6Route},
        {"failed probe promotion exact cleanup and active restore", failedDiagnosticPromotionRetainsExactDebtAndRestoresOwnedActive},
        {"owned route finalizer tuples survive durable record replacement", ownedRouteFinalizersKeepExactTuplesAcrossRecordReplacement},
        {"bypass ownership collision", bypassCollisionNeverAdoptsForeignRowsOrSweepsByMetric},
        {"excluded domain actual DNS answers await routes and WFP permits", excludedDomainActualDnsAnswersPublishRoutesAndPermitsBeforeReply},
        {"excluded domain initial bypass failure prevents Online", excludedDomainInitialBypassFailureCannotCommitOnlineOrAdoptForeignRows},
        {"WG and managed AWG DNS routing rules publication", [] { routingRulesDnsPublishesBeforeAnswerOnNativeWireGuardAndAwg(); }},
        {"Rules DNS long-running geoip Direct set", [] {
            routingRulesDnsPublishesBeforeAnswerOnNativeWireGuardAndAwg(1U, DEVOUR_TEST_GEODATA_DIR);
        }},
        {"Rules DNS CDN collision", [] { routingRulesDnsPublishesBeforeAnswerOnNativeWireGuardAndAwg(2U); }},
        {"Rules DNS name-only Block", [] { routingRulesDnsPublishesBeforeAnswerOnNativeWireGuardAndAwg(3U); }},
        {"Rules DNS address and name order", [] { routingRulesDnsPublishesBeforeAnswerOnNativeWireGuardAndAwg(5U); }},
        {"Rules DNS watchdog keeps policy-denied canaries guarded", [] {
            routingRulesDnsPublishesBeforeAnswerOnNativeWireGuardAndAwg(6U);
        }},
        {"WG and managed AWG full-size routing compile, live apply and rollback",
            [] { routingRulesDnsPublishesBeforeAnswerOnNativeWireGuardAndAwg(4U); }},
        {"LAN routes and DNS isolation", lanRoutesAndTransportPreserveMainDns},
        {"LAN conflict gate", lanConflictAndInvalidRoutesFailBeforeMutation},
        {"bootstrap durable intent", bootstrapIntentPrecedesWritesAndCleanupUsesExactUnderlay},
        {"bootstrap readback failure", bootstrapReadbackFailureRetainsOwnedRouteForCleanup},
        {"bootstrap missing-interface recovery", recoveredBootstrapRemovesPhysicalRouteDespiteMissingSyntheticInterface},
        {"bootstrap foreign route collision", bootstrapCollisionNeverAdoptsOrDeletesForeignRoute},
        {"bootstrap initial storage failure", bootstrapInitialStorageFailurePreventsNativeWrites},
        {"net30 gateway durable cleanup", net30GatewayAndPrimaryModeStayDurableThroughExactCleanup},
        {"net30 gateway validation", invalidNet30GatewayFailsBeforePolicyMutation},
        {"primary bootstrap durable block", primaryBootstrapPersistsBlockIntentBeforeGuardAndReadback},
        {"primary bootstrap recovery", primaryBootstrapGuardAndReadbackFailuresRetainRecoverableBlock},
        {"primary bootstrap storage failures", primaryBootstrapStorageFailuresDoNotOutrunDurableIntent},
        {"ordered transaction", successfulTransactionIsOrderedAndIdempotent},
        {"userspace address adoption", userspaceAddressesRequireExplicitAdoption},
        {"prepare cleanup", prepareFailuresRemainGuardedUntilRelease},
        {"snapshot failure", snapshotFailurePerformsNoMutation},
        {"commit cleanup", routeAndDnsFailuresRollBackBeforeGuardRelease},
        {"observation failure", observationFailureDoesNotChangeTrackedState},
        {"cleanup retry", cleanupFailureRetainsGuardForRetry},
        {"state mismatch", mismatchedStateIsRejectedWithoutMutation},
        {"standby wide prefixes stay inert",
         standbyWithWideInnerPrefixesDoesNotTouchRoutePlane},
        {"userspace lifetime lease adopting promotion", userspaceLeaseOwnsEndpointAcrossAdoptingPromotionAndSuspendResume},
        {"Xray native UDP never creates generic endpoint hole", xrayNativeUdpLeaseNeverInstallsGenericEndpointExemption},
        {"userspace retirement before native TUN removal", userspaceRetirementClearsInterfaceDebtButRetainsBothGuardsAndLease},
        {"userspace foreign route and address refusal", userspaceLeaseCollisionAndFailedAdoptionNeverOwnForeignRows},
        {"userspace old permanent endpoint read-only borrow", userspacePermanentEndpointBorrowNeverGainsOwnership},
        {"userspace shared endpoint durable reference transfer", userspaceSharedEndpointTransfersOnlyPositiveCreatedReceipt},
        {"userspace shared native row survives source address change", userspaceSharedNativeHostRowSurvivesSourceAddressChange},
        {"userspace retirement positive isolation proof", isolatedUserspaceRetirementCannotHideLivePayloadOrUnknownJournal},
        {"userspace exact recovered lease refs", userspaceRecoveredReferencesAreExactAndPayloadPrecedesLeaseCleanup},
        {"userspace bounded route preservation", userspacePayloadRouteBoundPreservesSignedRoutes},
        {"suspend/resume interface route-plane artifacts",
         suspendAndResumeMoveInterfaceConfigurationAroundPayloadState},
        {"file journal userspace shared endpoint receipt restart", fileJournalUserspaceSharedEndpointReceiptsSurviveRestart},
        {"file journal A-to-B-to-C promotion chain",
         fileJournalSuccessivePromotionsPreserveHostRouteGeneration},
        {"file journal partial suspend proven resume",
         fileJournalPartialSuspendRequiresProvenResume},
        {"file journal suspend checkpoint failure recovery",
         fileJournalSuspendCheckpointFailureRetainsRecoverableIdentity},
        {"file journal resume readback failure recovery",
         fileJournalResumeReadbackFailureStaysProtectedAndRetryable},
        {"file journal delete pending protected retry",
         fileJournalDeletePendingKeepsGlobalGuardUntilFreshRead},
        {"file journal transient unknown name strict clear proof",
         fileJournalTransientUnknownNameRequiresStrictClearProof},
        {"file journal persistent unknown name keeps cleanup debt",
         fileJournalPersistentUnknownNameRetainsDebt},
        {"file journal corrupt survivor keeps evidence and protection",
         fileJournalCorruptSurvivorRetainsEvidenceAndProtection},
        {"file journal reappearing generation conflict",
         fileJournalNewGenerationIsNeverAutomaticallyDeleted},
        {"file journal missing-interface replacement blocks repeated cleanup",
         fileJournalMissingInterfaceReplacementBlocksRepeatedCleanup},
        {"save conflict stops cleanup and latches replacement debt",
         saveConflictStopsCleanupAndLatchesReplacementDebt},
        {"global release transient name independent strict proof",
         globalReleaseTransientNameRequiresIndependentFreshProof},
        {"global release persistent name preserves guard and file",
         globalReleasePersistentNameRetainsGuardAndFile},
        {"global release reappearing valid record refuses cached empty",
         globalReleaseReappearingValidRecordRefusesCachedEmpty},
        {"global release corrupt record immediate protected refusal",
         globalReleaseCorruptRecordRefusesImmediatelyAndPreservesEvidence},
        {"file journal resume foreign physical route",
         fileJournalResumeNeverAdoptsForeignPhysicalRoute},
        {"standby IPv6 physical host route", ipv6StandbyEndpointUsesPhysicalHostRoute},
        {"promoted active physical observation",
         promotedActiveObservationRequiresPhysicalHostRoute},
        {"promoted active missing-interface physical cleanup",
         recoveredPromotedActiveMissingInterfaceRemovesPhysicalRouteBeforeJournalClear},
        {"standby endpoint-only lifecycle", standbyEndpointOnlyLifecycleKeepsPayloadClosedUntilPromotion},
        {"second leg", secondLegIsPreparedAlongsideTheFirst},
        {"leg cap", legCountIsCapped},
        {"durable intent", mutationIntentIsDurableBeforeEveryForwardWrite},
        {"restart cleanup", recoveredGenerationBlocksActivationUntilCleanup},
        {"managed AWG Created and collision receipts", managedAwgRouteReceiptsNeverAdoptForeignRows},
        {"managed AWG pending create adapter proof", managedAwgPendingCreateRequiresAdapterAbsence},
        {"managed AWG legacy ownership migration", managedAwgLegacyRecoveryDoesNotInventCreatedReceipts},
        {"0.3.89 exact AWG or vanished adapter retirement", legacyAwgExactAdapterProofRetiresRoutesWithoutNewPhaseReceipt},
        {"legacy LUID reuse preserves TAP MainPC and LAN", legacyRecycledLuidNeverDeletesTapMainPcOrLanRoutes},
        {"startup retires legacy AWG without managed phase journal", serviceStartupRetiresLegacyAwgWithoutManagedPhaseJournal},
        {"unknown legacy interface identity preserves debt", legacyUnknownInterfaceIdentityRetainsDebtWithoutForeignMutation},
        {"route lifetime promotion blocks Online and standby", routeLifetimePromotionFailureCannotCommitOnlinePayloadOrStandby},
        {"managed AWG proven legacy and isolated unowned routes", managedAwgLegacyPositiveProofAndAmbiguousPhysicalIsolationAreDistinct},
        {"managed AWG recycled interface GUID fences", managedAwgRecycledLuidsPreserveForeignInterfacesAndRows},
        {"managed AWG physical Created and pending expiry", managedAwgPhysicalRouteRequiresReceiptAndPendingExpiryProof},
        {"legacy unpromoted standby never owns physical row", legacyStandbyCannotDeleteAnUnownedPhysicalRoute},
        {"managed AWG borrows proven permanent host route without ownership", managedAwgCanUseAnExistingPermanentHostRouteWithoutOwningIt},
        {"vanished interface", vanishedInterfaceSkipsOnlyInterfaceScopedUndo},
        {"uncertain interface", uncertainInterfacePresenceStillPerformsEveryUndo},
        {"missing interface cleanup", recoveredMissingInterfaceClearsOnlyGuardAndJournal},
        {"load failure", loadFailureBlocksAllNetworkOperations},
        {"initial checkpoint", initialCheckpointFailurePreventsFirstMutation},
        {"cleanup checkpoint", cleanupCheckpointFailureRetainsGuardForRetry},
        {"clear retry", clearFailureMakesGuardRemovalRetriable},
        {"explicit global release", explicitGuardReleaseRequiresFreshEmptyDurableState},
    };

    std::cout << std::unitbuf;
    std::size_t passed = 0U, selected = 0U;
    for (const auto& [name, test] : tests) {
        if (argc > 1 && name.find(argv[1]) == std::string::npos) continue;
        ++selected;
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << selected
              << " tests passed\n";
    return selected && passed == selected ? 0 : 1;
}
