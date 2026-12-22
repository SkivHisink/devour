#include "agent/windows/WindowsWireGuardNetworkPolicy.h"
#include "agent/windows/WindowsInverseDns.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"
#include "agent/windows/WindowsPeriodicObservation.h"
#include "agent/windows/WindowsSplitPolicyDiagnostics.h"
#include "agent/windows/WindowsWireGuardNetworkJournal.h"
#include "agent/windows/WindowsWireGuardRoutingRules.h"
#include "agent/windows/WindowsAmneziaWireGuardRuntime.h"
#include "agent/OpenVpnLanProfile.h"
#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticSpan.h"

#ifdef _WIN32


#include <algorithm>
#include <limits>
#include <map>
#include <stdexcept>
#include <utility>

namespace devour::agent {
namespace {

[[nodiscard]] bool managedAwgPolicyFailure(const std::uint32_t step) noexcept
{
    return windowsManagedAwgDiagnosticFailure(
        static_cast<WindowsManagedAwgDiagnosticStep>(step));
}

class ScopedPlanObservation final {
public:
    ScopedPlanObservation(IWindowsWireGuardNetworkApi& api, const std::uint64_t luid) noexcept
        : api_(api), luid_(luid) { api_.beginPlanObservation(luid_); }
    ~ScopedPlanObservation() { api_.endPlanObservation(luid_); }
private:
    IWindowsWireGuardNetworkApi& api_;
    std::uint64_t luid_;
};

[[nodiscard]] bool userspaceLeaseKey(const std::uint64_t luid) noexcept
{
    constexpr auto maximum = (std::numeric_limits<std::uint64_t>::max)();
    return luid == maximum || luid == maximum - 1U ||
        luid == maximum - 5U || luid == maximum - 6U;
}

[[nodiscard]] bool userspaceNativeLuid(const std::uint64_t luid) noexcept
{
    return luid != 0U && luid < (std::numeric_limits<std::uint64_t>::max)() - 15U;
}

[[nodiscard]] bool applicationBoundXrayLease(const std::uint64_t luid, const bool endpointTcp) noexcept
{
    constexpr auto maximum = (std::numeric_limits<std::uint64_t>::max)();
    // Existing Xray leases are TCP only. Native-UDP Xray uses the same fixed
    // slot keys with endpointTcp=false and a separately held app-bound permit.
    // No generic UDP exemption may exist, even during bootstrap or recovery.
    return !endpointTcp && (luid == maximum - 1U || luid == maximum - 6U);
}

template <typename T>
[[nodiscard]] bool contains(
    const std::vector<T>& values, const T& value) noexcept
{
    return std::ranges::find(values, value) != values.end();
}

[[nodiscard]] bool planIsBounded(
    const WindowsWireGuardNetworkPlan& plan) noexcept
{
    if (!windowsWireGuardRoutingRuleRoutesValid(plan)) return false;
    if (plan.role == WindowsWireGuardNetworkPlanRole::UserspaceEndpoint) {
        return !plan.lanOnly && plan.endpointOnly && !plan.userspaceEndpointLease &&
            plan.interfaceAddresses.empty() && plan.dnsServers.empty() && plan.routes.empty() &&
            plan.mtu == 0U && plan.endpoint.port != 0U &&
            isValidWireGuardEndpointAddress(plan.endpoint.address) &&
            !plan.underlayRoute && !plan.lanGateway && !plan.viaPrimary &&
            plan.physicalHostRoute && userspaceNativeLuid(plan.physicalHostRoute->interfaceLuid) &&
            isValidWindowsPhysicalEndpointRoute(*plan.physicalHostRoute) &&
            plan.physicalHostRoute->destination == plan.endpoint.address;
    }
    if (plan.lanOnly) {
        if (plan.userspaceEndpointLease) return false;
        if (!isValidOpenVpnLanRoutes(plan.routes) || !plan.dnsServers.empty() ||
            plan.endpoint.address.family != WireGuardAddressFamily::Ipv4 ||
            !isValidWireGuardEndpointAddress(plan.endpoint.address) || plan.endpoint.port == 0U) return false;
        if (plan.endpointOnly) {
            return !plan.lanGateway && plan.interfaceAddresses.empty() && plan.mtu == 0U &&
                plan.role == WindowsWireGuardNetworkPlanRole::Active &&
                !plan.physicalHostRoute &&
                (plan.viaPrimary ? !plan.underlayRoute : (plan.underlayRoute &&
                    isValidWindowsLanUnderlayRoute(*plan.underlayRoute) &&
                    plan.underlayRoute->destination == plan.endpoint.address));
        }
        return !plan.interfaceAddresses.empty() &&
            plan.interfaceAddresses.size() <= MaximumWireGuardInterfaceAddresses &&
            plan.mtu >= 1280U && plan.mtu <= 9000U && !plan.underlayRoute &&
            !plan.physicalHostRoute &&
            plan.role == WindowsWireGuardNetworkPlanRole::Active &&
            (!plan.lanGateway || isValidWindowsLanGateway(plan.interfaceAddresses, *plan.lanGateway));
    }
    const bool physicalHostRouteValid = !plan.physicalHostRoute ||
        (isValidWindowsPhysicalEndpointRoute(*plan.physicalHostRoute) &&
         plan.physicalHostRoute->destination == plan.endpoint.address);
    if ((plan.endpointTcp && !plan.userspaceEndpointLease &&
            (plan.endpoint.address.family != WireGuardAddressFamily::Ipv6 ||
                (plan.role != WindowsWireGuardNetworkPlanRole::Active &&
                    plan.role != WindowsWireGuardNetworkPlanRole::SuspendedActive))) ||
        (plan.userspaceEndpointLease &&
         (!userspaceLeaseKey(*plan.userspaceEndpointLease) || plan.physicalHostRoute)) ||
        plan.underlayRoute || plan.lanGateway ||
        plan.viaPrimary || !physicalHostRouteValid ||
        plan.interfaceAddresses.empty() ||
        plan.interfaceAddresses.size() > MaximumWireGuardInterfaceAddresses ||
        plan.dnsServers.empty() ||
        plan.dnsServers.size() > MaximumWireGuardDnsServers ||
        plan.routes.empty() ||
        plan.routes.size() > windowsWireGuardPayloadRouteLimit(
            plan.inverseMode, plan.userspaceEndpointLease.has_value(), plan.routingBaseRouteCount) ||
        plan.mtu < 1280U || plan.mtu > 9000U || plan.endpoint.port == 0U ||
        !isValidWireGuardEndpointAddress(plan.endpoint.address)) {
        return false;
    }
    switch (plan.role) {
    case WindowsWireGuardNetworkPlanRole::Active:
        return !plan.endpointOnly;
    case WindowsWireGuardNetworkPlanRole::Standby:
        return plan.endpointOnly &&
            (plan.physicalHostRoute.has_value() || plan.userspaceEndpointLease.has_value());
    case WindowsWireGuardNetworkPlanRole::SuspendedActive:
        return plan.endpointOnly;
    case WindowsWireGuardNetworkPlanRole::UserspaceEndpoint:
        return false;
    case WindowsWireGuardNetworkPlanRole::ProbeStandby:
        return !plan.endpointOnly && !plan.userspaceEndpointLease &&
            plan.physicalHostRoute.has_value() &&
            std::ranges::all_of(plan.interfaceAddresses, [](const auto& address) {
                return address.prefixLength == (address.address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U);
            }) && std::ranges::all_of(plan.routes, [&](const auto& route) {
                return plan.inverseMode ? route.prefixLength != 0U : route.prefixLength == 0U;
            });
    }
    return false;
}

[[nodiscard]] bool addressStorageIsCanonical(
    const WireGuardIpAddress& address) noexcept
{
    if (address.family == WireGuardAddressFamily::Ipv4) {
        return std::all_of(
            address.bytes.begin() + 4,
            address.bytes.end(),
            [](const std::uint8_t value) { return value == 0U; });
    }
    return address.family == WireGuardAddressFamily::Ipv6;
}

[[nodiscard]] bool nonzeroAddress(
    const WireGuardIpAddress& address) noexcept
{
    return addressStorageIsCanonical(address) &&
           std::ranges::any_of(address.bytes, [](const std::uint8_t value) {
               return value != 0U;
           });
}

[[nodiscard]] bool prefixIsValid(
    const WireGuardIpPrefix& prefix, const bool allowDefault) noexcept
{
    if (!addressStorageIsCanonical(prefix.address)) {
        return false;
    }
    const std::uint8_t maximum =
        prefix.address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U;
    if (prefix.prefixLength > maximum ||
        (!allowDefault && prefix.prefixLength == 0U)) {
        return false;
    }
    if (prefix.prefixLength == 0U) {
        return std::ranges::all_of(
            prefix.address.bytes,
            [](const std::uint8_t value) { return value == 0U; });
    }
    return true;
}

template <typename T>
[[nodiscard]] bool uniqueValues(
    const std::vector<T>& values) noexcept
{
    for (std::size_t index = 0U; index < values.size(); ++index) {
        if (std::find(values.begin() + static_cast<std::ptrdiff_t>(index + 1U),
                      values.end(),
                      values[index]) != values.end()) {
            return false;
        }
    }
    return true;
}

template <typename T>
[[nodiscard]] bool isPrefixOf(
    const std::vector<T>& values, const std::vector<T>& expected) noexcept
{
    return values.size() <= expected.size() &&
           std::equal(values.begin(), values.end(), expected.begin());
}

} // namespace

bool isValidWindowsLanUnderlayRoute(const WindowsLanUnderlayRoute& route) noexcept
{
    return route.destination.family == WireGuardAddressFamily::Ipv4 &&
        route.source.family == WireGuardAddressFamily::Ipv4 &&
        route.nextHop.family == WireGuardAddressFamily::Ipv4 &&
        isValidWindowsPhysicalEndpointRoute(route);
}

bool isValidWindowsPhysicalEndpointRoute(const WindowsLanUnderlayRoute& route) noexcept
{
    const auto hopUsable = [](const WireGuardIpAddress& address) noexcept {
        if (!nonzeroAddress(address)) return false;
        if (address.family == WireGuardAddressFamily::Ipv4) {
            return isValidWireGuardEndpointAddress(address);
        }
        const bool loopback = std::ranges::all_of(
            address.bytes.begin(), address.bytes.begin() + 15,
            [](const std::uint8_t byte) { return byte == 0U; }) &&
            address.bytes[15] == 1U;
        const bool multicast = address.bytes[0] == 0xffU;
        return !loopback && !multicast;
    };
    return route.interfaceLuid != 0U && route.interfaceLuid < WindowsOpenVpnLanBootstrapLuid &&
        route.metric <= 65535U &&
        route.source.family == route.destination.family &&
        route.nextHop.family == route.destination.family &&
        isValidWireGuardEndpointAddress(route.destination) &&
        hopUsable(route.source) &&
        (hopUsable(route.nextHop) ||
            (addressStorageIsCanonical(route.nextHop) &&
                std::ranges::all_of(route.nextHop.bytes, [](const auto byte) { return byte == 0U; }))) &&
        route.destination != route.source;
}

bool isValidWindowsLanGateway(const std::span<const WireGuardIpPrefix> addresses,
    const WireGuardIpAddress& gateway) noexcept
{
    if (addresses.size() != 1U || addresses[0].prefixLength != 30U ||
        addresses[0].address.family != WireGuardAddressFamily::Ipv4 ||
        gateway.family != WireGuardAddressFamily::Ipv4 ||
        !isValidWireGuardEndpointAddress(gateway) || !addressStorageIsCanonical(gateway) ||
        !addressStorageIsCanonical(addresses[0].address)) return false;
    const auto& local = addresses[0].address.bytes;
    return local[0] == gateway.bytes[0] && local[1] == gateway.bytes[1] && local[2] == gateway.bytes[2] &&
        (local[3] & 0xfcU) == (gateway.bytes[3] & 0xfcU) &&
        (local[3] & 3U) != 0U && (local[3] & 3U) != 3U &&
        (gateway.bytes[3] & 3U) != 0U && (gateway.bytes[3] & 3U) != 3U && local[3] != gateway.bytes[3];
}

WindowsWireGuardNetworkPlan makeWindowsWireGuardNetworkPlan(
    const WireGuardConfiguration& configuration)
{
    return {
        .interfaceAddresses = configuration.interfaceConfiguration.addresses,
        .dnsServers = configuration.interfaceConfiguration.dnsServers,
        .mtu = configuration.interfaceConfiguration.mtu,
        .endpoint = configuration.peer.endpoint,
        .routes = configuration.peer.allowedNetworks,
    };
}

WindowsWireGuardNetworkPlan makeWindowsWireGuardProbeStandbyPlan(
    const WireGuardConfiguration& configuration)
{
    auto plan = makeWindowsWireGuardNetworkPlan(configuration);
    plan.role = WindowsWireGuardNetworkPlanRole::ProbeStandby;
    plan.routes.clear();
    // A diagnostic default must not grant a peer more destinations than its
    // authenticated AllowedIPs. Narrow profiles cannot prove internet egress.
    for (const auto family : {WireGuardAddressFamily::Ipv4, WireGuardAddressFamily::Ipv6}) {
        bool whole = false, firstHalf = false, secondHalf = false;
        for (const auto& route : configuration.peer.allowedNetworks) {
            if (route.address.family != family) continue;
            if (route.prefixLength == 0U) whole = true;
            if (route.prefixLength == 1U) {
                if ((route.address.bytes[0] & 0x80U) == 0U) firstHalf = true;
                else secondHalf = true;
            }
        }
        const bool carries = std::ranges::any_of(plan.interfaceAddresses, [family](const auto& address) {
            return address.address.family == family;
        });
        if (carries && (whole || (firstHalf && secondHalf) ||
                wireGuardAllowedNetworksExcludeLan(configuration.peer.allowedNetworks,
                    configuration.interfaceConfiguration.dnsServers, configuration.localNetworkMemberAddresses)))
            plan.routes.push_back({.address = {.family = family}, .prefixLength = 0U});
    }
    std::erase_if(plan.interfaceAddresses, [&](const auto& address) {
        return std::ranges::none_of(plan.routes, [&](const auto& route) { return route.address.family == address.address.family; });
    });
    for (auto& address : plan.interfaceAddresses)
        address.prefixLength = address.address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U;
    return plan;
}

void restrictWindowsWireGuardProbeFamilies(WindowsWireGuardNetworkPlan& plan,
    const std::span<const WireGuardIpPrefix> admittedAddresses) noexcept
{
    const auto carries = [&](const WireGuardAddressFamily family) {
        return std::ranges::any_of(admittedAddresses, [family](const auto& address) {
            return address.address.family == family;
        });
    };
    const bool ipv4 = carries(WireGuardAddressFamily::Ipv4);
    const bool ipv6 = carries(WireGuardAddressFamily::Ipv6);
    const auto excluded = [&](const auto& prefix) {
        return prefix.address.family == WireGuardAddressFamily::Ipv4 ? !ipv4 : !ipv6;
    };
    std::erase_if(plan.interfaceAddresses, excluded);
    std::erase_if(plan.routes, excluded);
}

namespace {
void appendInversePrefix(std::vector<WireGuardIpPrefix>& prefixes, const WireGuardIpPrefix& prefix)
{
    if (!contains(prefixes, prefix)) prefixes.push_back(prefix);
}

std::vector<WireGuardIpPrefix> inverseStaticPrefixes(const SplitTunnelPolicy& policy)
{
    std::vector<WireGuardIpPrefix> result;
    for (const auto& prefix : policy.prefixes) {
        WireGuardIpPrefix native{.prefixLength = prefix.length};
        for (std::size_t i = 0U; i < 4U; ++i)
            native.address.bytes[i] = static_cast<std::uint8_t>(prefix.address >> (24U - i * 8U));
        appendInversePrefix(result, native);
    }
    for (const auto& prefix : policy.ipv6Prefixes)
        appendInversePrefix(result, {{WireGuardAddressFamily::Ipv6, prefix.address}, prefix.length});
    return result;
}

void appendInverseDns(std::vector<WireGuardIpPrefix>& prefixes, const std::vector<WireGuardIpAddress>& dns)
{
    for (const auto& address : dns)
        appendInversePrefix(prefixes, {address,
            static_cast<std::uint8_t>(address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U)});
}

std::vector<WireGuardIpPrefix> applicationCaptureRoutes(const std::vector<WireGuardIpPrefix>& original)
{
    std::vector<WireGuardIpPrefix> routes;
    for (const auto family : {WireGuardAddressFamily::Ipv4, WireGuardAddressFamily::Ipv6}) {
        if (std::ranges::none_of(original, [family](const auto& prefix) {
                return prefix.address.family == family;
            })) continue;
        WireGuardIpPrefix lower{{family, {}}, 1U};
        auto upper = lower; upper.address.bytes[0] = 128U;
        routes.push_back(lower); routes.push_back(upper);
    }
    return routes;
}

std::vector<WireGuardIpPrefix> retainedApplicationCaptureRoutes(const std::vector<WireGuardIpPrefix>& routes)
{
    const auto lan = wireGuardLanAllowedNetworks();
    if (std::ranges::all_of(lan, [&routes](const auto& prefix) { return contains(routes, prefix); }))
        return {lan.begin(), lan.end()};
    std::vector<WireGuardIpPrefix> capture;
    for (const auto& route : routes)
        if (route.prefixLength == 1U && (route.address.bytes[0] == 0U || route.address.bytes[0] == 128U) &&
            std::ranges::all_of(route.address.bytes.begin() + 1, route.address.bytes.end(),
                [](const auto byte) { return byte == 0U; })) appendInversePrefix(capture, route);
    return capture;
}

bool inversePrefixContains(const WireGuardIpPrefix& prefix, const WireGuardIpAddress& address)
{
    if (prefix.address.family != address.family) return false;
    for (std::size_t bit = 0U; bit < prefix.prefixLength; ++bit)
        if ((prefix.address.bytes[bit / 8U] ^ address.bytes[bit / 8U]) &
            (0x80U >> (bit % 8U))) return false;
    return true;
}

void removeRoutingHost(auto& ranges, const WireGuardIpAddress& address, auto prefixOf, auto selected)
{
    const auto hostLength = address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U;
    for (std::size_t i = ranges.size(); i > 0U;) {
        auto range = ranges[--i];
        auto& prefix = prefixOf(range);
        if (!selected(range) || !inversePrefixContains(prefix, address)) continue;
        ranges.erase(ranges.begin() + static_cast<std::ptrdiff_t>(i));
        while (prefix.prefixLength < hostLength) {
            const auto bit = prefix.prefixLength++;
            const auto mask = static_cast<std::uint8_t>(0x80U >> (bit % 8U));
            auto sibling = range;
            if (address.bytes[bit / 8U] & mask) prefix.address.bytes[bit / 8U] |= mask;
            else prefixOf(sibling).address.bytes[bit / 8U] |= mask;
            ranges.push_back(sibling);
        }
    }
}

void removeRoutingHost(std::vector<WireGuardIpPrefix>& ranges, const WireGuardIpAddress& address)
{
    removeRoutingHost(ranges, address, [](auto& prefix) -> auto& { return prefix; }, [](const auto&) { return true; });
}
}

WindowsWireGuardNetworkPlan WindowsWireGuardNetworkPolicy::makePayloadPlan(
    const WireGuardConfiguration& configuration) const
{
    auto plan = makeWindowsWireGuardNetworkPlan(configuration);
    if (!splitTunnel_) return plan;
    const auto policy = splitTunnel_->snapshot();
    if (policy.mode != SplitTunnelMode::Include) return plan;
    plan.inverseMode = true;
    if (policy.applicationsMode == SplitTunnelMode::Include) {
        // Capture both halves of every configured family. The engine makes
        // the per-flow site OR process decision; these are never user-selected
        // prefixes and must not become durable destination blocks.
        if (!wireGuardValidatedRoutesExcludeLan(plan.routes, plan.dnsServers))
            plan.routes = applicationCaptureRoutes(plan.routes);
    } else plan.routes.clear();
    // Explicit selections also need their exact routes: a physical on-link
    // route can be more specific than capture halves. Keep the established
    // site path working independently of the application decision.
    for (const auto& prefix : inverseStaticPrefixes(policy)) appendInversePrefix(plan.routes, prefix);
    {
        const std::lock_guard lock(inverseMutex_);
        for (const auto& prefix : inverseLearnedPrefixes_) appendInversePrefix(plan.routes, prefix);
        for (const auto& prefix : inverseInfrastructurePrefixes_) appendInversePrefix(plan.routes, prefix);
    }
    appendInverseDns(plan.routes, plan.dnsServers);
    return plan;
}

bool WindowsWireGuardNetworkPolicy::nativePayloadPolicySupported() const noexcept
{
    try {
        return !splitTunnel_ || splitTunnel_->snapshot().applicationsMode == SplitTunnelMode::Off;
    } catch (...) {
        return false;
    }
}

WindowsWireGuardNetworkPlan WindowsWireGuardNetworkPolicy::makeProbePayloadPlan(
    const WireGuardConfiguration& configuration) const
{
    auto plan = makeWindowsWireGuardProbeStandbyPlan(configuration);
    const auto payload = makePayloadPlan(configuration);
    if (payload.inverseMode) {
        plan.inverseMode = true;
        plan.routes = payload.routes;
    }
    return plan;
}

std::optional<std::vector<WireGuardIpPrefix>> WindowsWireGuardNetworkPolicy::inversePlannedRoutes() const
{
    const std::lock_guard policyLock(mutex_);
    if (!splitTunnel_) return std::nullopt;
    const auto policy = splitTunnel_->snapshot();
    if (policy.mode != SplitTunnelMode::Include) return std::nullopt;
    auto routes = inverseStaticPrefixes(policy);
    if (policy.applicationsMode == SplitTunnelMode::Include) {
        // Readiness compares actual OS routes. The separate engine snapshot
        // below deliberately carries selectors, never the capture halves.
        for (const auto& leg : legs_)
            if (leg.record.plan.inverseMode && leg.record.committed && !leg.record.plan.endpointOnly)
                return leg.record.plan.routes;
    }
    const std::lock_guard lock(inverseMutex_);
    for (const auto& prefix : inverseLearnedPrefixes_) appendInversePrefix(routes, prefix);
    for (const auto& prefix : inverseInfrastructurePrefixes_) appendInversePrefix(routes, prefix);
    for (const auto& leg : legs_)
        if (leg.record.plan.inverseMode && leg.record.committed && !leg.record.plan.endpointOnly)
            appendInverseDns(routes, leg.record.plan.dnsServers);
    return routes;
}

bool WindowsWireGuardNetworkPolicy::synchronizeInversePolicy()
{
    try {
        const std::lock_guard lock(mutex_);
        std::vector<WireGuardIpPrefix> learned;
        if (splitTunnel_ && splitTunnel_->snapshot().mode == SplitTunnelMode::Include) {
            const std::lock_guard inverseLock(inverseMutex_); learned = inverseLearnedPrefixes_;
        }
        return synchronizeInversePolicyLocked(learned);
    } catch (...) { return false; }
}

void WindowsWireGuardNetworkPolicy::setInverseRoutingPublisher(
    std::function<bool(const std::vector<WireGuardIpPrefix>&)> publisher)
{
    const std::lock_guard lock(mutex_);
    inverseRoutingPublisher_ = std::move(publisher);
}

bool WindowsWireGuardNetworkPolicy::setInverseResolvedPrefixes(const std::vector<WireGuardIpPrefix>& prefixes,
    const bool requireActiveBypass)
{
    try {
        const std::lock_guard lock(mutex_);
        if (splitTunnel_ && splitTunnel_->snapshot().mode == SplitTunnelMode::Exclude &&
            (!splitTunnel_->snapshot().domains.empty() || !bypassLearnedPrefixes_.empty())) {
            // Consume staged application direction and clear any previous
            // Include guard/engine infrastructure before direct publication.
            if (!synchronizeInversePolicyLocked({})) {
                windowsInverseDnsSetPublicationFailure(30U); return false;
            }
            return synchronizeBypassResolvedLocked(prefixes, 0U, requireActiveBypass);
        }
        return synchronizeInversePolicyLocked(prefixes);
    } catch (...) { return false; }
}

bool WindowsWireGuardNetworkPolicy::setInverseInfrastructurePrefixes(const std::vector<WireGuardIpPrefix>& prefixes)
{
    try {
        if (prefixes.size() > 64U || std::ranges::any_of(prefixes, [](const auto& prefix) {
            return !prefixIsValid(prefix, false) || prefix.prefixLength !=
                (prefix.address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U);
        })) return false;
        const std::lock_guard lock(mutex_);
        std::vector<WireGuardIpPrefix> learned;
        {
            const std::lock_guard inverseLock(inverseMutex_);
            std::vector<WireGuardIpPrefix> next;
            for (const auto& prefix : prefixes) appendInversePrefix(next, prefix);
            if (next.size() > 64U) return false;
            inverseInfrastructurePrefixes_ = std::move(next);
            learned = inverseLearnedPrefixes_;
        }
        return synchronizeInversePolicyLocked(learned);
    } catch (...) { return false; }
}

std::optional<WindowsWireGuardNetworkPolicy::WindowsInverseTunnelBinding>
WindowsWireGuardNetworkPolicy::activeInverseTunnel() const
{
    const std::lock_guard lock(mutex_);
    for (const auto& leg : legs_) {
        const bool excludedDomains = splitTunnel_ && splitTunnel_->snapshot().mode == SplitTunnelMode::Exclude &&
            !splitTunnel_->snapshot().domains.empty();
        if ((leg.record.plan.inverseMode || excludedDomains ||
                (leg.routingRules && routingRules_ && routingRules_->needsDns())) && !leg.record.plan.lanOnly &&
            !leg.record.plan.endpointOnly && leg.record.committed &&
            !leg.recovered && !leg.cleanupRequired && !leg.replacementDebt && !leg.suspensionPending &&
            leg.record.plan.role == WindowsWireGuardNetworkPlanRole::Active)
        {
            return inverseBindingLocked(leg);
        }
    }
    return std::nullopt;
}

std::optional<WindowsWireGuardNetworkPolicy::WindowsProfileDnsTunnelBinding>
WindowsWireGuardNetworkPolicy::activeProfileDnsTunnel(const bool blockingEnabled, bool* const busy) const
{
    std::unique_lock lock(mutex_, std::defer_lock);
    if (busy) {
        *busy = !lock.try_lock();
        if (*busy) return std::nullopt;
    } else {
        lock.lock();
    }
    if (!journalHealthy_ || anyRecoveredLocked()) return std::nullopt;
    if (splitTunnel_) {
        const auto policy = splitTunnel_->snapshot();
        if (policy.mode != SplitTunnelMode::Off || policy.applicationsMode != SplitTunnelMode::Off)
            return std::nullopt;
    }
    const Leg* active = nullptr;
    for (const auto& leg : legs_) {
        const auto& state = leg.record;
        const auto& plan = state.plan;
        if (plan.role != WindowsWireGuardNetworkPlanRole::Active || plan.endpointOnly ||
            plan.lanOnly || plan.userspaceEndpointLease || plan.inverseMode || !state.committed ||
            !state.dnsChanged || leg.cleanupRequired || leg.replacementDebt || leg.suspensionPending)
            continue;
        if (active) return std::nullopt;
        active = &leg;
    }
    if (!active) return std::nullopt;
    const ScopedPlanObservation familyObservation(*api_, active->record.interfaceLuid);
    const auto tunnel = inverseBindingLocked(*active);
    if (!tunnel) return std::nullopt;
    const auto& plan = active->record.plan;
    const auto base = active->routingRules && !active->routingBaseRoutes.empty()
        ? std::span<const WireGuardIpPrefix>{active->routingBaseRoutes} : plan.baseRoutes();
    WindowsProfileDnsTunnelBinding binding{
        .interfaceLuid = tunnel->interfaceLuid,
        .generation = active->diagnosticGeneration,
        .dnsServers = tunnel->dnsServers,
        .sourceAddresses = tunnel->sourceAddresses,
        .lanAccess = !blockingEnabled || wireGuardValidatedRoutesExcludeLan(base, plan.dnsServers),
        .lanTunnelRoutes = {base.begin(), base.end()},
        .blockingEnabled = blockingEnabled,
        .routingRulesActive = active->routingRules,
        .routingRulesNeedDns = active->routingRules && routingRules_ && routingRules_->needsDns(),
    };
    if (active->routingRules) {
        binding.lanDeniedRoutes = active->routingFilters.proxy;
        for (const auto& rule : active->routingFilters.block)
            if (!rule.fallback) binding.lanDeniedRoutes.push_back(rule.prefix);
    }
    for (const auto& leg : legs_) {
        if (leg.record.plan.role == WindowsWireGuardNetworkPlanRole::UserspaceEndpoint ||
            (leg.record.plan.lanOnly && leg.record.plan.endpointOnly)) continue;
        const auto guid = leg.record.routeInterfaceGuid ? leg.record.routeInterfaceGuid
                                                       : leg.inverseInterfaceGuid;
        if (guid && !contains(binding.adapterGuids, *guid)) binding.adapterGuids.push_back(*guid);
    }
    const auto underlay = profileDnsUnderlayLocked(plan.endpoint, binding.adapterGuids);
    if (underlay && *underlay != binding.interfaceLuid) binding.lanUnderlayLuid = underlay;
    return binding;
}

std::optional<std::uint64_t> WindowsWireGuardNetworkPolicy::profileDnsUnderlayLocked(
    const WireGuardEndpoint& endpoint, const std::vector<WindowsRouteInterfaceGuid>& adapterGuids) const
{
    // Reading the whole routing table on each half-second poll is needless:
    // LAN resolver discovery itself repeats only every two seconds.
    const auto now = std::chrono::steady_clock::now();
    if (WindowsPeriodicObservationScope::active() && profileDnsUnderlay_ &&
        now - profileDnsUnderlay_->selectedAt < std::chrono::seconds(2) &&
        profileDnsUnderlay_->endpoint == endpoint && profileDnsUnderlay_->adapterGuids == adapterGuids)
        return profileDnsUnderlay_->interfaceLuid;
    profileDnsUnderlay_.reset();
    const auto selected = api_->selectPhysicalEndpointUnderlay(endpoint, adapterGuids);
    if (!selected) return std::nullopt;
    profileDnsUnderlay_ = ProfileDnsUnderlay{endpoint, adapterGuids, selected->interfaceLuid, now};
    return selected->interfaceLuid;
}

std::optional<WindowsWireGuardNetworkPolicy::WindowsInverseTunnelBinding>
WindowsWireGuardNetworkPolicy::inverseTunnelBinding(const std::uint64_t interfaceLuid) const
{
    const std::lock_guard lock(mutex_);
    const auto* leg = findLeg(interfaceLuid);
    if (!leg || !leg->record.plan.inverseMode || leg->record.plan.endpointOnly || !leg->record.committed ||
        leg->recovered || leg->cleanupRequired || leg->replacementDebt || leg->suspensionPending ||
        (leg->record.plan.role != WindowsWireGuardNetworkPlanRole::Active &&
         leg->record.plan.role != WindowsWireGuardNetworkPlanRole::ProbeStandby)) return std::nullopt;
    return inverseBindingLocked(*leg);
}

std::optional<WindowsWireGuardNetworkPolicy::WindowsInverseTunnelBinding>
WindowsWireGuardNetworkPolicy::inverseBindingLocked(const Leg& leg) const
{
    if (!journalHealthy_ || anyRecoveredLocked() || !leg.inverseInterfaceGuid) return std::nullopt;
    const auto luid = leg.record.interfaceLuid;
    const auto& guid = *leg.inverseInterfaceGuid;
    if ((leg.record.plan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby &&
            !standbyProbeActiveRoutesPreferredLocked(luid, leg.record.plan.routes)) ||
        api_->ownedRouteInterfaceExists(luid, guid) != std::optional<bool>{true} ||
        (leg.record.plan.userspaceEndpointLease && !userspaceLeaseObservedLocked(leg)) ||
        !observePayloadLocked(leg) ||
        api_->ownedRouteInterfaceExists(luid, guid) != std::optional<bool>{true}) return std::nullopt;
    WindowsInverseTunnelBinding binding{luid, leg.record.plan.dnsServers};
    for (const auto& address : leg.record.plan.interfaceAddresses) binding.sourceAddresses.push_back(address.address);
    return binding;
}

bool WindowsWireGuardNetworkPolicy::synchronizeInversePolicyLocked(const std::vector<WireGuardIpPrefix>& learned)
{
    if (!splitTunnel_) return learned.empty();
    const auto policy = splitTunnel_->snapshot();
    if (!isValidSplitTunnelPolicy(policy)) return false;
    if (policy.mode != SplitTunnelMode::Include) {
        if (!learned.empty() || std::ranges::any_of(legs_, [](const auto& leg) {
            return leg.record.plan.inverseMode;
        })) return false;
        if (inverseRoutingPublisher_ && !inverseRoutingPublisher_({})) return false;
        if (!api_->setInversePolicy(false, {})) return false;
        const std::lock_guard inverseLock(inverseMutex_);
        inverseLearnedPrefixes_.clear(); inverseInfrastructurePrefixes_.clear();
        return true;
    }
    if (learned.size() > 128U || std::ranges::any_of(learned, [](const auto& prefix) {
        return !prefixIsValid(prefix, false) || prefix.prefixLength !=
            (prefix.address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U);
    })) return false;
    auto desired = inverseStaticPrefixes(policy);
    for (const auto& prefix : learned) appendInversePrefix(desired, prefix);
    auto routeBase = desired;
    auto guard = desired;
    {
        const std::lock_guard inverseLock(inverseMutex_);
        for (const auto& prefix : inverseInfrastructurePrefixes_) appendInversePrefix(routeBase, prefix);
        for (const auto& prefix : inverseLearnedPrefixes_) appendInversePrefix(guard, prefix);
    }
    for (const auto& leg : legs_) {
        if (!leg.record.plan.inverseMode) continue;
        if (std::ranges::any_of(desired, [&](const auto& prefix) {
                return inversePrefixContains(prefix, leg.record.plan.endpoint.address);
            })) return false;
    }
    auto routingPrefixes = routeBase;
    for (const auto& leg : legs_)
        if (leg.record.plan.inverseMode && !leg.record.plan.endpointOnly)
            appendInverseDns(routingPrefixes, leg.record.plan.dnsServers);
    if (policy.applicationsMode == SplitTunnelMode::Include && !inverseRoutingPublisher_) return false;
    if (inverseRoutingPublisher_ && !inverseRoutingPublisher_(routingPrefixes)) return false;
    if (guard.size() > MaximumWindowsInverseRoutes || !api_->setInversePolicy(true, guard)) return false;
    // Guard publication precedes every route and every DNS answer. Failure
    // retains the guard union and never authorizes a direct fallback.
    for (const bool probePass : {false, true}) {
        for (auto& leg : legs_) {
            const bool probe = leg.record.plan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby;
            if (probe != probePass || !leg.record.plan.inverseMode || leg.recovered) continue;
            auto routes = policy.applicationsMode == SplitTunnelMode::Include
                ? retainedApplicationCaptureRoutes(leg.record.plan.routes) : std::vector<WireGuardIpPrefix>{};
            for (const auto& prefix : routeBase) appendInversePrefix(routes, prefix);
            appendInverseDns(routes, leg.record.plan.dnsServers);
            for (const auto& prefix : leg.userspaceCaptureRoutes) appendInversePrefix(routes, prefix);
            if (leg.record.plan.endpointOnly) {
                if (leg.cleanupRequired || leg.replacementDebt || routes.size() > MaximumWindowsInverseRoutes)
                    return false;
                if (leg.record.plan.routes != routes) {
                    auto next = leg.record;
                    next.plan.routes = std::move(routes);
                    if (!persistNext(leg, std::move(next))) return false;
                }
                continue;
            }
            if (!leg.record.committed || leg.cleanupRequired || leg.replacementDebt || leg.suspensionPending)
                return false;
            // Refresh active routes first, independently of leg insertion
            // order. Never let a DNS/probe ACK authorize a new exact standby
            // route unless that same prefix still prefers the active tunnel.
            if (probe) {
                // Suspension ends the reserve's probe authority until commit.
                // Retain only the isolated rows already present for rollback.
                if (hasSuspendedActive(leg.record.interfaceLuid)) continue;
                auto probePlan = leg.record.plan;
                probePlan.routes = std::move(routes);
                restrictWindowsWireGuardProbeFamilies(probePlan, leg.record.plan.interfaceAddresses);
                routes = std::move(probePlan.routes);
                if (!standbyProbeActiveRoutesPreferredLocked(leg.record.interfaceLuid, routes)) return false;
            }
            if (!refreshInverseRoutesLocked(leg, routes)) return false;
        }
    }
    if (!api_->setInversePolicy(true, desired)) return false;
    const std::lock_guard inverseLock(inverseMutex_);
    inverseLearnedPrefixes_ = learned;
    return true;
}

bool WindowsWireGuardNetworkPolicy::refreshInverseRoutesLocked(Leg& leg,
    const std::vector<WireGuardIpPrefix>& desired, const bool verify)
{
    const WindowsRouteDiagnosticScope routeScope(WindowsRouteReason::InverseRefresh,
        leg.diagnosticGeneration, 0U, true);
    const auto baseRouteCount = leg.routingRules
        ? static_cast<std::uint8_t>(leg.routingBaseRoutes.size()) : std::uint8_t{0U};
    const auto routeLimit = windowsWireGuardPayloadRouteLimit(
        leg.record.plan.inverseMode, leg.record.plan.userspaceEndpointLease.has_value(), baseRouteCount);
    if (leg.cleanupRequired || leg.replacementDebt || desired.size() > routeLimit) return false;
    if (leg.record.plan.routes == desired && leg.record.routesAdded == desired) {
        if (!verify || observePayloadLocked(leg)) return true;
        leg.cleanupRequired = true;
        return false;
    }
    auto next = leg.record;
    next.committed = false;
    next.plan.routes = next.routesAdded;
    for (const auto& prefix : desired) appendInversePrefix(next.plan.routes, prefix);
    next.plan.routingBaseRouteCount = baseRouteCount;
    if (next.plan.routes.size() > routeLimit || !persistNext(leg, std::move(next))) return false;
    for (const auto& prefix : desired)
        if (!contains(leg.record.routesAdded, prefix) && !addPayloadRouteLocked(leg, prefix)) return false;
    for (std::size_t i = leg.record.routesAdded.size(); i > 0U;) {
        --i;
        const auto prefix = leg.record.routesAdded[i];
        if (contains(desired, prefix)) continue;
        const bool removed = leg.record.routeCreationReceipts
            ? ((*leg.record.routeCreationReceipts)[i] == WindowsOwnedRouteReceipt::Unowned ||
                (leg.record.plan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby
                    ? api_->removeOwnedStandbyProbeRoute(leg.record.interfaceLuid, prefix, *leg.record.routeInterfaceGuid)
                    : api_->removeOwnedRoute(leg.record.interfaceLuid, prefix, *leg.record.routeInterfaceGuid)))
            : api_->removeRoute(leg.record.interfaceLuid, prefix);
        if (!removed) { leg.cleanupRequired = true; return false; }
        next = leg.record;
        next.routesAdded.erase(next.routesAdded.begin() + static_cast<std::ptrdiff_t>(i));
        next.plan.routes = next.routesAdded;
        if (next.routeCreationReceipts)
            next.routeCreationReceipts->erase(next.routeCreationReceipts->begin() + static_cast<std::ptrdiff_t>(i));
        if (!persistNext(leg, std::move(next))) return false;
    }
    next = leg.record;
    if (next.routeCreationReceipts) {
        std::vector<WindowsOwnedRouteReceipt> reordered;
        for (const auto& prefix : desired) reordered.push_back((*next.routeCreationReceipts)[
            static_cast<std::size_t>(std::ranges::find(next.routesAdded, prefix) - next.routesAdded.begin())]);
        next.routeCreationReceipts = std::move(reordered);
    }
    next.plan.routes = desired; next.routesAdded = desired; next.committed = true;
    if (desired.size() == baseRouteCount) next.plan.routingBaseRouteCount = 0U;
    if (!persistNext(leg, std::move(next))) return false;
    if (!verify || observePayloadLocked(leg)) return true;
    leg.cleanupRequired = true;
    return false;
}

bool windowsWireGuardRoutingRuleRoutesValid(const WindowsWireGuardNetworkPlan& plan) noexcept
{
    if (!plan.routingBaseRouteCount) return true;
    if (plan.role != WindowsWireGuardNetworkPlanRole::Active || plan.endpointOnly ||
        plan.lanOnly || plan.inverseMode || plan.userspaceEndpointLease ||
        plan.routingBaseRouteCount > MaximumWireGuardAllowedNetworks ||
        plan.routingBaseRouteCount > plan.routes.size() ||
        plan.routes.size() > windowsWireGuardPayloadRouteLimit(false, false, plan.routingBaseRouteCount)) return false;
    const auto base = plan.baseRoutes();
    const auto learned = std::span(plan.routes).subspan(base.size());
    return std::ranges::all_of(learned, [&](const auto& host) {
        return host.prefixLength == (host.address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U) &&
            std::ranges::any_of(base, [&](const auto& allowed) {
                return windowsWireGuardRoutingPrefixContains(allowed, host.address);
            });
    });
}

bool isValidWindowsWireGuardNetworkJournalRecord(
    const WindowsWireGuardNetworkJournalRecord& record) noexcept
{
    if (record.interfaceLuid == 0U || !planIsBounded(record.plan) ||
        !nonzeroAddress(record.plan.endpoint.address) ||
        record.snapshot.dnsServers.size() > 32U ||
        record.snapshot.profileDnsServers.size() > 32U ||
        !uniqueValues(record.plan.interfaceAddresses) ||
        !uniqueValues(record.plan.dnsServers) ||
        !uniqueValues(record.plan.routes) ||
        !isPrefixOf(record.addressesAdded, record.plan.interfaceAddresses) ||
        !isPrefixOf(record.routesAdded, record.plan.routes)) {
        return false;
    }
    if (record.routeCreationReceipts &&
        (record.plan.lanOnly || record.plan.userspaceEndpointLease ||
         record.routeCreationReceipts->size() != record.routesAdded.size() ||
         std::ranges::any_of(*record.routeCreationReceipts, [](const auto receipt) {
             return receipt > WindowsOwnedRouteReceipt::Unowned;
         }) || record.physicalRouteCreationReceipt > WindowsOwnedRouteReceipt::LegacyUnowned ||
         (!record.plan.physicalHostRoute && record.physicalRouteCreationReceipt != WindowsOwnedRouteReceipt::Unowned) ||
         !record.routeInterfaceGuid || std::ranges::all_of(*record.routeInterfaceGuid, [](auto byte) { return byte == 0U; }) ||
         (record.physicalHostRouteAdded && record.physicalRouteCreationReceipt != WindowsOwnedRouteReceipt::LegacyUnowned &&
             (!record.physicalRouteInterfaceGuid || std::ranges::all_of(*record.physicalRouteInterfaceGuid, [](auto byte) { return byte == 0U; }))) ||
         (record.committed && (contains(*record.routeCreationReceipts, WindowsOwnedRouteReceipt::Pending) ||
             (record.physicalHostRouteAdded && record.physicalRouteCreationReceipt == WindowsOwnedRouteReceipt::Pending))))) {
        return false;
    }
    if (!record.routeCreationReceipts && (record.routeInterfaceGuid || record.physicalRouteInterfaceGuid)) return false;
    if (record.routeCreationReceipts && record.plan.role == WindowsWireGuardNetworkPlanRole::UserspaceEndpoint &&
        (!record.routeCreationReceipts->empty() || record.routeInterfaceGuid != record.physicalRouteInterfaceGuid)) return false;
    if (record.plan.role == WindowsWireGuardNetworkPlanRole::UserspaceEndpoint) {
        return userspaceLeaseKey(record.interfaceLuid) &&
            record.snapshot == WindowsWireGuardNetworkSnapshot{} &&
            record.addressesAdded.empty() && record.routesAdded.empty() &&
            !record.ipv4MtuChanged && !record.ipv6MtuChanged && !record.dnsChanged &&
            !record.committed && !record.underlayRouteAdded &&
            (!record.physicalHostRouteAdded || record.guardInstalled);
    }
    if (record.plan.userspaceEndpointLease && !userspaceNativeLuid(record.interfaceLuid)) return false;
    if (record.plan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby &&
        (!record.routeCreationReceipts || record.dnsChanged || record.underlayRouteAdded)) return false;

    const bool interfaceAddressesValid = std::ranges::all_of(
        record.plan.interfaceAddresses, [](const WireGuardIpPrefix& prefix) {
            return prefixIsValid(prefix, false);
        });
    const bool routesValid = std::ranges::all_of(
        record.plan.routes, [](const WireGuardIpPrefix& prefix) {
            return prefixIsValid(prefix, true);
        });
    const bool dnsValid =
        std::ranges::all_of(record.plan.dnsServers, nonzeroAddress);
    const bool snapshotDnsValid =
        std::ranges::all_of(record.snapshot.dnsServers, nonzeroAddress) &&
        std::ranges::all_of(record.snapshot.profileDnsServers, nonzeroAddress);
    if (!interfaceAddressesValid || !routesValid || !dnsValid ||
        !snapshotDnsValid) {
        return false;
    }
    if (record.physicalHostRouteAdded &&
        (!record.plan.physicalHostRoute || !record.guardInstalled)) {
        return false;
    }
    if (record.plan.lanOnly && (record.dnsChanged ||
        (record.plan.endpointOnly ? record.interfaceLuid != WindowsOpenVpnLanBootstrapLuid
                                  : record.interfaceLuid >= WindowsOpenVpnLanBootstrapLuid))) return false;
    if (!record.plan.underlayRoute && record.underlayRouteAdded) return false;
    if (record.plan.lanOnly && record.plan.endpointOnly) {
        return record.snapshot == WindowsWireGuardNetworkSnapshot{} &&
            record.addressesAdded.empty() && record.routesAdded.empty() &&
            !record.ipv4MtuChanged && !record.ipv6MtuChanged && !record.dnsChanged &&
            !record.physicalHostRouteAdded &&
            (!record.underlayRouteAdded || (record.guardInstalled && !record.plan.viaPrimary)) &&
            (!record.committed || (record.guardInstalled && (record.plan.viaPrimary || record.underlayRouteAdded)));
    }
    if (record.plan.endpointOnly) {
        if (!record.addressesAdded.empty() || record.ipv4MtuChanged ||
            record.ipv6MtuChanged || !record.routesAdded.empty() ||
            record.dnsChanged || record.committed || record.underlayRouteAdded) {
            return false;
        }
        if (!record.guardInstalled) {
            return !record.physicalHostRouteAdded;
        }
        return !record.physicalHostRouteAdded ||
            record.plan.physicalHostRoute.has_value();
    }

    if (!record.guardInstalled) {
        return record.addressesAdded.empty() && !record.ipv4MtuChanged &&
               !record.ipv6MtuChanged && record.routesAdded.empty() &&
               !record.dnsChanged && !record.committed &&
               !record.physicalHostRouteAdded;
    }
    return !record.committed ||
           (record.addressesAdded.size() ==
                record.plan.interfaceAddresses.size() &&
            record.ipv4MtuChanged && record.ipv6MtuChanged &&
            record.routesAdded.size() == record.plan.routes.size() &&
            (record.plan.inverseMode || record.plan.lanOnly || record.plan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby || record.dnsChanged) &&
            (!record.plan.physicalHostRoute || record.physicalHostRouteAdded));
}

WindowsWireGuardNetworkPolicy::WindowsWireGuardNetworkPolicy(
    std::shared_ptr<IWindowsWireGuardNetworkApi> api,
    std::shared_ptr<IWindowsWireGuardNetworkJournal> journal,
    std::shared_ptr<SplitTunnelPolicyStore> splitTunnel)
    : api_(std::move(api)), journal_(std::move(journal)), splitTunnel_(std::move(splitTunnel))
{
    if (!api_ || !journal_) {
        throw std::invalid_argument(
            "Windows WireGuard network API and journal are required");
    }
    // Historical metric-only bypass rows have no durable ownership proof.
    // Preserve them; a public metric never authorizes a startup route sweep.

    try {
        auto loaded = journal_->load();
        if (!loaded.loaded() ||
            loaded.records.size() > MaximumWindowsWireGuardNetworkLegs) {
            return;
        }
        legs_.reserve(loaded.records.size());
        for (auto& record : loaded.records) {
            if (!isValidWindowsWireGuardNetworkJournalRecord(record) ||
                findLeg(record.interfaceLuid) != nullptr) {
                legs_.clear();
                return;
            }
            Leg leg{.record = std::move(record), .recovered = true};
            if (!leg.record.routeCreationReceipts && !leg.record.plan.lanOnly &&
                leg.record.plan.role != WindowsWireGuardNetworkPlanRole::UserspaceEndpoint &&
                !leg.record.plan.userspaceEndpointLease) {
                // .89 has no managed-phase journal. Exact current AWG GUID +
                // journaled LUID/prefix authorizes its interface-bound cleanup.
                const auto nativeGuid = api_->routeInterfaceGuid(leg.record.interfaceLuid);
                const bool ownAwg = nativeGuid && (nativeGuid == windowsAmneziaWireGuardAdapterGuid(WindowsAmneziaWireGuardServiceName) ||
                    nativeGuid == windowsAmneziaWireGuardAdapterGuid(WindowsAmneziaWireGuardReserveServiceName));
                if (ownAwg) {
                    leg.record.routeInterfaceGuid = nativeGuid;
                    leg.record.routeCreationReceipts.emplace(leg.record.routesAdded.size(), WindowsOwnedRouteReceipt::Created);
                    if (leg.record.physicalHostRouteAdded) leg.record.physicalRouteCreationReceipt = WindowsOwnedRouteReceipt::LegacyUnowned;
                    if (journal_->save(leg.record) != WindowsWireGuardNetworkJournalError::None) return;
                }
            }
            leg.record.addressesAdded.reserve(
                leg.record.plan.interfaceAddresses.size());
            leg.record.routesAdded.reserve(leg.record.plan.routes.size());
            legs_.push_back(std::move(leg));
        }
        for (const auto& leg : legs_) {
            if (!leg.record.plan.userspaceEndpointLease) continue;
            const auto key = *leg.record.plan.userspaceEndpointLease;
            const Leg* lease = findLeg(key);
            const auto references = std::ranges::count_if(legs_, [key](const Leg& item) {
                return item.record.plan.userspaceEndpointLease == key;
            });
            if (lease == nullptr || references != 1 ||
                lease->record.plan.role != WindowsWireGuardNetworkPlanRole::UserspaceEndpoint ||
                lease->record.plan.endpoint != leg.record.plan.endpoint ||
                lease->record.plan.endpointTcp != leg.record.plan.endpointTcp) {
                legs_.clear();
                return;
            }
        }
        journalHealthy_ = true;
    } catch (...) {
        legs_.clear();
        journalHealthy_ = false;
    }
}

WindowsWireGuardNetworkPolicy::Leg* WindowsWireGuardNetworkPolicy::findLeg(
    const std::uint64_t interfaceLuid) noexcept
{
    const auto found = std::ranges::find(
        legs_, interfaceLuid, [](const Leg& leg) {
            return leg.record.interfaceLuid;
        });
    return found == legs_.end() ? nullptr : &*found;
}

const WindowsWireGuardNetworkPolicy::Leg*
WindowsWireGuardNetworkPolicy::findLeg(
    const std::uint64_t interfaceLuid) const noexcept
{
    const auto found = std::ranges::find(
        legs_, interfaceLuid, [](const Leg& leg) {
            return leg.record.interfaceLuid;
        });
    return found == legs_.end() ? nullptr : &*found;
}

bool WindowsWireGuardNetworkPolicy::anyRecoveredLocked() const noexcept
{
    return std::ranges::any_of(
        legs_, [](const Leg& leg) { return leg.recovered || leg.replacementDebt; });
}

bool WindowsWireGuardNetworkPolicy::leaseReferencedLocked(const std::uint64_t leaseLuid) const noexcept
{
    return std::ranges::any_of(legs_, [leaseLuid](const Leg& leg) {
        return leg.record.plan.userspaceEndpointLease == leaseLuid;
    });
}

bool WindowsWireGuardNetworkPolicy::userspaceLeaseObservedLocked(const Leg& leg) const
{
    const auto key = leg.record.plan.role == WindowsWireGuardNetworkPlanRole::UserspaceEndpoint
        ? leg.record.interfaceLuid : leg.record.plan.userspaceEndpointLease.value_or(0U);
    const Leg* lease = findLeg(key);
    return lease != nullptr && !lease->cleanupRequired && !lease->replacementDebt &&
        lease->record.plan.role == WindowsWireGuardNetworkPlanRole::UserspaceEndpoint &&
        lease->record.plan.endpoint == leg.record.plan.endpoint &&
        lease->record.plan.endpointTcp == leg.record.plan.endpointTcp &&
        prepared(*lease) &&
        (applicationBoundXrayLease(key, lease->record.plan.endpointTcp)
            ? api_->observeUserspaceLeakGuard(key, lease->record.plan.endpoint, true)
            : api_->observeEndpointOnlyLeakGuard(key, lease->record.plan.endpoint, lease->record.plan.endpointTcp)) &&
        api_->observePhysicalEndpointRoute(*lease->record.plan.physicalHostRoute);
}

bool WindowsWireGuardNetworkPolicy::lanEndpointSelectedLocked(const WireGuardIpAddress& address) const
{
    const auto inverseLeg = std::ranges::find_if(legs_, [](const Leg& leg) {
        return leg.record.plan.inverseMode && !leg.record.plan.lanOnly;
    });
    if (inverseLeg == legs_.end()) return false;
    const auto policy = splitTunnel_->snapshot();
    auto selected = inverseStaticPrefixes(policy);
    if (policy.applicationsMode != SplitTunnelMode::Include)
        for (const auto& prefix : inverseLeg->record.plan.routes) appendInversePrefix(selected, prefix);
    {
        const std::lock_guard inverseLock(inverseMutex_);
        for (const auto& prefix : inverseLearnedPrefixes_) appendInversePrefix(selected, prefix);
    }
    return std::ranges::any_of(selected, [&](const auto& prefix) {
        return inversePrefixContains(prefix, address);
    });
}

bool WindowsWireGuardNetworkPolicy::installPayloadGuardLocked(Leg& leg)
{
    const auto& plan = leg.record.plan;
    // Preparing or retiring a native transport must leave the active traffic
    // selectors alone. During suspension the old routing-rule block stays on
    // its WFP leg until the replacement commits and the old leg is released.
    if (plan.endpointOnly && !plan.userspaceEndpointLease)
        return api_->installEndpointOnlyLeakGuard(leg.record.interfaceLuid, plan.endpoint, plan.endpointTcp);
    const bool rules = !plan.lanOnly && !plan.userspaceEndpointLease && routingRules_;
    if (rules) {
        const auto now = std::chrono::steady_clock::now();
        if (std::erase_if(routingAnswers_, [now](const auto& answer) { return answer.expires <= now; }))
            routingHosts_ = projectRoutingAnswersLocked(*routingRules_, routingAnswers_);
    }
    if (!rules && !plan.lanOnly && !plan.userspaceEndpointLease && splitTunnel_ &&
        splitTunnel_->snapshot().routingRulesEnabled) return false;
    if (!plan.inverseMode && splitTunnel_ && splitTunnel_->snapshot().mode == SplitTunnelMode::Exclude &&
        !splitTunnel_->snapshot().domains.empty()) {
        if (!leg.inverseInterfaceGuid) leg.inverseInterfaceGuid = api_->routeInterfaceGuid(leg.record.interfaceLuid);
        if (!leg.inverseInterfaceGuid || api_->ownedRouteInterfaceExists(leg.record.interfaceLuid,
                *leg.inverseInterfaceGuid) != std::optional<bool>{true}) return false;
    }
    if (plan.inverseMode) {
        if (!leg.inverseInterfaceGuid) leg.inverseInterfaceGuid = api_->routeInterfaceGuid(leg.record.interfaceLuid);
        if (!leg.inverseInterfaceGuid || api_->ownedRouteInterfaceExists(leg.record.interfaceLuid,
                *leg.inverseInterfaceGuid) != std::optional<bool>{true}) return false;
        if (!isValidSplitTunnelPolicy(splitTunnel_->snapshot())) return false;
        const auto policy = splitTunnel_->snapshot();
        const auto selected = policy.applicationsMode == SplitTunnelMode::Include
            ? inverseStaticPrefixes(policy) : plan.routes;
        for (const auto& prefix : selected) {
            // A generic endpoint hole would allow selected user traffic to
            // bypass the tunnel. Refuse this conflicting entry instead.
            if (inversePrefixContains(prefix, plan.endpoint.address)) return false;
        }
        auto protectedRoutes = inverseStaticPrefixes(splitTunnel_->snapshot());
        {
            const std::lock_guard inverseLock(inverseMutex_);
            for (const auto& prefix : inverseLearnedPrefixes_) appendInversePrefix(protectedRoutes, prefix);
        }
        auto routing = protectedRoutes;
        {
            const std::lock_guard inverseLock(inverseMutex_);
            for (const auto& prefix : inverseInfrastructurePrefixes_) appendInversePrefix(routing, prefix);
        }
        appendInverseDns(routing, plan.dnsServers);
        if (policy.applicationsMode == SplitTunnelMode::Include && !inverseRoutingPublisher_) return false;
        if (inverseRoutingPublisher_ && !inverseRoutingPublisher_(routing)) return false;
        if (!api_->setInversePolicy(true, protectedRoutes)) return false;
    }
    if (plan.role == WindowsWireGuardNetworkPlanRole::Active && !plan.lanOnly) {
        if (!plan.userspaceEndpointLease && !leg.inverseInterfaceGuid)
            leg.inverseInterfaceGuid = leg.record.routeInterfaceGuid ? leg.record.routeInterfaceGuid
                : api_->routeInterfaceGuid(leg.record.interfaceLuid);
        auto lanBaseline = plan.routes;
        for (const auto& prefix : leg.userspaceCaptureRoutes) std::erase(lanBaseline, prefix);
        if (!api_->setDirectLanChoice(wireGuardValidatedRoutesExcludeLan(lanBaseline, plan.dnsServers)
                ? std::optional<WireGuardEndpoint>{plan.endpoint} : std::nullopt)) return false;
    }
    if (plan.userspaceEndpointLease) {
        return api_->installUserspaceLeakGuard(leg.record.interfaceLuid, plan.endpoint, plan.endpointOnly) &&
            api_->configureSessionIpv6Protection(leg.record.interfaceLuid, plan);
    }
    const auto luid = leg.record.interfaceLuid;
    const bool installed = plan.endpointOnly
        ? api_->installEndpointOnlyLeakGuard(luid, plan.endpoint, plan.endpointTcp)
        : api_->installLeakGuard(luid, plan.endpoint, plan.endpointTcp) &&
            api_->configureSessionIpv6Protection(luid, plan);
    if (!installed || !rules) return installed;
    if (!leg.inverseInterfaceGuid) leg.inverseInterfaceGuid = api_->routeInterfaceGuid(luid);
    if (!leg.inverseInterfaceGuid || api_->ownedRouteInterfaceExists(luid, *leg.inverseInterfaceGuid) !=
            std::optional<bool>{true}) return false;
    leg.routingRules = true;
    leg.routingBaseRoutes = plan.routes;
    RoutingFilters filters;
    if (!routingFiltersLocked(leg, *routingRules_, routingHosts_, filters.proxy, filters.block) ||
        !setRoutingFiltersLocked(leg, filters, true)) return false;
    leg.routingFilters = std::move(filters);
    return true;
}

bool WindowsWireGuardNetworkPolicy::observePayloadLocked(const Leg& leg, const bool staged) const
{
    return staged ? api_->observeStagedRoutingPayload(leg.record.interfaceLuid, leg.record.plan)
                  : api_->observe(leg.record.interfaceLuid, leg.record.plan);
}

std::vector<std::uint64_t> WindowsWireGuardNetworkPolicy::userspaceEndpointLeaseInterfaceLuids(
    const std::uint64_t leaseLuid) const noexcept
{
    try {
        const std::scoped_lock lock(mutex_);
        std::vector<std::uint64_t> luids;
        if (!journalHealthy_ || !userspaceLeaseKey(leaseLuid)) return luids;
        for (const auto& leg : legs_) {
            if (leg.record.plan.userspaceEndpointLease == leaseLuid) luids.push_back(leg.record.interfaceLuid);
        }
        std::ranges::sort(luids);
        return luids;
    } catch (...) {
        return {};
    }
}

std::optional<std::uint64_t> WindowsWireGuardNetworkPolicy::userspaceEndpointLeaseUnderlayLuid(
    const std::uint64_t leaseLuid) const noexcept
{
    try {
        const std::scoped_lock lock(mutex_);
        if (!journalHealthy_ || !userspaceLeaseKey(leaseLuid)) return std::nullopt;
        const auto* lease = findLeg(leaseLuid);
        if (!lease || lease->cleanupRequired || lease->replacementDebt ||
            lease->record.plan.role != WindowsWireGuardNetworkPlanRole::UserspaceEndpoint ||
            !lease->record.plan.physicalHostRoute || !prepared(*lease) ||
            !api_->observePhysicalEndpointRoute(*lease->record.plan.physicalHostRoute)) return std::nullopt;
        return lease->record.plan.physicalHostRoute->interfaceLuid;
    } catch (...) { return std::nullopt; }
}

bool WindowsWireGuardNetworkPolicy::prepareUserspaceEndpointLease(
    const std::uint64_t leaseLuid, const WireGuardEndpoint& endpoint, const bool endpointTcp,
    const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids)
{
    try {
        if (!userspaceLeaseKey(leaseLuid)) return false;
        WindowsWireGuardNetworkPlan plan{.endpoint = endpoint, .endpointTcp = endpointTcp,
            .endpointOnly = true, .role = WindowsWireGuardNetworkPlanRole::UserspaceEndpoint,
            .physicalHostRoute = api_->selectPhysicalEndpointUnderlay(endpoint, excludedAdapterGuids)};
        if (!planIsBounded(plan)) return false;
        const std::scoped_lock lock(mutex_);
        if (!journalHealthy_ || anyRecoveredLocked() || findLeg(leaseLuid) ||
            legs_.size() >= MaximumWindowsWireGuardNetworkLegs) return false;
        const auto physicalGuid = api_->routeInterfaceGuid(plan.physicalHostRoute->interfaceLuid);
        if (!physicalGuid) return false;
        // Normalize a positively observed old permanent row before the first
        // durable generation is published. This is metadata only: no Set/Delete.
        if (const auto existing = api_->existingPermanentPhysicalEndpointRoute(*plan.physicalHostRoute, *physicalGuid))
            plan.physicalHostRoute = *existing;
        legs_.push_back({.record = {.interfaceLuid = leaseLuid, .plan = std::move(plan),
            .routeCreationReceipts = std::vector<WindowsOwnedRouteReceipt>{},
            .routeInterfaceGuid = physicalGuid, .physicalRouteInterfaceGuid = physicalGuid}});
        Leg& lease = legs_.back();
        if (!persistCurrent(lease)) { legs_.pop_back(); return false; }
        lease.record.guardInstalled = true;
        if (!persistCurrent(lease)) { lease.record.guardInstalled = false; return false; }
        if (!(applicationBoundXrayLease(leaseLuid, endpointTcp)
                ? api_->installUserspaceLeakGuard(leaseLuid, endpoint, true)
                : api_->installEndpointOnlyLeakGuard(leaseLuid, endpoint, endpointTcp))) {
            lease.cleanupRequired = true; return false;
        }
        if (!addPhysicalRouteLocked(lease)) return false;
        if (!userspaceLeaseObservedLocked(lease)) { lease.cleanupRequired = true; return false; }
        return true;
    } catch (...) { return false; }
}

bool WindowsWireGuardNetworkPolicy::prepareUserspaceStandby(
    const std::uint64_t interfaceLuid, const WireGuardConfiguration& configuration,
    const std::uint64_t endpointLeaseLuid)
{
    const auto refused = [](const std::uint64_t stage) noexcept {
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Operation, 122U},
            {diagnostics::Field::ProbeStage, stage},
        });
        return false;
    };
    try {
        if (!userspaceNativeLuid(interfaceLuid) || !userspaceLeaseKey(endpointLeaseLuid)) return refused(1U);
        auto plan = makePayloadPlan(configuration);
        plan.endpointOnly = true;
        plan.role = WindowsWireGuardNetworkPlanRole::Standby;
        plan.userspaceEndpointLease = endpointLeaseLuid;
        const std::scoped_lock lock(mutex_);
        Leg* lease = findLeg(endpointLeaseLuid);
        if (!journalHealthy_ || anyRecoveredLocked() || lease == nullptr ||
            findLeg(interfaceLuid) || leaseReferencedLocked(endpointLeaseLuid) ||
            legs_.size() >= MaximumWindowsWireGuardNetworkLegs) return refused(2U);
        plan.endpointTcp = lease->record.plan.endpointTcp;
        if (!planIsBounded(plan) || plan.endpoint != lease->record.plan.endpoint ||
            !userspaceLeaseObservedLocked(*lease)) return refused(3U);
        auto snapshot = api_->capture(interfaceLuid);
        if (!snapshot) return refused(4U);
        legs_.push_back({.record = {.interfaceLuid = interfaceLuid,
            .plan = std::move(plan), .snapshot = std::move(*snapshot)}});
        Leg& leg = legs_.back();
        leg.record.addressesAdded.reserve(leg.record.plan.interfaceAddresses.size());
        leg.record.routesAdded.reserve(leg.record.plan.routes.size());
        if (!persistCurrent(leg)) { legs_.pop_back(); return refused(5U); }
        leg.record.guardInstalled = true;
        if (!persistCurrent(leg)) { leg.record.guardInstalled = false; return refused(6U); }
        if (!installPayloadGuardLocked(leg)) {
            leg.cleanupRequired = true; return refused(7U);
        }
        if (!(applicationBoundXrayLease(endpointLeaseLuid, leg.record.plan.endpointTcp)
                ? api_->observe(interfaceLuid, leg.record.plan)
                : api_->observeUserspaceLeakGuard(interfaceLuid, leg.record.plan.endpoint, true))) {
            leg.cleanupRequired = true; return refused(8U);
        }
        if (!userspaceLeaseObservedLocked(leg)) {
            leg.cleanupRequired = true; return refused(9U);
        }
        return true;
    } catch (...) { return refused(10U); }
}

bool WindowsWireGuardNetworkPolicy::prepare(
    const std::uint64_t interfaceLuid,
    const WireGuardConfiguration& configuration)
{
    return prepareInternal(interfaceLuid, configuration, false);
}

bool WindowsWireGuardNetworkPolicy::registerAgentManagedEndpoint(
    const std::uint64_t interfaceLuid, const WireGuardEndpoint& endpoint)
{
    try {
        const std::scoped_lock lock(mutex_);
        return registerManagedEndpointLocked(interfaceLuid, endpoint);
    } catch (...) { return managedAwgPolicyFailure(3000U); }
}

bool WindowsWireGuardNetworkPolicy::registerAgentManagedRecoveryEndpoint(const std::uint64_t luid,
    const WireGuardConfiguration& configuration, const bool durablePermitReceipt, const std::array<std::uint8_t, 16U>& expectedAdapterGuid)
{
    try {
        const std::scoped_lock lock(mutex_);
        return registerManagedEndpointLocked(luid, configuration.peer.endpoint, &configuration, durablePermitReceipt, &expectedAdapterGuid);
    } catch (...) { return false; }
}

std::optional<WindowsLanUnderlayRoute> WindowsWireGuardNetworkPolicy::unownedLegacyManagedRoute(
    const std::uint64_t luid) const noexcept
{
    try {
        const std::scoped_lock lock(mutex_);
        const auto* leg = findLeg(luid);
        return leg && leg->record.routeCreationReceipts &&
            leg->record.physicalRouteCreationReceipt == WindowsOwnedRouteReceipt::LegacyUnowned
            ? leg->record.plan.physicalHostRoute : std::nullopt;
    } catch (...) { return std::nullopt; }
}

bool WindowsWireGuardNetworkPolicy::registerManagedEndpointLocked(const std::uint64_t interfaceLuid,
    const WireGuardEndpoint& endpoint, const WireGuardConfiguration* legacyConfiguration, const bool durablePermitReceipt,
    const std::array<std::uint8_t, 16U>* expectedAdapterGuid)
{
        Leg* leg = findLeg(interfaceLuid);
        // A recovered leg may be registered solely for exact cleanup, but a
        // different endpoint must never reclassify a durable generation.
        if (!(interfaceLuid != 0U && endpoint.port != 0U &&
            isValidWireGuardEndpointAddress(endpoint.address) &&
            (leg == nullptr || leg->record.plan.endpoint == endpoint) &&
            api_->registerAgentManagedEndpoint(interfaceLuid, endpoint))) return managedAwgPolicyFailure(3001U);
        if (leg && !leg->record.routeCreationReceipts) {
            const auto expected = legacyConfiguration ? makePayloadPlan(*legacyConfiguration) : WindowsWireGuardNetworkPlan{};
            const auto& old = leg->record;
            // The protected managed phase receipt plus the matching fully
            // completed policy is positive .91 creation proof: AlreadyExists
            // could never reach either committed payload or ready standby.
            const bool exactOwnedAdapter = expectedAdapterGuid &&
                api_->ownedRouteInterfaceExists(interfaceLuid, *expectedAdapterGuid) == std::optional<bool>{true};
            const bool proven = legacyConfiguration &&
                old.plan.endpoint == expected.endpoint && old.plan.routes == expected.routes &&
                old.plan.interfaceAddresses == expected.interfaceAddresses && old.plan.dnsServers == expected.dnsServers &&
                old.plan.mtu == expected.mtu && (exactOwnedAdapter || (durablePermitReceipt && (old.committed ||
                    (old.plan.role == WindowsWireGuardNetworkPlanRole::Standby && prepared(*leg)))));
            auto next = leg->record;
            next.routeInterfaceGuid = expectedAdapterGuid ? std::optional<WindowsRouteInterfaceGuid>{*expectedAdapterGuid}
                : api_->routeInterfaceGuid(interfaceLuid);
            if (!next.routeInterfaceGuid) return managedAwgPolicyFailure(3002U);
            next.routeCreationReceipts.emplace(next.routesAdded.size(), proven ? WindowsOwnedRouteReceipt::Created : WindowsOwnedRouteReceipt::Pending);
            // .91 did not persist the physical interface GUID. Even completed
            // phase proof cannot grant deletion authority after LUID reuse.
            if (next.physicalHostRouteAdded) next.physicalRouteCreationReceipt = WindowsOwnedRouteReceipt::LegacyUnowned;
            if (!proven) next.committed = false;
            if (!persistNext(*leg, std::move(next))) return managedAwgPolicyFailure(3003U);
        }
        if (leg && leg->record.routeCreationReceipts) {
            if (expectedAdapterGuid && leg->record.routeInterfaceGuid != std::optional<WindowsRouteInterfaceGuid>{*expectedAdapterGuid}) return managedAwgPolicyFailure(3004U);
            if (leg->record.physicalHostRouteAdded && leg->record.physicalRouteInterfaceGuid) {
                const auto owned = api_->ownedRouteInterfaceExists(leg->record.plan.physicalHostRoute->interfaceLuid,
                    *leg->record.physicalRouteInterfaceGuid);
                if (!owned) return managedAwgPolicyFailure(3005U);
                if (!*owned) {
                    auto next = leg->record;
                    next.physicalRouteCreationReceipt = WindowsOwnedRouteReceipt::LegacyUnowned;
                    next.committed = false;
                    if (!persistNext(*leg, std::move(next))) return managedAwgPolicyFailure(3006U);
                }
            }
        }
        if (!contains(managedEndpointLuids_, interfaceLuid)) managedEndpointLuids_.push_back(interfaceLuid);
        return true;
}

bool WindowsWireGuardNetworkPolicy::prepareStandby(
    const std::uint64_t interfaceLuid,
    const WireGuardConfiguration& configuration,
    const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids)
{
    return prepareStandbyInternal(interfaceLuid, configuration, excludedAdapterGuids, false);
}

bool WindowsWireGuardNetworkPolicy::prepareOwnedStandby(const std::uint64_t interfaceLuid,
    const WireGuardConfiguration& configuration,
    const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids)
{
    if (api_->supportsStandbyProbeGuard()) {
        bool managed = false;
        {
            const std::scoped_lock lock(mutex_);
            if (findLeg(interfaceLuid)) return false;
            managed = contains(managedEndpointLuids_, interfaceLuid);
        }
        if (prepareProbeStandby(interfaceLuid, configuration, excludedAdapterGuids)) return true;
        // Preserve authenticated transport-only standby if probe isolation or
        // the losing route cannot be installed. Never mask cleanup debt.
        if (!release(interfaceLuid) || (managed &&
                !registerAgentManagedEndpoint(interfaceLuid, configuration.peer.endpoint))) return false;
    }
    return prepareStandbyInternal(interfaceLuid, configuration, excludedAdapterGuids, true);
}

bool WindowsWireGuardNetworkPolicy::retireStandbyProbePayload(const std::uint64_t interfaceLuid,
    const WireGuardConfiguration& configuration,
    const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids)
{
    try {
        {
            const std::scoped_lock lock(mutex_);
            auto* leg = findLeg(interfaceLuid);
            if (!journalHealthy_ || anyRecoveredLocked() || !leg ||
                leg->record.plan.role != WindowsWireGuardNetworkPlanRole::ProbeStandby ||
                leg->record.plan.endpoint != configuration.peer.endpoint) return false;
            const bool managed = contains(managedEndpointLuids_, interfaceLuid);
            if (!releaseLocked(*leg) || (managed &&
                    !registerManagedEndpointLocked(interfaceLuid, configuration.peer.endpoint))) return false;
        }
        return prepareStandbyInternal(interfaceLuid, configuration, excludedAdapterGuids, true);
    } catch (...) { return false; }
}

bool WindowsWireGuardNetworkPolicy::prepareStandbyInternal(const std::uint64_t interfaceLuid,
    const WireGuardConfiguration& configuration,
    const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids, const bool exactOwnership)
{
    try {
        auto plan = makePayloadPlan(configuration);
        plan.endpointOnly = true;
        plan.role = WindowsWireGuardNetworkPlanRole::Standby;
        plan.physicalHostRoute =
            api_->selectPhysicalEndpointUnderlay(plan.endpoint, excludedAdapterGuids);
        if (interfaceLuid == 0U || !planIsBounded(plan)) {
            return managedAwgPolicyFailure(3007U);
        }
        std::scoped_lock lock(mutex_);
        if (!journalHealthy_ || anyRecoveredLocked() || findLeg(interfaceLuid) ||
            legs_.size() >= MaximumWindowsWireGuardNetworkLegs) {
            return managedAwgPolicyFailure(3008U);
        }
        auto snapshot = api_->capture(interfaceLuid);
        if (!snapshot.has_value()) {
            return managedAwgPolicyFailure(3009U);
        }
        legs_.push_back({.record = {.interfaceLuid = interfaceLuid,
            .plan = std::move(plan), .snapshot = std::move(*snapshot)}});
        Leg& leg = legs_.back();
        leg.record.addressesAdded.reserve(leg.record.plan.interfaceAddresses.size());
        if (exactOwnership || contains(managedEndpointLuids_, interfaceLuid)) {
            leg.record.routeCreationReceipts.emplace();
            leg.record.routeInterfaceGuid = api_->routeInterfaceGuid(interfaceLuid);
            if (!leg.record.routeInterfaceGuid) { legs_.pop_back(); return managedAwgPolicyFailure(3010U); }
        }
        if (!persistCurrent(leg)) { legs_.pop_back(); return managedAwgPolicyFailure(3011U); }

        leg.record.guardInstalled = true;
        if (!persistCurrent(leg)) { leg.record.guardInstalled = false; return managedAwgPolicyFailure(3012U); }
        const bool installed = exactOwnership
            ? api_->installStandbyTransportGuard(interfaceLuid, leg.record.plan.endpoint,
                leg.record.plan.physicalHostRoute->interfaceLuid)
            : installPayloadGuardLocked(leg);
        if (!installed) {
            leg.cleanupRequired = true; return managedAwgPolicyFailure(3013U);
        }
        if (!addPhysicalRouteLocked(leg)) return managedAwgPolicyFailure(3014U);
        if (!api_->observeEndpointOnlyLeakGuard(
                interfaceLuid, leg.record.plan.endpoint) ||
            !api_->observePhysicalEndpointRoute(
                *leg.record.plan.physicalHostRoute)) {
            leg.cleanupRequired = true; return managedAwgPolicyFailure(3015U);
        }
        return true;
    } catch (...) { return managedAwgPolicyFailure(3016U); }
}

bool WindowsWireGuardNetworkPolicy::standbyProbeActiveRoutesPreferredLocked(
    const std::uint64_t probeLuid, const std::vector<WireGuardIpPrefix>& routes) const
{
    return std::ranges::any_of(legs_, [&](const auto& active) {
        return active.record.interfaceLuid != probeLuid && !active.cleanupRequired &&
            !active.replacementDebt && !active.recovered && !active.suspensionPending &&
            active.record.plan.role == WindowsWireGuardNetworkPlanRole::Active &&
            !active.record.plan.endpointOnly && active.record.committed && prepared(active) &&
            std::ranges::all_of(routes, [&](const auto& route) {
                return contains(active.record.plan.routes, route) && contains(active.record.routesAdded, route);
            }) && observePayloadLocked(active) &&
            api_->standbyProbeActiveRoutesPreferred(active.record.interfaceLuid, probeLuid, routes);
    });
}

bool WindowsWireGuardNetworkPolicy::prepareProbeStandby(
    const std::uint64_t interfaceLuid, const WireGuardConfiguration& configuration,
    const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids)
{
    try {
        auto plan = makeProbePayloadPlan(configuration);
        plan.physicalHostRoute = api_->selectPhysicalEndpointUnderlay(plan.endpoint, excludedAdapterGuids);
        if (!interfaceLuid || !planIsBounded(plan)) return managedAwgPolicyFailure(3017U);
        std::scoped_lock lock(mutex_);
        if (!journalHealthy_ || anyRecoveredLocked() || findLeg(interfaceLuid) ||
            legs_.size() >= MaximumWindowsWireGuardNetworkLegs) return managedAwgPolicyFailure(3018U);
        const auto safeFamily = [&](const WireGuardAddressFamily family) {
            return std::ranges::any_of(plan.routes, [family](const auto& route) {
                return route.address.family == family;
            }) && api_->standbyProbeRouteSafe(interfaceLuid, family);
        };
        const bool ipv4 = safeFamily(WireGuardAddressFamily::Ipv4);
        const bool ipv6 = safeFamily(WireGuardAddressFamily::Ipv6);
        auto admittedAddresses = plan.interfaceAddresses;
        std::erase_if(admittedAddresses, [&](const auto& address) {
            return address.address.family == WireGuardAddressFamily::Ipv4 ? !ipv4 : !ipv6;
        });
        restrictWindowsWireGuardProbeFamilies(plan, admittedAddresses);
        if (!planIsBounded(plan)) return managedAwgPolicyFailure(3020U);
        if (plan.inverseMode && !standbyProbeActiveRoutesPreferredLocked(interfaceLuid, plan.routes))
            return managedAwgPolicyFailure(3019U);
        auto snapshot = api_->capture(interfaceLuid);
        const auto guid = api_->routeInterfaceGuid(interfaceLuid);
        if (!snapshot || !guid) return managedAwgPolicyFailure(3021U);
        Leg fresh{.record = {.interfaceLuid = interfaceLuid, .plan = std::move(plan),
            .snapshot = std::move(*snapshot)}};
        fresh.record.routeCreationReceipts.emplace();
        fresh.record.routeInterfaceGuid = guid;
        if (fresh.record.plan.inverseMode) fresh.inverseInterfaceGuid = guid;
        fresh.record.addressesAdded.reserve(fresh.record.plan.interfaceAddresses.size());
        legs_.reserve(MaximumWindowsWireGuardNetworkLegs);
        legs_.push_back(std::move(fresh));
        Leg& leg = legs_.back();
        if (!persistCurrent(leg)) { legs_.pop_back(); return managedAwgPolicyFailure(3022U); }
        leg.record.guardInstalled = true;
        if (!persistCurrent(leg)) { leg.record.guardInstalled = false; return managedAwgPolicyFailure(3023U); }
        if (!api_->installStandbyProbeGuard(interfaceLuid, leg.record.plan.endpoint,
                leg.record.plan.physicalHostRoute->interfaceLuid, leg.record.plan.dnsServers) ||
            !addPhysicalRouteLocked(leg) ||
            !applyInterfaceConfigurationLocked(leg, false)) {
            leg.cleanupRequired = true; return managedAwgPolicyFailure(3024U);
        }
        const auto probeRoutes = leg.record.plan.routes;
        for (const auto& route : probeRoutes)
            if (!addPayloadRouteLocked(leg, route)) return managedAwgPolicyFailure(3025U);
        // DNS is deliberately not published to the system resolver. The
        // independent probe supplies these signed servers to its bound resolver.
        // The WG adapter is still Down here. Its stack-owned address state
        // can be Deprecated despite the requested Preferred state and
        // infinite lifetimes. Preparation must not claim readiness before
        // WindowsWireGuardNtAdapter raises the adapter and calls the full,
        // Preferred-only observeStandby. Keep the ownership, physical route
        // and losing-default proofs on both sides of the guarded writes.
        if (api_->ownedRouteInterfaceExists(interfaceLuid, *guid) != std::optional<bool>{true} ||
            !api_->observePhysicalEndpointRoute(*leg.record.plan.physicalHostRoute) ||
            (leg.record.plan.inverseMode && !standbyProbeActiveRoutesPreferredLocked(interfaceLuid, probeRoutes)) ||
            std::ranges::any_of(probeRoutes, [&](const auto& route) {
                return !api_->standbyProbeRouteSafe(interfaceLuid, route.address.family);
            })) {
            leg.cleanupRequired = true; return managedAwgPolicyFailure(3026U);
        }
        leg.record.committed = true;
        if (!persistCurrent(leg)) {
            leg.cleanupRequired = true; return managedAwgPolicyFailure(3027U);
        }
        return true;
    } catch (...) { return managedAwgPolicyFailure(3028U); }
}

bool WindowsWireGuardNetworkPolicy::promoteStandby(
    const std::uint64_t interfaceLuid,
    const WireGuardConfiguration& configuration)
{
    return promoteStandbyInternal(interfaceLuid, configuration, false);
}

bool WindowsWireGuardNetworkPolicy::promoteStandbyAdoptingAddresses(
    const std::uint64_t interfaceLuid, const WireGuardConfiguration& configuration)
{
    return promoteStandbyInternal(interfaceLuid, configuration, true);
}

bool WindowsWireGuardNetworkPolicy::promoteStandbyInternal(
    const std::uint64_t interfaceLuid, const WireGuardConfiguration& configuration,
    const bool adoptExistingAddresses)
{
    const auto failed = [](const std::uint64_t stage) {
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Operation, 115U},
            {diagnostics::Field::ProbeStage, stage},
        });
        return false;
    };
    try {
        auto activePlan = makePayloadPlan(configuration);
        std::scoped_lock lock(mutex_);
        if (api_->routingRulesPublicationStopped()) return false;
        Leg* found = findLeg(interfaceLuid);
        if (!journalHealthy_ || anyRecoveredLocked() || found == nullptr ||
            found->cleanupRequired ||
            (found->record.plan.role != WindowsWireGuardNetworkPlanRole::Standby &&
             found->record.plan.role != WindowsWireGuardNetworkPlanRole::ProbeStandby) ||
            !prepared(*found) ||
            (adoptExistingAddresses && !found->record.plan.userspaceEndpointLease) ||
            (found->record.plan.userspaceEndpointLease
                ? !userspaceLeaseObservedLocked(*found)
                : !found->record.physicalHostRouteAdded)) {
            return failed(0U);
        }
        Leg& leg = *found;
        const auto& standbyPlan = leg.record.plan;
        const bool diagnosticPayload = standbyPlan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby;
        const bool suspendedActive = diagnosticPayload && hasSuspendedActive(interfaceLuid);
        auto expected = diagnosticPayload ? makeProbePayloadPlan(configuration) : activePlan;
        if (diagnosticPayload) restrictWindowsWireGuardProbeFamilies(expected, standbyPlan.interfaceAddresses);
        // Learned inverse selectors can change after the old payload retires.
        // The isolated rows remain frozen; the full new active plan is used at commit.
        if (standbyPlan.endpoint != expected.endpoint || standbyPlan.interfaceAddresses != expected.interfaceAddresses ||
            standbyPlan.dnsServers != expected.dnsServers || standbyPlan.mtu != expected.mtu ||
            standbyPlan.inverseMode != expected.inverseMode ||
            (!(suspendedActive && standbyPlan.inverseMode) && standbyPlan.routes != expected.routes)) return failed(0U);
        activePlan.physicalHostRoute = leg.record.plan.physicalHostRoute;
        activePlan.userspaceEndpointLease = leg.record.plan.userspaceEndpointLease;
        activePlan.endpointTcp = leg.record.plan.endpointTcp;
        const bool stageBeforeGrant = leg.record.plan.userspaceEndpointLease
            ? applicationBoundXrayLease(*leg.record.plan.userspaceEndpointLease, leg.record.plan.endpointTcp)
            : leg.record.routeCreationReceipts.has_value();
        if (diagnosticPayload && (!suspendedActive || !leg.record.routeInterfaceGuid ||
            !api_->observePromotingStandbyProbe(interfaceLuid, leg.record.plan, *leg.record.routeInterfaceGuid) ||
            !rollbackLocked(leg, WindowsRouteReason::PromoteProbe) || !removeInterfaceConfigurationLocked(leg, false))) {
            leg.cleanupRequired = true; return failed(11U);
        }
        auto next = leg.record;
        next.plan = std::move(activePlan);
        if (!persistNext(leg, std::move(next))) {
            return failed(1U);
        }
        if (!stageBeforeGrant && !installPayloadGuardLocked(leg)) {
            leg.cleanupRequired = true; return failed(2U);
        }
        if (diagnosticPayload && !addPhysicalRouteLocked(leg)) return failed(12U);
        if (!applyInterfaceConfigurationLocked(leg, adoptExistingAddresses)) {
            return failed(3U);
        }
        const auto payloadRoutes = leg.record.plan.routes;
        for (const auto& route : payloadRoutes) {
            if (!addPayloadRouteLocked(leg, route)) return failed(5U);
        }
        // A reserve source address must never match an active WFP permit
        // while its destinations can still select the underlay.
        if (stageBeforeGrant && !installPayloadGuardLocked(leg)) {
            leg.cleanupRequired = true; return failed(2U);
        }
        if (diagnosticPayload && !api_->removeStandbyProbeGuard(interfaceLuid)) {
            leg.cleanupRequired = true; return failed(13U);
        }
        if (!leg.record.plan.inverseMode) {
            leg.record.dnsChanged = true;
            if (!persistCurrent(leg)) { leg.record.dnsChanged = false; return failed(6U); }
            if (!api_->setDns(interfaceLuid, leg.record.plan.dnsServers)) {
                leg.cleanupRequired = true; return failed(7U);
            }
        }
        leg.record.committed = true;
        if (!persistCurrent(leg)) {
            leg.record.committed = false; leg.cleanupRequired = true; return failed(8U);
        }
        const bool bypassAcquired = applyBypassLocked(interfaceLuid);
        const bool domainBypassRequired = splitTunnel_ && splitTunnel_->snapshot().mode == SplitTunnelMode::Exclude &&
            !splitTunnel_->snapshot().domains.empty();
        if ((!bypassAcquired && (domainBypassRequired || leg.routingRules)) || (leg.record.plan.userspaceEndpointLease && (!bypassAcquired ||
            !userspaceLeaseObservedLocked(leg) || !observePayloadLocked(leg)))) {
            (void)releaseBypassLocked(interfaceLuid);
            leg.cleanupRequired = true; return failed(9U);
        }
        for (auto& prior : legs_) {
            if (&prior == &leg || !prior.routingRules ||
                prior.record.plan.role != WindowsWireGuardNetworkPlanRole::SuspendedActive) continue;
            // Keep the old restrictive rules through the handover gap.
            // Retire them once the new payload is verified, even if removal
            // of the old endpoint-only adapter is deferred.
            if (!setRoutingFiltersLocked(prior, {}, false)) return failed(14U);
            prior.routingRules = false;
            prior.routingBaseRoutes.clear();
            prior.routingFilters = {};
        }
        return true;
    } catch (...) { return failed(10U); }
}

bool WindowsWireGuardNetworkPolicy::suspendActive(
    const std::uint64_t interfaceLuid) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        Leg* found = findLeg(interfaceLuid);
        if (!journalHealthy_ || anyRecoveredLocked() || found == nullptr ||
            found->cleanupRequired ||
            found->record.plan.role != WindowsWireGuardNetworkPlanRole::Active ||
            found->record.plan.endpointOnly || !found->record.committed) {
            return false;
        }
        found->suspensionPending = true;
        const auto& oldPlan = found->record.plan;
        const bool endpointGuardInstalled = oldPlan.userspaceEndpointLease
            ? api_->installUserspaceLeakGuard(interfaceLuid, oldPlan.endpoint, true)
            : api_->installEndpointOnlyLeakGuard(interfaceLuid, oldPlan.endpoint, oldPlan.endpointTcp);
        if (!endpointGuardInstalled) return false;
        if (!rollbackLocked(*found, WindowsRouteReason::SuspendActive) ||
            !removeInterfaceConfigurationLocked(
                *found, interfaceVanishedLocked(interfaceLuid))) {
            return false;
        }
        auto next = found->record;
        if (next.plan.routingBaseRouteCount) {
            next.plan.routes.resize(next.plan.routingBaseRouteCount);
            next.plan.routingBaseRouteCount = 0U;
        }
        next.plan.endpointOnly = true;
        next.plan.role = WindowsWireGuardNetworkPlanRole::SuspendedActive;
        // The host route belongs to the immutable journal generation even
        // while its native row is absent. Resume must restore this exact row.
        next.physicalHostRouteAdded = false;
        if (!persistNext(*found, std::move(next))) {
            return false;
        }
        if (!(found->record.plan.userspaceEndpointLease
                ? userspaceLeaseObservedLocked(*found) &&
                    api_->observeUserspaceLeakGuard(interfaceLuid, found->record.plan.endpoint, true)
                : api_->observeEndpointOnlyLeakGuard(interfaceLuid, found->record.plan.endpoint))) {
            found->cleanupRequired = true; return false;
        }
        found->suspensionPending = false;
        return true;
    } catch (...) { return false; }
}

bool WindowsWireGuardNetworkPolicy::resumeActive(
    const std::uint64_t interfaceLuid,
    const WireGuardConfiguration& configuration)
{
    try {
        auto activePlan = makePayloadPlan(configuration);
        std::scoped_lock lock(mutex_);
        Leg* found = findLeg(interfaceLuid);
        if (found && found->record.plan.userspaceEndpointLease) {
            for (const auto& prefix : found->userspaceCaptureRoutes) appendInversePrefix(activePlan.routes, prefix);
        }
        if (!journalHealthy_ || anyRecoveredLocked() || found == nullptr ||
            (!found->suspensionPending &&
             found->record.plan.role != WindowsWireGuardNetworkPlanRole::SuspendedActive) ||
            (found->record.plan.role != WindowsWireGuardNetworkPlanRole::Active &&
             found->record.plan.role != WindowsWireGuardNetworkPlanRole::SuspendedActive) ||
            found->record.plan.endpoint != activePlan.endpoint ||
            found->record.plan.interfaceAddresses != activePlan.interfaceAddresses ||
            found->record.plan.dnsServers != activePlan.dnsServers ||
            !std::ranges::equal(found->record.plan.baseRoutes(), activePlan.routes) ||
            found->record.plan.mtu != activePlan.mtu ||
            (found->record.plan.userspaceEndpointLease && !userspaceLeaseObservedLocked(*found))) {
            return false;
        }
        found->suspensionPending = true;
        // Reconcile partial native removals and failed checkpoints before
        // applying anything. Cleanup APIs are exact and idempotent; the global
        // block remains installed throughout both reconciliation and restore.
        if (!rollbackLocked(*found, WindowsRouteReason::ResumeReconcile) ||
            !removeInterfaceConfigurationLocked(*found, false)) {
            found->cleanupRequired = true;
            return false;
        }
        auto suspended = found->record;
        if (suspended.plan.routingBaseRouteCount) {
            suspended.plan.routes.resize(suspended.plan.routingBaseRouteCount);
            suspended.plan.routingBaseRouteCount = 0U;
        }
        suspended.plan.endpointOnly = true;
        suspended.plan.role = WindowsWireGuardNetworkPlanRole::SuspendedActive;
        if (!persistNext(*found, std::move(suspended))) {
            found->cleanupRequired = true;
            return false;
        }
        activePlan.physicalHostRoute = found->record.plan.physicalHostRoute;
        activePlan.userspaceEndpointLease = found->record.plan.userspaceEndpointLease;
        activePlan.endpointTcp = found->record.plan.endpointTcp;
        auto next = found->record;
        next.plan = std::move(activePlan);
        if (!persistNext(*found, std::move(next))) {
            return false;
        }
        const bool stageBeforeGrant = found->record.plan.userspaceEndpointLease &&
            applicationBoundXrayLease(*found->record.plan.userspaceEndpointLease, found->record.plan.endpointTcp);
        if (!stageBeforeGrant && !installPayloadGuardLocked(*found)) {
            found->cleanupRequired = true; return false;
        }
        if (found->record.plan.physicalHostRoute) {
            if (!addPhysicalRouteLocked(*found)) return false;
            if (!api_->observePhysicalEndpointRoute(
                    *found->record.plan.physicalHostRoute)) {
                found->cleanupRequired = true;
                return false;
            }
        }
        if (!applyInterfaceConfigurationLocked(*found, false)) {
            return false;
        }
        const auto payloadRoutes = found->record.plan.routes;
        for (const auto& route : payloadRoutes) {
            if (!addPayloadRouteLocked(*found, route)) return false;
        }
        if (stageBeforeGrant && !installPayloadGuardLocked(*found)) {
            found->cleanupRequired = true; return false;
        }
        found->record.dnsChanged = !found->record.plan.inverseMode;
        if (!persistCurrent(*found)) { found->record.dnsChanged = false; return false; }
        if (!found->record.plan.inverseMode && !api_->setDns(interfaceLuid, found->record.plan.dnsServers)) {
            found->cleanupRequired = true; return false;
        }
        found->record.committed = true;
        if (!persistCurrent(*found)) {
            found->record.committed = false; found->cleanupRequired = true; return false;
        }
        const bool bypassAcquired = applyBypassLocked(interfaceLuid);
        const bool domainBypassRequired = splitTunnel_ && splitTunnel_->snapshot().mode == SplitTunnelMode::Exclude &&
            !splitTunnel_->snapshot().domains.empty();
        if ((!bypassAcquired && (domainBypassRequired || found->routingRules)) || (found->record.plan.userspaceEndpointLease &&
                (!bypassAcquired || !userspaceLeaseObservedLocked(*found))) ||
            !observePayloadLocked(*found)) {
            (void)releaseBypassLocked(interfaceLuid);
            found->cleanupRequired = true;
            return false;
        }
        found->cleanupRequired = false;
        found->suspensionPending = false;
        return true;
    } catch (...) { return false; }
}

bool WindowsWireGuardNetworkPolicy::observeStandby(
    const std::uint64_t interfaceLuid,
    const WireGuardConfiguration& configuration)
{
    try {
        std::scoped_lock lock(mutex_);
        const auto plan = makePayloadPlan(configuration);
        const Leg* leg = findLeg(interfaceLuid);
        const WindowsRouteDiagnosticScope routeScope(WindowsRouteReason::NativeObservation,
            leg ? leg->diagnosticGeneration : 0U, 0U, true);
        if (leg && leg->record.plan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby) {
            auto expected = makeProbePayloadPlan(configuration);
            const bool suspendedActive = hasSuspendedActive(interfaceLuid);
            expected.physicalHostRoute = leg->record.plan.physicalHostRoute;
            restrictWindowsWireGuardProbeFamilies(expected, leg->record.plan.interfaceAddresses);
            if (suspendedActive && expected.inverseMode) expected.routes = leg->record.plan.routes;
            if (!journalHealthy_ || anyRecoveredLocked() || leg->cleanupRequired ||
                leg->record.plan != expected || !prepared(*leg)) return false;
            if (suspendedActive) return leg->record.routeInterfaceGuid &&
                api_->observePromotingStandbyProbe(interfaceLuid, expected, *leg->record.routeInterfaceGuid);
            if (expected.inverseMode && !standbyProbeActiveRoutesPreferredLocked(interfaceLuid, expected.routes)) return false;
            return api_->observe(interfaceLuid, expected);
        }
        return journalHealthy_ && !anyRecoveredLocked() && leg != nullptr &&
            !leg->cleanupRequired && prepared(*leg) &&
            leg->record.plan.role == WindowsWireGuardNetworkPlanRole::Standby &&
            leg->record.plan.endpointOnly &&
            leg->record.plan.endpoint == plan.endpoint &&
            leg->record.plan.interfaceAddresses == plan.interfaceAddresses &&
            leg->record.plan.dnsServers == plan.dnsServers &&
            leg->record.plan.routes == plan.routes &&
            leg->record.plan.mtu == plan.mtu &&
            leg->record.guardInstalled &&
            (leg->record.plan.userspaceEndpointLease
                ? userspaceLeaseObservedLocked(*leg) &&
                    api_->observeUserspaceLeakGuard(interfaceLuid, leg->record.plan.endpoint, true)
                : api_->observeEndpointOnlyLeakGuard(interfaceLuid, leg->record.plan.endpoint) &&
                    api_->observePhysicalEndpointRoute(*leg->record.plan.physicalHostRoute) &&
                    (!leg->record.routeCreationReceipts || api_->observe(interfaceLuid, leg->record.plan)));
    } catch (...) { return false; }
}

bool WindowsWireGuardNetworkPolicy::prepareAdoptingAddresses(
    const std::uint64_t interfaceLuid,
    const WireGuardConfiguration& configuration)
{
    return prepareInternal(interfaceLuid, configuration, true);
}

bool WindowsWireGuardNetworkPolicy::prepareAdoptingAddresses(const std::uint64_t interfaceLuid,
    const WireGuardConfiguration& configuration, const bool endpointTcp)
{
    return prepareInternal(interfaceLuid, configuration, true, false, endpointTcp);
}

bool WindowsWireGuardNetworkPolicy::prepareLanAdoptingAddresses(
    const std::uint64_t interfaceLuid, const WireGuardConfiguration& configuration, const bool endpointTcp,
    std::optional<WireGuardIpAddress> lanGateway, const bool viaPrimary)
{
    return prepareInternal(interfaceLuid, configuration, true, true, endpointTcp, lanGateway, viaPrimary);
}

bool WindowsWireGuardNetworkPolicy::prepareLanPrimaryEndpoint(const std::uint64_t bootstrapLuid,
    const WireGuardEndpoint& endpoint, const std::vector<WireGuardIpPrefix>& routes, const bool endpointTcp)
{
    try {
        std::scoped_lock lock(mutex_);
        if (bootstrapLuid != WindowsOpenVpnLanBootstrapLuid || !journalHealthy_ || anyRecoveredLocked() ||
            findLeg(bootstrapLuid) || legs_.size() >= MaximumWindowsWireGuardNetworkLegs) return false;
        WindowsWireGuardNetworkPlan plan{.endpoint = endpoint, .routes = routes,
            .lanOnly = true, .endpointTcp = endpointTcp, .endpointOnly = true, .viaPrimary = true};
        if (!planIsBounded(plan)) return false;
        legs_.push_back({.record = {.interfaceLuid = bootstrapLuid, .plan = std::move(plan)}});
        auto& leg = legs_.back();
        if (!persistCurrent(leg)) { legs_.pop_back(); return false; }
        leg.record.guardInstalled = true;
        if (!persistCurrent(leg)) { leg.record.guardInstalled = false; return false; }
        if (!api_->installLanLeakGuard(bootstrapLuid, leg.record.plan) ||
            !api_->observe(bootstrapLuid, leg.record.plan)) { leg.cleanupRequired = true; return false; }
        leg.record.committed = true;
        if (!persistCurrent(leg)) { leg.record.committed = false; leg.cleanupRequired = true; return false; }
        return true;
    } catch (...) { return false; }
}

std::optional<WindowsLanUnderlayRoute> WindowsWireGuardNetworkPolicy::prepareLanEndpoint(
    const std::uint64_t bootstrapLuid, const WireGuardEndpoint& endpoint,
    const std::vector<WireGuardIpPrefix>& routes, const bool endpointTcp,
    const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids)
{
    try {
        std::scoped_lock lock(mutex_);
        if (bootstrapLuid != WindowsOpenVpnLanBootstrapLuid ||
            !journalHealthy_ || anyRecoveredLocked() || findLeg(bootstrapLuid) ||
            legs_.size() >= MaximumWindowsWireGuardNetworkLegs ||
            lanEndpointSelectedLocked(endpoint.address)) return std::nullopt;
        const auto underlay = api_->selectLanUnderlay(endpoint, excludedAdapterGuids);
        if (!underlay) return std::nullopt;
        WindowsWireGuardNetworkPlan plan{.endpoint = endpoint, .routes = routes,
            .lanOnly = true, .endpointTcp = endpointTcp, .endpointOnly = true, .underlayRoute = underlay};
        if (!planIsBounded(plan)) return std::nullopt;
        legs_.push_back({.record = {.interfaceLuid = bootstrapLuid, .plan = std::move(plan)}});
        auto& leg = legs_.back();
        if (!persistCurrent(leg)) { legs_.pop_back(); return std::nullopt; }
        leg.record.guardInstalled = true;
        if (!persistCurrent(leg)) { leg.record.guardInstalled = false; return std::nullopt; }
        if (!api_->installLanLeakGuard(bootstrapLuid, leg.record.plan)) {
            leg.cleanupRequired = true; return std::nullopt;
        }
        leg.record.underlayRouteAdded = true;
        if (!persistCurrent(leg)) { leg.record.underlayRouteAdded = false; return std::nullopt; }
        const auto created = api_->addLanUnderlayRoute(*underlay);
        if (created != WindowsLanUnderlayCreateResult::Created) {
            if (created == WindowsLanUnderlayCreateResult::AlreadyExists) {
                auto next = leg.record;
                next.underlayRouteAdded = false;
                // A positive collision is not our route. Never adopt/delete it.
                if (!persistNext(leg, std::move(next))) journalHealthy_ = false;
            }
            leg.cleanupRequired = true; return std::nullopt;
        }
        if (!api_->observeLanUnderlayRoute(*underlay)) {
            leg.cleanupRequired = true; return std::nullopt;
        }
        leg.record.committed = true;
        if (!persistCurrent(leg)) {
            leg.record.committed = false; leg.cleanupRequired = true; return std::nullopt;
        }
        return underlay;
    } catch (...) { return std::nullopt; }
}

bool WindowsWireGuardNetworkPolicy::prepareInternal(
    const std::uint64_t interfaceLuid,
    const WireGuardConfiguration& configuration,
    const bool adoptExistingAddresses, const bool lanOnly, const bool endpointTcp,
    std::optional<WireGuardIpAddress> lanGateway, const bool viaPrimary)
{
    diagnostics::DiagnosticSpan prepareSpan(diagnostics::SpanPhase::NetworkPrepare);
    try {
        auto plan = lanOnly ? makeWindowsWireGuardNetworkPlan(configuration) : makePayloadPlan(configuration);
        plan.lanOnly = lanOnly;
        plan.endpointTcp = endpointTcp;
        plan.lanGateway = lanGateway;
        plan.viaPrimary = viaPrimary;
        if (interfaceLuid == 0U || !planIsBounded(plan) ||
            (lanOnly && !api_->lanRoutesConflictFree(interfaceLuid, plan.routes))) {
            return managedAwgPolicyFailure(3029U);
        }
        std::scoped_lock lock(mutex_);
        // A leg carried over from a previous process blocks every leg, not
        // just its own: until it has been reconciled, the installed policy is
        // not known, and the review's ordering is deny first, allow last.
        if (!journalHealthy_ || anyRecoveredLocked()) {
            return managedAwgPolicyFailure(3030U);
        }
        const ScopedPlanObservation familyObservation(*api_, interfaceLuid);
        Leg* existing = findLeg(interfaceLuid);
        if (existing != nullptr &&
            (existing->cleanupRequired || existing->record.plan != plan)) {
            return managedAwgPolicyFailure(3031U);
        }
        if (existing == nullptr) {
            if (legs_.size() >= MaximumWindowsWireGuardNetworkLegs ||
                (lanOnly && !viaPrimary && lanEndpointSelectedLocked(plan.endpoint.address))) {
                return managedAwgPolicyFailure(3032U);
            }
            auto snapshot = api_->capture(interfaceLuid);
            if (!snapshot.has_value()) {
                return managedAwgPolicyFailure(3033U);
            }
            Leg fresh{
                .record =
                    WindowsWireGuardNetworkJournalRecord{
                        .interfaceLuid = interfaceLuid,
                        .plan = plan,
                        .snapshot = std::move(*snapshot),
                    },
            };
            if (contains(managedEndpointLuids_, interfaceLuid)) {
                fresh.record.routeCreationReceipts.emplace();
                fresh.record.routeInterfaceGuid = api_->routeInterfaceGuid(interfaceLuid);
                if (!fresh.record.routeInterfaceGuid) return managedAwgPolicyFailure(3034U);
            }
            // Reserve every mutation ledger before the first OS write. A
            // later push_back must not be able to fail after an address/route
            // was successfully created but before it was tracked for cleanup.
            fresh.record.addressesAdded.reserve(
                fresh.record.plan.interfaceAddresses.size());
            fresh.record.routesAdded.reserve(fresh.record.plan.routes.size());
            legs_.reserve(MaximumWindowsWireGuardNetworkLegs);
            legs_.push_back(std::move(fresh));
            existing = &legs_.back();
            if (!persistCurrent(*existing)) {
                legs_.pop_back();
                return managedAwgPolicyFailure(3035U);
            }
        }
        Leg& leg = *existing;
        auto& state = leg.record;
        if (!state.guardInstalled) {
            state.guardInstalled = true;
            if (!persistCurrent(leg)) {
                state.guardInstalled = false;
                return managedAwgPolicyFailure(3036U);
            }
            if (!(state.plan.lanOnly ? api_->installLanLeakGuard(interfaceLuid, state.plan) &&
                        api_->configureSessionIpv6Protection(interfaceLuid, state.plan)
                    : installPayloadGuardLocked(leg))) {
                leg.cleanupRequired = true;
                return managedAwgPolicyFailure(3037U);
            }
        }
        for (const auto& address : state.plan.interfaceAddresses) {
            if (contains(state.addressesAdded, address)) {
                continue;
            }
            state.addressesAdded.push_back(address);
            if (!persistCurrent(leg)) {
                state.addressesAdded.pop_back();
                return managedAwgPolicyFailure(3038U);
            }
            const bool configured = adoptExistingAddresses
                ? api_->claimAddress(interfaceLuid, address)
                : api_->addAddress(interfaceLuid, address);
            if (!configured) {
                leg.cleanupRequired = true;
                return managedAwgPolicyFailure(3039U);
            }
        }
        if (!state.ipv4MtuChanged) {
            state.ipv4MtuChanged = true;
            if (!persistCurrent(leg)) {
                state.ipv4MtuChanged = false;
                return managedAwgPolicyFailure(3040U);
            }
            if (!api_->setMtu(interfaceLuid,
                              WireGuardAddressFamily::Ipv4,
                              state.plan.mtu)) {
                leg.cleanupRequired = true;
                return managedAwgPolicyFailure(3041U);
            }
        }
        if (!state.ipv6MtuChanged) {
            state.ipv6MtuChanged = true;
            if (!persistCurrent(leg)) {
                state.ipv6MtuChanged = false;
                return managedAwgPolicyFailure(3042U);
            }
            if (!api_->setMtu(interfaceLuid,
                              WireGuardAddressFamily::Ipv6,
                              state.plan.mtu)) {
                leg.cleanupRequired = true;
                return managedAwgPolicyFailure(3043U);
            }
        }
        return prepared(leg) || managedAwgPolicyFailure(3080U);
    } catch (...) {
        return managedAwgPolicyFailure(3044U);
    }
}

bool WindowsWireGuardNetworkPolicy::commit(
    const std::uint64_t interfaceLuid,
    const WireGuardConfiguration& configuration)
{
    return commitInternal(interfaceLuid, configuration, false, false);
}

bool WindowsWireGuardNetworkPolicy::commit(const std::uint64_t interfaceLuid,
    const WireGuardConfiguration& configuration, const bool endpointTcp)
{
    return commitInternal(interfaceLuid, configuration, false, endpointTcp);
}

bool WindowsWireGuardNetworkPolicy::commitLan(const std::uint64_t interfaceLuid,
    const WireGuardConfiguration& configuration, const bool endpointTcp,
    std::optional<WireGuardIpAddress> lanGateway, const bool viaPrimary)
{
    return commitInternal(interfaceLuid, configuration, true, endpointTcp, lanGateway, viaPrimary);
}

bool WindowsWireGuardNetworkPolicy::commitInternal(const std::uint64_t interfaceLuid,
    const WireGuardConfiguration& configuration, const bool lanOnly, const bool endpointTcp,
    std::optional<WireGuardIpAddress> lanGateway, const bool viaPrimary)
{
    diagnostics::DiagnosticSpan commitSpan(diagnostics::SpanPhase::RouteDnsCommit);
    try {
        auto plan = lanOnly ? makeWindowsWireGuardNetworkPlan(configuration) : makePayloadPlan(configuration);
        plan.lanOnly = lanOnly;
        plan.endpointTcp = endpointTcp;
        plan.lanGateway = lanGateway;
        plan.viaPrimary = viaPrimary;
        std::scoped_lock lock(mutex_);
        Leg* found = findLeg(interfaceLuid);
        if (!journalHealthy_ || anyRecoveredLocked() || found == nullptr ||
            found->cleanupRequired || found->record.plan != plan ||
            !prepared(*found)) {
            return managedAwgPolicyFailure(3045U);
        }
        Leg& leg = *found;
        auto& state = leg.record;
        const ScopedPlanObservation familyObservation(*api_, interfaceLuid);
        const auto payloadRoutes = state.plan.routes;
        for (const auto& route : payloadRoutes) {
            if (contains(state.routesAdded, route)) {
                continue;
            }
            if (state.routeCreationReceipts) {
                if (!addPayloadRouteLocked(leg, route)) return managedAwgPolicyFailure(3046U);
                continue;
            }
            state.routesAdded.push_back(route);
            if (!persistCurrent(leg)) {
                state.routesAdded.pop_back();
                return managedAwgPolicyFailure(3047U);
            }
            if (!(state.plan.lanOnly ? api_->addLanRoute(interfaceLuid, route, state.plan.lanGateway)
                                    : api_->addRoute(interfaceLuid, route))) {
                leg.cleanupRequired = true;
                return managedAwgPolicyFailure(3048U);
            }
        }
        if (!state.plan.inverseMode && !state.plan.lanOnly && !state.dnsChanged) {
            // DNS is a multi-family system operation. Track the attempt before
            // invoking it so a partial IPv4/IPv6 update is conservatively
            // restored even when the API reports failure.
            state.dnsChanged = true;
            if (!persistCurrent(leg)) {
                state.dnsChanged = false;
                return managedAwgPolicyFailure(3049U);
            }
            if (!api_->setDns(interfaceLuid, state.plan.dnsServers)) {
                leg.cleanupRequired = true;
                return managedAwgPolicyFailure(3050U);
            }
        }
        state.committed = true;
        if (!persistCurrent(leg)) {
            state.committed = false;
            leg.cleanupRequired = true;
            return managedAwgPolicyFailure(3051U);
        }
        if (!state.plan.lanOnly && !state.plan.endpointOnly) {
            const bool bypassAcquired = applyBypassLocked(interfaceLuid);
            if (!bypassAcquired && (leg.routingRules || (splitTunnel_ &&
                splitTunnel_->snapshot().mode == SplitTunnelMode::Exclude && !splitTunnel_->snapshot().domains.empty()))) {
                (void)releaseBypassLocked(interfaceLuid);
                leg.cleanupRequired = true;
                return managedAwgPolicyFailure(3086U);
            }
        }
        return true;
    } catch (...) {
        return managedAwgPolicyFailure(3052U);
    }
}

bool WindowsWireGuardNetworkPolicy::applyBypassLocked(const std::uint64_t interfaceLuid) noexcept
{
    try {
        if (auto* leg = findLeg(interfaceLuid); leg && leg->routingRules)
            return applyRoutingRulesLocked(*leg, routingRules_.get(), routingHosts_) == LocalAgentError::None;
        if (splitTunnel_ && splitTunnel_->snapshot().mode == SplitTunnelMode::Exclude &&
            !splitTunnel_->snapshot().domains.empty()) return synchronizeBypassResolvedLocked(bypassLearnedPrefixes_, interfaceLuid);
        // A partial acquisition is cleanup debt, never a smaller permitted
        // policy. Retry exact undo before granting any new exceptions.
        if (bypassCleanupRequired_ && !releaseBypassLocked(interfaceLuid)) return false;
        if (!splitTunnel_ || std::ranges::find(bypassLegs_, interfaceLuid) != bypassLegs_.end()) {
            return true;
        }
        if (bypassRoutes_.empty()) {
            const auto policy = splitTunnel_->snapshot();
            if (policy.mode != SplitTunnelMode::Exclude || policy.prefixes.empty() ||
                !isValidSplitTunnelPolicy(policy)) {
                return true;
            }
            const auto underlay = api_->selectBypassUnderlay();
            if (!underlay) {
                return false;
            }
            // Allocate receipt storage before the first native creation.
            bypassRoutes_.reserve(policy.prefixes.size());
            bypassCleanupRequired_ = true;
            for (const auto& item : policy.prefixes) {
                WireGuardIpPrefix prefix{.prefixLength = item.length};
                prefix.address.family = WireGuardAddressFamily::Ipv4;
                for (std::size_t index = 0U; index < 4U; ++index) {
                    prefix.address.bytes[index] =
                        static_cast<std::uint8_t>(item.address >> (24U - index * 8U));
                }
                const WindowsBypassRoute route{.interfaceLuid = underlay->interfaceLuid,
                    .prefix = prefix, .nextHop = underlay->nextHop};
                // Only a positive creation receipt gives this process an undo
                // obligation. AlreadyExists may belong to any application.
                const auto result = api_->addBypassRoute(route);
                if (result != WindowsLanUnderlayCreateResult::Created) {
                    diagnostics::record(diagnostics::Event::RuntimeFailure, {
                        {diagnostics::Field::Operation, 119U},
                        {diagnostics::Field::Error,
                            result == WindowsLanUnderlayCreateResult::AlreadyExists ? 1U : 2U},
                    });
                    (void)releaseBypassLocked(interfaceLuid);
                    return false;
                }
                bypassRoutes_.push_back(route);
            }
            bypassCleanupRequired_ = false;
        }
        // A leg added while another still holds the routes takes the same
        // prefixes; a changed list applies once every holder is gone.
        std::vector<WireGuardIpPrefix> prefixes;
        prefixes.reserve(bypassRoutes_.size());
        for (const auto& route : bypassRoutes_) {
            prefixes.push_back(route.prefix);
        }
        // Record the obligation before a possibly partial native permit write.
        bypassLegs_.push_back(interfaceLuid);
        if (!api_->setBypassPermits(interfaceLuid, prefixes)) {
            (void)releaseBypassLocked(interfaceLuid);
            return false;
        }
        return true;
    } catch (...) {
        (void)releaseBypassLocked(interfaceLuid);
        return false;
    }
}

bool WindowsWireGuardNetworkPolicy::configureRoutingRules(const SplitTunnelPolicy& policy,
    std::shared_ptr<const WindowsWireGuardRoutingRules> program)
{
    const std::lock_guard lock(mutex_);
    const bool current = std::ranges::any_of(legs_, [](const Leg& leg) {
        return leg.routingRules;
    });
    if (program && routingRules_ && policy == routingRulesSource_) return true;
    if (current || !routingBypassRoutes_.empty()) return false;
    routingRulesSource_ = program ? policy : SplitTunnelPolicy{};
    routingRules_ = std::move(program);
    routingHosts_.clear();
    routingAnswers_.clear();
    return true;
}

LocalAgentError WindowsWireGuardNetworkPolicy::replaceRoutingRules(const SplitTunnelPolicy& policy,
    std::shared_ptr<const WindowsWireGuardRoutingRules> program)
{
    using Step = WindowsRoutingRulesStep;
    try {
        const std::lock_guard lock(mutex_);
        if (policy.routingRulesEnabled != static_cast<bool>(program) || !isValidSplitTunnelPolicy(policy))
            return LocalAgentError::InvalidRequest;
        if (api_->routingRulesPublicationStopped()) return LocalAgentError::Rejected;
        if (!journalHealthy_ || anyRecoveredLocked()) return recordWindowsRoutingRulesFailure(Step::RoleAdmission);
        auto source = program ? policy : SplitTunnelPolicy{};
        auto active = std::ranges::find_if(legs_, [](const Leg& leg) {
            const auto& plan = leg.record.plan;
            return !plan.lanOnly && !plan.userspaceEndpointLease && !plan.inverseMode &&
                plan.role == WindowsWireGuardNetworkPlanRole::Active;
        });
        if (std::ranges::any_of(legs_, [&](const Leg& leg) {
                return &leg != (active == legs_.end() ? nullptr : &*active) && leg.routingRules;
            })) return recordWindowsRoutingRulesFailure(Step::RoleAdmission);
        if (active != legs_.end() && (!active->record.committed || active->cleanupRequired ||
                active->replacementDebt || active->suspensionPending))
            return recordWindowsRoutingRulesFailure(Step::RoleAdmission);
        if (source == routingRulesSource_) return LocalAgentError::None;
        auto answers = routingAnswers_;
        const auto now = std::chrono::steady_clock::now();
        std::erase_if(answers, [now](const auto& answer) { return answer.expires <= now; });
        if (program) {
            std::map<std::string_view, WindowsRoutingNameMatches> matches;
            for (auto& answer : answers) {
                const auto [match, inserted] = matches.try_emplace(answer.name);
                if (inserted) match->second = program->matchName(answer.name);
                const auto decision = program->resolvedDecision(match->second, answer.prefix.address);
                answer.action = decision.action;
                answer.matchedName = decision.matchedName;
                answer.blockTcp = decision.blockTcp;
                answer.blockUdp = decision.blockUdp;
            }
        }
        auto projected = program ? projectRoutingAnswersLocked(*program, answers) : std::vector<RoutingHost>{};
        if (active != legs_.end()) {
            const auto result = applyRoutingRulesLocked(*active, program.get(), projected);
            if (result != LocalAgentError::None) return result;
        }
        // Endpoint-only reserves use this program when their payload guard
        // is promoted. They never publish an independent DNS/route policy.
        routingRules_ = std::move(program);
        routingRulesSource_ = std::move(source);
        routingAnswers_ = std::move(answers);
        routingHosts_ = std::move(projected);
        return LocalAgentError::None;
    } catch (...) { return recordWindowsRoutingRulesFailure(Step::RoleAdmission); }
}

bool WindowsWireGuardNetworkPolicy::routingRulesSelected() const
{
    const std::lock_guard lock(mutex_);
    return routingRules_ != nullptr;
}

bool WindowsWireGuardNetworkPolicy::routingDnsNameBlocked(const std::string_view name, const bool lan) const
{
    const std::lock_guard lock(mutex_);
    if (!routingRules_) return false;
    if (!lan) return routingRules_->blocksNameWithoutAddress(routingRules_->matchName(name));
    // LAN DNS is forwarded without a tunnel address projection. Keep name
    // denials local before consulting a physical resolver.
    const auto named = routingRules_->domainDecision(name);
    // DNS cannot distinguish the transport the caller will open next.
    return named.action == RoutingRuleAction::Block || named.blockTcp || named.blockUdp;
}

bool WindowsWireGuardNetworkPolicy::routingRulesTunnelTarget(const std::string_view host,
    const WireGuardIpAddress& address) const
{
    const std::lock_guard lock(mutex_);
    if (!routingRules_) return true;
    const auto decision = routingRules_->resolvedDecision(routingRules_->matchName(host), address);
    if (decision.blockTcp) return false;
    if (decision.matchedName && decision.action == RoutingRuleAction::Direct &&
        address.family == WireGuardAddressFamily::Ipv6) return true;
    return decision.action.value_or(routingRules_->addressAction(address, RoutingRuleNetwork::Tcp)) ==
        RoutingRuleAction::Proxy;
}

bool WindowsWireGuardNetworkPolicy::suspendRoutingAnswers()
{
    routingAnswersSuspended_.store(true, std::memory_order_release);
    try {
        const std::unique_lock lock(mutex_, std::try_to_lock);
        if (!lock.owns_lock()) return false;
        if (routingAnswers_.empty() && routingHosts_.empty()) return true;
        if (!journalHealthy_ || anyRecoveredLocked()) return false;
        const auto active = std::ranges::find_if(legs_, [](const Leg& leg) {
            return leg.routingRules && leg.record.committed && !leg.cleanupRequired &&
                !leg.replacementDebt && !leg.suspensionPending &&
                leg.record.plan.role == WindowsWireGuardNetworkPlanRole::Active;
        });
        if (active != legs_.end()) {
            // Stop's all-role cleanup owns the exact projected filters and
            // routes. Rebuilding the active policy would cross its fence.
            if (api_->routingRulesPublicationStopped()) return false;
            if (!routingRules_ || applyRoutingRulesLocked(*active, routingRules_.get(), {}, true) != LocalAgentError::None)
                return false;
        } else if (std::ranges::any_of(legs_, [](const Leg& leg) { return leg.routingRules; })) {
            // An in-flight handover still owns its retryable native projection.
            return false;
        }
        routingAnswers_.clear();
        routingHosts_.clear();
        return true;
    } catch (...) { return false; }
}

void WindowsWireGuardNetworkPolicy::resumeRoutingAnswers() noexcept
{
    routingAnswersSuspended_.store(false, std::memory_order_release);
}

bool WindowsWireGuardNetworkPolicy::routingFiltersLocked(const Leg& leg,
    const WindowsWireGuardRoutingRules& program, const std::vector<RoutingHost>& hosts,
    std::vector<WireGuardIpPrefix>& proxy,
    std::vector<WindowsRoutingRuleBlock>& block) const
{
    proxy = program.proxy();
    block = program.blocked();
    std::vector<WireGuardIpPrefix> fallback;
    for (const auto& selector : block) {
        if (selector.fallback) fallback.push_back(selector.prefix);
    }
    std::erase_if(block, [](const auto& selector) { return selector.fallback; });
    for (const auto& host : hosts) {
        if (contains(leg.record.plan.dnsServers, host.prefix.address)) continue;
        constexpr std::array networks{RoutingRuleNetwork::Any, RoutingRuleNetwork::Tcp, RoutingRuleNetwork::Udp};
        const auto blocked = [&](const RoutingRuleNetwork network) {
            if (host.action == RoutingRuleAction::Block) return true;
            return (network == RoutingRuleNetwork::Tcp && host.blockTcp) ||
                (network == RoutingRuleNetwork::Udp && host.blockUdp);
        };
        const auto numericBlock = [&](const auto network) {
            return program.addressExplicitlyBlocked(host.prefix.address, network);
        };
        for (const auto network : networks) {
            if (!blocked(network) || (host.action == RoutingRuleAction::Block && network != RoutingRuleNetwork::Any)) continue;
            if (!numericBlock(network)) block.push_back({host.prefix, network});
        }
        if (host.action == RoutingRuleAction::Direct) {
            removeRoutingHost(fallback, host.prefix.address);
            removeRoutingHost(proxy, host.prefix.address);
        } else if (host.action == RoutingRuleAction::Proxy) {
            // The tunnel permit is above fallback Block. Splitting a
            // fallback IPv6 CIDR for each host is both
            // unnecessary and unbounded in the number of derived selectors.
            appendInversePrefix(proxy, host.prefix);
        }
    }
    for (const auto& possibleTransport : legs_) {
        if (possibleTransport.record.plan.lanOnly || possibleTransport.record.plan.userspaceEndpointLease ||
                possibleTransport.record.plan.role == WindowsWireGuardNetworkPlanRole::Standby) continue;
        removeRoutingHost(proxy, possibleTransport.record.plan.endpoint.address);
    }
    // Profile DNS is infrastructure, including when the final action is
    // Block. Explicit static IP blocks still retain their original authority.
    for (const auto& dns : leg.record.plan.dnsServers) removeRoutingHost(fallback, dns);
    for (const auto& prefix : fallback) block.push_back({prefix, RoutingRuleNetwork::Any, true});
    // An explicit block must not acquire an endpoint exception. Admission
    // refuses a tunnel whose transport IP cannot coexist with that block.
    return std::ranges::none_of(block, [&](const WindowsRoutingRuleBlock& selector) {
        const auto transport = leg.record.plan.endpointTcp ? RoutingRuleNetwork::Tcp : RoutingRuleNetwork::Udp;
        return !selector.fallback && (selector.network == RoutingRuleNetwork::Any || selector.network == transport) &&
            inversePrefixContains(selector.prefix, leg.record.plan.endpoint.address);
    });
}

bool WindowsWireGuardNetworkPolicy::withdrawRoutingRulesDirectLocked(Leg& leg)
{
    auto filters = leg.routingFilters;
    filters.direct.clear();
    filters.underlayLuid = 0U;
    if (!setRoutingFiltersLocked(leg, filters, true)) return false;
    leg.routingFilters = std::move(filters);
    return true;
}

bool WindowsWireGuardNetworkPolicy::setRoutingFiltersLocked(const Leg& leg, const RoutingFilters& filters,
    const bool active, const bool incremental)
{
    const auto& plan = leg.record.plan;
    const auto base = active && !leg.routingBaseRoutes.empty()
        ? std::span<const WireGuardIpPrefix>(leg.routingBaseRoutes) : plan.baseRoutes();
    const bool lan = active && wireGuardValidatedRoutesExcludeLan(base, plan.dnsServers);
    if (incremental) return api_->updateRoutingRules(leg.record.interfaceLuid, filters.direct,
        filters.proxy, filters.block, filters.underlayLuid, lan);
    return api_->setRoutingRules(leg.record.interfaceLuid, filters.direct, filters.proxy, filters.block,
        filters.underlayLuid, active, lan);
}

LocalAgentError WindowsWireGuardNetworkPolicy::applyRoutingRulesLocked(Leg& leg,
    const WindowsWireGuardRoutingRules* program, const std::vector<RoutingHost>& hosts, const bool incremental)
{
    using Error = LocalAgentError;
    using Step = WindowsRoutingRulesStep;
    if (api_->routingRulesPublicationStopped()) return Error::Rejected;
    const auto luid = leg.record.interfaceLuid;
    if (!leg.record.committed || leg.record.plan.endpointOnly || leg.cleanupRequired ||
        leg.replacementDebt) return recordWindowsRoutingRulesFailure(Step::RoleAdmission);
    if (!leg.inverseInterfaceGuid) leg.inverseInterfaceGuid = api_->routeInterfaceGuid(luid);
    if (!leg.inverseInterfaceGuid ||
        api_->ownedRouteInterfaceExists(luid, *leg.inverseInterfaceGuid) != std::optional<bool>{true})
        return recordWindowsRoutingRulesFailure(Step::RoleAdmission);

    const bool wasActive = leg.routingRules;
    const auto baseline = wasActive ? leg.routingBaseRoutes : leg.record.plan.routes;
    const auto previousRoutes = leg.record.plan.routes;
    auto tunnelRoutes = baseline;
    std::vector<WireGuardIpPrefix> preferredRoutes;
    for (const auto& route : baseline)
        if (route.prefixLength <= 1U) preferredRoutes.push_back(route);
    RoutingFilters filters;
    std::vector<WindowsBypassRoute> desired;
    if (program) {
        if (!routingFiltersLocked(leg, *program, hosts, filters.proxy, filters.block))
            return recordWindowsRoutingRulesFailure(Step::ProjectDnsAnswers);
        filters.direct = program->direct();
        for (const auto& host : hosts) {
            if (contains(leg.record.plan.dnsServers, host.prefix.address)) continue;
            if (host.action == RoutingRuleAction::Direct) {
                const auto byAddress = [](const auto& a, const auto& b) {
                    return std::tie(a.address.bytes, a.prefixLength) < std::tie(b.address.bytes, b.prefixLength);
                };
                if (!std::ranges::binary_search(program->direct(), host.prefix, byAddress))
                    filters.direct.push_back(host.prefix);
            } else if (host.action) std::erase(filters.direct, host.prefix);
            if (host.action == RoutingRuleAction::Proxy &&
                std::ranges::any_of(baseline, [&](const auto& allowed) {
                    return inversePrefixContains(allowed, host.prefix.address);
                })) {
                appendInversePrefix(tunnelRoutes, host.prefix);
                appendInversePrefix(preferredRoutes, host.prefix);
            }
        }
        for (const auto& dns : leg.record.plan.dnsServers) {
            if (!std::ranges::any_of(filters.direct, [&](const auto& prefix) {
                    return inversePrefixContains(prefix, dns);
                })) continue;
            // Keep the profile upstream on its authenticated tunnel path
            // while nearby destinations move to the underlay.
            if (!std::ranges::any_of(baseline, [&](const auto& prefix) {
                    return inversePrefixContains(prefix, dns);
                })) return recordWindowsRoutingRulesFailure(Step::RouteStaging);
            removeRoutingHost(filters.direct, dns);
            appendInversePrefix(tunnelRoutes, {dns,
                dns.family == WireGuardAddressFamily::Ipv4 ? std::uint8_t{32U} : std::uint8_t{128U}});
        }
        for (const auto& transport : legs_) {
            if (transport.record.plan.role != WindowsWireGuardNetworkPlanRole::Standby)
                std::erase(filters.direct, WireGuardIpPrefix{transport.record.plan.endpoint.address, 32U});
        }
        if (filters.direct.size() > MaximumWindowsBypassRoutes)
            return recordWindowsRoutingRulesFailure(Step::RouteStaging);
        if (!filters.direct.empty()) {
            const auto underlay = api_->selectBypassUnderlay();
            if (!underlay) return recordWindowsRoutingRulesFailure(Step::RouteStaging);
            filters.underlayLuid = underlay->interfaceLuid;
            desired.reserve(filters.direct.size());
            for (const auto& prefix : filters.direct) desired.push_back({.interfaceLuid = underlay->interfaceLuid,
                .prefix = prefix, .nextHop = underlay->nextHop});
        }
    }
    const auto byIdentity = [](const auto& a, const auto& b) {
        return windowsBypassRouteIdentity(a) < windowsBypassRouteIdentity(b);
    };
    std::ranges::sort(desired, byIdentity);
    std::vector<WindowsBypassRoute> removed, added, stagedBypass;
    std::ranges::set_difference(routingBypassRoutes_, desired, std::back_inserter(removed), byIdentity);
    std::ranges::set_difference(desired, routingBypassRoutes_, std::back_inserter(added), byIdentity);
    std::ranges::set_union(routingBypassRoutes_, desired, std::back_inserter(stagedBypass), byIdentity);
    auto stagedRoutes = previousRoutes;
    for (const auto& prefix : tunnelRoutes) appendInversePrefix(stagedRoutes, prefix);
    if (stagedRoutes.size() > baseline.size() + MaximumWindowsRoutingRuleStagedHosts ||
        stagedBypass.size() > MaximumWindowsBypassRoutes)
        return recordWindowsRoutingRulesFailure(Step::RouteStaging);

    if (!wasActive && program) leg.routingBaseRoutes = baseline;
    leg.routingRules = wasActive || program != nullptr;
    // An active-to-active edit retains the routing role and LAN policy. The
    // WFP transaction can verify only the changed filters, while the route
    // readback below still verifies the full live policy.
    const bool incrementalFilters = incremental || (wasActive && program != nullptr);
    bool filtersTouched = false, routesTouched = false, bypassAdded = false, bypassRetired = false;
    auto step = Step::RouteStaging;
    const auto publishFilters = [&](const RoutingFilters& projection, const bool enabled) {
        if (api_->routingRulesPublicationStopped()) return false;
        step = Step::WfpReplacement;
        filtersTouched = true;
        return setRoutingFiltersLocked(leg, projection, enabled, incrementalFilters);
    };
    const bool committed = [&] {
        try {
            // Stage a restricted projection before moving newly Direct
            // prefixes to the underlay while the kill switch is active.
            if (!wasActive && !added.empty()) {
                RoutingFilters barrier;
                for (const auto& route : added) barrier.proxy.push_back(route.prefix);
                removeRoutingHost(barrier.proxy, leg.record.plan.endpoint.address);
                if (!publishFilters(barrier, true)) return false;
            }
            step = Step::RouteStaging;
            if (!added.empty()) {
                bypassAdded = true;
                if (!api_->addRoutingRulesBypassRoutes(added)) return false;
            }
            if (!api_->observeRoutingRulesBypassRoutes(incremental ? added : stagedBypass)) return false;
            if (stagedRoutes != previousRoutes) {
                routesTouched = true;
                if (!refreshInverseRoutesLocked(leg, stagedRoutes, false) ||
                    !observePayloadLocked(leg, true)) return false;
            }
            if (program && !publishFilters(filters, true)) return false;
            // Keep the previous filters through route retirement on disable.
            step = Step::RouteRetirement;
            if (!removed.empty()) {
                bypassRetired = true;
                if (!api_->removeRoutingRulesBypassRoutes(removed)) return false;
            }
            if (leg.record.plan.routes != tunnelRoutes) {
                routesTouched = true;
                if (!refreshInverseRoutesLocked(leg, tunnelRoutes, false)) return false;
            }
            if (!program && !publishFilters(filters, false)) return false;
            step = Step::NativeReadback;
            if (incremental && !routesTouched) return true;
            return api_->observeRoutingRulesBypassRoutes(incremental ? added : desired) && observePayloadLocked(leg) &&
                api_->observeRoutingRoutePreference(luid, preferredRoutes);
        } catch (...) { return false; }
    }();
    if (api_->routingRulesPublicationStopped()) {
        // The owner Stop has already revoked the native projection. Keep
        // the union of possible underlay rows for its exact retirement.
        if (bypassAdded) routingBypassRoutes_ = std::move(stagedBypass);
        return Error::Rejected;
    }
    if (committed) {
        routingBypassRoutes_ = std::move(desired);
        leg.routingFilters = std::move(filters);
        leg.routingRules = program != nullptr;
        if (!program) leg.routingBaseRoutes.clear();
        return Error::None;
    }

    bool restored = false;
    try {
        bool routeRestored = true;
        if (bypassAdded) routeRestored = api_->removeRoutingRulesBypassRoutes(added);
        if (bypassRetired && !api_->observeRoutingRulesBypassRoutes(routingBypassRoutes_)) {
            // Read/replace the ownership journal in batches. A lookup per
            // removed prefix would reread the entire journal per lookup.
            routeRestored = api_->removeRoutingRulesBypassRoutes(removed) &&
                api_->addRoutingRulesBypassRoutes(removed) && routeRestored;
        }
        if (routesTouched && !leg.replacementDebt) {
            leg.cleanupRequired = false;
            routeRestored = refreshInverseRoutesLocked(leg, previousRoutes, false) && routeRestored;
        }
        const bool filterRestored = !filtersTouched || (!api_->routingRulesPublicationStopped() &&
            setRoutingFiltersLocked(leg, leg.routingFilters, wasActive, incrementalFilters));
        restored = routeRestored && filterRestored &&
            (incremental || (api_->observeRoutingRulesBypassRoutes(routingBypassRoutes_) && observePayloadLocked(leg)));
    } catch (...) {}
    if (api_->routingRulesPublicationStopped()) {
        if (bypassAdded) routingBypassRoutes_ = std::move(stagedBypass);
        return Error::Rejected;
    }
    const auto failure = recordWindowsRoutingRulesFailure(step);
    if (restored) {
        leg.routingRules = wasActive;
        if (!wasActive) leg.routingBaseRoutes.clear();
        return failure;
    }

    // Cleanup can retire only receipted routes. Keep the union as cleanup
    // intent and withdraw physical permits if exact rollback could not prove
    // the previous projection.
    routingBypassRoutes_ = std::move(stagedBypass);
    leg.routingRules = true;
    leg.cleanupRequired = true;
    try {
        filters.direct.clear();
        filters.underlayLuid = 0U;
        for (const auto& previous : leg.routingFilters.block) {
            const auto duplicate = std::ranges::find_if(filters.block, [&](const auto& candidate) {
                return candidate.prefix == previous.prefix && candidate.network == previous.network;
            });
            if (duplicate == filters.block.end()) filters.block.push_back(previous);
            else duplicate->fallback &= previous.fallback;
        }
        for (const auto& previous : leg.routingFilters.proxy) appendInversePrefix(filters.proxy, previous);
        if (setRoutingFiltersLocked(leg, filters, true)) leg.routingFilters = std::move(filters);
    } catch (...) {}
    return recordWindowsRoutingRulesFailure(Step::Rollback, Error::RoutingRulesRollbackFailed);
}

std::vector<WindowsWireGuardNetworkPolicy::RoutingHost>
WindowsWireGuardNetworkPolicy::projectRoutingAnswersLocked(const WindowsWireGuardRoutingRules& program,
    std::vector<RoutingAnswer>& answers) const
{
    struct Group {
        std::size_t latest{};
        std::size_t count{};
        bool direct{}, proxy{}, proxyObservation{}, blockedFallback{};
        bool block{}, blockTcp{}, blockUdp{};
    };
    const auto byAddress = [](const WireGuardIpPrefix& a, const WireGuardIpPrefix& b) {
        return std::tie(a.address.family, a.address.bytes) < std::tie(b.address.family, b.address.bytes);
    };
    std::map<WireGuardIpPrefix, Group, decltype(byAddress)> groups;
    for (std::size_t index = 0U; index < answers.size(); ++index) {
        const auto& answer = answers[index];
        auto& group = groups[answer.prefix];
        group.latest = index;
        ++group.count;
        if (!answer.allowProxy) {
            // LAN DNS provides observations, with no route authority.
            group.proxyObservation = true;
            group.block |= program.addressAction(answer.prefix.address) == RoutingRuleAction::Block;
            group.blockTcp |= program.addressAction(answer.prefix.address, RoutingRuleNetwork::Tcp) == RoutingRuleAction::Block;
            group.blockUdp |= program.addressAction(answer.prefix.address, RoutingRuleNetwork::Udp) == RoutingRuleAction::Block;
            continue;
        }
        group.block |= answer.action == RoutingRuleAction::Block;
        group.blockTcp |= answer.blockTcp;
        group.blockUdp |= answer.blockUdp;
        if (answer.matchedName && answer.action == RoutingRuleAction::Proxy) {
            group.proxy = true;
        } else if (!answer.allowDirect) {
            group.proxyObservation = true;
        } else if (answer.matchedName && answer.action == RoutingRuleAction::Direct) {
            group.direct |= answer.prefix.address.family == WireGuardAddressFamily::Ipv4;
            group.proxy |= answer.prefix.address.family == WireGuardAddressFamily::Ipv6;
        } else {
            const auto action = program.addressAction(answer.prefix.address);
            group.proxyObservation |= action == RoutingRuleAction::Proxy;
            group.blockedFallback |= action == RoutingRuleAction::Block;
        }
    }
    constexpr std::size_t MaximumRoutingAnswerBindings = 8U * MaximumWindowsRoutingRuleHosts;
    if (answers.size() > MaximumRoutingAnswerBindings) {
        std::vector<WireGuardIpPrefix> recency;
        for (const auto& [prefix, group] : groups) {
            (void)group;
            recency.push_back(prefix);
        }
        std::ranges::sort(recency, {}, [&](const auto& prefix) { return groups.at(prefix).latest; });
        auto remaining = answers.size();
        for (const auto& prefix : recency) {
            if (remaining <= MaximumRoutingAnswerBindings) break;
            remaining -= groups.at(prefix).count;
            groups.erase(prefix);
        }
        // Evict the whole IP so a discarded Proxy observation cannot
        // resurrect another observation's cached Direct permit.
        std::erase_if(answers, [&](const auto& answer) { return !groups.contains(answer.prefix); });
    }
    std::vector<RoutingHost> hosts;
    for (const auto& [prefix, group] : groups) {
        const auto numeric = program.addressAction(prefix.address);
        std::optional<RoutingRuleAction> action;
        // Windows cannot discriminate two observed names sharing an address.
        // Keep a denial, or choose the tunnel when Direct and Proxy conflict.
        if (group.block) {
            if (numeric == RoutingRuleAction::Block) continue;
            action = RoutingRuleAction::Block;
        } else if (group.proxy || (group.direct && group.proxyObservation)) {
            action = RoutingRuleAction::Proxy;
        } else if (group.direct && !group.blockedFallback) {
            action = RoutingRuleAction::Direct;
        }
        if (action || (numeric != RoutingRuleAction::Block &&
                (group.blockTcp != (program.addressAction(prefix.address, RoutingRuleNetwork::Tcp) == RoutingRuleAction::Block) ||
                    group.blockUdp != (program.addressAction(prefix.address, RoutingRuleNetwork::Udp) == RoutingRuleAction::Block))))
            hosts.push_back({prefix, action, group.blockTcp, group.blockUdp});
    }
    if (hosts.size() > MaximumWindowsRoutingRuleHosts) {
        auto recency = hosts;
        std::ranges::sort(recency, {}, [&](const auto& host) { return groups.at(host.prefix).latest; });
        const auto evicted = std::span(recency).first(recency.size() - MaximumWindowsRoutingRuleHosts);
        for (const auto& host : evicted) groups.erase(host.prefix);
        std::erase_if(hosts, [&](const auto& host) { return !groups.contains(host.prefix); });
        std::erase_if(answers, [&](const auto& answer) { return !groups.contains(answer.prefix); });
    }
    return hosts;
}

WindowsRoutingDnsPublication WindowsWireGuardNetworkPolicy::publishRoutingAnswers(const std::string_view name,
    const std::span<const WindowsRoutingDnsAddress> addresses, const WindowsInverseDnsTime now,
    const std::uint64_t tunnelLuid, const bool allowPartial)
{
    try {
        if (routingAnswersSuspended_.load(std::memory_order_acquire) ||
            api_->routingRulesPublicationStopped()) return false;
        const std::lock_guard lock(mutex_);
        if (routingAnswersSuspended_.load(std::memory_order_acquire) ||
            api_->routingRulesPublicationStopped() || !routingRules_ ||
            !routingRules_->needsDns() || !journalHealthy_ || anyRecoveredLocked() ||
            name.size() > MaximumSplitTunnelDomainBytes || (name.empty() && !addresses.empty())) return false;
        if (addresses.empty() && std::ranges::none_of(routingAnswers_, [&](const auto& answer) {
            return answer.expires <= now;
        })) return true;
        const auto active = std::ranges::find_if(legs_, [tunnelLuid](const Leg& leg) {
            return leg.record.interfaceLuid == tunnelLuid && leg.routingRules &&
                leg.record.committed && !leg.cleanupRequired && !leg.replacementDebt &&
                !leg.suspensionPending &&
                leg.record.plan.role == WindowsWireGuardNetworkPlanRole::Active;
        });
        if (active == legs_.end() || !active->inverseInterfaceGuid ||
            api_->ownedRouteInterfaceExists(tunnelLuid, *active->inverseInterfaceGuid) != std::optional<bool>{true}) return false;
        auto answers = routingAnswers_;
        std::erase_if(answers, [&](const auto& answer) { return answer.expires <= now; });
        const auto matches = name.empty() ? WindowsRoutingNameMatches{} : routingRules_->matchName(name);
        if (routingRules_->blocksNameWithoutAddress(matches)) return WindowsRoutingDnsPublication::Status::Blocked;
        WindowsRoutingDnsPublication publication(true);
        for (const auto& result : addresses) {
            const auto& prefix = result.prefix;
            const auto family = prefix.address.family;
            if ((family != WireGuardAddressFamily::Ipv4 && family != WireGuardAddressFamily::Ipv6) ||
                prefix.prefixLength != (family == WireGuardAddressFamily::Ipv4 ? 32U : 128U) ||
                windowsWireGuardRoutingIsIpv4Mapped(prefix.address)) return false;
            const auto decision = routingRules_->resolvedDecision(matches, prefix.address);
            // Withhold only the denied addresses. A numeric transport block
            // can still leave the address usable by the other transport.
            if (decision.nameBlocked || decision.action.value_or(routingRules_->addressAction(prefix.address)) ==
                    RoutingRuleAction::Block || (decision.blockTcp && decision.blockUdp)) {
                publication.denied.push_back(prefix);
                continue;
            }
            // Tunnel transports have independently verified route/identity.
            if (std::ranges::any_of(legs_, [&](const Leg& leg) {
                return leg.record.plan.endpoint.address == prefix.address;
            })) continue;
            const auto ttl = std::clamp(result.ttl, 5U, MaximumWindowsRoutingDnsTtl);
            auto expires = now + std::chrono::seconds(ttl);
            const auto prior = std::ranges::find_if(answers, [&](const auto& old) {
                return old.name == name && old.prefix == prefix && old.allowDirect == result.allowDirect &&
                    old.allowProxy == result.allowProxy;
            });
            if (prior != answers.end()) {
                expires = std::max(expires, prior->expires);
                answers.erase(prior);
            }
            answers.push_back({std::string(name), prefix, expires, decision.action, decision.matchedName,
                decision.blockTcp, decision.blockUdp, result.allowDirect, result.allowProxy});
        }
        if (!publication.denied.empty()) {
            if (publication.denied.size() == addresses.size()) return WindowsRoutingDnsPublication::Status::Blocked;
            if (!allowPartial) return WindowsRoutingDnsPublication::Status::Suppressed;
        }
        auto projected = projectRoutingAnswersLocked(*routingRules_, answers);
        if (projected != routingHosts_ &&
            applyRoutingRulesLocked(*active, routingRules_.get(), projected, true) != LocalAgentError::None) return false;
        routingAnswers_ = std::move(answers);
        routingHosts_ = std::move(projected);
        return publication;
    } catch (...) { return false; }
}

bool WindowsWireGuardNetworkPolicy::synchronizeBypassResolvedLocked(const std::vector<WireGuardIpPrefix>& learned,
    const std::uint64_t activatingLuid, const bool requireActive)
{
    const auto refused = [](const unsigned reason) {
        windowsInverseDnsSetPublicationFailure(reason);
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Operation, 119U}, {diagnostics::Field::NativeSubstep, reason},
            {diagnostics::Field::Success, false},
        });
        return false;
    };
    if (!splitTunnel_ || !journalHealthy_ || anyRecoveredLocked()) return refused(21U);
    const auto policy = splitTunnel_->snapshot();
    if (policy.mode != SplitTunnelMode::Exclude || !isValidSplitTunnelPolicy(policy) ||
        learned.size() > 128U || (policy.domains.empty() && !learned.empty())) return refused(21U);
    for (const auto& prefix : learned) {
        const auto& b = prefix.address.bytes;
        if (prefix.address.family != WireGuardAddressFamily::Ipv4 || prefix.prefixLength != 32U ||
            std::ranges::any_of(b.begin() + 4, b.end(), [](auto byte) { return byte != 0U; }) ||
            !isPublicSplitTunnelPrefix({(std::uint32_t(b[0]) << 24U) | (std::uint32_t(b[1]) << 16U) |
                (std::uint32_t(b[2]) << 8U) | b[3], 32U})) return refused(21U);
    }
    auto selected = inverseStaticPrefixes(policy);
    for (const auto& prefix : learned) appendInversePrefix(selected, prefix);
    if (selected.size() > MaximumSplitTunnelPrefixes) return refused(21U);
    std::vector<std::uint64_t> active;
    for (const auto& leg : legs_) if (leg.record.committed && !leg.record.plan.inverseMode &&
        !leg.record.plan.lanOnly && !leg.record.plan.endpointOnly && !leg.recovered && !leg.replacementDebt &&
        (leg.record.interfaceLuid == activatingLuid || (!leg.cleanupRequired && !leg.suspensionPending)) &&
        leg.record.plan.role == WindowsWireGuardNetworkPlanRole::Active) {
        if (!leg.inverseInterfaceGuid || api_->ownedRouteInterfaceExists(leg.record.interfaceLuid,
                *leg.inverseInterfaceGuid) != std::optional<bool>{true} ||
            !observePayloadLocked(leg)) return refused(22U);
        active.push_back(leg.record.interfaceLuid);
    }
    if (active.empty()) {
        if (requireActive) return refused(23U);
        // Activation precedes engine dispatch. Cache only; DNS has no valid
        // native binding until the committed active leg is observed.
        bypassLearnedPrefixes_ = learned;
        return true;
    }
    const auto underlay = api_->selectBypassUnderlay();
    if (!underlay) return refused(24U);
    std::vector<WindowsBypassRoute> desired;
    for (const auto& prefix : selected) desired.push_back({.interfaceLuid = underlay->interfaceLuid,
        .prefix = prefix, .nextHop = underlay->nextHop});
    const bool removeOld = std::ranges::any_of(bypassRoutes_, [&](const auto& row) {
        return std::ranges::find(desired, row) == desired.end();
    });
    if (removeOld || bypassCleanupRequired_) {
        for (const auto luid : bypassLegs_) if (!api_->setBypassPermits(luid, {})) return refused(25U);
        for (std::size_t index = bypassRoutes_.size(); index > 0U; --index) {
            const auto& row = bypassRoutes_[index - 1U];
            if (std::ranges::find(desired, row) != desired.end() && !bypassCleanupRequired_) continue;
            if (!api_->removeBypassRoute(row)) { bypassCleanupRequired_ = true; return refused(26U); }
            bypassRoutes_.erase(bypassRoutes_.begin() + static_cast<std::ptrdiff_t>(index - 1U));
        }
        bypassCleanupRequired_ = false;
    }
    bypassRoutes_.reserve(desired.size());
    for (const auto& row : desired) {
        if (std::ranges::find(bypassRoutes_, row) == bypassRoutes_.end()) {
            if (api_->addBypassRoute(row) != WindowsLanUnderlayCreateResult::Created) return refused(27U);
            bypassRoutes_.push_back(row);
        }
        // A prior creation receipt never substitutes for current readback.
        if (!api_->observeBypassRoute(row)) return refused(28U);
    }
    for (const auto luid : active) {
        if (std::ranges::find(bypassLegs_, luid) == bypassLegs_.end()) bypassLegs_.push_back(luid);
        if (!api_->setBypassPermits(luid, selected)) return refused(29U);
    }
    bypassLearnedPrefixes_ = learned;
    diagnostics::record(diagnostics::Event::ConnectPhase, {
        {diagnostics::Field::Operation, 119U}, {diagnostics::Field::NativeSubstep, 20U},
        {diagnostics::Field::Count, learned.size()}, {diagnostics::Field::Configured, bypassRoutes_.size()},
        {diagnostics::Field::Ready, active.size()}, {diagnostics::Field::Success, true},
    });
    return true;
}

bool WindowsWireGuardNetworkPolicy::releaseBypassLocked(const std::uint64_t interfaceLuid) noexcept
{
    try {
        const auto held = std::ranges::find(bypassLegs_, interfaceLuid);
        if (held != bypassLegs_.end()) {
            // The tunnel's guard removal drops them too; withdraw early so a
            // rolled-back tunnel never keeps an exemption it no longer routes.
            if (!api_->setBypassPermits(interfaceLuid, {})) return false;
            bypassLegs_.erase(held);
        }
        if (bypassLegs_.empty() && !bypassRoutes_.empty()) {
            for (std::size_t index = bypassRoutes_.size(); index > 0U; --index) {
                if (api_->removeBypassRoute(bypassRoutes_[index - 1U])) {
                    bypassRoutes_.erase(bypassRoutes_.begin() + static_cast<std::ptrdiff_t>(index - 1U));
                }
            }
            bypassCleanupRequired_ = !bypassRoutes_.empty();
        }
        if (bypassRoutes_.empty()) bypassCleanupRequired_ = false;
        return !bypassCleanupRequired_;
    } catch (...) {
        return false;
    }
}

VpnAdapterResult WindowsWireGuardNetworkPolicy::updateUserspaceCaptureRoutes(const std::uint64_t luid,
    const std::vector<WireGuardIpPrefix>& routes) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        auto* const leg = findLeg(luid);
        if (!journalHealthy_ || anyRecoveredLocked() || !leg || leg->cleanupRequired ||
            leg->replacementDebt || leg->suspensionPending || !leg->record.committed ||
            leg->record.plan.role != WindowsWireGuardNetworkPlanRole::Active ||
            !leg->record.plan.userspaceEndpointLease || !userspaceLeaseObservedLocked(*leg))
            return {.error = VpnAdapterError::ObservationFailure};
        if (routes.empty() && leg->userspaceCaptureRoutes.empty()) return {};
        if (!leg->inverseInterfaceGuid) leg->inverseInterfaceGuid = api_->routeInterfaceGuid(luid);
        if (!leg->inverseInterfaceGuid ||
            api_->ownedRouteInterfaceExists(luid, *leg->inverseInterfaceGuid) != std::optional<bool>{true})
            return {.error = VpnAdapterError::ObservationFailure};

        const auto previous = leg->record.plan.routes;
        auto desired = previous;
        for (const auto& prefix : leg->userspaceCaptureRoutes) std::erase(desired, prefix);
        std::vector<WireGuardIpPrefix> additions;
        for (const auto& prefix : routes) {
            if (!prefixIsValid(prefix, false)) return {.error = VpnAdapterError::InvalidConfiguration};
            if (contains(desired, prefix)) continue;
            additions.push_back(prefix);
            desired.push_back(prefix);
        }
        auto staged = previous;
        for (const auto& prefix : desired) appendInversePrefix(staged, prefix);
        if (staged.size() > windowsWireGuardPayloadRouteLimit(leg->record.plan.inverseMode, true))
            return {.error = VpnAdapterError::InvalidConfiguration};
        const bool committed = [&] {
            try {
                return refreshInverseRoutesLocked(*leg, staged, false) &&
                    api_->observeStagedRoutingPayload(luid, leg->record.plan) &&
                    refreshInverseRoutesLocked(*leg, desired, false) && observePayloadLocked(*leg);
            } catch (...) { return false; }
        }();
        if (committed) {
            leg->userspaceCaptureRoutes = std::move(additions);
            return {};
        }
        try {
            if (!leg->replacementDebt) {
                leg->cleanupRequired = false;
                if (refreshInverseRoutesLocked(*leg, previous, false) && observePayloadLocked(*leg))
                    return {.error = VpnAdapterError::NetworkCommitFailure};
            }
        } catch (...) { }
        leg->cleanupRequired = true;
        return {.error = VpnAdapterError::CleanupFailure};
    } catch (...) { return {.error = VpnAdapterError::NetworkCommitFailure}; }
}

bool WindowsWireGuardNetworkPolicy::observe(
    const std::uint64_t interfaceLuid,
    const WireGuardConfiguration& configuration)
{
    try {
        std::scoped_lock lock(mutex_);
        // Bind expected selectors to the same serialized plan generation as
        // route readback. A learned-prefix refresh may finish while health is
        // waiting for this mutex; a pre-lock snapshot would reject its valid
        // newly committed payload routes as an active native failure.
        auto plan = makePayloadPlan(configuration);
        const Leg* leg = findLeg(interfaceLuid);
        if (leg && leg->record.plan.userspaceEndpointLease) {
            for (const auto& prefix : leg->userspaceCaptureRoutes) appendInversePrefix(plan.routes, prefix);
        }
        const WindowsRouteDiagnosticScope routeScope(WindowsRouteReason::NativeObservation,
            leg ? leg->diagnosticGeneration : 0U, 0U, true);
        auto stored = leg == nullptr ? WindowsWireGuardNetworkPlan{} : leg->record.plan;
        stored.physicalHostRoute.reset();
        stored.userspaceEndpointLease.reset();
        if (leg != nullptr && leg->record.plan.userspaceEndpointLease) stored.endpointTcp = false;
        if (leg != nullptr && leg->routingRules) {
            stored.routes = leg->routingBaseRoutes;
            stored.routingBaseRouteCount = 0U;
        }
        return journalHealthy_ && !anyRecoveredLocked() && leg != nullptr &&
               !leg->cleanupRequired && !leg->suspensionPending && stored == plan &&
               leg->record.committed &&
               (!leg->record.plan.userspaceEndpointLease || userspaceLeaseObservedLocked(*leg)) &&
               (!leg->record.plan.physicalHostRoute ||
                (leg->record.physicalHostRouteAdded &&
                 api_->observePhysicalEndpointRoute(*leg->record.plan.physicalHostRoute))) &&
               observePayloadLocked(*leg);
    } catch (...) {
        return false;
    }
}

std::shared_ptr<const WindowsWireGuardNetworkPlan> WindowsWireGuardNetworkPolicy::currentPayloadPlan(
    const std::uint64_t interfaceLuid) const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const Leg* leg = findLeg(interfaceLuid);
        if (!journalHealthy_ || anyRecoveredLocked() || leg == nullptr ||
            leg->cleanupRequired || leg->suspensionPending || !prepared(*leg) ||
            (leg->record.plan.role == WindowsWireGuardNetworkPlanRole::Active && !leg->record.committed)) return {};
        return std::make_shared<const WindowsWireGuardNetworkPlan>(leg->record.plan);
    } catch (...) { return {}; }
}

bool WindowsWireGuardNetworkPolicy::observeCurrent(
    const std::uint64_t interfaceLuid)
{
    try {
        std::scoped_lock lock(mutex_);
        const Leg* leg = findLeg(interfaceLuid);
        const WindowsRouteDiagnosticScope routeScope(WindowsRouteReason::NativeObservation,
            leg ? leg->diagnosticGeneration : 0U, 0U, true);
        if (!journalHealthy_ || anyRecoveredLocked() || leg == nullptr ||
            leg->cleanupRequired || leg->suspensionPending) return managedAwgPolicyFailure(3053U);
        if (leg->record.plan.role == WindowsWireGuardNetworkPlanRole::UserspaceEndpoint) {
            return userspaceLeaseObservedLocked(*leg) || managedAwgPolicyFailure(3081U);
        }
        if (leg->record.plan.userspaceEndpointLease) {
            const bool checkStandbyPayload = leg->record.plan.role == WindowsWireGuardNetworkPlanRole::Standby &&
                applicationBoundXrayLease(*leg->record.plan.userspaceEndpointLease, leg->record.plan.endpointTcp);
            return (userspaceLeaseObservedLocked(*leg) &&
                (leg->record.plan.endpointOnly
                    ? prepared(*leg) && (checkStandbyPayload ? api_->observe(interfaceLuid, leg->record.plan)
                        : api_->observeUserspaceLeakGuard(interfaceLuid, leg->record.plan.endpoint, true))
                    : leg->record.committed && api_->observe(interfaceLuid, leg->record.plan))) ||
                managedAwgPolicyFailure(3082U);
        }
        if (leg->record.plan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby) {
            if (hasSuspendedActive(interfaceLuid)) return prepared(*leg) && leg->record.routeInterfaceGuid &&
                api_->observePromotingStandbyProbe(interfaceLuid, leg->record.plan, *leg->record.routeInterfaceGuid);
            if (leg->record.plan.inverseMode &&
                !standbyProbeActiveRoutesPreferredLocked(interfaceLuid, leg->record.plan.routes)) return managedAwgPolicyFailure(3054U);
            return (prepared(*leg) && api_->observe(interfaceLuid, leg->record.plan)) ||
                managedAwgPolicyFailure(3083U);
        }
        if (leg->record.plan.role != WindowsWireGuardNetworkPlanRole::Active) {
            if (!prepared(*leg) || !api_->observeEndpointOnlyLeakGuard(interfaceLuid, leg->record.plan.endpoint))
                return managedAwgPolicyFailure(3084U);
            if (leg->record.plan.role == WindowsWireGuardNetworkPlanRole::SuspendedActive) return true;
            return (leg->record.plan.physicalHostRoute && api_->observePhysicalEndpointRoute(*leg->record.plan.physicalHostRoute) &&
                (!leg->record.routeCreationReceipts || api_->observe(interfaceLuid, leg->record.plan))) || managedAwgPolicyFailure(3084U);
        }
        return (leg->record.committed &&
               (!leg->record.plan.physicalHostRoute ||
                (leg->record.physicalHostRouteAdded &&
                 api_->observePhysicalEndpointRoute(*leg->record.plan.physicalHostRoute))) &&
               observePayloadLocked(*leg)) || managedAwgPolicyFailure(3085U);
    } catch (...) {
        return managedAwgPolicyFailure(3055U);
    }
}

bool WindowsWireGuardNetworkPolicy::rollback(
    const std::uint64_t interfaceLuid) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!journalHealthy_) {
            return false;
        }
        Leg* leg = findLeg(interfaceLuid);
        if (leg == nullptr) {
            return true;
        }
        return rollbackLocked(*leg);
    } catch (...) {
        return false;
    }
}

bool WindowsWireGuardNetworkPolicy::prepareUserspaceAdapterRetirement(
    const std::uint64_t interfaceLuid) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!journalHealthy_ || !userspaceNativeLuid(interfaceLuid)) return false;
        Leg* leg = findLeg(interfaceLuid);
        if (leg == nullptr) return true;
        // This exception to adapter-close-before-release is only for a real
        // userspace payload leg with its separately retained lifetime lease.
        // It never grants removal authority over ordinary WG/LAN interfaces.
        if (leg->replacementDebt || !leg->record.plan.userspaceEndpointLease) return false;
        const Leg* lease = findLeg(*leg->record.plan.userspaceEndpointLease);
        if (lease == nullptr || lease->replacementDebt ||
            lease->record.plan.role != WindowsWireGuardNetworkPlanRole::UserspaceEndpoint ||
            lease->record.plan.endpoint != leg->record.plan.endpoint ||
            lease->record.plan.endpointTcp != leg->record.plan.endpointTcp) return false;
        if (!rollbackLocked(*leg, WindowsRouteReason::UserspaceRetirement) ||
            !removeInterfaceConfigurationLocked(*leg, interfaceVanishedLocked(interfaceLuid))) return false;
        leg->userspaceRetirementPrepared = true;
        leg->suspensionPending = false;
        // Do not remove either guard or clear either durable record here.
        // The native fixed-GUID helper now sees no remaining interface debt;
        // release() finishes only after the child/job termination is proven.
        return true;
    } catch (...) { return false; }
}

bool WindowsWireGuardNetworkPolicy::release(
    const std::uint64_t interfaceLuid) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!journalHealthy_) {
            return false;
        }
        Leg* leg = findLeg(interfaceLuid);
        if (leg == nullptr) {
            return true;
        }
        return releaseLocked(*leg);
    } catch (...) {
        return false;
    }
}

bool WindowsWireGuardNetworkPolicy::releaseMissingInterface(
    const std::uint64_t interfaceLuid) noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!journalHealthy_) {
            return false;
        }
        Leg* leg = findLeg(interfaceLuid);
        if (leg == nullptr || !leg->recovered || leg->replacementDebt) {
            return false;
        }
        if (leg->record.plan.endpointOnly) return releaseLocked(*leg);
        const auto exists = api_->interfaceExists(interfaceLuid);
        if (!exists.has_value() || *exists) {
            return false;
        }

        // Routes, addresses, MTU and interface-bound DNS are gone with the
        // vanished adapter. A promoted standby can still own a physical
        // endpoint host route, so remove that host-owned row before dropping
        // the guard and before clearing the durable obligation.
        if (leg->record.physicalHostRouteAdded) {
            if (!leg->record.plan.physicalHostRoute ||
                !removePhysicalRouteLocked(*leg)) {
                return false;
            }
            auto next = leg->record;
            next.physicalHostRouteAdded = false;
            next.committed = false;
            if (!persistNext(*leg, std::move(next))) {
                return false;
            }
        }
        if (leg->record.guardInstalled &&
            !api_->removeLeakGuard(interfaceLuid)) {
            return false;
        }
        const auto cleared = journal_->clear(leg->record);
        if (cleared != WindowsWireGuardNetworkJournalError::None) {
            if (cleared == WindowsWireGuardNetworkJournalError::Conflict) {
                leg->replacementDebt = true;
                leg->cleanupRequired = true;
            }
            return false;
        }
        const auto position = std::ranges::find(
            legs_, interfaceLuid, [](const Leg& value) {
                return value.record.interfaceLuid;
            });
        if (position != legs_.end()) {
            legs_.erase(position);
        }
        std::erase(managedEndpointLuids_, interfaceLuid);
        return true;
    } catch (...) {
        return false;
    }
}

bool WindowsWireGuardNetworkPolicy::durableEmptyConfirmedLocked() const
{
    return confirmEmptyWindowsWireGuardNetworkJournal(*journal_);
}

bool WindowsWireGuardNetworkPolicy::canReleaseGlobalGuard() const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!journalHealthy_ || !legs_.empty() || !bypassLegs_.empty() ||
            !bypassRoutes_.empty() || bypassCleanupRequired_) {
            return false;
        }
        return durableEmptyConfirmedLocked();
    } catch (...) {
        return false;
    }
}

bool WindowsWireGuardNetworkPolicy::retirementDebtIsolatedToUserspaceLeases(
    const std::vector<std::uint64_t>& allowedLeaseKeys) const noexcept
{
    try {
        const std::scoped_lock lock(mutex_);
        if (!journalHealthy_ || allowedLeaseKeys.empty() ||
            !uniqueValues(allowedLeaseKeys) ||
            !std::ranges::all_of(allowedLeaseKeys, userspaceLeaseKey)) return false;
        for (const auto& leg : legs_) {
            const auto& r = leg.record;
            if (leg.recovered || leg.replacementDebt || leg.suspensionPending ||
                !isValidWindowsWireGuardNetworkJournalRecord(r) ||
                !r.addressesAdded.empty() || !r.routesAdded.empty() || r.ipv4MtuChanged ||
                r.ipv6MtuChanged || r.dnsChanged || r.committed || r.underlayRouteAdded) return false;
            if (r.plan.role == WindowsWireGuardNetworkPlanRole::UserspaceEndpoint) {
                if (!contains(allowedLeaseKeys, r.interfaceLuid)) return false;
            } else {
                if (!leg.userspaceRetirementPrepared || !r.plan.userspaceEndpointLease ||
                    !contains(allowedLeaseKeys, *r.plan.userspaceEndpointLease) ||
                    r.physicalHostRouteAdded) return false;
                const auto* lease = findLeg(*r.plan.userspaceEndpointLease);
                if (!lease || lease->record.plan.role != WindowsWireGuardNetworkPlanRole::UserspaceEndpoint ||
                    lease->record.plan.endpoint != r.plan.endpoint ||
                    lease->record.plan.endpointTcp != r.plan.endpointTcp) return false;
            }
        }
        const auto durable = journal_->load();
        if (!durable.loaded() || durable.records.size() != legs_.size()) return false;
        return std::ranges::all_of(durable.records, [this, &durable](const auto& record) {
            const auto* leg = findLeg(record.interfaceLuid);
            return leg && leg->record == record &&
                std::ranges::count(durable.records, record.interfaceLuid,
                    &WindowsWireGuardNetworkJournalRecord::interfaceLuid) == 1;
        });
    } catch (...) { return false; }
}

bool WindowsWireGuardNetworkPolicy::isIsolatedUserspaceRetirementLuid(
    const std::uint64_t interfaceLuid) const noexcept
{
    try {
        const std::scoped_lock lock(mutex_);
        const auto* leg = findLeg(interfaceLuid);
        if (!journalHealthy_ || !leg || leg->recovered || leg->replacementDebt ||
            leg->suspensionPending) return false;
        const auto& r = leg->record;
        if (!isValidWindowsWireGuardNetworkJournalRecord(r) ||
            !r.addressesAdded.empty() || !r.routesAdded.empty() || r.ipv4MtuChanged ||
            r.ipv6MtuChanged || r.dnsChanged || r.committed || r.underlayRouteAdded) return false;
        if (r.plan.role == WindowsWireGuardNetworkPlanRole::UserspaceEndpoint) {
            // Legacy endpoint records lack the physical GUID/result ledger.
            // A synthetic key alone is never enough to bypass admission.
            if (!userspaceLeaseKey(r.interfaceLuid) || !r.routeCreationReceipts ||
                !r.physicalRouteInterfaceGuid ||
                r.physicalRouteCreationReceipt == WindowsOwnedRouteReceipt::LegacyUnowned) return false;
        } else {
            if (!leg->userspaceRetirementPrepared || !r.plan.userspaceEndpointLease ||
                !userspaceLeaseKey(*r.plan.userspaceEndpointLease) || r.physicalHostRouteAdded) return false;
            const auto* lease = findLeg(*r.plan.userspaceEndpointLease);
            if (!lease || lease->recovered || lease->replacementDebt ||
                lease->record.plan.role != WindowsWireGuardNetworkPlanRole::UserspaceEndpoint ||
                !lease->record.routeCreationReceipts || !lease->record.physicalRouteInterfaceGuid ||
                lease->record.plan.endpoint != r.plan.endpoint ||
                lease->record.plan.endpointTcp != r.plan.endpointTcp) return false;
        }
        // Another active WG leg may legitimately exist during reserve creation.
        // It is not skipped by this per-record proof; every caller still has
        // to admit each other pending LUID independently.
        const auto durable = journal_->load();
        if (!durable.loaded() || durable.records.size() != legs_.size()) return false;
        return std::ranges::all_of(durable.records, [this, &durable](const auto& record) {
            const auto* current = findLeg(record.interfaceLuid);
            return current && current->record == record &&
                std::ranges::count(durable.records, record.interfaceLuid,
                    &WindowsWireGuardNetworkJournalRecord::interfaceLuid) == 1;
        });
    } catch (...) { return false; }
}

bool WindowsWireGuardNetworkPolicy::releaseGlobalGuard() noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!journalHealthy_ || !legs_.empty() || !bypassLegs_.empty() ||
            !bypassRoutes_.empty() || bypassCleanupRequired_) {
            return false;
        }
        // Re-read durable state at the release boundary. A successful cleanup
        // cached in memory is not enough if storage can no longer be read.
        return durableEmptyConfirmedLocked() && api_->releaseGlobalGuard();
    } catch (...) {
        return false;
    }
}

bool WindowsWireGuardNetworkPolicy::journalHealthy() const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return journalHealthy_;
    } catch (...) {
        return false;
    }
}

bool WindowsWireGuardNetworkPolicy::recoveryRequired() const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return journalHealthy_ && anyRecoveredLocked();
    } catch (...) {
        return true;
    }
}

bool WindowsWireGuardNetworkPolicy::hasReplacementDebt() const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        return std::ranges::any_of(
            legs_, [](const Leg& leg) { return leg.replacementDebt; });
    } catch (...) {
        return true;
    }
}

bool WindowsWireGuardNetworkPolicy::hasReplacementDebt(
    const std::uint64_t interfaceLuid) const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        const auto* leg = findLeg(interfaceLuid);
        return leg != nullptr && leg->replacementDebt;
    } catch (...) {
        return true;
    }
}

std::vector<std::uint64_t> WindowsWireGuardNetworkPolicy::
    pendingInterfaceLuids() const noexcept
{
    try {
        std::scoped_lock lock(mutex_);
        if (!journalHealthy_) {
            return {};
        }
        std::vector<std::uint64_t> luids;
        luids.reserve(legs_.size());
        for (const Leg& leg : legs_) {
            luids.push_back(leg.record.interfaceLuid);
        }
        return luids;
    } catch (...) {
        return {};
    }
}

// Whether the interface behind a leg is positively gone.
//
// Every obligation this journal tracks except the endpoint permit is scoped to
// an interface: routes, interface-bound DNS, MTU and addresses all disappear
// with the adapter that carried them. Undoing them one by one on an interface
// that no longer exists is not merely wasted work — IP-Helper answers "not
// found", which this code cannot tell apart from a genuine failure, so the leg
// would be quarantined for good and every later create() would be refused.
//
// A vanished interface is the normal case on this path, not an anomaly: the
// WireGuardNT adapter is destroyed the moment its last handle closes, and
// cleanup deliberately closes that handle before withdrawing permits so that
// no interface is ever left up without its exemption.
//
// `nullopt` — the interface could not be observed at all — stays fail-closed:
// an interface that might still be up must not have its permits withdrawn.
bool WindowsWireGuardNetworkPolicy::interfaceVanishedLocked(
    const std::uint64_t interfaceLuid) noexcept
{
    try {
        const auto* leg = findLeg(interfaceLuid);
        const auto exists = leg && leg->record.routeCreationReceipts && leg->record.routeInterfaceGuid
            ? api_->ownedRouteInterfaceExists(interfaceLuid, *leg->record.routeInterfaceGuid) : api_->interfaceExists(interfaceLuid);
        if (!exists || !*exists) return exists.has_value();
        // An identity-less recovered .89 row cannot authorize changes to a
        // live foreign interface after LUID reuse. Exact AWG rows were migrated
        // at load; retire only the old bookkeeping for TAP/MainPC/LAN instead.
        if (leg && leg->recovered && !leg->record.routeCreationReceipts &&
            !leg->record.plan.lanOnly && !leg->record.plan.endpointOnly && !leg->record.plan.userspaceEndpointLease)
            return api_->routeInterfaceGuid(interfaceLuid).has_value();
        return false;
    } catch (...) {
        return false;
    }
}

bool WindowsWireGuardNetworkPolicy::hasSuspendedActive(const std::uint64_t reserveLuid) const noexcept
{
    return std::ranges::any_of(legs_, [&](const Leg& active) {
        return active.record.interfaceLuid != reserveLuid && !active.cleanupRequired && !active.replacementDebt &&
            active.record.plan.role == WindowsWireGuardNetworkPlanRole::SuspendedActive && prepared(active);
    });
}

bool WindowsWireGuardNetworkPolicy::prepared(const Leg& leg) const noexcept
{
    const auto& record = leg.record;
    if (!record.guardInstalled) {
        return false;
    }
    switch (record.plan.role) {
    case WindowsWireGuardNetworkPlanRole::Active:
        return !record.plan.endpointOnly &&
            record.addressesAdded.size() ==
                record.plan.interfaceAddresses.size() &&
            record.ipv4MtuChanged && record.ipv6MtuChanged;
    case WindowsWireGuardNetworkPlanRole::Standby:
        return record.plan.endpointOnly &&
            (record.plan.userspaceEndpointLease ? !record.physicalHostRouteAdded : record.physicalHostRouteAdded) &&
            record.addressesAdded.empty() && !record.ipv4MtuChanged &&
            !record.ipv6MtuChanged && record.routesAdded.empty() &&
            !record.dnsChanged && !record.committed;
    case WindowsWireGuardNetworkPlanRole::SuspendedActive:
        return record.plan.endpointOnly && !record.physicalHostRouteAdded &&
            record.addressesAdded.empty() && !record.ipv4MtuChanged &&
            !record.ipv6MtuChanged && record.routesAdded.empty() &&
            !record.dnsChanged && !record.committed;
    case WindowsWireGuardNetworkPlanRole::UserspaceEndpoint:
        return record.plan.endpointOnly && record.physicalHostRouteAdded &&
            record.plan.physicalHostRoute.has_value() &&
            record.addressesAdded.empty() && record.routesAdded.empty() &&
            !record.ipv4MtuChanged && !record.ipv6MtuChanged && !record.dnsChanged && !record.committed;
    case WindowsWireGuardNetworkPlanRole::ProbeStandby:
        return !record.plan.endpointOnly && record.physicalHostRouteAdded && record.committed &&
            record.addressesAdded == record.plan.interfaceAddresses &&
            record.ipv4MtuChanged && record.ipv6MtuChanged && record.routesAdded == record.plan.routes &&
            !record.dnsChanged;
    }
    return false;
}

bool WindowsWireGuardNetworkPolicy::applyInterfaceConfigurationLocked(
    Leg& leg, const bool adoptExistingAddresses)
{
    auto& state = leg.record;
    const std::uint64_t interfaceLuid = state.interfaceLuid;
    const ScopedPlanObservation familyObservation(*api_, interfaceLuid);
    for (const auto& address : state.plan.interfaceAddresses) {
        if (contains(state.addressesAdded, address)) {
            continue;
        }
        // Claim is read-only: failed proof must not journal ownership of a
        // foreign row that cleanup could then delete.
        if (adoptExistingAddresses && !api_->claimUserspaceAddress(interfaceLuid, address)) {
            leg.cleanupRequired = true;
            return managedAwgPolicyFailure(3056U);
        }
        state.addressesAdded.push_back(address);
        if (!persistCurrent(leg)) {
            state.addressesAdded.pop_back();
            return managedAwgPolicyFailure(3057U);
        }
        const bool configured = adoptExistingAddresses ||
            (state.plan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby
                ? api_->addStandbyProbeAddress(interfaceLuid, address) : api_->addAddress(interfaceLuid, address));
        if (!configured) {
            leg.cleanupRequired = true;
            return managedAwgPolicyFailure(3058U);
        }
    }
    if (!state.ipv4MtuChanged) {
        state.ipv4MtuChanged = true;
        if (!persistCurrent(leg)) {
            state.ipv4MtuChanged = false;
            return managedAwgPolicyFailure(3059U);
        }
        if (!api_->setMtu(
                interfaceLuid, WireGuardAddressFamily::Ipv4, state.plan.mtu)) {
            leg.cleanupRequired = true;
            return managedAwgPolicyFailure(3060U);
        }
    }
    if (!state.ipv6MtuChanged) {
        state.ipv6MtuChanged = true;
        if (!persistCurrent(leg)) {
            state.ipv6MtuChanged = false;
            return managedAwgPolicyFailure(3061U);
        }
        if (!api_->setMtu(
                interfaceLuid, WireGuardAddressFamily::Ipv6, state.plan.mtu)) {
            leg.cleanupRequired = true;
            return managedAwgPolicyFailure(3062U);
        }
    }
    return true;
}

bool WindowsWireGuardNetworkPolicy::removeInterfaceConfigurationLocked(
    Leg& leg, const bool vanished) noexcept
{
    if (leg.replacementDebt) {
        return false;
    }
    if (!vanished && leg.recovered && !leg.record.routeCreationReceipts &&
        !leg.record.plan.lanOnly && !leg.record.plan.endpointOnly && !leg.record.plan.userspaceEndpointLease) return false;
    const std::uint64_t interfaceLuid = leg.record.interfaceLuid;
    bool cleaned = true;
    if (leg.record.ipv6MtuChanged) {
        auto next = leg.record;
        next.ipv6MtuChanged = false;
        if ((vanished ||
             api_->restoreMtu(interfaceLuid,
                              WireGuardAddressFamily::Ipv6,
                              leg.record.snapshot.ipv6Mtu)) &&
            persistNext(leg, std::move(next))) {
        } else {
            if (leg.replacementDebt) return false;
            cleaned = false;
        }
    }
    if (leg.record.ipv4MtuChanged) {
        auto next = leg.record;
        next.ipv4MtuChanged = false;
        if ((vanished ||
             api_->restoreMtu(interfaceLuid,
                              WireGuardAddressFamily::Ipv4,
                              leg.record.snapshot.ipv4Mtu)) &&
            persistNext(leg, std::move(next))) {
        } else {
            if (leg.replacementDebt) return false;
            cleaned = false;
        }
    }
    std::size_t addressIndex = leg.record.addressesAdded.size();
    while (addressIndex > 0U) {
        --addressIndex;
        auto next = leg.record;
        const auto address = next.addressesAdded[addressIndex];
        next.addressesAdded.erase(next.addressesAdded.begin() +
                                  static_cast<std::ptrdiff_t>(addressIndex));
        if ((vanished || api_->removeAddress(interfaceLuid, address)) &&
            persistNext(leg, std::move(next))) {
            addressIndex = leg.record.addressesAdded.size();
        } else {
            if (leg.replacementDebt) return false;
            cleaned = false;
        }
    }
    return cleaned;
}

bool WindowsWireGuardNetworkPolicy::addPhysicalRouteLocked(Leg& leg)
{
    auto& state = leg.record;
    if (state.routeCreationReceipts && !state.physicalRouteInterfaceGuid) {
        auto next = state;
        next.physicalRouteInterfaceGuid = api_->routeInterfaceGuid(state.plan.physicalHostRoute->interfaceLuid);
        if (!next.physicalRouteInterfaceGuid || !persistNext(leg, std::move(next))) return managedAwgPolicyFailure(3063U);
    }
    const auto previousReceipt = state.physicalRouteCreationReceipt;
    state.physicalHostRouteAdded = true;
    if (state.routeCreationReceipts) state.physicalRouteCreationReceipt = WindowsOwnedRouteReceipt::Pending;
    if (!persistCurrent(leg)) {
        state.physicalHostRouteAdded = false;
        state.physicalRouteCreationReceipt = previousReceipt;
        return managedAwgPolicyFailure(3064U);
    }
    const auto created = state.routeCreationReceipts
        ? api_->createOwnedPhysicalEndpointRoute(*state.plan.physicalHostRoute, *state.physicalRouteInterfaceGuid)
        : api_->addPhysicalEndpointRoute(*state.plan.physicalHostRoute);
    if (state.routeCreationReceipts) {
        auto next = state;
        next.physicalRouteCreationReceipt = created == WindowsLanUnderlayCreateResult::Created
            ? WindowsOwnedRouteReceipt::Created : WindowsOwnedRouteReceipt::Unowned;
        if (!persistNext(leg, std::move(next))) { leg.cleanupRequired = true; return managedAwgPolicyFailure(3065U); }
        if (created == WindowsLanUnderlayCreateResult::Created &&
            api_->finalizeOwnedPhysicalEndpointRoute(*state.plan.physicalHostRoute, *state.physicalRouteInterfaceGuid)) return true;
        if (created == WindowsLanUnderlayCreateResult::AlreadyExists &&
            api_->canBorrowPermanentPhysicalEndpointRoute(*state.plan.physicalHostRoute, *state.physicalRouteInterfaceGuid))
            return true; // Unowned persists: neither finalize nor cleanup may modify it.
    } else if (created == WindowsLanUnderlayCreateResult::Created) return true;
    else if (created == WindowsLanUnderlayCreateResult::AlreadyExists) {
        auto next = state;
        next.physicalHostRouteAdded = false;
        if (!persistNext(leg, std::move(next))) journalHealthy_ = false;
    }
    leg.cleanupRequired = true;
    return managedAwgPolicyFailure(3066U);
}

bool WindowsWireGuardNetworkPolicy::removePhysicalRouteLocked(Leg& leg) noexcept
{
    if (!leg.record.plan.physicalHostRoute) return false;
    // Legacy journals never persisted the physical interface GUID or a Created
    // receipt. A public LAN/TAP/WireGuard route is not ours by tuple alone.
    if (leg.recovered && !leg.record.routeCreationReceipts) return true;
    if (leg.record.routeCreationReceipts &&
        leg.record.physicalRouteCreationReceipt == WindowsOwnedRouteReceipt::Created) {
        const auto& ownedRoute = *leg.record.plan.physicalHostRoute;
        for (auto& other : legs_) {
            if (&other == &leg || !other.record.physicalHostRouteAdded ||
                !other.record.plan.physicalHostRoute) continue;
            const auto& referencedRoute = *other.record.plan.physicalHostRoute;
            // Source address and metric are not part of the native host-row
            // key. A privacy-address change must not hide a current borrower.
            if (referencedRoute.interfaceLuid != ownedRoute.interfaceLuid ||
                referencedRoute.destination != ownedRoute.destination ||
                referencedRoute.nextHop != ownedRoute.nextHop) continue;
            // An existing positive Created receipt may be transferred, never
            // inferred from the row's tuple/metric. Save the recipient first:
            // after a crash duplicate receipts are safe because this same
            // reference check prevents deletion until the final lease ends.
            if (other.replacementDebt || !other.record.routeCreationReceipts ||
                referencedRoute.metric != ownedRoute.metric ||
                other.record.physicalRouteInterfaceGuid != leg.record.physicalRouteInterfaceGuid ||
                !leg.record.physicalRouteInterfaceGuid ||
                !api_->canBorrowPermanentPhysicalEndpointRoute(referencedRoute, *leg.record.physicalRouteInterfaceGuid) ||
                (other.record.physicalRouteCreationReceipt != WindowsOwnedRouteReceipt::Unowned &&
                 other.record.physicalRouteCreationReceipt != WindowsOwnedRouteReceipt::Created)) return false;
            if (other.record.physicalRouteCreationReceipt == WindowsOwnedRouteReceipt::Unowned) {
                auto next = other.record;
                next.physicalRouteCreationReceipt = WindowsOwnedRouteReceipt::Created;
                if (!persistNext(other, std::move(next))) return false;
            }
            return true;
        }
    }
    if (leg.record.routeCreationReceipts) {
        if (leg.record.physicalRouteCreationReceipt == WindowsOwnedRouteReceipt::Pending)
            return api_->physicalEndpointRouteAbsent(*leg.record.plan.physicalHostRoute);
        if (leg.record.physicalRouteCreationReceipt == WindowsOwnedRouteReceipt::Unowned ||
            leg.record.physicalRouteCreationReceipt == WindowsOwnedRouteReceipt::LegacyUnowned) return true;
    }
    return leg.record.routeCreationReceipts ? leg.record.physicalRouteInterfaceGuid &&
        api_->removeOwnedPhysicalEndpointRoute(*leg.record.plan.physicalHostRoute, *leg.record.physicalRouteInterfaceGuid)
        : api_->removePhysicalEndpointRoute(*leg.record.plan.physicalHostRoute);
}

bool WindowsWireGuardNetworkPolicy::addPayloadRouteLocked(
    Leg& leg, const WireGuardIpPrefix route)
{
    // persistNext replaces the whole record, including its plan vectors.
    // The tuple and each caller's route iteration must outlive that replacement.
    auto& state = leg.record;
    state.routesAdded.reserve(state.plan.routes.size());
    if (state.routeCreationReceipts) state.routeCreationReceipts->reserve(state.plan.routes.size());
    state.routesAdded.push_back(route);
    if (state.routeCreationReceipts) state.routeCreationReceipts->push_back(WindowsOwnedRouteReceipt::Pending);
    if (!persistCurrent(leg)) {
        state.routesAdded.pop_back();
        if (state.routeCreationReceipts) state.routeCreationReceipts->pop_back();
        return managedAwgPolicyFailure(3067U);
    }
    if (!state.routeCreationReceipts) {
        if (api_->addRoute(state.interfaceLuid, route)) return true;
        leg.cleanupRequired = true;
        return managedAwgPolicyFailure(3068U);
    }
    const bool probe = state.plan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby;
    const auto created = probe ? api_->createOwnedStandbyProbeRoute(state.interfaceLuid, route, *state.routeInterfaceGuid)
        : api_->createOwnedRoute(state.interfaceLuid, route, *state.routeInterfaceGuid);
    auto next = state;
    next.routeCreationReceipts->back() = created == WindowsOwnedRouteCreateResult::Created
        ? WindowsOwnedRouteReceipt::Created : WindowsOwnedRouteReceipt::Unowned;
    if (!persistNext(leg, std::move(next))) {
        // Even a successful OS create remains an unowned Pending intent if
        // its receipt could not be committed. Helper teardown settles it.
        leg.cleanupRequired = true;
        return managedAwgPolicyFailure(3069U);
    }
    if (created == WindowsOwnedRouteCreateResult::NotApplicable ||
        (created == WindowsOwnedRouteCreateResult::Created && (probe
            ? api_->finalizeOwnedStandbyProbeRoute(state.interfaceLuid, route, *state.routeInterfaceGuid)
            : api_->finalizeOwnedRoute(state.interfaceLuid, route, *state.routeInterfaceGuid)))) return true;
    leg.cleanupRequired = true;
    return managedAwgPolicyFailure(3070U);
}

bool WindowsWireGuardNetworkPolicy::persistCurrent(Leg& leg) noexcept
{
    try {
        if (leg.replacementDebt ||
            !isValidWindowsWireGuardNetworkJournalRecord(leg.record)) {
            return managedAwgPolicyFailure(3071U);
        }
        const auto saved = journal_->save(leg.record);
        if (saved == WindowsWireGuardNetworkJournalError::Conflict) {
            leg.replacementDebt = true;
            leg.cleanupRequired = true;
        }
        return saved == WindowsWireGuardNetworkJournalError::None || managedAwgPolicyFailure(3086U);
    } catch (...) {
        return managedAwgPolicyFailure(3072U);
    }
}

bool WindowsWireGuardNetworkPolicy::persistNext(
    Leg& leg, WindowsWireGuardNetworkJournalRecord next) noexcept
{
    try {
        if (leg.replacementDebt || next.interfaceLuid != leg.record.interfaceLuid ||
            !isValidWindowsWireGuardNetworkJournalRecord(next)) {
            return managedAwgPolicyFailure(3073U);
        }
        const auto saved = journal_->save(next);
        if (saved != WindowsWireGuardNetworkJournalError::None) {
            if (saved == WindowsWireGuardNetworkJournalError::Conflict) {
                leg.replacementDebt = true;
                leg.cleanupRequired = true;
            }
            return managedAwgPolicyFailure(3074U);
        }
        leg.record = std::move(next);
        return true;
    } catch (...) {
        return managedAwgPolicyFailure(3075U);
    }
}

bool WindowsWireGuardNetworkPolicy::rollbackLocked(Leg& leg, const WindowsRouteReason reason) noexcept
{
    const WindowsRouteDiagnosticScope routeScope(reason, leg.diagnosticGeneration, 0U, true);
    if (leg.replacementDebt) {
        return false;
    }
    if (leg.record.plan.role == WindowsWireGuardNetworkPlanRole::UserspaceEndpoint &&
        leaseReferencedLocked(leg.record.interfaceLuid)) return false;
    if (!leg.record.plan.lanOnly && !leg.record.plan.endpointOnly) {
        if (!releaseBypassLocked(leg.record.interfaceLuid)) return false;
        if (leg.routingRules) {
            // Revoke grants before moving or deleting the underlay routes.
            // Block policy stays installed until the owning guard is retired.
            // After the exact-owned Stop opening, the interruption fence
            // forbids publishing even a narrowed version of the old policy.
            const bool retired = api_->routingRulesPublicationStopped()
                ? api_->retireRoutingRulesForStop(leg.record.interfaceLuid)
                : withdrawRoutingRulesDirectLocked(leg);
            if (!retired) return false;
            const bool otherHolder = std::ranges::any_of(legs_, [&](const Leg& other) {
                return &other != &leg && other.routingRules && other.record.committed &&
                    other.record.plan.role == WindowsWireGuardNetworkPlanRole::Active;
            });
            if (!otherHolder && !api_->removeRoutingRulesBypassRoutes(routingBypassRoutes_)) return false;
            if (!otherHolder) routingBypassRoutes_.clear();
        }
    }
    if (leg.record.plan.endpointOnly && leg.record.physicalHostRouteAdded) {
        if (!removePhysicalRouteLocked(leg)) {
            return false;
        }
        auto next = leg.record;
        next.physicalHostRouteAdded = false;
        next.committed = false;
        if (!persistNext(leg, std::move(next))) {
            return false;
        }
    }
    if (leg.record.plan.endpointOnly) {
        if (leg.record.underlayRouteAdded) {
            if (!api_->removeLanUnderlayRoute(*leg.record.plan.underlayRoute)) return false;
            auto next = leg.record;
            next.underlayRouteAdded = false;
            next.committed = false;
            if (!persistNext(leg, std::move(next))) return false;
        }
        if (leg.record.committed) {
            auto next = leg.record;
            next.committed = false;
            if (!persistNext(leg, std::move(next))) return false;
        }
        leg.cleanupRequired = false;
        return true;
    }
    const std::uint64_t interfaceLuid = leg.record.interfaceLuid;
    // Routes and interface-bound DNS went with the interface if it is gone.
    // The journal still has to record that they are undone, so the record is
    // written down in either case; only the OS call is skipped.
    const bool vanished = interfaceVanishedLocked(interfaceLuid);
    if (!vanished && leg.recovered && !leg.record.routeCreationReceipts &&
        !leg.record.plan.lanOnly && !leg.record.plan.userspaceEndpointLease) return false;
    if (!vanished && leg.record.routeCreationReceipts &&
        contains(*leg.record.routeCreationReceipts, WindowsOwnedRouteReceipt::Pending)) {
        // Create may have completed before the crash, or never run at all.
        // Neither possibility grants ownership of a live public route row.
        return false;
    }
    bool cleaned = true;
    if (leg.record.dnsChanged) {
        auto next = leg.record;
        next.dnsChanged = false;
        next.committed = false;
        if ((vanished ||
             api_->restoreDns(interfaceLuid, leg.record.snapshot)) &&
            persistNext(leg, std::move(next))) {
        } else {
            if (leg.replacementDebt) return false;
            cleaned = false;
        }
    }
    std::size_t routeIndex = leg.record.routesAdded.size();
    while (routeIndex > 0U) {
        --routeIndex;
        auto next = leg.record;
        const auto route = next.routesAdded[routeIndex];
        const auto receipt = next.routeCreationReceipts
            ? (*next.routeCreationReceipts)[routeIndex] : WindowsOwnedRouteReceipt::Created;
        next.routesAdded.erase(next.routesAdded.begin() +
                               static_cast<std::ptrdiff_t>(routeIndex));
        if (next.routeCreationReceipts) next.routeCreationReceipts->erase(
            next.routeCreationReceipts->begin() + static_cast<std::ptrdiff_t>(routeIndex));
        next.committed = false;
        if ((vanished || receipt == WindowsOwnedRouteReceipt::Unowned ||
            (leg.record.routeCreationReceipts ? (leg.record.plan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby
                ? api_->removeOwnedStandbyProbeRoute(interfaceLuid, route, *leg.record.routeInterfaceGuid)
                : api_->removeOwnedRoute(interfaceLuid, route, *leg.record.routeInterfaceGuid)) : (leg.record.plan.lanOnly
                ? api_->removeLanRoute(interfaceLuid, route, leg.record.plan.lanGateway)
                : api_->removeRoute(interfaceLuid, route)))) &&
            persistNext(leg, std::move(next))) {
            routeIndex = leg.record.routesAdded.size();
        } else {
            if (leg.replacementDebt) return false;
            cleaned = false;
        }
    }
    if (leg.record.committed) {
        auto next = leg.record;
        next.committed = false;
        if (!persistNext(leg, std::move(next))) {
            if (leg.replacementDebt) return false;
            cleaned = false;
        }
    }
    if (leg.record.physicalHostRouteAdded) {
        auto next = leg.record;
        next.physicalHostRouteAdded = false;
        next.committed = false;
        if (removePhysicalRouteLocked(leg) &&
            persistNext(leg, std::move(next))) {
        } else {
            if (leg.replacementDebt) return false;
            cleaned = false;
        }
    }
    if (cleaned) {
        leg.cleanupRequired = false;
    }
    return cleaned;
}

bool WindowsWireGuardNetworkPolicy::releaseLocked(Leg& leg) noexcept
{
    if (leg.replacementDebt) {
        return false;
    }
    if (!rollbackLocked(leg, WindowsRouteReason::PolicyRelease)) {
        return false;
    }
    const std::uint64_t interfaceLuid = leg.record.interfaceLuid;
    // Same reasoning as in `rollbackLocked`, and it is this function that
    // needs it most: cleanup closes the adapter handle — which destroys a
    // WireGuardNT adapter — before calling release, so on the WireGuard path
    // the interface is normally already gone by the time we get here.
    const bool vanished = interfaceVanishedLocked(interfaceLuid);
    bool cleaned = removeInterfaceConfigurationLocked(leg, vanished);
    if (!cleaned) {
        return false;
    }
    if (leg.record.guardInstalled) {
        // Drops this interface's exemption only. The block that holds every
        // other leg is global policy and survives; taking it down is a
        // separate, explicitly authorised operation.
        if (!api_->removeLeakGuard(interfaceLuid)) {
            return false;
        }
    }
    const auto cleared = journal_->clear(leg.record);
    if (cleared != WindowsWireGuardNetworkJournalError::None) {
        if (cleared == WindowsWireGuardNetworkJournalError::Conflict) {
            leg.replacementDebt = true;
            leg.cleanupRequired = true;
        }
        return false;
    }
    const auto position = std::ranges::find(
        legs_, interfaceLuid, [](const Leg& value) {
            return value.record.interfaceLuid;
        });
    if (position != legs_.end()) {
        legs_.erase(position);
    }
    std::erase(managedEndpointLuids_, interfaceLuid);
    return true;
}

} // namespace devour::agent

#endif
