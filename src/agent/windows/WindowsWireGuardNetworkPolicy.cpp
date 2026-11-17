#include "agent/windows/WindowsWireGuardNetworkPolicy.h"
#include "agent/windows/WindowsInverseDns.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"
#include "agent/windows/WindowsWireGuardNetworkJournal.h"
#include "agent/windows/WindowsAmneziaWireGuardRuntime.h"
#include "agent/OpenVpnLanProfile.h"
#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticSpan.h"

#ifdef _WIN32


#include <algorithm>
#include <limits>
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
    if ((plan.endpointTcp && !plan.userspaceEndpointLease) ||
        (plan.userspaceEndpointLease &&
         (!userspaceLeaseKey(*plan.userspaceEndpointLease) || plan.physicalHostRoute)) ||
        plan.underlayRoute || plan.lanGateway ||
        plan.viaPrimary || !physicalHostRouteValid ||
        plan.interfaceAddresses.empty() ||
        plan.interfaceAddresses.size() > MaximumWireGuardInterfaceAddresses ||
        plan.dnsServers.empty() ||
        plan.dnsServers.size() > MaximumWireGuardDnsServers ||
        plan.routes.empty() ||
        plan.routes.size() > (plan.inverseMode ? MaximumWindowsInverseRoutes : plan.userspaceEndpointLease
            ? MaximumWindowsUserspacePayloadRoutes : MaximumWireGuardAllowedNetworks) ||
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
        if ((leg.record.plan.inverseMode || excludedDomains) && !leg.record.plan.lanOnly &&
            !leg.record.plan.endpointOnly && leg.record.committed &&
            !leg.recovered && !leg.cleanupRequired && !leg.replacementDebt && !leg.suspensionPending &&
            leg.record.plan.role == WindowsWireGuardNetworkPlanRole::Active)
        {
            return inverseBindingLocked(leg);
        }
    }
    return std::nullopt;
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
    if (api_->ownedRouteInterfaceExists(luid, guid) != std::optional<bool>{true} ||
        (leg.record.plan.userspaceEndpointLease && !userspaceLeaseObservedLocked(leg)) ||
        !api_->observe(luid, leg.record.plan) ||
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
            if ((policy.applicationsMode == SplitTunnelMode::Include && probe != probePass) ||
                (policy.applicationsMode != SplitTunnelMode::Include && probePass) ||
                !leg.record.plan.inverseMode || leg.recovered) continue;
            auto routes = policy.applicationsMode == SplitTunnelMode::Include
                ? retainedApplicationCaptureRoutes(leg.record.plan.routes) : std::vector<WireGuardIpPrefix>{};
            for (const auto& prefix : routeBase) appendInversePrefix(routes, prefix);
            appendInverseDns(routes, leg.record.plan.dnsServers);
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
            if (probe && policy.applicationsMode == SplitTunnelMode::Include &&
                !applicationProbeActiveRoutesPreferredLocked(leg.record.interfaceLuid, routes)) return false;
            if (!refreshInverseRoutesLocked(leg, routes)) return false;
        }
    }
    if (!api_->setInversePolicy(true, desired)) return false;
    const std::lock_guard inverseLock(inverseMutex_);
    inverseLearnedPrefixes_ = learned;
    return true;
}

bool WindowsWireGuardNetworkPolicy::refreshInverseRoutesLocked(Leg& leg,
    const std::vector<WireGuardIpPrefix>& desired)
{
    const WindowsRouteDiagnosticScope routeScope(WindowsRouteReason::InverseRefresh,
        leg.diagnosticGeneration, 0U, true);
    if (leg.cleanupRequired || leg.replacementDebt || desired.size() > MaximumWindowsInverseRoutes) return false;
    if (leg.record.plan.routes == desired && leg.record.routesAdded == desired) {
        if (api_->observe(leg.record.interfaceLuid, leg.record.plan)) return true;
        leg.cleanupRequired = true;
        return false;
    }
    auto next = leg.record;
    next.committed = false;
    next.plan.routes = next.routesAdded;
    for (const auto& prefix : desired) appendInversePrefix(next.plan.routes, prefix);
    if (next.plan.routes.size() > MaximumWindowsInverseRoutes || !persistNext(leg, std::move(next))) return false;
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
    if (!persistNext(leg, std::move(next))) return false;
    if (api_->observe(leg.record.interfaceLuid, leg.record.plan)) return true;
    leg.cleanupRequired = true;
    return false;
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
    if (plan.role == WindowsWireGuardNetworkPlanRole::Active && !plan.lanOnly &&
        !api_->setDirectLanChoice(wireGuardValidatedRoutesExcludeLan(plan.routes, plan.dnsServers)
            ? std::optional<WireGuardEndpoint>{plan.endpoint} : std::nullopt)) return false;
    if (plan.userspaceEndpointLease) {
        return api_->installUserspaceLeakGuard(leg.record.interfaceLuid, plan.endpoint, plan.endpointOnly);
    }
    return plan.endpointOnly
        ? api_->installEndpointOnlyLeakGuard(leg.record.interfaceLuid, plan.endpoint, plan.endpointTcp)
        : api_->installLeakGuard(leg.record.interfaceLuid, plan.endpoint);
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
        if (!api_->observeUserspaceLeakGuard(interfaceLuid, leg.record.plan.endpoint, true)) {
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
        if (contains(managedEndpointLuids_, interfaceLuid)) {
            leg.record.routeCreationReceipts.emplace();
            leg.record.routeInterfaceGuid = api_->routeInterfaceGuid(interfaceLuid);
            if (!leg.record.routeInterfaceGuid) { legs_.pop_back(); return managedAwgPolicyFailure(3010U); }
        }
        if (!persistCurrent(leg)) { legs_.pop_back(); return managedAwgPolicyFailure(3011U); }

        leg.record.guardInstalled = true;
        if (!persistCurrent(leg)) { leg.record.guardInstalled = false; return managedAwgPolicyFailure(3012U); }
        if (!installPayloadGuardLocked(leg)) {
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

bool WindowsWireGuardNetworkPolicy::applicationProbeActiveRoutesPreferredLocked(
    const std::uint64_t probeLuid, const std::vector<WireGuardIpPrefix>& routes) const
{
    return std::ranges::any_of(legs_, [&](const auto& active) {
        return active.record.interfaceLuid != probeLuid && !active.cleanupRequired &&
            !active.replacementDebt && !active.recovered && !active.suspensionPending &&
            active.record.plan.role == WindowsWireGuardNetworkPlanRole::Active &&
            !active.record.plan.endpointOnly && active.record.committed && prepared(active) &&
            std::ranges::all_of(routes, [&](const auto& route) {
                return contains(active.record.plan.routes, route) && contains(active.record.routesAdded, route);
            }) && api_->observe(active.record.interfaceLuid, active.record.plan) &&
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
        if (plan.inverseMode && splitTunnel_ &&
            splitTunnel_->snapshot().applicationsMode == SplitTunnelMode::Include) {
            if (!applicationProbeActiveRoutesPreferredLocked(interfaceLuid, plan.routes)) return managedAwgPolicyFailure(3019U);
        }
        for (const auto& route : plan.routes)
            if (!api_->standbyProbeRouteSafe(interfaceLuid, route.address.family)) return managedAwgPolicyFailure(3020U);
        auto snapshot = api_->capture(interfaceLuid);
        const auto guid = api_->routeInterfaceGuid(interfaceLuid);
        if (!snapshot || !guid) return managedAwgPolicyFailure(3021U);
        Leg fresh{.record = {.interfaceLuid = interfaceLuid, .plan = std::move(plan),
            .snapshot = std::move(*snapshot)}};
        fresh.record.routeCreationReceipts.emplace();
        fresh.record.routeInterfaceGuid = guid;
        fresh.record.addressesAdded.reserve(fresh.record.plan.interfaceAddresses.size());
        legs_.reserve(MaximumWindowsWireGuardNetworkLegs);
        legs_.push_back(std::move(fresh));
        Leg& leg = legs_.back();
        if (!persistCurrent(leg)) { legs_.pop_back(); return managedAwgPolicyFailure(3022U); }
        leg.record.guardInstalled = true;
        if (!persistCurrent(leg)) { leg.record.guardInstalled = false; return managedAwgPolicyFailure(3023U); }
        if (!installPayloadGuardLocked(leg) || !addPhysicalRouteLocked(leg) ||
            !applyInterfaceConfigurationLocked(leg, false)) {
            leg.cleanupRequired = true; return managedAwgPolicyFailure(3024U);
        }
        const auto probeRoutes = leg.record.plan.routes;
        for (const auto& route : probeRoutes)
            if (!addPayloadRouteLocked(leg, route)) return managedAwgPolicyFailure(3025U);
        // DNS is deliberately not published to the system resolver. The
        // independent probe supplies these signed servers to DnsQueryEx.
        // The WG adapter is still Down here. Its stack-owned address state
        // can be Deprecated despite the requested Preferred state and
        // infinite lifetimes. Preparation must not claim readiness before
        // WindowsWireGuardNtAdapter raises the adapter and calls the full,
        // Preferred-only observeStandby. Keep the ownership, physical route
        // and losing-default proofs on both sides of the guarded writes.
        if (api_->ownedRouteInterfaceExists(interfaceLuid, *guid) != std::optional<bool>{true} ||
            !api_->observePhysicalEndpointRoute(*leg.record.plan.physicalHostRoute) ||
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
        Leg* found = findLeg(interfaceLuid);
        if (!journalHealthy_ || anyRecoveredLocked() || found == nullptr ||
            found->cleanupRequired ||
            (found->record.plan.role != WindowsWireGuardNetworkPlanRole::Standby &&
             found->record.plan.role != WindowsWireGuardNetworkPlanRole::ProbeStandby) ||
            !prepared(*found) ||
            found->record.plan.endpoint != activePlan.endpoint ||
            found->record.plan.interfaceAddresses != (found->record.plan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby
                ? makeProbePayloadPlan(configuration).interfaceAddresses : activePlan.interfaceAddresses) ||
            found->record.plan.dnsServers != activePlan.dnsServers ||
            found->record.plan.routes != (found->record.plan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby
                ? makeProbePayloadPlan(configuration).routes : activePlan.routes) ||
            found->record.plan.mtu != activePlan.mtu ||
            (adoptExistingAddresses && !found->record.plan.userspaceEndpointLease) ||
            (found->record.plan.userspaceEndpointLease
                ? !userspaceLeaseObservedLocked(*found)
                : !found->record.physicalHostRouteAdded)) {
            return failed(0U);
        }
        Leg& leg = *found;
        activePlan.physicalHostRoute = leg.record.plan.physicalHostRoute;
        activePlan.userspaceEndpointLease = leg.record.plan.userspaceEndpointLease;
        activePlan.endpointTcp = leg.record.plan.endpointTcp;
        const bool diagnosticPayload = leg.record.plan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby;
        const bool activeSuspended = std::ranges::any_of(legs_, [&](const Leg& active) {
            return active.record.interfaceLuid != interfaceLuid && !active.cleanupRequired && !active.replacementDebt &&
                active.record.plan.role == WindowsWireGuardNetworkPlanRole::SuspendedActive && prepared(active);
        });
        if (diagnosticPayload && (!activeSuspended || !leg.record.routeInterfaceGuid ||
            !api_->observePromotingStandbyProbe(interfaceLuid, leg.record.plan, *leg.record.routeInterfaceGuid) ||
            !rollbackLocked(leg, WindowsRouteReason::PromoteProbe) || !removeInterfaceConfigurationLocked(leg, false))) {
            leg.cleanupRequired = true; return failed(11U);
        }
        auto next = leg.record;
        next.plan = std::move(activePlan);
        if (!persistNext(leg, std::move(next))) {
            return failed(1U);
        }
        if (!installPayloadGuardLocked(leg)) {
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
        if ((!bypassAcquired && domainBypassRequired) || (leg.record.plan.userspaceEndpointLease && (!bypassAcquired ||
            !userspaceLeaseObservedLocked(leg) || !api_->observe(interfaceLuid, leg.record.plan)))) {
            (void)releaseBypassLocked(interfaceLuid);
            leg.cleanupRequired = true; return failed(9U);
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
        if (!rollbackLocked(*found, WindowsRouteReason::SuspendActive) ||
            !removeInterfaceConfigurationLocked(
                *found, interfaceVanishedLocked(interfaceLuid))) {
            return false;
        }
        auto next = found->record;
        next.plan.endpointOnly = true;
        next.plan.role = WindowsWireGuardNetworkPlanRole::SuspendedActive;
        // The host route belongs to the immutable journal generation even
        // while its native row is absent. Resume must restore this exact row.
        next.physicalHostRouteAdded = false;
        if (!persistNext(*found, std::move(next))) {
            return false;
        }
        if (!installPayloadGuardLocked(*found) ||
            !(found->record.plan.userspaceEndpointLease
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
        if (!journalHealthy_ || anyRecoveredLocked() || found == nullptr ||
            (!found->suspensionPending &&
             found->record.plan.role != WindowsWireGuardNetworkPlanRole::SuspendedActive) ||
            (found->record.plan.role != WindowsWireGuardNetworkPlanRole::Active &&
             found->record.plan.role != WindowsWireGuardNetworkPlanRole::SuspendedActive) ||
            found->record.plan.endpoint != activePlan.endpoint ||
            found->record.plan.interfaceAddresses != activePlan.interfaceAddresses ||
            found->record.plan.dnsServers != activePlan.dnsServers ||
            found->record.plan.routes != activePlan.routes ||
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
        if (!installPayloadGuardLocked(*found)) {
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
        if ((!bypassAcquired && domainBypassRequired) || (found->record.plan.userspaceEndpointLease &&
                (!bypassAcquired || !userspaceLeaseObservedLocked(*found))) ||
            !api_->observe(interfaceLuid, found->record.plan)) {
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
            expected.physicalHostRoute = leg->record.plan.physicalHostRoute;
            if (!journalHealthy_ || anyRecoveredLocked() || leg->cleanupRequired ||
                leg->record.plan != expected || !prepared(*leg)) return false;
            if (expected.inverseMode && splitTunnel_ &&
                splitTunnel_->snapshot().applicationsMode == SplitTunnelMode::Include &&
                !applicationProbeActiveRoutesPreferredLocked(interfaceLuid, expected.routes)) return false;
            return api_->observe(interfaceLuid, expected);
        }
        return journalHealthy_ && !anyRecoveredLocked() && leg != nullptr &&
            !leg->cleanupRequired &&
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
                : leg->record.physicalHostRouteAdded &&
                    api_->observeEndpointOnlyLeakGuard(interfaceLuid, leg->record.plan.endpoint) &&
                    api_->observePhysicalEndpointRoute(*leg->record.plan.physicalHostRoute));
    } catch (...) { return false; }
}

bool WindowsWireGuardNetworkPolicy::prepareAdoptingAddresses(
    const std::uint64_t interfaceLuid,
    const WireGuardConfiguration& configuration)
{
    return prepareInternal(interfaceLuid, configuration, true);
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
            if (!(state.plan.lanOnly ? api_->installLanLeakGuard(interfaceLuid, state.plan)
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
            if (!bypassAcquired && splitTunnel_ && splitTunnel_->snapshot().mode == SplitTunnelMode::Exclude &&
                !splitTunnel_->snapshot().domains.empty()) {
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
            !api_->observe(leg.record.interfaceLuid, leg.record.plan)) return refused(22U);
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
        const auto plan = makePayloadPlan(configuration);
        const Leg* leg = findLeg(interfaceLuid);
        const WindowsRouteDiagnosticScope routeScope(WindowsRouteReason::NativeObservation,
            leg ? leg->diagnosticGeneration : 0U, 0U, true);
        auto stored = leg == nullptr ? WindowsWireGuardNetworkPlan{} : leg->record.plan;
        stored.physicalHostRoute.reset();
        stored.userspaceEndpointLease.reset();
        if (leg != nullptr && leg->record.plan.userspaceEndpointLease) stored.endpointTcp = false;
        return journalHealthy_ && !anyRecoveredLocked() && leg != nullptr &&
               !leg->cleanupRequired && !leg->suspensionPending && stored == plan &&
               leg->record.committed &&
               (!leg->record.plan.userspaceEndpointLease || userspaceLeaseObservedLocked(*leg)) &&
               (!leg->record.plan.physicalHostRoute ||
                (leg->record.physicalHostRouteAdded &&
                 api_->observePhysicalEndpointRoute(*leg->record.plan.physicalHostRoute))) &&
               api_->observe(interfaceLuid, leg->record.plan);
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
            return (userspaceLeaseObservedLocked(*leg) &&
                (leg->record.plan.endpointOnly
                    ? prepared(*leg) && api_->observeUserspaceLeakGuard(interfaceLuid, leg->record.plan.endpoint, true)
                    : leg->record.committed && api_->observe(interfaceLuid, leg->record.plan))) ||
                managedAwgPolicyFailure(3082U);
        }
        if (leg->record.plan.role == WindowsWireGuardNetworkPlanRole::ProbeStandby) {
            if (leg->record.plan.inverseMode && splitTunnel_ &&
                splitTunnel_->snapshot().applicationsMode == SplitTunnelMode::Include &&
                !applicationProbeActiveRoutesPreferredLocked(interfaceLuid, leg->record.plan.routes)) return managedAwgPolicyFailure(3054U);
            return (prepared(*leg) && api_->observe(interfaceLuid, leg->record.plan)) ||
                managedAwgPolicyFailure(3083U);
        }
        if (leg->record.plan.role != WindowsWireGuardNetworkPlanRole::Active) {
            return (prepared(*leg) &&
                api_->observeEndpointOnlyLeakGuard(interfaceLuid, leg->record.plan.endpoint) &&
                (leg->record.plan.role == WindowsWireGuardNetworkPlanRole::SuspendedActive ||
                 (leg->record.plan.physicalHostRoute &&
                  api_->observePhysicalEndpointRoute(*leg->record.plan.physicalHostRoute)))) ||
                managedAwgPolicyFailure(3084U);
        }
        return (leg->record.committed &&
               (!leg->record.plan.physicalHostRoute ||
                (leg->record.physicalHostRouteAdded &&
                 api_->observePhysicalEndpointRoute(*leg->record.plan.physicalHostRoute))) &&
               api_->observe(interfaceLuid, leg->record.plan)) || managedAwgPolicyFailure(3085U);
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
