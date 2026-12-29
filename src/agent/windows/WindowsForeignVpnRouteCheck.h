#pragma once
#ifdef _WIN32

#include "agent/WireGuardConfiguration.h"
#include "agent/windows/WindowsForeignVpnClassifier.h"
#include "agent/windows/WindowsInterfaceTable.h"
#include <functional>
#include <memory>
#include <string>

namespace devour::agent {

struct WindowsForeignVpnRoutePlan {
    std::vector<WireGuardIpPrefix> proposedRoutes;
    std::vector<WireGuardIpPrefix> bypassPrefixes;
    std::vector<WireGuardIpAddress> probeTargets;
    std::vector<WireGuardIpAddress> dnsServers;
    std::optional<WireGuardIpAddress> entryEndpoint;
    // Zero is preflight. A live userspace session supplies its exact owned
    // interface so actual route plus interface metrics replace predictions.
    std::uint64_t activeInterfaceLuid{0U};
};
enum class WindowsForeignVpnRouteStatus { Clear, Unavailable, ForeignFullTunnel };
struct WindowsForeignVpnRouteWitness {
    bool available{false};
    // Index into the fixed public controls for assessment.addressFamily.
    std::uint8_t controlIndex{0U};
    std::uint8_t prefixLength{0U};
    std::uint64_t metric{0U};
    bool ownedPresent{false};
    std::uint8_t ownedPrefixLength{0U};
    std::uint64_t ownedMetric{0U};
};
struct WindowsForeignVpnRouteAssessment {
    WindowsForeignVpnRouteStatus status{WindowsForeignVpnRouteStatus::Unavailable};
    std::uint64_t interfaceLuid{0U};
    std::wstring interfaceName;
    // Native AF_INET/AF_INET6 for a positive foreign verdict, otherwise zero.
    std::uint16_t addressFamily{0U};
    WindowsForeignVpnRouteWitness routeWitness;
};
using WindowsForeignVpnRouteChecker = std::function<WindowsForeignVpnRouteAssessment(const WindowsForeignVpnRoutePlan&)>;

[[nodiscard]] inline std::uint32_t windowsForeignIpv4Number(const WireGuardIpAddress& value) noexcept
{
    return (static_cast<std::uint32_t>(value.bytes[0]) << 24U) |
        (static_cast<std::uint32_t>(value.bytes[1]) << 16U) |
        (static_cast<std::uint32_t>(value.bytes[2]) << 8U) | value.bytes[3];
}

// Pure projection of the same complete IP Helper snapshots consumed by the
// inventory. Each route competes with the planned Devour routes by LPM/cost.
[[nodiscard]] inline WindowsForeignVpnRouteAssessment assessWindowsForeignVpnRoutes(
    const std::span<const MIB_IF_ROW2> interfaces,
    const std::span<const MIB_IPFORWARD_ROW2> routes,
    const std::span<const MIB_IPINTERFACE_ROW> ipInterfaces,
    const std::span<const std::array<std::uint8_t, 16U>> excludedGuids,
    const WindowsForeignVpnRoutePlan& plan,
    const std::span<const std::pair<std::uint64_t, WindowsRasConnectionKind>> rasKinds = {},
    const std::span<const std::uint64_t> excludedLuids = {})
{
    using namespace foreignvpn;
    if (excludedGuids.empty() || interfaces.size() > 1024U ||
        routes.size() > MaximumWindowsRouteTableEntries) return {};
    if (plan.activeInterfaceLuid != 0U) {
        if (ipInterfaces.empty() || std::ranges::find(excludedLuids, plan.activeInterfaceLuid) != excludedLuids.end())
            return {};
        const auto active = std::ranges::find(interfaces, plan.activeInterfaceLuid,
            [](const auto& row) { return row.InterfaceLuid.Value; });
        if (active == interfaces.end() || active->OperStatus != IfOperStatusUp ||
            active->Type == IF_TYPE_SOFTWARE_LOOPBACK) return {};
        std::array<std::uint8_t, 16U> guid{};
        std::memcpy(guid.data(), &active->InterfaceGuid, guid.size());
        if (std::ranges::find(excludedGuids, guid) == excludedGuids.end()) return {};
    }
    std::vector<Ipv4RouteClaim> claims;
    std::vector<Ipv6RouteClaim> claimsV6;
    for (const auto& route : routes) {
        const auto family = route.DestinationPrefix.Prefix.si_family;
        if (route.Loopback || !route.ValidLifetime || (family != AF_INET && family != AF_INET6) ||
            route.DestinationPrefix.PrefixLength > (family == AF_INET ? 32U : 128U) ||
            std::ranges::find(excludedLuids, route.InterfaceLuid.Value) != excludedLuids.end()) continue;
        const auto found = std::ranges::find(interfaces, route.InterfaceLuid.Value,
            [](const auto& row) { return row.InterfaceLuid.Value; });
        if (found == interfaces.end() || found->OperStatus != IfOperStatusUp ||
            found->Type == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        std::array<std::uint8_t, 16U> guid{};
        std::memcpy(guid.data(), &found->InterfaceGuid, guid.size());
        const bool owned = std::ranges::find(excludedGuids, guid) != excludedGuids.end();
        if (owned && route.InterfaceLuid.Value != plan.activeInterfaceLuid) continue;
        const auto ip = std::ranges::find_if(ipInterfaces, [&](const auto& row) {
            return row.InterfaceLuid.Value == route.InterfaceLuid.Value && row.Family == family;
        });
        if (route.InterfaceLuid.Value == plan.activeInterfaceLuid &&
            (ip == ipInterfaces.end() || !ip->Connected)) return {};
        if (!ipInterfaces.empty() && (ip == ipInterfaces.end() || !ip->Connected)) continue;
        const auto ras = std::ranges::find(rasKinds, route.InterfaceLuid.Value, &std::pair<std::uint64_t, WindowsRasConnectionKind>::first);
        const auto kind = ras == rasKinds.end() ? WindowsRasConnectionKind::Unknown : ras->second;
        const auto metric = static_cast<std::uint64_t>(route.Metric) + (ip == ipInterfaces.end() ? 0U : ip->Metric);
        const auto isForeign = !owned && foreignVpnInterface(windowsVpnInterfaceFacts(*found, kind));
        if (family == AF_INET) {
            claims.push_back({.network = ntohl(route.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr),
                .prefixLength = route.DestinationPrefix.PrefixLength, .interfaceId = route.InterfaceLuid.Value,
                .metric = metric, .foreignVpn = isForeign});
        } else {
            Ipv6Address address{};
            std::memcpy(address.data(), &route.DestinationPrefix.Prefix.Ipv6.sin6_addr, address.size());
            claimsV6.push_back({address, route.DestinationPrefix.PrefixLength, route.InterfaceLuid.Value, metric, isForeign});
        }
    }
    std::vector<Ipv4RouteClaim> proposed, bypass;
    std::vector<Ipv6RouteClaim> proposedV6, bypassV6;
    if (plan.activeInterfaceLuid == 0U) {
        for (const auto& prefix : plan.proposedRoutes) if (prefix.address.family == WireGuardAddressFamily::Ipv4)
            proposed.push_back({windowsForeignIpv4Number(prefix.address), prefix.prefixLength, ~std::uint64_t{0U}, 0U, false});
        else if (prefix.address.family == WireGuardAddressFamily::Ipv6)
            proposedV6.push_back({prefix.address.bytes, prefix.prefixLength, ~std::uint64_t{0U}, 0U, false});
    }
    for (const auto& prefix : plan.bypassPrefixes) if (prefix.address.family == WireGuardAddressFamily::Ipv4)
        bypass.push_back({windowsForeignIpv4Number(prefix.address), prefix.prefixLength});
    else if (prefix.address.family == WireGuardAddressFamily::Ipv6)
        bypassV6.push_back({prefix.address.bytes, prefix.prefixLength});
    std::vector<std::uint32_t> destinations(RepresentativePublicIpv4Destinations.begin(), RepresentativePublicIpv4Destinations.end());
    std::vector<Ipv6Address> destinationsV6(RepresentativePublicIpv6Destinations.begin(), RepresentativePublicIpv6Destinations.end());
    for (const auto& address : plan.probeTargets) if (address.family == WireGuardAddressFamily::Ipv4)
        destinations.push_back(windowsForeignIpv4Number(address));
    else if (address.family == WireGuardAddressFamily::Ipv6) destinationsV6.push_back(address.bytes);
    for (const auto& address : plan.dnsServers) if (address.family == WireGuardAddressFamily::Ipv4)
        destinations.push_back(windowsForeignIpv4Number(address));
    else if (address.family == WireGuardAddressFamily::Ipv6) destinationsV6.push_back(address.bytes);
    std::ranges::sort(destinations);
    destinations.erase(std::unique(destinations.begin(), destinations.end()), destinations.end());
    const auto entry = plan.entryEndpoint && plan.entryEndpoint->family == WireGuardAddressFamily::Ipv4
        ? std::optional<std::uint32_t>{windowsForeignIpv4Number(*plan.entryEndpoint)} : std::nullopt;
    const auto entryV6 = plan.entryEndpoint && plan.entryEndpoint->family == WireGuardAddressFamily::Ipv6
        ? std::optional<Ipv6Address>{plan.entryEndpoint->bytes} : std::nullopt;
    auto foreign = fullIpv4ForeignVpn(claims, proposed, entry, bypass, destinations);
    auto family = static_cast<std::uint16_t>(AF_INET);
    if (!foreign) {
        foreign = fullIpv6ForeignVpn(claimsV6, proposedV6, entryV6, bypassV6, destinationsV6);
        family = static_cast<std::uint16_t>(AF_INET6);
    }
    if (!foreign) return {.status = WindowsForeignVpnRouteStatus::Clear};
    const auto row = std::ranges::find(interfaces, *foreign, [](const auto& value) { return value.InterfaceLuid.Value; });
    const auto facts = windowsVpnInterfaceFacts(*row);
    WindowsForeignVpnRouteWitness witness;
    if (family == AF_INET) {
        auto combined = claims;
        combined.insert(combined.end(), proposed.begin(), proposed.end());
        std::vector<Ipv4RouteClaim> active;
        for (const auto& claim : claims) if (plan.activeInterfaceLuid && claim.interfaceId == plan.activeInterfaceLuid)
            active.push_back(claim);
        for (std::size_t i = 0U; i < RepresentativePublicIpv4Destinations.size(); ++i) {
            const auto destination = RepresentativePublicIpv4Destinations[i];
            if (entry == destination || std::ranges::any_of(bypass,
                    [destination](const auto& prefix) { return ipv4PrefixContains(prefix, destination); })) continue;
            const auto winner = bestIpv4Route(combined, destination);
            if (!winner || winner->interfaceId != *foreign) continue;
            const auto own = bestIpv4Route(active, destination);
            witness = {.available = true, .controlIndex = static_cast<std::uint8_t>(i),
                .prefixLength = winner->prefixLength, .metric = winner->metric, .ownedPresent = own.has_value(),
                .ownedPrefixLength = own ? own->prefixLength : std::uint8_t{0U}, .ownedMetric = own ? own->metric : 0U};
            break;
        }
    } else {
        auto combined = claimsV6;
        combined.insert(combined.end(), proposedV6.begin(), proposedV6.end());
        std::vector<Ipv6RouteClaim> active;
        for (const auto& claim : claimsV6) if (plan.activeInterfaceLuid && claim.interfaceId == plan.activeInterfaceLuid)
            active.push_back(claim);
        for (std::size_t i = 0U; i < RepresentativePublicIpv6Destinations.size(); ++i) {
            const auto& destination = RepresentativePublicIpv6Destinations[i];
            if (entryV6 == destination || std::ranges::any_of(bypassV6,
                    [&](const auto& prefix) { return ipv6PrefixContains(prefix, destination); })) continue;
            const auto winner = bestIpv6Route(combined, destination);
            if (!winner || winner->interfaceId != *foreign) continue;
            const auto own = bestIpv6Route(active, destination);
            witness = {.available = true, .controlIndex = static_cast<std::uint8_t>(i),
                .prefixLength = winner->prefixLength, .metric = winner->metric, .ownedPresent = own.has_value(),
                .ownedPrefixLength = own ? own->prefixLength : std::uint8_t{0U}, .ownedMetric = own ? own->metric : 0U};
            break;
        }
    }
    return {.status = WindowsForeignVpnRouteStatus::ForeignFullTunnel, .interfaceLuid = *foreign,
        .interfaceName = std::wstring(facts.alias.empty() ? facts.description : facts.alias), .addressFamily = family,
        .routeWitness = witness};
}

[[nodiscard]] inline WindowsForeignVpnRouteAssessment readWindowsForeignVpnRouteAssessment(
    const std::span<const std::array<std::uint8_t, 16U>> excludedGuids,
    const WindowsForeignVpnRoutePlan& plan) noexcept
{
    try {
        PMIB_IF_TABLE2 rawInterfaces = nullptr;
        if (readWindowsInterfaceTable(&rawInterfaces) != NO_ERROR || !rawInterfaces) return {};
        const std::unique_ptr<MIB_IF_TABLE2, decltype(&FreeMibTable)> interfaces(rawInterfaces, &FreeMibTable);
        PMIB_IPFORWARD_TABLE2 rawRoutes = nullptr;
        if (GetIpForwardTable2(AF_UNSPEC, &rawRoutes) != NO_ERROR || !rawRoutes) return {};
        const std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> routes(rawRoutes, &FreeMibTable);
        PMIB_IPINTERFACE_TABLE rawIp = nullptr;
        if (GetIpInterfaceTable(AF_UNSPEC, &rawIp) != NO_ERROR || !rawIp) return {};
        const std::unique_ptr<MIB_IPINTERFACE_TABLE, decltype(&FreeMibTable)> ip(rawIp, &FreeMibTable);
        if (interfaces->NumEntries > 1024U || routes->NumEntries > MaximumWindowsRouteTableEntries ||
            ip->NumEntries > 4096U) return {};
        std::vector<std::pair<std::uint64_t, WindowsRasConnectionKind>> ras;
        for (ULONG i = 0U; i < interfaces->NumEntries; ++i) if (interfaces->Table[i].Type == IF_TYPE_PPP)
            ras.emplace_back(interfaces->Table[i].InterfaceLuid.Value, windowsReadRasConnectionKind(interfaces->Table[i]));
        return assessWindowsForeignVpnRoutes({interfaces->Table, interfaces->NumEntries},
            {routes->Table, routes->NumEntries}, {ip->Table, ip->NumEntries}, excludedGuids, plan, ras);
    } catch (...) { return {}; }
}
} // namespace devour::agent
#endif
