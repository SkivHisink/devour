#pragma once

#ifdef _WIN32

#include "agent/windows/WindowsForeignVpnClassifier.h"
#include "agent/windows/WindowsInterfaceTable.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"
#include "agent/WireGuardConfiguration.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <optional>
#include <span>
#include <vector>

namespace devour::agent {

inline constexpr std::size_t MaximumWindowsDirectLanPrefixes = 32U;

// An ephemeral observation of one already selected physical endpoint route.
// It is never a durable RFC1918 policy or an independent nested-VPN route.
struct WindowsDirectLanPolicy {
    std::uint64_t underlayLuid{0U};
    std::vector<WireGuardIpPrefix> prefixes;
    [[nodiscard]] bool operator==(const WindowsDirectLanPolicy&) const noexcept = default;
};

namespace direct_lan_detail {
[[nodiscard]] inline std::optional<WireGuardIpAddress> address(const SOCKADDR_INET& value) noexcept
{
    WireGuardIpAddress result;
    if (value.si_family == AF_INET) {
        result.family = WireGuardAddressFamily::Ipv4;
        std::memcpy(result.bytes.data(), &value.Ipv4.sin_addr, 4U);
    } else if (value.si_family == AF_INET6) {
        result.family = WireGuardAddressFamily::Ipv6;
        std::memcpy(result.bytes.data(), &value.Ipv6.sin6_addr, 16U);
    } else return std::nullopt;
    return result;
}
[[nodiscard]] inline bool ordinaryUnicast(const WireGuardIpAddress& value) noexcept
{
    const auto& bytes = value.bytes;
    if (std::ranges::all_of(bytes, [](const auto byte) { return byte == 0U; })) return false;
    if (value.family == WireGuardAddressFamily::Ipv4)
        return bytes[0] != 0U && bytes[0] != 127U && bytes[0] < 224U;
    if (value.family != WireGuardAddressFamily::Ipv6 || bytes[0] == 0xffU) return false;
    return !(std::ranges::all_of(bytes.begin(), bytes.end() - 1,
        [](const auto byte) { return byte == 0U; }) && bytes.back() == 1U);
}
[[nodiscard]] inline WireGuardIpPrefix network(WireGuardIpAddress value, const std::uint8_t length) noexcept
{
    for (unsigned bit = length; bit < 128U; ++bit)
        value.bytes[bit / 8U] &= static_cast<std::uint8_t>(~(0x80U >> (bit % 8U)));
    return {.address = value, .prefixLength = length};
}
[[nodiscard]] inline bool prefixLess(const WireGuardIpPrefix& left, const WireGuardIpPrefix& right) noexcept
{
    if (left.address.family != right.address.family) return left.address.family < right.address.family;
    if (left.address.bytes != right.address.bytes) return left.address.bytes < right.address.bytes;
    return left.prefixLength < right.prefixLength;
}
}

// Both an assigned subnet and an exact directly-on-link route must witness a
// prefix. A gateway route to a corporate network is not local LAN authority.
[[nodiscard]] inline std::optional<WindowsDirectLanPolicy> makeWindowsDirectLanPolicy(
    const std::span<const MIB_IF_ROW2> interfaces,
    const std::span<const MIB_UNICASTIPADDRESS_ROW> addresses,
    const std::span<const MIB_IPFORWARD_ROW2> routes,
    const std::uint64_t underlayLuid,
    const std::span<const std::array<std::uint8_t, 16U>> excludedGuids,
    const WindowsRasConnectionKind rasKind = WindowsRasConnectionKind::Unknown,
    const bool allOnLink = false)
{
    if (!underlayLuid || excludedGuids.empty() || interfaces.size() > 1024U ||
        addresses.size() > 8192U || routes.size() > MaximumWindowsRouteTableEntries) return std::nullopt;
    const MIB_IF_ROW2* selected = nullptr;
    for (const auto& row : interfaces) if (row.InterfaceLuid.Value == underlayLuid) {
        if (selected) return std::nullopt;
        selected = &row;
    }
    if (!selected || selected->OperStatus != IfOperStatusUp) return std::nullopt;
    std::array<std::uint8_t, 16U> guid{};
    std::memcpy(guid.data(), &selected->InterfaceGuid, guid.size());
    if (std::ranges::find(excludedGuids, guid) != excludedGuids.end() ||
        foreignvpn::classifyVpnInterface(windowsVpnInterfaceFacts(*selected, rasKind)) !=
            foreignvpn::InterfaceClassification::Underlay) return std::nullopt;
    WindowsDirectLanPolicy result{.underlayLuid = underlayLuid};
    for (const auto& row : addresses) {
        if (row.InterfaceLuid.Value != underlayLuid || !row.ValidLifetime ||
            row.DadState != IpDadStatePreferred) continue;
        const auto source = direct_lan_detail::address(row.Address);
        if (!source || !direct_lan_detail::ordinaryUnicast(*source)) continue;
        const auto bits = source->family == WireGuardAddressFamily::Ipv4 ? 32U : 128U;
        if (!row.OnLinkPrefixLength || row.OnLinkPrefixLength >= bits) continue;
        const auto prefix = direct_lan_detail::network(*source, row.OnLinkPrefixLength);
        if (!direct_lan_detail::ordinaryUnicast(prefix.address) ||
            (!allOnLink && !wireGuardIpPrefixIsLocalLan(prefix))) continue;
        const bool onLink = std::ranges::any_of(routes, [&](const auto& route) {
            if (route.InterfaceLuid.Value != underlayLuid || route.Loopback || !route.ValidLifetime ||
                route.DestinationPrefix.PrefixLength != prefix.prefixLength) return false;
            const auto destination = direct_lan_detail::address(route.DestinationPrefix.Prefix);
            const auto nextHop = direct_lan_detail::address(route.NextHop);
            return destination && nextHop && destination->family == source->family &&
                nextHop->family == source->family && *destination == prefix.address &&
                std::ranges::all_of(nextHop->bytes, [](const auto byte) { return byte == 0U; });
        });
        if (onLink) result.prefixes.push_back(prefix);
    }
    std::ranges::sort(result.prefixes, direct_lan_detail::prefixLess);
    result.prefixes.erase(std::unique(result.prefixes.begin(), result.prefixes.end()), result.prefixes.end());
    if (result.prefixes.size() > MaximumWindowsDirectLanPrefixes) return std::nullopt;
    return result;
}

[[nodiscard]] inline std::optional<WindowsDirectLanPolicy> readWindowsDirectLanPolicy(
    const std::uint64_t underlayLuid,
    const std::span<const std::array<std::uint8_t, 16U>> excludedGuids, const bool allOnLink = false) noexcept
{
    try {
        PMIB_IF_TABLE2 rawInterfaces = nullptr;
        PMIB_UNICASTIPADDRESS_TABLE rawAddresses = nullptr;
        PMIB_IPFORWARD_TABLE2 rawRoutes = nullptr;
        struct Tables {
            PMIB_IF_TABLE2& interfaces;
            PMIB_UNICASTIPADDRESS_TABLE& addresses;
            PMIB_IPFORWARD_TABLE2& routes;
            ~Tables() { if (interfaces) FreeMibTable(interfaces); if (addresses) FreeMibTable(addresses);
                if (routes) FreeMibTable(routes); }
        } tables{rawInterfaces, rawAddresses, rawRoutes};
        const auto interfaceStatus = readWindowsInterfaceTable(&rawInterfaces);
        if (interfaceStatus != NO_ERROR || !rawInterfaces) {
            windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(6100), interfaceStatus);
            return std::nullopt;
        }
        const auto addressStatus = GetUnicastIpAddressTable(AF_UNSPEC, &rawAddresses);
        if (addressStatus != NO_ERROR || !rawAddresses) {
            windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(6101), addressStatus);
            return std::nullopt;
        }
        const auto routeStatus = GetIpForwardTable2(AF_UNSPEC, &rawRoutes);
        if (routeStatus != NO_ERROR || !rawRoutes) {
            windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(6102), routeStatus);
            return std::nullopt;
        }
        if (rawInterfaces->NumEntries > 1024U || rawAddresses->NumEntries > 8192U ||
            rawRoutes->NumEntries > MaximumWindowsRouteTableEntries) return std::nullopt;
        auto rasKind = WindowsRasConnectionKind::Unknown;
        WindowsManagedAwgDiagnosticDetail rasFailure;
        const MIB_IF_ROW2* rasRow = nullptr;
        for (ULONG i = 0U; i < rawInterfaces->NumEntries; ++i)
            if (rawInterfaces->Table[i].InterfaceLuid.Value == underlayLuid) {
                rasRow = &rawInterfaces->Table[i];
                rasKind = windowsReadRasConnectionKind(*rasRow, &rasFailure);
            }
        const auto result = makeWindowsDirectLanPolicy({rawInterfaces->Table, rawInterfaces->NumEntries},
            {rawAddresses->Table, rawAddresses->NumEntries}, {rawRoutes->Table, rawRoutes->NumEntries},
            underlayLuid, excludedGuids, rasKind, allOnLink);
        if (!result && rasRow && rasKind == WindowsRasConnectionKind::Unknown &&
            rasFailure.step != WindowsManagedAwgDiagnosticStep::None &&
            makeWindowsDirectLanPolicy({rawInterfaces->Table, rawInterfaces->NumEntries},
                {rawAddresses->Table, rawAddresses->NumEntries}, {rawRoutes->Table, rawRoutes->NumEntries},
                underlayLuid, excludedGuids, WindowsRasConnectionKind::Broadband, allOnLink))
            windowsManagedAwgDiagnosticFailure(rasFailure.step, rasFailure.status);
        return result;
    } catch (...) { return std::nullopt; }
}

// The offline/connecting owner has no live userspace lease yet. Select only
// a route on a positively classified current underlay, never a tunnel's
// default or a remembered interface from an earlier network.
[[nodiscard]] inline std::optional<WindowsDirectLanPolicy> readWindowsDirectLanPolicyForEndpoint(
    const WireGuardEndpoint& endpoint,
    const std::span<const std::array<std::uint8_t, 16U>> excludedGuids, const bool allOnLink = false) noexcept
{
    try {
        if (!direct_lan_detail::ordinaryUnicast(endpoint.address) || !endpoint.port || excludedGuids.empty())
            return std::nullopt;
        PMIB_IF_TABLE2 interfaces = nullptr;
        const auto interfaceStatus = readWindowsInterfaceTable(&interfaces);
        if (interfaceStatus != NO_ERROR || !interfaces) {
            windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(6110), interfaceStatus);
            return std::nullopt;
        }
        struct Free { PMIB_IF_TABLE2 value; ~Free() { FreeMibTable(value); } } held{interfaces};
        if (interfaces->NumEntries > 1024U) return std::nullopt;
        SOCKADDR_INET destination{};
        destination.si_family = endpoint.address.family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6;
        if (destination.si_family == AF_INET)
            std::memcpy(&destination.Ipv4.sin_addr, endpoint.address.bytes.data(), 4U);
        else std::memcpy(&destination.Ipv6.sin6_addr, endpoint.address.bytes.data(), 16U);
        std::optional<std::uint64_t> selected;
        std::uint8_t selectedPrefix = 0U;
        std::uint64_t selectedMetric = UINT64_MAX;
        WindowsManagedAwgDiagnosticDetail rejectedRoute;
        for (ULONG i = 0U; i < interfaces->NumEntries; ++i) {
            const auto& row = interfaces->Table[i];
            if (!row.InterfaceLuid.Value || row.OperStatus != IfOperStatusUp) continue;
            std::array<std::uint8_t, 16U> guid{};
            std::memcpy(guid.data(), &row.InterfaceGuid, guid.size());
            if (std::ranges::find(excludedGuids, guid) != excludedGuids.end()) continue;
            WindowsManagedAwgDiagnosticDetail rasFailure;
            const auto rasKind = windowsReadRasConnectionKind(row, &rasFailure);
            if (foreignvpn::classifyVpnInterface(windowsVpnInterfaceFacts(row, rasKind)) !=
                    foreignvpn::InterfaceClassification::Underlay) {
                if (rasKind == WindowsRasConnectionKind::Unknown &&
                    rasFailure.step != WindowsManagedAwgDiagnosticStep::None &&
                    foreignvpn::classifyVpnInterface(windowsVpnInterfaceFacts(row, WindowsRasConnectionKind::Broadband)) ==
                        foreignvpn::InterfaceClassification::Underlay &&
                    rejectedRoute.step == WindowsManagedAwgDiagnosticStep::None)
                    rejectedRoute = rasFailure;
                continue;
            }
            auto luid = row.InterfaceLuid;
            MIB_IPFORWARD_ROW2 route{};
            SOCKADDR_INET source{};
            const auto routeStatus = GetBestRoute2(&luid, 0U, nullptr, &destination, 0U, &route, &source);
            if (routeStatus != NO_ERROR) {
                if (rejectedRoute.step == WindowsManagedAwgDiagnosticStep::None)
                    rejectedRoute = {static_cast<WindowsManagedAwgDiagnosticStep>(6111), routeStatus};
                continue;
            }
            if (route.InterfaceLuid.Value != luid.Value || route.Loopback || !route.ValidLifetime) continue;
            MIB_IPINTERFACE_ROW ipInterface{};
            InitializeIpInterfaceEntry(&ipInterface);
            ipInterface.InterfaceLuid = luid;
            ipInterface.Family = destination.si_family;
            const auto ipStatus = GetIpInterfaceEntry(&ipInterface);
            if (ipStatus != NO_ERROR) {
                if (rejectedRoute.step == WindowsManagedAwgDiagnosticStep::None)
                    rejectedRoute = {static_cast<WindowsManagedAwgDiagnosticStep>(6112), ipStatus};
                continue;
            }
            if (!ipInterface.Connected) continue;
            const std::uint64_t metric = static_cast<std::uint64_t>(route.Metric) + ipInterface.Metric;
            const auto prefix = route.DestinationPrefix.PrefixLength;
            if (!selected || prefix > selectedPrefix || (prefix == selectedPrefix && metric < selectedMetric) ||
                (prefix == selectedPrefix && metric == selectedMetric && luid.Value < *selected)) {
                selected = luid.Value; selectedPrefix = prefix; selectedMetric = metric;
            }
        }
        if (!selected) {
            windowsManagedAwgDiagnosticFailure(rejectedRoute.step, rejectedRoute.status);
            return std::nullopt;
        }
        return readWindowsDirectLanPolicy(*selected, excludedGuids, allOnLink);
    } catch (...) { return std::nullopt; }
}

} // namespace devour::agent

#endif
