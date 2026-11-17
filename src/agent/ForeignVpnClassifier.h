#pragma once
#include <algorithm>
#include <array>
#include <cstdint>
#include <cwctype>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace devour::agent::foreignvpn {
inline constexpr std::uint32_t InterfaceTypePpp = 23U;
inline constexpr std::uint32_t InterfaceTypePropVirtual = 53U;
inline constexpr std::uint32_t InterfaceTypeTunnel = 131U;
inline constexpr std::uint32_t TunnelType6to4 = 11U;
inline constexpr std::uint32_t TunnelTypeIsatap = 13U;
inline constexpr std::uint32_t TunnelTypeTeredo = 14U;
inline constexpr std::uint32_t TunnelTypeIpHttps = 15U;
enum class RasConnectionKind { Unknown, Vpn, Broadband };
enum class InterfaceClassification { Underlay, ForeignVpn, Transition, Unknown };
struct RouteInterface {
    std::uint32_t type{0U};
    std::uint32_t tunnelType{0U};
    bool hardwareInterface{false};
    std::wstring_view alias;
    std::wstring_view description;
    RasConnectionKind rasKind{RasConnectionKind::Unknown};
};
[[nodiscard]] inline bool containsIgnoringCase(const std::wstring_view text, const std::wstring_view needle) noexcept
{
    if (needle.empty() || needle.size() > text.size()) return false;
    return std::search(text.begin(), text.end(), needle.begin(), needle.end(),
        [](const wchar_t a, const wchar_t b) { return std::towlower(a) == std::towlower(b); }) != text.end();
}
[[nodiscard]] inline bool vpnName(const std::wstring_view text) noexcept
{
    static constexpr std::array<std::wstring_view, 35U> markers{
        L"WireGuard", L"Wintun", L"TAP-Windows", L"TAP-Win32", L"OpenVPN",
        L"ovpn-dco", L"Data Channel Offload", L"VPN", L"Tunnel", L"PANGP",
        L"GlobalProtect", L"AnyConnect", L"Cisco Secure Client", L"Juniper",
        L"Pulse Secure", L"Ivanti", L"Check Point", L"SonicWall", L"Fortinet",
        L"FortiClient", L"NordLynx", L"Mullvad", L"Windscribe", L"Surfshark",
        L"Amnezia", L"Outline", L"sing-tun", L"Clash", L"v2rayN", L"Tailscale",
        L"ZeroTier", L"Hamachi", L"Radmin", L"Cloudflare WARP", L"Devour"};
    return std::ranges::any_of(markers, [text](const auto marker) { return containsIgnoringCase(text, marker); });
}
// Ownership is checked by GUID/LUID before classification. Names never
// prove ownership or broadband: PPP requires native RAS metadata.
[[nodiscard]] inline InterfaceClassification classifyVpnInterface(const RouteInterface& row) noexcept
{
    if (row.type == InterfaceTypePpp) {
        if (row.rasKind == RasConnectionKind::Broadband) return InterfaceClassification::Underlay;
        if (row.rasKind == RasConnectionKind::Vpn) return InterfaceClassification::ForeignVpn;
        return vpnName(row.description) || vpnName(row.alias)
            ? InterfaceClassification::ForeignVpn : InterfaceClassification::Unknown;
    }
    if (row.type == InterfaceTypeTunnel) return row.tunnelType == TunnelTypeTeredo ||
        row.tunnelType == TunnelType6to4 || row.tunnelType == TunnelTypeIsatap
        ? InterfaceClassification::Transition : InterfaceClassification::ForeignVpn;
    if (row.type == InterfaceTypePropVirtual) return InterfaceClassification::ForeignVpn;
    if (row.hardwareInterface || row.type == 243U || row.type == 244U) return InterfaceClassification::Underlay;
    if (vpnName(row.description)) return InterfaceClassification::ForeignVpn;
    if (row.type == 6U && (containsIgnoringCase(row.description, L"Hyper-V Virtual Ethernet") ||
        containsIgnoringCase(row.description, L"Network Adapter Multiplexor") ||
        containsIgnoringCase(row.description, L"Network Bridge"))) return InterfaceClassification::Underlay;
    return row.type == 24U ? InterfaceClassification::Unknown : InterfaceClassification::ForeignVpn;
}
[[nodiscard]] inline bool foreignVpnInterface(const RouteInterface& row) noexcept
{ return classifyVpnInterface(row) == InterfaceClassification::ForeignVpn; }

struct Ipv4RouteClaim {
    std::uint32_t network{0U}; // host order
    std::uint8_t prefixLength{0U};
    std::uint64_t interfaceId{0U};
    std::uint64_t metric{0U}; // route plus interface metric
    bool foreignVpn{false};
};
inline constexpr std::array<std::uint32_t, 10U> RepresentativePublicIpv4Destinations{
    0x01010101U, 0x08080808U, 0x17010203U, 0x2d434f0bU, 0x4d580808U,
    0x68100101U, 0x8efa0101U, 0xadc20101U, 0xc100068bU, 0xd043dedeU};
[[nodiscard]] inline bool ipv4PrefixContains(const Ipv4RouteClaim& prefix, const std::uint32_t address) noexcept
{
    if (prefix.prefixLength > 32U) return false;
    const auto mask = prefix.prefixLength == 0U ? 0U : 0xffffffffU << (32U - prefix.prefixLength);
    return (prefix.network & mask) == (address & mask);
}
[[nodiscard]] inline bool publicIpv4Destination(const std::uint32_t address) noexcept
{
    static constexpr std::array<Ipv4RouteClaim, 8U> local{
        Ipv4RouteClaim{0U, 8U}, {0x0a000000U, 8U}, {0x64400000U, 10U},
        {0x7f000000U, 8U}, {0xa9fe0000U, 16U}, {0xac100000U, 12U},
        {0xc0a80000U, 16U}, {0xe0000000U, 3U}};
    return !std::ranges::any_of(local, [address](const auto& prefix) { return ipv4PrefixContains(prefix, address); });
}
// Native route order: longest prefix, then effective metric. Equal-cost
// interfaces are ambiguous and are never positive foreign proof.
[[nodiscard]] inline std::optional<Ipv4RouteClaim> bestIpv4Route(
    const std::span<const Ipv4RouteClaim> routes, const std::uint32_t destination) noexcept
{
    std::optional<Ipv4RouteClaim> best;
    bool ambiguous = false;
    for (const auto& route : routes) {
        if (!route.interfaceId || !ipv4PrefixContains(route, destination)) continue;
        if (!best || route.prefixLength > best->prefixLength ||
            (route.prefixLength == best->prefixLength && route.metric < best->metric)) {
            best = route; ambiguous = false;
        } else if (route.prefixLength == best->prefixLength && route.metric == best->metric &&
            route.interfaceId != best->interfaceId) ambiguous = true;
    }
    return ambiguous ? std::nullopt : best;
}
// Broad takeover only. A corporate /13 or DNS host route is a target
// conflict, not a full tunnel. Proposed own routes participate before arm.
[[nodiscard]] inline std::optional<std::uint64_t> fullIpv4ForeignVpn(
    const std::span<const Ipv4RouteClaim> routes,
    const std::span<const Ipv4RouteClaim> proposedOwnedRoutes = {},
    const std::optional<std::uint32_t> excludedEntry = std::nullopt,
    const std::span<const Ipv4RouteClaim> bypassPrefixes = {},
    const std::span<const std::uint32_t> destinations = RepresentativePublicIpv4Destinations)
{
    std::vector<Ipv4RouteClaim> combined(routes.begin(), routes.end());
    combined.insert(combined.end(), proposedOwnedRoutes.begin(), proposedOwnedRoutes.end());
    std::optional<std::uint64_t> foreign;
    std::vector<std::uint32_t> visited;
    std::size_t considered = 0U;
    bool low = false, high = false;
    for (const auto destination : destinations) {
        if (std::ranges::find(visited, destination) != visited.end()) continue;
        visited.push_back(destination);
        if (!publicIpv4Destination(destination) || excludedEntry == destination ||
            std::ranges::any_of(bypassPrefixes, [destination](const auto& prefix) {
                return ipv4PrefixContains(prefix, destination); })) continue;
        const auto best = bestIpv4Route(combined, destination);
        if (!best || !best->foreignVpn || (foreign && *foreign != best->interfaceId)) return std::nullopt;
        foreign = best->interfaceId; ++considered;
        low = low || destination < 0x80000000U;
        high = high || destination >= 0x80000000U;
    }
    return considered >= 4U && low && high ? foreign : std::nullopt;
}

using Ipv6Address = std::array<std::uint8_t, 16U>;
struct Ipv6RouteClaim {
    Ipv6Address network{};
    std::uint8_t prefixLength{0U};
    std::uint64_t interfaceId{0U};
    std::uint64_t metric{0U};
    bool foreignVpn{false};
};
[[nodiscard]] constexpr Ipv6Address ipv6Address(const std::array<std::uint16_t, 8U> words) noexcept
{
    Ipv6Address result{};
    for (std::size_t i = 0U; i < words.size(); ++i) {
        result[2U * i] = static_cast<std::uint8_t>(words[i] >> 8U);
        result[2U * i + 1U] = static_cast<std::uint8_t>(words[i]);
    }
    return result;
}
// Read-only route controls spread across global-unicast allocations. No
// packets or DNS queries are sent to these addresses by the classifier.
inline constexpr std::array<Ipv6Address, 10U> RepresentativePublicIpv6Destinations{
    ipv6Address({0x2001U,0x4860U,0U,0U,0U,0U,0U,0x8888U}),
    ipv6Address({0x2001U,0x067cU,0U,0U,0U,0U,0U,1U}),
    ipv6Address({0x2404U,0x6800U,0U,0U,0U,0U,0U,1U}),
    ipv6Address({0x2606U,0x4700U,0U,0U,0U,0U,0U,0x1111U}),
    ipv6Address({0x2620U,0x00feU,0U,0U,0U,0U,0U,0x00feU}),
    ipv6Address({0x2800U,0x03f0U,0U,0U,0U,0U,0U,1U}),
    ipv6Address({0x2a00U,0x1450U,0U,0U,0U,0U,0U,1U}),
    ipv6Address({0x2a02U,0x06b8U,0U,0U,0U,0U,0U,1U}),
    ipv6Address({0x2a03U,0x2880U,0U,0U,0U,0U,0U,1U}),
    ipv6Address({0x2c0fU,0xf248U,0U,0U,0U,0U,0U,1U})};

[[nodiscard]] inline bool ipv6PrefixContains(const Ipv6RouteClaim& prefix, const Ipv6Address& address) noexcept
{
    if (prefix.prefixLength > 128U) return false;
    for (unsigned bit = 0U; bit < prefix.prefixLength; ++bit) {
        const auto mask = static_cast<std::uint8_t>(0x80U >> (bit % 8U));
        if ((prefix.network[bit / 8U] & mask) != (address[bit / 8U] & mask)) return false;
    }
    return true;
}
[[nodiscard]] inline bool publicIpv6Destination(const Ipv6Address& address) noexcept
{
    // Current global unicast 2000::/3; ULA, link-local, multicast, loopback,
    // mapped IPv4 and unspecified addresses cannot establish this proof.
    return (address[0] & 0xe0U) == 0x20U &&
        !(address[0] == 0x20U && address[1] == 0x01U && address[2] == 0x0dU && address[3] == 0xb8U);
}
[[nodiscard]] inline std::optional<Ipv6RouteClaim> bestIpv6Route(
    const std::span<const Ipv6RouteClaim> routes, const Ipv6Address& destination) noexcept
{
    std::optional<Ipv6RouteClaim> best;
    bool ambiguous = false;
    for (const auto& route : routes) {
        if (!route.interfaceId || !ipv6PrefixContains(route, destination)) continue;
        if (!best || route.prefixLength > best->prefixLength ||
            (route.prefixLength == best->prefixLength && route.metric < best->metric)) {
            best = route; ambiguous = false;
        } else if (route.prefixLength == best->prefixLength && route.metric == best->metric &&
            route.interfaceId != best->interfaceId) ambiguous = true;
    }
    return ambiguous ? std::nullopt : best;
}
[[nodiscard]] inline std::optional<std::uint64_t> fullIpv6ForeignVpn(
    const std::span<const Ipv6RouteClaim> routes,
    const std::span<const Ipv6RouteClaim> proposedOwnedRoutes = {},
    const std::optional<Ipv6Address> excludedEntry = std::nullopt,
    const std::span<const Ipv6RouteClaim> bypassPrefixes = {},
    const std::span<const Ipv6Address> destinations = RepresentativePublicIpv6Destinations)
{
    std::vector<Ipv6RouteClaim> combined(routes.begin(), routes.end());
    combined.insert(combined.end(), proposedOwnedRoutes.begin(), proposedOwnedRoutes.end());
    std::optional<std::uint64_t> foreign;
    std::vector<Ipv6Address> visited;
    // Require controls from multiple independent /16 allocations; a narrow
    // intercepted origin or a DNS server must remain a target conflict.
    std::vector<std::uint16_t> allocations;
    for (const auto& destination : destinations) {
        if (std::ranges::find(visited, destination) != visited.end()) continue;
        visited.push_back(destination);
        if (!publicIpv6Destination(destination) || excludedEntry == destination ||
            std::ranges::any_of(bypassPrefixes, [&](const auto& prefix) { return ipv6PrefixContains(prefix, destination); })) continue;
        const auto best = bestIpv6Route(combined, destination);
        if (!best || !best->foreignVpn || (foreign && *foreign != best->interfaceId)) return std::nullopt;
        foreign = best->interfaceId;
        const auto allocation = static_cast<std::uint16_t>((static_cast<unsigned>(destination[0]) << 8U) | destination[1]);
        if (std::ranges::find(allocations, allocation) == allocations.end()) allocations.push_back(allocation);
    }
    return allocations.size() >= 4U ? foreign : std::nullopt;
}
} // namespace devour::agent::foreignvpn
