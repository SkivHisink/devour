#pragma once

#ifdef _WIN32

#include "agent/WireGuardConfiguration.h"

#include <array>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

inline constexpr std::size_t MaximumWindowsLanDnsServers = 8U;
inline constexpr std::size_t MaximumWindowsLanDnsNamespaces = 512U;

struct WindowsLanDnsBinding {
    std::uint64_t interfaceLuid{};
    std::uint32_t interfaceIndex{};
    std::vector<WireGuardIpAddress> servers;
    std::vector<WireGuardIpAddress> sourceAddresses;
    std::vector<std::string> namespaces;
    bool requiresNoBlocking{false};
    bool useRulesResolver{false};

    bool operator==(const WindowsLanDnsBinding&) const noexcept = default;
};

enum class WindowsLanDnsReason : std::uint8_t {
    Admitted = 1, StrictRequiresLanProfile, UnderlayUnavailable, AdapterUnavailable,
    NoConfiguredResolver, InvalidResolver, ProfileResolver, SignedTunnelRoute,
    DifferentInterface, PreferredSourceUnavailable, StrictOutsideLan, RoutingRule,
    NoNamespace, InspectionFailed, PermitFailed, PublicationFailed, RetirementFailed,
};

struct WindowsLanDnsRoutePolicy {
    std::span<const WireGuardIpPrefix> tunnelRoutes;
    std::span<const WireGuardIpPrefix> deniedRoutes;
    bool blockingEnabled{};
    bool routingRulesActive{};
};

struct WindowsLanDnsDiscovery {
    std::optional<WindowsLanDnsBinding> binding;
    WindowsLanDnsReason reason{WindowsLanDnsReason::InspectionFailed};
    std::size_t serverCount{};
    std::size_t suffixCount{};
    std::size_t candidateCount{};
};

[[nodiscard]] WindowsLanDnsReason classifyWindowsLanDnsRoute(const WireGuardIpAddress& server,
    std::span<const WireGuardIpPrefix> onLink, const WindowsLanDnsRoutePolicy& policy,
    std::uint8_t underlayRouteLength, bool usesUnderlay, bool hasPreferredSource) noexcept;

// The connection suffix and per-adapter search list are LAN authority. A
// machine-wide search suffix needs a match beneath one of those namespaces.
[[nodiscard]] std::vector<std::string> makeWindowsLanDnsNamespaces(std::wstring_view connectionSuffix,
    std::span<const std::wstring> adapterSearchList, std::wstring_view joinedDomain,
    std::span<const std::wstring> globalSearchList, std::span<const WireGuardIpPrefix> onLink);

[[nodiscard]] bool windowsLanDnsMatches(
    std::string_view name, std::span<const std::string> namespaces) noexcept;

[[nodiscard]] bool windowsLanDnsLinkLocal(const WireGuardIpAddress&) noexcept;

[[nodiscard]] WindowsLanDnsDiscovery readWindowsLanDnsBinding(
    std::uint64_t underlayLuid, std::span<const WireGuardIpAddress> tunnelServers,
    std::span<const std::array<std::uint8_t, 16U>> excludedGuids,
    const WindowsLanDnsRoutePolicy& routePolicy) noexcept;

} // namespace devour::agent

#endif
