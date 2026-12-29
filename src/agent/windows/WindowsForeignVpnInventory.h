#pragma once

#ifdef _WIN32

#include "agent/windows/WindowsWireGuardIpHelperApi.h"
#include "agent/windows/WindowsForeignVpnRouteCheck.h"
#include "agent/windows/WindowsForeignVpnTransport.h"
#include "agent/windows/WindowsInterfaceTable.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"
#include <algorithm>
#include <cstring>
#include <cwctype>
#include <map>
#include <optional>
#include <span>
#include <vector>

namespace devour::agent {

struct WindowsForeignSplitVpn {
    std::uint64_t interfaceLuid{0U};
    std::vector<WireGuardIpPrefix> routes;
    bool kernelWireGuard{false};
    bool openVpn{false};
    std::vector<WindowsForeignVpnOuterTransport> outerTransports;
    bool lanOnly{false};
    std::uint32_t interfaceIndex{};
};

struct WindowsForeignVpnInventory {
    std::vector<WindowsForeignSplitVpn> splitVpns;
    std::vector<std::uint64_t> underlayLuids;
    // Exact caller-owned payload identities; these never become physical
    // underlay exceptions in the permit projection.
    std::vector<std::uint64_t> ownedTunnelLuids;
};

enum class WindowsForeignVpnInventoryPolicy { ProtectedTunnel, ApplicationLanOnly };

enum class WindowsForeignVpnInventoryError : std::uint8_t {
    None,
    Unavailable,
    OwnedIdentityUnavailable,
    ForeignFullTunnel,
    UnsupportedTransport,
    UntrustedTransport,
};

// Numeric attribution only: no adapter names, addresses or application paths.
// Several different refusals share UnsupportedTransport on the public API.
struct WindowsForeignVpnInventoryDetail {
    std::uint32_t substep{0U};
    std::uint64_t interfaceLuid{0U};
    std::uint32_t interfaceIndex{0U};
    std::uint32_t interfaceType{0U};
    std::uint32_t proofStep{0U};
    std::uint32_t proofStatus{0U};
    bool operator==(const WindowsForeignVpnInventoryDetail&) const = default;
};

[[nodiscard]] inline bool windowsForeignVpnContains(
    const std::wstring_view value, const std::wstring_view marker) noexcept
{
    return std::search(value.begin(), value.end(), marker.begin(), marker.end(),
        [](const wchar_t a, const wchar_t b) { return std::towlower(a) == std::towlower(b); }) != value.end();
}

[[nodiscard]] inline bool windowsForeignPrefixContains(
    const WireGuardIpPrefix& prefix, const WireGuardIpPrefix& candidate) noexcept
{
    if (prefix.address.family != candidate.address.family || prefix.prefixLength > candidate.prefixLength)
        return false;
    for (unsigned bit = 0U; bit < prefix.prefixLength; ++bit) {
        const auto mask = static_cast<std::uint8_t>(0x80U >> (bit % 8U));
        if ((prefix.address.bytes[bit / 8U] & mask) != (candidate.address.bytes[bit / 8U] & mask))
            return false;
    }
    return true;
}

// Containment checks the entire prefix, never just its first address. Broad
// 192/8, 169/8, fe00/8 and 224/3 routes must not qualify as local traffic.
[[nodiscard]] inline bool windowsForeignPrefixIsLanOnly(const WireGuardIpPrefix& prefix) noexcept
{
    using Family = WireGuardAddressFamily;
    if (prefix.address.family == Family::Ipv4) {
        if (prefix.prefixLength > 32U) return false;
        const std::array<WireGuardIpPrefix, 6U> allowed{{
            {{Family::Ipv4, {10U}}, 8U}, {{Family::Ipv4, {172U, 16U}}, 12U},
            {{Family::Ipv4, {192U, 168U}}, 16U}, {{Family::Ipv4, {169U, 254U}}, 16U},
            {{Family::Ipv4, {224U}}, 4U}, {{Family::Ipv4, {255U, 255U, 255U, 255U}}, 32U}}};
        return std::ranges::any_of(allowed, [&](const auto& local) { return windowsForeignPrefixContains(local, prefix); });
    }
    if (prefix.address.family != Family::Ipv6 || prefix.prefixLength > 128U) return false;
    const std::array<WireGuardIpPrefix, 2U> allowed{{
        {{Family::Ipv6, {0xfeU, 0x80U}}, 10U}, {{Family::Ipv6, {0xffU}}, 8U}}};
    return std::ranges::any_of(allowed, [&](const auto& local) { return windowsForeignPrefixContains(local, prefix); });
}

// Common public-route criterion for either family. Local/maintenance holes
// do not disguise broad internet coverage; narrow target routes are splits.
[[nodiscard]] inline bool windowsForeignRoutesCoverFamily(
    const std::span<const WireGuardIpPrefix> routes, const WireGuardAddressFamily family)
{
    if (family == WireGuardAddressFamily::Ipv4) {
        std::vector<foreignvpn::Ipv4RouteClaim> claims;
        for (const auto& route : routes) if (route.address.family == family)
            claims.push_back({windowsForeignIpv4Number(route.address), route.prefixLength, 1U, 0U, true});
        return foreignvpn::fullIpv4ForeignVpn(claims).has_value();
    }
    std::vector<foreignvpn::Ipv6RouteClaim> claims;
    for (const auto& route : routes) if (route.address.family == WireGuardAddressFamily::Ipv6)
        claims.push_back({route.address.bytes, route.prefixLength, 1U, 0U, true});
    return foreignvpn::fullIpv6ForeignVpn(claims).has_value();
}

[[nodiscard]] inline std::optional<WindowsForeignVpnInventory> makeWindowsForeignVpnInventory(
    const std::span<const MIB_IF_ROW2> interfaces,
    const std::span<const MIB_IPFORWARD_ROW2> routes,
    const std::span<const std::array<std::uint8_t, 16U>> excludedGuids,
    const std::span<const std::uint64_t> excludedLuids,
    WindowsForeignVpnInventoryError* const error = nullptr,
    const WindowsForeignVpnTransportSource& transportSource = {},
    const WindowsForeignVpnRoutePlan& routePlan = {},
    const std::span<const MIB_IPINTERFACE_ROW> ipInterfaces = {},
    const std::span<const std::pair<std::uint64_t, WindowsRasConnectionKind>> rasKinds = {},
    const std::span<const std::pair<std::uint64_t, WindowsManagedAwgDiagnosticDetail>> rasFailures = {},
    WindowsForeignVpnInventoryDetail* const detail = nullptr,
    const WindowsForeignVpnInventoryPolicy policy = WindowsForeignVpnInventoryPolicy::ProtectedTunnel)
{
    if (error) *error = WindowsForeignVpnInventoryError::None;
    if (detail) *detail = {};
    const auto fail = [error, detail](const WindowsForeignVpnInventoryError reason,
        const std::uint32_t substep, const MIB_IF_ROW2* const row = nullptr) -> std::optional<WindowsForeignVpnInventory> {
        if (error) *error = reason;
        if (detail) *detail = {substep, row ? row->InterfaceLuid.Value : 0U,
            row ? row->InterfaceIndex : 0U, row ? row->Type : 0U};
        return std::nullopt;
    };
    if (excludedGuids.empty()) return fail(WindowsForeignVpnInventoryError::OwnedIdentityUnavailable, 1U);
    if (interfaces.size() > 1024U || routes.size() > MaximumWindowsRouteTableEntries)
        return fail(WindowsForeignVpnInventoryError::Unavailable, 2U);
    const auto routeAssessment = assessWindowsForeignVpnRoutes(interfaces, routes, ipInterfaces, excludedGuids, routePlan, rasKinds, excludedLuids);
    if (routeAssessment.status == WindowsForeignVpnRouteStatus::ForeignFullTunnel) {
        const auto row = std::ranges::find(interfaces, routeAssessment.interfaceLuid,
            [](const auto& value) { return value.InterfaceLuid.Value; });
        return fail(WindowsForeignVpnInventoryError::ForeignFullTunnel, 3U,
            row == interfaces.end() ? nullptr : &*row);
    }
    if (routeAssessment.status == WindowsForeignVpnRouteStatus::Unavailable)
        return fail(WindowsForeignVpnInventoryError::Unavailable, 4U);
    WindowsForeignVpnInventory result;
    result.ownedTunnelLuids.assign(excludedLuids.begin(), excludedLuids.end());
    std::map<std::uint64_t, std::vector<const MIB_IPFORWARD_ROW2*>> routesByInterface;
    for (const auto& route : routes)
        if (route.ValidLifetime && (!route.Loopback || policy == WindowsForeignVpnInventoryPolicy::ApplicationLanOnly))
            routesByInterface[route.InterfaceLuid.Value].push_back(&route);
    for (const auto& row : interfaces) {
        if (!row.InterfaceLuid.Value || row.OperStatus != IfOperStatusUp ||
            row.Type == IF_TYPE_SOFTWARE_LOOPBACK) continue;
        std::array<std::uint8_t, 16U> guid{};
        std::memcpy(guid.data(), &row.InterfaceGuid, guid.size());
        if (std::ranges::find(excludedGuids, guid) != excludedGuids.end() ||
            std::ranges::find(excludedLuids, row.InterfaceLuid.Value) != excludedLuids.end()) continue;
        if (policy == WindowsForeignVpnInventoryPolicy::ApplicationLanOnly &&
            (std::find(std::begin(row.Description), std::end(row.Description), L'\0') == std::end(row.Description) ||
             std::find(std::begin(row.Alias), std::end(row.Alias), L'\0') == std::end(row.Alias)))
            return fail(WindowsForeignVpnInventoryError::Unavailable, 17U, &row);
        const auto description = std::wstring_view(row.Description);
        const auto alias = std::wstring_view(row.Alias);
        const bool wireGuard = windowsForeignVpnContains(description, L"WireGuard") ||
            windowsForeignVpnContains(alias, L"WireGuard");
        const bool dco = windowsForeignVpnContains(description, L"ovpn-dco") ||
            windowsForeignVpnContains(description, L"Data Channel Offload");
        // DCO's outer socket identity has not been proved. An active DCO
        // neighbour therefore refuses protected arm, preserving its traffic.
        const bool openVpn = !dco && (windowsForeignVpnContains(description, L"OpenVPN") ||
            windowsForeignVpnContains(description, L"TAP-Windows"));
        const auto ras = std::ranges::find(rasKinds, row.InterfaceLuid.Value,
            &std::pair<std::uint64_t, WindowsRasConnectionKind>::first);
        const auto kind = ras == rasKinds.end() ? WindowsRasConnectionKind::Unknown : ras->second;
        const auto classification = foreignvpn::classifyVpnInterface(windowsVpnInterfaceFacts(row, kind));
        if (classification == foreignvpn::InterfaceClassification::Transition) continue;
        const bool foreign = classification == foreignvpn::InterfaceClassification::ForeignVpn;
        WindowsForeignSplitVpn vpn{.interfaceLuid = row.InterfaceLuid.Value,
            .kernelWireGuard = wireGuard, .openVpn = openVpn, .interfaceIndex = row.InterfaceIndex};
        const auto candidates = routesByInterface.find(row.InterfaceLuid.Value);
        if (candidates == routesByInterface.end()) continue;
        for (const auto* candidate : candidates->second) {
            const auto& route = *candidate;
            WireGuardIpPrefix prefix;
            const auto family = route.DestinationPrefix.Prefix.si_family;
            if (family == AF_INET) {
                if (route.DestinationPrefix.PrefixLength > 32U) return fail(WindowsForeignVpnInventoryError::Unavailable, 5U, &row);
                prefix.address.family = WireGuardAddressFamily::Ipv4;
                std::memcpy(prefix.address.bytes.data(), &route.DestinationPrefix.Prefix.Ipv4.sin_addr, 4U);
            } else if (family == AF_INET6) {
                if (route.DestinationPrefix.PrefixLength > 128U) return fail(WindowsForeignVpnInventoryError::Unavailable, 5U, &row);
                prefix.address.family = WireGuardAddressFamily::Ipv6;
                std::memcpy(prefix.address.bytes.data(), &route.DestinationPrefix.Prefix.Ipv6.sin6_addr, 16U);
            } else {
                if (policy == WindowsForeignVpnInventoryPolicy::ApplicationLanOnly)
                    return fail(WindowsForeignVpnInventoryError::Unavailable, 17U, &row);
                continue;
            }
            prefix.prefixLength = route.DestinationPrefix.PrefixLength;
            vpn.routes.push_back(prefix);
        }
        if (foreign && policy == WindowsForeignVpnInventoryPolicy::ApplicationLanOnly) {
            if (!std::ranges::all_of(vpn.routes, windowsForeignPrefixIsLanOnly))
                return fail(WindowsForeignVpnInventoryError::UnsupportedTransport, 18U, &row);
            vpn.lanOnly = true;
        }
        // Maintenance-only virtual adapters require no payload/outer permit.
        // Filter before deciding that an unknown transport is unsupported.
        std::erase_if(vpn.routes, [](const auto& prefix) {
            const auto& b = prefix.address.bytes;
            return prefix.address.family == WireGuardAddressFamily::Ipv4
                ? b[0] == 127U || b[0] >= 224U || (b[0] == 169U && b[1] == 254U)
                : b[0] == 0xffU || (b[0] == 0xfeU && (b[1] & 0xc0U) == 0x80U);
        });
        if (vpn.routes.empty()) continue;
        if (!foreign) {
            if (classification == foreignvpn::InterfaceClassification::Underlay)
                result.underlayLuids.push_back(row.InterfaceLuid.Value);
            else {
                if (kind == WindowsRasConnectionKind::Unknown && row.Type == IF_TYPE_PPP) {
                    const auto native = std::ranges::find(rasFailures, row.InterfaceLuid.Value,
                        &std::pair<std::uint64_t, WindowsManagedAwgDiagnosticDetail>::first);
                    if (native != rasFailures.end())
                        windowsManagedAwgDiagnosticFailure(native->second.step, native->second.status);
                }
                return fail(WindowsForeignVpnInventoryError::UnsupportedTransport, 6U, &row);
            }
            continue;
        }
        std::ranges::sort(vpn.routes, [](const auto& a, const auto& b) {
            if (a.address.family != b.address.family) return a.address.family < b.address.family;
            if (a.address.bytes != b.address.bytes) return a.address.bytes < b.address.bytes;
            return a.prefixLength < b.prefixLength;
        });
        vpn.routes.erase(std::unique(vpn.routes.begin(), vpn.routes.end()), vpn.routes.end());
        if (!vpn.routes.empty()) result.splitVpns.push_back(std::move(vpn));
    }
    std::ranges::sort(result.underlayLuids);
    std::ranges::sort(result.splitVpns, {}, &WindowsForeignSplitVpn::interfaceLuid);
    // The route table does not reveal a UDP peer. Each allowed outer tuple
    // must come from independent protocol/process evidence, never NextHop.
    for (auto& vpn : result.splitVpns) {
        const auto row = std::ranges::find(interfaces, vpn.interfaceLuid, [](const auto& value) { return value.InterfaceLuid.Value; });
        if (!transportSource) return fail(WindowsForeignVpnInventoryError::UnsupportedTransport, 7U, &*row);
        WindowsManagedAwgDiagnosticScope transportDiagnostic;
        const auto transports = transportSource(*row, result.underlayLuids);
        if (!transports || transports->empty()) {
            auto refused = fail(WindowsForeignVpnInventoryError::UnsupportedTransport, 8U, &*row);
            const auto native = windowsManagedAwgDiagnosticDetail();
            if (detail) {
                detail->proofStep = native.step == WindowsManagedAwgDiagnosticStep::None ? 6317U : static_cast<std::uint32_t>(native.step);
                detail->proofStatus = native.status;
            }
            return refused;
        }
        for (const auto& transport : *transports) {
            if (transport.proof == WindowsForeignVpnTransportProof::ReconnectingOpenVpn) {
                if (policy != WindowsForeignVpnInventoryPolicy::ApplicationLanOnly || !vpn.lanOnly || !vpn.openVpn ||
                    !transport.executablePath.is_absolute() || transport.underlayLuid || transport.localPort ||
                    transport.ipProtocol || transport.endpoint.port ||
                    std::ranges::any_of(transport.endpoint.address.bytes, [](const auto byte) { return byte != 0U; }))
                    return fail(WindowsForeignVpnInventoryError::UntrustedTransport, 10U, &*row);
                continue;
            }
            if (transport.proof == WindowsForeignVpnTransportProof::OwnedTunnelOpenVpnEndpoint) {
                if (!vpn.lanOnly || !vpn.openVpn || transport.executablePath.empty() || transport.localPort ||
                    transport.ipProtocol != 6U || !transport.endpoint.port ||
                    !isValidWireGuardEndpointAddress(transport.endpoint.address) || !transport.underlayLuid ||
                    std::ranges::find(excludedLuids, transport.underlayLuid) == excludedLuids.end() ||
                    std::ranges::find(result.underlayLuids, transport.underlayLuid) != result.underlayLuids.end())
                    return fail(WindowsForeignVpnInventoryError::UntrustedTransport, 10U, &*row);
                continue;
            }
            if (transport.proof == WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint &&
                (!vpn.lanOnly || !vpn.openVpn || transport.executablePath.empty() || transport.localPort ||
                 !transport.endpoint.port || (transport.ipProtocol != 6U && transport.ipProtocol != 17U)))
                return fail(WindowsForeignVpnInventoryError::UntrustedTransport, 10U, &*row);
            if (transport.proof == WindowsForeignVpnTransportProof::LanOnlyOpenVpnUdp) {
                if (!vpn.lanOnly || !vpn.openVpn || transport.ipProtocol != 17U || !transport.localPort ||
                    transport.executablePath.empty() || !transport.underlayLuid ||
                    std::ranges::find(result.underlayLuids, transport.underlayLuid) == result.underlayLuids.end())
                    return fail(WindowsForeignVpnInventoryError::UntrustedTransport, 10U, &*row);
                continue;
            }
            if ((transport.proof == WindowsForeignVpnTransportProof::WireGuardPeer && !vpn.kernelWireGuard) ||
                (transport.proof == WindowsForeignVpnTransportProof::OpenVpnEstablishedTcp && !vpn.openVpn) ||
                ((transport.proof == WindowsForeignVpnTransportProof::RasIkeV2 ||
                    transport.proof == WindowsForeignVpnTransportProof::RasSstp) &&
                    row->Type != IF_TYPE_TUNNEL && row->Type != IF_TYPE_PPP))
                return fail(WindowsForeignVpnInventoryError::UnsupportedTransport, 9U, &*row);
            if (transport.proof == WindowsForeignVpnTransportProof::Unverified || !transport.underlayLuid ||
                std::ranges::find(result.underlayLuids, transport.underlayLuid) == result.underlayLuids.end() ||
                !isValidWireGuardEndpointAddress(transport.endpoint.address))
                return fail(WindowsForeignVpnInventoryError::UntrustedTransport, 10U, &*row);
        }
        vpn.outerTransports = *transports;
    }
    return result;
}

[[nodiscard]] inline bool windowsForeignVpnInventoryHasReconnect(const WindowsForeignVpnInventory& inventory) noexcept
{
    return std::ranges::any_of(inventory.splitVpns, [](const auto& vpn) {
        return std::ranges::any_of(vpn.outerTransports, [](const auto& transport) {
            return transport.proof == WindowsForeignVpnTransportProof::ReconnectingOpenVpn;
        });
    });
}

// Each poll takes the entire fresh inventory: route, GUID/LUID, live image and
// socket ownership must still pass. A refusal never turns into a retry/success.
// Expiry admits only the existing LAN permits and zero outer socket permits.
[[nodiscard]] inline std::optional<WindowsForeignVpnInventory> waitWindowsForeignVpnReconnectInventory(
    const std::function<std::optional<WindowsForeignVpnInventory>()>& read,
    const std::uint32_t budgetMs = 8000U,
    const std::function<std::uint64_t()>& now = [] { return GetTickCount64(); },
    const std::function<void(std::uint32_t)>& wait = [](const auto ms) { Sleep(ms); },
    const WindowsForeignVpnProofObserver& observer = {},
    const std::function<bool()>& cancelled = {}) noexcept
{
    try {
        if (!read || !now || !wait || budgetMs > 8000U) return std::nullopt;
        const auto started = now();
        for (unsigned poll = 0U; poll <= 40U; ++poll) {
            if (cancelled && cancelled()) return std::nullopt;
            auto inventory = read();
            if (cancelled && cancelled()) return std::nullopt;
            if (!inventory || !windowsForeignVpnInventoryHasReconnect(*inventory)) return inventory;
            const auto current = now();
            if (current < started) return std::nullopt;
            const auto elapsed = current - started;
            if (elapsed >= budgetMs || poll == 40U) {
                if (observer) observer({.step = 6388U, .status = static_cast<std::uint32_t>(elapsed), .accepted = true,
                    .description = L"reconnect budget complete; LAN-only inventory accepted without any outer permit"});
                return inventory;
            }
            if (observer) observer({.step = 6387U, .status = static_cast<std::uint32_t>(elapsed), .accepted = true,
                .description = L"waiting for live OpenVPN reconnect; fresh inventory follows"});
            wait(static_cast<std::uint32_t>((std::min)(std::uint64_t{200U}, budgetMs - elapsed)));
        }
    } catch (...) {}
    return std::nullopt;
}

[[nodiscard]] inline std::optional<WindowsForeignVpnInventory> readWindowsForeignVpnInventoryOnce(
    const std::span<const std::array<std::uint8_t, 16U>> excludedGuids,
    const std::span<const std::uint64_t> excludedLuids,
    WindowsForeignVpnInventoryError* const error = nullptr,
    const WindowsForeignVpnTransportConfiguration& transportConfiguration = {},
    WindowsForeignVpnInventoryDetail* const detail = nullptr,
    const WindowsForeignVpnInventoryPolicy policy = WindowsForeignVpnInventoryPolicy::ProtectedTunnel) noexcept
{
    if (detail) *detail = {};
    try {
        if (error) *error = WindowsForeignVpnInventoryError::Unavailable;
        PMIB_IF_TABLE2 rawInterfaces = nullptr;
        const auto interfaceStatus = readWindowsInterfaceTable(&rawInterfaces);
        if (interfaceStatus != NO_ERROR || !rawInterfaces) {
            if (detail) { detail->substep = 12U; detail->proofStep = 6000U; detail->proofStatus = interfaceStatus; }
            windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(6000), interfaceStatus);
            return std::nullopt;
        }
        const std::unique_ptr<MIB_IF_TABLE2, decltype(&FreeMibTable)> interfaces(rawInterfaces, &FreeMibTable);
        PMIB_IPFORWARD_TABLE2 rawRoutes = nullptr;
        const auto routeStatus = GetIpForwardTable2(AF_UNSPEC, &rawRoutes);
        if (routeStatus != NO_ERROR || !rawRoutes) {
            if (detail) { detail->substep = 13U; detail->proofStep = 6001U; detail->proofStatus = routeStatus; }
            windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(6001), routeStatus);
            return std::nullopt;
        }
        const std::unique_ptr<MIB_IPFORWARD_TABLE2, decltype(&FreeMibTable)> routes(rawRoutes, &FreeMibTable);
        PMIB_IPINTERFACE_TABLE rawIp = nullptr;
        const auto ipStatus = GetIpInterfaceTable(AF_UNSPEC, &rawIp);
        if (ipStatus != NO_ERROR || !rawIp) {
            if (detail) { detail->substep = 14U; detail->proofStep = 6002U; detail->proofStatus = ipStatus; }
            windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(6002), ipStatus);
            return std::nullopt;
        }
        const std::unique_ptr<MIB_IPINTERFACE_TABLE, decltype(&FreeMibTable)> ip(rawIp, &FreeMibTable);
        if (interfaces->NumEntries > 1024U || routes->NumEntries > MaximumWindowsRouteTableEntries ||
            ip->NumEntries > 4096U) {
            if (detail) detail->substep = 2U;
            return std::nullopt;
        }
        std::vector<std::pair<std::uint64_t, WindowsRasConnectionKind>> ras;
        std::vector<std::pair<std::uint64_t, WindowsManagedAwgDiagnosticDetail>> rasFailures;
        for (ULONG i = 0U; i < interfaces->NumEntries; ++i) if (interfaces->Table[i].Type == IF_TYPE_PPP) {
            WindowsManagedAwgDiagnosticDetail native;
            const auto kind = windowsReadRasConnectionKind(interfaces->Table[i], &native);
            ras.emplace_back(interfaces->Table[i].InterfaceLuid.Value, kind);
            if (native.step != WindowsManagedAwgDiagnosticStep::None)
                rasFailures.emplace_back(interfaces->Table[i].InterfaceLuid.Value, native);
        }
        return makeWindowsForeignVpnInventory({interfaces->Table, interfaces->NumEntries},
            {routes->Table, routes->NumEntries}, excludedGuids, excludedLuids, error,
            [&transportConfiguration, policy](const auto& row, const auto underlays) {
                auto configuration = transportConfiguration;
                configuration.allowLanOnlyOpenVpnSockets = policy == WindowsForeignVpnInventoryPolicy::ApplicationLanOnly;
                return readWindowsForeignVpnTransports(row, underlays, configuration);
            }, {}, {ip->Table, ip->NumEntries}, ras, rasFailures, detail, policy);
    } catch (...) {
        if (error) *error = WindowsForeignVpnInventoryError::Unavailable;
        if (detail) *detail = {15U};
        return std::nullopt;
    }
}

[[nodiscard]] inline std::optional<WindowsForeignVpnInventory> readWindowsForeignVpnInventory(
    const std::span<const std::array<std::uint8_t, 16U>> excludedGuids,
    const std::span<const std::uint64_t> excludedLuids,
    WindowsForeignVpnInventoryError* const error = nullptr,
    const WindowsForeignVpnTransportConfiguration& configuration = {},
    WindowsForeignVpnInventoryDetail* const detail = nullptr,
    const WindowsForeignVpnInventoryPolicy policy = WindowsForeignVpnInventoryPolicy::ProtectedTunnel) noexcept
{
    return waitWindowsForeignVpnReconnectInventory([&] {
        return readWindowsForeignVpnInventoryOnce(excludedGuids, excludedLuids, error, configuration, detail, policy);
    }, configuration.reconnectWaitBudgetMs, [] { return GetTickCount64(); }, [](const auto ms) { Sleep(ms); },
        configuration.observer, configuration.reconnectCancelled);
}

} // namespace devour::agent
#endif
