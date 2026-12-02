#pragma once
#ifdef _WIN32
#include "agent/windows/WindowsWireGuardNetworkPolicy.h"
#include <array>
#include <string>

namespace devour::agent {
// Observation projection only. The caller must first positively prove the
// exact live interface has no IPv6 binding. The full plan still owns WFP.
[[nodiscard]] WindowsWireGuardNetworkPlan windowsManagedAwgObservationPlan(
    const WindowsWireGuardNetworkPlan&, bool ipv6FamilyProvenAbsent);
// Windows may reorder or deduplicate the DNS lists independently per family.
// This projection changes neither the signed request nor resolver authority.
[[nodiscard]] std::vector<WireGuardIpAddress> windowsManagedAwgCanonicalDnsServers(
    std::vector<WireGuardIpAddress>);
// Pure projections: unexpected manual rows are never accepted as helper state.
[[nodiscard]] bool windowsManagedAwgAddressAllowed(const WindowsWireGuardNetworkPlan&,
    const WireGuardIpPrefix&, bool automaticLinkLocal) noexcept;
[[nodiscard]] bool windowsAutomaticLinkLocalAddress(
    const WireGuardIpPrefix&, std::uint32_t prefixOrigin) noexcept;
// Fixed numeric diagnostic categories; never expose a route address.
enum class WindowsManagedAwgRoutePrefixKind : std::uint8_t {
    Unknown, Ipv4Multicast, Ipv4LimitedBroadcast, Ipv6Multicast,
    Ipv6LinkLocal, ExpectedInterfaceHost, ExpectedInterfaceSubnet,
    ExpectedInterfaceBroadcast, Default,
};
[[nodiscard]] WindowsManagedAwgRoutePrefixKind windowsManagedAwgRoutePrefixKind(
    const WindowsWireGuardNetworkPlan&, const WireGuardIpPrefix&) noexcept;
[[nodiscard]] bool windowsManagedAwgRouteAllowed(const WindowsWireGuardNetworkPlan&,
    const WireGuardIpPrefix&, const WireGuardIpAddress& nextHop, std::uint32_t metric,
    bool manual, bool localAutomatic) noexcept;
// Native Protocol/Origin are separate: Windows derives LOCAL routes with
// Manual or WellKnown origin; installed payload routes remain exact NETMGMT.
[[nodiscard]] bool windowsManagedAwgNativeRouteAllowed(const WindowsWireGuardNetworkPlan&,
    const WireGuardIpPrefix&, const WireGuardIpAddress& nextHop, std::uint32_t metric,
    std::uint32_t protocol, std::uint32_t origin) noexcept;
struct WindowsManagedAwgNetworkProof {
    bool exact{false};
    std::string observedStateSha256;
    std::string observedStateCanonical;
    std::uint32_t ifIndex{0U};
    std::uint32_t mtu{0U};
    std::uint32_t metric{0U};
};
class IWindowsManagedAwgNetworkObserver {
public:
    [[nodiscard]] virtual bool helperProcessExited(std::uint32_t pid,
        std::uint64_t creationTime) noexcept = 0;
    // false is a positive absence observation; nullopt is unavailable.
    [[nodiscard]] virtual std::optional<bool> adapterExists(
        const std::array<std::uint8_t, 16U>& guid) noexcept = 0;
    [[nodiscard]] virtual WindowsManagedAwgNetworkProof observe(
        const std::array<std::uint8_t, 16U>& guid, std::uint64_t luid,
        const WindowsWireGuardNetworkPlan& expected) noexcept = 0;
    virtual ~IWindowsManagedAwgNetworkObserver() = default;
};
// Read-only IP Helper snapshot. The helper applies configuration; this class
// neither writes network state nor grants WFP authority.
class WindowsSystemManagedAwgNetworkObserver final : public IWindowsManagedAwgNetworkObserver {
public:
    [[nodiscard]] bool helperProcessExited(std::uint32_t, std::uint64_t) noexcept override;
    [[nodiscard]] std::optional<bool> adapterExists(
        const std::array<std::uint8_t, 16U>&) noexcept override;
    [[nodiscard]] WindowsManagedAwgNetworkProof observe(
        const std::array<std::uint8_t, 16U>&, std::uint64_t,
        const WindowsWireGuardNetworkPlan&) noexcept override;
};
} // namespace devour::agent
#endif
