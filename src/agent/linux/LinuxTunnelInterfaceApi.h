#pragma once

#if defined(__linux__)

#include "agent/linux/LinuxTunnelLinkOwnership.h"
#include "agent/linux/LinuxUserspaceTunnelRuntime.h"

#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <span>

namespace devour::agent {

// This address pair is fixed by the pinned Linux Hysteria plan and matches
// renderHysteria2ClientYaml. The sealed plan authenticates that plan identity.
inline constexpr std::array<WireGuardIpPrefix, 2U> LinuxHysteria2TunnelAddresses{{
    {{WireGuardAddressFamily::Ipv4, {100, 100, 100, 101}}, 30U},
    {{WireGuardAddressFamily::Ipv6, {0x20, 0x01, 0, 0, 0, 0, 0, 0,
        0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xf1}}, 126U},
}};

[[nodiscard]] std::shared_ptr<ILinuxTunnelInterfaceApi>
makeLinuxTunnelInterfaceApi();

[[nodiscard]] std::optional<std::string> recordLinuxTunnelLinkIntent(std::string_view name) noexcept;
[[nodiscard]] bool hasLinuxTunnelLinkReceipt(const LinuxOwnedLink& link,
    std::chrono::steady_clock::time_point deadline = std::chrono::steady_clock::now() +
        std::chrono::seconds(2)) noexcept;
[[nodiscard]] bool finalizeLinuxTunnelLink(const LinuxOwnedLink& link) noexcept;
[[nodiscard]] std::uint32_t linuxWireGuardCreationGroup(std::string_view alias) noexcept;
[[nodiscard]] bool publishLinuxWireGuardLinkAlias(const std::string& name, const std::string& alias) noexcept;

[[nodiscard]] std::optional<std::vector<LinuxOwnedLink>> inspectLinuxTunnelLinks(
    std::chrono::steady_clock::time_point deadline) noexcept;

// Only call against a complete inventory while setup for the selected links is fenced.
[[nodiscard]] bool clearAbsentLinuxTunnelLinkIntents(const std::vector<LinuxOwnedLink>& links,
    std::chrono::steady_clock::time_point deadline, std::string_view name = {}) noexcept;

[[nodiscard]] std::optional<LinuxOwnedLink> findLinuxOwnedTunnelLink(std::string_view name,
    std::chrono::steady_clock::time_point deadline = std::chrono::steady_clock::now() +
        std::chrono::seconds(2)) noexcept;

// Return success for a verified withdrawal and set the flag when independent
// resolved settings require preserving the link.
using LinuxLinkDnsPreservationCheck = std::function<bool(const LinuxOwnedLink&,
    std::chrono::steady_clock::time_point, bool*)>;
void setLinuxLinkDnsPreservationCheck(LinuxLinkDnsPreservationCheck check);

[[nodiscard]] bool removeLinuxOwnedTunnelLink(const LinuxOwnedLink& observed,
    std::chrono::steady_clock::time_point deadline, const LinuxLinkDnsPreservationCheck& checkDns,
    bool* retainedForeign, std::span<const WireGuardIpPrefix> engineAddresses = {}) noexcept;

[[nodiscard]] bool removeLinuxOwnedTunnelLink(std::string_view name,
    std::chrono::steady_clock::time_point deadline = std::chrono::steady_clock::now() +
        std::chrono::seconds(2)) noexcept;

[[nodiscard]] std::optional<LinuxOwnedLink> createLinuxOwnedTun(std::string_view name) noexcept;

} // namespace devour::agent

#endif
