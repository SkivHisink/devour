#pragma once

#if defined(__linux__)

#include "agent/linux/LinuxNetworkConfigurationApi.h"
#include "agent/linux/LinuxTunnelLinkOwnership.h"
#include "agent/linux/LinuxUserspaceTunnelRuntime.h"

#include <chrono>
#include <functional>
#include <memory>
#include <span>
#include <string>
#include <vector>

namespace devour::agent {

[[nodiscard]] std::shared_ptr<ILinuxRouteConfigurationApi>
makeLinuxRouteNetlinkApi();

// The Linux Hysteria engine owns TUN I/O. The agent creates and receipts its
// routes and policy rules using the same kernel interface as the other legs.
[[nodiscard]] std::shared_ptr<ILinuxUserspaceNetworkApi>
makeLinuxHysteria2RouteNetworkApi();

enum class LinuxLinkDependencies { OwnedOnly, Foreign, Unverified };

[[nodiscard]] LinuxLinkDependencies linuxTunnelLinkDependencies(
    const LinuxOwnedLink& link, std::chrono::steady_clock::time_point deadline,
    std::span<const WireGuardIpPrefix> engineAddresses = {}) noexcept;
[[nodiscard]] bool retireLinuxOwnedLinkAddresses(
    const LinuxOwnedLink& link, std::chrono::steady_clock::time_point deadline,
    std::span<const WireGuardIpPrefix> engineAddresses = {}) noexcept;
void forgetLinuxLinkAddressReceipts(const LinuxOwnedLink& link) noexcept;
[[nodiscard]] bool clearAbsentLinuxAddressIntents(const std::vector<LinuxOwnedLink>& links,
    std::chrono::steady_clock::time_point deadline, std::string_view name = {}) noexcept;

struct LinuxRetirementLinkPolicy {
    unsigned int index{};
    std::vector<WireGuardIpPrefix> addresses;
    std::vector<WireGuardIpAddress> dns;
    bool defaultDns{};
    bool engineManagedAddresses{};
};

struct LinuxRoutingRetirementPlan {
    std::vector<std::vector<std::uint8_t>> objects;
    std::vector<LinuxOwnedLink> links;
    std::vector<LinuxRetirementLinkPolicy> linkPolicies{};
};

[[nodiscard]] std::optional<LinuxRoutingRetirementPlan> captureLinuxRoutingRetirement(
    std::chrono::steady_clock::time_point deadline, const std::vector<LinuxWireGuardNetworkPlan>& policies);
// An absent result marks an unverified withdrawal. True permits link deletion.
using LinuxRestoreDnsRevert = std::function<std::optional<bool>(const LinuxOwnedLink&, const LinuxRetirementLinkPolicy*,
    std::chrono::steady_clock::time_point)>;
[[nodiscard]] std::vector<std::string> applyLinuxRoutingRetirement(
    std::chrono::steady_clock::time_point deadline, const LinuxRoutingRetirementPlan& plan,
    const LinuxRestoreDnsRevert& revertDns);
[[nodiscard]] bool revertLinuxRestoreLinkDns(const LinuxOwnedLink& link, const LinuxRetirementLinkPolicy* policy,
    std::chrono::steady_clock::time_point deadline, bool* retained = nullptr);

} // namespace devour::agent

#endif
