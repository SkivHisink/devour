#pragma once

#ifdef _WIN32

#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"

#include <array>
#include <cstdint>
#include <optional>
#include <span>
#include <vector>

namespace devour::agent {

inline constexpr std::size_t MaximumWindowsApplicationDnsBindings = 64U;

struct WindowsApplicationDnsBinding {
    std::uint64_t underlayLuid{0U};
    WireGuardIpAddress resolver;
    [[nodiscard]] bool operator==(const WindowsApplicationDnsBinding&) const noexcept = default;
};

// Ephemeral, exact physical-resolver authority. Windows shares Dnscache among
// applications, so these infrastructure permits do not attribute DNS queries
// to the application that requested them.
struct WindowsApplicationDnsPolicy {
    std::vector<std::uint8_t> serviceHostApplicationId;
    std::vector<std::uint8_t> dnsCacheUserSecurityDescriptor;
    std::vector<WindowsApplicationDnsBinding> bindings;
    [[nodiscard]] bool operator==(const WindowsApplicationDnsPolicy&) const noexcept = default;
};

struct WindowsApplicationDnsAdapter {
    MIB_IF_ROW2 interfaceRow{};
    WindowsRasConnectionKind rasKind{WindowsRasConnectionKind::Unknown};
    std::vector<MIB_UNICASTIPADDRESS_ROW> addresses;
    std::vector<WireGuardIpAddress> resolvers;
};

struct WindowsApplicationDnsRoute {
    MIB_IPFORWARD_ROW2 route{};
    SOCKADDR_INET source{};
    MIB_IPINTERFACE_ROW ipInterface{};
};

// All native discovery crosses this seam. Tests supply observations and never
// open a socket, inspect the host network, or install a WFP filter.
class IWindowsApplicationDnsNativeApi {
public:
    [[nodiscard]] virtual std::optional<std::vector<WindowsApplicationDnsAdapter>>
        adapters() noexcept = 0;
    [[nodiscard]] virtual std::optional<WindowsApplicationDnsRoute> route(
        std::uint64_t interfaceLuid, const WireGuardIpAddress& destination) noexcept = 0;
    [[nodiscard]] virtual std::optional<MIB_IF_ROW2> interfaceRow(
        std::uint64_t interfaceLuid) noexcept = 0;
    [[nodiscard]] virtual std::optional<WindowsApplicationDnsPolicy> serviceIdentity() noexcept = 0;
    virtual ~IWindowsApplicationDnsNativeApi() = default;
};

[[nodiscard]] std::optional<WindowsApplicationDnsPolicy> readWindowsApplicationDnsPolicy(
    IWindowsApplicationDnsNativeApi& native,
    std::span<const std::array<std::uint8_t, 16U>> excludedAdapterGuids) noexcept;

// No configured physical resolver is a valid empty policy. An unavailable
// discovery, identity, or physical-route proof is nullopt and cannot retain a
// previously published resolver exception.
[[nodiscard]] std::optional<WindowsApplicationDnsPolicy> readWindowsApplicationDnsPolicy(
    std::span<const std::array<std::uint8_t, 16U>> excludedAdapterGuids) noexcept;

// Discover the same Dnscache image and service-specific token match without
// enumerating interfaces. LAN DNS already has its own verified resolver list.
[[nodiscard]] std::optional<WindowsApplicationDnsPolicy> readWindowsApplicationDnsServiceIdentity() noexcept;

// Supplemental dynamic AUTH_CONNECT permits only: exact svchost application,
// Dnscache service token, configured resolver, TCP/UDP 53, and proved physical
// local/next-hop interface. They acquire no new persistent role/tag identity.
[[nodiscard]] std::optional<std::vector<WindowsWfpGuardFilter>> makeWindowsApplicationDnsPermits(
    const WindowsApplicationDnsPolicy& policy);

} // namespace devour::agent

#endif
