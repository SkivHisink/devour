#pragma once

#include "agent/TypedProtocolConfigurations.h"

#include <string_view>

namespace devour::agent {

inline constexpr std::string_view OpenVpnTunnelInterfaceName =
    "DevourOpenVPN";
inline constexpr std::string_view LinuxOpenVpnTunnelInterfaceName = "rbov0";
inline constexpr std::uint32_t LinuxOpenVpnFirewallMark = 51803U;
inline constexpr std::uint32_t LinuxOpenVpnRoutingTable = 51803U;

// OpenVPN `verify-x509-name ... name` matches an exact X.509 CN, not a
// DNS label. Local exports may legitimately use uppercase or underscores.
[[nodiscard]] bool isSafeOpenVpnServerName(std::string_view name) noexcept;

enum class OpenVpnClientPlatform : std::uint8_t {
    Windows = 1U,
    Linux = 2U,
};

enum class WindowsOpenVpnDriver : std::uint8_t {
    Dco = 1U,
    TapWindows6 = 2U,
};

// Renders the complete OpenVPN 2.7 client policy accepted by the privileged
// agent. The server is contacted by its already-resolved literal address,
// pushed routes/DNS are refused, DCO is required by the runtime log contract,
// and all credential material stays inline in this protected byte buffer.
[[nodiscard]] profile::SecretBytes renderOpenVpnClientConfiguration(
    const OpenVpnConfiguration& configuration,
    std::string_view windowsAlias = OpenVpnTunnelInterfaceName,
    bool windowsEndpointRoute = true,
    std::optional<WireGuardIpAddress> windowsLocalAddress = {},
    WindowsOpenVpnDriver windowsDriver = WindowsOpenVpnDriver::Dco);

// Linux keeps the encrypted transport in the main routing table using the
// fixed socket mark, while the privileged agent owns policy routes, DNS, and
// the nftables kill switch. OpenVPN itself owns only the rbov0 TUN lifecycle
// and its server-negotiated interface addresses.
[[nodiscard]] profile::SecretBytes renderOpenVpnClientConfigurationForPlatform(
    const OpenVpnConfiguration& configuration,
    OpenVpnClientPlatform platform,
    std::string_view windowsAlias = OpenVpnTunnelInterfaceName,
    bool windowsEndpointRoute = true,
    std::optional<WireGuardIpAddress> windowsLocalAddress = {},
    WindowsOpenVpnDriver windowsDriver = WindowsOpenVpnDriver::Dco);

} // namespace devour::agent
