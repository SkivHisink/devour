#pragma once

#include "agent/TypedProtocolConfigurations.h"

#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

inline constexpr std::size_t MaximumOpenVpnLanProfileBytes = 128U * 1024U;
inline constexpr std::size_t MaximumOpenVpnLanRoutes = 32U;
inline constexpr std::size_t MaximumOpenVpnLanRemotes = 4U;

[[nodiscard]] bool isValidOpenVpnLanRoutes(
    std::span<const WireGuardIpPrefix> routes) noexcept;

// Independent LAN-only policy. These routes are not read from or pushed by the
// OpenVPN server. The runtime owns their installation and preserves main-VPN DNS.
struct OpenVpnLanProfile {
    OpenVpnConfiguration configuration;
    std::vector<WireGuardIpPrefix> routes;
};

struct OpenVpnLanProfileResult {
    std::optional<OpenVpnLanProfile> profile;
    // Fixed safe codes only: never contains a source directive/value or PEM.
    std::string errorCode;
    [[nodiscard]] bool parsed() const noexcept { return profile.has_value() && errorCode.empty(); }
};

// Self-contained strict subset only: no file reads, original command execution,
// DNS override, default routes, scripts/plugins, or external credential files.
// The input remains owned by the caller; all retained private bytes are zeroing.
[[nodiscard]] OpenVpnLanProfileResult parseOpenVpnLanProfile(
    const profile::SecretBytes& ovpn,
    std::string_view routesText,
    std::string_view serverNameOverride = {}) noexcept;

// Import preview, before the user supplies routes or a name override.
[[nodiscard]] bool openVpnLanProfileUsesCaAndServerEkuOnly(const profile::SecretBytes& ovpn) noexcept;

} // namespace devour::agent
