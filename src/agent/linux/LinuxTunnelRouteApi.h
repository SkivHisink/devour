#pragma once

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

struct LinuxTunnelRouteSnapshot {
    std::uint64_t interfaceId{0U};
    std::vector<std::string> sourceAddresses;
    std::vector<std::string> dnsServers;

    [[nodiscard]] bool operator==(
        const LinuxTunnelRouteSnapshot&) const noexcept = default;
};

// Read-only kernel-interface and per-link DNS evidence. Callers still verify
// their active session and signed lease after this potentially blocking read.
class ILinuxTunnelRouteApi {
public:
    [[nodiscard]] virtual std::optional<std::uint64_t> interfaceIndex(
        std::string_view name) const noexcept = 0;
    [[nodiscard]] virtual std::optional<LinuxTunnelRouteSnapshot> observe(
        std::uint64_t interfaceId) noexcept = 0;
    virtual ~ILinuxTunnelRouteApi() = default;
};

} // namespace devour::agent
