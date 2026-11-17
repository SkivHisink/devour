#pragma once

#include "agent/linux/LinuxUserspaceTunnelRuntime.h"

#include <array>
#include <memory>

namespace devour::agent {

[[nodiscard]] bool isValidLinuxHysteria2NetworkPlan(
    const LinuxUserspaceTunnelPlan& plan) noexcept;

// This policy is numeric and per-link only. It must never be filled from the
// machine's global resolver or an untrusted engine-provided hostname.
// The profile does not attest IPv6 exit support. Use the existing resolver
// over IPv4, independently of the separately pinned Linux engine's IPv6 path.
[[nodiscard]] std::array<WireGuardIpAddress, 1U>
linuxHysteria2DnsServers() noexcept;

class ILinuxHysteria2DnsApi {
public:
    [[nodiscard]] virtual bool apply(const LinuxUserspaceTunnelPlan& plan) = 0;
    [[nodiscard]] virtual bool observe(const LinuxUserspaceTunnelPlan& plan) = 0;
    [[nodiscard]] virtual bool remove(const LinuxUserspaceTunnelPlan& plan) = 0;
    virtual ~ILinuxHysteria2DnsApi() = default;
};

// Hysteria2 owns its dynamic sing-tun policy routes. Keep their native
// verification separate from DNS; do not invent a WireGuard routing table.
class LinuxHysteria2NetworkApi final : public ILinuxUserspaceNetworkApi {
public:
    LinuxHysteria2NetworkApi(
        std::shared_ptr<ILinuxUserspaceNetworkApi> routes,
        std::shared_ptr<ILinuxHysteria2DnsApi> dns);

    [[nodiscard]] bool apply(const LinuxUserspaceTunnelPlan& plan) override;
    [[nodiscard]] bool observe(const LinuxUserspaceTunnelPlan& plan) override;
    [[nodiscard]] bool remove(const LinuxUserspaceTunnelPlan& plan) override;

private:
    std::shared_ptr<ILinuxUserspaceNetworkApi> routes_;
    std::shared_ptr<ILinuxHysteria2DnsApi> dns_;
};

[[nodiscard]] std::shared_ptr<ILinuxUserspaceNetworkApi>
makeLinuxHysteria2NetworkApi(
    std::shared_ptr<ILinuxUserspaceNetworkApi> routes,
    std::shared_ptr<ILinuxHysteria2DnsApi> dns);

} // namespace devour::agent
