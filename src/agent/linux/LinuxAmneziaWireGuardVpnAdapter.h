#pragma once

#include "agent/VpnAdapter.h"
#include "agent/linux/LinuxAmneziaWireGuardRuntime.h"
#include "agent/linux/LinuxXrayRealityRuntime.h"

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

namespace devour::agent {

struct LinuxAmneziaWireGuardVpnAdapterConfiguration {
    std::string interfaceName{
        std::string(LinuxAmneziaWireGuardInterfaceName)};
    std::uint32_t firewallMark{LinuxAmneziaWireGuardFirewallMark};
    std::uint32_t routingTable{LinuxAmneziaWireGuardRoutingTable};
    std::chrono::seconds maximumHandshakeAge{180};
    std::function<std::int64_t()> nowUnixSeconds;
    std::function<std::optional<std::uint64_t>(const std::string&)> interfaceIndex;
};

class LinuxAmneziaWireGuardVpnAdapter final : public IVpnAdapter {
public:
    LinuxAmneziaWireGuardVpnAdapter(
        LinuxAmneziaWireGuardVpnAdapterConfiguration configuration,
        std::shared_ptr<ILinuxAmneziaWireGuardRuntime> runtime,
        std::shared_ptr<ILinuxXrayEndpointUnderlayApi> endpointUnderlay);

    [[nodiscard]] std::size_t capacity() const noexcept override;
    [[nodiscard]] VpnInstanceResult create(
        const AgentProfileCandidate& candidate,
        profile::SecretBytes plaintext) override;
    [[nodiscard]] VpnAdapterResult destroy(
        VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnAdapterResult destroyAll() noexcept override;
    [[nodiscard]] VpnAdapterResult recover() noexcept override;
    [[nodiscard]] VpnAdapterResult releaseProtection() noexcept override;
    [[nodiscard]] std::vector<VpnInstanceDescriptor>
    instances() const override;
    [[nodiscard]] std::optional<std::string> candidateId(
        VpnInstanceHandle handle) const noexcept override;
    [[nodiscard]] std::optional<std::uint64_t> interfaceLuid(
        VpnInstanceHandle handle) const noexcept override;
    [[nodiscard]] VpnAdapterHealth health(
        VpnInstanceHandle handle) noexcept override;

private:
    [[nodiscard]] VpnAdapterResult destroyLocked() noexcept;

    LinuxAmneziaWireGuardVpnAdapterConfiguration configuration_;
    std::shared_ptr<ILinuxAmneziaWireGuardRuntime> runtime_;
    std::shared_ptr<ILinuxXrayEndpointUnderlayApi> endpointUnderlay_;
    mutable std::mutex mutex_;
    std::optional<VpnInstanceDescriptor> active_;
    VpnInstanceHandle nextHandle_{1U};
};

} // namespace devour::agent
