#pragma once

#include "agent/VpnAdapter.h"
#include "agent/linux/LinuxWireGuardRuntime.h"

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <optional>
#include <string>

namespace devour::agent {

struct LinuxWireGuardVpnAdapterConfiguration {
    std::string interfaceName{"rbwg0"};
    std::uint32_t firewallMark{51820U};
    std::uint32_t routingTable{51820U};
    std::chrono::seconds maximumHandshakeAge{300};
    std::function<std::int64_t()> nowUnixSeconds;
    std::function<std::optional<std::uint64_t>(const std::string&)> interfaceIndex;
};

class LinuxWireGuardVpnAdapter final : public IVpnAdapter {
public:
    LinuxWireGuardVpnAdapter(
        LinuxWireGuardVpnAdapterConfiguration configuration,
        std::shared_ptr<ILinuxWireGuardRuntime> runtime);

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

    LinuxWireGuardVpnAdapterConfiguration configuration_;
    std::shared_ptr<ILinuxWireGuardRuntime> runtime_;
    mutable std::mutex mutex_;
    std::optional<VpnInstanceDescriptor> active_;
    VpnInstanceHandle nextHandle_{1U};
};

} // namespace devour::agent
