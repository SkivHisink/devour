#pragma once

#include "agent/OpenVpnAdapter.h"
#include "agent/OpenVpnClientConfig.h"
#include "agent/linux/LinuxUserspaceTunnelRuntime.h"
#include "agent/linux/LinuxXrayRealityRuntime.h"

#include <chrono>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>

namespace devour::agent {

struct LinuxOpenVpnRuntimeConfiguration {
    std::filesystem::path executablePath;
    std::string expectedSha256;
    std::chrono::milliseconds startupTimeout{60000};
};

[[nodiscard]] bool isValidLinuxOpenVpnRuntimeConfiguration(
    const LinuxOpenVpnRuntimeConfiguration& configuration) noexcept;

// The OpenVPN process creates rbov0 and applies only the server-negotiated
// interface addresses. The generic protected runtime owns the endpoint guard,
// policy routing, DNS, recovery journal, observation, and cleanup.
class LinuxOpenVpnRuntime final : public IOpenVpnRuntime {
public:
    LinuxOpenVpnRuntime(
        LinuxOpenVpnRuntimeConfiguration configuration,
        std::shared_ptr<ILinuxXrayEndpointUnderlayApi> endpointUnderlay,
        std::shared_ptr<ILinuxUserspaceProcessApi> process,
        std::shared_ptr<ILinuxUserspaceLeakGuardApi> leakGuard,
        std::shared_ptr<ILinuxTunnelInterfaceApi> interfaceApi,
        std::shared_ptr<ILinuxUserspaceRuntimeJournal> journal,
        std::shared_ptr<ILinuxUserspaceNetworkApi> network);

    [[nodiscard]] std::size_t capacity() const noexcept override;
    [[nodiscard]] VpnInstanceResult start(
        std::string_view candidateId,
        OpenVpnConfiguration configuration) override;
    [[nodiscard]] VpnAdapterResult stop(
        VpnInstanceHandle handle) noexcept override;
    [[nodiscard]] VpnAdapterResult stopAll() noexcept override;
    [[nodiscard]] VpnAdapterResult recover() noexcept override;
    [[nodiscard]] VpnAdapterResult releaseProtection() noexcept override;
    [[nodiscard]] std::vector<VpnInstanceDescriptor>
    instances() const override;
    [[nodiscard]] std::optional<std::string> candidateId(
        VpnInstanceHandle handle) const noexcept override;
    [[nodiscard]] std::optional<std::uint64_t> interfaceLuid(
        VpnInstanceHandle handle) const noexcept override;
    [[nodiscard]] std::optional<LinuxJournalUnderlay> trafficJournalUnderlay(
        VpnInstanceHandle handle) const noexcept;
    [[nodiscard]] VpnAdapterHealth health(
        VpnInstanceHandle handle) noexcept override;

private:
    LinuxOpenVpnRuntimeConfiguration configuration_;
    std::shared_ptr<ILinuxXrayEndpointUnderlayApi> endpointUnderlay_;
    std::unique_ptr<LinuxUserspaceTunnelRuntime> runtime_;
};

} // namespace devour::agent
