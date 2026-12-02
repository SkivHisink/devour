#pragma once

#include "agent/Hysteria2Adapter.h"
#include "agent/linux/LinuxUserspaceTunnelRuntime.h"

#include <chrono>
#include <filesystem>
#include <memory>
#include <string>

namespace devour::agent {

struct LinuxHysteria2RuntimeConfiguration {
    std::filesystem::path executablePath;
    std::string expectedSha256;
    std::string interfaceName{"DevourHy2"};
    std::chrono::milliseconds startupTimeout{20000};
};

[[nodiscard]] bool isValidLinuxHysteria2RuntimeConfiguration(
    const LinuxHysteria2RuntimeConfiguration& configuration) noexcept;

class LinuxHysteria2Runtime final : public IHysteria2Runtime {
public:
    LinuxHysteria2Runtime(
        LinuxHysteria2RuntimeConfiguration configuration,
        std::shared_ptr<ILinuxUserspaceProcessApi> process,
        std::shared_ptr<ILinuxUserspaceLeakGuardApi> leakGuard,
        std::shared_ptr<ILinuxTunnelInterfaceApi> interfaceApi,
        std::shared_ptr<ILinuxUserspaceRuntimeJournal> journal,
        std::shared_ptr<ILinuxUserspaceNetworkApi> network = {});

    [[nodiscard]] std::size_t capacity() const noexcept override;
    [[nodiscard]] VpnInstanceResult start(
        std::string_view candidateId,
        const WireGuardEndpoint& endpoint,
        std::uint16_t mtu,
        profile::SecretBytes yamlConfiguration) override;
    [[nodiscard]] VpnInstanceResult startConfigured(
        std::string_view candidateId, Hysteria2Configuration configuration) override;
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
    std::unique_ptr<LinuxUserspaceTunnelRuntime> runtime_;
};

} // namespace devour::agent
