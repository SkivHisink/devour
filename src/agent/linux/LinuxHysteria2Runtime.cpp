#include "agent/linux/LinuxHysteria2Runtime.h"

#include "agent/Hysteria2ClientConfig.h"

#include <stdexcept>
#include <utility>

namespace devour::agent {
namespace {

[[nodiscard]] LinuxUserspaceProcessConfiguration processConfiguration(
    const LinuxHysteria2RuntimeConfiguration& configuration)
{
    return {
        .executablePath = configuration.executablePath,
        .expectedSha256 = configuration.expectedSha256,
        .arguments = {
            "client",
            "--config",
            "/proc/self/fd/3",
            "--log-level",
            "info",
            "--log-format",
            "json",
            "--disable-update-check",
        },
        .configurationFileExtension = ".yaml",
        .readyLogMarkers = {
            "connected to server",
            "Devour Linux TUN ready",
        },
        .startupTimeout = configuration.startupTimeout,
        .readyImpliesAuthenticated = true,
    };
}

} // namespace

bool isValidLinuxHysteria2RuntimeConfiguration(
    const LinuxHysteria2RuntimeConfiguration& configuration) noexcept
{
    try {
        return configuration.interfaceName == Hysteria2TunnelInterfaceName &&
            isValidLinuxUserspaceProcessConfiguration(
                processConfiguration(configuration));
    } catch (...) {
        return false;
    }
}

LinuxHysteria2Runtime::LinuxHysteria2Runtime(
    LinuxHysteria2RuntimeConfiguration configuration,
    std::shared_ptr<ILinuxUserspaceProcessApi> process,
    std::shared_ptr<ILinuxUserspaceLeakGuardApi> leakGuard,
    std::shared_ptr<ILinuxTunnelInterfaceApi> interfaceApi,
    std::shared_ptr<ILinuxUserspaceRuntimeJournal> journal,
    std::shared_ptr<ILinuxUserspaceNetworkApi> network)
{
    if (!isValidLinuxHysteria2RuntimeConfiguration(configuration)) {
        throw std::invalid_argument(
            "invalid Linux Hysteria2 runtime configuration");
    }
    LinuxUserspaceTunnelPlan plan{
        .guardId = "hy2",
        .interfaceName = configuration.interfaceName,
        .mtu = 1500U,
    };
    runtime_ = std::make_unique<LinuxUserspaceTunnelRuntime>(
        std::move(plan), processConfiguration(configuration),
        std::move(process), std::move(leakGuard),
        std::move(interfaceApi), std::move(journal), std::move(network));
}

std::size_t LinuxHysteria2Runtime::capacity() const noexcept
{
    return runtime_->capacity();
}

VpnInstanceResult LinuxHysteria2Runtime::start(
    const std::string_view candidateIdValue,
    const WireGuardEndpoint& endpoint,
    const std::uint16_t mtu,
    profile::SecretBytes yamlConfiguration)
{
    return runtime_->start(
        candidateIdValue, endpoint,
        LinuxUserspaceEndpointTransport::Udp, mtu,
        std::move(yamlConfiguration));
}

VpnInstanceResult LinuxHysteria2Runtime::startConfigured(
    const std::string_view candidateId, Hysteria2Configuration configuration)
{
    return runtime_->start(candidateId, configuration.endpoint.address,
        LinuxUserspaceEndpointTransport::Udp, configuration.mtu,
        renderHysteria2ClientYaml(configuration), 0U, configuration.excludeLan);
}

VpnAdapterResult LinuxHysteria2Runtime::stop(
    const VpnInstanceHandle handle) noexcept
{
    return runtime_->stop(handle);
}

VpnAdapterResult LinuxHysteria2Runtime::stopAll() noexcept
{
    return runtime_->stopAll();
}

VpnAdapterResult LinuxHysteria2Runtime::releaseProtection() noexcept
{
    return runtime_->releaseProtection();
}

VpnAdapterResult LinuxHysteria2Runtime::recover() noexcept
{
    return runtime_->recover();
}

std::vector<VpnInstanceDescriptor>
LinuxHysteria2Runtime::instances() const
{
    return runtime_->instances();
}

std::optional<std::string> LinuxHysteria2Runtime::candidateId(
    const VpnInstanceHandle handle) const noexcept
{
    return runtime_->candidateId(handle);
}

std::optional<std::uint64_t> LinuxHysteria2Runtime::interfaceLuid(
    const VpnInstanceHandle handle) const noexcept
{
    return runtime_->interfaceIndex(handle);
}

std::optional<LinuxJournalUnderlay> LinuxHysteria2Runtime::trafficJournalUnderlay(
    const VpnInstanceHandle handle) const noexcept
{
    return runtime_->trafficJournalUnderlay(handle);
}

VpnAdapterHealth LinuxHysteria2Runtime::health(
    const VpnInstanceHandle handle) noexcept
{
    return runtime_->health(handle);
}

} // namespace devour::agent
