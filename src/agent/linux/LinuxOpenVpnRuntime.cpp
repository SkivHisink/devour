#include "agent/linux/LinuxOpenVpnRuntime.h"

#include "agent/linux/LinuxWireGuardRuntime.h"

#include <stdexcept>
#include <utility>

namespace devour::agent {
namespace {

[[nodiscard]] LinuxUserspaceProcessConfiguration processConfiguration(
    const LinuxOpenVpnRuntimeConfiguration& configuration)
{
    return {
        .executablePath = configuration.executablePath,
        .expectedSha256 = configuration.expectedSha256,
        .arguments = {"--config", "/proc/self/fd/3"},
        .configurationFileExtension = {},
        .readyLogMarkers = {},
        .readyLogFormat = LinuxUserspaceReadyLogFormat::OpenVpnMachineReadable,
        .startupTimeout = configuration.startupTimeout,
        .readyImpliesAuthenticated = true,
    };
}

[[nodiscard]] bool validUnderlay(
    const LinuxXrayEndpointUnderlay& value,
    const std::uint16_t expectedPort) noexcept
{
    return value.endpoint.port == expectedPort &&
        isValidWireGuardEndpointAddress(value.endpoint.address) &&
        value.interfaceIndex != 0U &&
        isCanonicalLinuxTunnelInterfaceName(value.interfaceName) &&
        !isCanonicalLinuxManagedTunnelInterfaceName(value.interfaceName);
}

} // namespace

bool isValidLinuxOpenVpnRuntimeConfiguration(
    const LinuxOpenVpnRuntimeConfiguration& configuration) noexcept
{
    try {
        return isValidLinuxUserspaceProcessConfiguration(
            processConfiguration(configuration));
    } catch (...) {
        return false;
    }
}

LinuxOpenVpnRuntime::LinuxOpenVpnRuntime(
    LinuxOpenVpnRuntimeConfiguration configuration,
    std::shared_ptr<ILinuxXrayEndpointUnderlayApi> endpointUnderlay,
    std::shared_ptr<ILinuxUserspaceProcessApi> process,
    std::shared_ptr<ILinuxUserspaceLeakGuardApi> leakGuard,
    std::shared_ptr<ILinuxTunnelInterfaceApi> interfaceApi,
    std::shared_ptr<ILinuxUserspaceRuntimeJournal> journal,
    std::shared_ptr<ILinuxUserspaceNetworkApi> network)
    : configuration_(std::move(configuration))
    , endpointUnderlay_(std::move(endpointUnderlay))
{
    if (!isValidLinuxOpenVpnRuntimeConfiguration(configuration_) ||
        !endpointUnderlay_ || !network) {
        throw std::invalid_argument(
            "invalid Linux OpenVPN runtime composition");
    }
    LinuxUserspaceTunnelPlan plan{
        .guardId = "openvpn",
        .interfaceName = std::string(LinuxOpenVpnTunnelInterfaceName),
        .mtu = 1500U,
    };
    runtime_ = std::make_unique<LinuxUserspaceTunnelRuntime>(
        std::move(plan), processConfiguration(configuration_),
        std::move(process), std::move(leakGuard), std::move(interfaceApi),
        std::move(journal), std::move(network));
}

std::size_t LinuxOpenVpnRuntime::capacity() const noexcept
{
    return runtime_->capacity();
}

VpnInstanceResult LinuxOpenVpnRuntime::start(
    const std::string_view candidateIdValue,
    OpenVpnConfiguration configuration)
{
    const auto underlay = endpointUnderlay_->resolve(configuration.endpoint);
    if (!underlay ||
        !validUnderlay(*underlay, configuration.endpoint.address.port)) {
        return {.error = VpnAdapterError::EndpointResolutionFailure};
    }
    configuration.endpoint.address = underlay->endpoint;
    configuration.endpoint.hostname.reset();

    profile::SecretBytes rendered;
    try {
        rendered = renderOpenVpnClientConfigurationForPlatform(
            configuration, OpenVpnClientPlatform::Linux);
    } catch (...) {
        return {.error = VpnAdapterError::InvalidConfiguration};
    }
    const auto transport = configuration.transport == OpenVpnTransport::Udp
        ? LinuxUserspaceEndpointTransport::Udp
        : LinuxUserspaceEndpointTransport::Tcp;
    return runtime_->start(
        candidateIdValue, underlay->endpoint, transport,
        configuration.mtu, std::move(rendered));
}

VpnAdapterResult LinuxOpenVpnRuntime::stop(
    const VpnInstanceHandle handle) noexcept
{
    return runtime_->stop(handle);
}

VpnAdapterResult LinuxOpenVpnRuntime::stopAll() noexcept
{
    return runtime_->stopAll();
}

VpnAdapterResult LinuxOpenVpnRuntime::releaseProtection() noexcept
{
    return runtime_->releaseProtection();
}

VpnAdapterResult LinuxOpenVpnRuntime::recover() noexcept
{
    return runtime_->recover();
}

std::vector<VpnInstanceDescriptor> LinuxOpenVpnRuntime::instances() const
{
    return runtime_->instances();
}

std::optional<std::string> LinuxOpenVpnRuntime::candidateId(
    const VpnInstanceHandle handle) const noexcept
{
    return runtime_->candidateId(handle);
}

std::optional<std::uint64_t> LinuxOpenVpnRuntime::interfaceLuid(
    const VpnInstanceHandle handle) const noexcept
{
    return runtime_->interfaceIndex(handle);
}

std::optional<LinuxJournalUnderlay> LinuxOpenVpnRuntime::trafficJournalUnderlay(
    const VpnInstanceHandle handle) const noexcept
{
    return runtime_->trafficJournalUnderlay(handle);
}

VpnAdapterHealth LinuxOpenVpnRuntime::health(
    const VpnInstanceHandle handle) noexcept
{
    return runtime_->health(handle);
}

} // namespace devour::agent
