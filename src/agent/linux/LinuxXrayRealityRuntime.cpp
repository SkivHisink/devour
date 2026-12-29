#include "agent/linux/LinuxXrayRealityRuntime.h"

#include "agent/RoutingRulesCodec.h"
#include "agent/XrayRealityClientConfig.h"
#include "agent/linux/LinuxConnectProtection.h"
#include "agent/linux/LinuxDeviceRoutingRules.h"
#include "agent/linux/LinuxWireGuardRuntime.h"

#include <cstdlib>
#include <stdexcept>
#include <utility>
#if defined(__linux__) && !defined(__ANDROID__)
#include <unistd.h>
#endif

namespace devour::agent {
namespace {

[[nodiscard]] LinuxUserspaceProcessConfiguration processConfiguration(
    const LinuxXrayRealityRuntimeConfiguration& configuration)
{
    return {
        .executablePath = configuration.executablePath,
        .expectedSha256 = configuration.expectedSha256,
        .arguments = {
            "run",
            "-config=/proc/self/fd/3",
            "-format=json",
        },
        .configurationFileExtension = {},
        .readyLogMarkers = {"Xray 26.3.27 started"},
        .startupTimeout = configuration.startupTimeout,
        .readyImpliesAuthenticated = false,
        // Startup readiness says nothing about the entry. The pinned upstream
        // engine has no entry-transport marker, so the evidence is its own
        // observatory request through the entry (see the rendered probe).
        .authenticatedLogMessage = std::string(XrayEntryProbeAliveMessage),
        .failedProbeLogMessage = "app/observatory: the outbound devour-reality is dead: GET request failed:",
        .maximumConfigurationBytes = MaximumRoutingRulesDocumentBytes,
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

class LinuxXrayRealityRuntime::ReadinessSocket final {
public:
    ReadinessSocket()
    {
#if defined(__linux__) && !defined(__ANDROID__)
        char path[] = "/tmp/devour-xray-XXXXXX";
        if (mkdtemp(path)) {
            directory_ = path;
            path_ = directory_ + "/ready.sock";
            lock_ = path_ + ".lock";
        }
#endif
    }

    ~ReadinessSocket()
    {
#if defined(__linux__) && !defined(__ANDROID__)
        if (!directory_.empty()) {
            (void)unlink(path_.c_str());
            (void)unlink(lock_.c_str());
            (void)rmdir(directory_.c_str());
        }
#endif
    }

    [[nodiscard]] std::string_view path() const noexcept { return path_; }

private:
    std::string directory_;
    std::string path_;
    std::string lock_;
};

bool isValidLinuxXrayRealityRuntimeConfiguration(
    const LinuxXrayRealityRuntimeConfiguration& configuration) noexcept
{
    try {
        return configuration.interfaceName ==
                LinuxXrayRealityTunnelInterfaceName &&
            configuration.firewallMark == LinuxXrayRealityFirewallMark &&
            configuration.routingTable == LinuxXrayRealityRoutingTable &&
            configuration.entryProbeUrl.starts_with("https://") &&
            isValidLinuxUserspaceProcessConfiguration(
                processConfiguration(configuration));
    } catch (...) {
        return false;
    }
}

LinuxXrayRealityRuntime::LinuxXrayRealityRuntime(
    LinuxXrayRealityRuntimeConfiguration configuration,
    std::shared_ptr<ILinuxXrayEndpointUnderlayApi> endpointUnderlay,
    std::shared_ptr<ILinuxUserspaceProcessApi> process,
    std::shared_ptr<ILinuxUserspaceLeakGuardApi> leakGuard,
    std::shared_ptr<ILinuxTunnelInterfaceApi> interfaceApi,
    std::shared_ptr<ILinuxUserspaceRuntimeJournal> journal,
    std::shared_ptr<ILinuxUserspaceNetworkApi> network)
    : configuration_(std::move(configuration))
    , endpointUnderlay_(std::move(endpointUnderlay))
{
    if (!isValidLinuxXrayRealityRuntimeConfiguration(configuration_) ||
        !endpointUnderlay_ || !network) {
        throw std::invalid_argument(
            "invalid Linux Xray/Reality runtime composition");
    }
    readinessSocket_ = std::make_unique<ReadinessSocket>();
    LinuxUserspaceTunnelPlan plan{
        .guardId = "xray",
        .interfaceName = configuration_.interfaceName,
        .mtu = 1500U,
    };
    runtime_ = std::make_unique<LinuxUserspaceTunnelRuntime>(
        std::move(plan), processConfiguration(configuration_),
        std::move(process), std::move(leakGuard), std::move(interfaceApi),
        std::move(journal), std::move(network));
}

LinuxXrayRealityRuntime::~LinuxXrayRealityRuntime() = default;

std::size_t LinuxXrayRealityRuntime::capacity() const noexcept
{
    return runtime_->capacity();
}

VpnInstanceResult LinuxXrayRealityRuntime::start(
    const std::string_view candidateIdValue,
    XrayRealityConfiguration configuration)
{
    // This runtime's endpoint protection is TCP-only. Reject Shadowsocks before
    // resolution or native changes until its UDP path has equivalent protection.
    if (configuration.entryProtocol == XrayEntryProtocol::Shadowsocks) {
        return {.error = VpnAdapterError::InvalidConfiguration};
    }
    const auto underlay = endpointUnderlay_->resolve(configuration.endpoint);
    if (!underlay ||
        !validUnderlay(*underlay, configuration.endpoint.address.port)) {
        return {.error = VpnAdapterError::EndpointResolutionFailure};
    }
    configuration.endpoint.address = underlay->endpoint;
    configuration.endpoint.hostname.reset();

    // Rules route inside Xray: devour-direct leaves with the bypass mark, and
    // the guard then permits that mark besides the entry endpoint.
    const auto routingRules = LinuxDeviceRoutingRules::current();
    const auto readinessSocket = LinuxConnectProtection::requested()
        ? std::string_view{} : readinessSocket_->path();
    profile::SecretBytes rendered;
    try {
        rendered = renderXrayRealityClientJsonForPlatform(
            configuration, configuration_.interfaceName,
            underlay->interfaceName, configuration_.firewallMark,
            routingRules ? &*routingRules : nullptr,
            configuration_.entryProbeUrl, readinessSocket);
    } catch (...) {
        return {.error = VpnAdapterError::InvalidConfiguration};
    }
    return runtime_->start(
        candidateIdValue, underlay->endpoint,
        LinuxUserspaceEndpointTransport::Tcp, configuration.mtu,
        std::move(rendered),
        routingRules ? configuration_.firewallMark : 0U, false, readinessSocket);
}

VpnAdapterResult LinuxXrayRealityRuntime::stop(
    const VpnInstanceHandle handle) noexcept
{
    return runtime_->stop(handle);
}

VpnAdapterResult LinuxXrayRealityRuntime::stopAll() noexcept
{
    return runtime_->stopAll();
}

VpnAdapterResult LinuxXrayRealityRuntime::releaseProtection() noexcept
{
    return runtime_->releaseProtection();
}

VpnAdapterResult LinuxXrayRealityRuntime::recover() noexcept
{
    return runtime_->recover();
}

std::vector<VpnInstanceDescriptor>
LinuxXrayRealityRuntime::instances() const
{
    return runtime_->instances();
}

std::optional<std::string> LinuxXrayRealityRuntime::candidateId(
    const VpnInstanceHandle handle) const noexcept
{
    return runtime_->candidateId(handle);
}

std::optional<std::uint64_t> LinuxXrayRealityRuntime::interfaceLuid(
    const VpnInstanceHandle handle) const noexcept
{
    return runtime_->interfaceIndex(handle);
}

std::optional<LinuxJournalUnderlay> LinuxXrayRealityRuntime::trafficJournalUnderlay(
    const VpnInstanceHandle handle) const noexcept
{
    return runtime_->trafficJournalUnderlay(handle);
}

VpnAdapterHealth LinuxXrayRealityRuntime::health(
    const VpnInstanceHandle handle) noexcept
{
    return runtime_->health(handle);
}

} // namespace devour::agent
