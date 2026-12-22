#pragma once

#include "agent/XrayRealityAdapter.h"
#include "agent/linux/LinuxUserspaceTunnelRuntime.h"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>

namespace devour::agent {

inline constexpr std::string_view LinuxXrayRealityTunnelInterfaceName =
    "rbxr0";
inline constexpr std::uint32_t LinuxXrayRealityFirewallMark = 0x00525801U;
inline constexpr std::uint32_t LinuxXrayRealityRoutingTable = 51801U;

struct LinuxXrayRealityRuntimeConfiguration {
    std::filesystem::path executablePath;
    std::string expectedSha256;
    std::string interfaceName{
        std::string(LinuxXrayRealityTunnelInterfaceName)};
    std::uint32_t firewallMark{LinuxXrayRealityFirewallMark};
    std::uint32_t routingTable{LinuxXrayRealityRoutingTable};
    std::chrono::milliseconds startupTimeout{20000};
    // Public connectivity check fetched by Xray through the entry outbound
    // (same default as the Windows installer's primary probe). It proves an
    // owned response for every Xray entry protocol; never an operator server.
    std::string entryProbeUrl{"https://www.gstatic.com/generate_204"};
};

[[nodiscard]] bool isValidLinuxXrayRealityRuntimeConfiguration(
    const LinuxXrayRealityRuntimeConfiguration& configuration) noexcept;

struct LinuxXrayEndpointUnderlay {
    WireGuardEndpoint endpoint;
    std::string interfaceName;
    std::uint64_t interfaceIndex{0U};
};

// Resolution and best-route selection are one operation so a hostname cannot
// be resolved to one address and later bound to a different/owned route.
class ILinuxXrayEndpointUnderlayApi {
public:
    [[nodiscard]] virtual std::optional<LinuxXrayEndpointUnderlay> resolve(
        const ProtocolEndpoint& endpoint) noexcept = 0;
    virtual ~ILinuxXrayEndpointUnderlayApi() = default;
};

class LinuxXrayRealityRuntime final : public IXrayRealityRuntime {
public:
    LinuxXrayRealityRuntime(
        LinuxXrayRealityRuntimeConfiguration configuration,
        std::shared_ptr<ILinuxXrayEndpointUnderlayApi> endpointUnderlay,
        std::shared_ptr<ILinuxUserspaceProcessApi> process,
        std::shared_ptr<ILinuxUserspaceLeakGuardApi> leakGuard,
        std::shared_ptr<ILinuxTunnelInterfaceApi> interfaceApi,
        std::shared_ptr<ILinuxUserspaceRuntimeJournal> journal,
        std::shared_ptr<ILinuxUserspaceNetworkApi> network);
    ~LinuxXrayRealityRuntime() override;

    [[nodiscard]] std::size_t capacity() const noexcept override;
    [[nodiscard]] VpnInstanceResult start(
        std::string_view candidateId,
        XrayRealityConfiguration configuration) override;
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
    class ReadinessSocket;
    LinuxXrayRealityRuntimeConfiguration configuration_;
    std::shared_ptr<ILinuxXrayEndpointUnderlayApi> endpointUnderlay_;
    std::unique_ptr<ReadinessSocket> readinessSocket_;
    std::unique_ptr<LinuxUserspaceTunnelRuntime> runtime_;
};

} // namespace devour::agent
