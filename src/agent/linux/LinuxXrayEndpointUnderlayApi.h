#pragma once

#include "agent/linux/LinuxXrayRealityRuntime.h"

#include <cstddef>
#include <cstdint>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

inline constexpr std::size_t MaximumLinuxXrayEndpointAddresses = 16U;

class ILinuxXrayHostnameResolutionApi {
public:
    [[nodiscard]] virtual std::optional<std::vector<WireGuardIpAddress>>
    resolveFresh(std::string_view hostname) noexcept = 0;
    virtual ~ILinuxXrayHostnameResolutionApi() = default;
};

struct LinuxXrayBestRoute {
    WireGuardIpAddress address;
    std::string interfaceName;
    std::uint64_t interfaceIndex{0U};
    std::uint64_t effectiveMetric{0U};
};

class ILinuxXrayBestRouteApi {
public:
    [[nodiscard]] virtual std::optional<LinuxXrayBestRoute> resolve(
        const WireGuardIpAddress& address) noexcept = 0;
    virtual ~ILinuxXrayBestRouteApi() = default;
};

class LinuxXrayEndpointUnderlayApi final :
    public ILinuxXrayEndpointUnderlayApi {
public:
    LinuxXrayEndpointUnderlayApi(
        std::shared_ptr<ILinuxXrayHostnameResolutionApi> hostnameResolver,
        std::shared_ptr<ILinuxXrayBestRouteApi> bestRoute);

    [[nodiscard]] std::optional<LinuxXrayEndpointUnderlay> resolve(
        const ProtocolEndpoint& endpoint) noexcept override;

private:
    std::shared_ptr<ILinuxXrayHostnameResolutionApi> hostnameResolver_;
    std::shared_ptr<ILinuxXrayBestRouteApi> bestRoute_;
};

#if defined(__linux__)
[[nodiscard]] std::shared_ptr<ILinuxXrayBestRouteApi>
makeLinuxXrayBestRouteApi();
#endif

} // namespace devour::agent
