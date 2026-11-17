#pragma once

#ifdef _WIN32

#include "agent/WireGuardConfiguration.h"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <string_view>
#include <vector>

namespace devour::agent {

inline constexpr std::size_t MaximumWindowsWireGuardEndpointAddresses = 16U;

struct WindowsWireGuardEndpointResolverConfiguration {
    // Every adapter this agent may own, not just the first. A slot missing
    // from this set becomes a usable route to the endpoint, which is the same
    // as resolving the endpoint through our own tunnel.
    std::vector<std::array<std::uint8_t, 16>> excludedAdapterGuids;
    std::chrono::milliseconds timeout{2000};
};

[[nodiscard]] bool isValidWindowsWireGuardEndpointResolverConfiguration(
    const WindowsWireGuardEndpointResolverConfiguration&
        configuration) noexcept;

struct WindowsWireGuardInterfaceLookup {
    bool reliable{false};
    std::optional<std::uint64_t> interfaceLuid;
};

struct WindowsWireGuardEndpointRoute {
    WireGuardIpAddress address;
    std::uint64_t interfaceLuid{0U};
    std::uint64_t effectiveMetric{0U};

    [[nodiscard]] bool operator==(
        const WindowsWireGuardEndpointRoute&) const noexcept = default;
};

struct WindowsWireGuardEndpointInterface {
    std::uint64_t interfaceLuid{0U};
    std::uint32_t interfaceType{0U};
    bool operational{false};
};

enum class WindowsEndpointDnsQueryStatus { Pending, Success, Failure };

struct WindowsEndpointDnsQueryResult {
    WindowsEndpointDnsQueryStatus status{WindowsEndpointDnsQueryStatus::Pending};
    std::vector<WireGuardIpAddress> addresses;
};

// Native submission, completion observation and wait are separate so the
// production first-routable-success policy is testable without a live network.
class IWindowsEndpointDnsQueryApi {
public:
    [[nodiscard]] virtual bool start(std::string_view hostname,
        WireGuardAddressFamily family) noexcept = 0;
    [[nodiscard]] virtual WindowsEndpointDnsQueryResult result(
        WireGuardAddressFamily family) noexcept = 0;
    [[nodiscard]] virtual bool waitForAny(std::span<const WireGuardAddressFamily> pending,
        std::chrono::milliseconds timeout) noexcept = 0;
    [[nodiscard]] virtual std::chrono::steady_clock::time_point now() const noexcept = 0;
    virtual void cancelPending() noexcept = 0;
    virtual ~IWindowsEndpointDnsQueryApi() = default;
};

[[nodiscard]] std::optional<std::vector<WireGuardIpAddress>> resolveWindowsEndpointDns(
    IWindowsEndpointDnsQueryApi& api, std::string_view hostname,
    std::chrono::milliseconds timeout,
    const std::function<bool(const WireGuardIpAddress&)>& acceptsAddress = {}) noexcept;

// Endpoint resolution may use any available uplink, including WWAN and PPP.
// The independent host route required by standby has its own stricter policy.
[[nodiscard]] bool isAvailableWindowsWireGuardEndpointInterface(
    const WindowsWireGuardEndpointInterface& candidate,
    std::span<const std::uint64_t> excludedInterfaceLuids) noexcept;

class IWindowsWireGuardEndpointResolutionApi {
public:
    [[nodiscard]] virtual WindowsWireGuardInterfaceLookup interfaceForGuid(
        const std::array<std::uint8_t, 16>& guid) noexcept = 0;

    // Usable records from either completed family are sufficient. A sibling
    // failure or timeout never discards them. Empty means completed queries
    // returned no usable records; nullopt means no reliable answer arrived.
    [[nodiscard]] virtual std::optional<std::vector<WireGuardIpAddress>>
    resolveFresh(std::string_view hostname,
                 std::chrono::milliseconds timeout) noexcept = 0;

    // Asynchronous implementations must apply acceptance before cancelling a
    // pending DNS sibling. Backends returning all records can retain the
    // existing resolver-side route selection after this call.
    [[nodiscard]] virtual std::optional<std::vector<WireGuardIpAddress>>
    resolveFreshRoutable(std::string_view hostname, std::chrono::milliseconds timeout,
        const std::function<bool(const WireGuardIpAddress&)>& acceptsAddress) noexcept
    {
        (void)acceptsAddress;
        return resolveFresh(hostname, timeout);
    }

    [[nodiscard]] virtual std::optional<WindowsWireGuardEndpointRoute>
    bestRoute(const WireGuardIpAddress& address) noexcept = 0;

    [[nodiscard]] virtual std::optional<WindowsWireGuardEndpointRoute>
    bestRouteExcluding(
        const WireGuardIpAddress& address,
        std::span<const std::uint64_t> excludedInterfaceLuids) noexcept;

    virtual ~IWindowsWireGuardEndpointResolutionApi() = default;
};

class IWindowsWireGuardEndpointResolver {
public:
    [[nodiscard]] virtual std::optional<WireGuardIpAddress> resolve(
        std::string_view hostname) noexcept = 0;

    virtual ~IWindowsWireGuardEndpointResolver() = default;
};

class WindowsWireGuardEndpointResolver final
    : public IWindowsWireGuardEndpointResolver {
public:
    WindowsWireGuardEndpointResolver(
        WindowsWireGuardEndpointResolverConfiguration configuration,
        std::shared_ptr<IWindowsWireGuardEndpointResolutionApi> api);

    [[nodiscard]] std::optional<WireGuardIpAddress> resolve(
        std::string_view hostname) noexcept override;

private:
    WindowsWireGuardEndpointResolverConfiguration configuration_;
    std::shared_ptr<IWindowsWireGuardEndpointResolutionApi> api_;
};

class WindowsSystemWireGuardEndpointResolutionApi final
    : public IWindowsWireGuardEndpointResolutionApi {
public:
    [[nodiscard]] WindowsWireGuardInterfaceLookup interfaceForGuid(
        const std::array<std::uint8_t, 16>& guid) noexcept override;

    [[nodiscard]] std::optional<std::vector<WireGuardIpAddress>> resolveFresh(
        std::string_view hostname,
        std::chrono::milliseconds timeout) noexcept override;

    [[nodiscard]] std::optional<std::vector<WireGuardIpAddress>> resolveFreshRoutable(
        std::string_view hostname, std::chrono::milliseconds timeout,
        const std::function<bool(const WireGuardIpAddress&)>& acceptsAddress) noexcept override;

    [[nodiscard]] std::optional<WindowsWireGuardEndpointRoute> bestRoute(
        const WireGuardIpAddress& address) noexcept override;

    [[nodiscard]] std::optional<WindowsWireGuardEndpointRoute>
    bestRouteExcluding(
        const WireGuardIpAddress& address,
        std::span<const std::uint64_t> excludedInterfaceLuids) noexcept override;
};

} // namespace devour::agent

#endif
