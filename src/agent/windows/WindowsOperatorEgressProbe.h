#pragma once

#ifdef _WIN32

#include "agent/LocalAgentContract.h"
#include "agent/WireGuardConfiguration.h"
#include "agent/windows/WindowsDiagnosticNativeOperations.h"
#include "agent/windows/WindowsUserspaceRuntimeSupport.h"

#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <stop_token>
#include <string>
#include <string_view>

namespace devour::agent {

// Country telemetry is optional and separate from the two public connectivity
// proofs. Only this authenticated operator origin can announce an actual exit.
struct WindowsOperatorEgressObservation {
    std::string actualExitRegion;
    std::chrono::steady_clock::time_point observedAt{};
};

using WindowsOperatorEgressRouteAdmission = std::function<bool(
    std::uint64_t, std::string_view, std::span<const std::string>)>;

struct WindowsOperatorEgressProbeRequest {
    OperatorEgressProbe endpoint;
    std::uint64_t interfaceLuid{0U};
    std::vector<WireGuardIpAddress> dnsServers;
    std::shared_ptr<const IWindowsUserspaceProcessWitness> process;
    std::shared_ptr<const WindowsUserspaceProxyAccess> proxy;
    // Service-private inverse infrastructure admission. Called only after
    // tunnel-bound DNS and before any route check or origin connection.
    WindowsOperatorEgressRouteAdmission routeAdmission;
};

// The production and inert tests use the same socket, TLS, ownership, deadline,
// strict HTTP parsing and configured-pin orchestration. No default-route or
// system-proxy fallback exists in this API.
class IWindowsOperatorEgressProbeNativeApi {
public:
    [[nodiscard]] virtual std::chrono::steady_clock::time_point monotonicNow() const noexcept = 0;
    [[nodiscard]] virtual std::optional<WindowsDiagnosticBoundNetwork> boundNetwork(
        std::uint64_t interfaceLuid, std::span<const WireGuardIpAddress> dnsServers) noexcept = 0;
    [[nodiscard]] virtual std::vector<std::string> resolveBound(
        const WindowsDiagnosticBoundNetwork&, const std::string& host,
        const WindowsDiagnosticBudget&) noexcept = 0;
    [[nodiscard]] virtual std::unique_ptr<IWindowsDiagnosticSocket> openSocket(bool ipv6) noexcept = 0;
    [[nodiscard]] virtual bool routeMatches(const WindowsDiagnosticBoundNetwork&,
        const std::string& source, const std::string& target) noexcept = 0;
    [[nodiscard]] virtual std::unique_ptr<IWindowsDiagnosticTlsContext> openTls(
        const std::string& host, const std::optional<std::array<std::uint8_t,32>>& leafPin) noexcept = 0;
    virtual ~IWindowsOperatorEgressProbeNativeApi() = default;
};

[[nodiscard]] std::shared_ptr<IWindowsOperatorEgressProbeNativeApi>
makeWindowsOperatorEgressProbeNativeApi();

[[nodiscard]] WindowsOperatorEgressObservation observeWindowsOperatorEgressProbe(
    const WindowsOperatorEgressProbeRequest&, IWindowsOperatorEgressProbeNativeApi&,
    std::chrono::steady_clock::time_point deadline, std::stop_token stop = {}) noexcept;

[[nodiscard]] WindowsOperatorEgressObservation probeWindowsOperatorEgressBound(
    const OperatorEgressProbe&, std::uint64_t interfaceLuid,
    std::span<const WireGuardIpAddress> dnsServers,
    std::chrono::steady_clock::time_point deadline, std::stop_token stop = {},
    WindowsOperatorEgressRouteAdmission routeAdmission = {}) noexcept;

[[nodiscard]] WindowsOperatorEgressObservation probeWindowsOperatorEgressProxy(
    const OperatorEgressProbe&, std::shared_ptr<const IWindowsUserspaceProcessWitness>,
    std::shared_ptr<const WindowsUserspaceProxyAccess>,
    std::chrono::steady_clock::time_point deadline, std::stop_token stop = {}) noexcept;

} // namespace devour::agent

#endif
