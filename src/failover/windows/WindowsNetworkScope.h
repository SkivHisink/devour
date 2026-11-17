#pragma once

#ifdef _WIN32

#include "failover/NetworkScope.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <winsock2.h>
#include <windows.h>
#include <netioapi.h>

#include <array>
#include <cstddef>
#include <cstdint>
#include <chrono>
#include <functional>
#include <memory>
#include <optional>
#include <span>
#include <vector>

namespace devour::failover {

struct WindowsUnderlayRouteCandidate {
    MIB_IPFORWARD_ROW2 route{};
    MIB_IF_ROW2 adapter{};
    std::uint32_t interfaceMetric{0U};
};

using WindowsUnderlayAdapterReader =
    std::function<std::optional<MIB_IF_ROW2>(NET_LUID)>;
using WindowsUnderlayIpInterfaceReader =
    std::function<std::optional<MIB_IPINTERFACE_ROW>(NET_LUID, ADDRESS_FAMILY)>;

// A single fresh observation of each interface represented by this route
// table. Nothing, including failed reads, survives into the next request.
[[nodiscard]] std::optional<std::vector<WindowsUnderlayRouteCandidate>>
collectWindowsUnderlayRouteCandidates(std::span<const MIB_IPFORWARD_ROW2> routes,
    const WindowsUnderlayAdapterReader& readAdapter,
    const WindowsUnderlayIpInterfaceReader& readIpInterface);

// Read-only route-table selection. Devour endpoint pins must not conceal a
// newly preferred real uplink. A null destination selects a default route.
[[nodiscard]] std::optional<std::size_t> selectWindowsUnderlayRoute(
    std::span<const WindowsUnderlayRouteCandidate> candidates,
    const SOCKADDR_INET* destination, std::span<const NetworkGuid> excluded) noexcept;

class WindowsNlmNetworkSnapshotSource final
    : public INetworkSnapshotSource {
public:
    [[nodiscard]] NetworkSnapshot snapshot() override;
    [[nodiscard]] NetworkSnapshot underlaySnapshot(std::span<const NetworkGuid> excluded) override;
    [[nodiscard]] NetworkSnapshot snapshotForEndpoint(std::string_view numericAddress,
        std::span<const NetworkGuid> excluded) override;
};

[[nodiscard]] NetworkGuid
canonicalNetworkGuidFromWindowsNativeBytes(
    const std::array<std::uint8_t, 16>& nativeBytes) noexcept;

enum class WindowsNetworkChangeSource {
    IpInterface,
    UnicastAddress,
    Route,
    NlmConnectivity,
    Suspend,
    Resume,
};

using WindowsNetworkChangeCallback = void (*)(
    void* context,
    WindowsNetworkChangeSource source) noexcept;

enum class WindowsNetworkRegistrationStage {
    None, IpInterface, UnicastAddress, Route, ComApartment,
    NlmCreate, NlmConnectionPoint, NlmSink, NlmAdvise, Power,
};

struct WindowsNetworkSubscriptionResult {
    bool available{false};
    WindowsNetworkRegistrationStage failureStage{WindowsNetworkRegistrationStage::None};
    std::uint32_t errorCode{0U}; // Win32 error or the original HRESULT bits.
};

struct WindowsNetworkMonitorDiagnostics {
    WindowsNetworkSubscriptionResult ipHelper;
    WindowsNetworkSubscriptionResult nlm;
    WindowsNetworkSubscriptionResult power;
};

// Each subscription group is independent. Tests replace the Win32/COM calls
// here while running the same mandatory/optional registration policy.
class IWindowsNetworkChangeSubscriptions {
public:
    [[nodiscard]] virtual WindowsNetworkSubscriptionResult startIpHelper(
        WindowsNetworkChangeCallback callback, void* context) noexcept = 0;
    [[nodiscard]] virtual WindowsNetworkSubscriptionResult startNlm() noexcept = 0;
    [[nodiscard]] virtual WindowsNetworkSubscriptionResult startPower() noexcept = 0;
    virtual void stop() noexcept = 0;
    virtual ~IWindowsNetworkChangeSubscriptions() = default;
};

class IWindowsNetworkChangeRegistration {
public:
    [[nodiscard]] virtual bool start(
        WindowsNetworkChangeCallback callback,
        void* context) noexcept = 0;
    virtual void stop() noexcept = 0;
    virtual void retryOptional() noexcept {}
    [[nodiscard]] virtual WindowsNetworkMonitorDiagnostics diagnostics() const noexcept
    { return {.ipHelper = {.available = true}, .nlm = {.available = true}, .power = {.available = true}}; }
    virtual ~IWindowsNetworkChangeRegistration() = default;
};

[[nodiscard]] std::unique_ptr<IWindowsNetworkChangeRegistration>
makeWindowsNetworkChangeRegistration(std::unique_ptr<IWindowsNetworkChangeSubscriptions> subscriptions);

class WindowsNetworkChangeMonitor final
    : public INetworkChangeMonitor {
public:
    WindowsNetworkChangeMonitor();
    explicit WindowsNetworkChangeMonitor(
        std::unique_ptr<IWindowsNetworkChangeRegistration>
            registration,
        std::function<std::chrono::steady_clock::time_point()> clock =
            [] { return std::chrono::steady_clock::now(); });
    ~WindowsNetworkChangeMonitor() override;

    WindowsNetworkChangeMonitor(
        const WindowsNetworkChangeMonitor&) = delete;
    WindowsNetworkChangeMonitor& operator=(
        const WindowsNetworkChangeMonitor&) = delete;

    [[nodiscard]] bool healthy() const noexcept override;
    [[nodiscard]] bool registeredHealthy() const noexcept;
    void setEventCallback(std::function<void()> callback) override;
    [[nodiscard]] NetworkChangeEvents
    consumeEvents() noexcept override;
    // First native proof drains mandatory IP Helper/power and due fallback
    // events without retrying optional COM subscriptions on the serial pipe.
    // Ordinary consumeEvents still performs fallback/retry maintenance.
    [[nodiscard]] NetworkChangeEvents consumePendingEvents() noexcept;
    [[nodiscard]] WindowsNetworkMonitorDiagnostics diagnostics() const noexcept;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace devour::failover

#endif
