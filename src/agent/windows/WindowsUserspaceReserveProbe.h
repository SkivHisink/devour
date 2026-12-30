#pragma once

#ifdef _WIN32

#include "agent/windows/WindowsTunnelHealthProbe.h"
#include "agent/windows/WindowsUserspaceRuntimeSupport.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
#include <memory>
#include <optional>
#include <stop_token>

namespace devour::agent {

// A cold Reality/QUIC path needs enough time for CONNECT, TLS and the origin
// response. Each async phase has a native timeout and both independent origins
// run concurrently under one five-second cycle budget. Only the I/O owner closes a timed-out
// request; callback state survives until WinHTTP acknowledges handle closure.
inline constexpr std::chrono::milliseconds WindowsUserspaceProbePhaseTimeout{3000};
inline constexpr std::chrono::milliseconds WindowsUserspaceProbeEndpointTimeout{5000};
inline constexpr std::chrono::milliseconds WindowsUserspaceProbeCycleTimeout{5000};
[[nodiscard]] constexpr bool windowsUserspaceProbeReadinessExpired(
    const std::chrono::steady_clock::time_point armedAt,
    const std::chrono::steady_clock::time_point now,
    const bool healthySinceArmed) noexcept {
    return !healthySinceArmed && now >= armedAt && now - armedAt >= WindowsUserspaceProbeCycleTimeout;
}
[[nodiscard]] constexpr std::chrono::milliseconds windowsUserspaceProbePhaseTimeout(
    const std::chrono::milliseconds remaining) noexcept {
    return (std::clamp)(remaining, std::chrono::milliseconds(1),
        WindowsUserspaceProbePhaseTimeout);
}

struct WindowsUserspaceReserveProbeRequest {
    VpnStandbyProbeContext context;
    std::uint64_t slotEpoch{0U};
    std::shared_ptr<const IWindowsUserspaceProcessWitness> process;
    std::shared_ptr<const WindowsUserspaceProxyAccess> proxy;
    // Agent-owned fixed identity for attribution when both runtime slots
    // probe concurrently. Absent metadata cannot acquire readiness.
    std::optional<ProtocolEngineKind> engine;
    std::optional<WindowsUserspaceSlot> slot;
    bool standby{false};
};

struct WindowsUserspaceReserveProbeSnapshot {
    bool ready{false};
    bool egressHealthy{false};
    // A name-based CONNECT through this engine, not configured TUN DNS proof.
    bool domainPathHealthy{false};
    bool hardFailure{false};
    std::chrono::steady_clock::time_point observedAt{};
    WindowsUserspaceProcessIdentity processIdentity{};
    std::uint64_t slotEpoch{0U};
    std::uint8_t lastStage{0U};
    std::uint64_t sequence{0U};
    std::size_t consecutiveFailures{0U};
    std::string actualExitRegion;
    bool unanswered{false};
    bool confirmedUnanswered{false};
    std::chrono::steady_clock::time_point lastProofAt{};
    std::uint32_t lastProofError{0U};
    bool sustainedFailure{false};
    // The computer woke this check late; its failure says little about the path.
    bool starved{false};
    [[nodiscard]] bool healthy() const noexcept {
        return ready && egressHealthy && domainPathHealthy && !hardFailure;
    }
};

struct WindowsUserspaceProxyHttpsObservation {
    bool completed{false};
    bool strictTls{false};
    bool exactProxyPeer{false};
    bool exitRegionMatches{false};
    bool exitRegionKnown{false};
    bool hardFailure{false};
    std::uint32_t httpStatus{0U};
    std::uint8_t lastStage{0U};
    std::string actualExitRegion;
    bool exitRegionValid{true};
    bool unanswered{false};
    std::uint32_t systemError{0U};
};

// Operation 120 stages are append-only diagnostic ordinals, never network
// targets or credential content. Count packs completed/TLS/exact-peer/region/
// hard-failure/region-known into bits 0..5 respectively.
enum class WindowsUserspaceProxyProbeStage : std::uint8_t {
    InvalidRequest = 1U, Deadline, Ownership, Session, Timeouts, TlsOptions,
    PoolOption, Connect, OpenRequest, RequestOptions, Credentials, Send, Receive,
    Status, ProxyPeer, ExitHeader, Completed, Exception,
};
[[nodiscard]] constexpr std::uint64_t windowsUserspaceProxyObservationFlags(
    const WindowsUserspaceProxyHttpsObservation& value) noexcept {
    return (value.completed ? 1U : 0U) | (value.strictTls ? 2U : 0U) |
        (value.exactProxyPeer ? 4U : 0U) | (value.exitRegionMatches ? 8U : 0U) |
        (value.hardFailure ? 16U : 0U) | (value.exitRegionKnown ? 32U : 0U);
}

// The concrete implementation can only use an explicit IPv4-loopback HTTP
// proxy, explicit proxy Basic credentials and the given validated HTTPS origin.
// It has no direct/PAC/system-proxy or local-origin-DNS fallback surface.
class IWindowsUserspaceReserveProbeNativeApi {
public:
    // Fake native I/O can advance this same monotonic clock at completion,
    // exercising point/cycle deadlines without real sleeps or network calls.
    [[nodiscard]] virtual std::chrono::steady_clock::time_point monotonicNow() const noexcept
    { return std::chrono::steady_clock::now(); }
    [[nodiscard]] virtual WindowsUserspaceProxyHttpsObservation requestHttps204(
        const WindowsUserspaceReserveProbeRequest& request,
        const WindowsTunnelProbeEndpoint& endpoint,
        std::chrono::steady_clock::time_point deadline,
        std::stop_token stop) noexcept = 0;
    [[nodiscard]] virtual WindowsOperatorEgressObservation probeOperatorEgress(
        const WindowsUserspaceReserveProbeRequest&, std::chrono::steady_clock::time_point,
        std::stop_token) noexcept { return {}; }
    virtual ~IWindowsUserspaceReserveProbeNativeApi() = default;
};

class WindowsSystemUserspaceReserveProbeNativeApi final
    : public IWindowsUserspaceReserveProbeNativeApi {
public:
    [[nodiscard]] WindowsOperatorEgressObservation probeOperatorEgress(
        const WindowsUserspaceReserveProbeRequest&, std::chrono::steady_clock::time_point,
        std::stop_token) noexcept override;
    [[nodiscard]] WindowsUserspaceProxyHttpsObservation requestHttps204(
        const WindowsUserspaceReserveProbeRequest& request,
        const WindowsTunnelProbeEndpoint& endpoint,
        std::chrono::steady_clock::time_point deadline,
        std::stop_token stop) noexcept override;
};

[[nodiscard]] bool isValidWindowsUserspaceReserveProbeRequest(
    const WindowsUserspaceReserveProbeRequest& request) noexcept;
[[nodiscard]] bool isFreshWindowsUserspaceReserveProbeSnapshot(
    const WindowsUserspaceReserveProbeSnapshot& snapshot,
    const WindowsUserspaceReserveProbeRequest& request,
    std::chrono::steady_clock::time_point now,
    std::chrono::seconds staleAfter) noexcept;

// Synchronous orchestration seam for fake-boundary unit checks. The production
// object calls this only on its worker thread, never from adapter health().
[[nodiscard]] WindowsUserspaceReserveProbeSnapshot
observeWindowsUserspaceReserveProbeCycle(
    const WindowsUserspaceReserveProbeRequest& request,
    const WindowsTunnelHealthProbeConfiguration& configuration,
    IWindowsUserspaceReserveProbeNativeApi& nativeApi,
    std::stop_token stop = {}) noexcept;

// Production retains the API and request in cancelled background I/O owners;
// the first valid origin can return without joining a slow losing origin.
[[nodiscard]] WindowsUserspaceReserveProbeSnapshot
observeWindowsUserspaceReserveProbeCycle(
    const WindowsUserspaceReserveProbeRequest& request,
    const WindowsTunnelHealthProbeConfiguration& configuration,
    std::shared_ptr<IWindowsUserspaceReserveProbeNativeApi> nativeApi,
    std::stop_token stop = {}) noexcept;

class IWindowsUserspaceReserveProbe {
public:
    virtual void refresh() noexcept {}
    virtual void setActive() noexcept {}
    [[nodiscard]] virtual bool arm(const WindowsUserspaceReserveProbeRequest&) = 0;
    [[nodiscard]] virtual WindowsUserspaceReserveProbeSnapshot sample(
        const WindowsUserspaceReserveProbeRequest&) noexcept = 0;
    virtual void stop() noexcept = 0;
    virtual ~IWindowsUserspaceReserveProbe() = default;
};

class WindowsUserspaceReserveProbe final : public IWindowsUserspaceReserveProbe {
public:
    explicit WindowsUserspaceReserveProbe(
        WindowsTunnelHealthProbeConfiguration configuration,
        std::shared_ptr<IWindowsUserspaceReserveProbeNativeApi> nativeApi = {});
    ~WindowsUserspaceReserveProbe() override;
    void refresh() noexcept override;
    void setActive() noexcept override;
    WindowsUserspaceReserveProbe(const WindowsUserspaceReserveProbe&) = delete;
    WindowsUserspaceReserveProbe& operator=(const WindowsUserspaceReserveProbe&) = delete;
    [[nodiscard]] bool arm(const WindowsUserspaceReserveProbeRequest&) override;
    [[nodiscard]] WindowsUserspaceReserveProbeSnapshot sample(
        const WindowsUserspaceReserveProbeRequest&) noexcept override;
    void stop() noexcept override;

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace devour::agent

#endif
