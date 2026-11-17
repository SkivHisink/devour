#pragma once

#ifdef _WIN32

#include <chrono>
#include <functional>
#include <memory>

namespace devour::agent {

enum class WindowsWireGuardConnectWatchdogDecision {
    Continue,
    Stop,
};

using WindowsWireGuardConnectWatchdogCallback =
    std::function<WindowsWireGuardConnectWatchdogDecision(bool)>;

// Cellular paths get at least 12 seconds. A longer signed connect grace is
// preserved in full; DNS/egress diagnostics never shorten this native-link
// budget. The signed profile validity deadline still applies independently.
inline constexpr std::chrono::seconds ConnectLinkDeadline{12};
inline constexpr std::chrono::seconds WireGuardHandshakeDeadline{6};
inline constexpr std::chrono::milliseconds WireGuardConnectWatchdogPollInterval{250};
// Native route/DNS/engine readback is expensive. After Online, keep it below
// the existing three-second protection-evidence freshness bound.
inline constexpr std::chrono::seconds WireGuardOnlineNativePollInterval{2};

// A signed grace remains the outer budget. WG/AWG with no authenticated
// peer response have a shorter, independent dead-peer deadline.
[[nodiscard]] constexpr bool wireGuardHandshakeOverdue(
    const std::chrono::steady_clock::duration elapsed,
    const bool wireGuardFamily,
    const bool nativeAuthenticated) noexcept
{
    return wireGuardFamily && !nativeAuthenticated && elapsed >= WireGuardHandshakeDeadline;
}

[[nodiscard]] constexpr bool connectAttemptOverdue(
    const std::chrono::steady_clock::duration elapsed,
    const bool graceExpired,
    const std::chrono::steady_clock::duration signedGrace = ConnectLinkDeadline) noexcept
{
    const auto budget = signedGrace > ConnectLinkDeadline ? signedGrace : ConnectLinkDeadline;
    return graceExpired || elapsed >= budget;
}

class IWindowsWireGuardConnectWatchdog {
public:
    [[nodiscard]] virtual bool arm(
        std::chrono::steady_clock::duration grace,
        WindowsWireGuardConnectWatchdogCallback callback) = 0;

    // Once this returns, an in-flight callback has completed.
    virtual void stop() noexcept = 0;

    virtual ~IWindowsWireGuardConnectWatchdog() = default;
};

class WindowsWireGuardConnectWatchdog final
    : public IWindowsWireGuardConnectWatchdog {
public:
    explicit WindowsWireGuardConnectWatchdog(
        std::chrono::steady_clock::duration pollInterval =
            WireGuardConnectWatchdogPollInterval);

    WindowsWireGuardConnectWatchdog(
        const WindowsWireGuardConnectWatchdog&) = delete;
    WindowsWireGuardConnectWatchdog& operator=(
        const WindowsWireGuardConnectWatchdog&) = delete;

    ~WindowsWireGuardConnectWatchdog() override;

    [[nodiscard]] bool arm(
        std::chrono::steady_clock::duration grace,
        WindowsWireGuardConnectWatchdogCallback callback) override;

    void stop() noexcept override;

private:
    struct State;
    std::unique_ptr<State> state_;
};

} // namespace devour::agent

#endif
