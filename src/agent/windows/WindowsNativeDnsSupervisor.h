#pragma once

#ifdef _WIN32
#include "agent/LocalAgentContract.h"
#include "agent/windows/WindowsInverseDns.h"
#include "agent/windows/WindowsLanDns.h"
#include "agent/windows/WindowsWireGuardNetworkPolicy.h"
#include "diagnostics/DiagnosticPhaseLog.h"

#include <mutex>

namespace devour::agent {

class WindowsWireGuardWfpLeakGuard;

// DNS publication follows the committed native payload. Owns no tunnel or
// protection authority and never replaces a foreign DNS or firewall rule.
class WindowsNativeDnsSupervisor final {
public:
    WindowsNativeDnsSupervisor(std::shared_ptr<WindowsWireGuardNetworkPolicy>,
        std::shared_ptr<WindowsWireGuardWfpLeakGuard>, std::function<bool()> admitted);
    void synchronize(bool waitForBinding = false);
    void request(bool selected) noexcept { requested_.store(selected); }
    void interrupt() noexcept;
    [[nodiscard]] bool disarm();
    [[nodiscard]] bool pause();
    [[nodiscard]] LocalAgentNameRulesDnsState state() const noexcept { return state_.load(); }
    [[nodiscard]] bool cleanupComplete() const noexcept { return cleanupComplete_.load(); }
private:
    using Binding = WindowsWireGuardNetworkPolicy::WindowsProfileDnsTunnelBinding;
    [[nodiscard]] WindowsRoutingDnsWatchdog::Operations operations();
    [[nodiscard]] bool publish(bool loopback);
    [[nodiscard]] bool restoreProfile();
    [[nodiscard]] bool start();
    [[nodiscard]] bool probe();
    [[nodiscard]] bool clearLocked(bool clearAnswers = true);
    void retire(bool clearAnswers, bool waitForWorker = false);
    void setState(LocalAgentNameRulesDnsState) noexcept;
    void recordLanDecision(std::uint64_t luid, const WindowsLanDnsDiscovery& decision,
        WindowsInverseDnsTime started, bool bindingChanged = false) noexcept;

    std::shared_ptr<WindowsWireGuardNetworkPolicy> networkPolicy_;
    std::shared_ptr<WindowsWireGuardWfpLeakGuard> guard_;
    std::function<bool()> admitted_;
    WindowsInverseDnsService listener_;
    std::mutex mutex_;
    std::atomic<LocalAgentNameRulesDnsState> state_{LocalAgentNameRulesDnsState::Unavailable};
    std::atomic<bool> requested_{false};
    std::atomic<bool> cleanupComplete_{true};
    WindowsRoutingDnsWatchdog watchdog_;
    std::optional<Binding> binding_;
    std::optional<WindowsLanDnsBinding> lan_;
    WindowsInverseDnsTime nextDiscovery_{};
    diagnostics::PollLog lanDecisionLog_;
    bool profileReady_{false};
    bool policyTouched_{false};
    bool retirePending_{false};
};

} // namespace devour::agent
#endif
