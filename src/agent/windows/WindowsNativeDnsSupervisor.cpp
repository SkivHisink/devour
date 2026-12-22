#include "agent/windows/WindowsNativeDnsSupervisor.h"

#ifdef _WIN32
#include "agent/windows/WindowsPeriodicObservation.h"
#include "agent/windows/WindowsProfileDnsPolicy.h"
#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"
#include "diagnostics/DiagnosticLog.h"

#define NOMINMAX
#include <winsock2.h>
#include <windows.h>
#include <iphlpapi.h>

#include <algorithm>
#include <array>
#include <utility>

namespace devour::agent {
namespace {
using Clock = std::chrono::steady_clock;
using State = LocalAgentNameRulesDnsState;
using LanReason = WindowsLanDnsReason;

void failure(unsigned step, unsigned reason, unsigned error, unsigned protocol = 0U) noexcept
{
    namespace diag = diagnostics;
    diag::record(diag::Event::RuntimeFailure, {
        {diag::Field::Operation, 122U}, {diag::Field::NativeSubstep, step},
        {diag::Field::ProbeStage, reason}, {diag::Field::SystemError, error},
        {diag::Field::Protocol, protocol}});
}

void profileFailure(unsigned step, WindowsProfileDnsResult result) noexcept
{ if (!result) failure(step, static_cast<unsigned>(result.stage), result.error); }

bool samePath(const auto& first, const auto& second)
{
    return first.interfaceLuid == second.interfaceLuid && first.generation == second.generation && first.dnsServers == second.dnsServers &&
        first.sourceAddresses == second.sourceAddresses && first.lanUnderlayLuid == second.lanUnderlayLuid &&
        first.lanAccess == second.lanAccess && first.blockingEnabled == second.blockingEnabled &&
        first.adapterGuids == second.adapterGuids;
}
}

WindowsNativeDnsSupervisor::WindowsNativeDnsSupervisor(std::shared_ptr<WindowsWireGuardNetworkPolicy> policy,
    std::shared_ptr<WindowsWireGuardWfpLeakGuard> guard, std::function<bool()> admitted)
    : networkPolicy_(std::move(policy)), guard_(std::move(guard)), admitted_(std::move(admitted)),
      listener_([policy = networkPolicy_](auto name, auto addresses, auto now, auto tunnelLuid, bool allowPartial) {
          return policy->publishRoutingAnswers(name, addresses, now, tunnelLuid, allowPartial);
      }, [policy = networkPolicy_](auto name, const bool lan) {
          return policy->routingDnsNameBlocked(name, lan);
      }) { }

WindowsRoutingDnsWatchdog::Operations WindowsNativeDnsSupervisor::operations()
{
    return {[this] { return restoreProfile(); }, [this] { return start(); }, [this] { return probe(); },
        [this] { return publish(true); }, [this] { retire(requested_.load()); }};
}

bool WindowsNativeDnsSupervisor::publish(bool loopback)
{
    if (!binding_ || !admitted_()) return false;
    if (loopback) {
        if (!requested_.load()) return false;
        // This read revalidates the path about to be published.
        const WindowsPeriodicObservationScope fresh(false);
        const auto observed = networkPolicy_->activeProfileDnsTunnel(guard_->blockingEnabled());
        if (!observed || !observed->routingRulesNeedDns || !samePath(*binding_, *observed)) {
            failure(509U, 0U, ERROR_NOT_FOUND);
            return false;
        }
    }
    policyTouched_ = true;
    cleanupComplete_.store(false);
    const auto result = WindowsProfileDnsPolicy::publish(binding_->dnsServers,
        lan_ ? std::span<const WindowsLanDnsBinding>{&*lan_, 1U} : std::span<const WindowsLanDnsBinding>{}, loopback);
    profileFailure(loopback ? 509U : 510U, result);
    return result && admitted_() && (!loopback || requested_.load());
}

bool WindowsNativeDnsSupervisor::restoreProfile()
{
    profileReady_ = publish(false);
    if (profileReady_) return true;
    // Keep the profile on the adapter throughout. Clearing a committed but
    // unacknowledged loopback rule is the fallback if NRPT rejects profile
    // publication (for example a group policy just became applicable).
    if (!guard_->setLanDns(std::nullopt)) {
        failure(513U, 2U, ERROR_GEN_FAILURE);
        return false;
    }
    lan_.reset();
    if (!policyTouched_) return true;
    const auto cleared = WindowsProfileDnsPolicy::clear();
    profileFailure(511U, cleared);
    policyTouched_ = !cleared;
    return static_cast<bool>(cleared);
}

bool WindowsNativeDnsSupervisor::start()
{
    if (!admitted_()) {
        failure(508U, static_cast<unsigned>(WindowsInverseDnsStartStage::ProtectionStopped), ERROR_OPERATION_ABORTED);
        return false;
    }
    if (retirePending_) {
        retire(true);
        if (retirePending_) {
            failure(508U, static_cast<unsigned>(WindowsInverseDnsStartStage::Retiring), ERROR_BUSY);
            return false;
        }
    }
    if (!profileReady_) {
        failure(508U, static_cast<unsigned>(WindowsInverseDnsStartStage::ProfileNotReady), ERROR_NOT_READY);
        return false;
    }
    NET_LUID luid{};
    luid.Value = binding_->interfaceLuid;
    NET_IFINDEX index{};
    const auto status = ConvertInterfaceLuidToIndex(&luid, &index);
    if (status != NO_ERROR || !index) {
        failure(508U, static_cast<unsigned>(WindowsInverseDnsStartStage::Configure),
            status == NO_ERROR ? ERROR_NOT_FOUND : status);
        return false;
    }
    listener_.setNetwork(WindowsInverseDnsNetwork{index, binding_->dnsServers,
        luid.Value, binding_->sourceAddresses});
    listener_.setLanNamespace(lan_ ? std::optional{WindowsInverseDnsLanNamespace{
        {lan_->interfaceIndex, lan_->servers, lan_->interfaceLuid, lan_->sourceAddresses}, lan_->namespaces}} : std::nullopt);
    networkPolicy_->resumeRoutingAnswers();
    const auto started = listener_.startRoutingRules();
    if (!started) failure(508U, static_cast<unsigned>(started.stage), started.error, started.protocol);
    return static_cast<bool>(started);
}

bool WindowsNativeDnsSupervisor::probe()
{
    if (!admitted_()) return false;
    constexpr std::array canaries{std::string_view{"example.com"}, std::string_view{"example.net"}, std::string_view{"example.org"}};
    const auto publicName = [this](const auto name) {
        return !lan_ || !windowsInverseDnsMatches(name, lan_->namespaces);
    };
    auto host = std::ranges::find_if(canaries, [&](const auto name) {
        return publicName(name) && !networkPolicy_->routingDnsNameBlocked(name, true);
    });
    if (host == canaries.end()) host = std::ranges::find_if(canaries, publicName);
    if (host == canaries.end()) {
        failure(512U, 7U, ERROR_NOT_FOUND);
        return false;
    }
    const auto result = listener_.probeRoutingRules(*host);
    if (!result) {
        if (!requested_.load()) return false;
        bool busy = false;
        const auto current = networkPolicy_->activeProfileDnsTunnel(guard_->blockingEnabled(), &busy);
        // A probe that started before handover can lose its source while
        // waiting for UDP. Let the next synchronization rebind the listener.
        if (watchdog_.active() && (busy || !current || !samePath(*binding_, *current))) return admitted_();
        failure(512U, result.stage, result.error, result.protocol);
    }
    return result && admitted_();
}

void WindowsNativeDnsSupervisor::retire(const bool clearAnswers, const bool waitForWorker)
{
    const bool stopped = listener_.stopRoutingRules(waitForWorker);
    const bool cleared = !clearAnswers || networkPolicy_->suspendRoutingAnswers();
    retirePending_ = !stopped || !cleared;
}

void WindowsNativeDnsSupervisor::recordLanDecision(const std::uint64_t luid,
    const WindowsLanDnsDiscovery& decision, const WindowsInverseDnsTime started,
    const bool bindingChanged) noexcept
{
    namespace diag = diagnostics;
    const auto reason = static_cast<unsigned>(decision.reason);
    const auto now = Clock::now();
    if (!lanDecisionLog_.recordDetail({luid, reason, decision.serverCount, decision.suffixCount,
            decision.candidateCount}, now, now - started, 0U, diag::SpanPhase::LanDnsDiscovery,
            bindingChanged && decision.reason == LanReason::Admitted,
            diag::PollLog::PeriodicRecord::SummaryOnly)) return;
    diag::record(diag::Event::LanDnsDecision, {
        {diag::Field::Success, decision.reason == LanReason::Admitted},
        {diag::Field::LanDnsReason, reason},
        {diag::Field::InterfaceLuid, luid}, {diag::Field::DnsServerCount, decision.serverCount},
        {diag::Field::DnsSuffixCount, decision.suffixCount}, {diag::Field::Count, decision.candidateCount}});
}

void WindowsNativeDnsSupervisor::synchronize(const bool waitForBinding)
{
    const std::scoped_lock lock(mutex_);
    if (!admitted_()) { (void)clearLocked(); return; }
    const auto now = Clock::now();
    bool busy = false;
    auto observed = [&] {
        // LAN discovery below grants permits for the adapter found here, so
        // the poll that is due for it reads the adapter anew.
        const WindowsPeriodicObservationScope observation(
            WindowsPeriodicObservationScope::active() && now < nextDiscovery_);
        return networkPolicy_->activeProfileDnsTunnel(guard_->blockingEnabled(),
            waitForBinding ? nullptr : &busy);
    }();
    // A promotion or a DNS answer can hold the route lock. Wait for the
    // next poll instead of testing a listener bound to the previous owner.
    if (busy) return;
    if (!observed) {
        // A failover can leave a gap between authenticated payload owners.
        // Retire DNS steering but keep the owner-session answers for promotion.
        (void)clearLocked(false);
        if (requested_.load()) setState(guard_->blockingEnabled() ? State::ProtectedDnsUnavailable : State::PausedDnsUnavailable);
        return;
    }
    if (observed) {
        const bool useRulesResolver = requested_.load() && observed->routingRulesNeedDns;
        const bool changed = !binding_ || !samePath(*binding_, *observed);
        const bool lanPolicyChanged = changed || binding_->routingRulesActive != observed->routingRulesActive ||
            binding_->lanTunnelRoutes != observed->lanTunnelRoutes || binding_->lanDeniedRoutes != observed->lanDeniedRoutes ||
            (lan_ && lan_->useRulesResolver != useRulesResolver);
        binding_ = std::move(observed);
        if (lanPolicyChanged || now >= nextDiscovery_) {
            nextDiscovery_ = now + std::chrono::seconds(2);
            const auto underlay = binding_->lanUnderlayLuid.value_or(0U);
            auto decision = !binding_->lanAccess ? WindowsLanDnsDiscovery{.reason = LanReason::StrictRequiresLanProfile}
                : !underlay ? WindowsLanDnsDiscovery{.reason = LanReason::UnderlayUnavailable}
                : readWindowsLanDnsBinding(underlay, binding_->dnsServers, binding_->adapterGuids,
                    {binding_->lanTunnelRoutes, binding_->lanDeniedRoutes,
                        binding_->blockingEnabled, binding_->routingRulesActive});
            auto& desiredLan = decision.binding;
            if (desiredLan) desiredLan->useRulesResolver = useRulesResolver;
            const bool bindingChanged = changed || lan_ != desiredLan;
            if (bindingChanged || (lan_ && !guard_->setLanDns(lan_))) {
                // Revoke stale permits. Re-establish a root rule before
                // granting new LAN authority to the DNS Client service.
                if (!guard_->setLanDns(std::nullopt)) {
                    failure(513U, 2U, ERROR_GEN_FAILURE);
                    decision.reason = LanReason::RetirementFailed;
                    recordLanDecision(underlay, decision, now);
                    nextDiscovery_ = {};
                    return;
                }
                lan_.reset();
                auto rebindOps = operations();
                if (changed) {
                    // The new native active already owns the rule projection.
                    // Replace only the listener's old LUID binding.
                    rebindOps.retire = [this] { retire(false, true); };
                }
                if (!watchdog_.restore(rebindOps)) {
                    decision.reason = LanReason::PublicationFailed;
                    recordLanDecision(underlay, decision, now);
                    nextDiscovery_ = {};
                    return;
                }
                if (desiredLan && profileReady_) {
                    if (guard_->setLanDns(desiredLan)) {
                        lan_ = desiredLan;
                        if (!publish(false)) {
                            decision.reason = LanReason::PublicationFailed;
                            (void)restoreProfile();
                        }
                    } else {
                        decision.reason = LanReason::PermitFailed;
                        failure(513U, 1U, ERROR_GEN_FAILURE);
                    }
                } else if (desiredLan) {
                    decision.reason = LanReason::PublicationFailed;
                }
            }
            recordLanDecision(underlay, decision, now, bindingChanged);
        }
    }

    const bool selected = requested_.load() && binding_->routingRulesNeedDns;
    if (selected) {
        if (!profileReady_ && !watchdog_.active() && !watchdog_.needsRestore()) profileReady_ = publish(false);
        watchdog_.poll(now, operations());
        setState(watchdog_.active() ? State::Active : State::PausedDnsUnavailable);
    } else {
        if (watchdog_.active() || watchdog_.needsRestore()) (void)watchdog_.restore(operations());
        else if (!profileReady_) profileReady_ = publish(false);
        if (retirePending_) retire(false);
        setState(State::Unavailable);
    }
    if (!admitted_()) (void)clearLocked();
}

void WindowsNativeDnsSupervisor::interrupt() noexcept
{ listener_.interruptRoutingProbe(); }

bool WindowsNativeDnsSupervisor::clearLocked(const bool clearAnswers)
{
    if (!binding_ && !policyTouched_ && !lan_ && !retirePending_) {
        const bool cleared = !clearAnswers || networkPolicy_->suspendRoutingAnswers();
        cleanupComplete_.store(cleared);
        return cleared;
    }
    binding_.reset();
    lanDecisionLog_ = {};
    setState(State::Unavailable);
    const bool filters = guard_->setLanDns(std::nullopt);
    if (!filters) return false;
    lan_.reset();
    auto clearOps = operations();
    clearOps.retire = [this, clearAnswers] { retire(clearAnswers); };
    const bool retired = watchdog_.restore(clearOps) && !retirePending_;
    cleanupComplete_.store(retired);
    return retired;
}

bool WindowsNativeDnsSupervisor::disarm()
{
    interrupt();
    const std::scoped_lock lock(mutex_);
    return clearLocked();
}

bool WindowsNativeDnsSupervisor::pause()
{
    interrupt();
    const std::scoped_lock lock(mutex_);
    if (watchdog_.active() || watchdog_.needsRestore()) {
        auto pauseOps = operations();
        // Route replacement owns the learned routes during a live apply, so
        // a failed disable can restore the same rules and learned addresses.
        pauseOps.retire = [this] { retire(false, true); };
        if (!watchdog_.restore(pauseOps)) return false;
    }
    if (retirePending_) retire(false, true);
    setState(State::Unavailable);
    return true;
}

void WindowsNativeDnsSupervisor::setState(const State state) noexcept
{
    if (state_.exchange(state) == state) return;
    namespace diag = diagnostics;
    diag::record(diag::Event::ConnectPhase, {
        {diag::Field::Operation, 122U}, {diag::Field::NativeSubstep, 514U},
        {diag::Field::Configured, static_cast<unsigned>(state)}, {diag::Field::Success, state == State::Active}});
}

} // namespace devour::agent
#endif
