#pragma once
#ifdef _WIN32
#include "agent/windows/WindowsInversePolicyService.h"
#include "agent/windows/WindowsInverseDns.h"
#include <atomic>
#include <cstdint>
#include <functional>

namespace devour::agent {
// Shared production composition for service-only restoration. It accepts only
// the already authenticated journal principal and the epoch captured before
// the attempt, never an invented request actor or a fresh post-Stop token.
[[nodiscard]] inline bool restoreWindowsConnectionPolicyForService(
    const AuthenticatedDiagnosticActor::OwnerKey& principal, const std::uint64_t authorizationEpoch,
    const std::uint64_t capturedDnsEpoch, WindowsInversePolicyService& policy,
    WindowsInverseDnsService& dns, std::atomic<bool>& suppressed,
    const std::function<bool()>& connectionStopped) noexcept
{
    const auto refuse = [&] {
        suppressed.store(true, std::memory_order_release);
        dns.interruptAnswers();
        (void)policy.suspendDns();
        return false;
    };
    try {
        if (!connectionStopped || connectionStopped() ||
            !policy.restoreConnectionPolicy(principal, authorizationEpoch) || connectionStopped()) return refuse();
        suppressed.store(false, std::memory_order_release);
        if (!dns.authorizeAnswers(capturedDnsEpoch) || connectionStopped() ||
            dns.authorizationEpoch() != ((capturedDnsEpoch + 2U) & ~std::uint64_t{1U})) return refuse();
        return true;
    } catch (...) { return refuse(); }
}
}
#endif
