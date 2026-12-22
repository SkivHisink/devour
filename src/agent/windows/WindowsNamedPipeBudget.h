#pragma once

#include "agent/LocalAgentWire.h"

#include <algorithm>
#include <chrono>

namespace devour::agent {

// The signed WireGuard grace can legally be 120 seconds. Keep enough time
// for native cleanup and the durable response/ACK, including the slower
// userspace engines, without extending ordinary status/API reads.
inline constexpr std::chrono::milliseconds LocalAgentNativeConnectBudget{150000};
inline constexpr std::chrono::milliseconds LocalAgentNativeCleanupBudget{45000};
inline constexpr std::chrono::milliseconds LocalAgentOwnerReleaseStatusBudget{500};
inline constexpr std::chrono::milliseconds LocalAgentOwnerReleaseBudget{1500};
// The direct CLI/non-adopted GUI control lane must leave room for natural
// child exit, exact adapter retirement and the durable service response.
inline constexpr std::chrono::milliseconds LocalAgentUserspaceRetirementWaitBudget{15000};
inline constexpr std::chrono::milliseconds LocalAgentDirectDisconnectBudget{25000};
inline constexpr std::chrono::milliseconds LocalAgentDisconnectResponseMargin{10000};
static_assert(LocalAgentDirectDisconnectBudget >=
    LocalAgentUserspaceRetirementWaitBudget + LocalAgentDisconnectResponseMargin);
static_assert(LocalAgentNativeCleanupBudget >= LocalAgentDirectDisconnectBudget);
inline constexpr std::chrono::milliseconds LocalAgentConnectDeadlineHorizon{180000};
inline constexpr std::chrono::milliseconds LocalAgentCleanupDeadlineHorizon{60000};

// The handler may need a bounded confirmation after an independent effect.
// Preserve the server's already admitted absolute deadline, including time
// spent authenticating a legacy caller with a longer wire horizon.
inline thread_local std::chrono::steady_clock::time_point localAgentResponseDeadline =
    (std::chrono::steady_clock::time_point::max)();
class LocalAgentResponseDeadlineScope final {
public:
    explicit LocalAgentResponseDeadlineScope(const std::chrono::steady_clock::time_point deadline) noexcept
        : previous_(localAgentResponseDeadline) { localAgentResponseDeadline = deadline; }
    ~LocalAgentResponseDeadlineScope() { localAgentResponseDeadline = previous_; }
    LocalAgentResponseDeadlineScope(const LocalAgentResponseDeadlineScope&) = delete;
    LocalAgentResponseDeadlineScope& operator=(const LocalAgentResponseDeadlineScope&) = delete;
private:
    std::chrono::steady_clock::time_point previous_;
};

[[nodiscard]] inline std::chrono::milliseconds localAgentResponseWait(
    const std::chrono::milliseconds limit,
    const std::chrono::steady_clock::time_point now = std::chrono::steady_clock::now()) noexcept
{
    if (localAgentResponseDeadline == (std::chrono::steady_clock::time_point::max)()) return limit;
    if (localAgentResponseDeadline <= now) return std::chrono::milliseconds::zero();
    return (std::min)(limit, std::chrono::duration_cast<std::chrono::milliseconds>(
        localAgentResponseDeadline - now));
}

static_assert(LocalAgentNativeConnectBudget >=
    std::chrono::seconds{MaximumConnectGraceSeconds + 30U});

[[nodiscard]] constexpr std::chrono::milliseconds localAgentCommandBudget(
    const LocalAgentCommand command, const std::chrono::milliseconds readBudget,
    const std::chrono::milliseconds connectBudget = LocalAgentNativeConnectBudget,
    const std::chrono::milliseconds cleanupBudget = LocalAgentNativeCleanupBudget) noexcept
{
    switch (command) {
    case LocalAgentCommand::CancelConnect: return std::chrono::milliseconds{2000};
    // Quitting the window waits for this one; it is asked again later.
    case LocalAgentCommand::SetDiagnosticsLogging: return (std::min)(readBudget, std::chrono::milliseconds{3000});
    case LocalAgentCommand::ReleaseOwnedProtection: return LocalAgentOwnerReleaseBudget;
    case LocalAgentCommand::ConnectSession:
    case LocalAgentCommand::PrepareStandby: return connectBudget;
    case LocalAgentCommand::DisconnectSession:
    case LocalAgentCommand::DisconnectProtected:
    case LocalAgentCommand::ReleaseProtection:
    case LocalAgentCommand::ConnectOpenVpnLan:
    case LocalAgentCommand::DisconnectOpenVpnLan:
    case LocalAgentCommand::ReleaseOpenVpnLanProtection:
    case LocalAgentCommand::PromoteStandby:
    case LocalAgentCommand::DropStandby:
    case LocalAgentCommand::SetProtectionMode:
    case LocalAgentCommand::PauseProtection:
    case LocalAgentCommand::ResumeProtection:
    case LocalAgentCommand::ReattachProtectionOwner:
    case LocalAgentCommand::UpdatePrepare: return cleanupBudget;
    default: return readBudget;
    }
}

[[nodiscard]] constexpr std::chrono::milliseconds localAgentCommandHorizon(
    const LocalAgentCommand command, const std::chrono::milliseconds readHorizon) noexcept
{
    // 0.4.5 callers already encode the cleanup horizon for this same command.
    // The short new client/response budget must not invalidate their Stop.
    if (command == LocalAgentCommand::ReleaseOwnedProtection) return LocalAgentCleanupDeadlineHorizon;
    return localAgentCommandBudget(command, readHorizon,
        LocalAgentConnectDeadlineHorizon, LocalAgentCleanupDeadlineHorizon);
}

[[nodiscard]] inline std::chrono::steady_clock::time_point boundedLocalAgentDeadline(
    const std::chrono::steady_clock::time_point admitted,
    const std::chrono::milliseconds budget) noexcept
{
    using Clock = std::chrono::steady_clock;
    if (budget <= std::chrono::milliseconds::zero()) return admitted;
    // All production budgets are small, but saturate the clock edge in pure
    // tests and never wrap into an effectively unbounded or expired deadline.
    if (budget >= std::chrono::duration_cast<std::chrono::milliseconds>((Clock::duration::max)()))
        return (Clock::time_point::max)();
    const auto duration = std::chrono::duration_cast<Clock::duration>(budget);
    return admitted > (Clock::time_point::max)() - duration
        ? (Clock::time_point::max)() : admitted + duration;
}

} // namespace devour::agent
