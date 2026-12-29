#pragma once

#include "agent/LocalAgentWire.h"

#include <atomic>
#include <chrono>
#include <cstddef>
#include <mutex>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

// A tunnel engine may legitimately spend up to 60 seconds establishing an
// authenticated session. Keep the client call alive long enough for that
// bounded startup plus policy-routing, DNS, and two-phase commit overhead.
inline constexpr std::chrono::milliseconds LinuxAgentRequestTimeout{90000};

using LinuxAgentClock = std::chrono::steady_clock;
inline constexpr std::chrono::seconds LinuxOwnerReleaseBudget{65};
inline constexpr std::chrono::milliseconds LinuxOwnerReleaseExchange{2000};
inline constexpr std::chrono::milliseconds LinuxOwnerReleaseRequestLifetime{12000};
inline constexpr std::chrono::milliseconds LinuxOwnerLossPoll{250};
inline constexpr std::chrono::seconds LinuxOwnerProcessExitGrace{2};
inline constexpr std::chrono::seconds LinuxOwnerHandlerGrace{6};
static_assert(LinuxOwnerReleaseRequestLifetime > LinuxOwnerHandlerGrace);
// The release frame contains only fixed-size request context and a command.
inline constexpr std::size_t LinuxOwnerReleaseMaximumFrameBytes = 1024U;
inline constexpr char LinuxAgentBusyError[] = "app.devour.client.Agent1.Error.Busy";
inline constexpr std::string_view LinuxConnectAdmissionMethod{"ConnectAdmission"};
inline constexpr std::string_view LinuxRetryStartupRecoveryMethod{"RetryStartupRecovery"};
inline constexpr char LinuxNetworkRestoreService[] = "app.devour.client.NetworkRestore1";
inline constexpr char LinuxNetworkRestorePath[] = "/app/devour/client/NetworkRestore1";
inline constexpr char LinuxNetworkRestoreMethod[] = "RestoreNetwork";
inline constexpr char LinuxNetworkRestoreActionId[] = "app.devour.client.agent.restore-network";
inline constexpr char LinuxNetworkRestoreInteractiveActionId[] = "app.devour.client.agent.restore-network-interactive";
inline constexpr std::chrono::seconds LinuxExplicitStopNativeBudget{14};
inline constexpr std::chrono::milliseconds LinuxAuthorizedExchange{6500};
inline constexpr std::chrono::seconds LinuxNetworkRestoreActivationWait{7};
inline constexpr std::chrono::seconds LinuxNetworkRestoreAuthenticationWait{90};
// Includes authority/session preflight, a terminal/desktop challenge and the
// original native teardown budget. Held-owner IPC keeps its own deadline.
inline constexpr std::chrono::seconds LinuxNetworkRestoreCallWait{170};

enum class LinuxNetworkRestoreStatus { Restored, Incomplete, Denied, Unavailable };
struct LinuxNetworkRestoreResult {
    LinuxNetworkRestoreStatus status{LinuxNetworkRestoreStatus::Unavailable};
    std::vector<std::string> remaining;
};
inline constexpr std::string_view LinuxStartupRecoveryFailedCode{"linux_startup_recovery_failed"};
inline constexpr std::string_view LinuxStartupRecoveryPendingCode{"linux_startup_recovery_pending"};
inline constexpr std::chrono::seconds LinuxStartupRecoveryBudget{20};
inline constexpr std::chrono::seconds LinuxStartupRecoveryFailureNotice{2};
inline constexpr std::chrono::seconds LinuxStartupRecoveryRetryWait{65};
enum class LinuxStartupRecoveryPhase { Pending, Ready, Failed };

// Owner release supplies a refreshed snapshot through its separate ACK lane.
// Ordinary refusals and public discovery never prepare backend work.
[[nodiscard]] inline bool linuxAgentReplyIsStateless(const LocalAgentWireResponse& response) noexcept
{
    return response.error != LocalAgentError::None || response.capabilities.has_value() ||
        response.diagnosticsLogging.has_value() ||
        (response.session && !response.session->succeeded()) ||
        (response.health && !response.health->succeeded()) ||
        (response.counterHealth && !response.counterHealth->succeeded());
}

inline constexpr std::size_t LinuxAdmissionNonceBytes = 32U; // hex-encoded 128-bit server nonce
inline constexpr std::string_view LinuxDisconnectKeyPrefix{"disconnect-session:"};
inline constexpr std::string_view LinuxExplicitRecoveryDisconnectKeyPrefix{"disconnect-recovery:"};
inline constexpr std::string_view LinuxHeldDisconnectKeyPrefix{"disconnect-held-session:"};
inline constexpr std::string_view LinuxOwnerDisconnectKeyPrefix{"owner-release:"};
inline constexpr int LinuxAgentRecoveryExitCode = 75;
static_assert(LinuxOwnerReleaseBudget + LinuxOwnerProcessExitGrace + LinuxOwnerLossPoll <
    std::chrono::seconds(70));

// The held CLI has a single, terminal shutdown. Ordinary calls may abandon
// their wait as soon as it starts; only the scoped release lane can send IPC.
inline std::mutex linuxAgentDispatchMutex;
// All workers of a Connect CLI must preserve another sender's active session,
// including cleanup reached via automatic recovery or a failed Connect.
inline std::atomic_bool linuxHeldConnectProcess{false};
inline std::atomic_bool linuxHeldOwnerStopping{false};
inline thread_local LinuxAgentClock::time_point linuxOwnerReleaseDeadline =
    LinuxAgentClock::time_point::max();

inline void beginLinuxHeldOwnerShutdown()
{
    const std::lock_guard lock(linuxAgentDispatchMutex);
    linuxHeldOwnerStopping.store(true, std::memory_order_release);
}

[[nodiscard]] inline bool linuxAgentCallCancelled() noexcept
{
    if (linuxOwnerReleaseDeadline != LinuxAgentClock::time_point::max())
        return LinuxAgentClock::now() >= linuxOwnerReleaseDeadline;
    return linuxHeldOwnerStopping.load(std::memory_order_acquire);
}

// The service accepts a slightly wider bounded horizon so transport and clock
// scheduling overhead cannot reject a production-sized client deadline.
inline constexpr std::chrono::milliseconds
    LinuxAgentMaximumDeadlineHorizon{120000};

static_assert(
    LinuxAgentRequestTimeout < LinuxAgentMaximumDeadlineHorizon,
    "the privileged-agent deadline horizon must exceed the client timeout");

} // namespace devour::agent
