#pragma once

#include "agent/LocalAgentWire.h"

#include <array>

namespace devour::agent {

enum class LinuxBaselineRoute { Unconfigured, Underlay, Unverified };
using LinuxBaselineFamilies = std::array<LinuxBaselineRoute, 2>;

[[nodiscard]] constexpr LinuxBaselineRoute linuxBaselineRouteAfterTeardown(
    LinuxBaselineRoute before, LinuxBaselineRoute after) noexcept
{
    if (before == LinuxBaselineRoute::Unconfigured) return before;
    return after == LinuxBaselineRoute::Unconfigured ? LinuxBaselineRoute::Unverified : after;
}

struct LinuxBaselineFamilyEvidence {
    LinuxBaselineRoute route{LinuxBaselineRoute::Unverified};
    bool systemDnsResponded{};
    bool familyDnsResponded{};
    bool httpsConfigured{};
    bool httpsResponded{};
};

enum class LinuxBaselineFamilyVerdict {
    Unconfigured,
    Effective,
    ProbeTargetUnreachable,
    UnderlayUnverified,
    SystemDnsUnverified,
    FamilyReachabilityUnverified,
};

[[nodiscard]] constexpr LinuxBaselineFamilyVerdict linuxBaselineFamilyVerdict(
    const LinuxBaselineFamilyEvidence& evidence) noexcept
{
    using Verdict = LinuxBaselineFamilyVerdict;
    if (evidence.route == LinuxBaselineRoute::Unconfigured) return Verdict::Unconfigured;
    if (evidence.route != LinuxBaselineRoute::Underlay) return Verdict::UnderlayUnverified;
    if (!evidence.systemDnsResponded) return Verdict::SystemDnsUnverified;
    if (evidence.httpsConfigured)
        return evidence.httpsResponded ? Verdict::Effective : Verdict::ProbeTargetUnreachable;
    return evidence.familyDnsResponded ? Verdict::Effective : Verdict::FamilyReachabilityUnverified;
}

template <typename Prove>
void verifyLinuxOrdinaryStopResponse(const LocalAgentCommand command, const LocalAgentWireResponse& response, Prove prove)
{
    if (command != LocalAgentCommand::ReleaseProtection || response.error != LocalAgentError::None ||
        !response.session) return;
    const auto& session = *response.session;
    if (!session.succeeded() || session.state != LocalAgentConnectionState::Disconnected ||
        session.selection || !session.adapterErrorCode.empty()) return;
    prove();
}

} // namespace devour::agent
