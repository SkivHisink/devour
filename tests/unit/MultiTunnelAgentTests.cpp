#include "agent/common/FakeMultiTunnelAgent.h"
#include "agent/common/FakeVpnAgent.h"
#include "failover/FailoverTypes.h"
#include "failover/IMultiTunnelAgent.h"
#include "failover/SingleTunnelAgentAdapter.h"

#include <algorithm>
#include <cstddef>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using devour::agent::FakeMultiTunnelAgent;
using devour::agent::FakeVpnAgent;
using devour::failover::Candidate;
using devour::failover::HealthSnapshot;
using devour::failover::InvalidTunnelHandle;
using devour::failover::PathState;
using devour::failover::SingleTunnelAgentAdapter;
using devour::failover::TunnelPrepareResult;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] Candidate candidate(std::string id, std::string entryCode)
{
    return Candidate{
        .id = std::move(id),
        .entryCode = std::move(entryCode),
        .protocol = "wg_adaptive",
        .priority = 0,
    };
}

[[nodiscard]] std::size_t indexOf(
    const std::vector<std::string>& events,
    const std::string& event)
{
    const auto match = std::find(events.begin(), events.end(), event);
    if (match == events.end()) {
        throw std::runtime_error("missing event " + event);
    }

    return static_cast<std::size_t>(
        std::distance(events.begin(), match));
}

// The invariant that separates make-before-break from the current
// break-before-make behaviour: preparing a path must not move traffic.
void prepareDoesNotMoveTraffic()
{
    FakeMultiTunnelAgent agent;
    const TunnelPrepareResult first = agent.prepare(candidate("a", "enx"));
    expect(first.prepared(), "first prepare succeeded");
    expect(
        agent.pathState(first.handle) == PathState::Ready,
        "prepared tunnel is Ready, not Active");
    expect(
        !agent.activeTunnel().has_value(),
        "no tunnel carries traffic before activate");

    expect(agent.activate(first.handle), "activate succeeded");
    expect(
        agent.activeTunnel().has_value() &&
            *agent.activeTunnel() == first.handle,
        "activated tunnel carries traffic");
}

void previousTunnelSurvivesUntilExplicitlyDestroyed()
{
    FakeMultiTunnelAgent agent;

    const TunnelPrepareResult primary =
        agent.prepare(candidate("enx-1", "enx"));
    expect(agent.activate(primary.handle), "primary activated");

    // Second path is brought up while the first is still carrying traffic.
    const TunnelPrepareResult standby =
        agent.prepare(candidate("enx-2", "enx2"));
    expect(standby.prepared(), "standby prepared alongside active tunnel");
    expect(
        agent.liveTunnelCount() == 2U,
        "both tunnels exist simultaneously");
    expect(
        agent.pathState(primary.handle) == PathState::Active,
        "primary still active while standby warms up");

    expect(agent.activate(standby.handle), "standby activated");
    expect(
        agent.pathState(primary.handle) == PathState::Ready,
        "previous path is not torn down by activating the new one");

    agent.drain(primary.handle);
    expect(
        agent.pathState(primary.handle) == PathState::Draining,
        "drained path keeps serving existing flows");
    expect(
        agent.liveTunnelCount() == 2U,
        "draining does not release the instance");

    agent.destroy(primary.handle);
    expect(agent.liveTunnelCount() == 1U, "destroy releases the instance");

    const std::vector<std::string>& events = agent.events();
    expect(
        indexOf(events, "prepare:enx-2") < indexOf(events, "destroy:enx-1"),
        "new path is prepared before the old one is destroyed");
    expect(
        indexOf(events, "activate:enx-2") < indexOf(events, "drain:enx-1"),
        "traffic moves before the old path stops taking new flows");
    expect(
        indexOf(events, "drain:enx-1") < indexOf(events, "destroy:enx-1"),
        "old path drains before it is destroyed");
}

void onlyOneTunnelReceivesNewFlows()
{
    FakeMultiTunnelAgent agent;

    const TunnelPrepareResult first = agent.prepare(candidate("a", "enx"));
    const TunnelPrepareResult second = agent.prepare(candidate("b", "enx2"));
    expect(agent.activate(first.handle), "first activated");
    expect(agent.activate(second.handle), "second activated");

    std::size_t activeCount = 0;
    for (const auto& descriptor : agent.tunnels()) {
        if (descriptor.state == PathState::Active) {
            ++activeCount;
        }
    }

    expect(activeCount == 1U, "exactly one path is the flow destination");
}

void concurrencyLimitIsEnforced()
{
    FakeMultiTunnelAgent agent;
    agent.setMaximumConcurrentTunnels(2U);

    expect(agent.prepare(candidate("a", "enx")).prepared(), "first prepared");
    expect(agent.prepare(candidate("b", "enx2")).prepared(), "second prepared");

    const TunnelPrepareResult third = agent.prepare(candidate("c", "emx"));
    expect(!third.prepared(), "third prepare refused at the limit");
    expect(
        third.errorCode == "tunnel_limit_reached",
        "limit refusal is reported with a fixed code");
    expect(third.handle == InvalidTunnelHandle, "no handle on refusal");
}

void unknownHandleFailsClosed()
{
    FakeMultiTunnelAgent agent;
    const HealthSnapshot snapshot = agent.health(4242U);

    expect(!snapshot.isOnline(), "unknown handle is never online");
    expect(snapshot.hardFailure, "unknown handle reports hard failure");
    expect(
        agent.pathState(4242U) == PathState::Stopped,
        "unknown handle has no live path state");
    expect(!agent.activate(4242U), "unknown handle cannot be activated");
}

void failedPrepareIsReportedWithoutHandle()
{
    FakeMultiTunnelAgent agent;
    agent.scriptPrepareFailures("a", {"handshake_timeout"});

    const TunnelPrepareResult result = agent.prepare(candidate("a", "enx"));
    expect(!result.prepared(), "scripted failure is surfaced");
    expect(
        result.errorCode == "handshake_timeout",
        "error code is preserved");
    expect(
        agent.liveTunnelCount() == 0U,
        "failed prepare leaves no instance behind");
}

// The adapter must not pretend a single-tunnel backend can do warm standby.
void singleTunnelAdapterDeclaresItsLimits()
{
    FakeVpnAgent inner;
    SingleTunnelAgentAdapter adapter(inner);

    const auto capabilities = adapter.capabilities();
    expect(
        !capabilities.supportsWarmStandby,
        "single-tunnel backend cannot warm a standby path");
    expect(!capabilities.supportsDrain, "single-tunnel backend cannot drain");
    expect(!capabilities.supportsMakeBeforeBreak,
           "single-tunnel backend cannot prepare and activate concurrently");
    expect(
        capabilities.maximumConcurrentTunnels == 1U,
        "single-tunnel backend allows one tunnel");
}

void genericMakeBeforeBreakRequiresExplicitCapability()
{
    const devour::failover::TunnelAgentCapabilities legacy{true, true, false, 4U};
    expect(legacy.supportsWarmStandby && legacy.supportsDrain &&
               !legacy.supportsStableInnerIdentity &&
               legacy.maximumConcurrentTunnels == 4U,
           "new capability shifted the legacy aggregate fields");
    expect(!legacy.supportsMakeBeforeBreak,
           "warm standby implicitly enabled generic replacement");
    FakeMultiTunnelAgent agent;
    expect(agent.capabilities().supportsMakeBeforeBreak,
           "generic fake agent did not declare its supported activation path");
}

void singleTunnelAdapterRefusesSecondPrepare()
{
    FakeVpnAgent inner;
    SingleTunnelAgentAdapter adapter(inner);

    const TunnelPrepareResult first =
        adapter.prepare(candidate("a", "enx"));
    expect(first.prepared(), "first prepare succeeded");
    expect(
        adapter.pathState(first.handle) == PathState::Active,
        "single-tunnel prepare reports Active, since traffic already moved");

    const TunnelPrepareResult second =
        adapter.prepare(candidate("b", "enx2"));
    expect(
        !second.prepared(),
        "second prepare is refused instead of silently replacing the first");
    expect(
        second.errorCode == "concurrent_tunnels_unsupported",
        "refusal names the reason");
    expect(
        inner.connectedCandidateId().has_value() &&
            *inner.connectedCandidateId() == "a",
        "refused prepare did not disturb the existing tunnel");
}

void singleTunnelAdapterDestroyDisconnects()
{
    FakeVpnAgent inner;
    SingleTunnelAgentAdapter adapter(inner);

    const TunnelPrepareResult prepared =
        adapter.prepare(candidate("a", "enx"));
    adapter.destroy(prepared.handle);

    expect(
        !inner.connectedCandidateId().has_value(),
        "destroy disconnects the underlying agent");
    expect(
        adapter.tunnels().empty(),
        "destroy leaves no instance behind");
    expect(
        !adapter.activeTunnel().has_value(),
        "no active tunnel after destroy");
}

void singleTunnelAdapterPropagatesKillSwitch()
{
    FakeVpnAgent inner;
    SingleTunnelAgentAdapter adapter(inner);

    adapter.enableKillSwitch();
    expect(inner.isKillSwitchEnabled(), "kill switch reaches the backend");
    expect(adapter.isKillSwitchEnabled(), "adapter reports the backend state");

    adapter.disableKillSwitch();
    expect(!inner.isKillSwitchEnabled(), "kill switch is released");
}

void singleTunnelAdapterReportsFailedConnect()
{
    FakeVpnAgent inner;
    inner.scriptConnectResults(
        "a", {devour::failover::AgentConnectResult::failure("engine_error")});
    SingleTunnelAgentAdapter adapter(inner);

    const TunnelPrepareResult result =
        adapter.prepare(candidate("a", "enx"));
    expect(!result.prepared(), "failed connect is surfaced as failed prepare");
    expect(result.errorCode == "engine_error", "backend error code preserved");
    expect(adapter.tunnels().empty(), "no instance after a failed connect");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, void (*)()>> tests = {
        {"prepare does not move traffic", prepareDoesNotMoveTraffic},
        {"previous tunnel survives until destroyed",
         previousTunnelSurvivesUntilExplicitlyDestroyed},
        {"only one tunnel receives new flows", onlyOneTunnelReceivesNewFlows},
        {"concurrency limit enforced", concurrencyLimitIsEnforced},
        {"unknown handle fails closed", unknownHandleFailsClosed},
        {"failed prepare reported without handle",
         failedPrepareIsReportedWithoutHandle},
        {"single-tunnel adapter declares limits",
         singleTunnelAdapterDeclaresItsLimits},
        {"generic make-before-break requires explicit capability",
         genericMakeBeforeBreakRequiresExplicitCapability},
        {"single-tunnel adapter refuses second prepare",
         singleTunnelAdapterRefusesSecondPrepare},
        {"single-tunnel adapter destroy disconnects",
         singleTunnelAdapterDestroyDisconnects},
        {"single-tunnel adapter propagates kill switch",
         singleTunnelAdapterPropagatesKillSwitch},
        {"single-tunnel adapter reports failed connect",
         singleTunnelAdapterReportsFailedConnect},
    };

    std::size_t passed = 0;

    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }

    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
