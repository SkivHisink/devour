#include "failover/FailoverController.h"

#include <chrono>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {
using namespace devour::failover;

void expect(bool condition, const char* message)
{
    if (!condition) throw std::runtime_error(message);
}

class Clock final : public IClock {
public:
    MonotonicTimePoint current{};
    MonotonicTimePoint now() const override { return current; }
};

// The service descriptor is independent of every lifecycle operation. Tests
// can change the observed session without constructing another client tunnel.
class Agent final : public IMultiTunnelAgent {
public:
    std::optional<TunnelHandle> active;
    std::vector<TunnelDescriptor> descriptors;
    unsigned prepares{}, activates{}, destroys{}, drains{}, enables{}, disables{};
    bool protectedState{};
    HealthSnapshot observedHealth{HealthSnapshot::online()};

    TunnelAgentCapabilities capabilities() const override { return {}; }
    TunnelPrepareResult prepare(const Candidate& candidate) override
    {
        ++prepares;
        descriptors = {{10U, candidate.id, PathState::Ready}};
        return TunnelPrepareResult::success(10U);
    }
    bool activate(TunnelHandle handle) override
    {
        ++activates;
        active = handle;
        descriptors.front().state = PathState::Active;
        return true;
    }
    void destroy(TunnelHandle) override { ++destroys; }
    void drain(TunnelHandle) override { ++drains; }
    HealthSnapshot health(TunnelHandle) override { return observedHealth; }
    PathState pathState(TunnelHandle) const override
    { return descriptors.empty() ? PathState::Stopped : descriptors.front().state; }
    std::vector<TunnelDescriptor> tunnels() const override { return descriptors; }
    std::optional<TunnelHandle> activeTunnel() const override { return active; }
    void enableKillSwitch() override { ++enables; protectedState = true; }
    void disableKillSwitch() override { ++disables; protectedState = false; }
    bool isKillSwitchEnabled() const override { return protectedState; }
    unsigned operations() const { return prepares + activates + destroys + drains + enables + disables; }
    void serviceOwns(std::string candidate, TunnelHandle handle = 41U,
                     PathState state = PathState::Active)
    {
        active = handle;
        descriptors = {{handle, std::move(candidate), state}};
    }
};

std::vector<Candidate> plan()
{
    return {{"primary", "entry-a", "wg_adaptive", 0, "domain-a"},
            {"backup", "entry-b", "amneziawg", 1, "domain-b"}};
}

void exactActiveHardEligibleCandidateAdoptsWithoutLifecycleCalls()
{
    Clock clock; Agent agent;
    agent.serviceOwns("backup");
    FailoverController controller(plan(), {}, agent, clock);
    expect(controller.setEligibleCandidateIds({"backup"}), "eligibility setup failed");
    expect(controller.refreshServiceOwnedSession("backup"), "exact eligible service path rejected");
    expect(controller.activeCandidate() && controller.activeCandidate()->id == "backup",
           "service candidate was not adopted");
    expect(controller.attemptCandidate() && controller.attemptCandidate()->id == "backup",
           "presentation retained another attempt candidate");
    expect(controller.state() == ConnectionState::Connecting && controller.activeGeneration() == 1U,
           "adoption invented Online or omitted fresh generation");
    expect(controller.requestAttempts() == 0U && agent.operations() == 0U,
           "service adoption started a client attempt or lifecycle operation");
}

void knownCandidateMismatchRejectsWithoutMutation()
{
    Clock clock; Agent agent;
    agent.serviceOwns("primary");
    FailoverController controller(plan(), {}, agent, clock);
    expect(!controller.refreshServiceOwnedSession("backup"), "descriptor mismatch accepted");
    expect(controller.activeCandidate() == nullptr && controller.activeGeneration() == 0U &&
           controller.state() == ConnectionState::Disconnected && agent.operations() == 0U,
           "rejected candidate mismatch mutated controller or native session");
}

void unknownAndHardIneligibleCandidatesReject()
{
    Clock clock; Agent agent;
    agent.serviceOwns("unknown");
    FailoverController controller(plan(), {}, agent, clock);
    expect(!controller.refreshServiceOwnedSession("unknown"), "unknown service candidate accepted");
    expect(controller.setEligibleCandidateIds({"primary"}), "hard constraint setup failed");
    agent.serviceOwns("backup");
    expect(!controller.refreshServiceOwnedSession("backup"), "hard-ineligible candidate accepted");
    expect(controller.activeCandidate() == nullptr && controller.activeGeneration() == 0U &&
           agent.operations() == 0U, "rejected eligibility check changed ownership");
}

void absentInvalidMissingAndNonActiveHandlesReject()
{
    Clock clock; Agent agent;
    FailoverController controller(plan(), {}, agent, clock);
    expect(!controller.refreshServiceOwnedSession("primary"), "absent active handle accepted");
    agent.serviceOwns("primary", InvalidTunnelHandle);
    expect(!controller.refreshServiceOwnedSession("primary"), "invalid active handle accepted");
    agent.active = 42U;
    expect(!controller.refreshServiceOwnedSession("primary"), "unlisted active handle accepted");
    for (const auto state : {PathState::Preparing, PathState::Ready, PathState::Draining,
                             PathState::Failed, PathState::Stopped}) {
        agent.serviceOwns("primary", 42U, state);
        expect(!controller.refreshServiceOwnedSession("primary"), "non-Active descriptor accepted");
    }
    expect(controller.activeGeneration() == 0U && agent.operations() == 0U,
           "invalid service descriptor mutated ownership");
}

void duplicateSessionPreservesRequestAndObservedHealth()
{
    Clock clock; Agent agent;
    FailoverController controller(plan(), {}, agent, clock);
    controller.connect();
    expect(controller.requestAttempts() == 1U, "fixture did not begin a real client attempt");
    agent.serviceOwns("backup", 52U);
    const auto beforeAdoption = agent.operations();
    expect(controller.refreshServiceOwnedSession("backup"), "changed service path rejected");
    expect(controller.requestAttempts() == 1U && agent.operations() == beforeAdoption,
           "refresh reset request attempts or started lifecycle operations");
    const auto connectingGeneration = controller.activeGeneration();
    expect(controller.refreshServiceOwnedSession("backup") && controller.requestAttempts() == 1U &&
           controller.activeGeneration() == connectingGeneration &&
           controller.state() == ConnectionState::Connecting && agent.operations() == beforeAdoption,
           "duplicate connecting session reset the current attempt or generation");
    controller.onHealthSample(HealthSnapshot::online());
    expect(controller.state() == ConnectionState::Online, "fixture did not observe Online");
    const auto generation = controller.activeGeneration();
    const auto attempts = controller.requestAttempts();
    const auto operations = agent.operations();
    clock.current += std::chrono::seconds(20);
    expect(controller.refreshServiceOwnedSession("backup"), "duplicate live session rejected");
    expect(controller.activeGeneration() == generation && controller.requestAttempts() == attempts &&
           controller.state() == ConnectionState::Online && controller.lastHealthSample().isOnline() &&
           controller.attemptCandidate() && controller.attemptCandidate()->id == "backup" &&
           agent.operations() == operations,
           "duplicate session reset generation, attempt, health, state or lifecycle");
}

void recoveringServiceKeepsBlockedOwnerAndGenerationBeyondClientGrace()
{
    Clock clock; Agent agent;
    agent.serviceOwns("primary");
    agent.protectedState = true;
    FailoverController controller(plan(), {}, agent, clock);
    expect(controller.refreshServiceOwnedSession("primary"), "initial owner adoption failed");
    auto measured = HealthSnapshot::online();
    measured.rxBytes = 100U; measured.txBytes = 50U;
    controller.onHealthSample(measured);
    expect(controller.state() == ConnectionState::Online, "initial path was not online");
    const auto generation = controller.activeGeneration();
    const auto attempts = controller.requestAttempts();
    const auto operations = agent.operations();
    expect(controller.refreshServiceOwnedSession("primary", true) &&
        controller.state() == ConnectionState::Connecting,
        "service recovery retained stale Online presentation");
    agent.observedHealth = {.telemetryAvailable = false, .peerStatisticsAvailable = false};
    for (unsigned sample = 0U; sample < 20U; ++sample) {
        clock.current += std::chrono::hours(1);
        expect(controller.refreshServiceOwnedSession("primary", true), "recovering owner was lost");
        controller.pollHealth();
        expect(controller.state() == ConnectionState::Connecting &&
            controller.activeGeneration() == generation && controller.requestAttempts() == attempts &&
            controller.activeCandidate() && controller.activeCandidate()->id == "primary" &&
            agent.isKillSwitchEnabled() && agent.operations() == operations,
            "client timeout competed with independently recovering blocked service TUN");
    }
    measured.rxBytes = 900U; measured.txBytes = 400U;
    agent.observedHealth = measured;
    expect(controller.refreshServiceOwnedSession("primary"), "recovered owner was lost");
    controller.pollHealth();
    expect(controller.state() == ConnectionState::Online && controller.activeGeneration() == generation &&
        controller.lastHealthSample().rxBytes == 900U && controller.lastHealthSample().txBytes == 400U &&
        agent.operations() == operations, "service recovery reset counters/generation or reactivated transport");
}
}

int main()
{
    try {
        exactActiveHardEligibleCandidateAdoptsWithoutLifecycleCalls();
        knownCandidateMismatchRejectsWithoutMutation();
        unknownAndHardIneligibleCandidatesReject();
        absentInvalidMissingAndNonActiveHandlesReject();
        duplicateSessionPreservesRequestAndObservedHealth();
        recoveringServiceKeepsBlockedOwnerAndGenerationBeyondClientGrace();
        std::cout << "6/6 service-owned session refresh tests PASS; current FailoverController.cpp compiled directly\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "FAIL: " << error.what() << '\n';
        return 1;
    }
}
