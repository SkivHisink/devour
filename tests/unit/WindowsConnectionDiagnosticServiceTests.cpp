#include "agent/windows/WindowsConnectionDiagnosticService.h"

#include <array>
#include <atomic>
#include <functional>
#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <utility>
#include <vector>

namespace devour::agent {
class DiagnosticActorTestFixture {
public:
    static AuthenticatedDiagnosticActor make(const std::uint8_t owner,
        const std::shared_ptr<const IDiagnosticActorLifetime>& lifetime, const std::uint64_t epoch = 1U)
    {
        AuthenticatedDiagnosticActor::OwnerKey key{}; key[0] = owner;
        return AuthenticatedDiagnosticActor(key, epoch, lifetime);
    }
};
}

namespace {
using namespace devour::agent;
using namespace std::chrono_literals;
const std::string Operation = "10000000-0000-4000-8000-000000000001";
const std::string OtherOperation = "10000000-0000-4000-8000-000000000002";
const std::string JobId = "20000000-0000-4000-8000-000000000001";

void expect(const bool condition, const char* message)
{ if (!condition) throw std::runtime_error(message); }

class Lifetime final : public IDiagnosticActorLifetime {
public:
    bool available{true};
    bool alive() const noexcept override { return available; }
};
class Clock final : public IWindowsDiagnosticSteadyClock {
public:
    std::int64_t ticks{12000000000LL};
    WindowsDiagnosticSteadyTime now() const noexcept override
    { return WindowsDiagnosticSteadyTime(std::chrono::nanoseconds(ticks)); }
    void advance(const std::int64_t amount) { ticks += amount; }
};
class Executor final : public IWindowsConnectionDiagnosticExecutor {
public:
    std::function<void()> work, monitor;
    bool reject{false}; unsigned submissions{0};
    bool submit(std::function<void()> value, std::function<void()> deadline) noexcept override
    {
        ++submissions;
        if (reject || work) return false;
        work = std::move(value); monitor = std::move(deadline); return true;
    }
    void run() { auto value = std::move(work); if (value) value(); monitor = {}; }
};

class Source final : public IWindowsConnectionDiagnosticSessionSource {
public:
    explicit Source(std::shared_ptr<Clock> value) : clock(std::move(value)) { observed = clock->now(); }
    std::shared_ptr<Clock> clock;
    WindowsDiagnosticSteadyTime observed;
    std::uint64_t generation{1};
    VpnAdapterHealth health{.engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true};
    DiagnosticProtocol protocol{DiagnosticProtocol::WireGuard};
    WindowsDiagnosticSessionCaptureError captureError{WindowsDiagnosticSessionCaptureError::None};
    bool routeAvailable{true}; unsigned routeReads{0}, captures{0}, fences{0};
    std::function<void()> onRoute;
    WindowsDiagnosticSessionCaptureResult capture(const AuthenticatedDiagnosticActor& actor) noexcept override
    {
        ++captures;
        if (captureError != WindowsDiagnosticSessionCaptureError::None) return {.error = captureError};
        return {.error = WindowsDiagnosticSessionCaptureError::None,
            .binding = WindowsConnectionDiagnosticBinding{.actorOwner = actor.ownerKey(),
                .authorizationEpoch = actor.authorizationEpoch(), .sessionEpoch = 3,
                .selection = {"30000000-0000-4000-8000-000000000001", "30000000-0000-4000-8000-000000000002", 1,
                    "30000000-0000-4000-8000-000000000003"}, .instanceHandle = 4, .interfaceLuid = 7,
                .activeGeneration = generation, .watchdogGeneration = generation,
                .ownerObservation = {.health = health, .observedAt = observed,
                    .instanceHandle = 4, .activeGeneration = generation, .watchdogGeneration = generation}, .protocol = protocol}};
    }
    WindowsDiagnosticSessionCaptureError checkCurrent(const AuthenticatedDiagnosticActor& actor,
        const WindowsConnectionDiagnosticBinding& binding) noexcept override
    {
        ++fences;
        return actor.alive() && actor.ownerKey() == binding.actorOwner &&
            actor.authorizationEpoch() == binding.authorizationEpoch && generation == binding.activeGeneration
            ? WindowsDiagnosticSessionCaptureError::None : WindowsDiagnosticSessionCaptureError::SessionChanged;
    }
    WindowsDiagnosticSessionRouteResult readRoute(const AuthenticatedDiagnosticActor& actor,
        const WindowsConnectionDiagnosticBinding& binding) noexcept override
    {
        ++routeReads; if (onRoute) onRoute();
        if (!routeAvailable || checkCurrent(actor, binding) != WindowsDiagnosticSessionCaptureError::None) return {};
        return {.error = WindowsDiagnosticSessionCaptureError::None,
            .route = LocalAgentTunnelRoute{.selection = binding.selection, .interfaceId = 7,
                .sourceAddresses = {"10.7.0.2"}, .dnsServers = {"9.9.9.9"}},
            .network = WindowsDiagnosticBoundNetwork{.interfaceLuid = 7, .interfaceIndex = 7,
                .preferredLocalAddresses = {"10.7.0.2"}, .approvedTunnelDns = {"9.9.9.9"},
                .tunnelPrefixes = {"10.7.0.0/24"}, .bindingEpoch = generation, .observedAt = clock->now()}};
    }
};

class Native final : public IWindowsConnectionDiagnosticNativeApi {
public:
    explicit Native(std::shared_ptr<Clock> value) : clock(std::move(value)) { }
    std::shared_ptr<Clock> clock;
    unsigned dns{0}, exit{0}, http{0}, globalStops{0};
    bool dnsFailure{false}, wrongHttpEvidence{false}, quarantine{false};
    bool running{false}; std::function<void()> onCall;
    WindowsDiagnosticBudget lastBudget;
    WindowsDiagnosticNativeCapabilities capabilities() const noexcept override { return {true, true, true}; }
    WindowsDiagnosticNativeVerdict result(const WindowsDiagnosticNativeEvidence evidence,
        const WindowsDiagnosticBudget& budget) noexcept
    {
        running = true; lastBudget = budget;
        // The producer begins after admission and finishes before facade poll.
        clock->advance(250000);
        const auto start = clock->ticks;
        if (onCall) onCall();
        clock->advance(1000000);
        const auto end = clock->ticks;
        running = false;
        return {.outcome = WindowsDiagnosticNativeOutcome::Passed, .reason = WindowsDiagnosticNativeReason::None,
            .evidence = evidence, .startedSteadyNanoseconds = start,
            .completedSteadyNanoseconds = end, .actuallyStarted = true};
    }
    WindowsDiagnosticResolvedAddresses resolve(const WindowsDiagnosticBoundNetwork& network,
        const WindowsDiagnosticApprovedEndpoint& endpoint, const WindowsDiagnosticBudget& budget) noexcept override
    {
        ++dns; auto verdict = result(WindowsDiagnosticNativeEvidence::BoundDns, budget);
        if (dnsFailure) { verdict.outcome = WindowsDiagnosticNativeOutcome::Failed;
            verdict.reason = WindowsDiagnosticNativeReason::DnsUnanswered; verdict.evidence = WindowsDiagnosticNativeEvidence::None; }
        return {.verdict = verdict, .addresses = {"203.0.113.9"}, .endpointEpoch = endpoint.policyEpoch,
            .bindingEpoch = network.bindingEpoch, .observedAt = clock->now()};
    }
    WindowsDiagnosticNativeVerdict proveEgress(const WindowsDiagnosticBoundNetwork&,
        const WindowsDiagnosticApprovedEndpoint&, const WindowsDiagnosticBudget& budget) noexcept override
    { ++exit; return result(WindowsDiagnosticNativeEvidence::BoundEgress, budget); }
    WindowsDiagnosticNativeVerdict request204(const WindowsDiagnosticBoundNetwork&,
        const WindowsDiagnosticApprovedEndpoint&, const WindowsDiagnosticResolvedAddresses&,
        const WindowsDiagnosticBudget& budget) noexcept override
    { ++http; return result(wrongHttpEvidence ? WindowsDiagnosticNativeEvidence::BoundDns : WindowsDiagnosticNativeEvidence::BoundHttps204, budget); }
    void requestStop() noexcept override { ++globalStops; }
    WindowsDiagnosticNativeDrainState drainState() const noexcept override
    { return quarantine ? WindowsDiagnosticNativeDrainState::Quarantined :
        running ? WindowsDiagnosticNativeDrainState::Running : WindowsDiagnosticNativeDrainState::Quiescent; }
};

struct Fixture {
    std::shared_ptr<Lifetime> lifetime{std::make_shared<Lifetime>()};
    AuthenticatedDiagnosticActor actor{DiagnosticActorTestFixture::make(1, lifetime)};
    std::shared_ptr<Clock> clock{std::make_shared<Clock>()};
    std::shared_ptr<Source> source{std::make_shared<Source>(clock)};
    std::shared_ptr<Native> native{std::make_shared<Native>(clock)};
    std::shared_ptr<Executor> executor{std::make_shared<Executor>()};
    std::unique_ptr<WindowsConnectionDiagnosticService> service;
    Fixture()
    {
        WindowsConnectionDiagnosticServiceConfiguration config;
        config.endpointPolicyApproved = true;
        config.endpoints = {{.asciiHost = "diagnostics.example.invalid", .originFormPath = "/204", .policyEpoch = 1}};
        config.jobIdGenerator = [] { return std::optional<std::string>(JobId); };
        service = std::make_unique<WindowsConnectionDiagnosticService>(std::move(config), source, native, clock, executor);
    }
    ~Fixture() { service.reset(); if (executor->work) executor->run(); }
    DiagnosticStartResult start() { return service->start(actor, Operation); }
    DiagnosticPollResult poll() { return service->poll(actor, JobId); }
};

void honestFourStagesAndProducerTimes()
{
    Fixture f; const auto started = f.start();
    expect(started.succeeded() && isValidConnectionDiagnosticJobStatus(*started.status), "start DTO invalid");
    expect(f.native->dns == 0 && f.source->routeReads == 0, "start performed native work on handler");
    f.executor->run(); const auto done = f.poll();
    expect(done.succeeded() && isValidConnectionDiagnosticJobStatus(*done.status), "completed DTO invalid");
    expect(done.status->state == DiagnosticJobState::Completed && !done.status->draining, "job did not drain");
    for (const auto& stage : done.status->stages) expect(stage.outcome == ConnectionDiagnosticOutcome::Passed, "real evidence rejected");
    expect(done.status->stages[0].startedSteadyNanoseconds == 12000250000LL &&
        done.status->stages[0].completedSteadyNanoseconds == 12001250000LL &&
        done.status->stages[0].durationMilliseconds == 1, "producer timestamps replaced by admission/poll time");
    expect(f.native->dns == 1 && f.native->exit == 1 && f.native->http == 1 && f.source->routeReads == 3, "stages not distinct");
}

void dnsFailureDoesNotInventDependentOrEntryFailure()
{
    Fixture f; f.native->dnsFailure = true; expect(f.start().succeeded(), "start failed");
    f.executor->run(); const auto result = f.poll();
    expect(isValidConnectionDiagnosticJobStatus(*result.status), "negative stage DTO invalid");
    expect(result.status->stages[0].outcome == ConnectionDiagnosticOutcome::Failed &&
        result.status->stages[1].outcome == ConnectionDiagnosticOutcome::Passed &&
        result.status->stages[2].outcome == ConnectionDiagnosticOutcome::Skipped &&
        result.status->stages[3].outcome == ConnectionDiagnosticOutcome::Skipped && f.native->exit == 0 && f.native->http == 0,
        "DNS failure fabricated dependent checks or changed Entry");
}

void dnsProofNeverBecomesHttp204()
{
    Fixture f; f.native->wrongHttpEvidence = true; expect(f.start().succeeded(), "start failed");
    f.executor->run(); const auto result = f.poll();
    expect(result.status->stages[2].outcome == ConnectionDiagnosticOutcome::Passed &&
        result.status->stages[3].outcome == ConnectionDiagnosticOutcome::Skipped &&
        result.status->stages[3].reason == ConnectionDiagnosticReason::NativeUnavailable, "DNS evidence became actual204");
}

void cancelledNativeContextIsRetainedAndLatePassDropped()
{
    Fixture f; expect(f.start().succeeded(), "start failed");
    f.native->onCall = [&] {
        const auto cancelled = f.service->cancel(f.actor, JobId);
        expect(cancelled.status && cancelled.status->state == DiagnosticJobState::Cancelled && cancelled.status->draining,
            "cancel did not publish logical terminal while native work retained");
        expect(f.native->lastBudget.stop.stop_requested(), "per-job stop token not signalled");
        expect(f.service->start(f.actor, OtherOperation).error == ConnectionDiagnosticError::Busy, "cancel freed live slot");
    };
    f.executor->run(); const auto result = f.poll();
    expect(result.status->state == DiagnosticJobState::Cancelled && !result.status->draining &&
        result.status->stages[0].outcome == ConnectionDiagnosticOutcome::Cancelled && f.native->exit == 0 && f.native->http == 0,
        "late PASS overwrote cancellation or started another stage");
    expect(isValidConnectionDiagnosticJobStatus(*result.status), "cancel DTO invalid");
}

void exactStageDeadlineIndependentOfNativeReturn()
{
    Fixture f; expect(f.start().succeeded(), "start failed");
    f.native->onCall = [&] {
        f.clock->ticks = 15000000000LL; f.executor->monitor();
        const auto result = f.poll();
        expect(result.status->state == DiagnosticJobState::TimedOut && result.status->draining &&
            result.status->stages[0].durationMilliseconds == 3000 &&
            result.status->completedSteadyNanoseconds == 15000000000LL, "stage deadline reanchored/waited for return");
    };
    f.executor->run(); const auto result = f.poll();
    expect(isValidConnectionDiagnosticJobStatus(*result.status) && result.status->state == DiagnosticJobState::TimedOut &&
        !result.status->draining && f.native->http == 0, "late timeout publication invalid");
}

void totalDeadlineAndClockExtremesAreBounded()
{
    { Fixture f; expect(f.start().succeeded(), "start failed");
        f.clock->ticks = (std::numeric_limits<std::int64_t>::max)(); f.executor->monitor();
        const auto result = f.poll(); expect(result.status->state == DiagnosticJobState::TimedOut &&
            result.status->elapsedMilliseconds == 15000 && isValidConnectionDiagnosticJobStatus(*result.status), "total deadline overflow");
        f.executor->run(); }
    for (const auto ticks : { (std::numeric_limits<std::int64_t>::min)(), (std::numeric_limits<std::int64_t>::max)() }) {
        Fixture f; f.clock->ticks = ticks;
        expect(f.start().error == ConnectionDiagnosticError::Unavailable && f.executor->submissions == 0, "extreme admission ran work");
    }
    Fixture healthy; expect(healthy.start().succeeded(), "prelaunch failure leaked process slot"); healthy.executor->run();
}

void actorAndGenerationFenceBeforePublication()
{
    Fixture f; expect(f.start().succeeded(), "start failed");
    const auto foreign = DiagnosticActorTestFixture::make(2, f.lifetime);
    expect(f.service->poll(foreign, JobId).error == ConnectionDiagnosticError::NotFound &&
        f.service->cancel(foreign, JobId).error == ConnectionDiagnosticError::NotFound, "foreign actor saw/changed job");
    f.native->onCall = [&] { ++f.source->generation; };
    f.executor->run(); const auto result = f.poll();
    expect(result.status->state == DiagnosticJobState::Invalidated && f.native->exit == 0 &&
        result.status->stages[0].outcome != ConnectionDiagnosticOutcome::Passed, "same LUID/handle stale generation published");
}

void staleObservationAndNoPeerRxAreHonest()
{
    { Fixture f; f.source->observed = WindowsDiagnosticSteadyTime(std::chrono::nanoseconds(1));
        expect(f.start().succeeded(), "start failed"); f.executor->run();
        expect(f.poll().status->stages[1].outcome == ConnectionDiagnosticOutcome::Skipped, "stale owner observation passed"); }
    { Fixture f; f.source->health.rxObserved = false; expect(f.start().succeeded(), "start failed"); f.executor->run();
        expect(f.poll().status->stages[1].outcome == ConnectionDiagnosticOutcome::Failed &&
            f.poll().status->stages[1].reason == ConnectionDiagnosticReason::PeerReceiveUnobserved && f.native->http == 0,
            "engine+handshake without RX became ready"); }
    { Fixture f; f.source->protocol = DiagnosticProtocol::Unsupported; expect(f.start().succeeded(), "start failed"); f.executor->run();
        for (const auto& stage : f.poll().status->stages) expect(stage.outcome == ConnectionDiagnosticOutcome::Skipped, "unsupported engine fabricated pass");
        expect(f.native->dns == 0 && f.native->http == 0, "unsupported engine emitted packets"); }
}

void route23FencesReadbackAndNeverRunsProbe()
{
    Fixture f; const auto route = f.service->diagnosticTunnelRoute(f.actor);
    expect(route.error == LocalAgentError::None && route.route && route.route->interfaceId == 7 &&
        f.native->dns == 0 && f.executor->submissions == 0, "route23 ran native probe/control");
    f.source->onRoute = [&] { ++f.source->generation; };
    expect(f.service->diagnosticTunnelRoute(f.actor).error == LocalAgentError::Unavailable, "route changed during readback exposed");
    f.source->onRoute = {}; f.source->health.rxObserved = false;
    const auto reads = f.source->routeReads;
    expect(f.service->diagnosticTunnelRoute(f.actor).error == LocalAgentError::Unavailable && f.source->routeReads == reads,
        "unready route invoked readback");
}

void prelaunchFailureAndDestroyedFacadeDoNotLeakOrFreeWork()
{
    { Fixture f; f.executor->reject = true; expect(f.start().error == ConnectionDiagnosticError::Unavailable, "submit failure ignored"); }
    { Fixture f; expect(f.start().succeeded(), "slot leaked"); f.service.reset();
        expect(static_cast<bool>(f.executor->work), "shutdown freed pending work context");
        f.executor->run(); expect(f.native->dns == 0 && f.native->globalStops == 0, "shutdown ran work or global provider stop"); }
    Fixture f; expect(f.start().succeeded(), "retained completed work leaked slot"); f.executor->run();
}

void completedOldFacadeCannotStopSuccessorProvider()
{
    Fixture old; expect(old.start().succeeded(), "old start failed"); old.executor->run();
    Fixture successor; successor.native = old.native;
    WindowsConnectionDiagnosticServiceConfiguration config;
    config.endpointPolicyApproved = true;
    config.endpoints = {{.asciiHost = "diagnostics.example.invalid", .originFormPath = "/204", .policyEpoch = 1}};
    config.jobIdGenerator = [] { return std::optional<std::string>(JobId); };
    successor.service = std::make_unique<WindowsConnectionDiagnosticService>(config, successor.source,
        successor.native, successor.clock, successor.executor);
    expect(successor.start().succeeded(), "successor start failed");
    expect(old.service->cancel(old.actor, JobId).succeeded(), "old terminal cancel failed"); old.service.reset();
    expect(old.native->globalStops == 0, "old cancel/shutdown stopped shared successor provider");
    successor.executor->run(); expect(successor.poll().status->state == DiagnosticJobState::Completed, "successor poisoned");
}

void quarantineRetainsOneProcessSlot()
{
    // Must be the last test: the deliberately never-drained native context is
    // retained until process exit, matching the production resource contract.
    Fixture f; f.native->quarantine = true; expect(f.start().succeeded(), "start failed"); f.executor->run();
    expect(f.poll().status->draining && f.service->start(f.actor, OtherOperation).error == ConnectionDiagnosticError::Busy,
        "quarantined context admitted more resources");
    Fixture other;
    expect(other.start().error == ConnectionDiagnosticError::Busy && other.executor->submissions == 0 && other.native->dns == 0,
        "quarantine bound only per-facade");
}
}

int main()
{
    const std::vector<std::pair<const char*, std::function<void()>>> tests{
        {"honest distinct stages and exact producer times", honestFourStagesAndProducerTimes},
        {"DNS failure independent Entry", dnsFailureDoesNotInventDependentOrEntryFailure},
        {"DNS proof is not HTTP204", dnsProofNeverBecomesHttp204},
        {"cancel retains native context", cancelledNativeContextIsRetainedAndLatePassDropped},
        {"exact stage deadline while native pending", exactStageDeadlineIndependentOfNativeReturn},
        {"total deadline and extreme clocks", totalDeadlineAndClockExtremesAreBounded},
        {"actor and generation fencing", actorAndGenerationFenceBeforePublication},
        {"stale observation RX and unsupported engine", staleObservationAndNoPeerRxAreHonest},
        {"route23 pure fenced readback", route23FencesReadbackAndNeverRunsProbe},
        {"prelaunch failure and safe facade destruction", prelaunchFailureAndDestroyedFacadeDoNotLeakOrFreeWork},
        {"old facade cannot cancel successor", completedOldFacadeCannotStopSuccessorProvider},
        {"one process quarantine slot", quarantineRetainsOneProcessSlot},
    };
    unsigned passed = 0;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    return passed == tests.size() ? 0 : 1;
}
