#include "agent/ConnectionDiagnosticContract.h"
#include "agent/ConnectionDiagnosticService.h"
#include "agent/LocalAgentWire.h"

#include <nlohmann/json.hpp>

#include <array>
#include <cstdint>
#include <functional>
#include <iostream>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace devour::agent {
class DiagnosticActorTestFixture final {
public:
    [[nodiscard]] static AuthenticatedDiagnosticActor make(AuthenticatedDiagnosticActor::OwnerKey key,
        const std::uint64_t epoch, std::shared_ptr<const IDiagnosticActorLifetime> lifetime)
    { return AuthenticatedDiagnosticActor(key, epoch, std::move(lifetime)); }
};
}

namespace {
using namespace devour::agent;
using Json = nlohmann::json;
constexpr auto RequestId = "11111111-1111-4111-8111-111111111111";
constexpr auto OperationId = "22222222-2222-4222-8222-222222222222";
constexpr auto OtherOperationId = "33333333-3333-4333-8333-333333333333";
constexpr auto JobId = "44444444-4444-4444-8444-444444444444";
constexpr std::int64_t ExactEpoch = 9007199254740993LL; // exceeds exact double integer range
constexpr std::int64_t Millisecond = 1000000LL;

void expect(const bool condition, const std::string& message)
{ if (!condition) throw std::runtime_error(message); }

LocalAgentRequestContext context()
{ return {.requestId = RequestId, .deadlineUnixMilliseconds = 2000000000000LL}; }

ConnectionDiagnosticCapabilities availableDiagnosticCapabilities()
{
    return {.available = true, .supportedStageMask = ConnectionDiagnosticAllStagesMask,
        .supportedProtocolMask = ConnectionDiagnosticWireGuardMask | ConnectionDiagnosticAmneziaWireGuardMask, .cancellable = true};
}

ConnectionDiagnosticJobStatus runningStatus()
{
    return {.job = JobId, .revision = 1U, .protocol = DiagnosticProtocol::WireGuard,
        .timingProvenance = ConnectionDiagnosticTimingProvenance::WindowsQpcSteadyNanoseconds,
        .startedSteadyNanoseconds = ExactEpoch};
}

ConnectionDiagnosticJobStatus completedStatus()
{
    auto value = runningStatus();
    value.revision = 5U;
    value.state = DiagnosticJobState::Completed;
    value.elapsedMilliseconds = 4U;
    value.completedSteadyNanoseconds = ExactEpoch + 4 * Millisecond;
    for (std::size_t index = 0U; index < value.stages.size(); ++index) {
        auto& stage = value.stages[index];
        stage.outcome = ConnectionDiagnosticOutcome::Passed;
        stage.durationMilliseconds = 1U;
        stage.startedSteadyNanoseconds = ExactEpoch + static_cast<std::int64_t>(index) * Millisecond;
        stage.completedSteadyNanoseconds = *stage.startedSteadyNanoseconds + Millisecond;
    }
    return value;
}

class Lifetime final : public IDiagnosticActorLifetime {
public:
    [[nodiscard]] bool alive() const noexcept override { return live; }
    bool live{true};
};

AuthenticatedDiagnosticActor actor(const std::shared_ptr<Lifetime>& lifetime, const std::uint8_t identity = 7U,
    const std::uint64_t epoch = 1U)
{
    AuthenticatedDiagnosticActor::OwnerKey key{};
    key.fill(identity);
    return DiagnosticActorTestFixture::make(key, epoch, lifetime);
}

class FakeService final : public IConnectionDiagnosticService {
public:
    [[nodiscard]] ConnectionDiagnosticCapabilities capabilities() const noexcept override { return caps; }
    [[nodiscard]] DiagnosticStartResult start(const AuthenticatedDiagnosticActor& who, OpaqueOperationId operation) noexcept override
    {
        ++starts;
        if (stopping) return {.error = ConnectionDiagnosticError::Stopping};
        if (active || status.draining) {
            if (owner.sameOwner(who) && operation == acceptedOperation) return {.error = ConnectionDiagnosticError::None, .status = status};
            return {.error = ConnectionDiagnosticError::Busy};
        }
        owner = who;
        acceptedOperation = std::move(operation);
        status = runningStatus();
        active = true;
        return {.error = ConnectionDiagnosticError::None, .status = status};
    }
    [[nodiscard]] DiagnosticPollResult poll(const AuthenticatedDiagnosticActor& who, OpaqueJobId job) noexcept override
    {
        ++polls;
        if (!owner.sameOwner(who)) return {.error = ConnectionDiagnosticError::OwnerMismatch};
        if (job != status.job) return {.error = ConnectionDiagnosticError::NotFound};
        return {.error = ConnectionDiagnosticError::None, .status = status};
    }
    [[nodiscard]] DiagnosticCancelResult cancel(const AuthenticatedDiagnosticActor& who, OpaqueJobId job) noexcept override
    {
        ++cancels;
        if (!owner.sameOwner(who)) return {.error = ConnectionDiagnosticError::OwnerMismatch};
        if (job != status.job) return {.error = ConnectionDiagnosticError::NotFound};
        status.state = DiagnosticJobState::Cancelled;
        ++status.revision;
        status.completedSteadyNanoseconds = status.startedSteadyNanoseconds;
        status.draining = true;
        for (auto& stage : status.stages) { stage.outcome = ConnectionDiagnosticOutcome::Cancelled; stage.reason = ConnectionDiagnosticReason::UserCancelled; }
        active = false;
        return {.error = ConnectionDiagnosticError::None, .status = status};
    }
    [[nodiscard]] LocalAgentTunnelRouteResult diagnosticTunnelRoute(const AuthenticatedDiagnosticActor& who) noexcept override
    {
        ++routes;
        if (!owner.sameOwner(who)) return {.error = LocalAgentError::Rejected};
        if (!route) return {.error = LocalAgentError::CapabilityUnavailable};
        return {.route = route};
    }
    void requestShutdown() noexcept override { stopping = true; }
    ConnectionDiagnosticCapabilities caps{availableDiagnosticCapabilities()};
    AuthenticatedDiagnosticActor owner;
    OpaqueOperationId acceptedOperation;
    ConnectionDiagnosticJobStatus status{runningStatus()};
    std::optional<LocalAgentTunnelRoute> route;
    bool active{false};
    bool stopping{false};
    int starts{0}, polls{0}, cancels{0}, routes{0};
};

LocalAgentWireRequest decodeRequest(const LocalAgentWireBytes& bytes)
{
    auto result = decodeLocalAgentRequest(bytes);
    expect(result.decoded(), "fixture request rejected");
    return std::move(*result.value);
}

void allocationsAndOnlyOpaqueRequestPayloads()
{
    expect(static_cast<unsigned>(LocalAgentCommand::DropStandby) == 18U &&
        static_cast<unsigned>(LocalAgentCommand::DiagnosticCapabilities) == 19U &&
        static_cast<unsigned>(LocalAgentCommand::StartConnectionDiagnostic) == 20U &&
        static_cast<unsigned>(LocalAgentCommand::PollConnectionDiagnostic) == 21U &&
        static_cast<unsigned>(LocalAgentCommand::CancelConnectionDiagnostic) == 22U &&
        static_cast<unsigned>(LocalAgentCommand::DiagnosticTunnelRoute) == 23U, "command ABI allocation drifted");
    const std::array frames{encodeDiagnosticCapabilitiesRequest(context()), encodeStartConnectionDiagnosticRequest(context(), OperationId),
        encodePollConnectionDiagnosticRequest(context(), JobId), encodeCancelConnectionDiagnosticRequest(context(), JobId),
        encodeDiagnosticTunnelRouteRequest(context())};
    for (std::size_t index = 0U; index < frames.size(); ++index) {
        const auto request = decodeRequest(frames[index]);
        expect(static_cast<unsigned>(request.command) == 19U + index && request.context.idempotencyKey.empty() &&
            !request.stageProfile && !request.sessionSelection && !request.splitTunnelPolicy && !request.openVpnLanConnect,
            "diagnostic command gained actor/endpoint/selection or VPN mutation payload");
        auto extra = Json::from_cbor(frames[index]);
        extra[4] = Json::array({OperationId, "caller-sid", 42U, "https://example.com/"});
        expect(!decodeLocalAgentRequest(Json::to_cbor(extra)).decoded(), "GUI actor/address fields were admitted");
        extra = Json::from_cbor(frames[index]);
        extra[2] = 255U;
        expect(!decodeLocalAgentRequest(Json::to_cbor(extra)).decoded(), "unassigned command was admitted");
    }
    expect(decodeRequest(frames[1]).diagnosticOperationId == OperationId &&
        decodeRequest(frames[2]).diagnosticJobId == JobId, "opaque operation/job IDs lost distinction");
}

void requestsRejectAlternateIdentityAndMutationContext()
{
    const auto frame = Json::from_cbor(encodeStartConnectionDiagnosticRequest(context(), OperationId));
    for (const auto invalid : {"", "not-a-uuid", "22222222-2222-4222-7222-222222222222", "22222222-2222-4222-8222-22222222222A"}) {
        auto value = frame;
        value[4][0] = invalid;
        expect(!decodeLocalAgentRequest(Json::to_cbor(value)).decoded(), "noncanonical operation ID accepted");
    }
    auto value = frame;
    value[4] = Json::object({{"operation", OperationId}});
    expect(!decodeLocalAgentRequest(Json::to_cbor(value)).decoded(), "object request accepted hidden authority fields");
    auto mutationContext = context();
    mutationContext.idempotencyKey = "connect-session:fixture";
    bool rejected = false;
    try { (void)encodeStartConnectionDiagnosticRequest(mutationContext, OperationId); } catch (const std::invalid_argument&) { rejected = true; }
    expect(rejected, "start reused legacy VPN mutation idempotency context");
}

void capabilityMasksAndFixedBudgetsAreStrict()
{
    expect(isValidConnectionDiagnosticCapabilities({}) && isValidConnectionDiagnosticCapabilities(availableDiagnosticCapabilities()), "valid diagnostic caps rejected");
    const std::vector<std::function<void(ConnectionDiagnosticCapabilities&)>> mutations{
        [](auto& value) { value.version = 2U; }, [](auto& value) { value.supportedStageMask = 16U; },
        [](auto& value) { value.supportedProtocolMask = 4U; }, [](auto& value) { value.maximumTotalMilliseconds = 15001U; },
        [](auto& value) { value.maximumStageMilliseconds = 3001U; }, [](auto& value) { value.maximumConcurrentJobs = 2U; },
        [](auto& value) { value.cancellable = false; }, [](auto& value) { value.available = false; },
    };
    for (const auto& mutate : mutations) {
        auto value = availableDiagnosticCapabilities();
        mutate(value);
        expect(!isValidConnectionDiagnosticCapabilities(value), "unsupported mask/budget/capability was advertised");
    }
    const LocalAgentWireResponse response{.requestId = RequestId, .diagnosticCapabilities = availableDiagnosticCapabilities()};
    const auto decoded = decodeLocalAgentResponse(encodeLocalAgentResponse(response));
    expect(decoded.decoded() && decoded.value->diagnosticCapabilities == response.diagnosticCapabilities,
        "diagnostic caps did not use independent tagged payload");
}

void exactSigned64StageTimesSurviveCborWithoutReanchor()
{
    const auto status = completedStatus();
    expect(isValidConnectionDiagnosticJobStatus(status), "valid measured ordered job rejected");
    const LocalAgentWireResponse response{.requestId = RequestId,
        .diagnosticJob = ConnectionDiagnosticJobResult{.error = ConnectionDiagnosticError::None, .status = status}};
    const auto encoded = encodeLocalAgentResponse(response);
    const auto decoded = decodeLocalAgentResponse(encoded);
    expect(decoded.decoded() && decoded.value->diagnosticJob == response.diagnosticJob &&
        *decoded.value->diagnosticJob->status->startedSteadyNanoseconds == ExactEpoch,
        "steady nanoseconds crossed a floating-point or reanchored boundary");
    const auto json = Json::from_cbor(encoded);
    expect(json[4][2][8].is_number_integer() && !json[4][2][8].is_number_float() &&
        json[4][2][8].get<std::int64_t>() == ExactEpoch, "native timestamp was not exact signed64 CBOR");
    expect(json.dump().find("10.77.") == std::string::npos && json.dump().find("caller-sid") == std::string::npos,
        "public job DTO carried native address or actor identity");
}

void measuredPositiveEvidenceAndTemporalOrderingAreRequired()
{
    const std::vector<std::function<void(ConnectionDiagnosticJobStatus&)>> mutations{
        [](auto& v) { v.stages[0].completedSteadyNanoseconds.reset(); },
        [](auto& v) { v.stages[0].reason = ConnectionDiagnosticReason::LocalProxy; },
        [](auto& v) { v.stages[1].stage = ConnectionDiagnosticStage::Dns; },
        [](auto& v) { v.stages[1].startedSteadyNanoseconds = ExactEpoch; },
        [](auto& v) { v.stages[0].durationMilliseconds = 2U; },
        [](auto& v) { v.stages[0].completedSteadyNanoseconds = ExactEpoch + 3001 * Millisecond; },
        [](auto& v) { v.elapsedMilliseconds = 15001U; },
        [](auto& v) { v.completedSteadyNanoseconds = ExactEpoch - 1; },
        [](auto& v) { v.timingProvenance = ConnectionDiagnosticTimingProvenance::Unavailable; },
        [](auto& v) { v.revision = 0U; },
        [](auto& v) { v.stages[3].outcome = ConnectionDiagnosticOutcome::Pending; },
    };
    for (const auto& mutate : mutations) {
        auto status = completedStatus();
        mutate(status);
        expect(!isValidConnectionDiagnosticJobStatus(status), "unmeasured/conflicting/over-budget diagnostic PASS admitted");
    }
    auto extreme = runningStatus();
    extreme.startedSteadyNanoseconds = (std::numeric_limits<std::int64_t>::max)() - 1000;
    extreme.stages[0].outcome = ConnectionDiagnosticOutcome::Running;
    extreme.stages[0].startedSteadyNanoseconds = extreme.startedSteadyNanoseconds;
    expect(isValidConnectionDiagnosticJobStatus(extreme), "ordered int64 edge timestamp overflowed validation");
}

void wireRejectsFloatsExtraFieldsUnknownEnumsAndContradictions()
{
    const LocalAgentWireResponse response{.requestId = RequestId,
        .diagnosticJob = ConnectionDiagnosticJobResult{.error = ConnectionDiagnosticError::None, .status = completedStatus()}};
    const auto frame = Json::from_cbor(encodeLocalAgentResponse(response));
    const std::vector<std::function<void(Json&)>> mutations{
        [](auto& v) { v[4][2][8] = static_cast<double>(ExactEpoch); },
        [](auto& v) { v[4][2][8] = (std::numeric_limits<std::uint64_t>::max)(); },
        [](auto& v) { v[4][2][5][0][4] = -1; },
        [](auto& v) { v[4][2][5][0][1] = 255U; },
        [](auto& v) { v[4][2][5][0][2] = 255U; },
        [](auto& v) { v[4][2].push_back("native-address"); },
        [](auto& v) { v[4][2][5][0].push_back("native-address"); },
        [](auto& v) { v[4][1] = static_cast<std::uint8_t>(ConnectionDiagnosticError::OwnerMismatch); },
        [](auto& v) { v[3] = static_cast<std::uint8_t>(LocalAgentError::Rejected); },
    };
    for (const auto& mutate : mutations) {
        auto value = frame;
        mutate(value);
        expect(!decodeLocalAgentResponse(Json::to_cbor(value)).decoded(), "non-exact diagnostic CBOR response admitted");
    }
    const auto error = decodeLocalAgentResponse(encodeLocalAgentResponse({.requestId = RequestId,
        .diagnosticJob = ConnectionDiagnosticJobResult{.error = ConnectionDiagnosticError::OwnerMismatch}}));
    expect(error.decoded() && !error.value->diagnosticJob->status, "typed diagnostic error required invented job evidence");
}

void actorLifetimeAndEpochPreventCrossProcessAndLogonOwnership()
{
    const auto lifetime = std::make_shared<Lifetime>();
    const auto owner = actor(lifetime);
    expect(!AuthenticatedDiagnosticActor{}.authenticated() && !AuthenticatedDiagnosticActor{}.alive() &&
        owner.authenticated() && owner.alive() && owner.sameOwner(actor(lifetime)), "held actor admission/lifetime invalid");
    expect(!owner.sameOwner(actor(lifetime, 8U)) && !owner.sameOwner(actor(lifetime, 7U, 2U)),
        "kernel owner key or configured authorization epoch ignored");
    lifetime->live = false;
    expect(!owner.alive(), "dead held process retained diagnostic admission");
}

void authenticatedDispatchPreservesActorScopedIdempotencyAndCancellation()
{
    FakeService service;
    const auto lifetime = std::make_shared<Lifetime>();
    const auto owner = actor(lifetime);
    const auto start = decodeRequest(encodeStartConnectionDiagnosticRequest(context(), OperationId));
    const auto first = dispatchConnectionDiagnosticRequest(start, owner, &service);
    const auto duplicate = dispatchConnectionDiagnosticRequest(start, owner, &service);
    expect(first.diagnosticJob && first.diagnosticJob->succeeded() && first.diagnosticJob == duplicate.diagnosticJob,
        "duplicate authenticated start changed opaque job identity");
    const auto busy = dispatchConnectionDiagnosticRequest(decodeRequest(encodeStartConnectionDiagnosticRequest(context(), OtherOperationId)), owner, &service);
    expect(busy.diagnosticJob && busy.diagnosticJob->error == ConnectionDiagnosticError::Busy, "second active job admitted");
    const auto poll = decodeRequest(encodePollConnectionDiagnosticRequest(context(), JobId));
    const auto foreign = dispatchConnectionDiagnosticRequest(poll, actor(std::make_shared<Lifetime>(), 8U), &service);
    expect(foreign.diagnosticJob && foreign.diagnosticJob->error == ConnectionDiagnosticError::OwnerMismatch && !foreign.diagnosticJob->status,
        "foreign held actor observed another actor's job");
    const auto cancelled = dispatchConnectionDiagnosticRequest(decodeRequest(encodeCancelConnectionDiagnosticRequest(context(), JobId)), owner, &service);
    expect(cancelled.diagnosticJob && cancelled.diagnosticJob->succeeded() && cancelled.diagnosticJob->status->draining &&
        cancelled.diagnosticJob->status->state == DiagnosticJobState::Cancelled, "cancel lost actor fence or drain ownership");
    const auto draining = dispatchConnectionDiagnosticRequest(decodeRequest(encodeStartConnectionDiagnosticRequest(context(), OtherOperationId)), owner, &service);
    expect(draining.diagnosticJob && draining.diagnosticJob->error == ConnectionDiagnosticError::Busy, "draining slot admitted replacement job");
    lifetime->live = false;
    const int polls = service.polls;
    expect(dispatchConnectionDiagnosticRequest(poll, owner, &service).error == LocalAgentError::AuthenticationRequired && service.polls == polls,
        "dead actor reached service callbacks");
}

void unavailableAndHostileDispatchNeverFallbackToLegacyControl()
{
    const auto owner = actor(std::make_shared<Lifetime>());
    const auto query = decodeRequest(encodeDiagnosticCapabilitiesRequest(context()));
    expect(dispatchConnectionDiagnosticRequest(query, owner, nullptr).error == LocalAgentError::CapabilityUnavailable,
        "missing service invoked fallback capability");
    FakeService service;
    auto hostile = decodeRequest(encodeDiagnosticCapabilitiesRequest(context()));
    hostile.sessionSelection = LocalAgentSessionSelection{};
    expect(dispatchConnectionDiagnosticRequest(hostile, owner, &service).error == LocalAgentError::InvalidRequest && service.starts == 0,
        "direct dispatch admitted legacy session authority");
    auto mutation = decodeRequest(encodeDiagnosticCapabilitiesRequest(context()));
    mutation.command = LocalAgentCommand::ConnectSession;
    expect(dispatchConnectionDiagnosticRequest(mutation, owner, &service).error == LocalAgentError::InvalidRequest,
        "diagnostic dispatcher admitted mutation command");
    UnavailableLocalAgentClient unavailable;
    expect(!unavailable.diagnosticCapabilities().available && !unavailable.startConnectionDiagnostic(OperationId).succeeded() &&
        !unavailable.pollConnectionDiagnostic(JobId).succeeded() && !unavailable.cancelConnectionDiagnostic(JobId).succeeded() &&
        unavailable.diagnosticTunnelRoute().error == LocalAgentError::CapabilityUnavailable,
        "optional default diagnostic hooks fabricated native support");
}

void route23UsesOnlyInjectedReadOnlyFencedService()
{
    FakeService service;
    const auto owner = actor(std::make_shared<Lifetime>());
    service.owner = owner;
    const auto request = decodeRequest(encodeDiagnosticTunnelRouteRequest(context()));
    expect(dispatchConnectionDiagnosticRequest(request, owner, &service).error == LocalAgentError::CapabilityUnavailable && service.routes == 1,
        "missing injected read-only route produced an underlay/legacy fallback");
    service.route = LocalAgentTunnelRoute{.selection = {.profileId = OperationId, .deviceId = OtherOperationId,
        .manifestVersion = 42U, .candidateId = JobId}, .interfaceId = 0x100000002ULL,
        .sourceAddresses = {"10.77.0.2"}, .dnsServers = {"10.77.0.1"}};
    const auto response = dispatchConnectionDiagnosticRequest(request, owner, &service);
    const auto decoded = decodeLocalAgentResponse(encodeLocalAgentResponse(response));
    expect(decoded.decoded() && decoded.value->tunnelRoute == service.route && !decoded.value->diagnosticJob &&
        service.starts == 0 && service.polls == 0 && service.cancels == 0, "read-only route leaked into public job DTO or invoked job/control commands");
    service.route->interfaceId = 0U;
    expect(dispatchConnectionDiagnosticRequest(request, owner, &service).error == LocalAgentError::Rejected,
        "unproven read-only binding was published");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"original bounded IPC budget and extreme clocks", [] {
            using Clock = ConnectionDiagnosticIpcBudget::Clock;
            const auto epoch = Clock::time_point{} + std::chrono::seconds{10};
            ConnectionDiagnosticIpcBudget budget(epoch, std::chrono::seconds{5}, std::chrono::seconds{7});
            expect(budget.remaining(epoch) == std::chrono::milliseconds{1000} &&
                budget.remaining(epoch + std::chrono::milliseconds{750}) == std::chrono::milliseconds{250} &&
                budget.remaining(epoch + std::chrono::seconds{1}) == std::chrono::milliseconds::zero(),
                "diagnostic IPC phases reanchored or exceeded the original one-second budget");
            ConnectionDiagnosticIpcBudget maximum(Clock::time_point::max(), std::chrono::seconds{1}, std::chrono::seconds{1});
            expect(maximum.remaining(Clock::time_point::min()) == std::chrono::milliseconds{1000} &&
                maximum.remaining(Clock::time_point::max()) == std::chrono::milliseconds::zero(),
                "extreme IPC clock values overflowed or revived an expired budget");
            ConnectionDiagnosticIpcBudget minimum(Clock::time_point::min(), std::chrono::seconds{1}, std::chrono::seconds{1});
            expect(minimum.remaining(Clock::time_point::min()) == std::chrono::milliseconds{1000},
                "minimum admitted IPC time overflowed");
            ConnectionDiagnosticIpcBudget shorter(epoch, std::chrono::milliseconds{80}, std::chrono::seconds{5});
            expect(shorter.remaining(epoch) == std::chrono::milliseconds{80}, "configured shorter IPC limit was ignored");
        }},
        {"command allocation and opaque request shape", allocationsAndOnlyOpaqueRequestPayloads},
        {"requests reject alternate identity and mutation context", requestsRejectAlternateIdentityAndMutationContext},
        {"capability masks and fixed budgets", capabilityMasksAndFixedBudgetsAreStrict},
        {"exact signed64 native timestamps", exactSigned64StageTimesSurviveCborWithoutReanchor},
        {"positive evidence and temporal order", measuredPositiveEvidenceAndTemporalOrderingAreRequired},
        {"strict diagnostic response CBOR", wireRejectsFloatsExtraFieldsUnknownEnumsAndContradictions},
        {"held actor lifetime key and epoch", actorLifetimeAndEpochPreventCrossProcessAndLogonOwnership},
        {"actor-scoped start poll cancel dispatch", authenticatedDispatchPreservesActorScopedIdempotencyAndCancellation},
        {"unavailable/hostile dispatch no legacy fallback", unavailableAndHostileDispatchNeverFallbackToLegacyControl},
        {"route23 injected read-only fence", route23UsesOnlyInjectedReadOnlyFencedService},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
