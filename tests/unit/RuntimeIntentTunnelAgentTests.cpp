#include "client_runtime/RuntimeIntentTunnelAgent.h"

#include <functional>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using namespace devour::failover;
using devour::client_runtime::RuntimeIntentTunnelAgent;
using devour::client_runtime::RuntimeNativeOutcome;

void require(const bool condition, const char* description)
{
    if (!condition) throw std::runtime_error(description);
}

RuntimeIntentTunnelAgent::Permit permitted(RuntimeIntentTunnelAgent::Completion completion)
{
    return {std::move(completion), [] { return true; }};
}

class NativeBoundaryFake final : public IMultiTunnelAgent {
public:
    std::vector<std::string> events;
    std::function<void()> onPrepare;
    bool throwPrepare{false};
    std::optional<TunnelPrepareResult> prepareResult;
    bool killSwitch{false};
    int localActivationCalls{};
    int adoptionCalls{};
    std::vector<TunnelDescriptor> descriptors{
        {.handle = 42U, .candidateId = "candidate", .state = PathState::Ready},
        {.handle = 43U, .candidateId = "reserve-candidate", .state = PathState::Ready},
    };

    TunnelAgentCapabilities capabilities() const override { return {}; }
    TunnelPrepareResult prepare(const Candidate& candidate) override
    {
        events.push_back("native:prepare");
        if (onPrepare) onPrepare();
        if (throwPrepare) throw std::runtime_error("test_native_prepare");
        if (prepareResult) return *prepareResult;
        descriptors[0].candidateId = candidate.id;
        return TunnelPrepareResult::success(42U, candidate.id);
    }
    StandbySupportStatus standbySupport(const Candidate&) const override
    {
        return {.supported = true, .reason = StandbyUnavailableReason::None};
    }
    TunnelPrepareResult prepareStandby(const Candidate& candidate) override
    {
        events.push_back("native:prepare_standby");
        descriptors[1].candidateId = candidate.id;
        return TunnelPrepareResult::success(43U, candidate.id);
    }
    TunnelPromotionResult promoteStandby(TunnelHandle, TunnelHandle) override
    {
        events.push_back("native:promote_standby");
        return {.promoted = true, .oldActiveRetained = true};
    }
    bool activate(TunnelHandle) override
    {
        events.push_back("native:activate");
        return true;
    }
    std::optional<bool> tryActivateLocally(TunnelHandle) override
    {
        ++localActivationCalls;
        return true;
    }
    void drain(TunnelHandle) override { events.push_back("native:drain"); }
    void destroy(TunnelHandle) override { events.push_back("native:destroy"); }
    bool dropStandby(TunnelHandle) override
    {
        events.push_back("native:drop_standby");
        return true;
    }
    HealthSnapshot health(TunnelHandle) override { return {.engineHealthy = true}; }
    PathState pathState(TunnelHandle) const override { return PathState::Ready; }
    std::vector<TunnelDescriptor> tunnels() const override
    {
        return descriptors;
    }
    std::optional<TunnelHandle> activeTunnel() const override { return 42U; }
    void enableKillSwitch() override
    {
        events.push_back("native:enable_kill_switch");
        killSwitch = true;
    }
    void disableKillSwitch() override
    {
        events.push_back("native:disable_kill_switch");
        killSwitch = false;
    }
    bool isKillSwitchEnabled() const override { return killSwitch; }
    bool adoptServiceOwnedCleanup(bool, bool) override
    {
        ++adoptionCalls;
        return true;
    }
};

Candidate candidate()
{
    return {.id = "candidate", .entryCode = "test", .protocol = "fake"};
}

void allNativeBoundariesHaveBeforeAndAfter()
{
    auto fake = std::make_unique<NativeBoundaryFake>();
    auto* native = fake.get();
    int ownerChecks = 0;
    RuntimeIntentTunnelAgent guarded(std::move(fake),
        [native](const std::string_view boundary, const Candidate* value,
            const bool cleanup) -> RuntimeIntentTunnelAgent::Permit {
            const bool candidateBound = boundary == "prepare" || boundary == "prepare_standby" ||
                boundary == "promote_standby" || boundary == "activate";
            require(candidateBound == (value != nullptr), "candidate binding is exact at target mutation boundary");
            if (boundary == "promote_standby") require(value->id == "reserve-candidate",
                "promotion binds the reserve descriptor identity");
            if (boundary == "activate") require(value->id == "candidate",
                "activation binds the selected descriptor identity");
            const bool expectedCleanup = boundary == "drain" || boundary == "destroy" ||
                boundary == "drop_standby" || boundary == "disable_kill_switch";
            require(cleanup == expectedCleanup, "only teardown is cleanup");
            native->events.push_back("before:" + std::string(boundary));
            return permitted([native, name = std::string(boundary)](const RuntimeNativeOutcome outcome) {
                require(outcome == RuntimeNativeOutcome::Succeeded, "test fake native boundary succeeded");
                native->events.push_back("after:" + name);
                return true;
            });
        }, [&ownerChecks](const std::function<void()>& mutation) {
            ++ownerChecks;
            mutation();
            return true;
        });

    require(guarded.prepare(candidate()).prepared(), "guarded prepare succeeds");
    auto reserve = candidate();
    reserve.id = "reserve-candidate";
    require(guarded.prepareStandby(reserve).prepared(), "guarded standby succeeds");
    require(guarded.promoteStandby(42U, 43U).promoted, "guarded promote succeeds");
    require(guarded.activate(42U), "guarded activation succeeds");
    guarded.enableKillSwitch();
    guarded.drain(42U);
    guarded.destroy(42U);
    require(guarded.dropStandby(43U), "guarded reserve cleanup succeeds");
    guarded.disableKillSwitch();

    require(native->events.size() == 27U, "nine mutation boundaries have three ordered events each");
    require(ownerChecks == 9, "every native mutation also passes the current owner executor");
    for (std::size_t offset = 0; offset < native->events.size(); offset += 3U) {
        const auto name = native->events[offset].substr(7U);
        require(native->events[offset] == "before:" + name, "before event is first");
        require(native->events[offset + 1U] == "native:" + name, "native event is second");
        require(native->events[offset + 2U] == "after:" + name, "completion event is last");
    }
    const auto count = native->events.size();
    require(!guarded.tryActivateLocally(42U).has_value(), "local shortcut is declined");
    require(native->localActivationCalls == 0, "local shortcut cannot bypass fence");
    require(native->events.size() == count, "declining local shortcut has no callbacks or mutation");
}

void deniedStartLeavesCleanupPossible()
{
    auto fake = std::make_unique<NativeBoundaryFake>();
    auto* native = fake.get();
    RuntimeIntentTunnelAgent guarded(std::move(fake),
        [](std::string_view, const Candidate*, const bool cleanup) -> RuntimeIntentTunnelAgent::Permit {
            if (!cleanup) return {};
            // Stop revokes Start but separately admits exact owned cleanup.
            return permitted([](RuntimeNativeOutcome) { return true; });
        });
    require(guarded.prepare(candidate()).errorCode == "runtime_intent_revoked", "denied prepare explains revocation");
    require(guarded.prepareStandby(candidate()).errorCode == "runtime_intent_revoked", "denied standby explains revocation");
    require(!guarded.promoteStandby(42U, 43U).promoted, "denied promotion cannot mutate");
    require(!guarded.activate(42U), "denied activation cannot mutate");
    bool rejected = false;
    try { guarded.enableKillSwitch(); }
    catch (const std::runtime_error& error) { rejected = std::string(error.what()) == "runtime_intent_revoked"; }
    require(rejected, "void native mutation reports rejection");
    require(native->events.empty(), "denied authority performs zero native mutations");
    guarded.drain(42U);
    guarded.destroy(42U);
    require(guarded.dropStandby(43U), "revocation does not prevent native reserve cleanup");
    guarded.disableKillSwitch();
    require(native->events.size() == 4U, "explicitly admitted cleanup remains available after intent revocation");
    require(guarded.health(42U).engineHealthy, "health remains observable without Start");
    require(guarded.pathState(42U) == PathState::Ready, "path query remains observable");
    require(guarded.tunnels().size() == 2U && guarded.activeTunnel() == 42U, "receipt source remains observable");
    require(guarded.standbySupport(candidate()).supported, "capability query remains observable");
    require(guarded.adoptServiceOwnedCleanup(true, true) && native->adoptionCalls == 1,
        "read-only receipt adoption does not mint Start");
    require(!guarded.isKillSwitchEnabled(), "protection query remains observable");
}

void stopDuringPreparePreservesUnknownHandle()
{
    auto fake = std::make_unique<NativeBoundaryFake>();
    auto* native = fake.get();
    bool revoked = false;
    native->onPrepare = [&revoked] { revoked = true; };
    RuntimeIntentTunnelAgent guarded(std::move(fake),
        [&revoked](std::string_view, const Candidate*, bool) -> RuntimeIntentTunnelAgent::Permit {
            if (revoked) return {};
            return permitted([&revoked](RuntimeNativeOutcome) { return !revoked; });
        });
    const auto result = guarded.prepare(candidate());
    require(result.awaitingConfirmation && result.handle == 42U,
        "Stop after native work preserves pending owned handle");
    require(result.candidateId == "candidate" && result.errorCode == "runtime_intent_outcome_unknown",
        "unknown result retains exact candidate binding");
    require(!result.prepared() && !guarded.activate(result.handle), "Stop prevents subsequent activation");
    require(native->events.size() == 1U, "Stop winning after prepare causes no later native mutation");
}

void publicationFailureAndExceptionsAreConservative()
{
    auto fake = std::make_unique<NativeBoundaryFake>();
    auto* native = fake.get();
    std::vector<RuntimeNativeOutcome> outcomes;
    RuntimeIntentTunnelAgent guarded(std::move(fake),
        [&outcomes](std::string_view, const Candidate*, bool) -> RuntimeIntentTunnelAgent::Permit {
            return permitted([&outcomes](const RuntimeNativeOutcome outcome) -> bool {
                outcomes.push_back(outcome);
                throw std::runtime_error("test_ledger_unavailable");
            });
        });
    const auto prepared = guarded.prepare(candidate());
    require(prepared.awaitingConfirmation && prepared.handle == 42U,
        "publication exception cannot erase successful native prepare");
    require(!guarded.activate(42U), "publication exception cannot report activation success");
    const auto promotion = guarded.promoteStandby(42U, 43U);
    require(!promotion.promoted && !promotion.oldActiveRetained && !promotion.protectedTerminal &&
        promotion.errorCode == "runtime_intent_outcome_unknown", "ambiguous promotion invents no terminal proof");
    native->throwPrepare = true;
    bool nativeThrown = false;
    try { (void)guarded.prepare(candidate()); }
    catch (const std::runtime_error& error) { nativeThrown = std::string(error.what()) == "test_native_prepare"; }
    require(nativeThrown, "native exception is retained after ledger completion attempt");
    require(outcomes.size() == 4U && outcomes.back() == RuntimeNativeOutcome::OutcomeUnknown,
        "native exception records uncertain completion");

    auto cleanupFake = std::make_unique<NativeBoundaryFake>();
    auto* cleanupNative = cleanupFake.get();
    RuntimeIntentTunnelAgent cleanup(std::move(cleanupFake),
        [](std::string_view, const Candidate*, bool) -> RuntimeIntentTunnelAgent::Permit {
            throw std::runtime_error("test_storage_unavailable_before");
        });
    require(cleanup.prepare(candidate()).errorCode == "runtime_intent_revoked",
        "unavailable begin fails closed before Start");
    bool cleanupRejected = false;
    try { cleanup.destroy(42U); }
    catch (const std::runtime_error& error) {
        cleanupRejected = std::string(error.what()) == "runtime_intent_revoked";
    }
    require(cleanupRejected && cleanupNative->events.empty(),
        "unavailable storage cannot grant native cleanup authority");
}

void lostOwnerAndMissingPermitsBlockEveryMutation()
{
    auto fake = std::make_unique<NativeBoundaryFake>();
    auto* native = fake.get();
    std::vector<RuntimeNativeOutcome> completions;
    int ownerChecks = 0;
    RuntimeIntentTunnelAgent guarded(std::move(fake),
        [&completions](std::string_view, const Candidate*, bool) -> RuntimeIntentTunnelAgent::Permit {
            return permitted([&completions](const RuntimeNativeOutcome outcome) {
                completions.push_back(outcome);
                return true;
            });
        }, [&ownerChecks](const std::function<void()>&) {
            ++ownerChecks;
            return false;
        });
    require(guarded.prepare(candidate()).errorCode == "runtime_intent_revoked", "lost owner blocks prepare");
    require(guarded.prepareStandby(candidate()).errorCode == "runtime_intent_revoked", "lost owner blocks standby");
    require(guarded.promoteStandby(42U, 43U).errorCode == "runtime_intent_revoked", "lost owner blocks promotion");
    require(!guarded.activate(42U) && !guarded.dropStandby(43U), "lost owner blocks activation and reserve cleanup");
    const auto expectRevoked = [](const std::function<void()>& mutation) {
        bool rejected = false;
        try { mutation(); }
        catch (const std::runtime_error& error) {
            rejected = std::string(error.what()) == "runtime_intent_revoked";
        }
        require(rejected, "void native mutation rejects lost authority");
    };
    expectRevoked([&] { guarded.enableKillSwitch(); });
    expectRevoked([&] { guarded.drain(42U); });
    expectRevoked([&] { guarded.destroy(42U); });
    expectRevoked([&] { guarded.disableKillSwitch(); });
    require(native->events.empty() && ownerChecks == 9 && completions.size() == 9U,
        "all nine mutation boundaries refuse lost owner before native invocation");
    for (const auto completed : completions) require(completed == RuntimeNativeOutcome::Failed,
        "owner-refused mutation proves no native invocation");

    auto deniedFake = std::make_unique<NativeBoundaryFake>();
    auto* deniedNative = deniedFake.get();
    RuntimeIntentTunnelAgent denied(std::move(deniedFake), {});
    expectRevoked([&] { denied.drain(42U); });
    expectRevoked([&] { denied.destroy(42U); });
    expectRevoked([&] { denied.disableKillSwitch(); });
    require(!denied.dropStandby(43U) && deniedNative->events.empty(),
        "cleanup cannot bypass a missing durable permit");

    auto inFlightFake = std::make_unique<NativeBoundaryFake>();
    RuntimeIntentTunnelAgent inFlight(std::move(inFlightFake),
        [](std::string_view, const Candidate*, bool) -> RuntimeIntentTunnelAgent::Permit {
            return permitted([](RuntimeNativeOutcome) { return true; });
        }, [](const std::function<void()>& mutation) {
            mutation();
            return false;
        });
    const auto unknown = inFlight.prepare(candidate());
    require(unknown.handle == 42U && unknown.awaitingConfirmation &&
        unknown.errorCode == "runtime_intent_outcome_unknown",
        "owner revoked during native work preserves unknown handle even if ledger completion succeeds");
}

void definitiveRefusalPermitsNextCandidateButUnknownFreezes()
{
    auto fake = std::make_unique<NativeBoundaryFake>();
    auto* native = fake.get();
    std::vector<RuntimeNativeOutcome> outcomes;
    bool operationMayContinue = true;
    RuntimeIntentTunnelAgent guarded(std::move(fake),
        [&operationMayContinue, &outcomes](std::string_view, const Candidate*, bool)
            -> RuntimeIntentTunnelAgent::Permit {
            if (!operationMayContinue) return {};
            return permitted([&operationMayContinue, &outcomes](const RuntimeNativeOutcome outcome) {
                outcomes.push_back(outcome);
                operationMayContinue = outcome != RuntimeNativeOutcome::OutcomeUnknown;
                return true;
            });
        });
    native->prepareResult = TunnelPrepareResult::failure("engine_start_failure");
    const auto failed = guarded.prepare(candidate());
    require(!failed.awaitingConfirmation && failed.handle == InvalidTunnelHandle &&
        failed.errorCode == "engine_start_failure" && outcomes.back() == RuntimeNativeOutcome::Failed,
        "explicit native refusal is a proven failed attempt");
    auto next = candidate();
    next.id = "next-candidate";
    native->prepareResult.reset();
    const auto succeeded = guarded.prepare(next);
    require(succeeded.prepared() && succeeded.candidateId == next.id &&
        outcomes.back() == RuntimeNativeOutcome::Succeeded && native->events.size() == 2U,
        "confirmed first refusal preserves existing operation authority for next candidate");

    const std::vector<std::string> terminalErrors{
        "configuration_failure", "unsupported_protocol", "invalid_configuration", "connect_failed"};
    for (const auto& error : terminalErrors) {
        native->prepareResult = TunnelPrepareResult::failure(error);
        const auto result = guarded.prepare(candidate());
        require(!result.awaitingConfirmation && result.errorCode == error &&
            outcomes.back() == RuntimeNativeOutcome::Failed,
            "known terminal refusal remains eligible for automatic candidate selection");
    }

    const std::vector<TunnelPrepareResult> ambiguous{
        TunnelPrepareResult::failure("service_unavailable"),
        TunnelPrepareResult::failure("unavailable"),
        TunnelPrepareResult::failure("timeout"),
        TunnelPrepareResult::failure("no_reply"),
        TunnelPrepareResult::failure("unrecognized_failure"),
        TunnelPrepareResult::pending(42U, "original-candidate", "engine_start_failure"),
        {.handle = 43U, .errorCode = "invalid_configuration", .candidateId = "owned-candidate"},
    };
    for (const auto& nativeResult : ambiguous) {
        operationMayContinue = true;
        native->prepareResult = nativeResult;
        const auto result = guarded.prepare(candidate());
        require(result.awaitingConfirmation && result.errorCode == "runtime_intent_outcome_unknown" &&
            result.handle == nativeResult.handle && outcomes.back() == RuntimeNativeOutcome::OutcomeUnknown,
            "transport uncertainty and retained handles are never definitive refusals");
        if (!nativeResult.candidateId.empty()) {
            require(result.candidateId == nativeResult.candidateId,
                "unknown prepare retains original operation candidate identity");
        }
        const auto beforeReplay = native->events.size();
        require(guarded.prepare(next).errorCode == "runtime_intent_revoked" &&
            native->events.size() == beforeReplay,
            "unknown outcome freezes automatic replay before another native candidate");
    }
}

void targetHintsAreExactAndRechecked()
{
    auto fake = std::make_unique<NativeBoundaryFake>();
    auto* native = fake.get();
    std::vector<std::string> hints;
    RuntimeIntentTunnelAgent guarded(std::move(fake),
        [&hints](const std::string_view boundary, const Candidate* value, bool)
            -> RuntimeIntentTunnelAgent::Permit {
            require(value && value->protocol.empty() && value->entryCode.empty(),
                "target hint carries only observed identity for signed parent resolution");
            hints.push_back(std::string(boundary) + ":" + value->id);
            return permitted([](RuntimeNativeOutcome) { return true; });
        });
    require(guarded.promoteStandby(42U, 43U).promoted && guarded.activate(43U),
        "existing reserve target may be promoted or activated");
    require(hints == std::vector<std::string>{"promote_standby:reserve-candidate", "activate:reserve-candidate"},
        "both activation paths expose the exact target identity");
    native->events.clear();
    hints.clear();
    require(!guarded.promoteStandby(42U, 99U).promoted && !guarded.activate(99U) &&
        !guarded.promoteStandby(42U, InvalidTunnelHandle).promoted,
        "missing target handles refuse mutation");
    native->descriptors.push_back(native->descriptors[1]);
    require(!guarded.promoteStandby(42U, 43U).promoted && !guarded.activate(43U),
        "duplicate target handles refuse ambiguous identity");
    native->descriptors.pop_back();
    native->descriptors[1].candidateId.clear();
    require(!guarded.promoteStandby(42U, 43U).promoted && !guarded.activate(43U),
        "empty target identity refuses mutation");
    require(hints.empty() && native->events.empty(),
        "invalid target cannot fabricate a candidate or begin native mutation");

    auto changedFake = std::make_unique<NativeBoundaryFake>();
    auto* changed = changedFake.get();
    std::vector<RuntimeNativeOutcome> completions;
    RuntimeIntentTunnelAgent changedTarget(std::move(changedFake),
        [&completions](std::string_view, const Candidate*, bool) -> RuntimeIntentTunnelAgent::Permit {
            return permitted([&completions](RuntimeNativeOutcome outcome) {
                completions.push_back(outcome);
                return true;
            });
        }, [changed](const std::function<void()>& mutation) {
            changed->descriptors[1].candidateId = "changed-before-native";
            mutation();
            return true;
        });
    require(!changedTarget.promoteStandby(42U, 43U).promoted && changed->events.empty() &&
        completions == std::vector<RuntimeNativeOutcome>{RuntimeNativeOutcome::Failed},
        "target identity changed after Begin is refused again inside owner execution");
}

void capturedPermitIsCheckedInsideOwnerExecution()
{
    auto fake = std::make_unique<NativeBoundaryFake>();
    auto* native = fake.get();
    std::uint64_t sequence = 1U;
    int checked = 0;
    bool ownerHeld = false;
    std::vector<RuntimeNativeOutcome> completions;
    RuntimeIntentTunnelAgent guarded(std::move(fake),
        [&](std::string_view, const Candidate*, bool) -> RuntimeIntentTunnelAgent::Permit {
            const auto capturedSequence = sequence;
            return {
                [&](const RuntimeNativeOutcome outcome) { completions.push_back(outcome); return true; },
                [&, capturedSequence] {
                    require(ownerHeld, "captured permit check runs inside owner executor");
                    ++checked;
                    return capturedSequence == sequence;
                },
            };
        }, [&](const std::function<void()>& mutation) {
            ++sequence; // A newer boundary invalidated this immutable permit.
            ownerHeld = true;
            mutation();
            ownerHeld = false;
            return true;
        });
    require(guarded.prepare(candidate()).errorCode == "runtime_intent_revoked" &&
        guarded.prepareStandby(candidate()).errorCode == "runtime_intent_revoked" &&
        !guarded.promoteStandby(42U, 43U).promoted && !guarded.activate(42U) &&
        !guarded.dropStandby(43U), "stale captured permit refuses value-returning native mutations");
    const std::vector<std::function<void()>> cleanup{
        [&] { guarded.enableKillSwitch(); }, [&] { guarded.drain(42U); },
        [&] { guarded.destroy(42U); }, [&] { guarded.disableKillSwitch(); },
    };
    for (const auto& mutation : cleanup) {
        bool refused = false;
        try { mutation(); }
        catch (const std::runtime_error& error) { refused = std::string(error.what()) == "runtime_intent_revoked"; }
        require(refused, "stale captured permit refuses void native mutation");
    }
    require(checked == 9 && native->events.empty() && completions.size() == 9U,
        "every native boundary checks its immutable permit after acquiring owner");
    for (const auto outcome : completions) require(outcome == RuntimeNativeOutcome::Failed,
        "stale pre-native permit publishes proof of no native invocation");

    auto incompleteFake = std::make_unique<NativeBoundaryFake>();
    auto* incompleteNative = incompleteFake.get();
    RuntimeIntentTunnelAgent incomplete(std::move(incompleteFake),
        [](std::string_view, const Candidate*, bool) -> RuntimeIntentTunnelAgent::Permit {
            return {[](RuntimeNativeOutcome) { return true; }, {}};
        });
    require(incomplete.prepare(candidate()).errorCode == "runtime_intent_revoked" &&
        incompleteNative->events.empty(), "completion without captured current check is not native authority");
}
} // namespace

// Called from the exact A4 ownership/Stop gate; no extra CTest registration.
void runRuntimeIntentTunnelAgentTests()
{
    allNativeBoundariesHaveBeforeAndAfter();
    deniedStartLeavesCleanupPossible();
    stopDuringPreparePreservesUnknownHandle();
    publicationFailureAndExceptionsAreConservative();
    lostOwnerAndMissingPermitsBlockEveryMutation();
    definitiveRefusalPermitsNextCandidateButUnknownFreezes();
    targetHintsAreExactAndRechecked();
    capturedPermitIsCheckedInsideOwnerExecution();
}
