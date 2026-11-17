#include "app/ProtectionController.h"

#include <QCoreApplication>
#include <QString>

#include <chrono>
#include <cstdlib>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using namespace std::chrono_literals;
using namespace devour::app;
using Operation = devour::agent::ProtectionOperation;
using Mutation = devour::agent::ProtectionMutation;
using Observation = devour::agent::ProtectionObservation;
using Mode = devour::agent::protection::ProtectionMode;
using Phase = devour::agent::protection::ProtectionPhase;
using Error = devour::agent::protection::ProtectionError;

void expect(const bool condition, const std::string& message)
{ if (!condition) throw std::runtime_error(message); }

devour::agent::protection::SessionId session(const std::uint8_t seed = 40U)
{
    devour::agent::protection::SessionId value{};
    for (std::size_t index = 0U; index < value.size(); ++index) value[index] = static_cast<std::uint8_t>(seed + index + 1U);
    return value;
}

devour::agent::ProtectionSnapshot snapshot(Phase phase = Phase::OnlineProtected, Mode mode = Mode::Normal,
    std::uint64_t generation = 7U)
{
    devour::agent::ProtectionSnapshot value;
    value.available = true;
    value.mode = mode;
    value.phase = phase;
    value.generation = {.machineSessionId = session(), .value = generation};
    value.capabilities = {.status = true, .mode = true, .normalPause = true, .strictPause = false,
        .ownerReattach = true, .guardedEngineAvailable = true};
    value.observed = Observation::Protected;
    value.error = Error::None;
    return value;
}

struct MutationCall {
    Operation operation{Operation::SetMode};
    Mutation mutation{};
    QString key;
    quint64 context{0U};
    quint64 sequence{0U};
};

struct Harness {
    std::chrono::steady_clock::time_point now{1000s};
    ProtectionController controller;
    std::vector<std::pair<quint64, quint64>> status;
    std::vector<MutationCall> mutations;
    bool throwClock{false};
    int changed{0};

    Harness() : controller(ProtectionControllerOptions{.steadyNow = [this] { if (throwClock) throw std::runtime_error("clock"); return now; }})
    {
        QObject::connect(&controller, &ProtectionController::statusRequested,
            [&](quint64 context, quint64 sequence) { status.push_back({context, sequence}); });
        QObject::connect(&controller, &ProtectionController::mutationRequested,
            [&](Operation operation, Mutation mutation, QString key, quint64 context, quint64 sequence) {
                mutations.push_back(MutationCall{operation, mutation, std::move(key), context, sequence});
            });
        QObject::connect(&controller, &ProtectionController::changed, [&] { ++changed; });
    }

    void context(quint64 value = 1U, bool connect = true, bool pause = true, bool strict = true)
    { controller.setContext(value, connect, pause, strict); }

    void publish(devour::agent::ProtectionSnapshot value = snapshot(), quint64 contextValue = 1U, quint64 sequence = 1U)
    { controller.applyStatus(value, contextValue, sequence); }
};

quint64 revisionOf(const ProtectionController& controller)
{
    return controller.consentRevision().toULongLong();
}

void expectRevisionAdvanced(const ProtectionController& controller, const quint64 previous, const std::string& message)
{
    expect(revisionOf(controller) > previous, message);
}

void consentRevisionPreservesReadOnlyRefreshAndTracksAuthorityTransitions()
{
    Harness h;
    const auto initial = revisionOf(h.controller);
    h.context(1U, true, true, true);
    expectRevisionAdvanced(h.controller, initial, "context did not advance consent revision");
    h.publish(snapshot(), 1U, 0U);
    auto stable = revisionOf(h.controller);
    expect(h.controller.refreshStatus(), "read-only refresh rejected");
    expect(revisionOf(h.controller) == stable, "refresh changed consent revision before reply");
    expect(h.controller.applyStatus(snapshot(), 1U, h.status.back().second), "unchanged refresh reply rejected");
    expect(revisionOf(h.controller) == stable, "unchanged status refresh changed consent revision");
    h.context(1U, true, false, true);
    expectRevisionAdvanced(h.controller, stable, "policy transition did not advance consent revision");
    stable = revisionOf(h.controller);
    h.publish(snapshot(Phase::OnlineProtected, Mode::Strict, 7U), 1U, 20U);
    expectRevisionAdvanced(h.controller, stable, "mode transition did not advance consent revision");
    stable = revisionOf(h.controller);
    h.publish(snapshot(Phase::PausedOpen, Mode::Strict, 7U), 1U, 21U);
    expectRevisionAdvanced(h.controller, stable, "phase transition did not advance consent revision");
    stable = revisionOf(h.controller);
    h.publish(snapshot(Phase::PausedOpen, Mode::Strict, 8U), 1U, 22U);
    expectRevisionAdvanced(h.controller, stable, "generation transition did not advance consent revision");
    stable = revisionOf(h.controller);
    h.context(2U, true, false, true);
    expectRevisionAdvanced(h.controller, stable, "account context transition did not advance consent revision");
    expect(!h.controller.available() && !h.controller.generationValue().isValid(), "context transition retained old protected status");
}

void invalidSnapshotsFailClosedAndAdvanceConsentRevision()
{
    Harness h;
    h.context();
    h.publish(snapshot(), 1U, 10U);
    const auto stable = revisionOf(h.controller);
    auto invalid = snapshot(Phase::OnlineProtected, Mode::Normal, 9U);
    invalid.observed = Observation::Open;
    expect(h.controller.applyStatus(invalid, 1U, 11U), "invalid status publication was not acknowledged");
    expectRevisionAdvanced(h.controller, stable, "invalid status did not advance consent revision to clear consent");
    expect(!h.controller.available() && !h.controller.pauseAllowed() && !h.controller.releaseAllowed(),
        "invalid status did not fail closed");
    expect(!h.controller.generationValue().isValid() && h.controller.errorMessage().contains(QStringLiteral("недоступ")),
        "invalid status retained generation or failed to show unavailable error");
}

void recoveryUnknownObservationNeverClaimsProtected()
{
    Harness h;
    h.context();
    auto value = snapshot(Phase::RecoveryProtected, Mode::LegacyProtected);
    value.observed = Observation::Unknown;
    value.error = Error::RecoveryRequired;
    h.publish(value);
    expect(h.controller.available() && h.controller.phase() == "recovery_protected", "recovery status was not projected");
    expect(!h.controller.protectedObserved(), "unknown recovery observation claimed protected guard");
}

void duplicateAndLowerResponsesCannotAlterUiOrConsentRevision()
{
    Harness h;
    h.context();
    h.publish(snapshot(Phase::OnlineProtected, Mode::Normal, 7U), 1U, 10U);
    const auto stable = revisionOf(h.controller);
    const auto phase = h.controller.phase();
    const auto mode = h.controller.mode();
    const auto generation = h.controller.generationValue().toULongLong();
    auto stale = snapshot(Phase::DisconnectedProtected, Mode::Strict, 8U);
    expect(!h.controller.applyStatus(stale, 1U, 10U), "duplicate response sequence accepted");
    expect(!h.controller.applyStatus(stale, 1U, 9U), "lower response sequence accepted");
    expect(revisionOf(h.controller) == stable && h.controller.phase() == phase && h.controller.mode() == mode &&
            h.controller.generationValue().toULongLong() == generation && h.controller.available(),
        "duplicate/lower response altered the UI projection");
}

void throwingAndExtremeMonotonicClockFreshnessFailsClosed()
{
    Harness throwing;
    throwing.context();
    throwing.publish(snapshot());
    throwing.throwClock = true;
    expect(!throwing.controller.available() && !throwing.controller.pauseAllowed() &&
            throwing.controller.errorMessage().contains(QStringLiteral("устарело")),
        "throwing monotonic clock did not fail closed");

    Harness extreme;
    extreme.now = std::chrono::steady_clock::time_point::max() - 1s;
    extreme.context();
    extreme.publish(snapshot());
    expect(!extreme.controller.available() && !extreme.controller.releaseAllowed() &&
            extreme.controller.errorMessage().contains(QStringLiteral("устарело")),
        "extreme monotonic clock anchor did not fail closed");
}

void noAutomaticActionOnConstructionContextOrStatus()
{
    Harness h;
    expect(h.status.empty() && h.mutations.empty(), "construction emitted service action");
    h.context();
    h.publish();
    expect(h.status.empty() && h.mutations.empty(), "setContext/applyStatus emitted service action");
    expect(h.controller.available() && h.controller.mode() == "normal" && h.controller.phase() == "online_protected",
        "fresh service status was not projected");
    expect(h.controller.generationValue().toULongLong() == 7ULL, "generation value projection lost exact service generation");
    expect(h.controller.errorMessage().isEmpty(), "successful status showed an error");
}

void explicitRefreshIsReadOnlyAndBusyIsSingleOutstanding()
{
    Harness h;
    h.context(9U);
    expect(h.controller.refreshStatus(), "explicit refresh rejected");
    expect(h.status.size() == 1U && h.status[0].first == 9U && h.status[0].second == 1U,
        "refresh did not emit current context/sequence");
    expect(h.controller.refreshing() && !h.controller.busy() && !h.controller.refreshStatus(),
        "read-only polling changed mutation busy state or allowed a second status request");
    h.controller.statusReplyFailed(9U, 1U);
    expect(!h.controller.refreshing() && !h.controller.busy() && h.controller.errorMessage().contains(QStringLiteral("Не удалось")),
        "status failure did not clear busy with RU error");
}

void periodicStatusKeepsStableProjectionAndActionAvailability()
{
    Harness h;
    h.context();
    h.publish(snapshot(Phase::OnlineProtected, Mode::Strict), 1U, 1U);
    const auto consent = revisionOf(h.controller);
    const auto changes = h.changed;
    h.context();
    expect(h.changed == changes, "unchanged poll context emitted a synthetic transition");
    for (int poll = 0; poll < 6; ++poll) {
        h.now += 1s;
        expect(h.controller.refreshStatus(), "periodic read was not issued");
        const auto request = h.status.back();
        expect(h.controller.refreshing() && !h.controller.busy() && h.controller.available() &&
            h.controller.mode() == "strict" && h.controller.phase() == "online_protected" &&
            h.controller.protectedObserved() && h.controller.strictModeAllowed() &&
            h.controller.releaseAllowed() && h.controller.reattachAllowed() &&
            h.controller.errorMessage().isEmpty() && revisionOf(h.controller) == consent,
            "an in-flight read toggled known protection state, controls or consent");
        expect(!h.controller.refreshStatus(), "an in-flight read was duplicated");
        expect(h.controller.applyStatus(snapshot(Phase::OnlineProtected, Mode::Strict),
            request.first, request.second), "periodic read response was not applied");
        expect(!h.controller.refreshing() && !h.controller.busy() && h.controller.available() &&
            revisionOf(h.controller) == consent && h.mutations.empty(),
            "unchanged polling changed consent, availability or issued a mutation");
    }
}

void explicitMutationSupersedesReadWithoutAcceptingItsDelayedReply()
{
    Harness h;
    h.context();
    h.publish(snapshot(), 1U, 1U);
    expect(h.controller.refreshStatus(), "read did not start before explicit action");
    const auto read = h.status.back();
    expect(h.controller.requestMode(true), "an explicit action was ignored during a read-only poll");
    const auto mutation = h.mutations.back();
    expect(h.controller.busy() && !h.controller.refreshing() && mutation.sequence > read.second &&
        mutation.mutation.expected.value == 7U && !h.controller.refreshStatus(),
        "mutation/read ordering lost sequence fencing or original expected generation");
    expect(!h.controller.applyStatus(snapshot(), read.first, read.second) &&
        h.controller.busy() && h.controller.mode() == "normal",
        "the superseded read overwrote an outstanding explicit mutation");
    expect(h.controller.applyStatus(snapshot(Phase::OnlineProtected, Mode::Strict, 8U),
        mutation.context, mutation.sequence) && !h.controller.busy() &&
        h.controller.mode() == "strict" && h.controller.generationValue().toULongLong() == 8U,
        "the authoritative explicit mutation result was lost");
}

void failedReadRetainsLastKnownPresentationButRevokesCommandEligibility()
{
    Harness h;
    h.context();
    h.publish(snapshot(Phase::OnlineProtected, Mode::Strict), 1U, 1U);
    expect(h.controller.requestMode(true), "prior mutation was not recorded");
    const auto savedMutation = h.mutations.back();
    h.publish(snapshot(Phase::OnlineProtected, Mode::Strict, 8U), 1U, savedMutation.sequence);
    expect(h.controller.refreshStatus(), "read did not start before transport failure");
    const auto read = h.status.back();
    expect(h.controller.applyStatus({}, read.first, read.second), "transport failure was not acknowledged");
    expect(!h.controller.available() && !h.controller.refreshing() && !h.controller.busy() &&
        h.controller.mode() == "strict" && h.controller.phase() == "online_protected" &&
        !h.controller.strictModeAllowed() && !h.controller.releaseAllowed() &&
        !h.controller.reattachAllowed() && !h.controller.requestMode(false) &&
        !h.controller.requestRelease() && !h.controller.requestReattach() &&
        !h.controller.retryLastMutation() && h.mutations.size() == 1U,
        "a failed read reset mode/phase or retained mutation authority");
    expect(!h.controller.applyStatus(snapshot(Phase::RecoveryProtected), read.first, read.second),
        "a duplicate failed-read sequence manufactured a recovery state");
    expect(h.controller.refreshStatus(), "failed read blocked a later retry");
    const auto retry = h.status.back();
    expect(h.controller.applyStatus(snapshot(Phase::OnlineProtected, Mode::Strict, 8U), retry.first, retry.second) &&
        h.controller.available() && h.controller.mode() == "strict" && h.controller.strictModeAllowed() &&
        h.controller.errorMessage().isEmpty(), "successful status did not restore authenticated command eligibility");
    h.now += 4s;
    expect(!h.controller.available() && !h.controller.retryLastMutation() && h.mutations.size() == 1U,
        "an expired observation allowed the saved mutation to bypass fresh status");
    expect(h.controller.refreshStatus(), "stale observation blocked read-only revalidation");
    const auto freshRead = h.status.back();
    expect(h.controller.applyStatus(snapshot(Phase::OnlineProtected, Mode::Strict, 8U),
        freshRead.first, freshRead.second) && h.controller.retryLastMutation(),
        "saved mutation did not become retryable after fresh authenticated status");
    const auto retriedMutation = h.mutations.back();
    expect(h.mutations.size() == 2U && retriedMutation.operation == savedMutation.operation &&
        retriedMutation.key == savedMutation.key &&
        retriedMutation.mutation.expected == savedMutation.mutation.expected,
        "fresh-status retry changed the saved generation or idempotency key");
}

void technicalFailureDetailsStayOutOfPublicProtectionMessages()
{
    for (const auto error : {Error::StaleGeneration, Error::IdempotencyConflict,
        Error::NativeStageMismatch, Error::CodecInvalid, Error::Overflow}) {
        Harness h;
        h.context();
        auto value = snapshot(Phase::RecoveryProtected);
        value.error = error;
        h.publish(value);
        expect(h.controller.errorMessage() == QStringLiteral("Protection could not be updated. Try again."),
            "internal protection details escaped into the user-facing message");
    }
}

void pauseRequiresConsentExactDurationNormalFreshOnline()
{
    Harness h;
    h.context();
    h.publish(snapshot());
    expect(h.controller.pauseAllowed(), "online normal fresh pause not allowed");
    expect(!h.controller.requestPause(300, false), "pause accepted without explicit consent");
    expect(!h.controller.requestPause(301, true), "pause accepted noncanonical duration");
    auto strict = snapshot(Phase::OnlineProtected, Mode::Strict);
    h.publish(strict, 1U, 2U);
    expect(!h.controller.pauseAllowed() && !h.controller.requestPause(300, true), "strict pause was available");
    h.publish(snapshot(), 1U, 3U);
    expect(h.controller.requestPause(900, true), "canonical consented pause rejected");
    expect(h.mutations.size() == 1U && h.mutations[0].operation == Operation::Pause &&
        h.mutations[0].mutation.pauseSeconds == 900U && h.mutations[0].mutation.expected.value == 7U,
        "pause mutation lost duration or expected generation");
}

void policyBlocksStrictAndPauseButNeverAuthenticatedRelease()
{
    Harness h;
    h.context(1U, false, false, false);
    h.publish(snapshot());
    expect(!h.controller.pauseAllowed() && !h.controller.strictModeAllowed() && !h.controller.resumeAllowed(),
        "policy denied actions were still available");
    expect(h.controller.releaseAllowed(), "release depended on connect/pause policy");
    Harness idle;
    idle.context(2U, false, false, false);
    idle.publish(snapshot(Phase::IdleOpen), 2U, 1U);
    expect(idle.controller.releaseAllowed(), "release depended on protected phase despite current generation");
    expect(h.controller.requestRelease(), "authenticated release was blocked by policy");
    expect(h.mutations.size() == 1U && h.mutations[0].operation == Operation::Release &&
        h.mutations[0].mutation.expected.value == 7U && !h.mutations[0].key.isEmpty(),
        "release mutation missing expected generation or opaque key");
}


void strictModePolicyAndCapabilityGateMutation()
{
    Harness denied;
    denied.context(1U, true, true, false);
    denied.publish(snapshot());
    expect(!denied.controller.strictModeAllowed() && !denied.controller.requestMode(true),
        "strict mode ignored policy denial");

    Harness allowed;
    allowed.context(2U, true, true, true);
    allowed.publish(snapshot(), 2U, 1U);
    expect(allowed.controller.strictModeAllowed() && allowed.controller.requestMode(true),
        "strict mode policy/capability did not emit mutation");
    expect(allowed.mutations.size() == 1U && allowed.mutations[0].operation == Operation::SetMode &&
        allowed.mutations[0].mutation.mode == Mode::Strict && allowed.mutations[0].mutation.expected.value == 7U,
        "strict mode mutation lost mode or generation");
}

void staleFenceSequenceAndClockRollbackCannotAlterNewFence()
{
    Harness h;
    h.context(1U);
    h.publish(snapshot(Phase::OnlineProtected, Mode::Normal, 7U), 1U, 10U);
    expect(h.controller.generationValue().toULongLong() == 7ULL, "initial status rejected");
    h.publish(snapshot(Phase::DisconnectedProtected, Mode::Strict, 8U), 1U, 9U);
    expect(h.controller.generationValue().toULongLong() == 7ULL && h.controller.mode() == "normal",
        "older sequence overwrote newer status");
    h.context(2U);
    h.publish(snapshot(Phase::DisconnectedProtected, Mode::Strict, 8U), 1U, 11U);
    expect(!h.controller.available() && !h.controller.generationValue().isValid(),
        "old context reply altered new fence");
    h.publish(snapshot(Phase::OnlineProtected, Mode::Normal, 9U), 2U, 12U);
    expect(h.controller.available() && h.controller.generationValue().toULongLong() == 9ULL,
        "new context status rejected");
    h.now -= 1s;
    expect(!h.controller.available() && !h.controller.pauseAllowed() && h.controller.errorMessage().contains(QStringLiteral("устарело")),
        "clock rollback did not stale the status");
}

void allThreeModesUseAuthenticatedGenerationFencedMutations()
{
    Harness initial;
    expect(initial.controller.mode() == "no_blocking" && !initial.controller.modeChangeAllowed(),
        "unknown initial status did not display the non-blocking default without authority");
    for (const auto& [code, requested] : std::vector<std::pair<QString, Mode>>{
        {QStringLiteral("no_blocking"), Mode::NoBlocking},
        {QStringLiteral("normal"), Mode::Normal},
        {QStringLiteral("strict"), Mode::Strict}}) {
        Harness h;
        h.context();
        h.publish(snapshot(Phase::OnlineProtected, Mode::Strict));
        expect(h.controller.modeChangeAllowed() && h.controller.requestProtectionMode(code),
            "explicit three-way protection choice was refused");
        expect(h.mutations.size() == 1U && h.mutations[0].operation == Operation::SetMode &&
            h.mutations[0].mutation.mode == requested && h.mutations[0].mutation.expected.value == 7U &&
            !h.mutations[0].key.isEmpty() && h.controller.mode() == "strict",
            "mode choice bypassed authenticated mutation or optimistically changed presentation");
        auto accepted = snapshot(Phase::OnlineProtected, requested, 8U);
        if (requested == Mode::NoBlocking) accepted.observed = Observation::Open;
        expect(h.controller.applyStatus(accepted, h.mutations[0].context, h.mutations[0].sequence) &&
            h.controller.mode() == code && !h.controller.busy(),
            "authenticated agent reply did not select the new protection mode");
    }

    Harness denied;
    denied.context(1U, false, false, false);
    denied.publish(snapshot(Phase::SafeModeProtected, Mode::Strict));
    expect(denied.controller.modeChangeAllowed() &&
        !denied.controller.requestProtectionMode(QStringLiteral("strict")) &&
        !denied.controller.requestProtectionMode(QStringLiteral("normal")) &&
        !denied.controller.requestProtectionMode(QStringLiteral("unknown")) &&
        denied.controller.requestProtectionMode(QStringLiteral("no_blocking")),
        "safe mode or policy denial blocked the explicit choice to stop blocking internet");
    expect(denied.mutations.size() == 1U && denied.mutations[0].mutation.mode == Mode::NoBlocking,
        "recovery emitted an unexpected operation instead of the non-blocking mode");
}

void staleConnectObservationAllowsOnlyBoundedAuthenticatedDisable()
{
    Harness h;
    h.context();
    h.publish(snapshot(Phase::ConnectingProtected, Mode::Normal, 7U));
    h.now += 4s;
    expect(!h.controller.available() && !h.controller.modeChangeAllowed() &&
        h.controller.disableBlockingAllowed() &&
        !h.controller.requestProtectionMode(QStringLiteral("normal")) &&
        !h.controller.requestProtectionMode(QStringLiteral("strict")) &&
        h.controller.requestProtectionMode(QStringLiteral("no_blocking")),
        "slow connect removed the explicit ability to disable blocking or relaxed enabling guards");
    expect(h.mutations.size() == 1U && h.mutations[0].mutation.expected.value == 7U,
        "last authenticated generation was bypassed before the service checked it");
    const auto first = h.mutations.front();
    auto refused = snapshot(Phase::ConnectingProtected, Mode::Normal, 9U);
    refused.error = Error::StaleGeneration;
    expect(h.controller.applyStatus(refused, first.context, first.sequence),
        "authenticated stale-generation reply was not applied");
    expect(h.mutations.size() == 2U && h.controller.busy() &&
        h.mutations[1].mutation.mode == Mode::NoBlocking &&
        h.mutations[1].mutation.expected.value == 9U && h.mutations[1].key != first.key,
        "explicit disable did not get one renewed generation and a new idempotency key");
    const auto renewed = h.mutations.back();
    refused.generation.value = 10U;
    expect(h.controller.applyStatus(refused, renewed.context, renewed.sequence) &&
        !h.controller.busy() && h.mutations.size() == 2U,
        "repeated generation changes created a retry storm");
    h.context(2U);
    expect(!h.controller.disableBlockingAllowed() &&
        !h.controller.requestProtectionMode(QStringLiteral("no_blocking")) && h.mutations.size() == 2U,
        "a previous account/context's last observation authorized a new mutation");
}

void serviceRemainingIsNotLocallyCountedDown()
{
    Harness h;
    h.context();
    auto paused = snapshot(Phase::PausedOpen);
    paused.remainingPauseSeconds = 900U;
    h.publish(paused);
    expect(h.controller.remainingPauseSeconds() == 900, "service remaining seconds not shown");
    h.now += 2s;
    expect(h.controller.remainingPauseSeconds() == 900, "controller locally counted down remaining seconds");
    h.now += 2s;
    expect(!h.controller.available() && h.controller.remainingPauseSeconds() == 0,
        "stale pause remained fresh beyond 3 seconds");
}

void retryLastMutationKeepsExpectedAndIdempotencyKey()
{
    Harness h;
    h.context();
    h.publish(snapshot());
    expect(h.controller.requestRelease(), "release rejected");
    const auto first = h.mutations.back();
    auto after = snapshot(Phase::RecoveryProtected);
    after.error = Error::RecoveryRequired;
    h.publish(after, 1U, first.sequence);
    expect(!h.controller.busy(), "status reply did not clear mutation busy");
    expect(h.controller.retryLastMutation(), "retry rejected");
    const auto retry = h.mutations.back();
    expect(retry.operation == first.operation && retry.key == first.key &&
        retry.mutation.expected.value == first.mutation.expected.value && retry.sequence > first.sequence,
        "retry changed idempotency key or expected generation");
}

void safeModeBlocksPauseResumeStrictButAllowsReleaseAndReattach()
{
    Harness h;
    h.context(1U, true, true, true);
    auto safe = snapshot(Phase::SafeModeProtected, Mode::Strict);
    safe.capabilities.ownerReattach = true;
    h.publish(safe);
    expect(h.controller.safeMode() && !h.controller.pauseAllowed() && !h.controller.resumeAllowed() &&
        !h.controller.strictModeAllowed(), "safe mode exposed risky actions");
    expect(h.controller.releaseAllowed(), "safe mode blocked explicit release");
    expect(h.controller.reattachAllowed(), "safe mode blocked owner reattach");
    expect(h.controller.requestRelease(), "safe mode release request rejected");
}

void phaseAndErrorProjectionAreServiceAuthoritative()
{
    Harness h;
    h.context();
    auto value = snapshot(Phase::RecoveryProtected, Mode::LegacyProtected);
    value.lanRestoreRequired = true;
    value.profileExpired = true;
    value.error = Error::ProfileExpired;
    value.observed = Observation::Open;
    h.publish(value);
    expect(h.controller.mode() == "legacy" && h.controller.phase() == "recovery_protected" &&
        !h.controller.protectedObserved() && h.controller.lanRestoreRequired() && h.controller.profileExpired(),
        "service projection lost mode/phase/recovery flags");
    expect(h.controller.errorMessage().contains(QStringLiteral("ист")), "profile-expired RU error missing");
}

void explicitOwnerReleaseSupersedesDelayedPollAndMutationReplies()
{
    for (const bool mutationPending : {false, true}) {
        Harness h; h.context();
        h.publish(snapshot(Phase::DisconnectedProtected, Mode::Strict));
        if (mutationPending) expect(h.controller.requestRelease(), "pending release fixture was rejected");
        else expect(h.controller.refreshStatus(), "pending read fixture was rejected");
        const auto oldSequence = mutationPending ? h.mutations.back().sequence : h.status.back().second;
        auto released = snapshot(Phase::IdleOpen, Mode::Strict, 8U);
        released.observed = Observation::Open;
        expect(h.controller.adoptExplicitOwnerRelease(released, 1U), "authenticated explicit release receipt was rejected");
        expect(!h.controller.busy() && !h.controller.refreshing() && !h.controller.protectedObserved() &&
            h.controller.mode() == "strict" && h.controller.phase() == "idle_open" &&
            !h.controller.retryLastMutation(), "explicit release retained an older operation or changed Strict mode");
        expect(!h.controller.applyStatus(snapshot(Phase::DisconnectedProtected, Mode::Strict), 1U, oldSequence) &&
            h.controller.phase() == "idle_open" && !h.controller.protectedObserved(),
            "delayed pre-Stop reply restored the old protected presentation");
        expect(h.controller.refreshStatus() && h.status.back().second > oldSequence &&
            h.controller.applyStatus(released, 1U, h.status.back().second), "release fence disabled later fresh polling");
    }
}

void explicitOwnerReleaseRequiresCanonicalReceiptAndPreservesUnknownNoBlockingObservation()
{
    Harness h; h.context();
    h.publish(snapshot(Phase::RecoveryProtected, Mode::NoBlocking));
    auto released = snapshot(Phase::IdleOpen, Mode::NoBlocking, 8U);
    released.observed = Observation::Unknown;
    expect(h.controller.adoptExplicitOwnerRelease(released, 1U) && h.controller.available() &&
        h.controller.mode() == "no_blocking" && h.controller.phase() == "idle_open" && !h.controller.protectedObserved(),
        "completed NoBlocking Stop was rejected or relabeled as observed protected");
    for (unsigned invalid = 0U; invalid < 7U; ++invalid) {
        auto bad = released;
        if (invalid == 0U) bad.mode = Mode::Strict;
        if (invalid == 1U) bad.mode = Mode::Normal;
        if (invalid == 2U) bad.error = Error::CleanupRequired;
        if (invalid == 3U) bad.phase = Phase::OnlineProtected;
        if (invalid == 4U) bad.lanRestoreRequired = true;
        if (invalid == 5U) bad.generation = {};
        expect(!h.controller.adoptExplicitOwnerRelease(bad, invalid == 6U ? 2U : 1U) &&
            h.controller.mode() == "no_blocking" && h.controller.phase() == "idle_open",
            "invalid or cross-context release receipt crossed the Stop fence");
    }
    h.publish(released, 1U, (std::numeric_limits<quint64>::max)());
    expect(!h.controller.adoptExplicitOwnerRelease(released, 1U), "explicit release wrapped the local request sequence");
}

void managedAwgCapabilityMustBeServiceAuthoritative()
{
    Harness h; h.context();
    auto legacy = snapshot(); legacy.capabilities.normalPause=false; legacy.capabilities.guardedEngineAvailable=false;
    h.publish(legacy);
    expect(!h.controller.pauseAllowed() && !h.controller.requestPause(900,true),"legacy AWG received guarded pause");
    const auto before=revisionOf(h.controller);
    h.publish(snapshot(),1U,2U);
    expect(h.controller.pauseAllowed(),"managed AWG capability did not enable normal pause");
    expectRevisionAdvanced(h.controller,before,"managed capability changed without renewed consent");
    h.publish(legacy,1U,3U);
    expect(!h.controller.pauseAllowed() && h.mutations.empty(),"lost AWG capability retained pause or triggered mutation");
}
} // namespace

int main(int argc, char** argv)
{
    QCoreApplication app(argc, argv);
    try {
        consentRevisionPreservesReadOnlyRefreshAndTracksAuthorityTransitions();
        invalidSnapshotsFailClosedAndAdvanceConsentRevision();
        recoveryUnknownObservationNeverClaimsProtected();
        duplicateAndLowerResponsesCannotAlterUiOrConsentRevision();
        throwingAndExtremeMonotonicClockFreshnessFailsClosed();
        noAutomaticActionOnConstructionContextOrStatus();
        explicitRefreshIsReadOnlyAndBusyIsSingleOutstanding();
        periodicStatusKeepsStableProjectionAndActionAvailability();
        explicitMutationSupersedesReadWithoutAcceptingItsDelayedReply();
        failedReadRetainsLastKnownPresentationButRevokesCommandEligibility();
        technicalFailureDetailsStayOutOfPublicProtectionMessages();
        pauseRequiresConsentExactDurationNormalFreshOnline();
        policyBlocksStrictAndPauseButNeverAuthenticatedRelease();
        strictModePolicyAndCapabilityGateMutation();
        allThreeModesUseAuthenticatedGenerationFencedMutations();
        staleConnectObservationAllowsOnlyBoundedAuthenticatedDisable();
        staleFenceSequenceAndClockRollbackCannotAlterNewFence();
        serviceRemainingIsNotLocallyCountedDown();
        retryLastMutationKeepsExpectedAndIdempotencyKey();
        safeModeBlocksPauseResumeStrictButAllowsReleaseAndReattach();
        phaseAndErrorProjectionAreServiceAuthoritative();
        explicitOwnerReleaseSupersedesDelayedPollAndMutationReplies();
        explicitOwnerReleaseRequiresCanonicalReceiptAndPreservesUnknownNoBlockingObservation();
        managedAwgCapabilityMustBeServiceAuthoritative();
    } catch (const std::exception& ex) {
        std::cerr << ex.what() << '\n';
        return EXIT_FAILURE;
    }
    return EXIT_SUCCESS;
}

