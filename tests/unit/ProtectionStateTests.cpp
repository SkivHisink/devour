#include "agent/ProtectionState.h"
#include "agent/ProtectionJournalCodec.h"

#include <limits>

#include <iostream>
#include <stdexcept>
#include <string>

namespace {
using namespace devour::agent::protection;

void expect(const bool condition, const std::string& message)
{ if (!condition) throw std::runtime_error(message); }

Digest32 digest(const std::uint8_t seed)
{
    Digest32 value{};
    for (std::size_t index = 0U; index < value.size(); ++index) value[index] = static_cast<std::uint8_t>(seed + index + 1U);
    return value;
}
SessionId session(const std::uint8_t seed)
{
    SessionId value{};
    for (std::size_t index = 0U; index < value.size(); ++index) value[index] = static_cast<std::uint8_t>(seed + index + 1U);
    return value;
}
ClockSample clock(const std::uint64_t elapsed, const std::uint8_t boot = 1U, const bool trusted = true)
{ return {.bootIdDigest = digest(boot), .bootElapsedMs = elapsed, .wallUnixSeconds = 2'000'000'000U + elapsed / 1000U, .trusted = trusted}; }
PrincipalIdentity principal(const std::uint8_t sid = 10U, const std::uint8_t logon = 20U)
{ return {.principalDigest = digest(sid), .logonDigest = digest(logon), .authorizationEpoch = 7U}; }
RequestActor actor(const PrincipalIdentity& identity = principal())
{ return {.identity = identity, .processOwnerKey = digest(30U), .authenticated = true}; }
Generation generation(const std::uint64_t value = 1U)
{ return {.machineSessionId = session(40U), .value = value}; }
IdempotencyKey idem(const std::uint8_t key, const std::uint8_t body)
{ return {.keyDigest = digest(key), .requestDigest = digest(body)}; }
SelectionReference selection(const bool valid = true)
{
    return {.stagedSelectionDigest = digest(60U), .profileValidityAnchorDigest = digest(70U), .lanSelectionDigest = digest(80U),
        .stagedSelectionPresent = valid, .profileValidityAnchorPresent = valid, .lanSelectionPresent = true,
        .lanRequested = true, .originalValidityProofPreserved = valid};
}
JournalRecord owned(ProtectionMode mode = ProtectionMode::Normal)
{
    JournalRecord record;
    record.mode = mode;
    record.modeExplicitlyChosen = true;
    record.phase = mode == ProtectionMode::Strict ? ProtectionPhase::DisconnectedProtected : ProtectionPhase::OnlineProtected;
    record.owner = principal();
    record.generation = generation();
    record.clockAnchor = clock(10'000U);
    record.capabilities = {.status = true, .mode = true, .normalPause = true, .strictPause = false, .ownerReattach = true, .guardedEngineAvailable = true};
    return record;
}
ProtectionCommand pauseCommand(const JournalRecord& record, std::uint32_t duration, IdempotencyKey id = idem(1U, 2U))
{
    return {.kind = ProtectionCommandKind::Pause, .actor = actor(), .expected = record.generation,
        .idempotency = id, .pauseSeconds = duration, .selection = selection()};
}
Decision persist(const Decision& decision)
{
    ProtectionCommand command{.kind = ProtectionCommandKind::PersistenceCommitted};
    command.persistenceAck = PersistenceAcknowledgement{.expected = decision.record.generation,
        .stage = StageKind::Persist, .recordDigest = digestJournalRecord(decision.record), .committed = true};
    return reduceProtection(decision.record, command, clock(20'000U));
}
Decision native(const Decision& decision, const ClockSample& observed = clock(21'000U))
{
    ProtectionCommand command{.kind = ProtectionCommandKind::NativeStageApplied};
    command.nativeAck = NativeStageAcknowledgement{.expected = decision.record.generation,
        .stage = decision.effects[0].stage, .stageDigest = decision.effects[0].effectDigest,
        .applied = true, .observedClock = observed};
    return reduceProtection(decision.record, command, observed);
}

void pauseDurationsBoundariesAndReplayDoNotReanchor()
{
    for (const auto duration : {PauseDurationShortSeconds, PauseDurationMediumSeconds, PauseDurationLongSeconds}) {
        auto start = owned();
        const auto command = pauseCommand(start, duration, idem(static_cast<std::uint8_t>(duration / 100U), 5U));
        auto first = reduceProtection(start, command, clock(100'000U));
        expect(first.error == ProtectionError::None && first.effectCount == 1U && first.effects[0].kind == EffectKind::PersistJournal, "pause did not start with durable persist");
        auto afterPersist = persist(first);
        expect(afterPersist.effectCount == 1U && afterPersist.effects[0].kind == EffectKind::StopAllAndProveClean, "pause cleanup was not ordered after persist");
        auto afterCleanup = native(afterPersist, clock(101'000U));
        expect(afterCleanup.effectCount == 1U && afterCleanup.effects[0].kind == EffectKind::ReleaseOwnedGuard, "pause release was not ordered after cleanup");
        auto afterRelease = native(afterCleanup, clock(102'000U));
        expect(afterRelease.record.phase == ProtectionPhase::PausedOpen && afterRelease.record.pause &&
            afterRelease.record.pause->deadlineElapsedMs == 102'000U + static_cast<std::uint64_t>(duration) * 1000U,
            "pause deadline was not anchored to native release time");
        auto committedOpen = persist(afterRelease);
        expect(committedOpen.publishable && committedOpen.record.pause->deadlineElapsedMs == afterRelease.record.pause->deadlineElapsedMs,
            "durable PausedOpen changed the lease deadline");
        auto duplicate = reduceProtection(committedOpen.record, command, clock(500'000U));
        expect(duplicate.duplicateAccepted && duplicate.effectCount == 0U && duplicate.record.pause->deadlineElapsedMs == committedOpen.record.pause->deadlineElapsedMs,
            "duplicate pause replay reanchored or produced effects");
    }
    for (const auto invalid : {299U, 301U, 899U, 901U, 3599U, 3601U}) {
        auto result = reduceProtection(owned(), pauseCommand(owned(), invalid, idem(90U, static_cast<std::uint8_t>(invalid))), clock(100'000U));
        expect(result.error == ProtectionError::InvalidDuration && result.effectCount == 0U, "invalid pause duration accepted");
    }
}

void clocksBootAndOriginalSelectionProofsAreFenced()
{
    auto start = owned();
    auto untrusted = reduceProtection(start, pauseCommand(start, 300U), clock(100'000U, 1U, false));
    expect(untrusted.error == ProtectionError::ClockUntrusted && untrusted.effectCount == 0U, "untrusted clock authorized pause");
    auto changedBoot = reduceProtection(start, pauseCommand(start, 300U), clock(100'000U, 9U, true));
    expect(changedBoot.error == ProtectionError::ClockUntrusted, "new boot inherited old pause clock anchor");
    auto noOriginalProof = pauseCommand(start, 300U); noOriginalProof.selection.originalValidityProofPreserved = false;
    expect(reduceProtection(start, noOriginalProof, clock(100'000U)).error == ProtectionError::ProfileExpired,
        "resume selection without original validity proof was accepted");
}

void actorReattachInvalidatesOldLogonAndRetainsGenerationFloor()
{
    auto record = owned();
    ProtectionCommand reattach{.kind = ProtectionCommandKind::Reattach, .actor = actor(principal(10U, 55U)),
        .expected = record.generation, .idempotency = idem(9U, 9U)};
    auto decision = reduceProtection(record, reattach, clock(12'000U));
    auto committed = persist(decision);
    expect(committed.publishable && committed.record.owner.logonDigest == principal(10U, 55U).logonDigest && committed.record.generation.value == 2U,
        "same-principal reattach did not update logon and generation");
    ProtectionCommand stalePause = pauseCommand(committed.record, 300U, idem(10U, 10U));
    stalePause.actor = actor(principal(10U, 20U)); stalePause.expected = committed.record.generation;
    expect(reduceProtection(committed.record, stalePause, clock(20'000U)).error == ProtectionError::Unauthorized,
        "old logon retained mutation authority");
}

void strictRetentionAndNormalModeChangeNeverRelease()
{
    auto strict = owned(ProtectionMode::Strict);
    ProtectionCommand failedRelease{.kind = ProtectionCommandKind::Release, .actor = actor(), .expected = strict.generation,
        .idempotency = idem(11U, 11U), .releaseReason = ProtectionReleaseReason::FailedConnectTerminal};
    expect(reduceProtection(strict, failedRelease, clock(30'000U)).error == ProtectionError::RecoveryRequired,
        "strict failed-connect release was allowed");
    ProtectionCommand pause = pauseCommand(strict, 300U, idem(12U, 12U));
    expect(reduceProtection(strict, pause, clock(30'000U)).error == ProtectionError::StrictPauseUnavailable,
        "strict pause was enabled in W1");
    ProtectionCommand normal{.kind = ProtectionCommandKind::SetMode, .actor = actor(), .expected = strict.generation,
        .idempotency = idem(13U, 13U), .requestedMode = ProtectionMode::Normal};
    auto changed = reduceProtection(strict, normal, clock(30'000U));
    expect(changed.effectCount == 1U && changed.effects[0].kind == EffectKind::PersistJournal && changed.record.phase == ProtectionPhase::IdleOpen,
        "strict to normal while VPN is off did not select open state");
    const auto release = persist(changed);
    expect(release.effectCount == 1U && release.effects[0].kind == EffectKind::ReleaseOwnedGuard,
        "strict to normal retained blocking while VPN is off");
}

void normalExpiredProfileResumeCleansAndOpensFromPriorPauseConsent()
{
    auto record = owned();
    record.phase = ProtectionPhase::PausedOpen;
    record.pause = PauseLease{PauseDurationShortSeconds, clock(10'000U), 310'000U, selection()};
    ProtectionCommand resume{.kind = ProtectionCommandKind::Resume, .actor = actor(), .expected = record.generation,
        .idempotency = idem(16U, 16U), .releaseReason = ProtectionReleaseReason::ProfileExpired};
    auto prepared = reduceProtection(record, resume, clock(200'000U));
    auto afterPersist = persist(prepared);
    expect(afterPersist.effectCount == 1U && afterPersist.effects[0].kind == EffectKind::StopAllAndProveClean,
        "normal expired profile resume did not start with cleanup");
    auto afterCleanup = native(afterPersist, clock(201'000U));
    expect(afterCleanup.record.phase == ProtectionPhase::IdleOpen && !afterCleanup.record.pause &&
        afterCleanup.effectCount == 1U && afterCleanup.effects[0].kind == EffectKind::PersistJournal,
        "normal expired profile resume did not open only after cleanup");
}

void recoveryCrashBudgetBoundariesAndGracefulStop()
{
    auto record = owned();
    record.crash = {.windowStartElapsedMs = 1'000U, .incompleteRiskyStarts = 2U, .markerOpen = true};
    ProtectionCommand startup{.kind = ProtectionCommandKind::StartupObserved, .actor = actor(), .expected = record.generation, .idempotency = idem(14U, 14U)};
    auto safe = reduceProtection(record, startup, clock(600'999U));
    expect(safe.record.phase == ProtectionPhase::SafeModeProtected && safe.record.crash.incompleteRiskyStarts == SafeModeFailureThreshold,
        "third risky startup inside 600s did not enter safe mode");
    record.crash = {.windowStartElapsedMs = 1'000U, .incompleteRiskyStarts = 2U, .markerOpen = true};
    auto reset = reduceProtection(record, startup, clock(601'001U));
    expect(reset.record.crash.incompleteRiskyStarts == 1U && reset.record.phase != ProtectionPhase::SafeModeProtected,
        "crash window did not reset after boundary");
    record.mode = ProtectionMode::Strict; record.crash.markerOpen = false;
    ProtectionCommand graceful{.kind = ProtectionCommandKind::Release, .actor = actor(), .expected = record.generation,
        .idempotency = idem(15U, 15U), .releaseReason = ProtectionReleaseReason::ServiceStop};
    expect(reduceProtection(record, graceful, clock(1'000U)).error == ProtectionError::RecoveryRequired,
        "graceful service stop released strict protection");
}

void connectIntentAcquiresOwnerAndBlocksBeforeReadiness()
{
    JournalRecord empty;
    empty.mode = ProtectionMode::Normal;
    empty.modeExplicitlyChosen = true;
    empty.capabilities.guardedEngineAvailable = true;
    ProtectionCommand connect{.kind = ProtectionCommandKind::ConnectIntent, .actor = actor(), .expected = generation(1U),
        .idempotency = idem(21U, 21U), .releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease,
        .selection = selection()};
    auto prepared = reduceProtection(empty, connect, clock(40'000U));
    expect(prepared.error == ProtectionError::None && prepared.effectCount == 1U &&
        prepared.effects[0].kind == EffectKind::PersistJournal && prepared.record.owner == principal() &&
        prepared.record.phase == ProtectionPhase::ConnectingProtected,
        "connect intent did not first durably acquire the owner");
    auto afterPersist = persist(prepared);
    expect(afterPersist.effectCount == 1U && afterPersist.effects[0].kind == EffectKind::ArmAndObserveBlock,
        "connect intent did not arm the block before native connect");
    auto afterBlock = native(afterPersist, clock(41'000U));
    expect(afterBlock.record.phase == ProtectionPhase::ConnectingProtected && afterBlock.effectCount == 1U &&
        afterBlock.effects[0].kind == EffectKind::PersistJournal,
        "block acknowledgement promoted protection before readiness evidence");
    auto connected = persist(afterBlock);
    expect(connected.publishable && connected.record.phase == ProtectionPhase::ConnectingProtected,
        "connect intent became online without service readiness observation");

    auto invalid = connect;
    invalid.idempotency = idem(22U, 22U);
    invalid.selection.stagedSelectionPresent = false;
    expect(reduceProtection(empty, invalid, clock(40'000U)).error == ProtectionError::ProfileExpired,
        "connect intent accepted a missing staged selection");
}

void observeConnectionRequiresNativeReadinessAndHy2Rx()
{
    auto record = owned();
    record.phase = ProtectionPhase::ConnectingProtected;
    ProtectionCommand observed{.kind = ProtectionCommandKind::ObserveConnection, .actor = actor(),
        .expected = record.generation, .idempotency = idem(23U, 23U)};
    observed.readiness = {.engineAccepted = true, .nativeHandshakeFresh = false, .peerRxObserved = false, .peerRxRequired = true};
    auto connecting = reduceProtection(record, observed, clock(50'000U));
    expect(connecting.record.phase == ProtectionPhase::ConnectingProtected && connecting.effectCount == 0U,
        "engine accept alone promoted connection online");

    observed.idempotency = idem(24U, 24U);
    observed.readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = false, .peerRxRequired = true};
    auto missingRx = reduceProtection(record, observed, clock(50'000U));
    expect(missingRx.record.phase == ProtectionPhase::ConnectingProtected && missingRx.effectCount == 0U,
        "Hy2 readiness without RX promoted connection online");

    observed.idempotency = idem(25U, 25U);
    observed.readiness.peerRxObserved = true;
    auto ready = reduceProtection(record, observed, clock(50'000U));
    expect(ready.effectCount == 1U && ready.effects[0].kind == EffectKind::PersistJournal &&
        ready.record.phase == ProtectionPhase::OnlineProtected,
        "full native readiness did not durably promote online state");
    auto committed = persist(ready);
    expect(committed.publishable && committed.record.phase == ProtectionPhase::OnlineProtected,
        "online readiness was not published after durable commit");
}

void resumeSelectionAckWaitsForObservedReadiness()
{
    auto record = owned();
    record.phase = ProtectionPhase::PausedOpen;
    record.pause = PauseLease{PauseDurationShortSeconds, clock(10'000U), 310'000U, selection()};
    record.resumeSelection = selection();
    ProtectionCommand resume{.kind = ProtectionCommandKind::Resume, .actor = actor(), .expected = record.generation,
        .idempotency = idem(26U, 26U), .releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease};
    auto prepared = reduceProtection(record, resume, clock(100'000U));
    auto afterPersist = persist(prepared);
    auto afterBlock = native(afterPersist, clock(101'000U));
    expect(afterBlock.effectCount == 1U && afterBlock.effects[0].kind == EffectKind::ResumeStagedSelection,
        "resume did not stage the original selection after block");
    auto afterNativeConnectAccepted = native(afterBlock, clock(102'000U));
    expect(afterNativeConnectAccepted.record.phase == ProtectionPhase::ConnectingProtected &&
        afterNativeConnectAccepted.effectCount == 1U && afterNativeConnectAccepted.effects[0].kind == EffectKind::PersistJournal,
        "native resume-selection acknowledgement promoted online before readiness");
    auto committed = persist(afterNativeConnectAccepted);
    expect(committed.publishable && committed.record.phase == ProtectionPhase::ConnectingProtected,
        "durable resume publish did not remain connecting until readiness observation");
}

void durableReceiptsRemainValidAcrossGenerationsAndCannotCrossOwners()
{
    auto record = owned();
    for (std::uint8_t index = 1U; index <= 24U; ++index) {
        ProtectionCommand mode{.kind = ProtectionCommandKind::SetMode, .actor = actor(),
            .expected = record.generation, .idempotency = idem(index, index),
            .requestedMode = ProtectionMode::Normal};
        const auto prepared = reduceProtection(record, mode, clock(30'000U));
        expect(prepared.error == ProtectionError::None && !isZeroDigest(digestJournalRecord(prepared.record)),
            "successive generation made historical receipts invalid");
        auto committed = persist(prepared);
        // A live Normal mode selection now observes the guard before its final
        // publication. Receipt assertions belong after the whole acknowledged
        // transition, rather than after only its first durable write.
        if (committed.effectCount != 0U && committed.effects[0].kind == EffectKind::ArmAndObserveBlock)
            committed = persist(native(committed));
        expect(committed.publishable && encodeProtectionJournal(committed.record).error == ProtectionError::None,
            "committed receipts could not survive journal reload");
        record = committed.record;
        auto foreign = mode;
        foreign.actor = actor(principal(99U));
        expect(reduceProtection(record, foreign, clock(31'000U)).error == ProtectionError::MachineBusy,
            "foreign principal obtained a cached owner response");
        auto oldLogon = mode;
        oldLogon.actor = actor(principal(10U, 99U));
        expect(reduceProtection(record, oldLogon, clock(31'000U)).error == ProtectionError::Unauthorized,
            "another logon replayed an owner receipt");
    }
    ProtectionCommand acquire{.kind = ProtectionCommandKind::Acquire, .actor = actor(),
        .expected = generation(1U), .idempotency = idem(90U, 90U)};
    expect(reduceProtection(record, acquire, clock(31'000U)).error == ProtectionError::StaleGeneration,
        "Acquire rolled the generation floor back");
    auto overflow = owned(); overflow.generation.value = (std::numeric_limits<std::uint64_t>::max)();
    ProtectionCommand mode{.kind = ProtectionCommandKind::SetMode, .actor = actor(),
        .expected = overflow.generation, .idempotency = idem(91U, 91U), .requestedMode = ProtectionMode::Normal};
    expect(reduceProtection(overflow, mode, clock(30'000U)).error == ProtectionError::Overflow,
        "generation overflow wrapped the machine lease");
}

void persistenceAcknowledgementBindsExactRecordAndPauseClockDoesNotMove()
{
    auto prepared = reduceProtection(owned(), pauseCommand(owned(), 300U), clock(100'000U));
    ProtectionCommand forged{.kind = ProtectionCommandKind::PersistenceCommitted};
    forged.persistenceAck = PersistenceAcknowledgement{.expected = prepared.record.generation,
        .stage = StageKind::Persist, .recordDigest = prepared.effects[0].effectDigest, .committed = true};
    expect(reduceProtection(prepared.record, forged, clock(100'000U)).error == ProtectionError::NativeStageMismatch,
        "effect descriptor was accepted as the persisted journal digest");
    const auto cleanup = persist(prepared);
    const auto release = native(cleanup, clock(101'000U));
    const auto persistOpen = native(release, clock(102'000U));
    const auto complete = persist(persistOpen);
    expect(complete.record.pause->issued == clock(102'000U) && validProtectionJournalRecord(complete.record),
        "final persistence re-anchored the released pause lease");
    auto earlyTick = pauseCommand(complete.record, 300U, idem(92U, 92U));
    earlyTick.kind = ProtectionCommandKind::RecoveryTick;
    expect(reduceProtection(complete.record, earlyTick, clock(103'000U)).effectCount == 0U,
        "service timer resumed a pause before its committed deadline");
    auto rollback = pauseCommand(owned(), 300U, idem(93U, 93U));
    expect(reduceProtection(owned(), rollback, clock(9'000U)).error == ProtectionError::ClockUntrusted,
        "same-boot elapsed rollback authorized pause");
    auto changed = prepared.record; changed.mode = ProtectionMode::Strict;
    forged.persistenceAck->recordDigest = digestJournalRecord(prepared.record);
    expect(reduceProtection(changed, forged, clock(100'000U)).error == ProtectionError::NativeStageMismatch,
        "acknowledgement for another journal body advanced the transition");
}

void noBlockingNeverEmitsAnArmAcrossConnectRecoveryOrModeChanges()
{
    expect(JournalRecord{}.mode == ProtectionMode::NoBlocking, "new machine default blocks internet");
    auto record = owned(ProtectionMode::NoBlocking); record.phase = ProtectionPhase::IdleOpen;
    ProtectionCommand connect{.kind = ProtectionCommandKind::ConnectIntent, .actor = actor(), .expected = record.generation,
        .idempotency = idem(101U, 102U), .selection = selection()};
    const auto connecting = persist(reduceProtection(record, connect, clock(20'000U)));
    expect(connecting.publishable && connecting.effectCount == 0U && connecting.record.phase == ProtectionPhase::ConnectingProtected,
        "no-block connect armed or failed to publish its connection intent");
    auto restarted = owned(ProtectionMode::NoBlocking); restarted.crash.markerOpen = true;
    ProtectionCommand startup{.kind = ProtectionCommandKind::StartupObserved, .actor = actor(), .expected = restarted.generation,
        .idempotency = idem(103U, 104U)};
    const auto recovery = persist(reduceProtection(restarted, startup, clock(30'000U)));
    expect(recovery.effectCount == 0U && recovery.publishable, "no-block startup recovery armed a guard");
    auto pending = owned(ProtectionMode::Strict);
    pending.pendingTransition = PendingTransition{};
    pending.pendingStage = StageReceipt{.stage = StageKind::Persist, .generation = pending.generation};
    ProtectionCommand disable{.kind = ProtectionCommandKind::SetMode, .actor = actor(), .expected = pending.generation,
        .idempotency = idem(105U, 106U), .requestedMode = ProtectionMode::NoBlocking};
    const auto disabled = persist(reduceProtection(pending, disable, clock(40'000U)));
    expect(disabled.publishable && disabled.effectCount == 0U && disabled.record.mode == ProtectionMode::NoBlocking &&
        disabled.record.modeExplicitlyChosen && !disabled.record.pendingStage && !disabled.record.pendingTransition,
        "interrupted old transition prevented explicitly disabling blocking");
}

void explicitOwnerReleaseSupersedesInterruptedTransitionsWithoutChangingMode()
{
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        auto record = owned(mode);
        record.pendingTransition = PendingTransition{};
        record.pendingStage = StageReceipt{.stage = StageKind::Persist, .generation = record.generation};
        ProtectionCommand stop{.kind = ProtectionCommandKind::Release, .actor = actor(), .expected = record.generation,
            .idempotency = idem(107U, 108U), .releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease};
        const auto released = reduceProtection(record, stop, clock(40'000U));
        expect(released.error == ProtectionError::None && released.effectCount == 1U &&
            released.record.pendingTransition && released.record.pendingTransition->command == ProtectionCommandKind::Release &&
            released.record.pendingTransition->targetPhase == ProtectionPhase::IdleOpen && released.record.mode == mode,
            "an interrupted transition prevented explicit Stop or changed the user's blocking mode");
        auto automatic = stop;
        automatic.releaseReason = ProtectionReleaseReason::FailedConnectTerminal;
        expect(reduceProtection(record, automatic, clock(40'000U)).error == ProtectionError::RecoveryRequired,
            "automatic recovery superseded a pending user protection transition");
        auto foreign = stop;
        foreign.actor = actor(principal(99U));
        expect(reduceProtection(record, foreign, clock(40'000U)).error == ProtectionError::MachineBusy,
            "a foreign principal released interrupted user protection");
        auto relogon = stop;
        relogon.actor = actor(principal(10U, 99U));
        expect(reduceProtection(record, relogon, clock(40'000U)).error == ProtectionError::None,
            "the same principal could not explicitly Stop an interrupted old logon");
        auto settled = record;
        settled.pendingTransition.reset(); settled.pendingStage.reset();
        expect(reduceProtection(settled, relogon, clock(40'000U)).error == ProtectionError::None,
            "the same principal could not explicitly Stop a settled retained old logon");
        auto stale = stop;
        ++stale.expected.value;
        expect(reduceProtection(record, stale, clock(40'000U)).error != ProtectionError::None,
            "a stale explicit Stop changed interrupted protection authority");
    }
}

void protectedReconnectLeasePreservesOriginalWindowAcrossReceiptEviction()
{
    const auto settle = [](Decision value) {
        for (unsigned stage = 0U; value.effectCount != 0U && stage < 16U; ++stage)
            value = value.effects[0].kind == EffectKind::PersistJournal ? persist(value) : native(value);
        expect(value.effectCount == 0U && value.error == ProtectionError::None, "protected reconnect did not settle");
        return value.record;
    };
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        auto record = owned(mode);
        ProtectionCommand cleanup{.kind = ProtectionCommandKind::DisconnectProtected, .actor = actor(),
            .expected = record.generation, .idempotency = idem(110U, 111U),
            .releaseReason = ProtectionReleaseReason::AdministrativeRecovery};
        auto pending = reduceProtection(record, cleanup, clock(20'000U));
        expect(retainsReconnectProtection(pending.record), "durable cleanup intent lost reconnect protection: mode=" +
            std::to_string(static_cast<unsigned>(mode)) + " error=" + std::to_string(static_cast<unsigned>(pending.error)) +
            " pending=" + std::to_string(pending.record.pendingTransition.has_value()) + " command=" +
            std::to_string(pending.record.pendingTransition ? static_cast<unsigned>(pending.record.pendingTransition->command) : 0U) +
            " reason=" + std::to_string(pending.record.pendingTransition ? static_cast<unsigned>(pending.record.pendingTransition->releaseReason) : 0U));
        const auto originalDeadline = pending.record.recoveryDeadlineElapsedMs;
        if (mode == ProtectionMode::Normal)
            expect(originalDeadline && *originalDeadline == 20'000U + NormalUnreadyWindowMilliseconds,
                "Normal protected teardown did not persist its one 45-second window before cleanup");
        record = settle(pending);
        expect(record.phase == (mode == ProtectionMode::NoBlocking ? ProtectionPhase::IdleOpen : ProtectionPhase::DisconnectedProtected) &&
            retainsReconnectProtection(record), "protected disconnect phase or retention receipt is wrong");
        for (unsigned attempt = 0U; attempt < MaxProtectionReceipts + 5U; ++attempt) {
            const auto attemptClock = clock(20'000U + static_cast<std::uint64_t>(attempt) * 100U);
            ProtectionCommand connect{.kind = ProtectionCommandKind::ConnectIntent, .actor = actor(), .expected = record.generation,
                .idempotency = idem(static_cast<std::uint8_t>(120U + attempt), 150U), .selection = selection()};
            record = settle(reduceProtection(record, connect, attemptClock));
            cleanup.expected = record.generation;
            cleanup.idempotency = idem(static_cast<std::uint8_t>(160U + attempt), 190U);
            record = settle(reduceProtection(record, cleanup, attemptClock));
            expect(retainsReconnectProtection(record) && validProtectionJournalRecord(record), "receipt eviction revoked protected reconnect");
            if (mode == ProtectionMode::Normal)
                expect(record.recoveryDeadlineElapsedMs == originalDeadline,
                    "retry, generation change or receipt eviction extended the original Normal reconnect deadline");
            const auto bytes = encodeProtectionJournal(record);
            const auto decoded = decodeProtectionJournal(std::span<const std::uint8_t>(bytes.bytes.data(), bytes.size));
            expect(decoded.error == ProtectionError::None && retainsReconnectProtection(decoded.record), "schema-compatible journal roundtrip lost protected reconnect");
            if (mode == ProtectionMode::Normal)
                expect(decoded.record.recoveryDeadlineElapsedMs == originalDeadline,
                    "schema-compatible journal roundtrip lost the persisted finite Normal reconnect deadline");
        }
        ProtectionCommand connect{.kind = ProtectionCommandKind::ConnectIntent, .actor = actor(), .expected = record.generation,
            .idempotency = idem(210U, 211U), .selection = selection()};
        auto online = settle(reduceProtection(record, connect, clock(23'000U)));
        ProtectionCommand observed{.kind = ProtectionCommandKind::ObserveConnection, .actor = actor(), .expected = online.generation,
            .idempotency = idem(212U, 213U), .readiness = {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true}};
        online = settle(reduceProtection(online, observed, clock(23'000U)));
        expect(online.phase == ProtectionPhase::OnlineProtected && !retainsReconnectProtection(online),
            "positive replacement readiness did not finish the retained lease");
        if (mode == ProtectionMode::Normal)
            expect(!online.recoveryDeadlineElapsedMs, "replacement Online retained its old Normal protection deadline");
        ProtectionCommand stop{.kind = ProtectionCommandKind::Release, .actor = actor(), .expected = record.generation,
            .idempotency = idem(214U, 215U), .releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease};
        record = settle(reduceProtection(record, stop, clock(23'000U)));
        expect(record.phase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(record), "explicit Stop did not revoke retained reconnect");
        expect(!record.recoveryDeadlineElapsedMs, "explicit Stop retained an old reconnect deadline");
    }
}

void idleModePreferencesNeverArmAndReconnectModeChangesKeepOneWindow()
{
    const auto settle = [](Decision value) {
        for (unsigned stage = 0U; value.effectCount != 0U && stage < 16U; ++stage)
            value = value.effects[0].kind == EffectKind::PersistJournal ? persist(value) : native(value);
        expect(value.effectCount == 0U && value.error == ProtectionError::None, "mode sequence did not settle");
        return value.record;
    };
    auto idle = owned(ProtectionMode::Strict);
    idle.phase = ProtectionPhase::IdleOpen;
    for (unsigned index = 0U; index < MaxProtectionReceipts + 6U; ++index) {
        const auto mode = index % 3U == 0U ? ProtectionMode::Strict : index % 3U == 1U
            ? ProtectionMode::Normal : ProtectionMode::NoBlocking;
        ProtectionCommand preference{.kind = ProtectionCommandKind::SetMode, .actor = actor(), .expected = idle.generation,
            .idempotency = idem(static_cast<std::uint8_t>(40U + index), 70U), .requestedMode = mode};
        auto prepared = reduceProtection(idle, preference, clock(20'000U));
        const auto committed = persist(prepared);
        expect(committed.publishable && committed.effectCount == 0U && committed.record.phase == ProtectionPhase::IdleOpen &&
            committed.record.mode == mode && !retainsReconnectProtection(committed.record),
            "an idle preference armed or created a connection through receipt eviction");
        ProtectionCommand failed{.kind = ProtectionCommandKind::PersistenceFailed};
        failed.persistenceAck = PersistenceAcknowledgement{.expected = prepared.record.generation,
            .stage = StageKind::Persist, .recordDigest = digestJournalRecord(prepared.record), .committed = false,
            .error = ProtectionError::RecoveryRequired};
        const auto rejected = reduceProtection(prepared.record, failed, clock(20'000U));
        expect(rejected.record.phase == ProtectionPhase::IdleOpen && !rejected.record.pendingTransition &&
            rejected.effectCount == 0U, "failed idle preference acquired protection recovery authority");
        idle = committed.record;
    }
    for (const auto initialMode : {ProtectionMode::Strict, ProtectionMode::Normal, ProtectionMode::NoBlocking}) {
        auto record = owned(initialMode);
        ProtectionCommand reconnect{.kind = ProtectionCommandKind::DisconnectProtected, .actor = actor(),
            .expected = record.generation, .idempotency = idem(110U, 111U),
            .releaseReason = ProtectionReleaseReason::AdministrativeRecovery};
        record = settle(reduceProtection(record, reconnect, clock(20'000U)));
        std::optional<std::uint64_t> firstNormalDeadline = record.recoveryDeadlineElapsedMs;
        unsigned index = 0U;
        for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::Normal,
                 ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Normal}) {
            ProtectionCommand change{.kind = ProtectionCommandKind::SetMode, .actor = actor(), .expected = record.generation,
                .idempotency = idem(static_cast<std::uint8_t>(120U + index++), 150U), .requestedMode = mode};
            record = settle(reduceProtection(record, change, clock(25'000U + index * 1'000U)));
            if (!firstNormalDeadline) firstNormalDeadline = record.recoveryDeadlineElapsedMs;
            expect(retainsReconnectProtection(record) && record.recoveryDeadlineElapsedMs == firstNormalDeadline &&
                record.phase == (mode == ProtectionMode::NoBlocking ? ProtectionPhase::IdleOpen : ProtectionPhase::DisconnectedProtected),
                "mode mutation revoked the protected request or replenished its Normal window");
        }
    }
}

void activeReconnectEpochSurvivesBoundedReceiptPressureAndRestart()
{
    const auto settle = [](Decision value) {
        for (unsigned stage = 0U; value.effectCount != 0U && stage < 16U; ++stage)
            value = value.effects[0].kind == EffectKind::PersistJournal ? persist(value) : native(value);
        expect(value.error == ProtectionError::None && value.effectCount == 0U, "receipt pressure mutation failed");
        return value.record;
    };
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        auto record = owned(mode);
        record.phase = ProtectionPhase::OnlineProtected;
        record.generation = generation(64U);
        record.generationFloor = 63U;
        record.idempotencyReceiptCount = MaxProtectionReceipts;
        for (std::size_t i = 0U; i < MaxProtectionReceipts; ++i)
            record.idempotencyReceipts[i] = {.idempotency = idem(static_cast<std::uint8_t>(i + 1U), 90U),
                .generation = generation(i + 1U), .command = ProtectionCommandKind::SetMode, .completed = true};
        const ProtectionCommand reconnect{.kind = ProtectionCommandKind::DisconnectProtected, .actor = actor(),
            .expected = record.generation, .idempotency = idem(110U, 111U),
            .releaseReason = ProtectionReleaseReason::AdministrativeRecovery};
        record = settle(reduceProtection(record, reconnect, clock(20'000U)));
        const auto epoch = record.generation;
        const auto deadline = record.recoveryDeadlineElapsedMs;
        for (unsigned mutation = 0U; mutation < MaxProtectionReceipts * 4U; ++mutation) {
            ProtectionCommand preference{.kind = ProtectionCommandKind::SetMode, .actor = actor(),
                .expected = record.generation, .idempotency = idem(static_cast<std::uint8_t>(120U + mutation), 200U),
                .requestedMode = mode};
            record = settle(reduceProtection(record, preference, clock(21'000U + mutation * 100U)));
            const auto bytes = encodeProtectionJournal(record);
            const auto restored = decodeProtectionJournal(std::span<const std::uint8_t>(bytes.bytes.data(), bytes.size));
            expect(restored.error == ProtectionError::None, "receipt pressure restart journal failed authentication");
            record = restored.record;
            const auto replay = reduceProtection(record, reconnect, clock(30'000U));
            expect(replay.duplicateAccepted && replay.error == ProtectionError::None && replay.effectCount == 0U,
                "active command39 receipt was evicted by a later preference");
            bool exactEpoch = false;
            for (std::size_t i = 0U; i < record.idempotencyReceiptCount; ++i) {
                const auto& receipt = record.idempotencyReceipts[i];
                if (receipt.idempotency == reconnect.idempotency)
                    exactEpoch = receipt.generation == epoch && receipt.deadlineElapsedMs == RetainedReconnectDeadline &&
                        protectionReceiptCarriesLatestRequestEpoch(record, receipt);
            }
            expect(exactEpoch && retainsReconnectProtection(record) && record.recoveryDeadlineElapsedMs == deadline,
                "receipt pressure changed the active reconnect epoch or its original deadline");
        }
        for (auto& receipt : record.idempotencyReceipts)
            if (receipt.deadlineElapsedMs == RetainedReconnectDeadline) receipt.deadlineElapsedMs = ReleasedReconnectDeadline;
        const IdempotencyReceipt extra{.idempotency = idem(240U, 241U), .generation = record.generation,
            .command = ProtectionCommandKind::SetMode, .completed = true};
        expect(retainProtectionReceipt(record, extra), "terminal receipt pressure had no replaceable cache entry");
        bool terminalEpoch = false;
        for (std::size_t i = 0U; i < record.idempotencyReceiptCount; ++i)
            if (record.idempotencyReceipts[i].idempotency == reconnect.idempotency)
                terminalEpoch = record.idempotencyReceipts[i].generation == epoch &&
                    record.idempotencyReceipts[i].deadlineElapsedMs == ReleasedReconnectDeadline;
        expect(terminalEpoch, "released command39 epoch was evicted by shared insertion contract");
    }
}

void automaticReattachParentSurvivesReceiptPressureUntilIndependentRequest()
{
    const auto settle = [](Decision value) {
        for (unsigned stage = 0U; value.effectCount != 0U && stage < 16U; ++stage)
            value = value.effects[0].kind == EffectKind::PersistJournal ? persist(value) : native(value);
        expect(value.error == ProtectionError::None && value.effectCount == 0U, "automatic parent mutation failed");
        return value.record;
    };
    auto record = owned(ProtectionMode::Normal);
    record.generation = generation(64U); record.generationFloor = 63U;
    record.idempotencyReceiptCount = MaxProtectionReceipts;
    for (std::size_t i = 0U; i < MaxProtectionReceipts; ++i)
        record.idempotencyReceipts[i] = {.idempotency = idem(static_cast<std::uint8_t>(i + 1U), 90U),
            .generation = generation(i + 1U), .command = ProtectionCommandKind::SetMode, .completed = true};
    const auto relogged = actor(principal(10U, 55U));
    const ProtectionCommand parent{.kind = ProtectionCommandKind::Reattach, .actor = relogged,
        .expected = record.generation, .idempotency = idem(110U, 111U),
        .releaseReason = ProtectionReleaseReason::AdministrativeRecovery};
    record = settle(reduceProtection(record, parent, clock(20'000U)));
    const auto parentEpoch = record.generation;
    expect(!retainsReconnectProtection(record) && record.phase == ProtectionPhase::OnlineProtected,
        "automatic metadata parent invented a reconnect before its child request");
    ++record.generation.value; record.generationFloor = record.generation.value - 1U;
    record.phase = ProtectionPhase::DisconnectedProtected; record.recoveryDeadlineElapsedMs = 65'000U;
    const IdempotencyReceipt startup{.idempotency = idem(200U, 201U), .generation = record.generation,
        .command = ProtectionCommandKind::ConnectIntent, .deadlineElapsedMs = RetainedReconnectDeadline, .completed = true};
    expect(retainProtectionReceipt(record, startup), "startup ledger could not retain its metadata parent");
    for (unsigned index = 0U; index < MaxProtectionReceipts * 4U; ++index) {
        const ProtectionCommand mode{.kind = ProtectionCommandKind::SetMode, .actor = relogged,
            .expected = record.generation, .idempotency = idem(static_cast<std::uint8_t>(120U + index), 210U),
            .requestedMode = ProtectionMode::Normal};
        record = settle(reduceProtection(record, mode, clock(21'000U + index * 100U)));
        const auto bytes = encodeProtectionJournal(record);
        const auto restored = decodeProtectionJournal(std::span<const std::uint8_t>(bytes.bytes.data(), bytes.size));
        expect(restored.error == ProtectionError::None, "automatic parent failed journal restart roundtrip");
        record = restored.record;
        bool retainedParent = false;
        for (std::size_t i = 0U; i < record.idempotencyReceiptCount; ++i) {
            const auto& receipt = record.idempotencyReceipts[i];
            if (receipt.idempotency == parent.idempotency)
                retainedParent = receipt.generation == parentEpoch && protectionReceiptIsAutomaticReattachParent(receipt) &&
                    protectionReceiptCarriesAutomaticReattachParent(record, receipt);
        }
        expect(retainedParent, "bounded preference pressure evicted an unresolved automatic parent proof");
    }
    const ProtectionCommand independent{.kind = ProtectionCommandKind::ConnectIntent, .actor = relogged,
        .expected = record.generation, .idempotency = idem(220U, 221U), .selection = selection()};
    record = settle(reduceProtection(record, independent, clock(30'000U)));
    for (std::size_t i = 0U; i < record.idempotencyReceiptCount; ++i)
        if (record.idempotencyReceipts[i].idempotency == parent.idempotency)
            expect(!protectionReceiptCarriesAutomaticReattachParent(record, record.idempotencyReceipts[i]),
                "independent Start did not supersede the unresolved metadata parent");
}

void explicitOwnerStopWatermarkSurvivesNewStartsAndReceiptPressure()
{
    auto record = owned(ProtectionMode::NoBlocking);
    ProtectionCommand stop{.kind = ProtectionCommandKind::Release, .actor = actor(), .expected = record.generation,
        .idempotency = idem(201U, 202U), .releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease};
    auto decision = reduceProtection(record, stop, clock(20'000U));
    expect(decision.error == ProtectionError::None && retainExplicitOwnerStopMarker(decision.record),
        "explicit Stop watermark could not be recorded before cleanup");
    const auto stopped = decision.record.generation;
    for (unsigned stage = 0U; decision.effectCount != 0U && stage < 16U; ++stage)
        decision = decision.effects[0].kind == EffectKind::PersistJournal ? persist(decision) : native(decision);
    record = decision.record;
    expect(lastExplicitOwnerStopGeneration(record) == stopped && !retainsReconnectProtection(record),
        "Stop completion erased watermark or retained automatic intent");
    for (unsigned i = 0U; i < MaxProtectionReceipts * 4U; ++i) {
        ++record.generation.value; record.generationFloor = record.generation.value - 1U;
        const IdempotencyReceipt ordinary{.idempotency = idem(static_cast<std::uint8_t>(i + 1U), 150U),
            .generation = record.generation, .command = i % 2U == 0U ? ProtectionCommandKind::ConnectIntent : ProtectionCommandKind::SetMode,
            .completed = true};
        expect(retainProtectionReceipt(record, ordinary), "watermark pressure insertion failed");
        const auto bytes = encodeProtectionJournal(record);
        const auto restored = decodeProtectionJournal(std::span<const std::uint8_t>(bytes.bytes.data(), bytes.size));
        expect(restored.error == ProtectionError::None && lastExplicitOwnerStopGeneration(restored.record) == stopped,
            "new Start/preference pressure or journal roundtrip erased explicit Stop watermark");
        record = restored.record;
    }
    stop.expected = record.generation; stop.idempotency = idem(203U, 204U);
    decision = reduceProtection(record, stop, clock(30'000U));
    expect(decision.error == ProtectionError::None && retainExplicitOwnerStopMarker(decision.record) &&
        lastExplicitOwnerStopGeneration(decision.record) == decision.record.generation,
        "a newer explicit Stop could not replace the old watermark");
}

} // namespace

int main()
{
    try {
        explicitOwnerStopWatermarkSurvivesNewStartsAndReceiptPressure();
        automaticReattachParentSurvivesReceiptPressureUntilIndependentRequest();
        activeReconnectEpochSurvivesBoundedReceiptPressureAndRestart();
        protectedReconnectLeasePreservesOriginalWindowAcrossReceiptEviction();
        idleModePreferencesNeverArmAndReconnectModeChangesKeepOneWindow();
        explicitOwnerReleaseSupersedesInterruptedTransitionsWithoutChangingMode();
        pauseDurationsBoundariesAndReplayDoNotReanchor();
        clocksBootAndOriginalSelectionProofsAreFenced();
        actorReattachInvalidatesOldLogonAndRetainsGenerationFloor();
        strictRetentionAndNormalModeChangeNeverRelease();
        normalExpiredProfileResumeCleansAndOpensFromPriorPauseConsent();
        recoveryCrashBudgetBoundariesAndGracefulStop();
        connectIntentAcquiresOwnerAndBlocksBeforeReadiness();
        observeConnectionRequiresNativeReadinessAndHy2Rx();
        resumeSelectionAckWaitsForObservedReadiness();
        durableReceiptsRemainValidAcrossGenerationsAndCannotCrossOwners();
        persistenceAcknowledgementBindsExactRecordAndPauseClockDoesNotMove();
        noBlockingNeverEmitsAnArmAcrossConnectRecoveryOrModeChanges();
        std::cout << "Protection state tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Protection state tests failed: " << error.what() << '\n';
        return 1;
    }
}
