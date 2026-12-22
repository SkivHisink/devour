#include "agent/ProtectionState.h"

#include "agent/ProtectionJournalCodec.h"

#include <algorithm>
#include <limits>

namespace devour::agent::protection {
namespace {

[[nodiscard]] bool known(const ProtectionMode value) noexcept
{
    return value == ProtectionMode::LegacyProtected || value == ProtectionMode::Normal ||
        value == ProtectionMode::Strict || value == ProtectionMode::NoBlocking;
}
[[nodiscard]] bool known(const ProtectionPhase value) noexcept
{
    return value >= ProtectionPhase::IdleOpen && value <= ProtectionPhase::ReleasePreparing;
}
[[nodiscard]] bool known(const ProtectionCommandKind value) noexcept
{
    return value >= ProtectionCommandKind::Status && value <= ProtectionCommandKind::DisconnectProtected;
}
[[nodiscard]] bool known(const ProtectionReleaseReason value) noexcept
{
    return value >= ProtectionReleaseReason::ExplicitOwnerRelease && value <= ProtectionReleaseReason::Uninstall;
}
[[nodiscard]] bool known(const ProtectionError value) noexcept
{
    return value >= ProtectionError::None && value <= ProtectionError::Overflow;
}
[[nodiscard]] bool known(const EffectKind value) noexcept
{
    return value >= EffectKind::PersistJournal && value <= EffectKind::PublishStatus;
}
[[nodiscard]] bool known(const StageKind value) noexcept
{
    return value >= StageKind::None && value <= StageKind::Publish;
}
[[nodiscard]] bool samePrincipal(const PrincipalIdentity& left, const PrincipalIdentity& right) noexcept
{
    return left.principalDigest == right.principalDigest && !isZeroDigest(left.principalDigest);
}
[[nodiscard]] bool sameLogon(const PrincipalIdentity& left, const PrincipalIdentity& right) noexcept
{
    return samePrincipal(left, right) && left.logonDigest == right.logonDigest && left.authorizationEpoch == right.authorizationEpoch;
}
[[nodiscard]] bool hasOwner(const JournalRecord& record) noexcept { return !isZeroDigest(record.owner.principalDigest); }
[[nodiscard]] bool exactGeneration(const JournalRecord& record, const Generation& expected) noexcept
{
    return record.generation == expected && expected.value >= record.generationFloor && !isZeroSessionId(expected.machineSessionId);
}
[[nodiscard]] bool trustedSameBoot(const JournalRecord& record, const ClockSample& clock) noexcept
{
    return clock.trusted && !isZeroDigest(clock.bootIdDigest) &&
        (isZeroDigest(record.clockAnchor.bootIdDigest) ||
            (record.clockAnchor.bootIdDigest == clock.bootIdDigest &&
                clock.bootElapsedMs >= record.clockAnchor.bootElapsedMs));
}
[[nodiscard]] bool checkedAdd(
    const std::uint64_t left,
    const std::uint64_t right,
    std::uint64_t& out) noexcept
{
    if (left > (std::numeric_limits<std::uint64_t>::max)() - right) return false;
    out = left + right;
    return true;
}
[[nodiscard]] bool usableSelectionForPause(const SelectionReference& selection) noexcept
{
    return selection.stagedSelectionPresent && selection.profileValidityAnchorPresent &&
        selection.originalValidityProofPreserved && !isZeroDigest(selection.stagedSelectionDigest) &&
        !isZeroDigest(selection.profileValidityAnchorDigest) &&
        (!selection.lanRequested || (selection.lanSelectionPresent && !isZeroDigest(selection.lanSelectionDigest)));
}
[[nodiscard]] bool connectionReady(const ConnectionReadinessEvidence& readiness) noexcept
{
    return readiness.engineAccepted && readiness.nativeHandshakeFresh &&
        (!readiness.peerRxRequired || readiness.peerRxObserved);
}

void pushReceipt(JournalRecord& record, const IdempotencyReceipt& receipt) noexcept
{
    // Admission already reserved a replaceable cache slot.
    (void)retainProtectionReceipt(record, receipt);
}

void pushStageReceipt(JournalRecord& record, const StageReceipt& receipt) noexcept
{
    if (record.stageReceiptCount < MaxProtectionReceipts) {
        record.stageReceipts[record.stageReceiptCount++] = receipt;
        return;
    }
    for (std::size_t i = 1U; i < record.stageReceiptCount; ++i) record.stageReceipts[i - 1U] = record.stageReceipts[i];
    record.stageReceipts[record.stageReceiptCount - 1U] = receipt;
}

[[nodiscard]] std::optional<IdempotencyReceipt> findReceipt(
    const JournalRecord& record,
    const IdempotencyKey& idempotency) noexcept
{
    if (isZeroDigest(idempotency.keyDigest)) return std::nullopt;
    for (std::size_t i = 0U; i < record.idempotencyReceiptCount; ++i) {
        const auto& receipt = record.idempotencyReceipts[i];
        if (receipt.idempotency.keyDigest == idempotency.keyDigest) return receipt;
    }
    return std::nullopt;
}

void addEffect(Decision& decision, Effect effect) noexcept
{
    if (decision.effectCount >= MaxProtectionEffects) {
        decision.error = ProtectionError::Overflow;
        decision.record.lastError = ProtectionError::Overflow;
        return;
    }
    effect.order = static_cast<std::uint8_t>(decision.effectCount + 1U);
    effect.effectDigest = digestEffect(effect);
    decision.effects[decision.effectCount++] = effect;
    decision.record.pendingStage = StageReceipt{
        .stage = effect.stage,
        .generation = effect.expected,
        .stageDigest = effect.effectDigest,
        .result = ProtectionError::None,
        .durableCommitted = false,
        .nativeApplied = false,
    };
}

[[nodiscard]] Decision rejected(
    const JournalRecord& current,
    const ProtectionError error) noexcept
{
    Decision decision{.record = current, .error = error};
    decision.record.lastError = error;
    return decision;
}

[[nodiscard]] bool ownerAuthorized(const JournalRecord& record, const RequestActor& actor) noexcept
{
    return actor.authenticated && sameLogon(record.owner, actor.identity);
}

[[nodiscard]] bool mutationAuthorized(const JournalRecord& record, const ProtectionCommand& command) noexcept
{
    return ownerAuthorized(record, command.actor) && exactGeneration(record, command.expected);
}

void completeMutation(Decision& decision, const ProtectionError result = ProtectionError::None) noexcept
{
    if (decision.record.pendingTransition) {
        const auto& transition = *decision.record.pendingTransition;
        const bool retain = retainsReconnectProtection(decision.record) &&
            transition.command != ProtectionCommandKind::Release &&
            transition.command != ProtectionCommandKind::Pause && transition.targetPhase != ProtectionPhase::OnlineProtected &&
            (transition.command != ProtectionCommandKind::Reattach || transition.targetPhase != ProtectionPhase::IdleOpen ||
                decision.record.resumeSelection || decision.record.legacyUnmanagedSession);
        const IdempotencyReceipt* latest = nullptr;
        for (std::size_t i = 0U; i < decision.record.idempotencyReceiptCount; ++i) {
            const auto& receipt = decision.record.idempotencyReceipts[i];
            if (receipt.completed && (!latest || receipt.generation.value > latest->generation.value)) latest = &receipt;
        }
        const bool releasedPreference = transition.command == ProtectionCommandKind::SetMode &&
            transition.targetPhase == ProtectionPhase::IdleOpen && latest && latest->deadlineElapsedMs == ReleasedReconnectDeadline;
        pushReceipt(decision.record, IdempotencyReceipt{
            .idempotency = decision.record.pendingTransition->idempotency,
            .generation = decision.record.generation,
            .command = decision.record.pendingTransition->command,
            .result = result,
            .deadlineElapsedMs = retain ? RetainedReconnectDeadline : releasedPreference ? ReleasedReconnectDeadline
                : decision.record.pause ? decision.record.pause->deadlineElapsedMs : 0U,
            // Automatic Reattach is the durable parent of the immutable
            // command that caused it. This domain-separated request digest
            // also marks that metadata receipt without changing schema 3.
            .responseDigest = transition.command == ProtectionCommandKind::Reattach &&
                    transition.releaseReason == ProtectionReleaseReason::AdministrativeRecovery
                ? transition.idempotency.requestDigest : digestJournalRecord(decision.record),
            .completed = true,
        });
    }
    if (decision.record.phase == ProtectionPhase::OnlineProtected)
        decision.record.recoveryDeadlineElapsedMs.reset();
    decision.record.pendingStage.reset();
    decision.record.pendingTransition.reset();
    decision.record.lastError = result;
    decision.publishable = result == ProtectionError::None;
}

[[nodiscard]] Decision acceptedPersist(
    JournalRecord current,
    const ProtectionCommand& command,
    const ProtectionPhase target,
    const StageKind afterPersist,
    const ProtectionReleaseReason reason) noexcept
{
    if (current.generation.value == (std::numeric_limits<std::uint64_t>::max)())
        return rejected(current, ProtectionError::Overflow);
    const bool room = current.idempotencyReceiptCount < MaxProtectionReceipts ||
        std::any_of(current.idempotencyReceipts.begin(),
            current.idempotencyReceipts.begin() + current.idempotencyReceiptCount,
            [&](const auto& receipt) { return receipt.completed && receipt.generation.value < current.generation.value &&
                !protectionReceiptCarriesLatestRequestEpoch(current, receipt) &&
                !protectionReceiptCarriesLatestOwnerStop(current, receipt) &&
                !protectionReceiptCarriesAutomaticReattachParent(current, receipt) &&
                !protectionReceiptCarriesLatestReplacementConsumed(current, receipt) &&
                !protectionReceiptCarriesServiceBoundary(current, receipt); });
    if (!room) return rejected(current, ProtectionError::Overflow);
    ++current.generation.value;
    current.generationFloor = std::max(current.generationFloor, current.generation.value - 1U);
    current.pendingTransition = PendingTransition{
        .command = command.kind,
        .targetPhase = target,
        .waitingFor = afterPersist,
        .idempotency = command.idempotency,
        .requestedPauseSeconds = command.pauseSeconds,
        .releaseReason = reason,
    };
    current.lastError = ProtectionError::DurableWriteRequired;
    Decision decision{.record = current};
    addEffect(decision, Effect{.kind = EffectKind::PersistJournal, .stage = StageKind::Persist, .expected = current.generation, .reason = reason});
    return decision;
}

[[nodiscard]] Decision finishPersist(
    JournalRecord current,
    const PersistenceAcknowledgement& ack,
    const ClockSample&) noexcept
{
    if (!current.pendingStage || current.pendingStage->stage != StageKind::Persist ||
        current.pendingStage->generation != ack.expected || ack.stage != StageKind::Persist ||
        isZeroDigest(ack.recordDigest) || digestJournalRecord(current) != ack.recordDigest) {
        return rejected(current, ProtectionError::NativeStageMismatch);
    }
    current.pendingStage->durableCommitted = ack.committed;
    current.pendingStage->result = ack.error;
    pushStageReceipt(current, *current.pendingStage);
    if (!ack.committed || ack.error != ProtectionError::None) {
        const bool idlePreference = current.pendingTransition &&
            current.pendingTransition->command == ProtectionCommandKind::SetMode &&
            current.pendingTransition->targetPhase == ProtectionPhase::IdleOpen && !retainsReconnectProtection(current);
        current.phase = idlePreference ? ProtectionPhase::IdleOpen : ProtectionPhase::RecoveryProtected;
        if (idlePreference) { current.pendingStage.reset(); current.pendingTransition.reset(); }
        current.lastError = ack.error == ProtectionError::None ? ProtectionError::DurableWriteRequired : ack.error;
        return Decision{.record = current, .error = current.lastError};
    }
    if (!current.pendingTransition) return rejected(current, ProtectionError::NativeStageMismatch);
    Decision decision{.record = current};
    auto& transition = *decision.record.pendingTransition;
    if (transition.command == ProtectionCommandKind::Pause && transition.waitingFor == StageKind::Cleanup) {
        transition.waitingFor = StageKind::Cleanup;
        addEffect(decision, Effect{.kind = EffectKind::StopAllAndProveClean, .stage = StageKind::Cleanup, .expected = decision.record.generation, .reason = ProtectionReleaseReason::NormalPause});
    } else if (transition.command == ProtectionCommandKind::Pause && transition.waitingFor == StageKind::Publish) {
        completeMutation(decision);
    } else if (transition.command == ProtectionCommandKind::Resume && transition.waitingFor == StageKind::Cleanup) {
        addEffect(decision, Effect{.kind = EffectKind::StopAllAndProveClean, .stage = StageKind::Cleanup, .expected = decision.record.generation, .reason = ProtectionReleaseReason::NormalExpiredPause});
    } else if (transition.command == ProtectionCommandKind::Resume && transition.waitingFor == StageKind::ArmBlock) {
        addEffect(decision, Effect{.kind = EffectKind::ArmAndObserveBlock, .stage = StageKind::ArmBlock, .expected = decision.record.generation, .reason = transition.releaseReason});
    } else if (transition.command == ProtectionCommandKind::Resume && transition.waitingFor == StageKind::ResumeSelection) {
        addEffect(decision, Effect{.kind = EffectKind::ResumeStagedSelection, .stage = StageKind::ResumeSelection, .expected = decision.record.generation, .reason = transition.releaseReason});
    } else if (transition.command == ProtectionCommandKind::ConnectIntent && transition.waitingFor == StageKind::ArmBlock) {
        addEffect(decision, Effect{.kind = EffectKind::ArmAndObserveBlock, .stage = StageKind::ArmBlock, .expected = decision.record.generation, .reason = transition.releaseReason});
    } else if ((transition.command == ProtectionCommandKind::Release || transition.command == ProtectionCommandKind::DisconnectProtected) && transition.waitingFor == StageKind::Cleanup) {
        addEffect(decision, Effect{.kind = EffectKind::StopAllAndProveClean, .stage = StageKind::Cleanup, .expected = decision.record.generation, .reason = transition.releaseReason});
    } else if (transition.command == ProtectionCommandKind::SetMode && transition.waitingFor == StageKind::ArmBlock) {
        addEffect(decision, Effect{.kind = EffectKind::ArmAndObserveBlock, .stage = StageKind::ArmBlock, .expected = decision.record.generation, .reason = transition.releaseReason});
    } else if (transition.command == ProtectionCommandKind::SetMode && transition.waitingFor == StageKind::ReleaseGuard) {
        addEffect(decision, Effect{.kind = EffectKind::ReleaseOwnedGuard, .stage = StageKind::ReleaseGuard, .expected = decision.record.generation, .reason = transition.releaseReason});
    } else if (transition.command == ProtectionCommandKind::SetMode || transition.command == ProtectionCommandKind::Reattach ||
        transition.command == ProtectionCommandKind::Acquire || transition.command == ProtectionCommandKind::ObserveConnection) {
        completeMutation(decision);
    } else if ((transition.command == ProtectionCommandKind::RecoveryTick || transition.command == ProtectionCommandKind::StartupObserved) && transition.waitingFor == StageKind::ArmBlock) {
        addEffect(decision, Effect{.kind = EffectKind::ArmAndObserveBlock, .stage = StageKind::ArmBlock, .expected = decision.record.generation, .reason = transition.releaseReason});
    } else if (transition.waitingFor == StageKind::Publish) {
        completeMutation(decision);
    } else {
        completeMutation(decision);
    }
    return decision;
}

[[nodiscard]] Decision finishNative(
    JournalRecord current,
    const NativeStageAcknowledgement& ack) noexcept
{
    if (!current.pendingStage || current.pendingStage->stage == StageKind::Persist ||
        current.pendingStage->generation != ack.expected || current.pendingStage->stage != ack.stage ||
        current.pendingStage->stageDigest != ack.stageDigest) {
        return rejected(current, ProtectionError::NativeStageMismatch);
    }
    current.pendingStage->nativeApplied = ack.applied;
    current.pendingStage->result = ack.error;
    pushStageReceipt(current, *current.pendingStage);
    if (!ack.applied || ack.error != ProtectionError::None || !current.pendingTransition) {
        current.phase = ProtectionPhase::RecoveryProtected;
        current.lastError = ack.error == ProtectionError::None ? ProtectionError::RecoveryRequired : ack.error;
        Decision failed{.record = current, .error = current.lastError};
        completeMutation(failed, current.lastError);
        return failed;
    }
    Decision decision{.record = current};
    auto& transition = *decision.record.pendingTransition;
    if (transition.command == ProtectionCommandKind::Pause && ack.stage == StageKind::Cleanup) {
        addEffect(decision, Effect{.kind = EffectKind::ReleaseOwnedGuard, .stage = StageKind::ReleaseGuard, .expected = decision.record.generation, .reason = ProtectionReleaseReason::NormalPause});
    } else if (transition.command == ProtectionCommandKind::Pause && ack.stage == StageKind::ReleaseGuard) {
        std::uint64_t deadline = 0U;
        if (!trustedSameBoot(decision.record, ack.observedClock) || !checkedAdd(ack.observedClock.bootElapsedMs, static_cast<std::uint64_t>(transition.requestedPauseSeconds) * 1000U, deadline)) {
            decision.record.phase = ProtectionPhase::RecoveryProtected;
            decision.error = ProtectionError::ClockUntrusted;
            decision.record.lastError = decision.error;
            return decision;
        }
        decision.record.phase = ProtectionPhase::PausedOpen;
        decision.record.pause = PauseLease{transition.requestedPauseSeconds, ack.observedClock, deadline, decision.record.resumeSelection.value_or(SelectionReference{})};
        transition.waitingFor = StageKind::Publish;
        addEffect(decision, Effect{.kind = EffectKind::PersistJournal, .stage = StageKind::Persist, .expected = decision.record.generation, .reason = ProtectionReleaseReason::NormalPause});
    } else if (transition.command == ProtectionCommandKind::Resume && ack.stage == StageKind::Cleanup) {
        decision.record.phase = ProtectionPhase::IdleOpen;
        decision.record.pause.reset();
        transition.waitingFor = StageKind::Publish;
        addEffect(decision, Effect{.kind = EffectKind::PersistJournal, .stage = StageKind::Persist, .expected = decision.record.generation, .reason = ProtectionReleaseReason::NormalExpiredPause});
    } else if (transition.command == ProtectionCommandKind::Resume && ack.stage == StageKind::ArmBlock) {
        addEffect(decision, Effect{.kind = EffectKind::ResumeStagedSelection, .stage = StageKind::ResumeSelection, .expected = decision.record.generation, .reason = transition.releaseReason});
    } else if (transition.command == ProtectionCommandKind::Resume && ack.stage == StageKind::ResumeSelection) {
        decision.record.phase = ProtectionPhase::ConnectingProtected;
        decision.record.pause.reset();
        transition.waitingFor = StageKind::Publish;
        addEffect(decision, Effect{.kind = EffectKind::PersistJournal, .stage = StageKind::Persist, .expected = decision.record.generation, .reason = transition.releaseReason});
    } else if (transition.command == ProtectionCommandKind::SetMode &&
        (ack.stage == StageKind::ArmBlock || ack.stage == StageKind::ReleaseGuard)) {
        decision.record.phase = transition.targetPhase;
        transition.waitingFor = StageKind::Publish;
        addEffect(decision, Effect{.kind = EffectKind::PersistJournal, .stage = StageKind::Persist, .expected = decision.record.generation, .reason = transition.releaseReason});
    } else if (transition.command == ProtectionCommandKind::ConnectIntent && ack.stage == StageKind::ArmBlock) {
        decision.record.phase = ProtectionPhase::ConnectingProtected;
        transition.waitingFor = StageKind::Publish;
        addEffect(decision, Effect{.kind = EffectKind::PersistJournal, .stage = StageKind::Persist, .expected = decision.record.generation, .reason = transition.releaseReason});
    } else if (transition.command == ProtectionCommandKind::DisconnectProtected && ack.stage == StageKind::Cleanup) {
        decision.record.phase = transition.targetPhase;
        if (decision.record.mode == ProtectionMode::NoBlocking) decision.record.legacyUnmanagedSession = false;
        if (transition.releaseReason != ProtectionReleaseReason::AdministrativeRecovery)
            decision.record.resumeSelection.reset();
        transition.waitingFor = StageKind::Publish;
        addEffect(decision, Effect{.kind = EffectKind::PersistJournal, .stage = StageKind::Persist,
            .expected = decision.record.generation, .reason = transition.releaseReason});
    } else if (transition.command == ProtectionCommandKind::Release && ack.stage == StageKind::Cleanup) {
        if (decision.record.legacyUnmanagedSession) {
            decision.record.legacyUnmanagedSession = false;
            decision.record.phase = ProtectionPhase::IdleOpen;
            transition.waitingFor = StageKind::Publish;
            addEffect(decision, Effect{.kind = EffectKind::PersistJournal, .stage = StageKind::Persist,
                .expected = decision.record.generation, .reason = transition.releaseReason});
        } else {
            addEffect(decision, Effect{.kind = EffectKind::ReleaseOwnedGuard, .stage = StageKind::ReleaseGuard, .expected = decision.record.generation, .reason = transition.releaseReason});
        }
    } else if (transition.command == ProtectionCommandKind::Release && ack.stage == StageKind::ReleaseGuard) {
        decision.record.phase = ProtectionPhase::IdleOpen;
        decision.record.pause.reset();
        decision.record.resumeSelection.reset();
        decision.record.recoveryDeadlineElapsedMs.reset();
        decision.record.crash = {};
        transition.waitingFor = StageKind::Publish;
        addEffect(decision, Effect{.kind = EffectKind::PersistJournal, .stage = StageKind::Persist, .expected = decision.record.generation, .reason = transition.releaseReason});
    } else if ((transition.command == ProtectionCommandKind::RecoveryTick || transition.command == ProtectionCommandKind::StartupObserved) && ack.stage == StageKind::ArmBlock) {
        decision.record.phase = transition.targetPhase == ProtectionPhase::SafeModeProtected
            ? ProtectionPhase::SafeModeProtected
            : transition.command == ProtectionCommandKind::StartupObserved && transition.targetPhase == ProtectionPhase::DisconnectedProtected
                ? ProtectionPhase::DisconnectedProtected : ProtectionPhase::RecoveryProtected;
        transition.waitingFor = StageKind::Publish;
        addEffect(decision, Effect{.kind = EffectKind::PersistJournal, .stage = StageKind::Persist, .expected = decision.record.generation, .reason = transition.releaseReason});
    } else {
        return rejected(current, ProtectionError::NativeStageMismatch);
    }
    return decision;
}

} // namespace

bool isZeroDigest(const Digest32& value) noexcept
{ return std::all_of(value.begin(), value.end(), [](const auto byte) { return byte == 0U; }); }

bool isZeroSessionId(const SessionId& value) noexcept
{ return std::all_of(value.begin(), value.end(), [](const auto byte) { return byte == 0U; }); }

bool validPauseDuration(const std::uint32_t seconds) noexcept
{
    return seconds == PauseDurationShortSeconds || seconds == PauseDurationMediumSeconds || seconds == PauseDurationLongSeconds;
}

bool protectionReceiptCarriesLatestRequestEpoch(const JournalRecord& record, const IdempotencyReceipt& candidate) noexcept
{
    const auto carriesEpoch = [](const IdempotencyReceipt& receipt) {
        return receipt.completed && receipt.command == ProtectionCommandKind::DisconnectProtected &&
            (receipt.deadlineElapsedMs == RetainedReconnectDeadline || receipt.deadlineElapsedMs == ReleasedReconnectDeadline);
    };
    if (!carriesEpoch(candidate)) return false;
    return std::none_of(record.idempotencyReceipts.begin(),
        record.idempotencyReceipts.begin() + record.idempotencyReceiptCount,
        [&](const auto& other) { return carriesEpoch(other) && other.generation.value > candidate.generation.value; });
}

bool protectionReceiptIsExplicitOwnerStopMarker(const IdempotencyReceipt& receipt) noexcept
{
    return receipt.completed && receipt.result == ProtectionError::None &&
        receipt.command == ProtectionCommandKind::Release && receipt.deadlineElapsedMs == ExplicitOwnerStopDeadline;
}

std::optional<Generation> lastExplicitOwnerStopGeneration(const JournalRecord& record) noexcept
{
    std::optional<Generation> latest;
    for (std::size_t i = 0U; i < record.idempotencyReceiptCount; ++i) {
        const auto& receipt = record.idempotencyReceipts[i];
        if (protectionReceiptIsExplicitOwnerStopMarker(receipt) &&
            (!latest || receipt.generation.value > latest->value)) latest = receipt.generation;
    }
    return latest;
}

bool protectionReceiptCarriesLatestOwnerStop(const JournalRecord& record, const IdempotencyReceipt& receipt) noexcept
{
    const auto latest = lastExplicitOwnerStopGeneration(record);
    return latest && protectionReceiptIsExplicitOwnerStopMarker(receipt) && receipt.generation == *latest;
}

bool retainExplicitOwnerStopMarker(JournalRecord& record) noexcept
{
    if (lastExplicitOwnerStopGeneration(record) == record.generation) return true;
    if (!record.pendingTransition || record.pendingTransition->command != ProtectionCommandKind::Release ||
        record.pendingTransition->releaseReason != ProtectionReleaseReason::ExplicitOwnerRelease) return false;
    // A domain-separated command digest gives the watermark its own cache key;
    // completing the real Release receipt cannot overwrite this marker.
    const auto& operation = record.pendingTransition->idempotency;
    const ProtectionCommand marker{.kind = ProtectionCommandKind::Release, .expected = record.generation,
        .idempotency = operation, .releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease};
    const IdempotencyReceipt receipt{
        .idempotency = {.keyDigest = digestProtectionCommand(marker), .requestDigest = operation.requestDigest},
        .generation = record.generation, .command = ProtectionCommandKind::Release,
        .deadlineElapsedMs = ExplicitOwnerStopDeadline, .completed = true};
    return retainProtectionReceipt(record, receipt);
}

namespace {
[[nodiscard]] bool unsupersededServiceReceipt(const JournalRecord& record,
    const IdempotencyReceipt& candidate, const std::uint64_t marker) noexcept
{
    if (!candidate.completed || candidate.command != ProtectionCommandKind::StartupObserved ||
        candidate.deadlineElapsedMs != marker) return false;
    // Only later positive Online evidence or explicit Connect supersedes a
    // service boundary. Synthetic startup ledgers carry the retained marker;
    // repeated process crashes cannot replenish this automatic attempt.
    return std::none_of(record.idempotencyReceipts.begin(),
        record.idempotencyReceipts.begin() + record.idempotencyReceiptCount,
        [&](const auto& newer) {
            return newer.completed && newer.result == ProtectionError::None &&
                newer.generation.value > candidate.generation.value &&
                ((newer.command == ProtectionCommandKind::ObserveConnection && newer.deadlineElapsedMs == 0U) ||
                    (newer.command == ProtectionCommandKind::ConnectIntent &&
                        newer.deadlineElapsedMs != RetainedReconnectDeadline));
        });
}
}

bool protectionHasAutomaticRestoreAttempt(const JournalRecord& record) noexcept
{
    return std::any_of(record.idempotencyReceipts.begin(),
        record.idempotencyReceipts.begin() + record.idempotencyReceiptCount,
        [&](const auto& candidate) { return unsupersededServiceReceipt(record, candidate, AutomaticRestoreAttemptDeadline); });
}

bool protectionHasOrderlyServiceStop(const JournalRecord& record) noexcept
{
    return std::any_of(record.idempotencyReceipts.begin(),
        record.idempotencyReceipts.begin() + record.idempotencyReceiptCount,
        [&](const auto& candidate) { return unsupersededServiceReceipt(record, candidate, OrderlyServiceStopDeadline); });
}

bool protectionReceiptCarriesServiceBoundary(const JournalRecord& record, const IdempotencyReceipt& candidate) noexcept
{
    return unsupersededServiceReceipt(record, candidate, AutomaticRestoreAttemptDeadline) ||
        unsupersededServiceReceipt(record, candidate, OrderlyServiceStopDeadline);
}

bool protectionReceiptCarriesLatestReplacementConsumed(const JournalRecord& record, const IdempotencyReceipt& candidate) noexcept
{
    if (!candidate.completed || candidate.command != ProtectionCommandKind::StartupObserved ||
        candidate.deadlineElapsedMs != ReplacementSessionConsumedDeadline) return false;
    return std::none_of(record.idempotencyReceipts.begin(), record.idempotencyReceipts.begin() + record.idempotencyReceiptCount,
        [&](const auto& newer) { return newer.completed && newer.command == ProtectionCommandKind::StartupObserved &&
            newer.deadlineElapsedMs == ReplacementSessionConsumedDeadline && newer.generation.value > candidate.generation.value; });
}

bool retainProtectionReceipt(JournalRecord& record, const IdempotencyReceipt& receipt) noexcept
{
    const auto replacementConsumed = [&](const IdempotencyReceipt& candidate) {
        return candidate.completed && candidate.command == ProtectionCommandKind::StartupObserved &&
            candidate.deadlineElapsedMs == ReplacementSessionConsumedDeadline;
    };
    // One monotonic consumed capture is enough; a subsequent authenticated
    // capture has a strictly newer journal generation. Never evict the latest
    // floor under status/preference/cleanup receipt pressure.
    if (replacementConsumed(receipt)) {
        for (std::size_t i = 0U; i < record.idempotencyReceiptCount; ++i) {
            if (replacementConsumed(record.idempotencyReceipts[i])) {
                if (record.idempotencyReceipts[i].generation.value > receipt.generation.value) return false;
                record.idempotencyReceipts[i] = receipt;
                return true;
            }
        }
    }
    if (receipt.completed && receipt.command == ProtectionCommandKind::StartupObserved &&
        receipt.deadlineElapsedMs == AutomaticRestoreAttemptDeadline) {
        for (std::size_t i = 0U; i < record.idempotencyReceiptCount; ++i) {
            const auto& candidate = record.idempotencyReceipts[i];
            if (candidate.completed && candidate.command == receipt.command &&
                candidate.deadlineElapsedMs == AutomaticRestoreAttemptDeadline) {
                if (candidate.generation.value > receipt.generation.value) return false;
                record.idempotencyReceipts[i] = receipt;
                return true;
            }
        }
    }
    // Retire obsolete service markers before evicting their superseding
    // witness. Otherwise pressure can remove Online and resurrect an old
    // automatic-attempt/orderly-stop denial on the next process restart.
    for (std::size_t i = 0U; i < record.idempotencyReceiptCount;) {
        const auto& candidate = record.idempotencyReceipts[i];
        const bool marker = candidate.completed && candidate.command == ProtectionCommandKind::StartupObserved &&
            (candidate.deadlineElapsedMs == AutomaticRestoreAttemptDeadline || candidate.deadlineElapsedMs == OrderlyServiceStopDeadline);
        const bool newSupersedes = receipt.completed && receipt.result == ProtectionError::None &&
            receipt.generation.value > candidate.generation.value &&
            ((receipt.command == ProtectionCommandKind::ObserveConnection && receipt.deadlineElapsedMs == 0U) ||
                (receipt.command == ProtectionCommandKind::ConnectIntent && receipt.deadlineElapsedMs != RetainedReconnectDeadline));
        if (marker && (newSupersedes || !protectionReceiptCarriesServiceBoundary(record, candidate))) {
            for (std::size_t j = i + 1U; j < record.idempotencyReceiptCount; ++j)
                record.idempotencyReceipts[j - 1U] = record.idempotencyReceipts[j];
            --record.idempotencyReceiptCount;
        } else ++i;
    }
    for (std::size_t i = 0U; i < record.idempotencyReceiptCount; ++i) {
        if (record.idempotencyReceipts[i].idempotency.keyDigest == receipt.idempotency.keyDigest) {
            record.idempotencyReceipts[i] = receipt;
            return true;
        }
    }
    if (record.idempotencyReceiptCount < MaxProtectionReceipts) {
        record.idempotencyReceipts[record.idempotencyReceiptCount++] = receipt;
        return true;
    }
    for (std::size_t i = 0U; i < record.idempotencyReceiptCount; ++i) {
        const auto& candidate = record.idempotencyReceipts[i];
        if (candidate.completed && candidate.generation.value < record.generation.value &&
            !(candidate.deadlineElapsedMs == StartupSelectionContinuityDeadline && record.resumeSelection &&
                candidate.idempotency.requestDigest == record.resumeSelection->stagedSelectionDigest) &&
            !(candidate.deadlineElapsedMs == StartupRestoreRetiredDeadline && !record.resumeSelection &&
                receipt.deadlineElapsedMs != StartupRestoreRetiredDeadline) &&
            !protectionReceiptCarriesLatestRequestEpoch(record, candidate) &&
            !protectionReceiptCarriesLatestOwnerStop(record, candidate) &&
            !protectionReceiptCarriesAutomaticReattachParent(record, candidate) &&
            !protectionReceiptCarriesLatestReplacementConsumed(record, candidate) &&
            !unsupersededServiceReceipt(record, candidate, AutomaticRestoreAttemptDeadline) &&
            !unsupersededServiceReceipt(record, candidate, OrderlyServiceStopDeadline)) {
            record.idempotencyReceipts[i] = receipt;
            return true;
        }
    }
    return false;
}

bool protectionReceiptIsAutomaticReattachParent(const IdempotencyReceipt& receipt) noexcept
{
    return receipt.completed && receipt.result == ProtectionError::None &&
        receipt.command == ProtectionCommandKind::Reattach && !isZeroDigest(receipt.idempotency.requestDigest) &&
        receipt.responseDigest == receipt.idempotency.requestDigest;
}

bool protectionReceiptCarriesAutomaticReattachParent(const JournalRecord& record, const IdempotencyReceipt& candidate) noexcept
{
    if (!protectionReceiptIsAutomaticReattachParent(candidate)) return false;
    for (std::size_t i = 0U; i < record.idempotencyReceiptCount; ++i) {
        const auto& newer = record.idempotencyReceipts[i];
        if (!newer.completed || newer.generation.value <= candidate.generation.value) continue;
        // Keep at most the latest automatic parent until its child or an
        // independent connection/terminal request supersedes it. Preference
        // pressure cannot evict the proof; replay separately rejects any
        // intervening mutation outside its metadata-only lineage.
        if (protectionReceiptIsAutomaticReattachParent(newer)) return false;
        if (newer.command == ProtectionCommandKind::Reattach || newer.command == ProtectionCommandKind::SetMode ||
            newer.command == ProtectionCommandKind::RecoveryTick || newer.command == ProtectionCommandKind::StartupObserved)
            continue;
        const bool startupLedger = (newer.command == ProtectionCommandKind::ConnectIntent ||
                newer.command == ProtectionCommandKind::Acquire) && newer.result == ProtectionError::None &&
            newer.deadlineElapsedMs == RetainedReconnectDeadline && isZeroDigest(newer.responseDigest);
        if (!startupLedger) return false;
    }
    return true;
}

ProtectionMode effectiveProtectionMode(const JournalRecord& record) noexcept
{
    if (record.mode == ProtectionMode::Strict) return ProtectionMode::Strict;
    if (record.mode == ProtectionMode::Normal && record.schema >= ProtectionJournalSchema && record.modeExplicitlyChosen)
        return ProtectionMode::Normal;
    return ProtectionMode::NoBlocking;
}

bool retainsReconnectProtection(const JournalRecord& record) noexcept
{
    if (record.pendingTransition && record.pendingTransition->command == ProtectionCommandKind::Release &&
        record.pendingTransition->releaseReason == ProtectionReleaseReason::ExplicitOwnerRelease) return false;
    // ConnectIntent is the durable requested-connection ledger too. The
    // initial attempt and replacement retries keep selectors through failure
    // and crash until Online, explicit Stop, or Normal's single deadline.
    if (record.pendingTransition && record.pendingTransition->command == ProtectionCommandKind::ConnectIntent) return true;
    if (record.pendingTransition && record.pendingTransition->command == ProtectionCommandKind::Resume &&
        record.pendingTransition->releaseReason == ProtectionReleaseReason::StartupRecovery && record.resumeSelection) return true;
    // New protected replacement requests use a distinct existing cleanup
    // reason. Legacy DisconnectSession continues to have its former semantics.
    if (record.pendingTransition && record.pendingTransition->command == ProtectionCommandKind::DisconnectProtected &&
        record.pendingTransition->releaseReason == ProtectionReleaseReason::AdministrativeRecovery) return true;
    const IdempotencyReceipt* latest = nullptr;
    for (std::size_t i = 0U; i < record.idempotencyReceiptCount; ++i) {
        const auto& receipt = record.idempotencyReceipts[i];
        if (receipt.completed && !protectionReceiptIsExplicitOwnerStopMarker(receipt) &&
            receipt.deadlineElapsedMs != StartupSelectionContinuityDeadline &&
            (!latest || receipt.generation.value > latest->generation.value)) latest = &receipt;
    }
    return latest &&
        ((latest->deadlineElapsedMs == RetainedReconnectDeadline &&
            (record.resumeSelection || record.legacyUnmanagedSession || latest->command != ProtectionCommandKind::Reattach)) ||
         ((record.resumeSelection || record.legacyUnmanagedSession) &&
            (latest->deadlineElapsedMs == AutomaticRestoreAttemptDeadline ||
                latest->deadlineElapsedMs == OrderlyServiceStopDeadline)));
}

void recordInterruptedProtectionStart(JournalRecord& record, const ClockSample& serviceClock) noexcept
{
    auto& crash = record.crash;
    if (!crash.markerOpen) return;
    const bool sameBoot = trustedSameBoot(record, serviceClock);
    const bool safeModeContinues = sameBoot && crash.incompleteRiskyStarts == SafeModeFailureThreshold;
    const bool sameWindow = sameBoot && crash.windowStartElapsedMs != 0U &&
        serviceClock.bootElapsedMs >= crash.windowStartElapsedMs &&
        serviceClock.bootElapsedMs - crash.windowStartElapsedMs <= CrashWindowMilliseconds;
    if (sameWindow || safeModeContinues)
        crash.incompleteRiskyStarts = static_cast<std::uint8_t>(std::min<unsigned>(SafeModeFailureThreshold,
            crash.incompleteRiskyStarts + 1U));
    else {
        crash.windowStartElapsedMs = serviceClock.bootElapsedMs;
        crash.incompleteRiskyStarts = 1U;
    }
    crash.markerOpen = false;
    if (crash.incompleteRiskyStarts >= SafeModeFailureThreshold)
        record.phase = ProtectionPhase::SafeModeProtected;
}

bool normalReconnectWindowValid(const JournalRecord& record, const ClockSample& now) noexcept
{
    return record.mode == ProtectionMode::Normal && retainsReconnectProtection(record) &&
        now.trusted && record.clockAnchor.trusted && !isZeroDigest(now.bootIdDigest) &&
        now.bootIdDigest == record.clockAnchor.bootIdDigest &&
        now.bootElapsedMs >= record.clockAnchor.bootElapsedMs && record.recoveryDeadlineElapsedMs &&
        *record.recoveryDeadlineElapsedMs > now.bootElapsedMs &&
        *record.recoveryDeadlineElapsedMs - now.bootElapsedMs <= NormalUnreadyWindowMilliseconds;
}

bool validProtectionJournalRecord(const JournalRecord& record) noexcept
{
    if (record.legacyUnmanagedSession && ((record.mode != ProtectionMode::Normal && record.mode != ProtectionMode::NoBlocking) || record.resumeSelection ||
        record.capabilities.guardedEngineAvailable || record.capabilities.normalPause)) return false;
    if ((record.schema != ProtectionJournalSchema && record.schema != LegacyProtectionJournalSchema) ||
        (record.schema == LegacyProtectionJournalSchema && (record.modeExplicitlyChosen || record.mode == ProtectionMode::NoBlocking)) ||
        !known(record.mode) || !known(record.phase) || !known(record.lastError) ||
        record.idempotencyReceiptCount > MaxProtectionReceipts || record.stageReceiptCount > MaxProtectionReceipts ||
        record.generation.value < record.generationFloor || record.capabilities.strictPause) return false;
    if (record.capabilities.pauseSeconds != std::array<std::uint32_t, 3>{PauseDurationShortSeconds, PauseDurationMediumSeconds, PauseDurationLongSeconds}) return false;
    if (hasOwner(record) && (isZeroDigest(record.owner.logonDigest) || record.owner.authorizationEpoch == 0U || isZeroSessionId(record.generation.machineSessionId) || record.generation.value == 0U)) return false;
    if (record.pause) {
        std::uint64_t expected = 0U;
        if (!validPauseDuration(record.pause->durationSeconds) || !record.pause->issued.trusted ||
            !checkedAdd(record.pause->issued.bootElapsedMs, static_cast<std::uint64_t>(record.pause->durationSeconds) * 1000U, expected) ||
            expected != record.pause->deadlineElapsedMs || !usableSelectionForPause(record.pause->resumeSelection)) return false;
    }
    if (record.resumeSelection && !usableSelectionForPause(*record.resumeSelection)) return false;
    if (record.crash.incompleteRiskyStarts > SafeModeFailureThreshold) return false;
    for (std::size_t i = 0U; i < record.idempotencyReceiptCount; ++i) {
        const auto& receipt = record.idempotencyReceipts[i];
        if (!known(receipt.command) || !known(receipt.result) || isZeroDigest(receipt.idempotency.keyDigest) ||
            isZeroDigest(receipt.idempotency.requestDigest) || receipt.generation.machineSessionId != record.generation.machineSessionId ||
            receipt.generation.value == 0U || receipt.generation.value > record.generation.value) return false;
    }
    for (std::size_t i = 0U; i < record.stageReceiptCount; ++i) {
        const auto& receipt = record.stageReceipts[i];
        if (!known(receipt.stage) || receipt.stage == StageKind::None || !known(receipt.result) ||
            receipt.generation.machineSessionId != record.generation.machineSessionId ||
            receipt.generation.value == 0U || receipt.generation.value > record.generation.value) return false;
    }
    if (record.pendingStage && (!known(record.pendingStage->stage) || record.pendingStage->stage == StageKind::None || record.pendingStage->generation != record.generation)) return false;
    if (record.pendingTransition && (!known(record.pendingTransition->command) || !known(record.pendingTransition->targetPhase) || !known(record.pendingTransition->waitingFor) || !known(record.pendingTransition->releaseReason))) return false;
    return true;
}

Decision reduceProtection(
    const JournalRecord& current,
    const ProtectionCommand& command,
    const ClockSample& serviceClock) noexcept
{
    if (!validProtectionJournalRecord(current) || !known(command.kind)) return rejected(current, ProtectionError::CodecInvalid);
    if (command.kind == ProtectionCommandKind::PersistenceCommitted || command.kind == ProtectionCommandKind::PersistenceFailed) {
        if (!command.persistenceAck) return rejected(current, ProtectionError::NativeStageMismatch);
        auto ack = *command.persistenceAck;
        if (command.kind == ProtectionCommandKind::PersistenceFailed) ack.committed = false;
        return finishPersist(current, ack, serviceClock);
    }
    if (command.kind == ProtectionCommandKind::NativeStageApplied || command.kind == ProtectionCommandKind::NativeStageFailed) {
        if (!command.nativeAck) return rejected(current, ProtectionError::NativeStageMismatch);
        auto ack = *command.nativeAck;
        if (command.kind == ProtectionCommandKind::NativeStageFailed) ack.applied = false;
        return finishNative(current, ack);
    }
    if (command.kind == ProtectionCommandKind::Status) {
        if (hasOwner(current) && (!command.actor.authenticated || !samePrincipal(current.owner, command.actor.identity))) return rejected(current, ProtectionError::MachineBusy);
        Decision decision{.record = current, .publishable = true};
        return decision;
    }
    if (!command.actor.authenticated || isZeroDigest(command.actor.identity.principalDigest) ||
        isZeroDigest(command.actor.identity.logonDigest) || command.actor.identity.authorizationEpoch == 0U ||
        isZeroDigest(command.actor.processOwnerKey)) return rejected(current, ProtectionError::Unauthorized);
    if (hasOwner(current) && !samePrincipal(current.owner, command.actor.identity))
        return rejected(current, ProtectionError::MachineBusy);
    const bool disableBlocking = command.kind == ProtectionCommandKind::SetMode && command.requestedMode == ProtectionMode::NoBlocking;
    const bool disableAuthorized = disableBlocking && samePrincipal(current.owner, command.actor.identity) &&
        exactGeneration(current, command.expected);
    const bool explicitOwnerRelease = command.kind == ProtectionCommandKind::Release &&
        command.releaseReason == ProtectionReleaseReason::ExplicitOwnerRelease;
    const bool releaseAuthorized = explicitOwnerRelease && samePrincipal(current.owner, command.actor.identity) &&
        exactGeneration(current, command.expected);
    if (hasOwner(current) && command.kind != ProtectionCommandKind::Reattach && !ownerAuthorized(current, command.actor) &&
        !disableAuthorized && !releaseAuthorized)
        return rejected(current, ProtectionError::Unauthorized);
    if (isZeroDigest(command.idempotency.keyDigest) || isZeroDigest(command.idempotency.requestDigest))
        return rejected(current, ProtectionError::IdempotencyConflict);
    if (const auto receipt = findReceipt(current, command.idempotency)) {
        if (!ownerAuthorized(current, command.actor) && !releaseAuthorized) return rejected(current, ProtectionError::Unauthorized);
        if (receipt->idempotency.requestDigest != command.idempotency.requestDigest || receipt->command != command.kind)
            return rejected(current, ProtectionError::IdempotencyConflict);
        Decision decision{.record = current, .error = receipt->result, .duplicateAccepted = true, .publishable = receipt->completed};
        return decision;
    }
    if (current.pendingTransition || current.pendingStage) {
        if (releaseAuthorized) {
            // An interrupted native/persistence stage cannot veto the owner's
            // explicit Stop. Fence all old effects with a fresh generation;
            // this release grants no connection, resume or mode authority.
            auto next = current;
            if (next.pendingStage) {
                auto stage = *next.pendingStage;
                stage.result = ProtectionError::RecoveryRequired;
                pushStageReceipt(next, stage);
            }
            if (next.pendingTransition && !isZeroDigest(next.pendingTransition->idempotency.keyDigest) &&
                !isZeroDigest(next.pendingTransition->idempotency.requestDigest)) {
                Decision interrupted{.record = next};
                completeMutation(interrupted, ProtectionError::RecoveryRequired);
                next = interrupted.record;
            }
            next.phase = ProtectionPhase::ReleasePreparing;
            next.pendingStage.reset(); next.pendingTransition.reset(); next.pause.reset();
            return acceptedPersist(next, command, ProtectionPhase::IdleOpen, StageKind::Cleanup, command.releaseReason);
        }
        // Turning blocking off must remain available after our own interrupted
        // transition. This grants no new owner or generation and arms nothing.
        if (command.kind == ProtectionCommandKind::SetMode && command.requestedMode == ProtectionMode::NoBlocking &&
            disableAuthorized && current.capabilities.mode) {
            auto next = current;
            next.mode = ProtectionMode::NoBlocking; next.modeExplicitlyChosen = true; next.schema = ProtectionJournalSchema;
            next.pendingTransition.reset(); next.pendingStage.reset(); next.pause.reset();
            return acceptedPersist(next, command, next.phase, StageKind::Publish, command.releaseReason);
        }
        return rejected(current, ProtectionError::RecoveryRequired);
    }
    if (current.phase == ProtectionPhase::SafeModeProtected &&
        (command.kind == ProtectionCommandKind::ConnectIntent || command.kind == ProtectionCommandKind::Resume ||
            command.kind == ProtectionCommandKind::RecoveryTick) &&
        !(command.releaseReason == ProtectionReleaseReason::StartupRecovery &&
            command.kind == ProtectionCommandKind::ConnectIntent && retainsReconnectProtection(current)))
        return rejected(current, ProtectionError::SafeModeActive);
    if (command.kind == ProtectionCommandKind::Acquire) {
        if (hasOwner(current) && !exactGeneration(current, command.expected)) return rejected(current, ProtectionError::StaleGeneration);
        if (!hasOwner(current) && (command.expected.value <= current.generationFloor ||
            (!isZeroSessionId(current.generation.machineSessionId) && command.expected.machineSessionId != current.generation.machineSessionId)))
            return rejected(current, ProtectionError::StaleGeneration);
        JournalRecord next = current;
        for (auto& receipt : next.idempotencyReceipts)
            if (receipt.deadlineElapsedMs == ReleasedReconnectDeadline) receipt.deadlineElapsedMs = 0U;
        next.owner = command.actor.identity;
        next.generation = command.expected;
        if (isZeroSessionId(next.generation.machineSessionId)) return rejected(current, ProtectionError::StaleGeneration);
        next.generation.value = std::max<std::uint64_t>(next.generation.value, 1U);
        next.generationFloor = next.generation.value - 1U;
        return acceptedPersist(next, command, next.phase, StageKind::Persist, command.releaseReason);
    }
    if (command.kind == ProtectionCommandKind::ConnectIntent) {
        if (!command.selection.stagedSelectionPresent || isZeroDigest(command.selection.stagedSelectionDigest))
            return rejected(current, ProtectionError::ProfileExpired);
        if (!current.capabilities.guardedEngineAvailable) return rejected(current, ProtectionError::Unavailable);
        if (!trustedSameBoot(current, serviceClock)) return rejected(current, ProtectionError::ClockUntrusted);
        if (hasOwner(current)) {
            if (!samePrincipal(current.owner, command.actor.identity)) return rejected(current, ProtectionError::MachineBusy);
            if (!ownerAuthorized(current, command.actor) || !exactGeneration(current, command.expected)) return rejected(current, ProtectionError::StaleGeneration);
        } else if (isZeroSessionId(command.expected.machineSessionId) || command.expected.value == 0U) {
            return rejected(current, ProtectionError::StaleGeneration);
        }
        JournalRecord next = current;
        const bool openRecovery = current.mode == ProtectionMode::Normal &&
            command.releaseReason == ProtectionReleaseReason::StartupRecovery && !current.recoveryDeadlineElapsedMs;
        next.owner = command.actor.identity;
        next.generation = hasOwner(current) ? current.generation : command.expected;
        next.generationFloor = hasOwner(current) ? current.generationFloor : command.expected.value - 1U;
        if (current.phase == ProtectionPhase::SafeModeProtected && !current.recoveryDeadlineElapsedMs)
            next.clockAnchor = serviceClock;
        // Replacement retries keep the teardown's authenticated clock and
        // single deadline; a new generation cannot replenish its window.
        if (!retainsReconnectProtection(current)) {
            for (auto& receipt : next.idempotencyReceipts)
                if (receipt.deadlineElapsedMs == ReleasedReconnectDeadline) receipt.deadlineElapsedMs = 0U;
            next.clockAnchor = serviceClock;
            next.recoveryDeadlineElapsedMs.reset();
            if (current.mode == ProtectionMode::Normal && !openRecovery) {
                std::uint64_t deadline = 0U;
                if (!checkedAdd(serviceClock.bootElapsedMs, NormalUnreadyWindowMilliseconds, deadline))
                    return rejected(current, ProtectionError::ClockUntrusted);
                next.recoveryDeadlineElapsedMs = deadline;
            }
        }
        next.phase = ProtectionPhase::ConnectingProtected;
        next.resumeSelection = usableSelectionForPause(command.selection)
            ? std::optional<SelectionReference>{command.selection} : std::nullopt;
        next.crash.markerOpen = true;
        const auto nextStage = (current.mode == ProtectionMode::NoBlocking || openRecovery) ? StageKind::Publish : StageKind::ArmBlock;
        auto decision = acceptedPersist(next, command, ProtectionPhase::ConnectingProtected, nextStage, command.releaseReason);
        return decision;
    }
    if (!hasOwner(current) || !samePrincipal(current.owner, command.actor.identity)) return rejected(current, ProtectionError::MachineBusy);
    if (command.kind == ProtectionCommandKind::Reattach) {
        if (!samePrincipal(current.owner, command.actor.identity) || !exactGeneration(current, command.expected) || !current.capabilities.ownerReattach) return rejected(current, ProtectionError::StaleGeneration);
        JournalRecord next = current; next.owner = command.actor.identity;
        return acceptedPersist(next, command, next.phase, StageKind::Persist, command.releaseReason);
    }
    if (!mutationAuthorized(current, command) && !disableAuthorized && !releaseAuthorized) return rejected(current, ProtectionError::StaleGeneration);
    if (command.kind == ProtectionCommandKind::SetMode) {
        if (!current.capabilities.mode) return rejected(current, ProtectionError::Unavailable);
        if (!known(command.requestedMode) || command.requestedMode == ProtectionMode::LegacyProtected)
            return rejected(current, ProtectionError::Unavailable);
        JournalRecord next = current; next.mode = command.requestedMode;
        next.schema = ProtectionJournalSchema; next.modeExplicitlyChosen = true;
        const bool active = current.phase == ProtectionPhase::ConnectingProtected || current.phase == ProtectionPhase::OnlineProtected;
        const bool reconnect = retainsReconnectProtection(current);
        // IdleOpen carries no requested connection. Changing its preference
        // cannot undo a completed Stop or create a new blocking lifetime.
        if (current.phase == ProtectionPhase::IdleOpen && !reconnect)
            return acceptedPersist(next, command, ProtectionPhase::IdleOpen, StageKind::Publish, command.releaseReason);
        if (reconnect) {
            next.phase = active ? current.phase : next.mode == ProtectionMode::NoBlocking
                ? ProtectionPhase::IdleOpen : ProtectionPhase::DisconnectedProtected;
            if (next.mode == ProtectionMode::Normal && !current.recoveryDeadlineElapsedMs) {
                std::uint64_t deadline = 0U;
                if (!serviceClock.trusted || isZeroDigest(serviceClock.bootIdDigest) ||
                    !checkedAdd(serviceClock.bootElapsedMs, NormalUnreadyWindowMilliseconds, deadline))
                    return rejected(current, ProtectionError::ClockUntrusted);
                next.clockAnchor = serviceClock;
                next.recoveryDeadlineElapsedMs = deadline;
            }
        }
        if (next.mode == ProtectionMode::Strict && !active) next.phase = ProtectionPhase::DisconnectedProtected;
        if (!reconnect && next.mode != ProtectionMode::Strict && !active && current.phase == ProtectionPhase::DisconnectedProtected)
            next.phase = ProtectionPhase::IdleOpen;
        const bool arm = next.mode == ProtectionMode::Strict || (next.mode == ProtectionMode::Normal && (active || reconnect));
        const auto stage = arm ? StageKind::ArmBlock : next.mode == ProtectionMode::Normal ? StageKind::ReleaseGuard : StageKind::Persist;
        return acceptedPersist(next, command, next.phase, stage, command.releaseReason);
    }
    if (command.kind == ProtectionCommandKind::ObserveConnection) {
        const auto target = connectionReady(command.readiness) ? ProtectionPhase::OnlineProtected : ProtectionPhase::ConnectingProtected;
        if (current.phase == target) return Decision{.record = current, .publishable = true};
        JournalRecord next = current;
        next.phase = target;
        if (target == ProtectionPhase::OnlineProtected) next.crash = {};
        return acceptedPersist(next, command, target, StageKind::Persist, command.releaseReason);
    }
    if (command.kind == ProtectionCommandKind::Pause) {
        if (current.mode == ProtectionMode::Strict) return rejected(current, ProtectionError::StrictPauseUnavailable);
        if (!current.capabilities.normalPause || !current.capabilities.guardedEngineAvailable) return rejected(current, ProtectionError::Unavailable);
        if (!validPauseDuration(command.pauseSeconds)) return rejected(current, ProtectionError::InvalidDuration);
        if (!trustedSameBoot(current, serviceClock)) return rejected(current, ProtectionError::ClockUntrusted);
        if (!usableSelectionForPause(command.selection)) return rejected(current, ProtectionError::ProfileExpired);
        if (current.phase != ProtectionPhase::OnlineProtected ||
            (current.resumeSelection && *current.resumeSelection != command.selection))
            return rejected(current, ProtectionError::RecoveryRequired);
        JournalRecord next = current; next.phase = ProtectionPhase::PausePreparing; next.resumeSelection = command.selection;
        next.clockAnchor = serviceClock;
        return acceptedPersist(next, command, ProtectionPhase::PausedOpen, StageKind::Cleanup, ProtectionReleaseReason::NormalPause);
    }
    if (command.kind == ProtectionCommandKind::Resume || command.kind == ProtectionCommandKind::RecoveryTick) {
        if (command.kind == ProtectionCommandKind::Resume && current.phase != ProtectionPhase::PausedOpen &&
            current.phase != ProtectionPhase::RecoveryProtected) return rejected(current, ProtectionError::RecoveryRequired);
        if (current.mode == ProtectionMode::Strict && command.releaseReason == ProtectionReleaseReason::ProfileExpired) return rejected(current, ProtectionError::RecoveryRequired);
        if (!trustedSameBoot(current, serviceClock)) {
            JournalRecord next = current; next.phase = ProtectionPhase::RecoveryProtected; next.pause.reset();
            return acceptedPersist(next, command, ProtectionPhase::RecoveryProtected,
                current.mode == ProtectionMode::NoBlocking ? StageKind::Publish : StageKind::ArmBlock, ProtectionReleaseReason::ClockUntrusted);
        }
        JournalRecord next = current; next.clockAnchor = serviceClock;
        const bool expiredProfile = command.releaseReason == ProtectionReleaseReason::ProfileExpired && current.mode != ProtectionMode::Strict;
        if (expiredProfile && (current.phase != ProtectionPhase::PausedOpen || !current.pause))
            return rejected(current, ProtectionError::RecoveryRequired);
        if (command.kind == ProtectionCommandKind::RecoveryTick && current.pause &&
            serviceClock.bootElapsedMs < current.pause->deadlineElapsedMs && !expiredProfile)
            return Decision{.record = current, .publishable = true};
        if (command.kind == ProtectionCommandKind::Resume && !current.resumeSelection && !current.pause && !expiredProfile)
            return rejected(current, ProtectionError::ProfileExpired);
        next.crash.markerOpen = !expiredProfile;
        if (current.pause && serviceClock.bootElapsedMs >= current.pause->deadlineElapsedMs) next.phase = ProtectionPhase::ResumePreparing;
        else next.phase = command.kind == ProtectionCommandKind::Resume ? ProtectionPhase::ResumePreparing : current.phase;
        if (expiredProfile) return acceptedPersist(next, command, ProtectionPhase::IdleOpen, StageKind::Cleanup, ProtectionReleaseReason::NormalExpiredPause);
        const bool openRecovery = current.mode == ProtectionMode::Normal &&
            command.releaseReason == ProtectionReleaseReason::StartupRecovery && !current.recoveryDeadlineElapsedMs;
        const auto nextStage = (current.mode == ProtectionMode::NoBlocking || openRecovery) ? StageKind::ResumeSelection : StageKind::ArmBlock;
        const auto reason = current.pause && serviceClock.bootElapsedMs >= current.pause->deadlineElapsedMs
            ? ProtectionReleaseReason::NormalExpiredPause : command.releaseReason;
        auto decision = acceptedPersist(next, command, ProtectionPhase::ConnectingProtected, nextStage, reason);
        return decision;
    }
    if (command.kind == ProtectionCommandKind::StartupObserved) {
        JournalRecord next = current;
        if (!trustedSameBoot(current, serviceClock)) { next.phase = ProtectionPhase::RecoveryProtected; next.pause.reset(); }
        recordInterruptedProtectionStart(next, serviceClock);
        next.clockAnchor = serviceClock;
        std::uint64_t recoveryDeadline = 0U;
        next.recoveryDeadlineElapsedMs = serviceClock.trusted && checkedAdd(serviceClock.bootElapsedMs, RecoveryAttemptMilliseconds, recoveryDeadline)
            ? std::optional<std::uint64_t>{recoveryDeadline} : std::nullopt;
        return acceptedPersist(next, command, next.phase,
            current.mode == ProtectionMode::NoBlocking ? StageKind::Publish : StageKind::ArmBlock, ProtectionReleaseReason::StartupRecovery);
    }
    if (command.kind == ProtectionCommandKind::Release) {
        if (!exactGeneration(current, command.expected)) return rejected(current, ProtectionError::StaleGeneration);
        if (current.mode == ProtectionMode::Strict && command.releaseReason != ProtectionReleaseReason::ExplicitOwnerRelease && command.releaseReason != ProtectionReleaseReason::AdministrativeRecovery) {
            return rejected(current, ProtectionError::RecoveryRequired);
        }
        JournalRecord next = current; next.phase = ProtectionPhase::ReleasePreparing;
        return acceptedPersist(next, command, ProtectionPhase::IdleOpen, StageKind::Cleanup, command.releaseReason);
    }
    if (command.kind == ProtectionCommandKind::DisconnectProtected) {
        JournalRecord next = current;
        next.phase = ProtectionPhase::ReleasePreparing;
        const bool reconnect = command.releaseReason == ProtectionReleaseReason::AdministrativeRecovery;
        if (reconnect && current.mode == ProtectionMode::Normal && !retainsReconnectProtection(current)) {
            std::uint64_t deadline = 0U;
            if (!trustedSameBoot(current, serviceClock) ||
                !checkedAdd(serviceClock.bootElapsedMs, NormalUnreadyWindowMilliseconds, deadline))
                return rejected(current, ProtectionError::ClockUntrusted);
            next.clockAnchor = serviceClock;
            next.recoveryDeadlineElapsedMs = deadline;
        }
        if (reconnect && current.mode != ProtectionMode::Normal && !retainsReconnectProtection(current))
            next.recoveryDeadlineElapsedMs.reset();
        const auto target = current.mode == ProtectionMode::NoBlocking && reconnect ? ProtectionPhase::IdleOpen :
            current.phase == ProtectionPhase::SafeModeProtected ? ProtectionPhase::SafeModeProtected : ProtectionPhase::DisconnectedProtected;
        const auto reason = reconnect ? ProtectionReleaseReason::AdministrativeRecovery : ProtectionReleaseReason::NormalDisconnect;
        auto decision = acceptedPersist(next, command, target, StageKind::Cleanup, reason);
        return decision;
    }
    return rejected(current, ProtectionError::Unavailable);
}

} // namespace devour::agent::protection


