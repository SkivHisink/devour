#include "agent/windows/WindowsProtectionLifecycleGate.h"
#include "agent/ProtectionJournalCodec.h"
#include <limits>

namespace devour::agent {
namespace {
void revokeMaintenanceConnectionRequest(protection::JournalRecord& record, const bool completed) noexcept
{
    using namespace protection;
    for (std::size_t i = 0U; i < record.idempotencyReceiptCount; ++i) {
        auto& receipt = record.idempotencyReceipts[i];
        if (receipt.deadlineElapsedMs == RetainedReconnectDeadline) receipt.deadlineElapsedMs = 0U;
    }
    record.recoveryDeadlineElapsedMs.reset();
    // Keep the exact selector as cleanup evidence while the release is pending.
    if (completed) record.resumeSelection.reset();
    record.pause.reset();
    record.legacyUnmanagedSession = false;
    record.crash = {};
}

[[nodiscard]] bool retainExternalMaintenanceStopMarker(protection::JournalRecord& record) noexcept
{
    using namespace protection;
    // Corrupt-state recovery deliberately reconstructs no machine/owner
    // authority. Never invent an identity just to publish a watermark.
    if (isZeroSessionId(record.generation.machineSessionId)) return true;
    if (lastExplicitOwnerStopGeneration(record) == record.generation) return true;
    if (!record.pendingTransition) return false;
    const auto& transition = *record.pendingTransition;
    // Reuse the existing durable/wire watermark, with a domain-separated key
    // derived from the actual external Uninstall/AdministrativeRecovery reason.
    // Native cleanup and its internal counterpart cannot mint this boundary.
    const ProtectionCommand marker{.kind = ProtectionCommandKind::Release, .expected = record.generation,
        .idempotency = transition.idempotency, .releaseReason = transition.releaseReason};
    // Administrative intents have no wire idempotency key. Their own typed
    // operation digest supplies both required nonzero receipt digests.
    const auto operationDigest = digestProtectionCommand(marker);
    const IdempotencyReceipt receipt{
        .idempotency = {.keyDigest = operationDigest, .requestDigest = operationDigest},
        .generation = record.generation, .command = ProtectionCommandKind::Release,
        .deadlineElapsedMs = ExplicitOwnerStopDeadline, .completed = true};
    return retainProtectionReceipt(record, receipt);
}
} // namespace

bool windowsProtectionMaintenanceReleaseRequested(const protection::JournalRecord& record) noexcept
{
    using namespace protection;
    return validProtectionJournalRecord(record) && record.phase == ProtectionPhase::ReleasePreparing &&
        record.pendingTransition && record.pendingTransition->command == ProtectionCommandKind::Release &&
        record.pendingTransition->targetPhase == ProtectionPhase::IdleOpen &&
        record.pendingTransition->waitingFor == StageKind::Cleanup &&
        (record.pendingTransition->releaseReason == ProtectionReleaseReason::Uninstall ||
            record.pendingTransition->releaseReason == ProtectionReleaseReason::AdministrativeRecovery) &&
        record.pendingStage && record.pendingStage->stage == StageKind::Cleanup &&
        record.pendingStage->generation == record.generation && record.pendingStage->durableCommitted &&
        !isZeroDigest(record.pendingStage->stageDigest) &&
        record.generationFloor == record.generation.value;
}

bool windowsProtectionMaintenanceReleaseCompleted(const protection::JournalRecord& record) noexcept
{
    using namespace protection;
    if (!validProtectionJournalRecord(record) || record.phase != ProtectionPhase::IdleOpen ||
        record.pendingStage || record.pendingTransition || record.stageReceiptCount == 0U ||
        record.generationFloor != record.generation.value) return false;
    const auto& receipt = record.stageReceipts[record.stageReceiptCount - 1U];
    return receipt.stage == StageKind::Cleanup && receipt.generation == record.generation &&
        receipt.durableCommitted && receipt.nativeApplied && receipt.result == ProtectionError::None &&
        !isZeroDigest(receipt.stageDigest);
}

std::optional<protection::JournalRecord> normalizeWindowsProtectionMaintenanceRelease(
    const protection::JournalRecord& current) noexcept
{
    const bool completed = windowsProtectionMaintenanceReleaseCompleted(current);
    if (!completed && !windowsProtectionMaintenanceReleaseRequested(current)) return std::nullopt;
    auto normalized = current;
    revokeMaintenanceConnectionRequest(normalized, completed);
    return normalized;
}

bool windowsProtectionScopeSelectionRequired(WindowsProtectionLifecycleOperation operation,bool scopedUsers) noexcept {
    return scopedUsers && operation==WindowsProtectionLifecycleOperation::Rollback;
}
WindowsProtectionLifecycleAdmission admitWindowsProtectionLifecycle(
    WindowsProtectionLifecycleOperation operation, const WindowsProtectionStateLoadResult& state) noexcept
{
    if (operation < WindowsProtectionLifecycleOperation::RawPolicyRemoval || operation > WindowsProtectionLifecycleOperation::AdministrativeRecovery)
        return WindowsProtectionLifecycleAdmission::RecoveryRequired;
    if (state.error == WindowsProtectionStateStoreError::NotFound) return WindowsProtectionLifecycleAdmission::Allowed;
    if (!state.loaded() || !protection::validProtectionJournalRecord(*state.record))
        return WindowsProtectionLifecycleAdmission::RecoveryRequired;
    const auto& record = *state.record;
    if (operation == WindowsProtectionLifecycleOperation::Uninstall || operation == WindowsProtectionLifecycleOperation::MachineMaintenance || operation == WindowsProtectionLifecycleOperation::AdministrativeRecovery)
        return WindowsProtectionLifecycleAdmission::Allowed;
    if (record.phase != protection::ProtectionPhase::IdleOpen || record.pendingStage || record.pendingTransition || record.pause ||
        record.legacyUnmanagedSession || protection::retainsReconnectProtection(record))
        return WindowsProtectionLifecycleAdmission::ExplicitReleaseRequired;
    return WindowsProtectionLifecycleAdmission::Allowed;
}

WindowsProtectionStateLoadResult recoverWindowsProtectionLifecycle(
    WindowsProtectionLifecycleOperation operation, WindowsProtectionStateStore& store,
    const WindowsProtectionAdministrativeProof& proof)
{
    auto state = store.load();
    if (state.error != WindowsProtectionStateStoreError::RecoveryRequired) return state;
    if ((operation != WindowsProtectionLifecycleOperation::Uninstall &&
         operation != WindowsProtectionLifecycleOperation::MachineMaintenance &&
         operation != WindowsProtectionLifecycleOperation::AdministrativeRecovery) ||
        !proof.fullAdministrator || !proof.servicesStopped || !proof.exactlyOwnedPolicyRecognized ||
        !proof.machineDebtRecognized || !state.stamp || state.stamp->revision == 0 ||
        state.stamp->generationFloor == (std::numeric_limits<std::uint64_t>::max)()) return state;
    protection::JournalRecord base;
    // A release-only receipt cannot reconstruct identity/pause/engine grants.
    // No valid owner or Strict preference can be reconstructed from a damaged
    // record. This is release-only authority, never an invented Strict lease.
    base.mode = protection::ProtectionMode::NoBlocking;
    base.generation.value = state.stamp->generationFloor;
    base.generationFloor = state.stamp->generationFloor;
    const auto intent = prepareWindowsProtectionUninstallIntent(base,
        operation == WindowsProtectionLifecycleOperation::Uninstall
            ? protection::ProtectionReleaseReason::Uninstall
            : protection::ProtectionReleaseReason::AdministrativeRecovery,
        WindowsProtectionMaintenanceOrigin::ExternalAdministrative);
    if (!intent) return state;
    const auto committed = store.commitRecovery(*intent, *state.stamp);
    if (!committed.saved()) return {.stamp = committed.stamp, .error = WindowsProtectionStateStoreError::RecoveryRequired};
    return store.load();
}
bool canRetireWindowsUninstalledProtectionOwnerReadOnly(const protection::JournalRecord& record) noexcept
{
    using namespace protection;
    if (!validProtectionJournalRecord(record)) return false;
    // Native admission separately proves the installed configuration/services
    // are absent and all exact-owned native observations are clean. An old
    // uninstaller may have left active/pause metadata after removing its actual
    // tunnel. Fresh-install cleanup consumes it through typed Uninstall intent.
    if (record.generation.value != (std::numeric_limits<std::uint64_t>::max)()) return true;
    // Resume exactly our interrupted uninstall publication, never an arbitrary
    // intent at the generation limit; no other transition can advance its floor.
    return record.phase == ProtectionPhase::ReleasePreparing && record.pendingTransition && record.pendingStage &&
        record.pendingTransition->command == ProtectionCommandKind::Release &&
        record.pendingTransition->targetPhase == ProtectionPhase::IdleOpen &&
        record.pendingTransition->waitingFor == StageKind::Cleanup &&
        record.pendingTransition->releaseReason == ProtectionReleaseReason::Uninstall &&
        record.pendingStage->stage == StageKind::Cleanup && record.pendingStage->generation == record.generation &&
        record.pendingStage->durableCommitted && record.generationFloor == record.generation.value;
}

std::optional<protection::JournalRecord> prepareWindowsProtectionUninstallIntent(
    const protection::JournalRecord& current, const protection::ProtectionReleaseReason reason,
    const WindowsProtectionMaintenanceOrigin origin) noexcept
{
    using namespace protection;
    if ((reason != ProtectionReleaseReason::Uninstall && reason != ProtectionReleaseReason::AdministrativeRecovery) ||
        (origin != WindowsProtectionMaintenanceOrigin::InternalCleanup && origin != WindowsProtectionMaintenanceOrigin::ExternalAdministrative) ||
        !validProtectionJournalRecord(current) || current.generation.value == (std::numeric_limits<std::uint64_t>::max)())
        return std::nullopt;
    auto intent = current;
    for (std::size_t i = 0; i < intent.idempotencyReceiptCount; ++i) {
        auto& receipt = intent.idempotencyReceipts[i];
        if (!receipt.completed) { receipt.completed = true; receipt.result = ProtectionError::RecoveryRequired; }
    }
    if (intent.pendingStage) {
        auto stage = *intent.pendingStage;
        stage.result = ProtectionError::RecoveryRequired;
        if (intent.stageReceiptCount == MaxProtectionReceipts) {
            for (std::size_t i = 1; i < MaxProtectionReceipts; ++i) intent.stageReceipts[i - 1] = intent.stageReceipts[i];
            --intent.stageReceiptCount;
        }
        intent.stageReceipts[intent.stageReceiptCount++] = stage;
    }
    ++intent.generation.value;
    intent.generationFloor = intent.generation.value;
    // The administrative operation already canceled this connection. Persist
    // that authority before native cleanup so a crash cannot revive its lease.
    revokeMaintenanceConnectionRequest(intent, false);
    intent.phase = ProtectionPhase::ReleasePreparing;
    intent.pause.reset();
    intent.pendingStage.reset();
    intent.pendingTransition = PendingTransition{.command = ProtectionCommandKind::Release,
        .targetPhase = ProtectionPhase::IdleOpen, .waitingFor = StageKind::Cleanup,
        .releaseReason = reason};
    // Publish revocation in the same durable intent that precedes external
    // native teardown. A crash with cleanup still pending cannot restore or
    // admit the previous GUI's automatic Connect authority.
    if (origin == WindowsProtectionMaintenanceOrigin::ExternalAdministrative && !retainExternalMaintenanceStopMarker(intent))
        return std::nullopt;
    intent.lastError = ProtectionError::DurableWriteRequired;
    const auto digest = digestJournalRecord(intent);
    intent.pendingStage = StageReceipt{.stage = StageKind::Cleanup, .generation = intent.generation,
        .stageDigest = digest, .durableCommitted = true};
    return validProtectionJournalRecord(intent) ? std::optional{intent} : std::nullopt;
}

std::optional<protection::JournalRecord> completeWindowsProtectionUninstallIntent(
    const protection::JournalRecord& intent, const bool verified, const bool retireUninstalledOwner,
    const WindowsProtectionMaintenanceOrigin origin) noexcept
{
    using namespace protection;
    if (!verified || !windowsProtectionMaintenanceReleaseRequested(intent) ||
        (origin != WindowsProtectionMaintenanceOrigin::InternalCleanup && origin != WindowsProtectionMaintenanceOrigin::ExternalAdministrative))
        return std::nullopt;
    if (retireUninstalledOwner && intent.pendingTransition->releaseReason != ProtectionReleaseReason::Uninstall)
        return std::nullopt;
    auto complete = intent;
    // External entry points may resume an older, unmarked prepared uninstall.
    // Its authenticated origin is supplied by that entry point, never guessed
    // by startup normalization from the shared administrative cleanup reason.
    if (origin == WindowsProtectionMaintenanceOrigin::ExternalAdministrative && !retainExternalMaintenanceStopMarker(complete))
        return std::nullopt;
    // Also canonicalize interrupted intents written by older builds. Identity,
    // preference, floors and receipts survive; no historical receipt is Start.
    // ReleasedReconnectDeadline is terminal proof, not requested authority;
    // Normal's internal terminal cleanup also uses this publication helper.
    revokeMaintenanceConnectionRequest(complete, true);
    auto stage = *complete.pendingStage; stage.nativeApplied = true; stage.result = ProtectionError::None;
    if (complete.stageReceiptCount == MaxProtectionReceipts) {
        for (std::size_t i = 1; i < MaxProtectionReceipts; ++i) complete.stageReceipts[i - 1] = complete.stageReceipts[i];
        --complete.stageReceiptCount;
    }
    complete.stageReceipts[complete.stageReceiptCount++] = stage;
    complete.phase = ProtectionPhase::IdleOpen;
    if (retireUninstalledOwner) {
        // Uninstallation ends machine protection ownership. Activation and
        // encrypted profile/identity stores are separate and remain untouched.
        complete.owner = {};
        complete.schema = ProtectionJournalSchema;
        complete.mode = ProtectionMode::NoBlocking;
        complete.modeExplicitlyChosen = false;
        complete.recoveryDeadlineElapsedMs.reset();
        complete.crash = {};
    }
    // Older administrative recovery fabricated Strict with no owner. A proven
    // cleanup of that release-only record must not leave an unclaimable guard
    // preference. Genuine owner-bound Strict intent is preserved.
    if (isZeroDigest(complete.owner.principalDigest) && isZeroDigest(complete.owner.logonDigest) &&
        complete.owner.authorizationEpoch == 0U) {
        complete.schema = ProtectionJournalSchema;
        complete.mode = ProtectionMode::NoBlocking;
        complete.modeExplicitlyChosen = false;
    }
    complete.legacyUnmanagedSession = false;
    complete.crash.markerOpen = false;
    complete.pendingTransition.reset(); complete.pendingStage.reset();
    complete.lastError = ProtectionError::None;
    return validProtectionJournalRecord(complete) ? std::optional{complete} : std::nullopt;
}
} // namespace devour::agent
