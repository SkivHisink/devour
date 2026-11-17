#include "agent/windows/WindowsProtectionLifecycleGate.h"
#include "agent/ProtectionJournalCodec.h"
#include "agent/WindowsClientUserContract.h"

#include <cstdint>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>

namespace {
using namespace devour::agent;
using namespace devour::agent::protection;

void expect(const bool condition, const std::string& message)
{ if (!condition) throw std::runtime_error(message); }

Digest32 digest(const std::uint8_t seed)
{
    Digest32 value{};
    for (std::size_t index = 0U; index < value.size(); ++index) value[index] = static_cast<std::uint8_t>(seed + index + 1U);
    return value;
}

SessionId session(const std::uint8_t seed = 40U)
{
    SessionId value{};
    for (std::size_t index = 0U; index < value.size(); ++index) value[index] = static_cast<std::uint8_t>(seed + index + 1U);
    return value;
}

Generation generation(const std::uint64_t value = 7U)
{ return {.machineSessionId = session(), .value = value}; }

ClockSample clock(const std::uint64_t elapsed = 10'000U)
{ return {.bootIdDigest = digest(60U), .bootElapsedMs = elapsed, .wallUnixSeconds = 2'000'000'000U + elapsed / 1000U, .trusted = true}; }

SelectionReference selection()
{
    return {.stagedSelectionDigest = digest(70U), .profileValidityAnchorDigest = digest(80U), .lanSelectionDigest = digest(90U),
        .stagedSelectionPresent = true, .profileValidityAnchorPresent = true, .lanSelectionPresent = true,
        .lanRequested = true, .originalValidityProofPreserved = true};
}

IdempotencyKey idem(const std::uint8_t key = 1U, const std::uint8_t body = 2U)
{ return {.keyDigest = digest(key), .requestDigest = digest(body)}; }

JournalRecord record(const ProtectionMode mode = ProtectionMode::Normal,
    const ProtectionPhase phase = ProtectionPhase::OnlineProtected,
    const std::uint64_t gen = 7U)
{
    JournalRecord value;
    value.mode = mode;
    value.phase = phase;
    value.owner = {.principalDigest = digest(10U), .logonDigest = digest(20U), .authorizationEpoch = 5U};
    value.generation = generation(gen);
    value.generationFloor = gen - 1U;
    value.capabilities = {.status = true, .mode = true, .normalPause = true, .strictPause = false,
        .ownerReattach = true, .guardedEngineAvailable = true};
    value.clockAnchor = clock();
    return value;
}

WindowsProtectionStateLoadResult loaded(const JournalRecord& value)
{
    return {.record = value, .stamp = WindowsProtectionStateStamp{.generationFloor = value.generationFloor,
        .revision = 3U, .recordDigest = digestJournalRecord(value)}};
}

WindowsProtectionStateLoadResult corruptState()
{
    auto value = record();
    value.idempotencyReceiptCount = static_cast<std::uint8_t>(MaxProtectionReceipts + 1U);
    return {.record = value, .stamp = WindowsProtectionStateStamp{.generationFloor = value.generationFloor,
        .revision = 4U, .recordDigest = digest(200U)}};
}

JournalRecord pausedRecord()
{
    auto value = record(ProtectionMode::Normal, ProtectionPhase::PausedOpen);
    value.pause = PauseLease{PauseDurationMediumSeconds, clock(20'000U), 920'000U, selection()};
    value.resumeSelection = selection();
    return value;
}

JournalRecord pendingRecord()
{
    auto value = record(ProtectionMode::Normal, ProtectionPhase::PausePreparing);
    value.resumeSelection = selection();
    value.idempotencyReceiptCount = 2U;
    value.idempotencyReceipts[0] = {.idempotency = idem(3U, 4U), .generation = generation(5U),
        .command = ProtectionCommandKind::Release, .result = ProtectionError::None,
        .responseDigest = digest(110U), .completed = true};
    value.idempotencyReceipts[1] = {.idempotency = idem(5U, 6U), .generation = value.generation,
        .command = ProtectionCommandKind::Pause, .result = ProtectionError::DurableWriteRequired,
        .responseDigest = digest(111U), .completed = false};
    value.stageReceiptCount = 1U;
    value.stageReceipts[0] = {.stage = StageKind::Persist, .generation = generation(5U), .stageDigest = digest(120U),
        .result = ProtectionError::None, .durableCommitted = true};
    value.pendingStage = StageReceipt{.stage = StageKind::ReleaseGuard, .generation = value.generation,
        .stageDigest = digest(121U), .durableCommitted = true};
    value.pendingTransition = PendingTransition{.command = ProtectionCommandKind::Pause,
        .targetPhase = ProtectionPhase::PausedOpen, .waitingFor = StageKind::ReleaseGuard,
        .idempotency = value.idempotencyReceipts[1].idempotency,
        .requestedPauseSeconds = PauseDurationMediumSeconds,
        .releaseReason = ProtectionReleaseReason::NormalPause};
    value.lastError = ProtectionError::DurableWriteRequired;
    return value;
}

void absenceAndCorruptionAreDistinctAdmissionStates()
{
    WindowsProtectionStateLoadResult missing{.error = WindowsProtectionStateStoreError::NotFound};
    expect(admitWindowsProtectionLifecycle(WindowsProtectionLifecycleOperation::RawPolicyRemoval, missing) == WindowsProtectionLifecycleAdmission::Allowed,
        "missing lifecycle record should preserve legacy absence semantics");
    expect(admitWindowsProtectionLifecycle(WindowsProtectionLifecycleOperation::Rollback, missing) == WindowsProtectionLifecycleAdmission::Allowed,
        "missing lifecycle record should not require release for rollback");
    expect(admitWindowsProtectionLifecycle(WindowsProtectionLifecycleOperation::Update, corruptState()) == WindowsProtectionLifecycleAdmission::RecoveryRequired,
        "corrupt lifecycle record was treated as absent");
    WindowsProtectionStateLoadResult floorMismatch{.error = WindowsProtectionStateStoreError::RecoveryRequired};
    expect(admitWindowsProtectionLifecycle(WindowsProtectionLifecycleOperation::RawPolicyRemoval, floorMismatch) == WindowsProtectionLifecycleAdmission::RecoveryRequired,
        "store recovery state did not fail closed");
}

void activePausedStrictAndPendingStatesRefuseUnsafeLifecycleOperations()
{
    for (const auto operation : {WindowsProtectionLifecycleOperation::RawPolicyRemoval,
             WindowsProtectionLifecycleOperation::Rollback,
             WindowsProtectionLifecycleOperation::Update}) {
        expect(admitWindowsProtectionLifecycle(operation, loaded(record(ProtectionMode::Normal, ProtectionPhase::OnlineProtected))) ==
                WindowsProtectionLifecycleAdmission::ExplicitReleaseRequired,
            "active protected record admitted unsafe lifecycle operation");
        expect(admitWindowsProtectionLifecycle(operation, loaded(pausedRecord())) ==
                WindowsProtectionLifecycleAdmission::ExplicitReleaseRequired,
            "paused protected record admitted unsafe lifecycle operation");
        expect(admitWindowsProtectionLifecycle(operation, loaded(record(ProtectionMode::Strict, ProtectionPhase::DisconnectedProtected))) ==
                WindowsProtectionLifecycleAdmission::ExplicitReleaseRequired,
            "strict protected record admitted unsafe lifecycle operation");
        expect(admitWindowsProtectionLifecycle(operation, loaded(pendingRecord())) ==
                WindowsProtectionLifecycleAdmission::ExplicitReleaseRequired,
            "pending protected record admitted unsafe lifecycle operation");
        auto selectedRequest = record(ProtectionMode::NoBlocking, ProtectionPhase::IdleOpen);
        selectedRequest.idempotencyReceiptCount = 1U;
        selectedRequest.idempotencyReceipts[0] = {.idempotency = idem(31U, 32U), .generation = selectedRequest.generation,
            .command = ProtectionCommandKind::DisconnectProtected, .result = ProtectionError::None,
            .deadlineElapsedMs = RetainedReconnectDeadline, .completed = true};
        expect(admitWindowsProtectionLifecycle(operation, loaded(selectedRequest)) ==
                WindowsProtectionLifecycleAdmission::ExplicitReleaseRequired,
            "IdleOpen selected reconnect request admitted unsafe lifecycle operation");
        auto legacyRequest = record(ProtectionMode::NoBlocking, ProtectionPhase::IdleOpen);
        legacyRequest.legacyUnmanagedSession = true;
        legacyRequest.capabilities.guardedEngineAvailable = false;
        legacyRequest.capabilities.normalPause = false;
        expect(admitWindowsProtectionLifecycle(operation, loaded(legacyRequest)) ==
                WindowsProtectionLifecycleAdmission::ExplicitReleaseRequired,
            "IdleOpen legacy selected request admitted unsafe lifecycle operation");
    }
    expect(admitWindowsProtectionLifecycle(WindowsProtectionLifecycleOperation::Update,
            loaded(record(ProtectionMode::Normal, ProtectionPhase::IdleOpen))) == WindowsProtectionLifecycleAdmission::Allowed,
        "released normal idle record blocked update");
    expect(admitWindowsProtectionLifecycle(WindowsProtectionLifecycleOperation::Rollback,
            loaded(record(ProtectionMode::Strict, ProtectionPhase::IdleOpen))) == WindowsProtectionLifecycleAdmission::Allowed,
        "released strict idle record blocked rollback by mode alone");
    expect(admitWindowsProtectionLifecycle(static_cast<WindowsProtectionLifecycleOperation>(255U),
            loaded(record(ProtectionMode::Normal, ProtectionPhase::IdleOpen))) == WindowsProtectionLifecycleAdmission::RecoveryRequired,
        "unknown lifecycle operation was admitted");
}

void uninstallPrepareIsTypedAndPreservesAuthorityHistory()
{
    const auto before = pendingRecord();
    const auto prepared = prepareWindowsProtectionUninstallIntent(before);
    expect(prepared.has_value() && validProtectionJournalRecord(*prepared), "uninstall intent did not produce a valid journal record");
    expect(prepared->owner == before.owner && prepared->idempotencyReceiptCount == before.idempotencyReceiptCount,
        "uninstall intent did not preserve owner and idempotency history");
    expect(prepared->stageReceiptCount == before.stageReceiptCount + 1U && prepared->stageReceipts[0].stageDigest == before.stageReceipts[0].stageDigest,
        "uninstall intent did not preserve prior stage history before terminalizing pending stage");
    expect(prepared->idempotencyReceipts[1].completed && prepared->idempotencyReceipts[1].result == ProtectionError::RecoveryRequired,
        "uninstall intent did not terminalize old pending idempotency receipt");
    expect(prepared->stageReceipts[1].stage == StageKind::ReleaseGuard && prepared->stageReceipts[1].result == ProtectionError::RecoveryRequired,
        "uninstall intent did not terminalize old pending native stage receipt");
    expect(prepared->generation.machineSessionId == before.generation.machineSessionId &&
            prepared->generation.value == before.generation.value + 1U && prepared->generationFloor == prepared->generation.value,
        "uninstall intent did not bind exact next generation and floor");
    expect(prepared->phase == ProtectionPhase::ReleasePreparing && !prepared->pause && prepared->resumeSelection == before.resumeSelection,
        "uninstall intent did not move to release preparation while preserving restart selection evidence");
    expect(prepared->pendingTransition && prepared->pendingTransition->command == ProtectionCommandKind::Release &&
            prepared->pendingTransition->targetPhase == ProtectionPhase::IdleOpen &&
            prepared->pendingTransition->waitingFor == StageKind::Cleanup &&
            prepared->pendingTransition->releaseReason == ProtectionReleaseReason::Uninstall,
        "uninstall intent did not encode typed uninstall release reason");
    expect(prepared->pendingStage && prepared->pendingStage->stage == StageKind::Cleanup &&
            prepared->pendingStage->generation == prepared->generation && prepared->pendingStage->durableCommitted &&
            !prepared->pendingStage->nativeApplied && !isZeroDigest(prepared->pendingStage->stageDigest),
        "uninstall intent did not prepare exact durable cleanup stage");
}

void uninstallCompletionRequiresVerifiedCleanupAndRecordsExactReceipt()
{
    const auto prepared = prepareWindowsProtectionUninstallIntent(pendingRecord());
    expect(prepared.has_value(), "unable to prepare uninstall fixture");
    const auto failed = completeWindowsProtectionUninstallIntent(*prepared, false);
    expect(!failed.has_value(), "unverified uninstall cleanup returned an IdleOpen record");
    auto mismatched = *prepared;
    mismatched.pendingTransition->releaseReason = ProtectionReleaseReason::ExplicitOwnerRelease;
    expect(!completeWindowsProtectionUninstallIntent(mismatched, true).has_value(),
        "completion accepted a non-uninstall release reason");
    const auto completed = completeWindowsProtectionUninstallIntent(*prepared, true);
    expect(completed.has_value() && validProtectionJournalRecord(*completed), "verified uninstall completion did not produce a valid record");
    expect(completed->phase == ProtectionPhase::IdleOpen && !completed->pendingStage && !completed->pendingTransition &&
            !completed->pause && !completed->crash.markerOpen && completed->owner == prepared->owner,
        "verified uninstall completion did not clear only transient protection state");
    expect(completed->stageReceiptCount == prepared->stageReceiptCount + 1U, "cleanup completion receipt was not appended");
    const auto& receipt = completed->stageReceipts[completed->stageReceiptCount - 1U];
    expect(receipt.stage == StageKind::Cleanup && receipt.generation == prepared->generation &&
            receipt.stageDigest == prepared->pendingStage->stageDigest && receipt.durableCommitted &&
            receipt.nativeApplied && receipt.result == ProtectionError::None,
        "cleanup completion receipt did not exactly match the prepared cleanup stage");
    expect(completed->generation == prepared->generation && completed->generationFloor == prepared->generationFloor,
        "uninstall completion changed generation or floor");
}

void uninstallOverflowAndInvalidRecordsAreDenied()
{
    auto maxed = record(ProtectionMode::Normal, ProtectionPhase::OnlineProtected, (std::numeric_limits<std::uint64_t>::max)());
    maxed.generationFloor = maxed.generation.value;
    expect(validProtectionJournalRecord(maxed), "max-generation fixture invalid before overflow check");
    expect(!prepareWindowsProtectionUninstallIntent(maxed).has_value(), "uninstall prepare overflow was accepted");
    auto invalid = record();
    invalid.capabilities.strictPause = true;
    expect(!prepareWindowsProtectionUninstallIntent(invalid).has_value(), "invalid source record prepared uninstall intent");
    auto ordinary = record();
    expect(!completeWindowsProtectionUninstallIntent(ordinary, true).has_value(),
        "completion accepted a record that was not a prepared uninstall intent");
}

void allScopeMachineMaintenance() {
    for(const auto count:{0U,1U,4U})for(const auto operation:{WindowsProtectionLifecycleOperation::Uninstall,WindowsProtectionLifecycleOperation::MachineMaintenance}) {
        expect(!windowsProtectionScopeSelectionRequired(operation,count>0),"maintenance incorrectly requires selected SID");
        for(const auto& original:{record(ProtectionMode::Strict),pausedRecord(),pendingRecord()}){
            expect(admitWindowsProtectionLifecycle(operation,loaded(original))==WindowsProtectionLifecycleAdmission::Allowed,"Strict/pause/debt blocked machine cleanup");
            const auto intent=prepareWindowsProtectionUninstallIntent(original,operation==WindowsProtectionLifecycleOperation::Uninstall ? ProtectionReleaseReason::Uninstall:ProtectionReleaseReason::AdministrativeRecovery);
            expect(intent.has_value(),"all-scope durable intent refused");
            expect(!completeWindowsProtectionUninstallIntent(*intent,false),"cleanup debt admitted complete");
            const auto complete=completeWindowsProtectionUninstallIntent(*intent,true);
            expect(complete && complete->phase==ProtectionPhase::IdleOpen && !complete->pause &&
                complete->mode==original.mode && complete->owner==original.owner && complete->generationFloor>=original.generationFloor,"maintenance changed retained authority/Strict preference");
        }
    }
    expect(windowsProtectionScopeSelectionRequired(WindowsProtectionLifecycleOperation::Rollback,true),"downgrade lost explicit SID requirement");
}

void maintenanceReleaseRevokesEveryConnectionAuthorityBeforeAndAfterCleanup()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        for (const auto phase : {ProtectionPhase::IdleOpen, ProtectionPhase::ConnectingProtected,
                 ProtectionPhase::OnlineProtected, ProtectionPhase::DisconnectedProtected,
                 ProtectionPhase::RecoveryProtected, ProtectionPhase::SafeModeProtected,
                 ProtectionPhase::PausedOpen}) {
            for (const auto reason : {ProtectionReleaseReason::Uninstall, ProtectionReleaseReason::AdministrativeRecovery}) {
                for (const auto pressure : {1U, static_cast<unsigned>(MaxProtectionReceipts)}) {
                    auto original = record(mode, phase, 40U);
                    original.modeExplicitlyChosen = true;
                    original.recoveryDeadlineElapsedMs = 55'000U;
                    original.resumeSelection = selection();
                    original.crash = {.windowStartElapsedMs = 1'000U, .incompleteRiskyStarts = 2U, .markerOpen = true};
                    if (phase == ProtectionPhase::PausedOpen)
                        original.pause = PauseLease{PauseDurationMediumSeconds, clock(20'000U), 920'000U, selection()};
                    original.idempotencyReceiptCount = static_cast<std::uint8_t>(pressure);
                    for (unsigned i = 0U; i < pressure; ++i) {
                        original.idempotencyReceipts[i] = {.idempotency = idem(static_cast<std::uint8_t>(i + 1U), static_cast<std::uint8_t>(i + 80U)),
                            .generation = generation(20U + i),
                            .command = i == 0U ? ProtectionCommandKind::DisconnectProtected : ProtectionCommandKind::SetMode,
                            .result = ProtectionError::None, .deadlineElapsedMs = RetainedReconnectDeadline,
                            .responseDigest = digest(static_cast<std::uint8_t>(i + 100U)), .completed = true};
                    }
                    expect(validProtectionJournalRecord(original) && retainsReconnectProtection(original),
                        "retained maintenance fixture did not represent a live requested connection");
                    const auto prepared = prepareWindowsProtectionUninstallIntent(original, reason);
                    expect(prepared && windowsProtectionMaintenanceReleaseRequested(*prepared) &&
                        !retainsReconnectProtection(*prepared) && !prepared->recoveryDeadlineElapsedMs && !prepared->pause &&
                        !prepared->legacyUnmanagedSession && !prepared->crash.markerOpen &&
                        prepared->crash.incompleteRiskyStarts == 0U && prepared->crash.windowStartElapsedMs == 0U,
                        "durable maintenance preparation retained reconnect authority across a cleanup crash");
                    expect(prepared->owner == original.owner && prepared->mode == original.mode &&
                        prepared->modeExplicitlyChosen == original.modeExplicitlyChosen &&
                        prepared->idempotencyReceiptCount == original.idempotencyReceiptCount,
                        "maintenance revocation lost owner, preference or bounded idempotency history");
                    const auto complete = completeWindowsProtectionUninstallIntent(*prepared, true);
                    expect(complete && complete->phase == ProtectionPhase::IdleOpen &&
                        !retainsReconnectProtection(*complete) && !complete->resumeSelection &&
                        !complete->pause && !complete->recoveryDeadlineElapsedMs &&
                        !complete->pendingStage && !complete->pendingTransition && !complete->legacyUnmanagedSession &&
                        complete->owner == original.owner && complete->mode == original.mode &&
                        complete->modeExplicitlyChosen == original.modeExplicitlyChosen,
                        "verified maintenance did not produce canonical dormant preference state");
                    for (const auto operation : {WindowsProtectionLifecycleOperation::Update,
                             WindowsProtectionLifecycleOperation::Rollback, WindowsProtectionLifecycleOperation::RawPolicyRemoval})
                        expect(admitWindowsProtectionLifecycle(operation, loaded(*complete)) == WindowsProtectionLifecycleAdmission::Allowed,
                            "completed maintenance retained a connection gate during upgrade/downgrade");
                    // An already-written pre-H intent can be resumed by H.
                    auto oldIntent = *prepared;
                    for (unsigned i = 0U; i < pressure; ++i)
                        oldIntent.idempotencyReceipts[i].deadlineElapsedMs = RetainedReconnectDeadline;
                    oldIntent.recoveryDeadlineElapsedMs = 55'000U;
                    oldIntent.crash = original.crash;
                    expect(retainsReconnectProtection(oldIntent), "pre-H pending fixture lost its retained marker");
                    const auto resumed = completeWindowsProtectionUninstallIntent(oldIntent, true);
                    expect(resumed && !retainsReconnectProtection(*resumed) && !resumed->recoveryDeadlineElapsedMs &&
                        !resumed->crash.markerOpen && resumed->crash.incompleteRiskyStarts == 0U,
                        "completion trusted stale reconnect markers from an earlier prepared maintenance intent");
                    auto oldCompleted = *complete;
                    for (unsigned i = 0U; i < pressure; ++i)
                        oldCompleted.idempotencyReceipts[i].deadlineElapsedMs = RetainedReconnectDeadline;
                    oldCompleted.recoveryDeadlineElapsedMs = 55'000U;
                    oldCompleted.crash = original.crash;
                    expect(retainsReconnectProtection(oldCompleted) && windowsProtectionMaintenanceReleaseCompleted(oldCompleted),
                        "exact old completed maintenance cleanup was not recognized");
                    const auto normalized = normalizeWindowsProtectionMaintenanceRelease(oldCompleted);
                    expect(normalized && !retainsReconnectProtection(*normalized) && !normalized->recoveryDeadlineElapsedMs &&
                        !normalized->crash.markerOpen && normalized->generation == oldCompleted.generation &&
                        normalized->owner == oldCompleted.owner && normalized->mode == oldCompleted.mode,
                        "authenticated pre-H completed maintenance revived request or changed owner/generation");
                }
            }
        }
    }
    auto legacy = record(ProtectionMode::NoBlocking, ProtectionPhase::IdleOpen);
    legacy.legacyUnmanagedSession = true;
    legacy.capabilities.guardedEngineAvailable = false;
    legacy.capabilities.normalPause = false;
    const auto preparedLegacy = prepareWindowsProtectionUninstallIntent(legacy, ProtectionReleaseReason::AdministrativeRecovery);
    expect(preparedLegacy && !preparedLegacy->legacyUnmanagedSession,
        "durable maintenance retained legacy requested-connection authority");
    auto released = record(ProtectionMode::Normal, ProtectionPhase::IdleOpen);
    released.idempotencyReceiptCount = 1U;
    released.idempotencyReceipts[0] = {.idempotency = idem(3U, 4U), .generation = released.generation,
        .command = ProtectionCommandKind::DisconnectProtected, .result = ProtectionError::None,
        .deadlineElapsedMs = ReleasedReconnectDeadline, .completed = true};
    const auto releasedIntent = prepareWindowsProtectionUninstallIntent(released, ProtectionReleaseReason::AdministrativeRecovery);
    const auto releasedComplete = releasedIntent ? completeWindowsProtectionUninstallIntent(*releasedIntent, true) : std::nullopt;
    expect(releasedComplete && releasedComplete->idempotencyReceipts[0].deadlineElapsedMs == ReleasedReconnectDeadline &&
        !retainsReconnectProtection(*releasedComplete),
        "maintenance discarded harmless terminal proof or revived an ended request");
}

void maintenanceReleaseRecognitionRejectsLookalikeStages()
{
    const auto prepared = prepareWindowsProtectionUninstallIntent(record(ProtectionMode::Strict), ProtectionReleaseReason::AdministrativeRecovery);
    expect(prepared && windowsProtectionMaintenanceReleaseRequested(*prepared), "typed maintenance fixture not recognized");
    auto invalid = *prepared; invalid.pendingStage->generation.value -= 1U;
    expect(!windowsProtectionMaintenanceReleaseRequested(invalid), "maintenance recognized a different stage generation");
    invalid = *prepared; invalid.pendingStage->durableCommitted = false;
    expect(!windowsProtectionMaintenanceReleaseRequested(invalid), "maintenance recognized an uncommitted cleanup");
    invalid = *prepared; invalid.generationFloor -= 1U;
    expect(!windowsProtectionMaintenanceReleaseRequested(invalid), "maintenance recognized an unreserved cleanup generation");
    invalid = *prepared; invalid.pendingTransition->releaseReason = ProtectionReleaseReason::NormalDisconnect;
    expect(!windowsProtectionMaintenanceReleaseRequested(invalid), "maintenance recognized ordinary disconnect as administrative release");
    invalid = *prepared; invalid.pendingStage->stageDigest = {};
    expect(!windowsProtectionMaintenanceReleaseRequested(invalid), "maintenance recognized an empty cleanup digest");
    const auto complete = completeWindowsProtectionUninstallIntent(*prepared, true);
    expect(complete && windowsProtectionMaintenanceReleaseCompleted(*complete), "completed maintenance fixture not recognized");
    invalid = *complete; invalid.stageReceipts[invalid.stageReceiptCount - 1U].generation.value -= 1U;
    expect(!normalizeWindowsProtectionMaintenanceRelease(invalid), "old cleanup receipt revoked a newer request");
    invalid = *complete; invalid.stageReceipts[invalid.stageReceiptCount - 1U].nativeApplied = false;
    expect(!normalizeWindowsProtectionMaintenanceRelease(invalid), "unapplied cleanup receipt revoked a connection request");
    invalid = *complete; invalid.generationFloor -= 1U;
    expect(!normalizeWindowsProtectionMaintenanceRelease(invalid), "unreserved completed cleanup revoked a connection request");
}

void externalMaintenancePublishesOwnerStopBeforeNativeCleanup()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        for (const auto reason : {ProtectionReleaseReason::AdministrativeRecovery, ProtectionReleaseReason::Uninstall}) {
            for (const auto pressure : {0U, static_cast<unsigned>(MaxProtectionReceipts)}) {
                auto original = record(mode, ProtectionPhase::OnlineProtected, 40U);
                original.resumeSelection = selection();
                original.idempotencyReceiptCount = static_cast<std::uint8_t>(pressure);
                for (unsigned i = 0U; i < pressure; ++i)
                    original.idempotencyReceipts[i] = {.idempotency = idem(static_cast<std::uint8_t>(i + 1U), 90U),
                        .generation = generation(20U + i), .command = ProtectionCommandKind::SetMode, .completed = true};
                const auto intent = prepareWindowsProtectionUninstallIntent(original, reason,
                    WindowsProtectionMaintenanceOrigin::ExternalAdministrative);
                const auto row = "mode=" + std::to_string(static_cast<unsigned>(mode)) + " reason=" +
                    std::to_string(static_cast<unsigned>(reason)) + " pressure=" + std::to_string(pressure);
                expect(intent && windowsProtectionMaintenanceReleaseRequested(*intent), "external maintenance preparation failed: " + row);
                expect(lastExplicitOwnerStopGeneration(*intent) == intent->generation,
                    "external administrative/uninstall preparation left old Connect authority alive before cleanup");
                const auto encoded = encodeProtectionJournal(*intent);
                const auto reloaded = decodeProtectionJournal(std::span<const std::uint8_t>(encoded.bytes.data(), encoded.size));
                expect(encoded.error == ProtectionError::None && reloaded.error == ProtectionError::None &&
                    lastExplicitOwnerStopGeneration(reloaded.record) == intent->generation,
                    "external revocation did not survive journal round trip before cleanup");
                const auto complete = completeWindowsProtectionUninstallIntent(*intent, true, false,
                    WindowsProtectionMaintenanceOrigin::ExternalAdministrative);
                expect(complete && lastExplicitOwnerStopGeneration(*complete) == intent->generation &&
                    complete->owner == original.owner && complete->mode == mode,
                    "external verified cleanup lost revocation or retained owner preference");
            }
        }
    }
}

void maintenanceOriginSeparatesExternalRevocationFromInternalRecovery()
{
    const auto original = record(ProtectionMode::NoBlocking, ProtectionPhase::OnlineProtected, 40U);
    const auto internal = prepareWindowsProtectionUninstallIntent(original, ProtectionReleaseReason::AdministrativeRecovery,
        WindowsProtectionMaintenanceOrigin::InternalCleanup);
    expect(internal && !lastExplicitOwnerStopGeneration(*internal),
        "internal terminal/startup cleanup created owner-Stop revocation");
    const auto internalComplete = completeWindowsProtectionUninstallIntent(*internal, true, false,
        WindowsProtectionMaintenanceOrigin::InternalCleanup);
    expect(internalComplete && !lastExplicitOwnerStopGeneration(*internalComplete),
        "internal cleanup completion created owner-Stop revocation");
    // A caller at an authenticated external entry may finish a legacy pending
    // intent. Ordinary startup must preserve the same old intent unmarked.
    const auto externalComplete = completeWindowsProtectionUninstallIntent(*internal, true, false,
        WindowsProtectionMaintenanceOrigin::ExternalAdministrative);
    expect(externalComplete && lastExplicitOwnerStopGeneration(*externalComplete) == internal->generation,
        "external completion of an older prepared intent left old authority valid");
    const auto nextInternal = prepareWindowsProtectionUninstallIntent(*externalComplete, ProtectionReleaseReason::AdministrativeRecovery,
        WindowsProtectionMaintenanceOrigin::InternalCleanup);
    expect(nextInternal && lastExplicitOwnerStopGeneration(*nextInternal) == internal->generation &&
        nextInternal->generation.value > internal->generation.value,
        "internal cleanup advanced or discarded an earlier genuine external watermark");
    const auto invalidOrigin = static_cast<WindowsProtectionMaintenanceOrigin>(255U);
    expect(!prepareWindowsProtectionUninstallIntent(original, ProtectionReleaseReason::AdministrativeRecovery, invalidOrigin) &&
        !completeWindowsProtectionUninstallIntent(*internal, true, false, invalidOrigin),
        "unknown maintenance origin was accepted");
    auto identityless = JournalRecord{};
    const auto releaseOnly = prepareWindowsProtectionUninstallIntent(identityless, ProtectionReleaseReason::AdministrativeRecovery,
        WindowsProtectionMaintenanceOrigin::ExternalAdministrative);
    expect(releaseOnly && !lastExplicitOwnerStopGeneration(*releaseOnly) && releaseOnly->owner == PrincipalIdentity{} &&
        isZeroSessionId(releaseOnly->generation.machineSessionId),
        "identity-less corrupt-state recovery fabricated owner/Connect authority");
}

} // namespace

void corruptAllowlistCannotPreventMachineUninstall()
{
    const std::vector<std::uint8_t> corruptPolicy{'b','r','o','k','e','n'};
    expect(!decodeWindowsClientUserPolicy(corruptPolicy), "corrupt allowlist fixture unexpectedly valid");
    for (auto original : {record(ProtectionMode::Strict), pausedRecord(), pendingRecord()}) {
        expect(admitWindowsProtectionLifecycle(WindowsProtectionLifecycleOperation::Uninstall, loaded(original)) ==
            WindowsProtectionLifecycleAdmission::Allowed, "machine cleanup depends on allowlist");
        const auto intent = prepareWindowsProtectionUninstallIntent(original);
        expect(intent.has_value(), "corrupt-allowlist machine intent refused");
        const auto complete = completeWindowsProtectionUninstallIntent(*intent, true);
        expect(complete.has_value() && admitWindowsProtectionLifecycle(WindowsProtectionLifecycleOperation::RawPolicyRemoval,
            loaded(*complete)) == WindowsProtectionLifecycleAdmission::Allowed, "final owned absence verification blocks uninstall");
    }
}

void finalUninstallRetiresOwnerOnlyAfterExactVerifiedCleanup()
{
    const auto original = record(ProtectionMode::Strict);
    const auto prepared = prepareWindowsProtectionUninstallIntent(original);
    expect(prepared.has_value(), "uninstall owner retirement fixture refused");
    expect(!completeWindowsProtectionUninstallIntent(*prepared, false, true),
        "unverified cleanup retired the protection owner");
    const auto completed = completeWindowsProtectionUninstallIntent(*prepared, true, true);
    expect(completed && validProtectionJournalRecord(*completed) && completed->owner == PrincipalIdentity{} &&
        completed->mode == ProtectionMode::NoBlocking && !completed->modeExplicitlyChosen &&
        completed->phase == ProtectionPhase::IdleOpen && !completed->resumeSelection && !completed->pause &&
        completed->generation == prepared->generation && completed->generationFloor == prepared->generationFloor &&
        completed->stageReceiptCount == prepared->stageReceiptCount + 1U,
        "completed uninstall retained its old owner/Strict block or discarded generation history");
    const auto maintenance = prepareWindowsProtectionUninstallIntent(original, ProtectionReleaseReason::AdministrativeRecovery);
    expect(maintenance && !completeWindowsProtectionUninstallIntent(*maintenance, true, true),
        "ordinary maintenance could request uninstall-only owner retirement");
    const auto retained = completeWindowsProtectionUninstallIntent(*maintenance, true);
    expect(retained && retained->owner == original.owner && retained->mode == ProtectionMode::Strict,
        "ordinary update/recovery lost the user's explicit Strict preference");
}

void freshUninstalledOwnerAdmissionConsumesOnlyAuthenticatedStateAfterNativeAbsenceProof()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        auto dormant = record(mode, ProtectionPhase::IdleOpen);
        expect(canRetireWindowsUninstalledProtectionOwnerReadOnly(dormant),
            "authenticated dormant orphan could not be retired for a fresh install");
        const auto prepared = prepareWindowsProtectionUninstallIntent(dormant);
        expect(prepared && canRetireWindowsUninstalledProtectionOwnerReadOnly(*prepared),
            "exact interrupted uninstall receipt stranded the next fresh-install attempt");
        auto foreignIntent = *prepared;
        foreignIntent.pendingTransition->releaseReason = ProtectionReleaseReason::AdministrativeRecovery;
        expect(canRetireWindowsUninstalledProtectionOwnerReadOnly(foreignIntent),
            "fresh uninstall could not terminalize a stale authenticated maintenance intent");
        for (const auto phase : {ProtectionPhase::OnlineProtected, ProtectionPhase::ConnectingProtected,
                 ProtectionPhase::DisconnectedProtected, ProtectionPhase::RecoveryProtected}) {
            dormant.phase = phase;
            expect(canRetireWindowsUninstalledProtectionOwnerReadOnly(dormant),
                "fresh uninstall could not terminalize stale metadata after complete native absence proof");
        }
        dormant.idempotencyReceiptCount = static_cast<std::uint8_t>(MaxProtectionReceipts + 1U);
        expect(!canRetireWindowsUninstalledProtectionOwnerReadOnly(dormant),
            "fresh-install cleanup accepted a structurally unauthenticatable record");
    }
}

int main()
{
    try {
        externalMaintenancePublishesOwnerStopBeforeNativeCleanup();
        maintenanceOriginSeparatesExternalRevocationFromInternalRecovery();
        allScopeMachineMaintenance();
        maintenanceReleaseRevokesEveryConnectionAuthorityBeforeAndAfterCleanup();
        maintenanceReleaseRecognitionRejectsLookalikeStages();
        corruptAllowlistCannotPreventMachineUninstall();
        absenceAndCorruptionAreDistinctAdmissionStates();
        activePausedStrictAndPendingStatesRefuseUnsafeLifecycleOperations();
        uninstallPrepareIsTypedAndPreservesAuthorityHistory();
        uninstallCompletionRequiresVerifiedCleanupAndRecordsExactReceipt();
        uninstallOverflowAndInvalidRecordsAreDenied();
        finalUninstallRetiresOwnerOnlyAfterExactVerifiedCleanup();
        freshUninstalledOwnerAdmissionConsumesOnlyAuthenticatedStateAfterNativeAbsenceProof();
        std::cout << "Windows protection lifecycle gate tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Windows protection lifecycle gate tests failed: " << error.what() << '\n';
        return 1;
    }
}
