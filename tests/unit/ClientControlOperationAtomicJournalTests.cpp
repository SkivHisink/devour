#include "client/ClientControlOperationAtomicJournal.h"
#include "client/ClientControlOperationRecordCodec.h"
#include "profile/SecretBytes.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <iostream>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using devour::client::ClientControlOperation;
using devour::client::ClientControlOperationAtomicJournal;
using devour::client::ClientControlOperationJournalError;
using devour::client::ClientControlOperationPhase;
using devour::client::ClientControlOperationRecord;
using devour::client::ClientControlOperationRecordBackendError;
using devour::client::ClientControlOperationRecordBackendLoad;
using devour::client::ClientControlOperationResetDecision;
using devour::client::SessionTokens;

constexpr std::int64_t Now = 1785220800;
constexpr std::string_view DeviceId =
    "22222222-2222-4222-8222-222222222222";
constexpr std::string_view ProfileId =
    "33333333-3333-4333-8333-333333333333";
constexpr std::string_view RefreshFamilyId =
    "44444444-4444-4444-8444-444444444444";
constexpr std::string_view OperationId =
    "55555555-5555-4555-8555-555555555555";

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

devour::profile::SecretBytes secret(const std::string_view value)
{
    return devour::profile::SecretBytes(
        std::vector<std::uint8_t>(value.begin(), value.end()));
}

std::string idempotencyKey(const bool alternate = false)
{
    return alternate
        ? "77777777-7777-4777-8777-777777777777"
        : "66666666-6666-4666-8666-666666666666";
}

ClientControlOperationRecord prepared(
    const ClientControlOperation operation,
    const bool alternate = false)
{
    ClientControlOperationRecord record{
        .operation = operation,
        .phase = ClientControlOperationPhase::Prepared,
        .idempotencyKey = idempotencyKey(alternate),
        .deviceId = std::string(DeviceId),
        .profileId = std::string(ProfileId),
        .refreshFamilyId = std::string(RefreshFamilyId),
        .encryptionKeyId =
            "x25519-0123456789abcdef0123456789abcdef0123456789abcdef01234567",
        .reconcileReason =
            devour::client::ReconcileReason::CacheRecovery,
        .lastAcceptedVersion =
            operation == ClientControlOperation::ReconcileProfile
            ? 42U
            : 0U,
        .retryUntilUnixSeconds = Now + 86400,
        .requestCredential =
            operation == ClientControlOperation::RefreshSession
            ? secret("original-refresh-credential-000000000000000")
            : secret("pending-access-token-000000000000000000000"),
        .requestCredentialExpiresAtUnixSeconds =
            operation == ClientControlOperation::RefreshSession
            ? 0
            : Now + 600,
    };
    record.signingPublicKey.fill(alternate ? 0x22U : 0x11U);
    return record;
}

SessionTokens refreshOutcome(const bool alternate = false)
{
    return {
        .accessToken = alternate
            ? secret("alternate-access-token-000000000000000000")
            : secret("rotated-access-token-00000000000000000000"),
        .accessExpiresAtUnixSeconds = Now + 600,
        .refreshCredential = alternate
            ? secret("alternate-refresh-credential-0000000000000")
            : secret("rotated-refresh-credential-00000000000000"),
        .refreshFamilyId = std::string(RefreshFamilyId),
    };
}

class MemoryAtomicBackend final
    : public devour::client::IClientControlOperationRecordBackend {
public:
    [[nodiscard]] ClientControlOperationRecordBackendLoad load() override
    {
        if (loadError != ClientControlOperationRecordBackendError::None) {
            return {.error = loadError};
        }
        if (record.empty()) {
            return {
                .error =
                    ClientControlOperationRecordBackendError::NotFound,
            };
        }
        return {
            .record = devour::profile::SecretBytes(record),
            .error = ClientControlOperationRecordBackendError::None,
        };
    }

    [[nodiscard]] ClientControlOperationRecordBackendError addIfAbsent(
        const std::span<const std::uint8_t> candidate,
        const std::span<const std::uint8_t> candidateBinding) override
    {
        if (writeError != ClientControlOperationRecordBackendError::None) {
            return writeError;
        }
        if (addConflicts > 0U) {
            --addConflicts;
            return ClientControlOperationRecordBackendError::Conflict;
        }
        if (!record.empty()) {
            return ClientControlOperationRecordBackendError::Conflict;
        }
        record.assign(candidate.begin(), candidate.end());
        binding.assign(candidateBinding.begin(), candidateBinding.end());
        return ClientControlOperationRecordBackendError::None;
    }

    [[nodiscard]] ClientControlOperationRecordBackendError
    replaceIfBindingMatches(
        const std::span<const std::uint8_t> candidate,
        const std::span<const std::uint8_t> expectedBinding,
        const std::span<const std::uint8_t> replacementBinding) override
    {
        if (writeError != ClientControlOperationRecordBackendError::None) {
            return writeError;
        }
        if (onReplaceConflict) {
            auto callback = std::move(onReplaceConflict);
            callback();
            return ClientControlOperationRecordBackendError::Conflict;
        }
        if (replaceConflicts > 0U) {
            --replaceConflicts;
            return ClientControlOperationRecordBackendError::Conflict;
        }
        if (record.empty() ||
            !std::ranges::equal(binding, expectedBinding)) {
            return ClientControlOperationRecordBackendError::Conflict;
        }
        record.assign(candidate.begin(), candidate.end());
        binding.assign(
            replacementBinding.begin(), replacementBinding.end());
        return ClientControlOperationRecordBackendError::None;
    }

    [[nodiscard]] ClientControlOperationRecordBackendError
    removeIfBindingMatches(
        const std::span<const std::uint8_t> expectedBinding) override
    {
        if (writeError != ClientControlOperationRecordBackendError::None) {
            return writeError;
        }
        if (removeConflicts > 0U) {
            --removeConflicts;
            return ClientControlOperationRecordBackendError::Conflict;
        }
        if (record.empty()) {
            return ClientControlOperationRecordBackendError::NotFound;
        }
        if (!std::ranges::equal(binding, expectedBinding)) {
            return ClientControlOperationRecordBackendError::Conflict;
        }
        devour::profile::secureWipe(record);
        record.clear();
        devour::profile::secureWipe(binding);
        binding.clear();
        return ClientControlOperationRecordBackendError::None;
    }

    std::vector<std::uint8_t> record;
    std::vector<std::uint8_t> binding;
    std::size_t addConflicts{0U};
    std::size_t replaceConflicts{0U};
    std::size_t removeConflicts{0U};
    ClientControlOperationRecordBackendError loadError{
        ClientControlOperationRecordBackendError::None};
    ClientControlOperationRecordBackendError writeError{
        ClientControlOperationRecordBackendError::None};
    std::function<void()> onReplaceConflict;
};

void codecReadsRBCO0001WritesRBCO0002AndRejectsCorruption()
{
    auto source = prepared(ClientControlOperation::RefreshSession);
    auto bytes = devour::client::client_control_record::serialize(source);
    expect(
        bytes.size() > 8U &&
            std::string_view(
                reinterpret_cast<const char*>(bytes.data()), 8U) ==
                "RBCO0002",
        "portable codec did not write the continuation schema");
    auto parsed = devour::client::client_control_record::parse(bytes);
    expect(
        parsed && devour::client::client_control_record::sameRecord(
                      *parsed, source),
        "portable codec did not round-trip a prepared record");
    // RBCO0001 is the exact original payload without the v2 continuation byte.
    auto legacy = bytes;
    legacy[7U] = static_cast<std::uint8_t>('1');
    legacy.pop_back();
    auto parsedLegacy = devour::client::client_control_record::parse(legacy);
    expect(parsedLegacy &&
        devour::client::client_control_record::sameRecord(*parsedLegacy, source),
        "legacy RBCO0001 was not adopted without reinterpreting fields");
    bytes.back() ^= 0xffU;
    expect(
        !devour::client::client_control_record::parse(bytes),
        "portable codec accepted a corrupted field");
    bytes.resize(8U);
    expect(
        !devour::client::client_control_record::parse(bytes),
        "portable codec accepted a truncated record");
}

ClientControlOperationRecord refreshContinuing(
    const ClientControlOperationRecord& mutation)
{
    auto refresh = prepared(ClientControlOperation::RefreshSession, true);
    refresh.signingPublicKey = mutation.signingPublicKey;
    refresh.continuation = devour::client::ClientControlOperationContinuation{
        .operation = mutation.operation,
        .idempotencyKey = mutation.idempotencyKey,
        .reconcileReason = mutation.reconcileReason,
        .lastAcceptedVersion = mutation.lastAcceptedVersion,
        .retryUntilUnixSeconds = mutation.retryUntilUnixSeconds,
    };
    return refresh;
}

void continuationSurvivesRestartAndExpiredCachedRefresh()
{
    for (const auto operation : {ClientControlOperation::ReconcileProfile,
             ClientControlOperation::RevokeDevice}) {
        MemoryAtomicBackend backend;
        ClientControlOperationAtomicJournal original(backend);
        auto mutation = prepared(operation);
        auto refresh = refreshContinuing(mutation);
        expect(original.prepare(mutation) == ClientControlOperationJournalError::None,
            "unable to prepare original continuation mutation");
        backend.writeError = ClientControlOperationRecordBackendError::StorageFailure;
        expect(original.replaceForContinuation(mutation, refresh) ==
                ClientControlOperationJournalError::StorageFailure &&
            original.load().record->operation == operation,
            "failed continuation write destroyed original mutation");
        backend.writeError = ClientControlOperationRecordBackendError::None;
        expect(original.replaceForContinuation(mutation, refresh) ==
                ClientControlOperationJournalError::None &&
            original.replaceForContinuation(mutation, refresh) ==
                ClientControlOperationJournalError::None,
            "mutation-to-refresh continuation was not atomic and idempotent");
        ClientControlOperationAtomicJournal afterPrepareRestart(backend);
        auto preparedRefresh = afterPrepareRestart.load();
        expect(preparedRefresh.loaded() && preparedRefresh.record->continuation &&
            *preparedRefresh.record->continuation == *refresh.continuation &&
            afterPrepareRestart.clear(refresh.idempotencyKey) ==
                ClientControlOperationJournalError::InvalidTransition,
            "restart or clear lost original mutation intent");
        auto cached = refreshOutcome();
        expect(afterPrepareRestart.markRefreshApplied(refresh.idempotencyKey, cached) ==
            ClientControlOperationJournalError::None,
            "unable to commit cached refresh response");
        ClientControlOperationAtomicJournal afterApplyRestart(backend);
        auto appliedRefresh = afterApplyRestart.load();
        expect(appliedRefresh.loaded() && appliedRefresh.record->continuation &&
            appliedRefresh.record->phase == ClientControlOperationPhase::Applied,
            "restart forgot applied refresh or original mutation");
        // An already-expired cached access token requires another refresh. The
        // new journal retains both the rotated secret and original mutation.
        auto fresh = refreshContinuing(mutation);
        fresh.idempotencyKey = "88888888-8888-4888-8888-888888888888";
        fresh.requestCredential = secret("rotated-refresh-credential-00000000000000");
        expect(afterApplyRestart.replaceForContinuation(*appliedRefresh.record, fresh) ==
            ClientControlOperationJournalError::None,
            "fresh refresh lost expired-response continuation");
        ClientControlOperationAtomicJournal afterRotateRestart(backend);
        auto rotated = afterRotateRestart.load();
        expect(rotated.loaded() && rotated.record->continuation &&
            rotated.record->idempotencyKey == fresh.idempotencyKey &&
            rotated.record->continuation->idempotencyKey == mutation.idempotencyKey,
            "restart did not retain both idempotency keys");
        auto response = refreshOutcome(true);
        expect(afterRotateRestart.markRefreshApplied(fresh.idempotencyKey, response) ==
            ClientControlOperationJournalError::None,
            "unable to persist fresh response");
        auto applied = afterRotateRestart.load();
        auto resumed = prepared(operation);
        resumed.requestCredential = secret("alternate-access-token-000000000000000000");
        resumed.requestCredentialExpiresAtUnixSeconds = response.accessExpiresAtUnixSeconds;
        expect(applied.loaded() &&
            afterRotateRestart.replaceForContinuation(*applied.record, resumed) ==
                ClientControlOperationJournalError::None,
            "unable to resume original mutation atomically");
        ClientControlOperationAtomicJournal afterResumeRestart(backend);
        auto restored = afterResumeRestart.load();
        expect(restored.loaded() &&
            devour::client::client_control_record::sameRecord(*restored.record, resumed) &&
            afterResumeRestart.markMutationApplied(mutation.idempotencyKey, OperationId) ==
                ClientControlOperationJournalError::None &&
            afterResumeRestart.clear(mutation.idempotencyKey) ==
                ClientControlOperationJournalError::None,
            "resumed mutation or exact final clear failed");
    }
}

void continuationRejectsRebindingAndStaleWriters()
{
    MemoryAtomicBackend backend;
    ClientControlOperationAtomicJournal journal(backend);
    auto mutation = prepared(ClientControlOperation::ReconcileProfile);
    auto refresh = refreshContinuing(mutation);
    expect(journal.prepare(mutation) == ClientControlOperationJournalError::None,
        "unable to seed continuation binding test");
    refresh.signingPublicKey.fill(0x22U);
    expect(journal.replaceForContinuation(mutation, refresh) ==
        ClientControlOperationJournalError::InvalidTransition,
        "continuation rebound the device signing identity");
    refresh.signingPublicKey = mutation.signingPublicKey;
    ++refresh.continuation->lastAcceptedVersion;
    expect(journal.replaceForContinuation(mutation, refresh) ==
        ClientControlOperationJournalError::InvalidTransition,
        "continuation changed original mutation arguments");
    --refresh.continuation->lastAcceptedVersion;
    auto wrongExpected = prepared(ClientControlOperation::ReconcileProfile);
    ++wrongExpected.retryUntilUnixSeconds;
    auto wrongReplacement = refreshContinuing(wrongExpected);
    expect(journal.replaceForContinuation(wrongExpected, wrongReplacement) ==
        ClientControlOperationJournalError::Conflict,
        "continuation overwrote a nonmatching full expected record");
    backend.onReplaceConflict = [&] {
        expect(journal.markMutationApplied(mutation.idempotencyKey, OperationId) ==
            ClientControlOperationJournalError::None,
            "concurrent writer could not apply mutation");
    };
    expect(journal.replaceForContinuation(mutation, refresh) ==
        ClientControlOperationJournalError::Conflict &&
        journal.load().record->phase == ClientControlOperationPhase::Applied,
        "stale continuation replaced the winning applied mutation");
}

void explicitRevokeCancellationKeepsRefreshRotation()
{
    for (const bool applied : {false, true}) {
        MemoryAtomicBackend backend;
        ClientControlOperationAtomicJournal journal(backend);
        auto mutation = prepared(ClientControlOperation::RevokeDevice);
        auto refresh = refreshContinuing(mutation);
        expect(journal.prepare(mutation) == ClientControlOperationJournalError::None &&
            journal.replaceForContinuation(mutation, refresh) ==
                ClientControlOperationJournalError::None,
            "unable to prepare cancellation fixture");
        if (applied) {
            auto response = refreshOutcome();
            expect(journal.markRefreshApplied(refresh.idempotencyKey, response) ==
                ClientControlOperationJournalError::None,
                "unable to apply cancellation fixture refresh");
        }
        auto expected = journal.load();
        auto replacement = devour::client::client_control_record::parse(backend.record);
        expect(expected.loaded() && replacement.has_value(),
            "unable to load cancellation fixture");
        replacement->continuation.reset();
        expect(journal.replaceForContinuation(*expected.record, *replacement) ==
                ClientControlOperationJournalError::None &&
            devour::client::client_control_record::sameRecord(
                *journal.load().record, *replacement),
            "cancel revoke lost or changed refresh rotation");
    }
    auto reconcile = prepared(ClientControlOperation::ReconcileProfile);
    auto refresh = refreshContinuing(reconcile);
    auto bytes = devour::client::client_control_record::serialize(refresh);
    auto noContinuation = devour::client::client_control_record::parse(bytes);
    noContinuation->continuation.reset();
    expect(!devour::client::client_control_record::isValidContinuationTransition(
        refresh, *noContinuation),
        "reconcile continuation was silently discarded");
}

void atomicJournalPreservesStateMachine()
{
    MemoryAtomicBackend backend;
    ClientControlOperationAtomicJournal journal(backend);
    auto refresh = prepared(ClientControlOperation::RefreshSession);
    auto sameRefresh = prepared(ClientControlOperation::RefreshSession);
    auto conflict = prepared(ClientControlOperation::RevokeDevice, true);
    auto response = refreshOutcome();
    expect(
        journal.prepare(refresh) ==
                ClientControlOperationJournalError::None &&
            journal.prepare(sameRefresh) ==
                ClientControlOperationJournalError::None &&
            journal.prepare(conflict) ==
                ClientControlOperationJournalError::Conflict &&
            journal.markRefreshApplied(
                refresh.idempotencyKey, response) ==
                ClientControlOperationJournalError::None &&
            journal.markRefreshApplied(
                refresh.idempotencyKey, response) ==
                ClientControlOperationJournalError::None,
        "atomic journal changed prepare/apply idempotency");
    auto changed = refreshOutcome(true);
    expect(
        journal.markRefreshApplied(refresh.idempotencyKey, changed) ==
            ClientControlOperationJournalError::InvalidTransition,
        "atomic journal allowed an applied response to change");
    auto loaded = journal.load();
    expect(
        loaded.loaded() &&
            loaded.record->phase == ClientControlOperationPhase::Applied,
        "atomic journal did not retain the applied record");
    expect(
        journal.clear(idempotencyKey(true)) ==
                ClientControlOperationJournalError::OperationMismatch &&
            journal.clear(refresh.idempotencyKey) ==
                ClientControlOperationJournalError::None &&
            journal.load().error ==
                ClientControlOperationJournalError::NotFound,
        "atomic journal weakened compare-and-delete clear");
}

void mutationOutcomesAndAuthorizedResetRemainBound()
{
    MemoryAtomicBackend backend;
    ClientControlOperationAtomicJournal journal(backend);
    auto mutation = prepared(ClientControlOperation::ReconcileProfile);
    expect(
        journal.prepare(mutation) ==
                ClientControlOperationJournalError::None &&
            journal.markMutationApplied(
                mutation.idempotencyKey, OperationId) ==
                ClientControlOperationJournalError::None &&
            journal.markMutationApplied(
                mutation.idempotencyKey, OperationId) ==
                ClientControlOperationJournalError::None,
        "mutation transition did not remain idempotent");
    expect(
        journal.resetAuthorized(
            {.expectedIdempotencyKey = idempotencyKey(true),
             .expectedDeviceId = std::string(DeviceId),
             .lifecycleOperationId = std::string(OperationId)}) ==
                ClientControlOperationResetDecision::OperationMismatch &&
            journal.resetAuthorized(
                {.expectedIdempotencyKey = mutation.idempotencyKey,
                 .expectedDeviceId = std::string(DeviceId),
                 .lifecycleOperationId = "not-a-uuid"}) ==
                ClientControlOperationResetDecision::InvalidRequest &&
            journal.resetAuthorized(
                {.expectedIdempotencyKey = mutation.idempotencyKey,
                 .expectedDeviceId = std::string(DeviceId),
                 .lifecycleOperationId = std::string(OperationId)}) ==
                ClientControlOperationResetDecision::Reset,
        "authorized reset lost exact operation binding");
}

void staleWriterCannotOverwriteConcurrentAppliedOutcome()
{
    MemoryAtomicBackend backend;
    ClientControlOperationAtomicJournal staleWriter(backend);
    ClientControlOperationAtomicJournal peer(backend);
    auto refresh = prepared(ClientControlOperation::RefreshSession);
    expect(
        staleWriter.prepare(refresh) ==
            ClientControlOperationJournalError::None,
        "unable to seed stale-writer fixture");
    auto staleOutcome = refreshOutcome();
    backend.onReplaceConflict = [&] {
        auto peerOutcome = refreshOutcome(true);
        expect(
            peer.markRefreshApplied(refresh.idempotencyKey, peerOutcome) ==
                ClientControlOperationJournalError::None,
            "peer could not apply the winning outcome");
    };
    expect(
        staleWriter.markRefreshApplied(
            refresh.idempotencyKey, staleOutcome) ==
            ClientControlOperationJournalError::InvalidTransition,
        "stale CAS writer overwrote a concurrent applied outcome");
    auto loaded = staleWriter.load();
    auto winningOutcome = refreshOutcome(true);
    expect(
        loaded.loaded() &&
            std::ranges::equal(
                loaded.record->responseAccessToken.bytes(),
                winningOutcome.accessToken.bytes()),
        "stale CAS conflict did not preserve the winning outcome");
}

void boundedConflictsAndBackendFailuresFailClosed()
{
    MemoryAtomicBackend backend;
    ClientControlOperationAtomicJournal journal(backend, 3U);
    backend.addConflicts = 3U;
    auto refresh = prepared(ClientControlOperation::RefreshSession);
    expect(
        journal.prepare(refresh) ==
                ClientControlOperationJournalError::StorageFailure &&
            backend.record.empty(),
        "CAS exhaustion did not fail closed");
    backend.addConflicts = 0U;
    backend.loadError =
        ClientControlOperationRecordBackendError::UnprotectFailure;
    expect(
        journal.load().error ==
            ClientControlOperationJournalError::UnprotectFailure,
        "backend unprotect failure was weakened");
    backend.loadError = ClientControlOperationRecordBackendError::None;
    backend.record = {1U, 2U, 3U};
    backend.binding = {4U, 5U, 6U};
    expect(
        journal.prepare(refresh) ==
            ClientControlOperationJournalError::InvalidRecord,
        "corrupt protected record was overwritten as fresh state");
}

} // namespace

int main()
{
    try {
        codecReadsRBCO0001WritesRBCO0002AndRejectsCorruption();
        continuationSurvivesRestartAndExpiredCachedRefresh();
        continuationRejectsRebindingAndStaleWriters();
        explicitRevokeCancellationKeepsRefreshRotation();
        atomicJournalPreservesStateMachine();
        mutationOutcomesAndAuthorizedResetRemainBound();
        staleWriterCannotOverwriteConcurrentAppliedOutcome();
        boundedConflictsAndBackendFailuresFailClosed();
        std::cout
            << "Client control operation atomic journal tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr
            << "Client control operation atomic journal tests failed: "
            << error.what() << '\n';
        return 1;
    }
}
