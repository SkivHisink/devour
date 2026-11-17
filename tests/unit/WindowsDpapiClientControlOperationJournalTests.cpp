#include "client/ClientControlOperationJournal.h"
#include "client/ClientControlOperationRecordCodec.h"
#include "client/WindowsDpapiClientControlOperationJournal.h"

#ifdef _WIN32

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <future>
#include <iostream>
#include <iterator>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using devour::client::ClientControlOperation;
using devour::client::ClientControlOperationJournalError;
using devour::client::ClientControlOperationPhase;
using devour::client::ClientControlOperationRecord;
using devour::client::ClientControlOperationResetDecision;
using devour::client::SessionTokens;
using devour::client::WindowsDpapiClientControlOperationJournal;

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

class TemporaryDirectory final {
public:
    TemporaryDirectory()
    {
        static std::atomic<std::uint64_t> sequence{0};
        const auto unique = static_cast<std::uint64_t>(
            std::chrono::steady_clock::now()
                .time_since_epoch()
                .count()) +
            sequence.fetch_add(1U, std::memory_order_relaxed);
        path_ = std::filesystem::temp_directory_path() /
            ("devour-control-operation-tests-" +
                std::to_string(unique));
        std::filesystem::create_directories(path_);
    }

    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;

    ~TemporaryDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }

    [[nodiscard]] const std::filesystem::path& path() const noexcept
    {
        return path_;
    }

private:
    std::filesystem::path path_;
};

devour::profile::SecretBytes secret(
    const std::string_view value)
{
    return devour::profile::SecretBytes(
        std::vector<std::uint8_t>(value.begin(), value.end()));
}

std::string idempotencyKey(const bool alternate)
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

std::filesystem::path journalFile(
    const std::filesystem::path& root)
{
    return root / "control-operation.dpapi";
}

void preparedOperationsRoundTripAndClear()
{
    for (const auto operation :
         {
             ClientControlOperation::RefreshSession,
             ClientControlOperation::ReconcileProfile,
             ClientControlOperation::RevokeDevice,
         }) {
        TemporaryDirectory temporary;
        auto record = prepared(operation);
        WindowsDpapiClientControlOperationJournal journal(
            temporary.path());
        expect(
            journal.prepare(record) ==
                ClientControlOperationJournalError::None,
            "prepared operation save failed");

        WindowsDpapiClientControlOperationJournal reopened(
            temporary.path());
        auto loaded = reopened.load();
        expect(
            loaded.loaded() &&
                loaded.record->operation == operation &&
                loaded.record->phase ==
                    ClientControlOperationPhase::Prepared &&
                loaded.record->idempotencyKey ==
                    record.idempotencyKey &&
                std::ranges::equal(
                    loaded.record->requestCredential.bytes(),
                    record.requestCredential.bytes()),
            "prepared operation changed after reopen");
        expect(
            reopened.clear(record.idempotencyKey) ==
                    ClientControlOperationJournalError::None &&
                reopened.load().error ==
                    ClientControlOperationJournalError::NotFound,
            "prepared operation clear was not durable");
    }
}

void appliedOutcomesRoundTrip()
{
    TemporaryDirectory refreshDirectory;
    WindowsDpapiClientControlOperationJournal refreshJournal(
        refreshDirectory.path());
    auto refresh = prepared(
        ClientControlOperation::RefreshSession);
    auto response = refreshOutcome();
    expect(
        refreshJournal.prepare(refresh) ==
                ClientControlOperationJournalError::None &&
            refreshJournal.markRefreshApplied(
                refresh.idempotencyKey, response) ==
                ClientControlOperationJournalError::None,
        "refresh applied transition failed");
    auto loadedRefresh = refreshJournal.load();
    expect(
        loadedRefresh.loaded() &&
            loadedRefresh.record->phase ==
                ClientControlOperationPhase::Applied &&
            std::ranges::equal(
                loadedRefresh.record->responseAccessToken.bytes(),
                response.accessToken.bytes()) &&
            std::ranges::equal(
                loadedRefresh.record
                    ->responseRefreshCredential.bytes(),
                response.refreshCredential.bytes()),
        "refresh applied outcome changed");

    for (const auto operation :
         {
             ClientControlOperation::ReconcileProfile,
             ClientControlOperation::RevokeDevice,
         }) {
        TemporaryDirectory temporary;
        WindowsDpapiClientControlOperationJournal journal(
            temporary.path());
        auto record = prepared(operation);
        expect(
            journal.prepare(record) ==
                    ClientControlOperationJournalError::None &&
                journal.markMutationApplied(
                    record.idempotencyKey, OperationId) ==
                    ClientControlOperationJournalError::None,
            "mutation applied transition failed");
        auto loaded = journal.load();
        expect(
            loaded.loaded() &&
                loaded.record->phase ==
                    ClientControlOperationPhase::Applied &&
                loaded.record->lifecycleOperationId ==
                    OperationId,
            "mutation applied outcome changed");
    }
}

void protectedRecordIsOpaque()
{
    TemporaryDirectory temporary;
    WindowsDpapiClientControlOperationJournal journal(
        temporary.path());
    auto record = prepared(
        ClientControlOperation::RefreshSession);
    auto response = refreshOutcome();
    const std::string requestSecret(
        reinterpret_cast<const char*>(
            record.requestCredential.bytes().data()),
        record.requestCredential.size());
    const std::string responseAccess(
        reinterpret_cast<const char*>(
            response.accessToken.bytes().data()),
        response.accessToken.size());
    const std::string responseRefresh(
        reinterpret_cast<const char*>(
            response.refreshCredential.bytes().data()),
        response.refreshCredential.size());
    expect(
        journal.prepare(record) ==
                ClientControlOperationJournalError::None &&
            journal.markRefreshApplied(
                record.idempotencyKey, response) ==
                ClientControlOperationJournalError::None,
        "opaque applied record checkpoint failed");

    std::ifstream input(
        journalFile(temporary.path()), std::ios::binary);
    const std::string bytes(
        (std::istreambuf_iterator<char>(input)),
        std::istreambuf_iterator<char>());
    for (const std::string_view sensitive :
         {
             std::string_view(requestSecret),
             std::string_view(responseAccess),
             std::string_view(responseRefresh),
             std::string_view(record.idempotencyKey),
             std::string_view(record.deviceId),
             std::string_view(record.profileId),
         }) {
        expect(
            bytes.find(sensitive) == std::string::npos,
            "DPAPI journal exposed protected material");
    }
}

void exactPrepareIsIdempotentAndConflictFails()
{
    TemporaryDirectory temporary;
    WindowsDpapiClientControlOperationJournal journal(
        temporary.path());
    auto first = prepared(
        ClientControlOperation::RefreshSession);
    auto exact = prepared(
        ClientControlOperation::RefreshSession);
    auto conflicting = prepared(
        ClientControlOperation::RevokeDevice, true);
    expect(
        journal.prepare(first) ==
                ClientControlOperationJournalError::None &&
            journal.prepare(exact) ==
                ClientControlOperationJournalError::None &&
            journal.prepare(conflicting) ==
                ClientControlOperationJournalError::Conflict,
        "prepare idempotency or conflict semantics drifted");
}

void invalidTransitionsFailClosed()
{
    TemporaryDirectory temporary;
    WindowsDpapiClientControlOperationJournal journal(
        temporary.path());
    auto refresh = prepared(
        ClientControlOperation::RefreshSession);
    auto outcome = refreshOutcome();
    expect(
        journal.prepare(refresh) ==
            ClientControlOperationJournalError::None,
        "refresh prepare failed");
    expect(
        journal.markMutationApplied(
            refresh.idempotencyKey, OperationId) ==
            ClientControlOperationJournalError::OperationMismatch,
        "refresh accepted mutation outcome");
    expect(
        journal.markRefreshApplied(
            idempotencyKey(true), outcome) ==
            ClientControlOperationJournalError::OperationMismatch,
        "wrong operation ID changed refresh");
    expect(
        journal.markRefreshApplied(
            refresh.idempotencyKey, outcome) ==
            ClientControlOperationJournalError::None,
        "valid refresh outcome failed");
    auto changedOutcome = refreshOutcome(true);
    expect(
        journal.markRefreshApplied(
            refresh.idempotencyKey, changedOutcome) ==
            ClientControlOperationJournalError::InvalidTransition,
        "applied refresh accepted a changed outcome");
}

void corruptionAndInvalidRecordsFailClosed()
{
    TemporaryDirectory temporary;
    WindowsDpapiClientControlOperationJournal journal(
        temporary.path());
    auto record = prepared(
        ClientControlOperation::RefreshSession);
    expect(
        journal.prepare(record) ==
            ClientControlOperationJournalError::None,
        "journal prepare failed");
    {
        std::ofstream corrupted(
            journalFile(temporary.path()),
            std::ios::binary | std::ios::trunc);
        corrupted << "not-dpapi";
    }
    expect(
        journal.load().error ==
            ClientControlOperationJournalError::UnprotectFailure,
        "corrupted journal became empty or valid");

    auto invalid = prepared(
        ClientControlOperation::RefreshSession, true);
    invalid.signingPublicKey.fill(0U);
    TemporaryDirectory invalidDirectory;
    WindowsDpapiClientControlOperationJournal invalidJournal(
        invalidDirectory.path());
    expect(
        invalidJournal.prepare(invalid) ==
            ClientControlOperationJournalError::InvalidRecord,
        "invalid public-key binding was persisted");

    auto nonV4 = prepared(
        ClientControlOperation::RefreshSession, true);
    nonV4.idempotencyKey =
        "77777777-7777-3777-8777-777777777777";
    TemporaryDirectory nonV4Directory;
    WindowsDpapiClientControlOperationJournal nonV4Journal(
        nonV4Directory.path());
    expect(
        nonV4Journal.prepare(nonV4) ==
            ClientControlOperationJournalError::InvalidRecord,
        "non-v4 idempotency key was persisted");
}

void unavailableStorageFailsClosed()
{
    TemporaryDirectory temporary;
    const auto rootThatIsFile =
        temporary.path() / "not-a-directory";
    {
        std::ofstream marker(rootThatIsFile, std::ios::binary);
        marker << "marker";
    }
    WindowsDpapiClientControlOperationJournal journal(
        rootThatIsFile);
    auto record = prepared(
        ClientControlOperation::RefreshSession);
    expect(
        journal.prepare(record) ==
                ClientControlOperationJournalError::StorageFailure &&
            journal.load().error ==
                ClientControlOperationJournalError::StorageFailure &&
            journal.clear(record.idempotencyKey) ==
                ClientControlOperationJournalError::StorageFailure,
        "unavailable journal storage did not fail closed");
}

void concurrentPrepareLeavesOneExactRecord()
{
    TemporaryDirectory temporary;
    WindowsDpapiClientControlOperationJournal first(
        temporary.path());
    WindowsDpapiClientControlOperationJournal second(
        temporary.path());
    auto firstRecord = prepared(
        ClientControlOperation::RefreshSession);
    auto secondRecord = prepared(
        ClientControlOperation::RevokeDevice, true);
    auto firstSave = std::async(std::launch::async, [&] {
        return first.prepare(firstRecord);
    });
    auto secondSave = std::async(std::launch::async, [&] {
        return second.prepare(secondRecord);
    });
    const auto firstResult = firstSave.get();
    const auto secondResult = secondSave.get();
    expect(
        (firstResult == ClientControlOperationJournalError::None &&
            secondResult ==
                ClientControlOperationJournalError::Conflict) ||
            (secondResult ==
                    ClientControlOperationJournalError::None &&
                firstResult ==
                    ClientControlOperationJournalError::Conflict),
        "concurrent writers did not serialize");
    const auto loaded = first.load();
    expect(
        loaded.loaded() &&
            (loaded.record->idempotencyKey ==
                    firstRecord.idempotencyKey ||
                loaded.record->idempotencyKey ==
                    secondRecord.idempotencyKey),
        "concurrent writers produced a mixed record");
}

void authorizedResetRequiresExactOperationBinding()
{
    TemporaryDirectory temporary;
    WindowsDpapiClientControlOperationJournal journal(
        temporary.path());
    auto record = prepared(
        ClientControlOperation::RefreshSession);
    expect(
        journal.prepare(record) ==
            ClientControlOperationJournalError::None,
        "control operation prepare failed");
    expect(
        journal.resetAuthorized(
            {
                .expectedIdempotencyKey =
                    "66666666-6666-3666-8666-666666666666",
                .expectedDeviceId = std::string(DeviceId),
                .lifecycleOperationId =
                    "88888888-8888-4888-8888-888888888888",
            }) ==
                ClientControlOperationResetDecision::InvalidRequest &&
            journal.load().loaded(),
        "non-v4 reset authorization removed control operation");
    expect(
        journal.resetAuthorized(
            {
                .expectedIdempotencyKey = idempotencyKey(true),
                .expectedDeviceId = std::string(DeviceId),
                .lifecycleOperationId =
                    "88888888-8888-4888-8888-888888888888",
            }) ==
                ClientControlOperationResetDecision::
                    OperationMismatch &&
            journal.load().loaded(),
        "mismatched reset removed control operation");
    expect(
        journal.resetAuthorized(
            {
                .expectedIdempotencyKey = idempotencyKey(false),
                .expectedDeviceId = std::string(DeviceId),
                .lifecycleOperationId = "not-a-uuid",
            }) ==
                ClientControlOperationResetDecision::InvalidRequest &&
            journal.load().loaded(),
        "invalid authorization removed control operation");
    expect(
        journal.resetAuthorized(
            {
                .expectedIdempotencyKey = idempotencyKey(false),
                .expectedDeviceId = std::string(DeviceId),
                .lifecycleOperationId =
                    "88888888-8888-4888-8888-888888888888",
            }) ==
                ClientControlOperationResetDecision::Reset &&
            journal.load().error ==
                ClientControlOperationJournalError::NotFound,
        "exact authorized reset did not clear control operation");
}

void continuationIsDurableAndRequiresExactLockedRecord()
{
    for (const auto operation : {ClientControlOperation::ReconcileProfile,
             ClientControlOperation::RevokeDevice}) {
        TemporaryDirectory temporary;
        WindowsDpapiClientControlOperationJournal original(temporary.path());
        auto mutation = prepared(operation);
        auto refresh = prepared(ClientControlOperation::RefreshSession, true);
        refresh.signingPublicKey = mutation.signingPublicKey;
        refresh.continuation = devour::client::ClientControlOperationContinuation{
            .operation = mutation.operation,
            .idempotencyKey = mutation.idempotencyKey,
            .reconcileReason = mutation.reconcileReason,
            .lastAcceptedVersion = mutation.lastAcceptedVersion,
            .retryUntilUnixSeconds = mutation.retryUntilUnixSeconds,
        };
        expect(original.prepare(mutation) == ClientControlOperationJournalError::None &&
            original.replaceForContinuation(mutation, refresh) ==
                ClientControlOperationJournalError::None &&
            original.replaceForContinuation(mutation, refresh) ==
                ClientControlOperationJournalError::None,
            "locked mutation-to-refresh continuation failed");
        WindowsDpapiClientControlOperationJournal afterPrepareRestart(temporary.path());
        auto loaded = afterPrepareRestart.load();
        expect(loaded.loaded() &&
            devour::client::client_control_record::sameRecord(*loaded.record, refresh) &&
            afterPrepareRestart.clear(refresh.idempotencyKey) ==
                ClientControlOperationJournalError::InvalidTransition,
            "DPAPI restart or clear lost original mutation intent");
        auto response = refreshOutcome();
        expect(afterPrepareRestart.markRefreshApplied(refresh.idempotencyKey, response) ==
            ClientControlOperationJournalError::None,
            "DPAPI refresh response with continuation was not committed");
        WindowsDpapiClientControlOperationJournal afterApplyRestart(temporary.path());
        auto applied = afterApplyRestart.load();
        auto resumed = prepared(operation);
        resumed.requestCredential = secret("rotated-access-token-00000000000000000000");
        resumed.requestCredentialExpiresAtUnixSeconds = response.accessExpiresAtUnixSeconds;
        expect(applied.loaded() && applied.record->continuation &&
            afterApplyRestart.replaceForContinuation(*applied.record, resumed) ==
                ClientControlOperationJournalError::None,
            "DPAPI applied refresh could not atomically restore mutation");
        // An earlier writer may retry only its exact successful transition;
        // it must never replace the resumed original mutation with old state.
        expect(original.replaceForContinuation(mutation, refresh) ==
                ClientControlOperationJournalError::Conflict,
            "stale DPAPI continuation overwrote resumed mutation");
        WindowsDpapiClientControlOperationJournal afterResumeRestart(temporary.path());
        auto restored = afterResumeRestart.load();
        expect(restored.loaded() &&
            devour::client::client_control_record::sameRecord(*restored.record, resumed) &&
            afterResumeRestart.markMutationApplied(mutation.idempotencyKey, OperationId) ==
                ClientControlOperationJournalError::None &&
            afterResumeRestart.clear(mutation.idempotencyKey) ==
                ClientControlOperationJournalError::None,
            "DPAPI original intent did not survive each restart");
    }
}

} // namespace

int main()
{
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{
            {"prepared round trip",
             preparedOperationsRoundTripAndClear},
            {"applied round trip", appliedOutcomesRoundTrip},
            {"protected record opaque", protectedRecordIsOpaque},
            {"prepare idempotency and conflict",
             exactPrepareIsIdempotentAndConflictFails},
            {"invalid transition fail closed",
             invalidTransitionsFailClosed},
            {"corruption and invalid fail closed",
             corruptionAndInvalidRecordsFailClosed},
            {"unavailable storage fail closed",
             unavailableStorageFailsClosed},
            {"concurrent prepare serialized",
             concurrentPrepareLeavesOneExactRecord},
            {"authorized reset exact",
             authorizedResetRequiresExactOperationBinding},
            {"continuation durable exact locked replace",
             continuationIsDurableAndRequiresExactLockedRecord},
        };

    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size()
              << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}

#endif
