#include "profile/ManifestVersionAtomicStore.h"
#include "profile/SecretBytes.h"

#include <algorithm>
#include <array>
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

using devour::profile::ManifestVersionAtomicStore;
using devour::profile::ManifestVersionRecordBackendError;
using devour::profile::ManifestVersionRecordBackendLoad;
using devour::profile::VersionDecision;
using devour::profile::VersionRecordPresence;
using devour::profile::VersionResetDecision;

constexpr std::string_view ProfileId =
    "11111111-1111-4111-8111-111111111111";

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::array<std::uint8_t, 32> digest(const std::uint8_t seed)
{
    std::array<std::uint8_t, 32> value{};
    for (std::size_t index = 0; index < value.size(); ++index) {
        value[index] = static_cast<std::uint8_t>(seed + index);
    }
    return value;
}

class MemoryAtomicBackend final
    : public devour::profile::IManifestVersionRecordBackend {
public:
    [[nodiscard]] ManifestVersionRecordBackendLoad load(
        const std::string_view storageKey) override
    {
        ++loadCalls;
        lastStorageKey = std::string(storageKey);
        if (throwOnLoad) {
            throw std::runtime_error("fixture backend unavailable");
        }
        if (failLoad) {
            return {.error = ManifestVersionRecordBackendError::Failure};
        }
        if (emptySuccessfulLoad) {
            return {.error = ManifestVersionRecordBackendError::None};
        }
        if (record.empty()) {
            return {.error = ManifestVersionRecordBackendError::NotFound};
        }
        return {
            .record = devour::profile::SecretBytes(record),
            .error = ManifestVersionRecordBackendError::None,
        };
    }

    [[nodiscard]] ManifestVersionRecordBackendError addIfAbsent(
        const std::string_view storageKey,
        const std::span<const std::uint8_t> candidate,
        const std::span<const std::uint8_t> candidateBinding) override
    {
        ++writeCalls;
        lastStorageKey = std::string(storageKey);
        if (failWrites) {
            return ManifestVersionRecordBackendError::Failure;
        }
        if (addConflicts > 0U) {
            --addConflicts;
            return ManifestVersionRecordBackendError::Conflict;
        }
        if (!record.empty()) {
            return ManifestVersionRecordBackendError::Conflict;
        }
        record.assign(candidate.begin(), candidate.end());
        binding.assign(candidateBinding.begin(), candidateBinding.end());
        return ManifestVersionRecordBackendError::None;
    }

    [[nodiscard]] ManifestVersionRecordBackendError
    replaceIfBindingMatches(
        const std::string_view storageKey,
        const std::span<const std::uint8_t> candidate,
        const std::span<const std::uint8_t> expectedBinding,
        const std::span<const std::uint8_t> replacementBinding) override
    {
        ++writeCalls;
        lastStorageKey = std::string(storageKey);
        if (failWrites) {
            return ManifestVersionRecordBackendError::Failure;
        }
        if (onReplaceConflict) {
            auto callback = std::move(onReplaceConflict);
            callback();
            return ManifestVersionRecordBackendError::Conflict;
        }
        if (replaceConflicts > 0U) {
            --replaceConflicts;
            return ManifestVersionRecordBackendError::Conflict;
        }
        if (record.empty() ||
            !std::ranges::equal(binding, expectedBinding)) {
            return ManifestVersionRecordBackendError::Conflict;
        }
        record.assign(candidate.begin(), candidate.end());
        binding.assign(
            replacementBinding.begin(), replacementBinding.end());
        return ManifestVersionRecordBackendError::None;
    }

    [[nodiscard]] ManifestVersionRecordBackendError
    removeIfBindingMatches(
        const std::string_view storageKey,
        const std::span<const std::uint8_t> expectedBinding) override
    {
        ++writeCalls;
        lastStorageKey = std::string(storageKey);
        if (failWrites) {
            return ManifestVersionRecordBackendError::Failure;
        }
        if (removeConflicts > 0U) {
            --removeConflicts;
            return ManifestVersionRecordBackendError::Conflict;
        }
        if (record.empty()) {
            return ManifestVersionRecordBackendError::NotFound;
        }
        if (!std::ranges::equal(binding, expectedBinding)) {
            return ManifestVersionRecordBackendError::NotFound;
        }
        devour::profile::secureWipe(record);
        record.clear();
        devour::profile::secureWipe(binding);
        binding.clear();
        return ManifestVersionRecordBackendError::None;
    }

    std::vector<std::uint8_t> record;
    std::vector<std::uint8_t> binding;
    std::string lastStorageKey;
    std::size_t loadCalls{0U};
    std::size_t writeCalls{0U};
    std::size_t addConflicts{0U};
    std::size_t replaceConflicts{0U};
    std::size_t removeConflicts{0U};
    bool failLoad{false};
    bool throwOnLoad{false};
    bool emptySuccessfulLoad{false};
    bool failWrites{false};
    std::function<void()> onReplaceConflict;
};

void presenceQueriesValidateWithoutWritingAcrossInstances()
{
    MemoryAtomicBackend backend;
    {
        ManifestVersionAtomicStore store(backend);
        expect(
            store.recordPresence(ProfileId) == VersionRecordPresence::Absent &&
                backend.record.empty() && backend.binding.empty() &&
                backend.writeCalls == 0U,
            "missing atomic floor query created protected state");
        expect(
            store.checkAndAdvanceEpoch(ProfileId, 42U, 7U, digest(42U)) ==
                VersionDecision::Advanced,
            "unable to seed atomic presence query fixture");
        const auto recordBefore = backend.record;
        const auto bindingBefore = backend.binding;
        const auto writesBefore = backend.writeCalls;
        expect(
            store.recordPresence(ProfileId) == VersionRecordPresence::Present &&
                backend.record == recordBefore &&
                backend.binding == bindingBefore &&
                backend.writeCalls == writesBefore,
            "atomic presence query advanced or replaced the floor");
    }

    ManifestVersionAtomicStore reopened(backend);
    const auto recordBefore = backend.record;
    const auto bindingBefore = backend.binding;
    const auto writesBefore = backend.writeCalls;
    expect(
        reopened.recordPresence(ProfileId) == VersionRecordPresence::Present &&
            reopened.checkAndAdvanceEpoch(ProfileId, 41U, 7U, digest(41U)) ==
                VersionDecision::Rollback &&
            reopened.checkAndAdvanceEpoch(ProfileId, 42U, 7U, digest(42U)) ==
                VersionDecision::Idempotent &&
            backend.record == recordBefore && backend.binding == bindingBefore &&
            backend.writeCalls == writesBefore,
        "presence query on reopened atomic store changed rollback history");
    expect(
        reopened.recordPresence("22222222-2222-4222-8222-222222222222") ==
                VersionRecordPresence::Failure &&
            backend.record == recordBefore && backend.binding == bindingBefore &&
            backend.writeCalls == writesBefore,
        "presence query accepted a floor bound to another state ID");
}

void presenceQueryFailuresDoNotBecomeAbsenceOrOverwriteState()
{
    MemoryAtomicBackend backend;
    ManifestVersionAtomicStore store(backend);
    expect(
        store.recordPresence("invalid-state-id") ==
                VersionRecordPresence::Failure &&
            backend.loadCalls == 0U && backend.writeCalls == 0U,
        "invalid presence state ID reached atomic backend");
    backend.record = {1U, 2U, 3U};
    backend.binding = {4U, 5U, 6U};
    const auto recordBefore = backend.record;
    const auto bindingBefore = backend.binding;
    expect(
        store.recordPresence(ProfileId) == VersionRecordPresence::Failure,
        "corrupt atomic floor became trusted absence");
    backend.failLoad = true;
    expect(
        store.recordPresence(ProfileId) == VersionRecordPresence::Failure,
        "unreadable atomic floor became trusted absence");
    backend.failLoad = false;
    backend.throwOnLoad = true;
    expect(
        store.recordPresence(ProfileId) == VersionRecordPresence::Failure,
        "atomic backend exception escaped presence query");
    backend.throwOnLoad = false;
    backend.emptySuccessfulLoad = true;
    expect(
        store.recordPresence(ProfileId) == VersionRecordPresence::Failure &&
            backend.record == recordBefore && backend.binding == bindingBefore &&
            backend.writeCalls == 0U,
        "failed presence query changed protected record or binding");
}

void legacyStorePresenceFailsClosed()
{
    class LegacyStore final : public devour::profile::IManifestVersionStore {
    public:
        VersionDecision checkAndAdvance(
            std::string_view,
            std::uint64_t,
            std::span<const std::uint8_t, 32>) override
        {
            ++advanceCalls;
            return VersionDecision::Advanced;
        }
        std::size_t advanceCalls{0U};
    } store;
    expect(
        store.recordPresence(ProfileId) == VersionRecordPresence::Failure,
        "unsupported presence query treated legacy store as empty");
    expect(
        store.checkExisting(ProfileId, 42U, digest(42U)) ==
                VersionDecision::Failure && store.advanceCalls == 0U,
        "unsupported existing-record check delegated to a mutating advance");
}

void existingChecksReadOnceAndNeverAdvanceOrReplace()
{
    MemoryAtomicBackend backend;
    ManifestVersionAtomicStore store(backend);
    expect(store.checkAndAdvance(ProfileId, 42U, digest(42U)) ==
        VersionDecision::Advanced, "unable to seed existing-check fixture");
    const auto recordBefore = backend.record;
    const auto bindingBefore = backend.binding;
    const auto writesBefore = backend.writeCalls;
    backend.failWrites = true;
    const auto check = [&](const std::uint64_t version,
                           const std::array<std::uint8_t, 32>& hash,
                           const VersionDecision expected) {
        const auto loadsBefore = backend.loadCalls;
        expect(store.checkExisting(ProfileId, version, hash) == expected &&
            backend.loadCalls == loadsBefore + 1U &&
            backend.writeCalls == writesBefore &&
            backend.record == recordBefore && backend.binding == bindingBefore,
            "existing check did not compare one unchanged protected load");
    };
    check(42U, digest(42U), VersionDecision::Idempotent);
    check(41U, digest(41U), VersionDecision::Rollback);
    check(42U, digest(43U), VersionDecision::Conflict);
    check(43U, digest(43U), VersionDecision::Failure);
    ManifestVersionAtomicStore reopened(backend);
    expect(reopened.checkExisting(ProfileId, 42U, digest(42U)) ==
            VersionDecision::Idempotent && backend.writeCalls == writesBefore &&
            backend.record == recordBefore && backend.binding == bindingBefore,
        "reopened cache check changed the saved floor");
    expect(store.checkExisting("22222222-2222-4222-8222-222222222222",
            42U, digest(42U)) == VersionDecision::Failure &&
            backend.writeCalls == writesBefore,
        "existing check accepted a record bound to another state ID");
    const auto loadsBefore = backend.loadCalls;
    expect(store.checkExisting("invalid-state-id", 42U, digest(42U)) ==
            VersionDecision::Failure &&
        store.checkExisting(ProfileId, 0U, digest(42U)) ==
            VersionDecision::Failure && backend.loadCalls == loadsBefore &&
            backend.writeCalls == writesBefore,
        "invalid existing-record request reached the backend");
}

void existingCheckAfterPresenceCannotRecreateDeletedFloor()
{
    MemoryAtomicBackend backend;
    ManifestVersionAtomicStore store(backend);
    expect(store.checkAndAdvance(ProfileId, 42U, digest(42U)) ==
        VersionDecision::Advanced, "unable to seed deleted-floor fixture");
    expect(store.recordPresence(ProfileId) == VersionRecordPresence::Present,
        "deleted-floor preflight did not observe existing record");
    // Model the record disappearing between preflight and cache validation.
    backend.record.clear();
    backend.binding.clear();
    const auto writesBefore = backend.writeCalls;
    const auto loadsBefore = backend.loadCalls;
    expect(store.checkExisting(ProfileId, 42U, digest(42U)) ==
            VersionDecision::Failure && backend.record.empty() &&
            backend.binding.empty() && backend.writeCalls == writesBefore &&
            backend.loadCalls == loadsBefore + 1U,
        "cache-only validation recreated a floor deleted after preflight");
    // Network revalidation retains the existing separate advancing API.
    expect(store.checkAndAdvance(ProfileId, 42U, digest(42U)) ==
            VersionDecision::Advanced && backend.writeCalls == writesBefore + 1U,
        "read-only cache fix changed network compare-and-advance semantics");
}

void existingCheckFailuresDoNotWriteOrRepair()
{
    MemoryAtomicBackend backend;
    ManifestVersionAtomicStore store(backend);
    expect(store.checkExisting(ProfileId, 42U, digest(42U)) ==
            VersionDecision::Failure && backend.writeCalls == 0U,
        "missing floor became cache authorization");
    backend.record = {1U, 2U, 3U};
    backend.binding = {4U, 5U, 6U};
    const auto recordBefore = backend.record;
    const auto bindingBefore = backend.binding;
    expect(store.checkExisting(ProfileId, 42U, digest(42U)) ==
        VersionDecision::Failure, "corrupt floor authorized cached document");
    backend.failLoad = true;
    expect(store.checkExisting(ProfileId, 42U, digest(42U)) ==
        VersionDecision::Failure, "backend failure authorized cached document");
    backend.failLoad = false;
    backend.throwOnLoad = true;
    expect(store.checkExisting(ProfileId, 42U, digest(42U)) ==
        VersionDecision::Failure, "backend exception escaped existing check");
    backend.throwOnLoad = false;
    backend.emptySuccessfulLoad = true;
    expect(store.checkExisting(ProfileId, 42U, digest(42U)) ==
            VersionDecision::Failure && backend.record == recordBefore &&
            backend.binding == bindingBefore && backend.writeCalls == 0U,
        "failed cache check repaired or replaced protected state");
}

void compareAndAdvanceIsMonotonic()
{
    MemoryAtomicBackend backend;
    ManifestVersionAtomicStore store(backend);
    const auto digest42 = digest(42U);
    const auto digest43 = digest(43U);
    expect(
        store.checkAndAdvance(ProfileId, 42U, digest42) ==
                VersionDecision::Advanced &&
            store.checkAndAdvance(ProfileId, 42U, digest42) ==
                VersionDecision::Idempotent &&
            store.checkAndAdvance(ProfileId, 42U, digest43) ==
                VersionDecision::Conflict &&
            store.checkAndAdvance(ProfileId, 41U, digest42) ==
                VersionDecision::Rollback &&
            store.checkAndAdvance(ProfileId, 43U, digest43) ==
                VersionDecision::Advanced &&
            store.checkAndAdvance(ProfileId, 42U, digest42) ==
                VersionDecision::Rollback,
        "atomic manifest store weakened anti-rollback decisions");
    expect(
        backend.lastStorageKey.size() == 64U &&
            backend.lastStorageKey.find(std::string(ProfileId)) ==
                std::string::npos,
        "atomic manifest backend did not receive a hashed storage key");
}

void epochStateMigratesAndRejectsRollbackOrSchemaDowngrade()
{
    MemoryAtomicBackend backend;
    ManifestVersionAtomicStore store(backend);
    expect(
        store.checkAndAdvance(ProfileId, 41U, digest(41U)) ==
            VersionDecision::Advanced,
        "unable to seed legacy manifest-version record");
    expect(
        store.checkAndAdvanceEpoch(
            ProfileId, 42U, 7U, digest(42U)) ==
                VersionDecision::Advanced &&
            store.checkAndAdvanceEpoch(
                ProfileId, 42U, 7U, digest(42U)) ==
                VersionDecision::Idempotent &&
            store.checkAndAdvanceEpoch(
                ProfileId, 42U, 8U, digest(42U)) ==
                VersionDecision::Conflict &&
            store.checkAndAdvanceEpoch(
                ProfileId, 43U, 6U, digest(43U)) ==
                VersionDecision::Rollback &&
            store.checkAndAdvance(
                ProfileId, 43U, digest(43U)) ==
                VersionDecision::Rollback &&
            store.checkAndAdvanceEpoch(
                ProfileId, 43U, 7U, digest(43U)) ==
                VersionDecision::Advanced,
        "atomic store did not enforce independent epoch monotonicity");
}

void boundedCasConflictsRetryAndFailClosed()
{
    MemoryAtomicBackend backend;
    ManifestVersionAtomicStore store(backend, 3U);
    expect(
        store.checkAndAdvance(ProfileId, 42U, digest(42U)) ==
            VersionDecision::Advanced,
        "unable to seed CAS retry fixture");
    backend.replaceConflicts = 2U;
    expect(
        store.checkAndAdvance(ProfileId, 43U, digest(43U)) ==
            VersionDecision::Advanced,
        "bounded transient CAS conflicts did not retry");
    backend.replaceConflicts = 3U;
    expect(
        store.checkAndAdvance(ProfileId, 44U, digest(44U)) ==
            VersionDecision::Failure,
        "CAS conflict exhaustion did not fail closed");
    expect(
        store.checkAndAdvance(ProfileId, 43U, digest(43U)) ==
            VersionDecision::Idempotent,
        "CAS exhaustion changed the protected record");
}

void staleWriterCannotOverwriteANewerConcurrentVersion()
{
    MemoryAtomicBackend backend;
    ManifestVersionAtomicStore staleWriter(backend);
    ManifestVersionAtomicStore peer(backend);
    expect(
        staleWriter.checkAndAdvance(ProfileId, 42U, digest(42U)) ==
            VersionDecision::Advanced,
        "unable to seed stale-writer fixture");
    backend.onReplaceConflict = [&] {
        expect(
            peer.checkAndAdvance(ProfileId, 44U, digest(44U)) ==
                VersionDecision::Advanced,
            "concurrent higher version did not advance");
    };
    expect(
        staleWriter.checkAndAdvance(ProfileId, 43U, digest(43U)) ==
                VersionDecision::Rollback &&
            staleWriter.checkAndAdvance(ProfileId, 44U, digest(44U)) ==
                VersionDecision::Idempotent,
        "stale CAS writer overwrote a newer concurrent version");
}

void authorizedResetUsesBoundedCompareAndDelete()
{
    MemoryAtomicBackend backend;
    ManifestVersionAtomicStore store(backend, 3U);
    expect(
        store.checkAndAdvance(ProfileId, 42U, digest(42U)) ==
            VersionDecision::Advanced,
        "unable to seed reset fixture");
    backend.removeConflicts = 2U;
    expect(
        store.resetAuthorized(
            {.profileId = std::string(ProfileId),
             .lifecycleOperationId = "reenroll:operation-123"}) ==
                VersionResetDecision::Reset &&
            store.resetAuthorized(
                {.profileId = std::string(ProfileId),
                 .lifecycleOperationId = "reenroll:operation-123"}) ==
                VersionResetDecision::NotFound,
        "authorized compare-and-delete reset changed semantics");
    expect(
        store.resetAuthorized(
            {.profileId = std::string(ProfileId),
             .lifecycleOperationId = ""}) ==
            VersionResetDecision::InvalidRequest,
        "invalid lifecycle reset reached the backend");
}

void backendAndRecordFailuresDoNotBecomeFreshState()
{
    MemoryAtomicBackend backend;
    ManifestVersionAtomicStore store(backend);
    backend.failLoad = true;
    expect(
        store.checkAndAdvance(ProfileId, 42U, digest(42U)) ==
            VersionDecision::Failure,
        "backend load failure degraded to fresh state");
    backend.failLoad = false;
    backend.record = {1U, 2U, 3U};
    backend.binding = {4U, 5U, 6U};
    expect(
        store.checkAndAdvance(ProfileId, 42U, digest(42U)) ==
            VersionDecision::Failure,
        "corrupt protected record was overwritten");
}

} // namespace

int main()
{
    try {
        compareAndAdvanceIsMonotonic();
        presenceQueriesValidateWithoutWritingAcrossInstances();
        presenceQueryFailuresDoNotBecomeAbsenceOrOverwriteState();
        legacyStorePresenceFailsClosed();
        existingChecksReadOnceAndNeverAdvanceOrReplace();
        existingCheckAfterPresenceCannotRecreateDeletedFloor();
        existingCheckFailuresDoNotWriteOrRepair();
        epochStateMigratesAndRejectsRollbackOrSchemaDowngrade();
        boundedCasConflictsRetryAndFailClosed();
        staleWriterCannotOverwriteANewerConcurrentVersion();
        authorizedResetUsesBoundedCompareAndDelete();
        backendAndRecordFailuresDoNotBecomeFreshState();
        std::cout << "Manifest version atomic store tests passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << "Manifest version atomic store tests failed: "
                  << error.what() << '\n';
        return 1;
    }
}
