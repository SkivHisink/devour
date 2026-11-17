#include "profile/WindowsDpapiManifestVersionStore.h"
#include "profile/StorageSupport.h"

#ifdef _WIN32

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>

#include <algorithm>
#include <array>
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

using devour::profile::AuthorizedManifestVersionReset;
using devour::profile::VersionDecision;
using devour::profile::VersionRecordPresence;
using devour::profile::VersionResetDecision;
using devour::profile::WindowsDpapiManifestVersionStore;

constexpr std::string_view ProfileId =
    "11111111-1111-4111-8111-111111111111";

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
            std::chrono::steady_clock::now().time_since_epoch().count()) +
            sequence.fetch_add(1U, std::memory_order_relaxed);
        path_ = std::filesystem::temp_directory_path() /
            ("devour-dpapi-version-tests-" + std::to_string(unique));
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

std::array<std::uint8_t, 32> digest(const std::uint8_t seed)
{
    std::array<std::uint8_t, 32> value{};
    for (std::size_t index = 0; index < value.size(); ++index) {
        value[index] = static_cast<std::uint8_t>(seed + index);
    }
    return value;
}

std::filesystem::path onlyStateFile(
    const std::filesystem::path& root)
{
    std::vector<std::filesystem::path> matches;
    for (const auto& entry : std::filesystem::directory_iterator(root)) {
        if (entry.is_regular_file() &&
            entry.path().filename().string().ends_with(".version.dpapi")) {
            matches.push_back(entry.path());
        }
    }
    if (matches.size() != 1U) {
        throw std::runtime_error("unexpected DPAPI state file count");
    }
    return matches.front();
}

std::vector<char> readBytes(const std::filesystem::path& path)
{
    std::ifstream input(path, std::ios::binary);
    expect(static_cast<bool>(input), "unable to read presence test fixture");
    return {
        std::istreambuf_iterator<char>(input),
        std::istreambuf_iterator<char>(),
    };
}

void presenceQueryDoesNotCreateMissingState()
{
    TemporaryDirectory temporary;
    const auto root = temporary.path() / "absent-store";
    WindowsDpapiManifestVersionStore store(root);
    expect(
        store.recordPresence(ProfileId) == VersionRecordPresence::Absent &&
            !std::filesystem::exists(root),
        "missing DPAPI presence query created the store directory");
    std::filesystem::create_directories(root);
    expect(
        store.recordPresence(ProfileId) == VersionRecordPresence::Absent &&
            std::filesystem::is_empty(root),
        "missing DPAPI presence query created a lock or floor");
    expect(
        store.recordPresence("invalid-state-id") ==
                VersionRecordPresence::Failure &&
            std::filesystem::is_empty(root),
        "invalid DPAPI presence query created protected state");
}

void presencePersistsAndDoesNotAdvanceAcrossInstances()
{
    TemporaryDirectory temporary;
    std::filesystem::path path;
    std::vector<char> bytesBefore;
    std::filesystem::file_time_type modifiedBefore;
    {
        WindowsDpapiManifestVersionStore store(temporary.path());
        expect(
            store.checkAndAdvance(ProfileId, 41U, digest(41U)) ==
                    VersionDecision::Advanced &&
                store.recordPresence(ProfileId) == VersionRecordPresence::Present,
            "presence query did not validate a legacy DPAPI record");
        expect(
            store.checkAndAdvanceEpoch(ProfileId, 42U, 7U, digest(42U)) ==
                VersionDecision::Advanced,
            "unable to seed epoch presence query fixture");
        path = onlyStateFile(temporary.path());
        bytesBefore = readBytes(path);
        modifiedBefore = std::filesystem::last_write_time(path);
        expect(
            store.recordPresence(ProfileId) == VersionRecordPresence::Present &&
                readBytes(path) == bytesBefore &&
                std::filesystem::last_write_time(path) == modifiedBefore,
            "DPAPI presence query replaced or modified protected floor");
    }

    WindowsDpapiManifestVersionStore reopened(temporary.path());
    expect(
        reopened.recordPresence(ProfileId) == VersionRecordPresence::Present &&
            reopened.checkAndAdvanceEpoch(ProfileId, 41U, 7U, digest(41U)) ==
                VersionDecision::Rollback &&
            reopened.checkAndAdvanceEpoch(ProfileId, 42U, 7U, digest(42U)) ==
                VersionDecision::Idempotent &&
            readBytes(path) == bytesBefore &&
            std::filesystem::last_write_time(path) == modifiedBefore,
        "reopened DPAPI presence query changed anti-rollback history");
    expect(
        reopened.recordPresence("22222222-2222-4222-8222-222222222222") ==
                VersionRecordPresence::Absent &&
            onlyStateFile(temporary.path()) == path,
        "query for an unseen ID created a new floor");
}

void corruptUnreadableAndMisboundPresenceFailsClosedWithoutWriting()
{
    TemporaryDirectory temporary;
    WindowsDpapiManifestVersionStore store(temporary.path());
    expect(
        store.checkAndAdvanceEpoch(ProfileId, 42U, 7U, digest(42U)) ==
            VersionDecision::Advanced,
        "unable to seed fail-closed presence fixture");
    const auto path = onlyStateFile(temporary.path());
    const auto bytesBefore = readBytes(path);
    const auto modifiedBefore = std::filesystem::last_write_time(path);
    constexpr std::string_view OtherId =
        "22222222-2222-4222-8222-222222222222";
    const auto otherKey = devour::profile::storage::profileStorageKey(OtherId);
    expect(otherKey.has_value(), "unable to derive presence fixture storage key");
    const auto otherPath = temporary.path() / (*otherKey + ".version.dpapi");
    std::filesystem::copy_file(path, otherPath);
    expect(
        store.recordPresence(OtherId) == VersionRecordPresence::Failure &&
            readBytes(otherPath) == bytesBefore,
        "DPAPI presence accepted or overwrote a floor bound to another ID");

    const auto exclusive = CreateFileW(
        path.c_str(), GENERIC_READ, 0, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(exclusive != INVALID_HANDLE_VALUE, "unable to lock presence fixture");
    const auto unreadable = store.recordPresence(ProfileId);
    CloseHandle(exclusive);
    expect(
        unreadable == VersionRecordPresence::Failure &&
            readBytes(path) == bytesBefore &&
            std::filesystem::last_write_time(path) == modifiedBefore,
        "unreadable DPAPI floor became absent or was replaced");

    {
        std::ofstream corrupted(path, std::ios::binary | std::ios::trunc);
        corrupted << "not-dpapi";
    }
    const auto corruptBefore = readBytes(path);
    const auto corruptModifiedBefore = std::filesystem::last_write_time(path);
    WindowsDpapiManifestVersionStore reopened(temporary.path());
    expect(
        store.recordPresence(ProfileId) == VersionRecordPresence::Failure &&
            reopened.recordPresence(ProfileId) == VersionRecordPresence::Failure &&
            readBytes(path) == corruptBefore &&
            std::filesystem::last_write_time(path) == corruptModifiedBefore,
        "corrupt DPAPI presence query rewrote state or became absence on restart");
    std::filesystem::remove(temporary.path() / ".version-state.lock");
    expect(
        reopened.recordPresence(ProfileId) == VersionRecordPresence::Failure &&
            !std::filesystem::exists(temporary.path() / ".version-state.lock") &&
            readBytes(path) == corruptBefore,
        "presence query trusted a floor without its lock or recreated the lock");
}

void existingChecksNeverCreateMissingDirectoryLockOrFloor()
{
    TemporaryDirectory temporary;
    const auto root = temporary.path() / "absent-existing-check-store";
    WindowsDpapiManifestVersionStore store(root);
    expect(store.checkExisting(ProfileId, 42U, digest(42U)) ==
            VersionDecision::Failure && !std::filesystem::exists(root),
        "existing check created a missing store directory");
    std::filesystem::create_directories(root);
    expect(store.checkExisting(ProfileId, 42U, digest(42U)) ==
            VersionDecision::Failure && std::filesystem::is_empty(root),
        "existing check created a lock or initial floor");
    expect(store.checkExisting("invalid-state-id", 42U, digest(42U)) ==
            VersionDecision::Failure &&
        store.checkExisting(ProfileId, 0U, digest(42U)) ==
            VersionDecision::Failure && std::filesystem::is_empty(root),
        "invalid existing-record request created protected state");
}

void existingChecksPersistWithoutAdvancingAndFailAfterDeletion()
{
    TemporaryDirectory temporary;
    WindowsDpapiManifestVersionStore store(temporary.path());
    expect(store.checkAndAdvance(ProfileId, 42U, digest(42U)) ==
        VersionDecision::Advanced, "unable to seed existing DPAPI check");
    const auto path = onlyStateFile(temporary.path());
    const auto bytesBefore = readBytes(path);
    const auto modifiedBefore = std::filesystem::last_write_time(path);
    expect(store.checkExisting(ProfileId, 42U, digest(42U)) ==
            VersionDecision::Idempotent &&
        store.checkExisting(ProfileId, 41U, digest(41U)) ==
            VersionDecision::Rollback &&
        store.checkExisting(ProfileId, 42U, digest(43U)) ==
            VersionDecision::Conflict &&
        store.checkExisting(ProfileId, 43U, digest(43U)) ==
            VersionDecision::Failure && readBytes(path) == bytesBefore &&
            std::filesystem::last_write_time(path) == modifiedBefore,
        "cache-only DPAPI check advanced or replaced existing floor");
    WindowsDpapiManifestVersionStore reopened(temporary.path());
    expect(reopened.checkExisting(ProfileId, 42U, digest(42U)) ==
            VersionDecision::Idempotent && readBytes(path) == bytesBefore &&
            std::filesystem::last_write_time(path) == modifiedBefore,
        "reopened existing-record check changed protected state");
    expect(store.recordPresence(ProfileId) == VersionRecordPresence::Present,
        "deleted-floor DPAPI preflight did not observe record");
    std::filesystem::remove(path);
    expect(reopened.checkExisting(ProfileId, 42U, digest(42U)) ==
            VersionDecision::Failure && !std::filesystem::exists(path),
        "DPAPI cache check recreated floor deleted after presence preflight");
}

void existingCheckCorruptMisboundUnreadableAndMissingLockFailsClosed()
{
    TemporaryDirectory temporary;
    WindowsDpapiManifestVersionStore store(temporary.path());
    expect(store.checkAndAdvance(ProfileId, 42U, digest(42U)) ==
        VersionDecision::Advanced, "unable to seed failing existing check");
    const auto path = onlyStateFile(temporary.path());
    const auto bytesBefore = readBytes(path);
    const auto modifiedBefore = std::filesystem::last_write_time(path);
    constexpr std::string_view OtherId = "22222222-2222-4222-8222-222222222222";
    const auto otherKey = devour::profile::storage::profileStorageKey(OtherId);
    expect(otherKey.has_value(), "unable to derive existing-check fixture key");
    const auto otherPath = temporary.path() / (*otherKey + ".version.dpapi");
    std::filesystem::copy_file(path, otherPath);
    expect(store.checkExisting(OtherId, 42U, digest(42U)) ==
            VersionDecision::Failure && readBytes(otherPath) == bytesBefore,
        "existing check accepted or repaired a misbound protected floor");
    const auto exclusive = CreateFileW(path.c_str(), GENERIC_READ, 0, nullptr,
        OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(exclusive != INVALID_HANDLE_VALUE, "unable to lock existing-check fixture");
    const auto unreadable = store.checkExisting(ProfileId, 42U, digest(42U));
    CloseHandle(exclusive);
    expect(unreadable == VersionDecision::Failure && readBytes(path) == bytesBefore &&
            std::filesystem::last_write_time(path) == modifiedBefore,
        "unreadable protected floor authorized cache or changed record");
    {
        std::ofstream corrupt(path, std::ios::binary | std::ios::trunc);
        corrupt << "not-dpapi";
    }
    const auto corruptBefore = readBytes(path);
    const auto corruptModified = std::filesystem::last_write_time(path);
    expect(store.checkExisting(ProfileId, 42U, digest(42U)) ==
            VersionDecision::Failure && readBytes(path) == corruptBefore &&
            std::filesystem::last_write_time(path) == corruptModified,
        "corrupt protected floor authorized cache or was repaired");
    std::filesystem::remove(temporary.path() / ".version-state.lock");
    expect(store.checkExisting(ProfileId, 42U, digest(42U)) ==
            VersionDecision::Failure &&
            !std::filesystem::exists(temporary.path() / ".version-state.lock") &&
            readBytes(path) == corruptBefore,
        "cache-only check recreated missing lock or authorized unlocked floor");
}

void compareAdvancePersistsAcrossInstances()
{
    TemporaryDirectory temporary;
    const auto digest42 = digest(42U);
    const auto digest43 = digest(43U);
    {
        WindowsDpapiManifestVersionStore store(temporary.path());
        expect(
            store.checkAndAdvance(ProfileId, 42U, digest42) ==
                VersionDecision::Advanced,
            "initial DPAPI state was not persisted");
        expect(
            store.checkAndAdvance(ProfileId, 42U, digest42) ==
                VersionDecision::Idempotent,
            "exact DPAPI replay was not idempotent");
        expect(
            store.checkAndAdvance(ProfileId, 42U, digest43) ==
                VersionDecision::Conflict,
            "same-version digest conflict was accepted");
    }

    WindowsDpapiManifestVersionStore reopened(temporary.path());
    expect(
        reopened.checkAndAdvance(ProfileId, 41U, digest42) ==
            VersionDecision::Rollback,
        "reopened store forgot rollback history");
    expect(
        reopened.checkAndAdvance(ProfileId, 43U, digest43) ==
            VersionDecision::Advanced,
        "higher version did not advance reopened state");
    expect(
        reopened.checkAndAdvance(ProfileId, 42U, digest42) ==
            VersionDecision::Rollback,
        "advanced state did not remain monotonic");
}

void epochPersistsAcrossInstancesAndBlocksDowngrade()
{
    TemporaryDirectory temporary;
    {
        WindowsDpapiManifestVersionStore store(temporary.path());
        expect(
            store.checkAndAdvance(ProfileId, 41U, digest(41U)) ==
                VersionDecision::Advanced,
            "unable to seed legacy DPAPI version record");
        expect(
            store.checkAndAdvanceEpoch(
                ProfileId, 42U, 7U, digest(42U)) ==
                VersionDecision::Advanced,
            "legacy DPAPI record did not migrate to epoch state");
    }

    WindowsDpapiManifestVersionStore reopened(temporary.path());
    expect(
        reopened.checkAndAdvanceEpoch(
            ProfileId, 42U, 7U, digest(42U)) ==
            VersionDecision::Idempotent,
        "reopened DPAPI store forgot the persisted epoch");
    expect(
        reopened.checkAndAdvanceEpoch(
            ProfileId, 43U, 6U, digest(43U)) ==
            VersionDecision::Rollback,
        "reopened DPAPI store accepted an epoch rollback");
    expect(
        reopened.checkAndAdvance(
            ProfileId, 43U, digest(43U)) ==
            VersionDecision::Rollback,
        "reopened DPAPI store accepted a schema downgrade");
    expect(
        reopened.checkAndAdvanceEpoch(
            ProfileId, 43U, 7U, digest(43U)) ==
            VersionDecision::Advanced,
        "reopened DPAPI store rejected a monotonic epoch transition");
}

void protectedRecordIsOpaqueAndTamperFailsClosed()
{
    TemporaryDirectory temporary;
    WindowsDpapiManifestVersionStore store(temporary.path());
    const auto digest42 = digest(42U);
    expect(
        store.checkAndAdvance(ProfileId, 42U, digest42) ==
            VersionDecision::Advanced,
        "unable to create DPAPI record");

    const auto path = onlyStateFile(temporary.path());
    expect(
        path.filename().string().find(ProfileId) == std::string::npos,
        "DPAPI filename exposed profile ID");
    std::ifstream input(path, std::ios::binary);
    const std::vector<char> bytes(
        (std::istreambuf_iterator<char>(input)),
        std::istreambuf_iterator<char>());
    const std::string protectedText(bytes.begin(), bytes.end());
    expect(
        protectedText.find(ProfileId) == std::string::npos,
        "DPAPI record exposed profile ID in plaintext");
    const std::string rawDigest(
        reinterpret_cast<const char*>(digest42.data()), digest42.size());
    expect(
        protectedText.find(rawDigest) == std::string::npos,
        "DPAPI record exposed digest in plaintext");

    {
        std::ofstream corrupted(
            path, std::ios::binary | std::ios::trunc);
        corrupted << "not-dpapi";
    }
    expect(
        store.checkAndAdvance(ProfileId, 43U, digest(43U)) ==
            VersionDecision::Failure,
        "corrupted DPAPI record was overwritten or accepted");
}

void explicitResetRequiresLifecycleRequest()
{
    TemporaryDirectory temporary;
    WindowsDpapiManifestVersionStore store(temporary.path());
    const auto digest42 = digest(42U);
    expect(
        store.checkAndAdvance(ProfileId, 42U, digest42) ==
            VersionDecision::Advanced,
        "unable to create reset fixture");

    expect(
        store.resetAuthorized(
            {.profileId = std::string(ProfileId),
             .lifecycleOperationId = ""}) ==
            VersionResetDecision::InvalidRequest,
        "empty lifecycle operation reset state");
    expect(
        store.checkAndAdvance(ProfileId, 41U, digest(41U)) ==
            VersionDecision::Rollback,
        "invalid reset erased rollback history");

    const AuthorizedManifestVersionReset reset{
        .profileId = std::string(ProfileId),
        .lifecycleOperationId = "reenroll:operation-123",
    };
    expect(
        store.resetAuthorized(reset) == VersionResetDecision::Reset,
        "explicit lifecycle reset failed");
    expect(
        store.checkAndAdvance(ProfileId, 41U, digest(41U)) ==
            VersionDecision::Advanced,
        "explicit reset did not permit a fresh history");
    expect(
        store.resetAuthorized(reset) == VersionResetDecision::Reset,
        "second explicit reset failed");
    expect(
        store.resetAuthorized(reset) == VersionResetDecision::NotFound,
        "missing state was not distinguished during reset");
}

void storageFailureDoesNotDegradeToFreshState()
{
    TemporaryDirectory temporary;
    const auto rootThatIsFile = temporary.path() / "not-a-directory";
    {
        std::ofstream marker(rootThatIsFile, std::ios::binary);
        marker << "marker";
    }
    WindowsDpapiManifestVersionStore store(rootThatIsFile);
    expect(
        store.recordPresence(ProfileId) == VersionRecordPresence::Failure,
        "unavailable DPAPI storage became trusted absence");
    expect(
        store.checkAndAdvance(ProfileId, 42U, digest(42U)) ==
            VersionDecision::Failure,
        "unavailable secure storage degraded to in-memory state");
    expect(
        store.resetAuthorized(
            {.profileId = std::string(ProfileId),
             .lifecycleOperationId = "revoke:operation-456"}) ==
            VersionResetDecision::Failure,
        "reset ignored unavailable secure storage");
}

void concurrentStoresSerializeCompareAndAdvance()
{
    TemporaryDirectory temporary;
    WindowsDpapiManifestVersionStore first(temporary.path());
    WindowsDpapiManifestVersionStore second(temporary.path());
    const auto digest42 = digest(42U);
    const auto digest43 = digest(43U);

    auto lower = std::async(std::launch::async, [&] {
        return first.checkAndAdvance(ProfileId, 42U, digest42);
    });
    auto higher = std::async(std::launch::async, [&] {
        return second.checkAndAdvance(ProfileId, 43U, digest43);
    });
    const auto lowerResult = lower.get();
    const auto higherResult = higher.get();
    expect(
        lowerResult == VersionDecision::Advanced ||
            lowerResult == VersionDecision::Rollback,
        "concurrent lower version had an invalid outcome");
    expect(
        higherResult == VersionDecision::Advanced,
        "concurrent higher version did not win");

    WindowsDpapiManifestVersionStore reopened(temporary.path());
    expect(
        reopened.checkAndAdvance(ProfileId, 43U, digest43) ==
            VersionDecision::Idempotent,
        "concurrent update did not persist the highest version");
    expect(
        reopened.checkAndAdvance(ProfileId, 42U, digest42) ==
            VersionDecision::Rollback,
        "concurrent update left a lower final version");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"missing presence query is read-only", presenceQueryDoesNotCreateMissingState},
        {"presence persists without advancing", presencePersistsAndDoesNotAdvanceAcrossInstances},
        {"failed presence query is read-only", corruptUnreadableAndMisboundPresenceFailsClosedWithoutWriting},
        {"existing check cannot create missing state", existingChecksNeverCreateMissingDirectoryLockOrFloor},
        {"existing check read-only and deletion-safe", existingChecksPersistWithoutAdvancingAndFailAfterDeletion},
        {"existing check failures cannot repair state", existingCheckCorruptMisboundUnreadableAndMissingLockFailsClosed},
        {"compare and advance persists", compareAdvancePersistsAcrossInstances},
        {"epoch persists and blocks downgrade", epochPersistsAcrossInstancesAndBlocksDowngrade},
        {"protected record opaque and tamper-safe", protectedRecordIsOpaqueAndTamperFailsClosed},
        {"explicit lifecycle reset", explicitResetRequiresLifecycleRequest},
        {"storage failure fail-closed", storageFailureDoesNotDegradeToFreshState},
        {"concurrent stores serialize", concurrentStoresSerializeCompareAndAdvance},
    };

    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}

#endif
