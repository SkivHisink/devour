#include "agent/windows/WindowsPrivateReceipt.h"
#include "profile/WindowsDpapiManifestVersionStore.h"

#ifdef _WIN32

#include "profile/ManifestVersionRecordCodec.h"
#include "profile/StorageSupport.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <dpapi.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace devour::profile {
namespace {

constexpr std::uintmax_t MaximumProtectedRecordSize = 64U * 1024U;
constexpr std::string_view EntropyPrefix =
    "Devour.ManifestVersionState.v1:";

using VersionRecord = manifest_version_record::Record;

enum class LoadResult {
    Loaded,
    NotFound,
    Failure,
};

class UniqueHandle final {
public:
    explicit UniqueHandle(const HANDLE handle = INVALID_HANDLE_VALUE) noexcept
        : handle_(handle)
    {
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& other) noexcept
        : handle_(std::exchange(other.handle_, INVALID_HANDLE_VALUE))
    {
    }
    UniqueHandle& operator=(UniqueHandle&& other) noexcept
    {
        if (this != &other) {
            if (handle_ != INVALID_HANDLE_VALUE) {
                CloseHandle(handle_);
            }
            handle_ = std::exchange(other.handle_, INVALID_HANDLE_VALUE);
        }
        return *this;
    }

    ~UniqueHandle()
    {
        if (handle_ != INVALID_HANDLE_VALUE) {
            CloseHandle(handle_);
        }
    }

    [[nodiscard]] HANDLE get() const noexcept
    {
        return handle_;
    }

    [[nodiscard]] bool valid() const noexcept
    {
        return handle_ != INVALID_HANDLE_VALUE;
    }

private:
    HANDLE handle_;
};

class VersionStateLock final {
public:
    explicit VersionStateLock(
        const std::filesystem::path& rootDirectory,
        const bool create = true)
    {
        rootProof_=devour::agent::holdWindowsCurrentUserStoragePath(rootDirectory);
        if(!rootProof_)return;
        if (create) {
            std::error_code directoryError;
            std::filesystem::create_directories(rootDirectory, directoryError);
            if (directoryError ||
                !std::filesystem::is_directory(rootDirectory, directoryError) ||
                directoryError) {
                return;
            }
        } else {
            std::error_code directoryError;
            const auto status =
                std::filesystem::status(rootDirectory, directoryError);
            if (directoryError) {
                missing_ = directoryError ==
                    std::errc::no_such_file_or_directory;
                return;
            }
            if (!std::filesystem::is_directory(status)) {
                missing_ = status.type() == std::filesystem::file_type::not_found;
                return;
            }
        }

        const auto lockPath = rootDirectory / ".version-state.lock";
        handle_ = UniqueHandle(CreateFileW(
            lockPath.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            create ? OPEN_ALWAYS : OPEN_EXISTING,
            FILE_ATTRIBUTE_HIDDEN,
            nullptr));
        if (!handle_.valid()) {
            const auto error = GetLastError();
            missing_ = error == ERROR_FILE_NOT_FOUND ||
                error == ERROR_PATH_NOT_FOUND;
            return;
        }

        if (LockFileEx(
                handle_.get(),
                LOCKFILE_EXCLUSIVE_LOCK | (devour::profile::storage::nonblockingStorageLocksRequired() ? LOCKFILE_FAIL_IMMEDIATELY : 0U),
                0,
                1,
                0,
                &overlapped_)) {
            locked_ = true;
        }
    }

    VersionStateLock(const VersionStateLock&) = delete;
    VersionStateLock& operator=(const VersionStateLock&) = delete;

    ~VersionStateLock()
    {
        if (locked_) {
            UnlockFileEx(handle_.get(), 0, 1, 0, &overlapped_);
        }
    }

    [[nodiscard]] bool locked() const noexcept
    {
        return locked_;
    }

    [[nodiscard]] bool missing() const noexcept
    {
        return missing_;
    }

private:
    UniqueHandle handle_;
    std::shared_ptr<void> rootProof_;
    OVERLAPPED overlapped_{};
    bool locked_{false};
    bool missing_{false};
};

std::vector<std::uint8_t> makeEntropy(const std::string_view profileId)
{
    std::vector<std::uint8_t> entropy;
    entropy.reserve(EntropyPrefix.size() + profileId.size());
    entropy.insert(entropy.end(), EntropyPrefix.begin(), EntropyPrefix.end());
    entropy.insert(entropy.end(), profileId.begin(), profileId.end());
    return entropy;
}

std::optional<std::vector<std::uint8_t>> protectRecord(
    const std::string_view profileId,
    const VersionRecord& record)
{
    auto plaintext = manifest_version_record::serialize(profileId, record);
    auto entropy = makeEntropy(profileId);
    DATA_BLOB input{
        .cbData = static_cast<DWORD>(plaintext.size()),
        .pbData = plaintext.data(),
    };
    DATA_BLOB optionalEntropy{
        .cbData = static_cast<DWORD>(entropy.size()),
        .pbData = entropy.data(),
    };
    DATA_BLOB output{};
    const BOOL protectedResult = CryptProtectData(
        &input,
        L"Devour manifest anti-rollback state",
        &optionalEntropy,
        nullptr,
        nullptr,
        CRYPTPROTECT_UI_FORBIDDEN,
        &output);
    SecureZeroMemory(plaintext.data(), plaintext.size());
    SecureZeroMemory(entropy.data(), entropy.size());
    if (!protectedResult || output.pbData == nullptr) {
        if (output.pbData != nullptr) {
            LocalFree(output.pbData);
        }
        return std::nullopt;
    }

    std::vector<std::uint8_t> protectedBytes(
        output.pbData, output.pbData + output.cbData);
    LocalFree(output.pbData);
    return protectedBytes;
}

std::optional<VersionRecord> unprotectRecord(
    const std::string_view profileId,
    const std::span<const std::uint8_t> protectedBytes)
{
    if (protectedBytes.empty() ||
        protectedBytes.size() >
            static_cast<std::size_t>(
                (std::numeric_limits<DWORD>::max)())) {
        return std::nullopt;
    }

    auto entropy = makeEntropy(profileId);
    DATA_BLOB input{
        .cbData = static_cast<DWORD>(protectedBytes.size()),
        .pbData = const_cast<std::uint8_t*>(protectedBytes.data()),
    };
    DATA_BLOB optionalEntropy{
        .cbData = static_cast<DWORD>(entropy.size()),
        .pbData = entropy.data(),
    };
    DATA_BLOB output{};
    const BOOL unprotectedResult = CryptUnprotectData(
        &input,
        nullptr,
        &optionalEntropy,
        nullptr,
        nullptr,
        CRYPTPROTECT_UI_FORBIDDEN,
        &output);
    SecureZeroMemory(entropy.data(), entropy.size());
    if (!unprotectedResult || output.pbData == nullptr) {
        if (output.pbData != nullptr) {
            LocalFree(output.pbData);
        }
        return std::nullopt;
    }

    const auto plaintext =
        std::span<const std::uint8_t>(output.pbData, output.cbData);
    const auto record = manifest_version_record::parse(profileId, plaintext);
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return record;
}

LoadResult loadProtectedRecord(
    const std::filesystem::path& path,
    std::vector<std::uint8_t>& protectedBytes)
{
    std::error_code sizeError;
    const auto size = std::filesystem::file_size(path, sizeError);
    if (sizeError) {
        std::error_code existsError;
        const bool exists = std::filesystem::exists(path, existsError);
        if (!exists && !existsError) {
            return LoadResult::NotFound;
        }
        return LoadResult::Failure;
    }
    if (size == 0U || size > MaximumProtectedRecordSize) {
        return LoadResult::Failure;
    }

    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        return LoadResult::Failure;
    }
    protectedBytes.assign(static_cast<std::size_t>(size), 0U);
    stream.read(
        reinterpret_cast<char*>(protectedBytes.data()),
        static_cast<std::streamsize>(protectedBytes.size()));
    if (!stream ||
        stream.gcount() !=
            static_cast<std::streamsize>(protectedBytes.size())) {
        return LoadResult::Failure;
    }
    char extra = '\0';
    if (stream.read(&extra, 1) || !stream.eof()) {
        return LoadResult::Failure;
    }
    return LoadResult::Loaded;
}

bool persistRecord(
    const std::filesystem::path& path,
    const std::string_view profileId,
    const VersionRecord& record)
{
    const auto protectedBytes = protectRecord(profileId, record);
    if (!protectedBytes) {
        return false;
    }
    return storage::atomicWriteFile(path, *protectedBytes) ==
        storage::AtomicWriteError::None;
}

} // namespace

WindowsDpapiManifestVersionStore::WindowsDpapiManifestVersionStore(
    std::filesystem::path rootDirectory)
    : rootDirectory_(std::move(rootDirectory))
{
    if (rootDirectory_.empty() || !rootDirectory_.is_absolute()) {
        throw std::invalid_argument(
            "invalid DPAPI version-store configuration");
    }
}

VersionRecordPresence WindowsDpapiManifestVersionStore::recordPresence(
    const std::string_view stateId)
{
    try {
        const auto storageKey = storage::profileStorageKey(stateId);
        if (!storageKey) {
            return VersionRecordPresence::Failure;
        }

        // A presence query must not create a new directory or lock file.
        VersionStateLock lock(rootDirectory_, false);
        std::vector<std::uint8_t> protectedBytes;
        if (!lock.locked()) {
            // A record without its existing synchronization lock is not a
            // trusted absence. This also keeps storage errors fail-closed.
            return lock.missing() &&
                    loadProtectedRecord(
                        statePath(*storageKey), protectedBytes) ==
                        LoadResult::NotFound
                ? VersionRecordPresence::Absent
                : VersionRecordPresence::Failure;
        }

        const auto loaded =
            loadProtectedRecord(statePath(*storageKey), protectedBytes);
        if (loaded == LoadResult::NotFound) {
            return VersionRecordPresence::Absent;
        }
        if (loaded != LoadResult::Loaded) {
            return VersionRecordPresence::Failure;
        }
        const auto record = unprotectRecord(stateId, protectedBytes);
        SecureZeroMemory(protectedBytes.data(), protectedBytes.size());
        return record ? VersionRecordPresence::Present
                      : VersionRecordPresence::Failure;
    } catch (...) {
        return VersionRecordPresence::Failure;
    }
}

VersionDecision WindowsDpapiManifestVersionStore::checkExisting(
    const std::string_view stateId,
    const std::uint64_t version,
    const std::span<const std::uint8_t, 32> canonicalDigest)
{
    try {
        const auto storageKey = storage::profileStorageKey(stateId);
        if (!storageKey || version == 0U) {
            return VersionDecision::Failure;
        }
        // Only the existing synchronization lock is allowed. Cache-only
        // checks cannot create a directory, lock file or protected floor.
        VersionStateLock lock(rootDirectory_, false);
        if (!lock.locked()) {
            return VersionDecision::Failure;
        }
        std::vector<std::uint8_t> protectedBytes;
        if (loadProtectedRecord(statePath(*storageKey), protectedBytes) !=
            LoadResult::Loaded) {
            return VersionDecision::Failure;
        }
        const auto existing = unprotectRecord(stateId, protectedBytes);
        SecureZeroMemory(protectedBytes.data(), protectedBytes.size());
        if (!existing) {
            return VersionDecision::Failure;
        }
        const auto decision = manifest_version_record::evaluateAdvance(
            *existing, version, canonicalDigest);
        return decision == VersionDecision::Advanced
            ? VersionDecision::Failure : decision;
    } catch (...) {
        return VersionDecision::Failure;
    }
}

VersionDecision WindowsDpapiManifestVersionStore::checkAndAdvance(
    const std::string_view profileId,
    const std::uint64_t version,
    const std::span<const std::uint8_t, 32> canonicalDigest)
{
    return checkAndAdvanceEpoch(
        profileId, version, 0U, canonicalDigest);
}

VersionDecision WindowsDpapiManifestVersionStore::checkAndAdvanceEpoch(
    const std::string_view profileId,
    const std::uint64_t version,
    const std::uint64_t epoch,
    const std::span<const std::uint8_t, 32> canonicalDigest)
{
    try {
        const auto storageKey = storage::profileStorageKey(profileId);
        if (!storageKey || version == 0U) {
            return VersionDecision::Failure;
        }

        VersionStateLock lock(rootDirectory_);
        if (!lock.locked()) {
            return VersionDecision::Failure;
        }

        const auto path = statePath(*storageKey);
        std::vector<std::uint8_t> protectedBytes;
        const auto loadResult = loadProtectedRecord(path, protectedBytes);
        if (loadResult == LoadResult::Failure) {
            return VersionDecision::Failure;
        }

        if (loadResult == LoadResult::NotFound) {
            VersionRecord initial{
                .version = version,
                .epoch = epoch,
            };
            std::ranges::copy(
                canonicalDigest, initial.digest.begin());
            return persistRecord(path, profileId, initial)
                ? VersionDecision::Advanced
                : VersionDecision::Failure;
        }

        const auto existing =
            unprotectRecord(profileId, protectedBytes);
        SecureZeroMemory(protectedBytes.data(), protectedBytes.size());
        if (!existing) {
            return VersionDecision::Failure;
        }
        const auto decision = manifest_version_record::evaluateAdvance(
            *existing, version, epoch, canonicalDigest);
        if (decision != VersionDecision::Advanced) {
            return decision;
        }

        VersionRecord advanced{
            .version = version,
            .epoch = epoch,
        };
        std::ranges::copy(
            canonicalDigest, advanced.digest.begin());
        return persistRecord(path, profileId, advanced)
            ? VersionDecision::Advanced
            : VersionDecision::Failure;
    } catch (...) {
        return VersionDecision::Failure;
    }
}

VersionResetDecision
WindowsDpapiManifestVersionStore::resetAuthorized(
    const AuthorizedManifestVersionReset& request)
{
    try {
        const auto storageKey =
            storage::profileStorageKey(request.profileId);
        if (!storageKey ||
            !manifest_version_record::isValidLifecycleOperationId(
                request.lifecycleOperationId)) {
            return VersionResetDecision::InvalidRequest;
        }

        VersionStateLock lock(rootDirectory_);
        if (!lock.locked()) {
            return VersionResetDecision::Failure;
        }

        if (DeleteFileW(statePath(*storageKey).c_str())) {
            return VersionResetDecision::Reset;
        }
        if (GetLastError() == ERROR_FILE_NOT_FOUND) {
            return VersionResetDecision::NotFound;
        }
        return VersionResetDecision::Failure;
    } catch (...) {
        return VersionResetDecision::Failure;
    }
}

std::filesystem::path WindowsDpapiManifestVersionStore::statePath(
    const std::string_view storageKey) const
{
    return rootDirectory_ /
        (std::string(storageKey) + ".version.dpapi");
}

} // namespace devour::profile

#endif
