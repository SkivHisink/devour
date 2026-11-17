#include "failover/WindowsDpapiFailoverStateStore.h"

#ifdef _WIN32

#include "failover/FailoverStateRecordCodec.h"
#include "agent/windows/WindowsPrivateReceipt.h"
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
#include <fstream>
#include <limits>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <unordered_set>
#include <utility>
#include <vector>

namespace devour::failover {
namespace {

constexpr std::string_view EntropyPrefix =
    "Devour.FailoverState.v2:";
constexpr std::uintmax_t MaximumProtectedRecordSize = 64U * 1024U;

enum class ProtectedLoadStatus {
    NotFound,
    Loaded,
    Failure,
};

enum class ExactDeleteStatus {
    Deleted,
    NotFound,
    Failure,
};

struct StoredRecord {
    std::uint64_t revision{0U};
    PersistedFailoverState state;
};

class UniqueHandle final {
public:
    explicit UniqueHandle(
        const HANDLE handle = INVALID_HANDLE_VALUE) noexcept
        : handle_(handle)
    {
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& other) noexcept
        : handle_(std::exchange(
              other.handle_, INVALID_HANDLE_VALUE))
    {
    }
    UniqueHandle& operator=(UniqueHandle&& other) noexcept
    {
        if (this != &other) {
            if (handle_ != INVALID_HANDLE_VALUE) {
                CloseHandle(handle_);
            }
            handle_ = std::exchange(
                other.handle_, INVALID_HANDLE_VALUE);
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

class FailoverStateLock final {
public:
    explicit FailoverStateLock(
        const std::filesystem::path& rootDirectory)
    {
        rootProof_ = devour::agent::holdWindowsCurrentUserStoragePath(rootDirectory);
        if (!rootProof_) {
            return;
        }
        std::error_code error;
        std::filesystem::create_directories(rootDirectory, error);
        if (error ||
            !std::filesystem::is_directory(rootDirectory, error) ||
            error) {
            return;
        }

        handle_ = UniqueHandle(CreateFileW(
            (rootDirectory / ".failover-state.lock").c_str(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_HIDDEN,
            nullptr));
        if (!handle_.valid()) {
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

    FailoverStateLock(const FailoverStateLock&) = delete;
    FailoverStateLock& operator=(const FailoverStateLock&) =
        delete;

    ~FailoverStateLock()
    {
        if (locked_) {
            UnlockFileEx(
                handle_.get(), 0, 1, 0, &overlapped_);
        }
    }

    [[nodiscard]] bool locked() const noexcept
    {
        return locked_;
    }

private:
    UniqueHandle handle_;
    std::shared_ptr<void> rootProof_;
    OVERLAPPED overlapped_{};
    bool locked_{false};
};

void appendU64(
    std::vector<std::uint8_t>& destination,
    const std::uint64_t value)
{
    for (std::size_t index = 0; index < 8U; ++index) {
        destination.push_back(static_cast<std::uint8_t>(
            (value >> (index * 8U)) & 0xffU));
    }
}

std::vector<std::uint8_t> serializeContext(
    const FailoverStateContext& context)
{
    std::vector<std::uint8_t> bytes;
    bytes.reserve(
        context.profileId.size() + context.deviceId.size() +
        context.networkScopeId.size() + 8U);
    bytes.insert(
        bytes.end(),
        context.profileId.begin(),
        context.profileId.end());
    bytes.insert(
        bytes.end(),
        context.deviceId.begin(),
        context.deviceId.end());
    appendU64(bytes, context.manifestVersion);
    bytes.insert(
        bytes.end(),
        context.networkScopeId.begin(),
        context.networkScopeId.end());
    return bytes;
}

std::vector<std::uint8_t> makeEntropy(
    const FailoverStateContext& context)
{
    auto contextBytes = serializeContext(context);
    std::vector<std::uint8_t> entropy;
    entropy.reserve(EntropyPrefix.size() + contextBytes.size());
    entropy.insert(
        entropy.end(), EntropyPrefix.begin(), EntropyPrefix.end());
    entropy.insert(
        entropy.end(), contextBytes.begin(), contextBytes.end());
    return entropy;
}

std::vector<std::uint8_t> serializeRecord(
    const FailoverStateContext& context,
    const std::uint64_t revision,
    const PersistedFailoverState& state)
{
    return failover_state_record::serialize(
        context, {.revision = revision, .state = state});
}

std::optional<StoredRecord> parseRecord(
    const FailoverStateContext& expectedContext,
    const std::span<const std::uint8_t> plaintext)
{
    auto record = failover_state_record::parse(
        expectedContext, plaintext);
    if (!record) {
        return std::nullopt;
    }
    return StoredRecord{
        .revision = record->revision,
        .state = std::move(record->state),
    };
}

std::optional<std::vector<std::uint8_t>> protectRecord(
    const FailoverStateContext& context,
    const std::uint64_t revision,
    const PersistedFailoverState& state)
{
    auto plaintext = serializeRecord(context, revision, state);
    auto entropy = makeEntropy(context);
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
        L"Devour network-scoped failover state",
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

std::optional<StoredRecord> unprotectRecord(
    const FailoverStateContext& context,
    const std::span<const std::uint8_t> protectedBytes)
{
    if (protectedBytes.empty() ||
        protectedBytes.size() >
            static_cast<std::size_t>(
                (std::numeric_limits<DWORD>::max)())) {
        return std::nullopt;
    }

    auto entropy = makeEntropy(context);
    DATA_BLOB input{
        .cbData = static_cast<DWORD>(protectedBytes.size()),
        .pbData = const_cast<std::uint8_t*>(
            protectedBytes.data()),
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

    const auto parsed = parseRecord(
        context,
        std::span<const std::uint8_t>(
            output.pbData, output.cbData));
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return parsed;
}

ProtectedLoadStatus loadProtectedBytes(
    const std::filesystem::path& path,
    std::vector<std::uint8_t>& protectedBytes)
{
    std::error_code sizeError;
    const auto size =
        std::filesystem::file_size(path, sizeError);
    if (sizeError) {
        std::error_code existsError;
        const bool exists =
            std::filesystem::exists(path, existsError);
        if (!exists && !existsError) {
            return ProtectedLoadStatus::NotFound;
        }
        return ProtectedLoadStatus::Failure;
    }
    if (size == 0U || size > MaximumProtectedRecordSize) {
        return ProtectedLoadStatus::Failure;
    }

    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        return ProtectedLoadStatus::Failure;
    }
    protectedBytes.assign(
        static_cast<std::size_t>(size), 0U);
    stream.read(
        reinterpret_cast<char*>(protectedBytes.data()),
        static_cast<std::streamsize>(protectedBytes.size()));
    if (!stream ||
        stream.gcount() !=
            static_cast<std::streamsize>(
                protectedBytes.size())) {
        return ProtectedLoadStatus::Failure;
    }
    char extra = '\0';
    if (stream.read(&extra, 1) || !stream.eof()) {
        return ProtectedLoadStatus::Failure;
    }
    return ProtectedLoadStatus::Loaded;
}

ExactDeleteStatus deleteExactRegularFile(
    const std::filesystem::path& path) noexcept
{
    UniqueHandle handle(CreateFileW(
        path.c_str(),
        DELETE | FILE_READ_ATTRIBUTES,
        0,
        nullptr,
        OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT,
        nullptr));
    if (!handle.valid()) {
        const DWORD error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND ||
                error == ERROR_PATH_NOT_FOUND
            ? ExactDeleteStatus::NotFound
            : ExactDeleteStatus::Failure;
    }

    BY_HANDLE_FILE_INFORMATION information{};
    if (GetFileType(handle.get()) != FILE_TYPE_DISK ||
        !GetFileInformationByHandle(
            handle.get(), &information) ||
        (information.dwFileAttributes &
         (FILE_ATTRIBUTE_DIRECTORY |
          FILE_ATTRIBUTE_REPARSE_POINT)) != 0U) {
        return ExactDeleteStatus::Failure;
    }

    FILE_DISPOSITION_INFO disposition{
        .DeleteFile = TRUE,
    };
    if (!SetFileInformationByHandle(
            handle.get(),
            FileDispositionInfo,
            &disposition,
            sizeof(disposition))) {
        return ExactDeleteStatus::Failure;
    }
    return ExactDeleteStatus::Deleted;
}

} // namespace

WindowsDpapiFailoverStateStore::
    WindowsDpapiFailoverStateStore(
        std::filesystem::path rootDirectory)
    : rootDirectory_(std::move(rootDirectory))
{
    if (rootDirectory_.empty() ||
        !rootDirectory_.is_absolute()) {
        throw std::invalid_argument(
            "invalid DPAPI failover-state configuration");
    }
}

FailoverStateLoadResult
WindowsDpapiFailoverStateStore::load(
    const FailoverStateContext& context)
{
    try {
        if (!isValidFailoverStateContext(context)) {
            return {};
        }
        FailoverStateLock lock(rootDirectory_);
        if (!lock.locked()) {
            return {};
        }

        std::vector<std::uint8_t> protectedBytes;
        const auto result = loadProtectedBytes(
            statePath(context), protectedBytes);
        if (result == ProtectedLoadStatus::NotFound) {
            return {
                .status = FailoverStateLoadStatus::NotFound,
            };
        }
        if (result != ProtectedLoadStatus::Loaded) {
            return {};
        }

        auto record =
            unprotectRecord(context, protectedBytes);
        SecureZeroMemory(
            protectedBytes.data(), protectedBytes.size());
        if (!record.has_value()) {
            return {};
        }
        return {
            .status = FailoverStateLoadStatus::Loaded,
            .revision = record->revision,
            .state = std::move(record->state),
        };
    } catch (...) {
        return {};
    }
}

FailoverStateSaveResult
WindowsDpapiFailoverStateStore::save(
    const FailoverStateContext& context,
    const std::uint64_t expectedRevision,
    const PersistedFailoverState& state)
{
    try {
        if (!isValidFailoverStateContext(context) ||
            !isStructurallyValidPersistedFailoverState(state) ||
            expectedRevision ==
                (std::numeric_limits<std::uint64_t>::max)()) {
            return {};
        }
        FailoverStateLock lock(rootDirectory_);
        if (!lock.locked()) {
            return {};
        }

        const auto path = statePath(context);
        std::vector<std::uint8_t> protectedBytes;
        const auto loadResult =
            loadProtectedBytes(path, protectedBytes);
        if (loadResult == ProtectedLoadStatus::Failure) {
            return {};
        }

        std::uint64_t currentRevision = 0U;
        if (loadResult == ProtectedLoadStatus::Loaded) {
            const auto existing =
                unprotectRecord(context, protectedBytes);
            SecureZeroMemory(
                protectedBytes.data(),
                protectedBytes.size());
            if (!existing.has_value()) {
                return {};
            }
            currentRevision = existing->revision;
        }
        if (currentRevision != expectedRevision) {
            return {
                .status = FailoverStateSaveStatus::Conflict,
                .revision = currentRevision,
            };
        }

        const std::uint64_t nextRevision =
            expectedRevision + 1U;
        auto protectedRecord =
            protectRecord(context, nextRevision, state);
        if (!protectedRecord.has_value() ||
            profile::storage::atomicWriteFile(
                path, *protectedRecord) !=
                profile::storage::AtomicWriteError::None) {
            return {};
        }
        return {
            .status = FailoverStateSaveStatus::Saved,
            .revision = nextRevision,
        };
    } catch (...) {
        return {};
    }
}

FailoverStateResetDecision
WindowsDpapiFailoverStateStore::resetAuthorized(
    const AuthorizedFailoverStateReset& request)
{
    const auto result = pruneAuthorized({
        .targets = {request.target},
        .lifecycleOperationId =
            request.lifecycleOperationId,
    });
    switch (result.status) {
    case FailoverStatePruneStatus::Completed:
        if (result.resetCount == 1U &&
            result.notFoundCount == 0U) {
            return FailoverStateResetDecision::Reset;
        }
        if (result.resetCount == 0U &&
            result.notFoundCount == 1U) {
            return FailoverStateResetDecision::NotFound;
        }
        return FailoverStateResetDecision::Failure;
    case FailoverStatePruneStatus::RevisionConflict:
        return FailoverStateResetDecision::RevisionConflict;
    case FailoverStatePruneStatus::InvalidRequest:
        return FailoverStateResetDecision::InvalidRequest;
    case FailoverStatePruneStatus::Failure:
        return FailoverStateResetDecision::Failure;
    }
    return FailoverStateResetDecision::Failure;
}

FailoverStatePruneResult
WindowsDpapiFailoverStateStore::pruneAuthorized(
    const AuthorizedFailoverStatePrune& request)
{
    try {
        if (!profile::storage::isCanonicalUuid(
                request.lifecycleOperationId) ||
            request.targets.empty() ||
            request.targets.size() >
                MaximumFailoverStatePruneTargets) {
            return {
                .status =
                    FailoverStatePruneStatus::InvalidRequest,
            };
        }

        struct PreflightTarget {
            std::filesystem::path path;
            bool present{false};
        };
        std::vector<PreflightTarget> preflight;
        preflight.reserve(request.targets.size());
        std::unordered_set<std::wstring> uniquePaths;
        uniquePaths.reserve(request.targets.size());

        for (const auto& target : request.targets) {
            if (!isValidFailoverStateContext(target.context) ||
                target.expectedRevision == 0U) {
                return {
                    .status =
                        FailoverStatePruneStatus::InvalidRequest,
                };
            }
            auto path = statePath(target.context);
            if (!uniquePaths.insert(path.native()).second) {
                return {
                    .status =
                        FailoverStatePruneStatus::InvalidRequest,
                };
            }
            preflight.push_back({
                .path = std::move(path),
            });
        }

        FailoverStateLock lock(rootDirectory_);
        if (!lock.locked()) {
            return {};
        }

        std::size_t notFoundCount = 0U;
        for (std::size_t index = 0U;
             index < request.targets.size();
             ++index) {
            std::vector<std::uint8_t> protectedBytes;
            const auto loadResult = loadProtectedBytes(
                preflight[index].path, protectedBytes);
            if (loadResult == ProtectedLoadStatus::NotFound) {
                ++notFoundCount;
                continue;
            }
            if (loadResult != ProtectedLoadStatus::Loaded) {
                return {};
            }

            const auto record = unprotectRecord(
                request.targets[index].context,
                protectedBytes);
            SecureZeroMemory(
                protectedBytes.data(),
                protectedBytes.size());
            if (!record.has_value()) {
                return {};
            }
            if (record->revision !=
                request.targets[index].expectedRevision) {
                return {
                    .status = FailoverStatePruneStatus::
                        RevisionConflict,
                };
            }
            preflight[index].present = true;
        }

        std::size_t resetCount = 0U;
        for (const auto& target : preflight) {
            if (!target.present) {
                continue;
            }
            if (deleteExactRegularFile(target.path) !=
                ExactDeleteStatus::Deleted) {
                return {
                    .status =
                        FailoverStatePruneStatus::Failure,
                    .resetCount = resetCount,
                    .notFoundCount = notFoundCount,
                };
            }
            ++resetCount;
        }

        return {
            .status = FailoverStatePruneStatus::Completed,
            .resetCount = resetCount,
            .notFoundCount = notFoundCount,
        };
    } catch (...) {
        return {};
    }
}

std::filesystem::path
WindowsDpapiFailoverStateStore::statePath(
    const FailoverStateContext& context) const
{
    const auto key = failover_state_record::storageKey(context);
    if (!key) {
        throw std::runtime_error(
            "unable to derive failover-state key");
    }
    return rootDirectory_ / (*key + ".failover.dpapi");
}

} // namespace devour::failover

#endif
