#include "agent/windows/WindowsPrivateReceipt.h"
#include "client/WindowsDpapiPendingEnrollmentStore.h"

#ifdef _WIN32

#include "client/PendingEnrollmentRecordCodec.h"
#include "profile/StorageSupport.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <dpapi.h>
#include <cstddef>
#include <cstdint>
#include <fstream>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace devour::client {
namespace {

constexpr std::string_view DpapiEntropy =
    "Devour.PendingEnrollmentCompletion.v1";
constexpr std::uintmax_t MaximumProtectedRecordSize = 64U * 1024U;

class UniqueHandle final {
public:
    explicit UniqueHandle(
        const HANDLE handle = INVALID_HANDLE_VALUE) noexcept
        : handle_(handle)
    {
    }

    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;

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

class LocalBlob final {
public:
    explicit LocalBlob(const bool sensitive) noexcept
        : sensitive_(sensitive)
    {
    }

    LocalBlob(const LocalBlob&) = delete;
    LocalBlob& operator=(const LocalBlob&) = delete;

    ~LocalBlob()
    {
        if (blob_.pbData != nullptr) {
            if (sensitive_) {
                SecureZeroMemory(blob_.pbData, blob_.cbData);
            }
            LocalFree(blob_.pbData);
        }
    }

    [[nodiscard]] DATA_BLOB* output() noexcept
    {
        return &blob_;
    }

    [[nodiscard]] const DATA_BLOB& value() const noexcept
    {
        return blob_;
    }

private:
    DATA_BLOB blob_{};
    bool sensitive_{false};
};

class PendingStoreLock final {
public:
    explicit PendingStoreLock(
        const std::filesystem::path& rootDirectory)
    {
        rootProof_=devour::agent::holdWindowsCurrentUserStoragePath(rootDirectory);
        if(!rootProof_)return;
        std::error_code directoryError;
        std::filesystem::create_directories(rootDirectory, directoryError);
        if (directoryError ||
            !std::filesystem::is_directory(
                rootDirectory, directoryError) ||
            directoryError) {
            return;
        }

        handle_ = std::make_unique<UniqueHandle>(CreateFileW(
            (rootDirectory / ".pending-enrollment.lock").c_str(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            nullptr,
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_HIDDEN,
            nullptr));
        if (!handle_->valid()) {
            return;
        }
        if (LockFileEx(
                handle_->get(),
                LOCKFILE_EXCLUSIVE_LOCK | (devour::profile::storage::nonblockingStorageLocksRequired() ? LOCKFILE_FAIL_IMMEDIATELY : 0U),
                0,
                1,
                0,
                &overlapped_)) {
            locked_ = true;
        }
    }

    PendingStoreLock(const PendingStoreLock&) = delete;
    PendingStoreLock& operator=(const PendingStoreLock&) = delete;

    ~PendingStoreLock()
    {
        if (locked_) {
            UnlockFileEx(handle_->get(), 0, 1, 0, &overlapped_);
        }
    }

    [[nodiscard]] bool locked() const noexcept
    {
        return locked_;
    }

private:
    std::shared_ptr<void> rootProof_;
    std::unique_ptr<UniqueHandle> handle_;
    OVERLAPPED overlapped_{};
    bool locked_{false};
};

std::optional<std::vector<std::uint8_t>> protect(
    std::vector<std::uint8_t>& plaintext)
{
    DATA_BLOB input{
        .cbData = static_cast<DWORD>(plaintext.size()),
        .pbData = plaintext.data(),
    };
    DATA_BLOB entropy{
        .cbData = static_cast<DWORD>(DpapiEntropy.size()),
        .pbData = reinterpret_cast<std::uint8_t*>(
            const_cast<char*>(DpapiEntropy.data())),
    };
    LocalBlob output(false);
    const BOOL result = CryptProtectData(
        &input,
        L"Devour pending enrollment completion",
        &entropy,
        nullptr,
        nullptr,
        CRYPTPROTECT_UI_FORBIDDEN,
        output.output());
    SecureZeroMemory(plaintext.data(), plaintext.size());
    if (!result || output.value().pbData == nullptr) {
        return std::nullopt;
    }
    std::vector<std::uint8_t> protectedBytes(
        output.value().pbData,
        output.value().pbData + output.value().cbData);
    return protectedBytes;
}

PendingEnrollmentLoad unprotect(
    const std::span<const std::uint8_t> protectedBytes)
{
    if (protectedBytes.empty() ||
        protectedBytes.size() >
            static_cast<std::size_t>(
                (std::numeric_limits<DWORD>::max)())) {
        return {.error = PendingEnrollmentStoreError::InvalidRecord};
    }
    DATA_BLOB input{
        .cbData = static_cast<DWORD>(protectedBytes.size()),
        .pbData = const_cast<std::uint8_t*>(protectedBytes.data()),
    };
    DATA_BLOB entropy{
        .cbData = static_cast<DWORD>(DpapiEntropy.size()),
        .pbData = reinterpret_cast<std::uint8_t*>(
            const_cast<char*>(DpapiEntropy.data())),
    };
    LocalBlob output(true);
    if (!CryptUnprotectData(
            &input,
            nullptr,
            &entropy,
            nullptr,
            nullptr,
            CRYPTPROTECT_UI_FORBIDDEN,
            output.output()) ||
        output.value().pbData == nullptr) {
        return {
            .error = PendingEnrollmentStoreError::UnprotectFailure,
        };
    }

    auto pending = pending_enrollment_record::parse(
        std::span<const std::uint8_t>(
            output.value().pbData, output.value().cbData));
    if (!pending) {
        return {.error = PendingEnrollmentStoreError::InvalidRecord};
    }
    return {
        .pending = std::move(pending),
        .error = PendingEnrollmentStoreError::None,
    };
}

PendingEnrollmentLoad loadFromPath(
    const std::filesystem::path& path)
{
    std::error_code sizeError;
    const auto size = std::filesystem::file_size(path, sizeError);
    if (sizeError) {
        std::error_code existsError;
        const bool exists = std::filesystem::exists(path, existsError);
        if (!exists && !existsError) {
            return {.error = PendingEnrollmentStoreError::NotFound};
        }
        return {.error = PendingEnrollmentStoreError::StorageFailure};
    }
    if (size == 0U || size > MaximumProtectedRecordSize) {
        return {.error = PendingEnrollmentStoreError::InvalidRecord};
    }

    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        return {.error = PendingEnrollmentStoreError::StorageFailure};
    }
    std::vector<std::uint8_t> bytes(
        static_cast<std::size_t>(size), 0U);
    stream.read(
        reinterpret_cast<char*>(bytes.data()),
        static_cast<std::streamsize>(bytes.size()));
    if (!stream ||
        stream.gcount() != static_cast<std::streamsize>(bytes.size())) {
        return {.error = PendingEnrollmentStoreError::StorageFailure};
    }
    char extra = '\0';
    if (stream.read(&extra, 1) || !stream.eof()) {
        return {.error = PendingEnrollmentStoreError::StorageFailure};
    }
    return unprotect(bytes);
}

} // namespace

WindowsDpapiPendingEnrollmentStore::
    WindowsDpapiPendingEnrollmentStore(
        std::filesystem::path rootDirectory)
    : rootDirectory_(std::move(rootDirectory))
{
    if (rootDirectory_.empty() || !rootDirectory_.is_absolute()) {
        throw std::invalid_argument(
            "invalid DPAPI pending-enrollment store configuration");
    }
}

PendingEnrollmentStoreError
WindowsDpapiPendingEnrollmentStore::save(
    const PendingEnrollmentCompletion& pending)
{
    try {
        if (!pending_enrollment_record::isValid(pending)) {
            return PendingEnrollmentStoreError::InvalidRecord;
        }
        PendingStoreLock lock(rootDirectory_);
        if (!lock.locked()) {
            return PendingEnrollmentStoreError::StorageFailure;
        }

        auto plaintext = pending_enrollment_record::serialize(pending);
        auto protectedBytes = protect(plaintext);
        if (!protectedBytes) {
            return PendingEnrollmentStoreError::ProtectFailure;
        }
        if (profile::storage::atomicWriteFile(
                pendingPath(), *protectedBytes) !=
            profile::storage::AtomicWriteError::None) {
            return PendingEnrollmentStoreError::StorageFailure;
        }
        return PendingEnrollmentStoreError::None;
    } catch (...) {
        return PendingEnrollmentStoreError::StorageFailure;
    }
}

PendingEnrollmentLoad WindowsDpapiPendingEnrollmentStore::load()
{
    try {
        PendingStoreLock lock(rootDirectory_);
        if (!lock.locked()) {
            return {
                .error = PendingEnrollmentStoreError::StorageFailure,
            };
        }
        return loadFromPath(pendingPath());
    } catch (...) {
        return {
            .error = PendingEnrollmentStoreError::StorageFailure,
        };
    }
}

PendingEnrollmentClearDecision
WindowsDpapiPendingEnrollmentStore::clear()
{
    try {
        PendingStoreLock lock(rootDirectory_);
        if (!lock.locked()) {
            return PendingEnrollmentClearDecision::Failure;
        }
        if (DeleteFileW(pendingPath().c_str())) {
            return PendingEnrollmentClearDecision::Cleared;
        }
        if (GetLastError() == ERROR_FILE_NOT_FOUND) {
            return PendingEnrollmentClearDecision::NotFound;
        }
        return PendingEnrollmentClearDecision::Failure;
    } catch (...) {
        return PendingEnrollmentClearDecision::Failure;
    }
}

PendingEnrollmentResetDecision
WindowsDpapiPendingEnrollmentStore::resetAuthorized(
    const AuthorizedPendingEnrollmentReset& request)
{
    try {
        if (!pending_enrollment_record::isValidResetRequest(request)) {
            return PendingEnrollmentResetDecision::InvalidRequest;
        }
        PendingStoreLock lock(rootDirectory_);
        if (!lock.locked()) {
            return PendingEnrollmentResetDecision::Failure;
        }
        auto loaded = loadFromPath(pendingPath());
        if (!loaded.loaded()) {
            return loaded.error == PendingEnrollmentStoreError::NotFound
                ? PendingEnrollmentResetDecision::NotFound
                : PendingEnrollmentResetDecision::Failure;
        }
        if (loaded.pending->idempotencyKey !=
                request.expectedIdempotencyKey ||
            loaded.pending->challengeId !=
                request.expectedChallengeId) {
            return PendingEnrollmentResetDecision::PendingMismatch;
        }
        if (DeleteFileW(pendingPath().c_str())) {
            return PendingEnrollmentResetDecision::Reset;
        }
        if (GetLastError() == ERROR_FILE_NOT_FOUND) {
            return PendingEnrollmentResetDecision::NotFound;
        }
        return PendingEnrollmentResetDecision::Failure;
    } catch (...) {
        return PendingEnrollmentResetDecision::Failure;
    }
}

std::filesystem::path
WindowsDpapiPendingEnrollmentStore::pendingPath() const
{
    return rootDirectory_ / "pending-enrollment.dpapi";
}

} // namespace devour::client

#endif
