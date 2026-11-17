#include "agent/windows/WindowsPrivateReceipt.h"
#include "client/WindowsDpapiClientControlOperationJournal.h"

#ifdef _WIN32

#include "client/ClientControlOperationRecordCodec.h"
#include "profile/SecretBytes.h"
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
    "Devour.ClientControlOperationJournal.v1";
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

class JournalLock final {
public:
    explicit JournalLock(const std::filesystem::path& rootDirectory)
    {
        rootProof_=devour::agent::holdWindowsCurrentUserStoragePath(rootDirectory);
        if(!rootProof_)return;
        std::error_code directoryError;
        std::filesystem::create_directories(
            rootDirectory, directoryError);
        if (directoryError ||
            !std::filesystem::is_directory(
                rootDirectory, directoryError) ||
            directoryError) {
            return;
        }

        handle_ = std::make_unique<UniqueHandle>(CreateFileW(
            (rootDirectory / ".control-operation.lock").c_str(),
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

    JournalLock(const JournalLock&) = delete;
    JournalLock& operator=(const JournalLock&) = delete;

    ~JournalLock()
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

[[nodiscard]] std::optional<std::vector<std::uint8_t>> protect(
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
        L"Devour pending client control operation",
        &entropy,
        nullptr,
        nullptr,
        CRYPTPROTECT_UI_FORBIDDEN,
        output.output());
    profile::secureWipe(plaintext);
    if (!result || output.value().pbData == nullptr) {
        return std::nullopt;
    }
    return std::vector<std::uint8_t>(
        output.value().pbData,
        output.value().pbData + output.value().cbData);
}

[[nodiscard]] ClientControlOperationLoad unprotect(
    const std::span<const std::uint8_t> protectedBytes)
{
    if (protectedBytes.empty() ||
        protectedBytes.size() >
            static_cast<std::size_t>(
                (std::numeric_limits<DWORD>::max)())) {
        return {
            .error = ClientControlOperationJournalError::InvalidRecord,
        };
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
            .error =
                ClientControlOperationJournalError::UnprotectFailure,
        };
    }
    auto record = client_control_record::parse(
        std::span<const std::uint8_t>(
            output.value().pbData, output.value().cbData));
    if (!record) {
        return {
            .error = ClientControlOperationJournalError::InvalidRecord,
        };
    }
    return {
        .record = std::move(record),
        .error = ClientControlOperationJournalError::None,
    };
}

[[nodiscard]] ClientControlOperationLoad loadFromPath(
    const std::filesystem::path& path)
{
    std::error_code sizeError;
    const auto size = std::filesystem::file_size(path, sizeError);
    if (sizeError) {
        std::error_code existsError;
        const bool exists = std::filesystem::exists(path, existsError);
        if (!exists && !existsError) {
            return {
                .error = ClientControlOperationJournalError::NotFound,
            };
        }
        return {
            .error = ClientControlOperationJournalError::StorageFailure,
        };
    }
    if (size == 0U || size > MaximumProtectedRecordSize) {
        return {
            .error = ClientControlOperationJournalError::InvalidRecord,
        };
    }

    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        return {
            .error = ClientControlOperationJournalError::StorageFailure,
        };
    }
    std::vector<std::uint8_t> bytes(
        static_cast<std::size_t>(size), 0U);
    stream.read(
        reinterpret_cast<char*>(bytes.data()),
        static_cast<std::streamsize>(bytes.size()));
    if (!stream ||
        stream.gcount() != static_cast<std::streamsize>(bytes.size())) {
        return {
            .error = ClientControlOperationJournalError::StorageFailure,
        };
    }
    char extra = '\0';
    if (stream.read(&extra, 1) || !stream.eof()) {
        return {
            .error = ClientControlOperationJournalError::StorageFailure,
        };
    }
    return unprotect(bytes);
}

[[nodiscard]] ClientControlOperationJournalError saveToPath(
    const std::filesystem::path& path,
    const ClientControlOperationRecord& record)
{
    auto plaintext = client_control_record::serialize(record);
    auto protectedBytes = protect(plaintext);
    if (!protectedBytes) {
        return ClientControlOperationJournalError::ProtectFailure;
    }
    if (profile::storage::atomicWriteFile(path, *protectedBytes) !=
        profile::storage::AtomicWriteError::None) {
        return ClientControlOperationJournalError::StorageFailure;
    }
    auto readback = loadFromPath(path);
    if (!readback.loaded()) {
        return readback.error;
    }
    return client_control_record::sameRecord(*readback.record, record)
        ? ClientControlOperationJournalError::None
        : ClientControlOperationJournalError::InvalidRecord;
}

} // namespace

WindowsDpapiClientControlOperationJournal::
    WindowsDpapiClientControlOperationJournal(
        std::filesystem::path rootDirectory)
    : rootDirectory_(std::move(rootDirectory))
{
    if (rootDirectory_.empty() || !rootDirectory_.is_absolute()) {
        throw std::invalid_argument(
            "invalid DPAPI control-operation journal configuration");
    }
}

ClientControlOperationJournalError
WindowsDpapiClientControlOperationJournal::replaceForContinuation(
    const ClientControlOperationRecord& expected,
    const ClientControlOperationRecord& replacement)
{
    try {
        if (!client_control_record::isValidContinuationTransition(expected, replacement)) {
            return ClientControlOperationJournalError::InvalidTransition;
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return ClientControlOperationJournalError::StorageFailure;
        }
        auto loaded = loadFromPath(journalPath());
        if (!loaded.loaded()) {
            return loaded.error;
        }
        if (client_control_record::sameRecord(*loaded.record, replacement)) {
            return ClientControlOperationJournalError::None;
        }
        if (!client_control_record::sameRecord(*loaded.record, expected)) {
            return ClientControlOperationJournalError::Conflict;
        }
        return saveToPath(journalPath(), replacement);
    } catch (...) {
        return ClientControlOperationJournalError::StorageFailure;
    }
}

ClientControlOperationJournalError
WindowsDpapiClientControlOperationJournal::prepare(
    const ClientControlOperationRecord& record)
{
    try {
        if (record.phase != ClientControlOperationPhase::Prepared ||
            !isValidClientControlOperationRecord(record)) {
            return ClientControlOperationJournalError::InvalidRecord;
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return ClientControlOperationJournalError::StorageFailure;
        }
        auto existing = loadFromPath(journalPath());
        if (existing.loaded()) {
            return client_control_record::samePreparedRecord(
                       *existing.record, record)
                ? ClientControlOperationJournalError::None
                : ClientControlOperationJournalError::Conflict;
        }
        if (existing.error != ClientControlOperationJournalError::NotFound) {
            return existing.error;
        }
        return saveToPath(journalPath(), record);
    } catch (...) {
        return ClientControlOperationJournalError::StorageFailure;
    }
}

ClientControlOperationJournalError
WindowsDpapiClientControlOperationJournal::markRefreshApplied(
    const std::string_view idempotencyKey,
    const SessionTokens& response)
{
    try {
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return ClientControlOperationJournalError::StorageFailure;
        }
        auto loaded = loadFromPath(journalPath());
        if (!loaded.loaded()) {
            return loaded.error;
        }
        auto& record = *loaded.record;
        const auto transition = client_control_record::applyRefreshOutcome(
            record, idempotencyKey, response);
        if (transition != ClientControlOperationJournalError::None ||
            record.phase != ClientControlOperationPhase::Applied) {
            return transition;
        }
        return saveToPath(journalPath(), record);
    } catch (...) {
        return ClientControlOperationJournalError::StorageFailure;
    }
}

ClientControlOperationJournalError
WindowsDpapiClientControlOperationJournal::markMutationApplied(
    const std::string_view idempotencyKey,
    const std::string_view lifecycleOperationId)
{
    try {
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return ClientControlOperationJournalError::StorageFailure;
        }
        auto loaded = loadFromPath(journalPath());
        if (!loaded.loaded()) {
            return loaded.error;
        }
        auto& record = *loaded.record;
        const auto transition = client_control_record::applyMutationOutcome(
            record, idempotencyKey, lifecycleOperationId);
        if (transition != ClientControlOperationJournalError::None ||
            record.phase != ClientControlOperationPhase::Applied) {
            return transition;
        }
        return saveToPath(journalPath(), record);
    } catch (...) {
        return ClientControlOperationJournalError::StorageFailure;
    }
}

ClientControlOperationLoad
WindowsDpapiClientControlOperationJournal::load()
{
    try {
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return {
                .error = ClientControlOperationJournalError::StorageFailure,
            };
        }
        return loadFromPath(journalPath());
    } catch (...) {
        return {
            .error = ClientControlOperationJournalError::StorageFailure,
        };
    }
}

ClientControlOperationJournalError
WindowsDpapiClientControlOperationJournal::clear(
    const std::string_view idempotencyKey)
{
    try {
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return ClientControlOperationJournalError::StorageFailure;
        }
        auto loaded = loadFromPath(journalPath());
        if (!loaded.loaded()) {
            return loaded.error;
        }
        if (loaded.record->idempotencyKey != idempotencyKey) {
            return ClientControlOperationJournalError::OperationMismatch;
        }
        if (loaded.record->continuation) {
            return ClientControlOperationJournalError::InvalidTransition;
        }
        if (DeleteFileW(journalPath().c_str())) {
            return ClientControlOperationJournalError::None;
        }
        return GetLastError() == ERROR_FILE_NOT_FOUND
            ? ClientControlOperationJournalError::NotFound
            : ClientControlOperationJournalError::StorageFailure;
    } catch (...) {
        return ClientControlOperationJournalError::StorageFailure;
    }
}

ClientControlOperationResetDecision
WindowsDpapiClientControlOperationJournal::resetAuthorized(
    const AuthorizedClientControlOperationReset& request)
{
    try {
        if (!client_control_record::isValidResetRequest(request)) {
            return ClientControlOperationResetDecision::InvalidRequest;
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return ClientControlOperationResetDecision::Failure;
        }
        auto loaded = loadFromPath(journalPath());
        if (!loaded.loaded()) {
            return loaded.error == ClientControlOperationJournalError::NotFound
                ? ClientControlOperationResetDecision::NotFound
                : ClientControlOperationResetDecision::Failure;
        }
        if (loaded.record->idempotencyKey !=
                request.expectedIdempotencyKey ||
            loaded.record->deviceId != request.expectedDeviceId) {
            return ClientControlOperationResetDecision::OperationMismatch;
        }
        if (DeleteFileW(journalPath().c_str())) {
            return ClientControlOperationResetDecision::Reset;
        }
        return GetLastError() == ERROR_FILE_NOT_FOUND
            ? ClientControlOperationResetDecision::NotFound
            : ClientControlOperationResetDecision::Failure;
    } catch (...) {
        return ClientControlOperationResetDecision::Failure;
    }
}

std::filesystem::path
WindowsDpapiClientControlOperationJournal::journalPath() const
{
    return rootDirectory_ / "control-operation.dpapi";
}

} // namespace devour::client

#endif
