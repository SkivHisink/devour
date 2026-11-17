#include "agent/windows/WindowsPrivateReceipt.h"
#include "client/WindowsDpapiDeviceCredentialStore.h"

#ifdef _WIN32

#include "client/DeviceCredentialRecordCodec.h"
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
    "Devour.DeviceCredentialStore.v1";
constexpr std::uintmax_t MaximumProtectedRecordSize = 64U * 1024U;

class UniqueHandle final {
public:
    explicit UniqueHandle(const HANDLE handle = INVALID_HANDLE_VALUE) noexcept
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

class CredentialStoreLock final {
public:
    explicit CredentialStoreLock(
        const std::filesystem::path& rootDirectory)
    {
        rootProof_=devour::agent::holdWindowsCurrentUserStoragePath(rootDirectory);
        if(!rootProof_)return;
        std::error_code directoryError;
        std::filesystem::create_directories(rootDirectory, directoryError);
        if (directoryError ||
            !std::filesystem::is_directory(rootDirectory, directoryError) ||
            directoryError) {
            return;
        }

        handle_ = std::make_unique<UniqueHandle>(CreateFileW(
            (rootDirectory / ".device-credentials.lock").c_str(),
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

    CredentialStoreLock(const CredentialStoreLock&) = delete;
    CredentialStoreLock& operator=(const CredentialStoreLock&) = delete;

    ~CredentialStoreLock()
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
    DATA_BLOB output{};
    const BOOL result = CryptProtectData(
        &input,
        L"Devour device identity and refresh credential",
        &entropy,
        nullptr,
        nullptr,
        CRYPTPROTECT_UI_FORBIDDEN,
        &output);
    SecureZeroMemory(plaintext.data(), plaintext.size());
    if (!result || output.pbData == nullptr) {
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

DeviceCredentialLoad unprotect(
    const std::span<const std::uint8_t> protectedBytes)
{
    if (protectedBytes.empty() ||
        protectedBytes.size() >
            static_cast<std::size_t>(
                (std::numeric_limits<DWORD>::max)())) {
        return {.error = DeviceCredentialStoreError::InvalidRecord};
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
    DATA_BLOB output{};
    if (!CryptUnprotectData(
            &input,
            nullptr,
            &entropy,
            nullptr,
            nullptr,
            CRYPTPROTECT_UI_FORBIDDEN,
            &output) ||
        output.pbData == nullptr) {
        if (output.pbData != nullptr) {
            LocalFree(output.pbData);
        }
        return {.error = DeviceCredentialStoreError::UnprotectFailure};
    }

    auto credentials = credential_record::parse(
        std::span<const std::uint8_t>(output.pbData, output.cbData));
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    if (!credentials) {
        return {.error = DeviceCredentialStoreError::InvalidRecord};
    }
    return {
        .credentials = std::move(credentials),
        .error = DeviceCredentialStoreError::None,
    };
}

DeviceCredentialLoad loadFromPath(
    const std::filesystem::path& path)
{
    std::error_code sizeError;
    const auto size = std::filesystem::file_size(path, sizeError);
    if (sizeError) {
        std::error_code existsError;
        const bool exists = std::filesystem::exists(path, existsError);
        if (!exists && !existsError) {
            return {.error = DeviceCredentialStoreError::NotFound};
        }
        return {.error = DeviceCredentialStoreError::StorageFailure};
    }
    if (size == 0U || size > MaximumProtectedRecordSize) {
        return {.error = DeviceCredentialStoreError::InvalidRecord};
    }
    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        return {.error = DeviceCredentialStoreError::StorageFailure};
    }
    std::vector<std::uint8_t> bytes(
        static_cast<std::size_t>(size), 0U);
    stream.read(
        reinterpret_cast<char*>(bytes.data()),
        static_cast<std::streamsize>(bytes.size()));
    if (!stream ||
        stream.gcount() != static_cast<std::streamsize>(bytes.size())) {
        return {.error = DeviceCredentialStoreError::StorageFailure};
    }
    char extra = '\0';
    if (stream.read(&extra, 1) || !stream.eof()) {
        return {.error = DeviceCredentialStoreError::StorageFailure};
    }
    auto result = unprotect(bytes);
    SecureZeroMemory(bytes.data(), bytes.size());
    return result;
}

} // namespace

WindowsDpapiDeviceCredentialStore::
    WindowsDpapiDeviceCredentialStore(
        std::filesystem::path rootDirectory)
    : rootDirectory_(std::move(rootDirectory))
{
    if (rootDirectory_.empty() || !rootDirectory_.is_absolute()) {
        throw std::invalid_argument(
            "invalid DPAPI credential-store configuration");
    }
}

DeviceCredentialStoreError
WindowsDpapiDeviceCredentialStore::save(
    const EnrolledDeviceCredentials& credentials)
{
    try {
        if (!credential_record::isValid(credentials)) {
            return DeviceCredentialStoreError::InvalidRecord;
        }
        CredentialStoreLock lock(rootDirectory_);
        if (!lock.locked()) {
            return DeviceCredentialStoreError::StorageFailure;
        }

        auto plaintext = credential_record::serialize(credentials);
        auto protectedBytes = protect(plaintext);
        if (!protectedBytes) {
            return DeviceCredentialStoreError::ProtectFailure;
        }
        if (profile::storage::atomicWriteFile(
                credentialPath(), *protectedBytes) !=
            profile::storage::AtomicWriteError::None) {
            return DeviceCredentialStoreError::StorageFailure;
        }
        return DeviceCredentialStoreError::None;
    } catch (...) {
        return DeviceCredentialStoreError::StorageFailure;
    }
}

DeviceCredentialLoad WindowsDpapiDeviceCredentialStore::load()
{
    try {
        CredentialStoreLock lock(rootDirectory_);
        if (!lock.locked()) {
            return {.error = DeviceCredentialStoreError::StorageFailure};
        }
        return loadFromPath(credentialPath());
    } catch (...) {
        return {.error = DeviceCredentialStoreError::StorageFailure};
    }
}

DeviceCredentialClearDecision
WindowsDpapiDeviceCredentialStore::clearAuthorized(
    const AuthorizedDeviceCredentialClear& request)
{
    try {
        if (!profile::storage::isCanonicalUuid(
                request.expectedDeviceId) ||
            !credential_record::isValidLifecycleOperationId(
                request.lifecycleOperationId)) {
            return DeviceCredentialClearDecision::InvalidRequest;
        }
        CredentialStoreLock lock(rootDirectory_);
        if (!lock.locked()) {
            return DeviceCredentialClearDecision::Failure;
        }

        auto loaded = loadFromPath(credentialPath());
        if (loaded.error == DeviceCredentialStoreError::NotFound) {
            return DeviceCredentialClearDecision::NotFound;
        }
        if (!loaded.loaded()) {
            return DeviceCredentialClearDecision::Failure;
        }
        if (loaded.credentials->deviceId != request.expectedDeviceId) {
            return DeviceCredentialClearDecision::DeviceMismatch;
        }

        if (DeleteFileW(credentialPath().c_str())) {
            return DeviceCredentialClearDecision::Cleared;
        }
        if (GetLastError() == ERROR_FILE_NOT_FOUND) {
            return DeviceCredentialClearDecision::NotFound;
        }
        return DeviceCredentialClearDecision::Failure;
    } catch (...) {
        return DeviceCredentialClearDecision::Failure;
    }
}

std::filesystem::path
WindowsDpapiDeviceCredentialStore::credentialPath() const
{
    return rootDirectory_ / "device-credentials.dpapi";
}

} // namespace devour::client

#endif
