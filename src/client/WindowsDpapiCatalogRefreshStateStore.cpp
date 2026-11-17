#include "client/WindowsDpapiCatalogRefreshStateStore.h"

#ifdef _WIN32

#include "client/CatalogRefreshStateRecordCodec.h"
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
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace devour::client {
namespace {

constexpr std::uintmax_t MaximumProtectedRecordSize = 64U * 1024U;
constexpr std::string_view EntropyPrefix =
    "Devour.CatalogRefreshState.v1:";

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
        : handle_(std::exchange(other.handle_, INVALID_HANDLE_VALUE))
    {
    }
    UniqueHandle& operator=(UniqueHandle&& other) noexcept
    {
        if (this != &other) {
            if (handle_ != INVALID_HANDLE_VALUE) {
                CloseHandle(handle_);
            }
            handle_ =
                std::exchange(other.handle_, INVALID_HANDLE_VALUE);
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

class RefreshStateLock final {
public:
    explicit RefreshStateLock(
        const std::filesystem::path& rootDirectory)
    {
        rootProof_ = devour::agent::holdWindowsCurrentUserStoragePath(rootDirectory);
        if (!rootProof_) {
            return;
        }
        std::error_code directoryError;
        std::filesystem::create_directories(
            rootDirectory, directoryError);
        if (directoryError ||
            !std::filesystem::is_directory(
                rootDirectory, directoryError) ||
            directoryError) {
            return;
        }

        handle_ = UniqueHandle(CreateFileW(
            (rootDirectory / ".catalog-refresh-state.lock").c_str(),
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

    RefreshStateLock(const RefreshStateLock&) = delete;
    RefreshStateLock& operator=(const RefreshStateLock&) = delete;

    ~RefreshStateLock()
    {
        if (locked_) {
            UnlockFileEx(handle_.get(), 0, 1, 0, &overlapped_);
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

std::vector<std::uint8_t> entropy(
    const std::string_view stateId)
{
    std::vector<std::uint8_t> value;
    value.reserve(EntropyPrefix.size() + stateId.size());
    value.insert(
        value.end(), EntropyPrefix.begin(), EntropyPrefix.end());
    value.insert(value.end(), stateId.begin(), stateId.end());
    return value;
}

std::optional<std::vector<std::uint8_t>> protect(
    const std::string_view stateId,
    const CatalogRefreshState& state)
{
    auto plaintext = catalog_refresh_record::serialize(stateId, state);
    auto optionalEntropy = entropy(stateId);
    DATA_BLOB input{
        .cbData = static_cast<DWORD>(plaintext.size()),
        .pbData = plaintext.data(),
    };
    DATA_BLOB entropyBlob{
        .cbData = static_cast<DWORD>(optionalEntropy.size()),
        .pbData = optionalEntropy.data(),
    };
    DATA_BLOB output{};
    const BOOL protectedResult = CryptProtectData(
        &input,
        L"Devour catalog refresh state",
        &entropyBlob,
        nullptr,
        nullptr,
        CRYPTPROTECT_UI_FORBIDDEN,
        &output);
    SecureZeroMemory(plaintext.data(), plaintext.size());
    SecureZeroMemory(
        optionalEntropy.data(), optionalEntropy.size());
    if (!protectedResult || output.pbData == nullptr) {
        if (output.pbData != nullptr) {
            LocalFree(output.pbData);
        }
        return std::nullopt;
    }

    std::vector<std::uint8_t> protectedBytes(
        output.pbData, output.pbData + output.cbData);
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return protectedBytes;
}

CatalogRefreshStateLoad unprotect(
    const std::string_view stateId,
    const std::span<const std::uint8_t> protectedBytes)
{
    if (protectedBytes.empty() ||
        protectedBytes.size() > MaximumProtectedRecordSize ||
        protectedBytes.size() >
            std::numeric_limits<DWORD>::max()) {
        return {
            .error =
                CatalogRefreshStateStoreError::UnprotectFailure,
        };
    }

    auto optionalEntropy = entropy(stateId);
    DATA_BLOB input{
        .cbData = static_cast<DWORD>(protectedBytes.size()),
        .pbData = const_cast<std::uint8_t*>(
            protectedBytes.data()),
    };
    DATA_BLOB entropyBlob{
        .cbData = static_cast<DWORD>(optionalEntropy.size()),
        .pbData = optionalEntropy.data(),
    };
    DATA_BLOB output{};
    LPWSTR description = nullptr;
    const BOOL unprotected = CryptUnprotectData(
        &input,
        &description,
        &entropyBlob,
        nullptr,
        nullptr,
        CRYPTPROTECT_UI_FORBIDDEN,
        &output);
    SecureZeroMemory(
        optionalEntropy.data(), optionalEntropy.size());
    if (description != nullptr) {
        LocalFree(description);
    }
    if (!unprotected || output.pbData == nullptr) {
        if (output.pbData != nullptr) {
            LocalFree(output.pbData);
        }
        return {
            .error =
                CatalogRefreshStateStoreError::UnprotectFailure,
        };
    }

    const auto state = catalog_refresh_record::parse(
        stateId,
        std::span<const std::uint8_t>(
            output.pbData, output.cbData));
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    if (!state.has_value()) {
        return {
            .error =
                CatalogRefreshStateStoreError::UnprotectFailure,
        };
    }
    return {
        .state = *state,
        .error = CatalogRefreshStateStoreError::None,
    };
}

CatalogRefreshStateLoad readProtected(
    const std::filesystem::path& path,
    const std::string_view stateId)
{
    std::error_code existsError;
    if (!std::filesystem::exists(path, existsError)) {
        return {
            .error = existsError
                ? CatalogRefreshStateStoreError::ReadFailure
                : CatalogRefreshStateStoreError::NotFound,
        };
    }
    const auto size = std::filesystem::file_size(path, existsError);
    if (existsError || size == 0U ||
        size > MaximumProtectedRecordSize) {
        return {
            .error = CatalogRefreshStateStoreError::ReadFailure,
        };
    }

    std::ifstream stream(path, std::ios::binary);
    if (!stream) {
        return {
            .error = CatalogRefreshStateStoreError::ReadFailure,
        };
    }
    std::vector<std::uint8_t> bytes(
        static_cast<std::size_t>(size));
    stream.read(
        reinterpret_cast<char*>(bytes.data()),
        static_cast<std::streamsize>(bytes.size()));
    char extra = 0;
    if (stream.gcount() !=
            static_cast<std::streamsize>(bytes.size()) ||
        stream.read(&extra, 1) || !stream.eof()) {
        return {
            .error = CatalogRefreshStateStoreError::ReadFailure,
        };
    }
    return unprotect(stateId, bytes);
}

} // namespace

WindowsDpapiCatalogRefreshStateStore::
    WindowsDpapiCatalogRefreshStateStore(
        std::filesystem::path rootDirectory,
        std::string stateId)
    : rootDirectory_(std::move(rootDirectory))
    , stateId_(std::move(stateId))
{
    if (rootDirectory_.empty() ||
        !catalog_refresh_record::isValidStateId(stateId_)) {
        throw std::invalid_argument(
            "invalid catalog refresh state configuration");
    }
}

CatalogRefreshStateLoad
WindowsDpapiCatalogRefreshStateStore::load()
{
    try {
        RefreshStateLock lock(rootDirectory_);
        if (!lock.locked()) {
            return {
                .error =
                    CatalogRefreshStateStoreError::LockFailure,
            };
        }
        return readProtected(statePath(), stateId_);
    } catch (...) {
        return {
            .error = CatalogRefreshStateStoreError::ReadFailure,
        };
    }
}

CatalogRefreshStateStoreError
WindowsDpapiCatalogRefreshStateStore::save(
    const CatalogRefreshState& state)
{
    if (!isValidCatalogRefreshState(state)) {
        return CatalogRefreshStateStoreError::InvalidState;
    }
    try {
        RefreshStateLock lock(rootDirectory_);
        if (!lock.locked()) {
            return CatalogRefreshStateStoreError::LockFailure;
        }
        auto protectedBytes = protect(stateId_, state);
        if (!protectedBytes.has_value()) {
            return CatalogRefreshStateStoreError::ProtectFailure;
        }
        if (profile::storage::atomicWriteFile(
                statePath(), *protectedBytes) !=
            profile::storage::AtomicWriteError::None) {
            return CatalogRefreshStateStoreError::WriteFailure;
        }
        return CatalogRefreshStateStoreError::None;
    } catch (...) {
        return CatalogRefreshStateStoreError::WriteFailure;
    }
}

std::filesystem::path
WindowsDpapiCatalogRefreshStateStore::statePath() const
{
    return rootDirectory_ / "catalog-refresh-state.dpapi";
}

} // namespace devour::client

#endif
