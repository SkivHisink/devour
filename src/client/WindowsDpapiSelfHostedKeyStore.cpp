#include "client/WindowsDpapiSelfHostedKeyStore.h"

#ifdef _WIN32

#include "agent/windows/WindowsPrivateReceipt.h"
#include "client/SelfHostedKeyCatalogCodec.h"
#include "profile/StorageSupport.h"

#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <Windows.h>
#include <dpapi.h>

#include <cstddef>
#include <cstdint>
#include <memory>
#include <span>
#include <stdexcept>
#include <system_error>
#include <utility>
#include <vector>

namespace devour::client {
namespace {

using Error = SelfHostedKeyStoreError;
constexpr std::size_t MaximumProtectedCatalogBytes =
    MaximumSelfHostedCatalogBytes + 64U * 1024U;
constexpr std::string_view EntropyPrefix = "Devour.SelfHostedKeyCatalog.v1:";

class UniqueHandle final {
public:
    explicit UniqueHandle(const HANDLE value = INVALID_HANDLE_VALUE) noexcept
        : value_(value) {}
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    ~UniqueHandle() { if (value_ != INVALID_HANDLE_VALUE) CloseHandle(value_); }
    void reset(const HANDLE value) noexcept
    {
        if (value_ != INVALID_HANDLE_VALUE) CloseHandle(value_);
        value_ = value;
    }
    [[nodiscard]] HANDLE get() const noexcept { return value_; }
    [[nodiscard]] bool valid() const noexcept { return value_ != INVALID_HANDLE_VALUE; }
private:
    HANDLE value_;
};

class LocalBlob final {
public:
    LocalBlob() = default;
    LocalBlob(const LocalBlob&) = delete;
    LocalBlob& operator=(const LocalBlob&) = delete;
    ~LocalBlob()
    {
        if (value.pbData != nullptr) {
            SecureZeroMemory(value.pbData, value.cbData);
            LocalFree(value.pbData);
        }
    }
    DATA_BLOB value{};
};

class CatalogLock final {
public:
    explicit CatalogLock(const std::filesystem::path& root)
    {
        rootProof_ = agent::holdWindowsCurrentUserStoragePath(root);
        if (!rootProof_) { error_ = Error::UnsafePath; return; }
        std::error_code error;
        std::filesystem::create_directories(root, error);
        if (error || !std::filesystem::is_directory(root, error) || error) return;
        // Repeat admission after creation to pin the newly-created directory.
        rootProof_ = agent::holdWindowsCurrentUserStoragePath(root);
        if (!rootProof_) { error_ = Error::UnsafePath; return; }
        const auto path = root / ".self-hosted-keys.lock";
        lockProof_ = agent::holdWindowsCurrentUserStoragePath(path);
        if (!lockProof_) { error_ = Error::UnsafePath; return; }
        handle_.reset(CreateFileW(path.c_str(),
            GENERIC_READ | GENERIC_WRITE | READ_CONTROL,
            FILE_SHARE_READ | FILE_SHARE_WRITE, nullptr, OPEN_ALWAYS,
            FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_OPEN_REPARSE_POINT, nullptr));
        if (!handle_.valid() ||
            !agent::windowsCurrentUserStateHandleOwned(handle_.get(), false)) return;
        if (LockFileEx(handle_.get(), LOCKFILE_EXCLUSIVE_LOCK | (devour::profile::storage::nonblockingStorageLocksRequired() ? LOCKFILE_FAIL_IMMEDIATELY : 0U), 0U, 1U, 0U, &overlapped_)) {
            locked_ = true;
            error_ = Error::None;
        }
    }
    CatalogLock(const CatalogLock&) = delete;
    CatalogLock& operator=(const CatalogLock&) = delete;
    ~CatalogLock()
    {
        if (locked_) UnlockFileEx(handle_.get(), 0U, 1U, 0U, &overlapped_);
    }
    [[nodiscard]] Error error() const noexcept { return error_; }
private:
    UniqueHandle handle_;
    std::shared_ptr<void> rootProof_;
    std::shared_ptr<void> lockProof_;
    OVERLAPPED overlapped_{};
    Error error_{Error::LockFailure};
    bool locked_{false};
};

[[nodiscard]] std::vector<std::uint8_t> entropy(const std::string_view catalogId)
{
    std::vector<std::uint8_t> result;
    result.reserve(EntropyPrefix.size() + catalogId.size());
    result.insert(result.end(), EntropyPrefix.begin(), EntropyPrefix.end());
    result.insert(result.end(), catalogId.begin(), catalogId.end());
    return result;
}

} // namespace

WindowsDpapiSelfHostedKeyStore::WindowsDpapiSelfHostedKeyStore(
    std::filesystem::path rootDirectory, std::string catalogId)
    : rootDirectory_(std::move(rootDirectory)), catalogId_(std::move(catalogId))
{
    if (rootDirectory_.empty() || !rootDirectory_.is_absolute() ||
        !isCanonicalSelfHostedId(catalogId_)) {
        throw std::invalid_argument("invalid self-hosted key store configuration");
    }
}

SelfHostedKeyStoreLoad WindowsDpapiSelfHostedKeyStore::load() noexcept
{
    try {
        CatalogLock lock(rootDirectory_);
        if (lock.error() != Error::None) return {.error = lock.error()};
        return loadLocked();
    } catch (...) {
        return {.error = Error::ReadFailure};
    }
}

SelfHostedKeyStoreLoad WindowsDpapiSelfHostedKeyStore::loadLocked() noexcept
{
    try {
        const auto path = catalogPath();
        const auto proof = agent::holdWindowsCurrentUserStoragePath(path);
        if (!proof) return {.error = Error::UnsafePath};
        auto protectedRecord = profile::storage::readFileBounded(path, MaximumProtectedCatalogBytes);
        if (protectedRecord.error == profile::storage::BoundedReadError::NotFound) {
            return {.error = Error::NotFound};
        }
        if (!protectedRecord.loaded() || protectedRecord.bytes.empty()) return {.error = Error::ReadFailure};
        auto optionalEntropy = entropy(catalogId_);
        DATA_BLOB input{static_cast<DWORD>(protectedRecord.bytes.size()), protectedRecord.bytes.data()};
        DATA_BLOB entropyBlob{static_cast<DWORD>(optionalEntropy.size()), optionalEntropy.data()};
        LocalBlob plaintext;
        if (!CryptUnprotectData(&input, nullptr, &entropyBlob, nullptr, nullptr,
                CRYPTPROTECT_UI_FORBIDDEN, &plaintext.value) ||
            plaintext.value.pbData == nullptr || plaintext.value.cbData == 0U ||
            plaintext.value.cbData > MaximumSelfHostedCatalogBytes) {
            return {.error = Error::UnprotectFailure};
        }
        profile::SecretBytes bytes(std::vector<std::uint8_t>(plaintext.value.pbData,
            plaintext.value.pbData + plaintext.value.cbData));
        auto decoded = SelfHostedKeyCatalogCodec::decode(bytes);
        if (!decoded.decoded()) return {.error = Error::InvalidCatalog};
        return {.catalog = std::move(decoded.catalog)};
    } catch (...) {
        return {.error = Error::ReadFailure};
    }
}

SelfHostedKeyStoreLoad WindowsDpapiSelfHostedKeyStore::mutate(
    const std::function<bool(SelfHostedKeyCatalog&)>& operation) noexcept
{
    try {
        CatalogLock lock(rootDirectory_);
        if (lock.error() != Error::None) return {.error = lock.error()};
        auto loaded = loadLocked();
        if (loaded.error == Error::NotFound) loaded = {.catalog = SelfHostedKeyCatalog{}};
        if (!loaded.loaded()) return loaded;
        const auto revision = loaded.catalog->revision();
        if (!operation || !operation(*loaded.catalog) || loaded.catalog->revision() < revision)
            return {.error = Error::MutationRejected};
        const auto error = saveLocked(*loaded.catalog);
        if (error != Error::None) return {.error = error};
        return loaded;
    } catch (...) {
        return {.error = Error::WriteFailure};
    }
}

SelfHostedKeyStoreError WindowsDpapiSelfHostedKeyStore::saveLocked(
    const SelfHostedKeyCatalog& catalog) noexcept
{
    try {
        auto encoded = SelfHostedKeyCatalogCodec::encode(catalog);
        if (!encoded.encoded()) return Error::InvalidCatalog;
        auto optionalEntropy = entropy(catalogId_);
        DATA_BLOB input{static_cast<DWORD>(encoded.bytes.size()),
            const_cast<std::uint8_t*>(encoded.bytes.bytes().data())};
        DATA_BLOB entropyBlob{static_cast<DWORD>(optionalEntropy.size()), optionalEntropy.data()};
        LocalBlob ciphertext;
        // Omitting CRYPTPROTECT_LOCAL_MACHINE is intentional: only this user.
        if (!CryptProtectData(&input, L"Devour local key catalog", &entropyBlob,
                nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &ciphertext.value) ||
            ciphertext.value.pbData == nullptr || ciphertext.value.cbData == 0U ||
            ciphertext.value.cbData > MaximumProtectedCatalogBytes) return Error::ProtectFailure;
        const auto result = profile::storage::atomicWriteFile(catalogPath(),
            std::span<const std::uint8_t>(ciphertext.value.pbData, ciphertext.value.cbData));
        if (result == profile::storage::AtomicWriteError::UnsafePath) return Error::UnsafePath;
        return result == profile::storage::AtomicWriteError::None ? Error::None : Error::WriteFailure;
    } catch (...) {
        return Error::WriteFailure;
    }
}

std::filesystem::path WindowsDpapiSelfHostedKeyStore::catalogPath() const
{
    return rootDirectory_ / "self-hosted-keys.dpapi";
}

std::string_view selfHostedKeyStoreErrorCode(const SelfHostedKeyStoreError error) noexcept
{
    switch (error) {
    case Error::None: return "none";
    case Error::NotFound: return "not_found";
    case Error::UnsafePath: return "unsafe_path";
    case Error::LockFailure: return "lock_failure";
    case Error::ReadFailure: return "read_failure";
    case Error::InvalidCatalog: return "invalid_catalog";
    case Error::ProtectFailure: return "protect_failure";
    case Error::UnprotectFailure: return "unprotect_failure";
    case Error::WriteFailure: return "write_failure";
    case Error::MutationRejected: return "mutation_rejected";
    }
    return "unknown";
}

} // namespace devour::client

#endif
