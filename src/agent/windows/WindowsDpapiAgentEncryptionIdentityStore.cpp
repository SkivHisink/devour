#include "agent/windows/WindowsDpapiAgentEncryptionIdentityStore.h"
#include "agent/windows/WindowsClientUsersPolicy.h"
#include "agent/windows/WindowsProtectionStateFileIo.h"

#ifdef _WIN32

#include "agent/windows/WindowsProcessIdentity.h"
#include "profile/StorageSupport.h"
#include "agent/windows/WindowsPrivateReceipt.h"
#include "agent/windows/WindowsUpdateLaunch.h"

#define NOMINMAX
#include <windows.h>
#include <aclapi.h>
#include <dpapi.h>
#include <sddl.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <system_error>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::array<std::uint8_t, 8> RecordMagic{
    'R', 'B', 'A', 'I', '0', '0', '0', '1',
};
constexpr std::string_view DpapiEntropy =
    "Devour.AgentEncryptionIdentity.v1";
constexpr std::uintmax_t MaximumProtectedRecordBytes =
    64U * 1024U;
constexpr std::size_t MaximumRootPathCharacters = 240U;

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

struct LocalFreeDeleter {
    void operator()(void* value) const noexcept
    {
        if (value != nullptr) {
            LocalFree(value);
        }
    }
};

using LocalPointer =
    std::unique_ptr<void, LocalFreeDeleter>;

[[nodiscard]] std::optional<LocalPointer>
securityDescriptorForCurrentIdentity(const bool directory)
{
    const auto sid = currentProcessUserSid();
    if (!sid.has_value()) {
        return std::nullopt;
    }
    const std::wstring inheritance =
        directory ? L"OICI" : L"";
    const std::wstring sddl =
        L"D:P(A;" + inheritance +
        L";FA;;;BA)(A;" + inheritance +
        L";FA;;;" + *sid + L")";
    PSECURITY_DESCRIPTOR descriptor = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.c_str(),
            SDDL_REVISION_1,
            &descriptor,
            nullptr)) {
        return std::nullopt;
    }
    return LocalPointer(descriptor);
}

[[nodiscard]] bool applyProtectedDacl(
    const std::filesystem::path& path,
    const bool directory)
{
    if (!windowsMachinePrivateStateRequired(path)) {
        UniqueHandle userObject(CreateFileW(path.c_str(),READ_CONTROL|FILE_READ_ATTRIBUTES,
            FILE_SHARE_READ|FILE_SHARE_WRITE|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT|(directory?FILE_FLAG_BACKUP_SEMANTICS:0U),nullptr));
        if(!userObject.valid()||!windowsCurrentUserStateHandleOwned(userObject.get(),directory))return false;

    auto descriptor =
        securityDescriptorForCurrentIdentity(directory);
    if (!descriptor.has_value()) {
        return false;
    }
    BOOL present = FALSE;
    BOOL defaulted = FALSE;
    PACL dacl = nullptr;
    if (!GetSecurityDescriptorDacl(
            descriptor->get(),
            &present,
            &dacl,
            &defaulted) ||
        !present || dacl == nullptr) {
        return false;
    }
    std::wstring mutablePath = path.wstring();
    return SetNamedSecurityInfoW(
               mutablePath.data(),
               SE_FILE_OBJECT,
               DACL_SECURITY_INFORMATION |
                   PROTECTED_DACL_SECURITY_INFORMATION,
               nullptr,
               nullptr,
               dacl,
               nullptr) == ERROR_SUCCESS;

    }

    const auto parent = holdWindowsProtectedPath(path.parent_path(), true);
    if (!parent) return false;
    UniqueHandle held(CreateFileW(path.c_str(), READ_CONTROL | FILE_READ_ATTRIBUTES,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr, OPEN_EXISTING,
        FILE_FLAG_OPEN_REPARSE_POINT | (directory ? FILE_FLAG_BACKUP_SEMANTICS : 0U), nullptr));
    return held.valid() && validWindowsPrivateHandle(held.get(), directory);
}

[[nodiscard]] bool hasSafeAttributes(
    const DWORD attributes,
    const bool directory) noexcept
{
    if (attributes == INVALID_FILE_ATTRIBUTES ||
        (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) {
        return false;
    }
    const bool isDirectory =
        (attributes & FILE_ATTRIBUTE_DIRECTORY) != 0U;
    return isDirectory == directory;
}

[[nodiscard]] bool ensureProtectedDirectory(
    const std::filesystem::path& directory)
{
    if (!windowsMachinePrivateStateRequired(directory)) {

    auto descriptor =
        securityDescriptorForCurrentIdentity(true);
    if (!descriptor.has_value()) {
        return false;
    }
    SECURITY_ATTRIBUTES security{
        .nLength = sizeof(SECURITY_ATTRIBUTES),
        .lpSecurityDescriptor = descriptor->get(),
        .bInheritHandle = FALSE,
    };
    if (!CreateDirectoryW(directory.c_str(), &security) &&
        GetLastError() != ERROR_ALREADY_EXISTS) {
        return false;
    }
    if (!hasSafeAttributes(
            GetFileAttributesW(directory.c_str()), true)) {
        return false;
    }
    return applyProtectedDacl(directory, true);

    }

    return ensureWindowsPrivateStateDirectory(directory);
}

[[nodiscard]] bool handleIsRegularFile(
    const HANDLE handle) noexcept
{
    FILE_ATTRIBUTE_TAG_INFO info{};
    return GetFileInformationByHandleEx(
               handle,
               FileAttributeTagInfo,
               &info,
               sizeof(info)) &&
        hasSafeAttributes(info.FileAttributes, false);
}

class IdentityStoreLock final {
public:
    explicit IdentityStoreLock(
        const std::filesystem::path& rootDirectory)
    {
        if (!windowsMachinePrivateStateRequired(rootDirectory)) {

        const std::filesystem::path path =
            rootDirectory / ".agent-encryption-identity.lock";
        auto userDescriptor=securityDescriptorForCurrentIdentity(false);
        if(!userDescriptor)return;
        SECURITY_ATTRIBUTES userSecurity{sizeof(SECURITY_ATTRIBUTES),userDescriptor->get(),FALSE};
        handle_ = std::make_unique<UniqueHandle>(CreateFileW(
            path.c_str(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            &userSecurity,
            OPEN_ALWAYS,
            FILE_ATTRIBUTE_HIDDEN |
                FILE_FLAG_OPEN_REPARSE_POINT,
            nullptr));
        if (!handle_->valid() ||
            !handleIsRegularFile(handle_->get()) ||
            !applyProtectedDacl(path, false)) {
            return;
        }
        if (LockFileEx(
                handle_->get(),
                LOCKFILE_EXCLUSIVE_LOCK,
                0U,
                1U,
                0U,
                &overlapped_)) {
            locked_ = true;
        }
    
            return;
        }

        const std::filesystem::path path =
            rootDirectory / ".agent-encryption-identity.lock";
        handle_ = std::make_unique<UniqueHandle>(openWindowsPrivateLock(path, parent_));
        if (!handle_->valid() ||
            !validWindowsPrivateHandle(handle_->get(), false)) {
            return;
        }
        if (LockFileEx(
                handle_->get(),
                LOCKFILE_EXCLUSIVE_LOCK,
                0U,
                1U,
                0U,
                &overlapped_)) {
            locked_ = true;
        }
    }

    IdentityStoreLock(const IdentityStoreLock&) = delete;
    IdentityStoreLock& operator=(const IdentityStoreLock&) =
        delete;

    ~IdentityStoreLock()
    {
        if (locked_) {
            UnlockFileEx(
                handle_->get(),
                0U,
                1U,
                0U,
                &overlapped_);
        }
    }

    [[nodiscard]] bool locked() const noexcept
    {
        return locked_;
    }

private:
    std::shared_ptr<void> parent_;
    std::unique_ptr<UniqueHandle> handle_;
    OVERLAPPED overlapped_{};
    bool locked_{false};
};

[[nodiscard]] std::vector<std::uint8_t> serialize(
    const AgentEncryptionIdentityMaterial& material)
{
    std::vector<std::uint8_t> plaintext;
    plaintext.reserve(
        RecordMagic.size() + 1U + material.identity.keyId.size() +
        material.identity.publicKey.size() +
        material.privateKey.size());
    plaintext.insert(
        plaintext.end(),
        RecordMagic.begin(),
        RecordMagic.end());
    plaintext.push_back(
        static_cast<std::uint8_t>(
            material.identity.keyId.size()));
    plaintext.insert(
        plaintext.end(),
        material.identity.keyId.begin(),
        material.identity.keyId.end());
    plaintext.insert(
        plaintext.end(),
        material.identity.publicKey.begin(),
        material.identity.publicKey.end());
    plaintext.insert(
        plaintext.end(),
        material.privateKey.bytes().begin(),
        material.privateKey.bytes().end());
    return plaintext;
}

[[nodiscard]] std::optional<AgentEncryptionIdentityMaterial>
parse(const std::span<const std::uint8_t> plaintext)
{
    if (plaintext.size() <
            RecordMagic.size() + 1U +
                AgentEncryptionKeyBytes * 2U ||
        !std::ranges::equal(
            RecordMagic,
            plaintext.first(RecordMagic.size()))) {
        return std::nullopt;
    }
    std::size_t offset = RecordMagic.size();
    const std::size_t keyIdSize = plaintext[offset++];
    if (keyIdSize == 0U || keyIdSize > 64U ||
        plaintext.size() !=
            RecordMagic.size() + 1U + keyIdSize +
                AgentEncryptionKeyBytes * 2U) {
        return std::nullopt;
    }
    std::string keyId(
        reinterpret_cast<const char*>(
            plaintext.data() + offset),
        keyIdSize);
    offset += keyIdSize;

    AgentEncryptionIdentityMaterial material{
        .identity =
            AgentEncryptionIdentity{
                .keyId = std::move(keyId),
            },
        .privateKey =
            profile::SecretBytes(std::vector<std::uint8_t>(
                plaintext.begin() +
                    static_cast<std::ptrdiff_t>(
                        offset + AgentEncryptionKeyBytes),
                plaintext.end())),
    };
    std::ranges::copy_n(
        plaintext.begin() +
            static_cast<std::ptrdiff_t>(offset),
        AgentEncryptionKeyBytes,
        material.identity.publicKey.begin());
    if (!isValidAgentEncryptionIdentityMaterial(material)) {
        return std::nullopt;
    }
    return material;
}

[[nodiscard]] std::optional<std::vector<std::uint8_t>>
protect(std::vector<std::uint8_t>& plaintext)
{
    if (plaintext.empty() ||
        plaintext.size() >
            static_cast<std::size_t>(
                (std::numeric_limits<DWORD>::max)())) {
        return std::nullopt;
    }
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
        L"Devour privileged-agent X25519 identity",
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
        output.pbData,
        output.pbData + output.cbData);
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return protectedBytes;
}

[[nodiscard]] AgentEncryptionIdentityLoad unprotect(
    const std::span<const std::uint8_t> protectedBytes)
{
    if (protectedBytes.empty() ||
        protectedBytes.size() >
            static_cast<std::size_t>(
                (std::numeric_limits<DWORD>::max)())) {
        return {
            .error =
                AgentEncryptionIdentityError::InvalidRecord,
        };
    }
    DATA_BLOB input{
        .cbData = static_cast<DWORD>(protectedBytes.size()),
        .pbData =
            const_cast<std::uint8_t*>(protectedBytes.data()),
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
            SecureZeroMemory(output.pbData, output.cbData);
            LocalFree(output.pbData);
        }
        return {
            .error =
                AgentEncryptionIdentityError::UnprotectFailure,
        };
    }

    auto material = parse(std::span<const std::uint8_t>(
        output.pbData, output.cbData));
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    if (!material.has_value()) {
        return {
            .error =
                AgentEncryptionIdentityError::InvalidRecord,
        };
    }
    return {
        .material = std::move(material),
        .error = AgentEncryptionIdentityError::None,
    };
}

[[nodiscard]] AgentEncryptionIdentityLoad loadFromPath(
    const std::filesystem::path& path, const bool readOnly = false)
{
    const bool machine=windowsMachinePrivateStateRequired(path);
    const auto parent = machine ? holdWindowsProtectedPath(path.parent_path(), true) : std::shared_ptr<void>{};
    UniqueHandle handle(openWindowsStateFileForRead(path, !readOnly));
    if (!handle.valid()) {
        const DWORD error = GetLastError();
        return {
            .error =
                error == ERROR_FILE_NOT_FOUND ||
                    error == ERROR_PATH_NOT_FOUND
                ? AgentEncryptionIdentityError::NotFound
                : AgentEncryptionIdentityError::StorageFailure,
        };
    }
    if (machine ? (!parent || !validWindowsPrivateHandle(handle.get(), false, true)) : !windowsCurrentUserStateHandleOwned(handle.get(), false))
        return {.error = AgentEncryptionIdentityError::StorageFailure};
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(handle.get(), &size) ||
        size.QuadPart <= 0 ||
        static_cast<std::uint64_t>(size.QuadPart) >
            MaximumProtectedRecordBytes) {
        return {
            .error =
                AgentEncryptionIdentityError::InvalidRecord,
        };
    }
    std::vector<std::uint8_t> protectedBytes(
        static_cast<std::size_t>(size.QuadPart), 0U);
    DWORD read = 0U;
    if (!ReadFile(
            handle.get(),
            protectedBytes.data(),
            static_cast<DWORD>(protectedBytes.size()),
            &read,
            nullptr) ||
        read != protectedBytes.size()) {
        return {
            .error =
                AgentEncryptionIdentityError::StorageFailure,
        };
    }
    auto parsed = unprotect(protectedBytes);
    if (parsed.material.has_value() && !readOnly && (machine ? !recoverWindowsInheritedPrivateHandle(handle.get(), false, true) : !applyProtectedDacl(path,false)))
        return {.error = AgentEncryptionIdentityError::StorageFailure};
    return parsed;
}

[[nodiscard]] AgentEncryptionIdentityError save(
    const std::filesystem::path& path,
    const AgentEncryptionIdentityMaterial& material)
{
    if (!isValidAgentEncryptionIdentityMaterial(material)) {
        return AgentEncryptionIdentityError::InvalidRecord;
    }
    auto plaintext = serialize(material);
    auto protectedBytes = protect(plaintext);
    if (!protectedBytes.has_value()) {
        return AgentEncryptionIdentityError::ProtectFailure;
    }
    if ((windowsMachinePrivateStateRequired(path) ? !writeWindowsSystemPrivateBlobAtomic(path, *protectedBytes) : (profile::storage::atomicWriteFile(path,*protectedBytes)!=profile::storage::AtomicWriteError::None || !applyProtectedDacl(path,false)))) {
        return AgentEncryptionIdentityError::StorageFailure;
    }
    return AgentEncryptionIdentityError::None;
}

} // namespace

WindowsDpapiAgentEncryptionIdentityStore::
    WindowsDpapiAgentEncryptionIdentityStore(
        std::filesystem::path rootDirectory)
    : rootDirectory_(std::move(rootDirectory))
{
    if (rootDirectory_.empty() ||
        !rootDirectory_.is_absolute() ||
        rootDirectory_.filename().empty() ||
        rootDirectory_.wstring().size() >
            MaximumRootPathCharacters) {
        throw std::invalid_argument(
            "invalid agent identity-store configuration");
    }
}

AgentEncryptionIdentityLoad
WindowsDpapiAgentEncryptionIdentityStore::load()
{
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) {
            return {
                .error =
                    AgentEncryptionIdentityError::StorageFailure,
            };
        }
        IdentityStoreLock lock(rootDirectory_);
        if (!lock.locked()) {
            return {
                .error =
                    AgentEncryptionIdentityError::StorageFailure,
            };
        }
        return loadFromPath(identityPath());
    } catch (...) {
        return {
            .error =
                AgentEncryptionIdentityError::StorageFailure,
        };
    }
}

AgentEncryptionIdentityLoad
WindowsDpapiAgentEncryptionIdentityStore::loadOrCreate()
{
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) {
            return {
                .error =
                    AgentEncryptionIdentityError::StorageFailure,
            };
        }
        IdentityStoreLock lock(rootDirectory_);
        if (!lock.locked()) {
            return {
                .error =
                    AgentEncryptionIdentityError::StorageFailure,
            };
        }

        auto existing = loadFromPath(identityPath());
        if (existing.loaded()) {
            return existing;
        }
        if (existing.error !=
            AgentEncryptionIdentityError::NotFound) {
            return existing;
        }

        auto generated = generateAgentEncryptionIdentity();
        if (!generated.loaded()) {
            return generated;
        }
        const auto saved = save(
            identityPath(), *generated.material);
        if (saved != AgentEncryptionIdentityError::None) {
            return {.error = saved};
        }
        return generated;
    } catch (...) {
        return {
            .error =
                AgentEncryptionIdentityError::StorageFailure,
        };
    }
}

AgentEncryptionIdentityLoad WindowsDpapiAgentEncryptionIdentityStore::loadReadOnly()
{
    try { return loadFromPath(identityPath(), true); }
    catch (...) { return {.error = AgentEncryptionIdentityError::StorageFailure}; }
}

AgentEncryptionIdentityError WindowsDpapiAgentEncryptionIdentityStore::importLegacyFrom(
    const std::filesystem::path& originalRoot)
{
    try {
        if (originalRoot == rootDirectory_ || !ensureProtectedDirectory(rootDirectory_))
            return AgentEncryptionIdentityError::StorageFailure;
        IdentityStoreLock lock(rootDirectory_);
        if (!lock.locked()) return AgentEncryptionIdentityError::StorageFailure;
        WindowsDpapiAgentEncryptionIdentityStore original(originalRoot);
        auto source = original.loadReadOnly();
        if (!source.loaded()) return source.error;
        auto current = loadFromPath(identityPath());
        if (current.loaded()) {
            return current.material->identity.keyId == source.material->identity.keyId &&
                current.material->identity.publicKey == source.material->identity.publicKey
                ? AgentEncryptionIdentityError::None : AgentEncryptionIdentityError::InvalidRecord;
        }
        if (current.error != AgentEncryptionIdentityError::NotFound) return current.error;
        const auto saved = save(identityPath(), *source.material);
        if (saved != AgentEncryptionIdentityError::None) return saved;
        const auto checked = loadFromPath(identityPath());
        return checked.loaded() && checked.material->identity.keyId == source.material->identity.keyId &&
            checked.material->identity.publicKey == source.material->identity.publicKey
            ? AgentEncryptionIdentityError::None : AgentEncryptionIdentityError::StorageFailure;
    } catch (...) { return AgentEncryptionIdentityError::StorageFailure; }
}

std::filesystem::path
WindowsDpapiAgentEncryptionIdentityStore::identityPath() const
{
    return rootDirectory_ /
        "agent-encryption-identity.dpapi";
}

} // namespace devour::agent

#endif
