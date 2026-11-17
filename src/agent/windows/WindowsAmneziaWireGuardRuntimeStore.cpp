#include "agent/windows/WindowsAmneziaWireGuardRuntime.h"

#ifdef _WIN32

#include "agent/windows/WindowsProcessIdentity.h"
#include "profile/StorageSupport.h"
#include "agent/windows/WindowsPrivateReceipt.h"
#include "agent/windows/WindowsUpdateLaunch.h"
#include "agent/windows/WindowsClientUsersPolicy.h"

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
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::array<std::uint8_t, 8> RecordMagic{
    'R', 'B', 'A', 'W', 'G', 'R', '0', '1',
};
constexpr std::string_view DpapiEntropy =
    "Devour.AmneziaWireGuard.Runtime.v1";
constexpr std::uintmax_t MaximumProtectedRecordBytes =
    128U * 1024U;
constexpr std::size_t MaximumQuickConfigurationBytes =
    64U * 1024U;
constexpr std::size_t MaximumRootPathCharacters = 240U;
constexpr wchar_t RecordFileName[] =
    L"amnezia-wireguard-runtime.dpapi";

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
    void operator()(void* const value) const noexcept
    {
        if (value != nullptr) {
            LocalFree(value);
        }
    }
};

using LocalPointer = std::unique_ptr<void, LocalFreeDeleter>;

[[nodiscard]] std::optional<LocalPointer>
securityDescriptorForCurrentIdentity(const bool directory)
{
    const auto sid = currentProcessUserSid();
    if (!sid.has_value()) {
        return std::nullopt;
    }
    const std::wstring inheritance = directory ? L"OICI" : L"";
    const std::wstring sddl =
        L"D:P(A;" + inheritance +
        L";FA;;;BA)(A;" + inheritance + L";FA;;;" + *sid + L")";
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
    return ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) ==
        directory;
}

[[nodiscard]] bool ensureProtectedDirectory(
    const std::filesystem::path& directory)
{
    if (!windowsMachinePrivateStateRequired(directory)) {

    auto descriptor = securityDescriptorForCurrentIdentity(true);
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
    return hasSafeAttributes(
               GetFileAttributesW(directory.c_str()), true) &&
        applyProtectedDacl(directory, true);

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

[[nodiscard]] std::vector<std::uint8_t> serialize(
    const profile::SecretBytes& quickConfiguration)
{
    const auto quick = quickConfiguration.bytes();
    if (quick.empty() ||
        quick.size() > MaximumQuickConfigurationBytes) {
        return {};
    }
    std::vector<std::uint8_t> plaintext;
    plaintext.reserve(RecordMagic.size() + 4U + quick.size());
    plaintext.insert(
        plaintext.end(), RecordMagic.begin(), RecordMagic.end());
    const auto size = static_cast<std::uint32_t>(quick.size());
    for (const unsigned shift : {24U, 16U, 8U, 0U}) {
        plaintext.push_back(static_cast<std::uint8_t>(size >> shift));
    }
    plaintext.insert(plaintext.end(), quick.begin(), quick.end());
    return plaintext;
}

[[nodiscard]] std::optional<profile::SecretBytes> parse(
    const std::span<const std::uint8_t> plaintext)
{
    if (plaintext.size() < RecordMagic.size() + 5U ||
        !std::ranges::equal(
            RecordMagic, plaintext.first(RecordMagic.size()))) {
        return std::nullopt;
    }
    std::size_t offset = RecordMagic.size();
    std::uint32_t size = 0U;
    for (std::size_t index = 0U; index < 4U; ++index) {
        size = static_cast<std::uint32_t>(
            (size << 8U) | plaintext[offset++]);
    }
    if (size == 0U || size > MaximumQuickConfigurationBytes ||
        plaintext.size() != offset + size) {
        return std::nullopt;
    }
    return profile::SecretBytes(std::vector<std::uint8_t>(
        plaintext.begin() + static_cast<std::ptrdiff_t>(offset),
        plaintext.end()));
}

[[nodiscard]] std::optional<std::vector<std::uint8_t>> protect(
    std::vector<std::uint8_t>& plaintext)
{
    if (plaintext.empty() ||
        plaintext.size() >
            static_cast<std::size_t>(
                (std::numeric_limits<DWORD>::max)())) {
        profile::secureWipe(plaintext);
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
    const BOOL protectedResult = CryptProtectData(
        &input,
        L"Devour AmneziaWireGuard runtime configuration",
        &entropy,
        nullptr,
        nullptr,
        CRYPTPROTECT_UI_FORBIDDEN,
        &output);
    profile::secureWipe(plaintext);
    if (!protectedResult || output.pbData == nullptr) {
        if (output.pbData != nullptr) {
            SecureZeroMemory(output.pbData, output.cbData);
            LocalFree(output.pbData);
        }
        return std::nullopt;
    }
    std::vector<std::uint8_t> result(
        output.pbData, output.pbData + output.cbData);
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return result;
}

[[nodiscard]] WindowsAmneziaWireGuardRuntimeStoreLoad unprotect(
    const std::span<const std::uint8_t> protectedBytes)
{
    if (protectedBytes.empty() ||
        protectedBytes.size() >
            static_cast<std::size_t>(
                (std::numeric_limits<DWORD>::max)())) {
        return {
            .error = WindowsAmneziaWireGuardRuntimeStoreError::InvalidRecord,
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
            .error = WindowsAmneziaWireGuardRuntimeStoreError::UnprotectFailure,
        };
    }
    auto quickConfiguration = parse(std::span<const std::uint8_t>(
        output.pbData, output.cbData));
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    if (!quickConfiguration.has_value()) {
        return {
            .error = WindowsAmneziaWireGuardRuntimeStoreError::InvalidRecord,
        };
    }
    return {
        .quickConfiguration = std::move(quickConfiguration),
    };
}

} // namespace

WindowsDpapiAmneziaWireGuardRuntimeStore::
    WindowsDpapiAmneziaWireGuardRuntimeStore(
        std::filesystem::path rootDirectory)
    : rootDirectory_(std::move(rootDirectory))
{
    if (rootDirectory_.empty() || !rootDirectory_.is_absolute() ||
        rootDirectory_.filename().empty() ||
        rootDirectory_.wstring().size() > MaximumRootPathCharacters) {
        throw std::invalid_argument(
            "invalid AmneziaWireGuard runtime-store configuration");
    }
}

WindowsAmneziaWireGuardRuntimeStoreError
WindowsDpapiAmneziaWireGuardRuntimeStore::save(
    profile::SecretBytes quickConfiguration)
{
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) {
            return WindowsAmneziaWireGuardRuntimeStoreError::StorageFailure;
        }
        auto plaintext = serialize(quickConfiguration);
        if (plaintext.empty()) {
            return WindowsAmneziaWireGuardRuntimeStoreError::InvalidRecord;
        }
        auto protectedBytes = protect(plaintext);
        if (!protectedBytes.has_value()) {
            return WindowsAmneziaWireGuardRuntimeStoreError::ProtectFailure;
        }
        const auto path = recordPath();
        if ((windowsMachinePrivateStateRequired(path) ? !writeWindowsSystemPrivateBlobAtomic(path, *protectedBytes) : (profile::storage::atomicWriteFile(path,*protectedBytes)!=profile::storage::AtomicWriteError::None || !applyProtectedDacl(path,false)))) {
            return WindowsAmneziaWireGuardRuntimeStoreError::StorageFailure;
        }
        return WindowsAmneziaWireGuardRuntimeStoreError::None;
    } catch (...) {
        return WindowsAmneziaWireGuardRuntimeStoreError::StorageFailure;
    }
}

WindowsAmneziaWireGuardRuntimeStoreLoad
WindowsDpapiAmneziaWireGuardRuntimeStore::load()
{
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) {
            return {
                .error =
                    WindowsAmneziaWireGuardRuntimeStoreError::StorageFailure,
            };
        }
        const auto path = recordPath();
        const bool machine=windowsMachinePrivateStateRequired(path);
    const auto parent = machine ? holdWindowsProtectedPath(path.parent_path(), true) : std::shared_ptr<void>{};
    UniqueHandle handle(openWindowsStateFileForRead(path, true));
        if (!handle.valid()) {
            const DWORD error = GetLastError();
            return {
                .error = error == ERROR_FILE_NOT_FOUND ||
                        error == ERROR_PATH_NOT_FOUND
                    ? WindowsAmneziaWireGuardRuntimeStoreError::NotFound
                    : WindowsAmneziaWireGuardRuntimeStoreError::StorageFailure,
            };
        }
        if (machine ? (!parent || !validWindowsPrivateHandle(handle.get(), false, true)) : !windowsCurrentUserStateHandleOwned(handle.get(), false)) {
            return {
                .error =
                    WindowsAmneziaWireGuardRuntimeStoreError::StorageFailure,
            };
        }
        LARGE_INTEGER size{};
        if (!GetFileSizeEx(handle.get(), &size) || size.QuadPart <= 0 ||
            static_cast<std::uint64_t>(size.QuadPart) >
                MaximumProtectedRecordBytes) {
            return {
                .error =
                    WindowsAmneziaWireGuardRuntimeStoreError::InvalidRecord,
            };
        }
        std::vector<std::uint8_t> protectedBytes(
            static_cast<std::size_t>(size.QuadPart));
        DWORD read = 0U;
        if (!ReadFile(handle.get(),
                      protectedBytes.data(),
                      static_cast<DWORD>(protectedBytes.size()),
                      &read,
                      nullptr) ||
            read != protectedBytes.size()) {
            return {
                .error =
                    WindowsAmneziaWireGuardRuntimeStoreError::StorageFailure,
            };
        }
        auto parsed = unprotect(protectedBytes);
    if (parsed.loaded() && (machine ? !recoverWindowsInheritedPrivateHandle(handle.get(), false, true) : !applyProtectedDacl(path,false)))
        return {.error = WindowsAmneziaWireGuardRuntimeStoreError::StorageFailure};
    return parsed;
    } catch (...) {
        return {
            .error = WindowsAmneziaWireGuardRuntimeStoreError::StorageFailure,
        };
    }
}

WindowsAmneziaWireGuardRuntimeStoreError
WindowsDpapiAmneziaWireGuardRuntimeStore::clear() noexcept
{
    if(!windowsMachinePrivateStateRequired(recordPath())) {

    try {
        const auto path = recordPath();
        const DWORD attributes = GetFileAttributesW(path.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            const DWORD error = GetLastError();
            return error == ERROR_FILE_NOT_FOUND ||
                    error == ERROR_PATH_NOT_FOUND
                ? WindowsAmneziaWireGuardRuntimeStoreError::None
                : WindowsAmneziaWireGuardRuntimeStoreError::StorageFailure;
        }
        if (!hasSafeAttributes(attributes, false) ||
            !retryWindowsStateFileOperation([&]() -> std::uint32_t {
                return DeleteFileW(path.c_str()) ? ERROR_SUCCESS : GetLastError();
            })) {
            return WindowsAmneziaWireGuardRuntimeStoreError::StorageFailure;
        }
        return WindowsAmneziaWireGuardRuntimeStoreError::None;
    } catch (...) {
        return WindowsAmneziaWireGuardRuntimeStoreError::StorageFailure;
    }

    }

    try {
        const auto path = recordPath();
        const DWORD attributes = GetFileAttributesW(path.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            const DWORD error = GetLastError();
            return error == ERROR_FILE_NOT_FOUND ||
                    error == ERROR_PATH_NOT_FOUND
                ? WindowsAmneziaWireGuardRuntimeStoreError::None
                : WindowsAmneziaWireGuardRuntimeStoreError::StorageFailure;
        }
        const auto parent=holdWindowsProtectedPath(rootDirectory_,true);
        if(!parent || !windowsSystemPrivatePath(rootDirectory_,true))return WindowsAmneziaWireGuardRuntimeStoreError::StorageFailure;
        HANDLE opened=INVALID_HANDLE_VALUE;
        (void)retryWindowsStateFileOperation([&]() -> std::uint32_t {
            opened=CreateFileW(path.c_str(),DELETE|READ_CONTROL|FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ|FILE_SHARE_DELETE,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr);
            return opened==INVALID_HANDLE_VALUE?GetLastError():ERROR_SUCCESS;
        });
        UniqueHandle file(opened);
        if(!file.valid() || !validWindowsPrivateHandle(file.get(),false))return WindowsAmneziaWireGuardRuntimeStoreError::StorageFailure;
        FILE_DISPOSITION_INFO disposition{TRUE};
        if(!retryWindowsStateFileOperation([&]() -> std::uint32_t {
            return SetFileInformationByHandle(file.get(),FileDispositionInfo,&disposition,sizeof(disposition))?
                ERROR_SUCCESS:GetLastError();
        })) {
            return WindowsAmneziaWireGuardRuntimeStoreError::StorageFailure;
        }
        return WindowsAmneziaWireGuardRuntimeStoreError::None;
    } catch (...) {
        return WindowsAmneziaWireGuardRuntimeStoreError::StorageFailure;
    }
}

std::filesystem::path
WindowsDpapiAmneziaWireGuardRuntimeStore::recordPath() const
{
    return rootDirectory_ / RecordFileName;
}

std::optional<std::string> WindowsDpapiAmneziaWireGuardRuntimeStore::protectedCipherDigest() noexcept
{
    if(!windowsMachinePrivateStateRequired(recordPath())) {

    try {
        const auto attributes = GetFileAttributesW(recordPath().c_str());
        if (!hasSafeAttributes(attributes, false)) return std::nullopt;
        return fileSha256(recordPath());
    } catch (...) { return std::nullopt; }

    }

    try {
        const auto attributes = GetFileAttributesW(recordPath().c_str());
        if (!hasSafeAttributes(attributes, false)) return std::nullopt;
        const auto held=holdWindowsProtectedPath(recordPath(),false);
        if(!held || !windowsSystemPrivateOrInheritedPath(recordPath(),false))return std::nullopt;
        return fileSha256(recordPath());
    } catch (...) { return std::nullopt; }
}
std::optional<bool> WindowsDpapiAmneziaWireGuardRuntimeStore::protectedRecordExists() noexcept
{
    if(!windowsMachinePrivateStateRequired(recordPath())) {

    const auto attributes = GetFileAttributesW(recordPath().c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES) return true;
    const auto error = GetLastError();
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return false;
    return std::nullopt;

    }

    const auto attributes = GetFileAttributesW(recordPath().c_str());
    if (attributes != INVALID_FILE_ATTRIBUTES) return windowsSystemPrivateOrInheritedPath(recordPath(),false) ? std::optional<bool>{true} : std::nullopt;
    const auto error = GetLastError();
    if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return false;
    return std::nullopt;
}

} // namespace devour::agent

#endif
