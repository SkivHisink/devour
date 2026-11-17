#include "agent/windows/WindowsUpdateAuthorizationFileIo.h"

#include "profile/StorageSupport.h"
#include "agent/windows/WindowsPrivateReceipt.h"
#include "agent/windows/WindowsUpdateLaunch.h"

#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <limits>
#include <optional>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <aclapi.h>
#include <dpapi.h>
#include <sddl.h>
#endif

namespace devour::agent {
namespace {

constexpr std::size_t MaximumProtectedBlobBytes = 128U * 1024U;
constexpr char UpdateSubdirectory[] = "update-authorization-v1";
constexpr char RecordFileName[] = "update-operation-v1.dpapi";
constexpr char FloorFileName[] = "update-floor-v1.dpapi";
constexpr char LockFileName[] = ".update-authorization-v1.lock";
constexpr char EntropyRecord[] = "Devour.UpdateAuthorization.Record.v1";
constexpr char EntropyFloor[] = "Devour.UpdateAuthorization.Floor.v1";

[[nodiscard]] const char* entropyFor(const WindowsUpdateAuthorizationFile file) noexcept
{
    if (file == WindowsUpdateAuthorizationFile::InstallHistory) return "Devour.UpdateAuthorization.InstallHistory.v1";
    return file == WindowsUpdateAuthorizationFile::Record ? EntropyRecord : EntropyFloor;
}

#ifdef _WIN32

class LocalMemory final {
public:
    explicit LocalMemory(void* value = nullptr) noexcept : value_(value) {}
    LocalMemory(const LocalMemory&) = delete;
    LocalMemory& operator=(const LocalMemory&) = delete;
    LocalMemory(LocalMemory&& other) noexcept : value_(std::exchange(other.value_, nullptr)) {}
    LocalMemory& operator=(LocalMemory&& other) noexcept
    {
        if (this != &other) reset(std::exchange(other.value_, nullptr));
        return *this;
    }
    ~LocalMemory() { reset(); }
    [[nodiscard]] void* get() const noexcept { return value_; }
    void reset(void* value = nullptr) noexcept
    {
        if (value_ != nullptr) LocalFree(value_);
        value_ = value;
    }
private:
    void* value_{nullptr};
};

class UniqueHandle final {
public:
    explicit UniqueHandle(HANDLE handle = INVALID_HANDLE_VALUE) noexcept : handle_(handle) {}
    UniqueHandle(const UniqueHandle&) = delete;
    UniqueHandle& operator=(const UniqueHandle&) = delete;
    UniqueHandle(UniqueHandle&& other) noexcept : handle_(std::exchange(other.handle_, INVALID_HANDLE_VALUE)) {}
    UniqueHandle& operator=(UniqueHandle&& other) noexcept
    {
        if (this != &other) reset(std::exchange(other.handle_, INVALID_HANDLE_VALUE));
        return *this;
    }
    ~UniqueHandle() { reset(); }
    [[nodiscard]] HANDLE get() const noexcept { return handle_; }
    [[nodiscard]] bool valid() const noexcept { return handle_ != INVALID_HANDLE_VALUE && handle_ != nullptr; }
    [[nodiscard]] HANDLE release() noexcept { return std::exchange(handle_, INVALID_HANDLE_VALUE); }
    void reset(HANDLE handle = INVALID_HANDLE_VALUE) noexcept
    {
        if (valid()) CloseHandle(handle_);
        handle_ = handle;
    }
private:
    HANDLE handle_{INVALID_HANDLE_VALUE};
};

[[nodiscard]] bool regularHandle(const HANDLE handle) noexcept
{
    BY_HANDLE_FILE_INFORMATION info{};
    return GetFileInformationByHandle(handle, &info) &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) == 0U &&
        (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) == 0U;
}

[[nodiscard]] bool allowedDescriptor(PSECURITY_DESCRIPTOR raw) noexcept
{
    if (!raw || !IsValidSecurityDescriptor(raw)) return false;
    PSID owner = nullptr; PACL dacl = nullptr;
    BOOL ownerDefaulted{}, present{}, defaulted{};
    if (!GetSecurityDescriptorOwner(raw, &owner, &ownerDefaulted) ||
        !GetSecurityDescriptorDacl(raw, &present, &dacl, &defaulted) || !present) return false;
    SECURITY_DESCRIPTOR_CONTROL control{}; DWORD revision{};
    if (!owner || !IsValidSid(owner) || !dacl || !IsValidAcl(dacl) ||
        !GetSecurityDescriptorControl(raw, &control, &revision) || (control & SE_DACL_PROTECTED) == 0U ||
        (!IsWellKnownSid(owner, WinLocalSystemSid) && !IsWellKnownSid(owner, WinBuiltinAdministratorsSid))) return false;
    bool system = false, administrators = false;
    for (DWORD index = 0; index < dacl->AceCount; ++index) {
        void* rawAce = nullptr;
        if (!GetAce(dacl, index, &rawAce) || !rawAce) return false;
        const auto* header = static_cast<const ACE_HEADER*>(rawAce);
        if (header->AceType != ACCESS_ALLOWED_ACE_TYPE || header->AceSize < sizeof(ACCESS_ALLOWED_ACE) ||
            (header->AceFlags & INHERIT_ONLY_ACE) != 0U) return false;
        const auto* ace = static_cast<const ACCESS_ALLOWED_ACE*>(rawAce);
        const auto sid = const_cast<DWORD*>(&ace->SidStart);
        if (!IsValidSid(sid) || GetLengthSid(sid) > header->AceSize - offsetof(ACCESS_ALLOWED_ACE, SidStart) ||
            ace->Mask != FILE_ALL_ACCESS) return false;
        if (IsWellKnownSid(sid, WinLocalSystemSid)) system = true;
        else if (IsWellKnownSid(sid, WinBuiltinAdministratorsSid)) administrators = true;
        else return false;
    }
    return system && administrators;
}

// Validate the descriptor of the opened object before accepting plaintext.
[[nodiscard]] bool protectedHandle(const HANDLE handle, const bool directory) noexcept
{
    BY_HANDLE_FILE_INFORMATION info{};
    if (!GetFileInformationByHandle(handle, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U ||
        ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) != directory) return false;
    PSECURITY_DESCRIPTOR raw = nullptr;
    if (GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            nullptr, nullptr, nullptr, nullptr, &raw) != ERROR_SUCCESS || !raw) return false;
    LocalMemory descriptor(raw);
    return allowedDescriptor(raw);
}

[[nodiscard]] bool protectedDirectory(const std::filesystem::path& directory)
{
    return windowsSystemPrivateOrInheritedPath(directory, true);
}

[[nodiscard]] bool safeExistingPath(const std::filesystem::path& path, const bool directory) noexcept
{
    const DWORD attributes = GetFileAttributesW(path.c_str());
    if (attributes == INVALID_FILE_ATTRIBUTES || (attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U) return false;
    return ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) == directory;
}

[[nodiscard]] bool ancestorsSafe(const std::filesystem::path& path)
{
    auto current = path.root_path();
    for (const auto& part : path.relative_path()) {
        current /= part;
        if (current == path) break;
        const DWORD attributes = GetFileAttributesW(current.c_str());
        if (attributes == INVALID_FILE_ATTRIBUTES) {
            const DWORD error = GetLastError();
            if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) break;
            return false;
        }
        if ((attributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U || (attributes & FILE_ATTRIBUTE_DIRECTORY) == 0U) return false;
    }
    return true;
}

[[nodiscard]] bool ensureProtectedDirectory(const std::filesystem::path& directory)
{
    return ensureWindowsPrivateStateDirectory(directory);
}

[[nodiscard]] std::optional<std::vector<std::uint8_t>> protectBytes(
    const WindowsUpdateAuthorizationFile file, std::span<const std::uint8_t> plaintext)
{
    if (plaintext.empty() || plaintext.size() > static_cast<std::size_t>((std::numeric_limits<DWORD>::max)())) return std::nullopt;
    const auto* entropyText = entropyFor(file);
    DATA_BLOB input{.cbData = static_cast<DWORD>(plaintext.size()), .pbData = const_cast<BYTE*>(plaintext.data())};
    DATA_BLOB entropy{.cbData = static_cast<DWORD>(std::strlen(entropyText)), .pbData = reinterpret_cast<BYTE*>(const_cast<char*>(entropyText))};
    DATA_BLOB output{};
    const BOOL ok = CryptProtectData(&input, L"Devour protection state v2", &entropy, nullptr, nullptr,
        CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &output);
    if (!ok || output.pbData == nullptr || output.cbData == 0U) {
        if (output.pbData != nullptr) LocalFree(output.pbData);
        return std::nullopt;
    }
    std::vector<std::uint8_t> protectedBytes(output.pbData, output.pbData + output.cbData);
    LocalFree(output.pbData);
    return protectedBytes;
}

[[nodiscard]] std::optional<std::vector<std::uint8_t>> unprotectBytes(
    const WindowsUpdateAuthorizationFile file, std::span<const std::uint8_t> protectedBytes)
{
    if (protectedBytes.empty() || protectedBytes.size() > static_cast<std::size_t>((std::numeric_limits<DWORD>::max)())) return std::nullopt;
    const auto* entropyText = entropyFor(file);
    DATA_BLOB input{.cbData = static_cast<DWORD>(protectedBytes.size()), .pbData = const_cast<BYTE*>(protectedBytes.data())};
    DATA_BLOB entropy{.cbData = static_cast<DWORD>(std::strlen(entropyText)), .pbData = reinterpret_cast<BYTE*>(const_cast<char*>(entropyText))};
    DATA_BLOB output{};
    const BOOL ok = CryptUnprotectData(&input, nullptr, &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output);
    if (!ok || output.pbData == nullptr) {
        if (output.pbData != nullptr) LocalFree(output.pbData);
        return std::nullopt;
    }
    std::vector<std::uint8_t> plaintext(output.pbData, output.pbData + output.cbData);
    SecureZeroMemory(output.pbData, output.cbData);
    LocalFree(output.pbData);
    return plaintext;
}

#endif

} // namespace

#ifdef _WIN32
bool validWindowsUpdateAuthorizationSecurityDescriptor(const void* descriptor) noexcept
{ return allowedDescriptor(const_cast<void*>(descriptor)); }
#endif

WindowsUpdateAuthorizationFileIo::WindowsUpdateAuthorizationFileIo(std::filesystem::path identityDirectory)
    : identityDirectory_(std::move(identityDirectory))
{
    if (identityDirectory_.empty() || !identityDirectory_.is_absolute()) {
        throw std::invalid_argument("invalid protection state directory");
    }
}

WindowsUpdateAuthorizationFileIo::~WindowsUpdateAuthorizationFileIo()
{
    unlock();
}
void WindowsUpdateAuthorizationFileIo::unlock() noexcept
{
#ifdef _WIN32
    if (lockHandle_ != nullptr) {
        OVERLAPPED overlapped{};
        UnlockFileEx(static_cast<HANDLE>(lockHandle_), 0, 1, 0, &overlapped);
        CloseHandle(static_cast<HANDLE>(lockHandle_));
    }
#endif
    lockHandle_=nullptr;locked_=false;
}

const std::filesystem::path& WindowsUpdateAuthorizationFileIo::identityDirectory() const noexcept
{
    return identityDirectory_;
}

std::filesystem::path WindowsUpdateAuthorizationFileIo::stateDirectory() const
{
    return identityDirectory_ / UpdateSubdirectory;
}

std::filesystem::path WindowsUpdateAuthorizationFileIo::filePath(const WindowsUpdateAuthorizationFile file) const
{
    if (file == WindowsUpdateAuthorizationFile::InstallHistory) return stateDirectory() / L"update-install-history-v1.dpapi";
    return stateDirectory() / (file == WindowsUpdateAuthorizationFile::Record ? RecordFileName : FloorFileName);
}

WindowsUpdateAuthorizationFileIoError WindowsUpdateAuthorizationFileIo::lock()
{
#ifdef _WIN32
    if (locked_) return WindowsUpdateAuthorizationFileIoError::None;
    if (!ancestorsSafe(identityDirectory_) || !protectedDirectory(identityDirectory_) ||
        !ensureProtectedDirectory(stateDirectory())) return WindowsUpdateAuthorizationFileIoError::ReparseDetected;
    const auto path = stateDirectory() / LockFileName;
    UniqueHandle handle(openWindowsPrivateLock(path, lockParent_));
    if (!handle.valid()) return WindowsUpdateAuthorizationFileIoError::LockFailure;
    if (!regularHandle(handle.get()) || !protectedHandle(handle.get(), false)) return WindowsUpdateAuthorizationFileIoError::ReparseDetected;
    OVERLAPPED overlapped{};
    if (!LockFileEx(handle.get(), LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0U, 1U, 0U, &overlapped))
        return WindowsUpdateAuthorizationFileIoError::LockFailure;
    lockHandle_ = handle.release();
    locked_ = true;
    return WindowsUpdateAuthorizationFileIoError::None;
#else
    return WindowsUpdateAuthorizationFileIoError::Unavailable;
#endif
}

WindowsUpdateAuthorizationFileRead WindowsUpdateAuthorizationFileIo::readProtected(
    const WindowsUpdateAuthorizationFile file, const std::size_t maximumBytes)
{ return readProtectedImpl(file,maximumBytes,false); }
WindowsUpdateAuthorizationFileRead WindowsUpdateAuthorizationFileIo::readOnlySnapshotProtected(
    const WindowsUpdateAuthorizationFile file,const std::size_t maximumBytes)
{ return readProtectedImpl(file,maximumBytes,true); }
WindowsUpdateAuthorizationFileRead WindowsUpdateAuthorizationFileIo::readProtectedImpl(
    const WindowsUpdateAuthorizationFile file,const std::size_t maximumBytes,const bool snapshot)
{
#ifdef _WIN32
    if (!locked_ && !snapshot) return {.error = WindowsUpdateAuthorizationFileIoError::LockFailure};
    const auto path = filePath(file);
    if (!ancestorsSafe(path)) return {.error = WindowsUpdateAuthorizationFileIoError::ReparseDetected};
    const auto parent = holdWindowsProtectedPath(path.parent_path(), true);
    if (!parent) {
        const auto attributes=GetFileAttributesW(path.c_str());const auto error=GetLastError();
        if(attributes==INVALID_FILE_ATTRIBUTES && (error==ERROR_FILE_NOT_FOUND || error==ERROR_PATH_NOT_FOUND) && windowsPrivateMissingPathIsSafe(path))
            return {.error = WindowsUpdateAuthorizationFileIoError::NotFound};
        return {.error = WindowsUpdateAuthorizationFileIoError::ReparseDetected};
    }
    if (!protectedDirectory(identityDirectory_) || !protectedDirectory(stateDirectory()))
        return {.error = WindowsUpdateAuthorizationFileIoError::ReparseDetected};
    UniqueHandle handle(CreateFileW(path.c_str(), GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
        FILE_ATTRIBUTE_NORMAL | FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!handle.valid()) {
        const DWORD error = GetLastError();
        return {.error = error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND
            ? WindowsUpdateAuthorizationFileIoError::NotFound : WindowsUpdateAuthorizationFileIoError::StorageFailure};
    }
    if (!protectedDirectory(identityDirectory_) || !protectedDirectory(stateDirectory()) ||
        !validWindowsPrivateHandle(handle.get(), false, true)) return {.error = WindowsUpdateAuthorizationFileIoError::ReparseDetected};
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(handle.get(), &size) || size.QuadPart <= 0 ||
        static_cast<std::uint64_t>(size.QuadPart) > MaximumProtectedBlobBytes ||
        static_cast<std::uint64_t>(size.QuadPart) > static_cast<std::uint64_t>((std::numeric_limits<DWORD>::max)())) {
        return {.error = WindowsUpdateAuthorizationFileIoError::Oversize};
    }
    std::vector<std::uint8_t> protectedBytes(static_cast<std::size_t>(size.QuadPart));
    DWORD read = 0U;
    if (!ReadFile(handle.get(), protectedBytes.data(), static_cast<DWORD>(protectedBytes.size()), &read, nullptr) || read != protectedBytes.size()) {
        return {.error = WindowsUpdateAuthorizationFileIoError::StorageFailure};
    }
    const auto plaintext = unprotectBytes(file, protectedBytes);
    SecureZeroMemory(protectedBytes.data(), protectedBytes.size());
    if (!plaintext.has_value() || plaintext->empty()) return {.error = WindowsUpdateAuthorizationFileIoError::StorageFailure};
    if (plaintext->size() > maximumBytes) return {.error = WindowsUpdateAuthorizationFileIoError::Oversize};
    // No read-time leaf seal: DPAPI success cannot validate record/floor/history
    // or the binding/reattach consumer schema. Only a validated write publishes
    // a new protected blob; inherited ciphertext/DACL stay unchanged on refusal.
    return {.bytes = *plaintext, .error = WindowsUpdateAuthorizationFileIoError::None};
#else
    (void)file;
    (void)maximumBytes;
    return {.error = WindowsUpdateAuthorizationFileIoError::Unavailable};
#endif
}

WindowsUpdateAuthorizationFileIoError WindowsUpdateAuthorizationFileIo::writeAtomicProtected(
    const WindowsUpdateAuthorizationFile file, const std::span<const std::uint8_t> plaintext)
{
#ifdef _WIN32
    if (!locked_) return WindowsUpdateAuthorizationFileIoError::LockFailure;
    const auto path = filePath(file);
    if (plaintext.empty() || !ancestorsSafe(path) || !ensureProtectedDirectory(stateDirectory())) return WindowsUpdateAuthorizationFileIoError::ReparseDetected;
    const auto protectedBytes = protectBytes(file, plaintext);
    if (!protectedBytes.has_value() || protectedBytes->size() > MaximumProtectedBlobBytes) return WindowsUpdateAuthorizationFileIoError::StorageFailure;
    const bool written = writeWindowsSystemPrivateBlobAtomic(path, *protectedBytes);
    if (!written) return WindowsUpdateAuthorizationFileIoError::StorageFailure;
    const auto readback = readProtected(file, plaintext.size());
    if (!readback.loaded() || readback.bytes.size() != plaintext.size() || !std::equal(readback.bytes.begin(), readback.bytes.end(), plaintext.begin())) {
        return WindowsUpdateAuthorizationFileIoError::StorageFailure;
    }
    return WindowsUpdateAuthorizationFileIoError::None;
#else
    (void)file;
    (void)plaintext;
    return WindowsUpdateAuthorizationFileIoError::Unavailable;
#endif
}

} // namespace devour::agent

