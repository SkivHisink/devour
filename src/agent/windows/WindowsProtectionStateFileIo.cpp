#include "agent/windows/WindowsProtectionStateFileIo.h"
#include "diagnostics/DiagnosticSpan.h"

#include "profile/StorageSupport.h"
#include "agent/windows/WindowsPrivateReceipt.h"
#include "agent/windows/WindowsUpdateLaunch.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"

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

constexpr std::size_t MaximumProtectedBlobBytes = 16U * 1024U;
constexpr char ProtectionSubdirectory[] = "protection-v2";
constexpr char RecordFileName[] = "protection-state-v2.dpapi";
constexpr char FloorFileName[] = "protection-floor-v2.dpapi";
constexpr char OwnerStopFileName[] = "protection-owner-stop-v1.dpapi";
constexpr char ReplacementSessionFileName[] = "protection-replacement-session-v1.dpapi";
constexpr char LockFileName[] = ".protection-state-v2.lock";
constexpr char EntropyRecord[] = "Devour.ProtectionState.Record.v2";
constexpr char EntropyFloor[] = "Devour.ProtectionState.Floor.v2";
constexpr char EntropyOwnerStop[] = "Devour.ProtectionState.OwnerStop.v1";
constexpr char EntropyReplacementSession[] = "Devour.ProtectionState.ReplacementSession.v1";

[[nodiscard]] const char* entropyFor(const WindowsProtectionStateFile file) noexcept
{
    if (file == WindowsProtectionStateFile::OwnerStop) return EntropyOwnerStop;
    if (file == WindowsProtectionStateFile::ReplacementSession) return EntropyReplacementSession;
    return file == WindowsProtectionStateFile::Record ? EntropyRecord : EntropyFloor;
}

#ifdef _WIN32

bool protectionIoFailure(const std::uint32_t step, const DWORD status = ERROR_SUCCESS) noexcept
{ return windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(step), status); }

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
    if (!GetFileInformationByHandle(handle, &info)) { const DWORD status=GetLastError(); return protectionIoFailure(5140U,status); }
    return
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
    if (!GetFileInformationByHandle(handle, &info)) { const DWORD status=GetLastError(); return protectionIoFailure(5141U,status); }
    if ((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0U ||
        ((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) != directory) return false;
    PSECURITY_DESCRIPTOR raw = nullptr;
    const DWORD status=GetSecurityInfo(handle, SE_FILE_OBJECT, OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            nullptr, nullptr, nullptr, nullptr, &raw);
    if (status != ERROR_SUCCESS) return protectionIoFailure(5142U,status);
    if (!raw) return false;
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
            return protectionIoFailure(5143U,error);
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
    const WindowsProtectionStateFile file, std::span<const std::uint8_t> plaintext)
{
    if (plaintext.empty() || plaintext.size() > static_cast<std::size_t>((std::numeric_limits<DWORD>::max)())) return std::nullopt;
    const auto* entropyText = entropyFor(file);
    DATA_BLOB input{.cbData = static_cast<DWORD>(plaintext.size()), .pbData = const_cast<BYTE*>(plaintext.data())};
    DATA_BLOB entropy{.cbData = static_cast<DWORD>(std::strlen(entropyText)), .pbData = reinterpret_cast<BYTE*>(const_cast<char*>(entropyText))};
    DATA_BLOB output{};
    const BOOL ok = CryptProtectData(&input, L"Devour protection state v2", &entropy, nullptr, nullptr,
        CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &output);
    const DWORD protectError = ok ? ERROR_SUCCESS : GetLastError();
    if (!ok || output.pbData == nullptr || output.cbData == 0U) {
        (void)protectionIoFailure(5100U, protectError);
        if (output.pbData != nullptr) LocalFree(output.pbData);
        return std::nullopt;
    }
    std::vector<std::uint8_t> protectedBytes(output.pbData, output.pbData + output.cbData);
    LocalFree(output.pbData);
    return protectedBytes;
}

[[nodiscard]] std::optional<std::vector<std::uint8_t>> unprotectBytes(
    const WindowsProtectionStateFile file, std::span<const std::uint8_t> protectedBytes,
    DWORD& nativeError)
{
    if (protectedBytes.empty() || protectedBytes.size() > static_cast<std::size_t>((std::numeric_limits<DWORD>::max)())) return std::nullopt;
    const auto* entropyText = entropyFor(file);
    DATA_BLOB input{.cbData = static_cast<DWORD>(protectedBytes.size()), .pbData = const_cast<BYTE*>(protectedBytes.data())};
    DATA_BLOB entropy{.cbData = static_cast<DWORD>(std::strlen(entropyText)), .pbData = reinterpret_cast<BYTE*>(const_cast<char*>(entropyText))};
    DATA_BLOB output{};
    const BOOL ok = CryptUnprotectData(&input, nullptr, &entropy, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN, &output);
    nativeError=ok?ERROR_SUCCESS:GetLastError();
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
bool validWindowsProtectionStateSecurityDescriptor(const void* descriptor) noexcept
{ return allowedDescriptor(const_cast<void*>(descriptor)); }
#endif

WindowsProtectionStateFileIo::WindowsProtectionStateFileIo(std::filesystem::path identityDirectory)
    : identityDirectory_(std::move(identityDirectory))
{
    if (identityDirectory_.empty() || !identityDirectory_.is_absolute()) {
        throw std::invalid_argument("invalid protection state directory");
    }
}

WindowsProtectionStateFileIo::~WindowsProtectionStateFileIo()
{
#ifdef _WIN32
    if (lockHandle_ != nullptr) CloseHandle(static_cast<HANDLE>(lockHandle_));
#endif
}

const std::filesystem::path& WindowsProtectionStateFileIo::identityDirectory() const noexcept
{
    return identityDirectory_;
}

std::filesystem::path WindowsProtectionStateFileIo::stateDirectory() const
{
    return identityDirectory_ / ProtectionSubdirectory;
}

std::filesystem::path WindowsProtectionStateFileIo::filePath(const WindowsProtectionStateFile file) const
{
    if (file == WindowsProtectionStateFile::OwnerStop) return stateDirectory() / OwnerStopFileName;
    if (file == WindowsProtectionStateFile::ReplacementSession) return stateDirectory() / ReplacementSessionFileName;
    return stateDirectory() / (file == WindowsProtectionStateFile::Record ? RecordFileName : FloorFileName);
}

WindowsProtectionStateFileIoError WindowsProtectionStateFileIo::lock()
{
#ifdef _WIN32
    if (locked_) return WindowsProtectionStateFileIoError::None;
    if (!ancestorsSafe(identityDirectory_) || !protectedDirectory(identityDirectory_) ||
        !ensureProtectedDirectory(stateDirectory())) { (void)protectionIoFailure(5101U); return WindowsProtectionStateFileIoError::ReparseDetected; }
    const auto path = stateDirectory() / LockFileName;
    UniqueHandle handle(openWindowsPrivateLock(path, lockParent_));
    if (!handle.valid()) { (void)protectionIoFailure(5102U); return WindowsProtectionStateFileIoError::LockFailure; }
    if (!regularHandle(handle.get()) || !protectedHandle(handle.get(), false)) return WindowsProtectionStateFileIoError::ReparseDetected;
    OVERLAPPED overlapped{};
    if (!LockFileEx(handle.get(), LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY, 0U, 1U, 0U, &overlapped)) {
        const DWORD status = GetLastError(); (void)protectionIoFailure(5103U, status);
        return WindowsProtectionStateFileIoError::LockFailure;
    }
    // Interrupted private publications are never journal authority. Remove
    // only exact names created by our writer, under this store's writer lock;
    // foreign/reparse/non-private objects remain a precise refusal.
    std::error_code iterationError;
    const auto end = std::filesystem::directory_iterator{};
    for (auto entry = std::filesystem::directory_iterator(stateDirectory(), iterationError);
        !iterationError && entry != end; entry.increment(iterationError)) {
        const auto name = entry->path().filename().native();
        for (const auto& leaf : {std::wstring(L"protection-state-v2.dpapi"), std::wstring(L"protection-floor-v2.dpapi")}) {
            if (isWindowsPrivateWriterTemporary(name, leaf) &&
                !removeWindowsPrivateWriterTemporary(entry->path(), leaf))
                return WindowsProtectionStateFileIoError::ReparseDetected;
        }
    }
    if (iterationError) { (void)protectionIoFailure(5104U, iterationError.category() == std::system_category() ? static_cast<std::uint32_t>(iterationError.value()) : 0U); return WindowsProtectionStateFileIoError::StorageFailure; }
    lockHandle_ = handle.release();
    locked_ = true;
    return WindowsProtectionStateFileIoError::None;
#else
    return WindowsProtectionStateFileIoError::Unavailable;
#endif
}

WindowsProtectionStateFileRead WindowsProtectionStateFileIo::readProtected(
    const WindowsProtectionStateFile file, const std::size_t maximumBytes)
{
    return readProtectedImpl(file,maximumBytes,true);
}
WindowsProtectionStateFileRead WindowsProtectionStateFileIo::readOnlySnapshotProtected(
    const WindowsProtectionStateFile file,const std::size_t maximumBytes)
{
    return readProtectedImpl(file,maximumBytes,false);
}
WindowsProtectionStateFileRead WindowsProtectionStateFileIo::readProtectedImpl(
    const WindowsProtectionStateFile file,const std::size_t maximumBytes,const bool requireLock)
{
#ifdef _WIN32
    const auto failed=[](WindowsProtectionStateFileIoError error,WindowsProtectionStateReadOperation operation,
        DWORD nativeError=ERROR_SUCCESS){return WindowsProtectionStateFileRead{.error=error,.diagnostic={operation,nativeError}};};
    if (requireLock && !locked_) return failed(WindowsProtectionStateFileIoError::LockFailure,WindowsProtectionStateReadOperation::Lock);
    const auto path = filePath(file);
    if (!ancestorsSafe(path)) return failed(WindowsProtectionStateFileIoError::ReparseDetected,WindowsProtectionStateReadOperation::Ancestors);
    const auto parent = holdWindowsProtectedPath(path.parent_path(), true);
    if (!parent) {
        const auto attributes=GetFileAttributesW(path.c_str());const auto error=attributes==INVALID_FILE_ATTRIBUTES?GetLastError():ERROR_SUCCESS;
        if(attributes==INVALID_FILE_ATTRIBUTES && (error==ERROR_FILE_NOT_FOUND || error==ERROR_PATH_NOT_FOUND) && windowsPrivateMissingPathIsSafe(path))
            return {.error = WindowsProtectionStateFileIoError::NotFound};
        return failed(WindowsProtectionStateFileIoError::ReparseDetected,WindowsProtectionStateReadOperation::ParentPath,error);
    }
    // Missing files are fresh only in an already private state directory.
    // General protected-path proof permits read-only third-party ACEs, whereas
    // the runtime lock requires exact private metadata: preflight must too.
    if (!protectedDirectory(identityDirectory_))
        return failed(WindowsProtectionStateFileIoError::ReparseDetected,WindowsProtectionStateReadOperation::IdentityDirectory);
    if (!protectedDirectory(stateDirectory()))
        return failed(WindowsProtectionStateFileIoError::ReparseDetected,WindowsProtectionStateReadOperation::StateDirectory);
    UniqueHandle handle(openWindowsStateFileForRead(path));
    if (!handle.valid()) {
        const DWORD error = GetLastError();
        return failed(error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND
            ? WindowsProtectionStateFileIoError::NotFound : WindowsProtectionStateFileIoError::StorageFailure,
            WindowsProtectionStateReadOperation::Open,error);
    }
    if (!protectedDirectory(identityDirectory_))
        return failed(WindowsProtectionStateFileIoError::ReparseDetected,WindowsProtectionStateReadOperation::IdentityDirectory);
    if (!protectedDirectory(stateDirectory()))
        return failed(WindowsProtectionStateFileIoError::ReparseDetected,WindowsProtectionStateReadOperation::StateDirectory);
    if (!validWindowsPrivateHandle(handle.get(), false, true))
        return failed(WindowsProtectionStateFileIoError::ReparseDetected,WindowsProtectionStateReadOperation::ObjectMetadata);
    LARGE_INTEGER size{};
    const BOOL sizeRead=GetFileSizeEx(handle.get(), &size);const DWORD sizeError=sizeRead?ERROR_SUCCESS:GetLastError();
    if (!sizeRead || size.QuadPart <= 0 ||
        static_cast<std::uint64_t>(size.QuadPart) > MaximumProtectedBlobBytes ||
        static_cast<std::uint64_t>(size.QuadPart) > static_cast<std::uint64_t>((std::numeric_limits<DWORD>::max)())) {
        return failed(WindowsProtectionStateFileIoError::Oversize,WindowsProtectionStateReadOperation::Size,sizeError);
    }
    std::vector<std::uint8_t> protectedBytes(static_cast<std::size_t>(size.QuadPart));
    DWORD read = 0U;
    const BOOL bytesRead=ReadFile(handle.get(), protectedBytes.data(), static_cast<DWORD>(protectedBytes.size()), &read, nullptr);
    const DWORD readError=bytesRead?ERROR_SUCCESS:GetLastError();
    if (!bytesRead || read != protectedBytes.size()) {
        return failed(WindowsProtectionStateFileIoError::StorageFailure,WindowsProtectionStateReadOperation::Read,readError);
    }
    DWORD unprotectError{};const auto plaintext = unprotectBytes(file, protectedBytes,unprotectError);
    SecureZeroMemory(protectedBytes.data(), protectedBytes.size());
    if (!plaintext.has_value() || plaintext->empty()) return failed(WindowsProtectionStateFileIoError::StorageFailure,WindowsProtectionStateReadOperation::Unprotect,unprotectError);
    if (plaintext->size() > maximumBytes) return failed(WindowsProtectionStateFileIoError::Oversize,WindowsProtectionStateReadOperation::PlaintextSize);
    // Reads never seal state/floor leaves. Decryption is not schema authority;
    // consumers validate their own codec. A validated subsequent commit writes
    // a new protected blob atomically. Invalid inherited bytes AND DACL remain.
    return {.bytes = *plaintext, .error = WindowsProtectionStateFileIoError::None};
#else
    (void)file;
    (void)maximumBytes;
    (void)requireLock;
    return {.error = WindowsProtectionStateFileIoError::Unavailable};
#endif
}

WindowsProtectionStateFileIoError WindowsProtectionStateFileIo::writeAtomicProtected(
    const WindowsProtectionStateFile file, const std::span<const std::uint8_t> plaintext)
{
    return writeAtomicProtectedImpl(file, plaintext, true);
}

WindowsProtectionStateFileRead WindowsProtectionStateFileIo::readOwnerStopProtected(const std::size_t maximumBytes)
{
    return readProtectedImpl(WindowsProtectionStateFile::OwnerStop, maximumBytes, false);
}

WindowsProtectionStateFileIoError WindowsProtectionStateFileIo::writeOwnerStopProtected(
    const std::span<const std::uint8_t> plaintext)
{
    return writeAtomicProtectedImpl(WindowsProtectionStateFile::OwnerStop, plaintext, false);
}

WindowsProtectionStateFileRead WindowsProtectionStateFileIo::readReplacementSessionProtected(const std::size_t maximumBytes)
{ return readProtectedImpl(WindowsProtectionStateFile::ReplacementSession, maximumBytes, false); }

WindowsProtectionStateFileIoError WindowsProtectionStateFileIo::writeReplacementSessionProtected(
    const std::span<const std::uint8_t> plaintext)
{ return writeAtomicProtectedImpl(WindowsProtectionStateFile::ReplacementSession, plaintext, false); }

WindowsProtectionStateFileIoError WindowsProtectionStateFileIo::writeAtomicProtectedImpl(
    const WindowsProtectionStateFile file, const std::span<const std::uint8_t> plaintext, const bool requireLock)
{
#ifdef _WIN32
    diagnostics::DiagnosticSpan saveSpan(diagnostics::SpanPhase::ProtectedAtomicSave);
    diagnostics::record(diagnostics::Event::ConnectPhase, {
        {diagnostics::Field::Operation, 781U},
        {diagnostics::Field::WalPhase, static_cast<std::uint64_t>(file)},
        {diagnostics::Field::RequestCorrelation, diagnostics::currentRequestTrace.correlation},
        {diagnostics::Field::RequestCorrelationHigh, diagnostics::currentRequestTrace.correlationHigh},
    });
    if (requireLock && !locked_) { (void)protectionIoFailure(5110U); return WindowsProtectionStateFileIoError::LockFailure; }
    const auto path = filePath(file);
    diagnostics::DiagnosticSpan namespaceSpan(diagnostics::SpanPhase::ProtectedNamespace);
    if (plaintext.empty() || !ancestorsSafe(path) || !protectedDirectory(identityDirectory_) ||
        !ensureProtectedDirectory(stateDirectory())) { (void)protectionIoFailure(5111U); return WindowsProtectionStateFileIoError::ReparseDetected; }
    namespaceSpan.finish();
    diagnostics::DiagnosticSpan sealSpan(diagnostics::SpanPhase::ProtectedSeal);
    const auto protectedBytes = protectBytes(file, plaintext);
    sealSpan.finish();
    if (!protectedBytes.has_value() || protectedBytes->size() > MaximumProtectedBlobBytes) { (void)protectionIoFailure(5112U); return WindowsProtectionStateFileIoError::StorageFailure; }
    const bool written = writeWindowsSystemPrivateBlobAtomic(path, *protectedBytes);
    if (!written) { (void)protectionIoFailure(5113U); return WindowsProtectionStateFileIoError::StorageFailure; }
    diagnostics::DiagnosticSpan readbackSpan(diagnostics::SpanPhase::ProtectedLogicalReadback);
    const auto readback = readProtectedImpl(file, plaintext.size(), requireLock);
    readbackSpan.finish();
    if (!readback.loaded() || readback.bytes.size() != plaintext.size() || !std::equal(readback.bytes.begin(), readback.bytes.end(), plaintext.begin())) {
        (void)protectionIoFailure(5120U + static_cast<std::uint32_t>(readback.diagnostic.operation), readback.diagnostic.win32Error);
        return WindowsProtectionStateFileIoError::StorageFailure;
    }
    return WindowsProtectionStateFileIoError::None;
#else
    (void)file;
    (void)plaintext;
    (void)requireLock;
    return WindowsProtectionStateFileIoError::Unavailable;
#endif
}

} // namespace devour::agent

