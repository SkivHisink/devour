#include "agent/windows/WindowsWireGuardSessionJournal.h"

#ifdef _WIN32

#include "agent/windows/WindowsProcessIdentity.h"
#include "profile/OpenSslCrypto.h"
#include "profile/StorageSupport.h"
#include "agent/windows/WindowsPrivateReceipt.h"
#include "agent/windows/WindowsUpdateLaunch.h"

#define NOMINMAX
#include <windows.h>
#include <aclapi.h>
#include <sddl.h>

#include <openssl/crypto.h>

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <limits>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::array<std::uint8_t, 8> RecordMagic{
    'R', 'B', 'S', 'S', '0', '0', '0', '1',
};
constexpr std::size_t MaximumRootPathCharacters = 240U;
constexpr std::uintmax_t MaximumJournalBytes = 4096U;
constexpr std::size_t ChecksumBytes = 32U;
constexpr std::size_t MaximumIdempotencyKeyBytes = 80U;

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
    return ((attributes & FILE_ATTRIBUTE_DIRECTORY) != 0U) ==
        directory;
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

class JournalLock final {
public:
    explicit JournalLock(
        const std::filesystem::path& rootDirectory)
    {
        if (!windowsMachinePrivateStateRequired(rootDirectory)) {

        const auto path =
            rootDirectory /
            ".wireguard-session-journal.lock";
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

        const auto path =
            rootDirectory /
            ".wireguard-session-journal.lock";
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

    JournalLock(const JournalLock&) = delete;
    JournalLock& operator=(const JournalLock&) = delete;

    ~JournalLock()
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

void appendU16(
    std::vector<std::uint8_t>& destination,
    const std::uint16_t value)
{
    destination.push_back(
        static_cast<std::uint8_t>(value >> 8U));
    destination.push_back(
        static_cast<std::uint8_t>(value & 0xffU));
}

void appendU64(
    std::vector<std::uint8_t>& destination,
    const std::uint64_t value)
{
    for (int shift = 56; shift >= 0; shift -= 8) {
        destination.push_back(static_cast<std::uint8_t>(
            value >> static_cast<unsigned int>(shift)));
    }
}

[[nodiscard]] bool readU8(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset,
    std::uint8_t& value) noexcept
{
    if (offset >= bytes.size()) {
        return false;
    }
    value = bytes[offset++];
    return true;
}

[[nodiscard]] bool readU16(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset,
    std::uint16_t& value) noexcept
{
    if (offset > bytes.size() ||
        bytes.size() - offset < 2U) {
        return false;
    }
    value = static_cast<std::uint16_t>(
        static_cast<std::uint16_t>(bytes[offset]) << 8U |
        bytes[offset + 1U]);
    offset += 2U;
    return true;
}

[[nodiscard]] bool readU64(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset,
    std::uint64_t& value) noexcept
{
    if (offset > bytes.size() ||
        bytes.size() - offset < 8U) {
        return false;
    }
    value = 0U;
    for (std::size_t index = 0U; index < 8U; ++index) {
        value = value << 8U | bytes[offset + index];
    }
    offset += 8U;
    return true;
}

[[nodiscard]] bool readString(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset,
    const std::size_t length,
    std::string& destination)
{
    if (offset > bytes.size() ||
        length > bytes.size() - offset) {
        return false;
    }
    destination.assign(
        reinterpret_cast<const char*>(
            bytes.data() + offset),
        length);
    offset += length;
    return true;
}

[[nodiscard]] bool canonicalUuidV4(
    const std::string_view value) noexcept
{
    if (value.size() != 36U ||
        value[8] != '-' || value[13] != '-' ||
        value[18] != '-' || value[23] != '-' ||
        value[14] != '4' ||
        (value[19] != '8' && value[19] != '9' &&
         value[19] != 'a' && value[19] != 'b')) {
        return false;
    }
    for (std::size_t index = 0U;
         index < value.size();
         ++index) {
        if (index == 8U || index == 13U ||
            index == 18U || index == 23U) {
            continue;
        }
        const char character = value[index];
        if (!((character >= '0' && character <= '9') ||
              (character >= 'a' && character <= 'f'))) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool validEnumValues(
    const WindowsWireGuardSessionJournalRecord& record)
    noexcept
{
    return record.operation >=
            WindowsWireGuardSessionOperation::Connect &&
        record.operation <=
            WindowsWireGuardSessionOperation::ReleaseProtection &&
        record.phase >=
            WindowsWireGuardSessionJournalPhase::Prepared &&
        record.phase <=
            WindowsWireGuardSessionJournalPhase::
                Acknowledged &&
        record.state >=
            WindowsWireGuardConnectionState::Disconnected &&
        record.state <=
            WindowsWireGuardConnectionState::
                CleanupRequired &&
        record.result >= WindowsWireGuardSessionError::None &&
        record.result <=
            WindowsWireGuardSessionError::
                ClockUntrusted &&
        record.adapterError >=
            WindowsWireGuardAdapterError::None &&
        record.adapterError <=
            WindowsWireGuardAdapterError::
                ForeignVpnInventoryUnavailable;
}

[[nodiscard]] bool validAppliedOutcome(
    const WindowsWireGuardSessionJournalRecord& record,
    const bool acknowledged) noexcept
{
    if (record.result == WindowsWireGuardSessionError::None) {
        if (record.adapterError !=
            WindowsWireGuardAdapterError::None) {
            return false;
        }
        if (record.operation !=
            WindowsWireGuardSessionOperation::Connect) {
            return record.state ==
                WindowsWireGuardConnectionState::Disconnected;
        }
        return record.state ==
                WindowsWireGuardConnectionState::Connected ||
            (acknowledged &&
             record.state ==
                 WindowsWireGuardConnectionState::
                     Disconnected);
    }
    if (record.state !=
            WindowsWireGuardConnectionState::Disconnected &&
        record.state !=
            WindowsWireGuardConnectionState::
                CleanupRequired) {
        return false;
    }
    if (record.result ==
            WindowsWireGuardSessionError::AdapterFailure ||
        record.result ==
            WindowsWireGuardSessionError::CleanupFailure) {
        return record.adapterError !=
            WindowsWireGuardAdapterError::None;
    }
    return record.adapterError ==
        WindowsWireGuardAdapterError::None;
}

[[nodiscard]] std::optional<std::vector<std::uint8_t>>
serializeRecord(
    const WindowsWireGuardSessionJournalRecord& record)
{
    if (!isValidWindowsWireGuardSessionJournalRecord(record)) {
        return std::nullopt;
    }
    std::vector<std::uint8_t> bytes;
    bytes.reserve(256U);
    bytes.insert(
        bytes.end(), RecordMagic.begin(), RecordMagic.end());
    bytes.push_back(
        static_cast<std::uint8_t>(record.operation));
    bytes.push_back(static_cast<std::uint8_t>(record.phase));
    bytes.push_back(static_cast<std::uint8_t>(record.state));
    bytes.push_back(static_cast<std::uint8_t>(record.result));
    bytes.push_back(
        static_cast<std::uint8_t>(record.adapterError));
    bytes.insert(bytes.end(), 3U, 0U);
    appendU64(bytes, record.selection.manifestVersion);
    appendU16(
        bytes,
        static_cast<std::uint16_t>(
            record.idempotencyKey.size()));
    appendU16(
        bytes,
        static_cast<std::uint16_t>(
            record.selection.profileId.size()));
    appendU16(
        bytes,
        static_cast<std::uint16_t>(
            record.selection.deviceId.size()));
    appendU16(
        bytes,
        static_cast<std::uint16_t>(
            record.selection.candidateId.size()));
    for (const std::string* value : {
             &record.idempotencyKey,
             &record.selection.profileId,
             &record.selection.deviceId,
             &record.selection.candidateId}) {
        bytes.insert(
            bytes.end(), value->begin(), value->end());
    }
    const std::string_view authenticated(
        reinterpret_cast<const char*>(bytes.data()),
        bytes.size());
    const auto checksum = profile::sha256(authenticated);
    if (!checksum.has_value()) {
        return std::nullopt;
    }
    bytes.insert(
        bytes.end(), checksum->begin(), checksum->end());
    return bytes;
}

[[nodiscard]] WindowsWireGuardSessionJournalLoad
invalidRecord() noexcept
{
    return {
        .error =
            WindowsWireGuardSessionJournalError::InvalidRecord,
    };
}

[[nodiscard]] WindowsWireGuardSessionJournalLoad
parseRecord(const std::span<const std::uint8_t> bytes)
{
    constexpr std::size_t MinimumBytes =
        RecordMagic.size() + 8U + 8U + 8U +
        ChecksumBytes;
    if (bytes.size() < MinimumBytes ||
        bytes.size() > MaximumJournalBytes ||
        !std::ranges::equal(
            RecordMagic,
            bytes.first(RecordMagic.size()))) {
        return invalidRecord();
    }
    const auto content =
        bytes.first(bytes.size() - ChecksumBytes);
    const auto expectedChecksum =
        bytes.last(ChecksumBytes);
    const std::string_view authenticated(
        reinterpret_cast<const char*>(content.data()),
        content.size());
    const auto checksum = profile::sha256(authenticated);
    if (!checksum.has_value() ||
        CRYPTO_memcmp(
            checksum->data(),
            expectedChecksum.data(),
            ChecksumBytes) != 0) {
        return invalidRecord();
    }

    std::size_t offset = RecordMagic.size();
    std::array<std::uint8_t, 8> fields{};
    for (auto& field : fields) {
        if (!readU8(content, offset, field)) {
            return invalidRecord();
        }
    }
    if (fields[5] != 0U || fields[6] != 0U ||
        fields[7] != 0U) {
        return invalidRecord();
    }
    WindowsWireGuardSessionJournalRecord record{
        .operation =
            static_cast<WindowsWireGuardSessionOperation>(
                fields[0]),
        .phase =
            static_cast<
                WindowsWireGuardSessionJournalPhase>(
                fields[1]),
        .state =
            static_cast<WindowsWireGuardConnectionState>(
                fields[2]),
        .result =
            static_cast<WindowsWireGuardSessionError>(
                fields[3]),
        .adapterError =
            static_cast<WindowsWireGuardAdapterError>(
                fields[4]),
    };
    if (!readU64(
            content,
            offset,
            record.selection.manifestVersion)) {
        return invalidRecord();
    }
    std::array<std::uint16_t, 4> lengths{};
    for (auto& length : lengths) {
        if (!readU16(content, offset, length)) {
            return invalidRecord();
        }
    }
    const std::uint16_t selectionBytes = record.operation ==
        WindowsWireGuardSessionOperation::ReleaseProtection ? 0U : 36U;
    if (lengths[0] == 0U ||
        lengths[0] > MaximumIdempotencyKeyBytes ||
        lengths[1] != selectionBytes || lengths[2] != selectionBytes ||
        lengths[3] != selectionBytes ||
        !readString(
            content,
            offset,
            lengths[0],
            record.idempotencyKey) ||
        !readString(
            content,
            offset,
            lengths[1],
            record.selection.profileId) ||
        !readString(
            content,
            offset,
            lengths[2],
            record.selection.deviceId) ||
        !readString(
            content,
            offset,
            lengths[3],
            record.selection.candidateId) ||
        offset != content.size() ||
        !isValidWindowsWireGuardSessionJournalRecord(
            record)) {
        return invalidRecord();
    }
    return {
        .record = std::move(record),
        .error = WindowsWireGuardSessionJournalError::None,
    };
}

[[nodiscard]] WindowsWireGuardSessionJournalLoad
loadFromPath(const std::filesystem::path& path, const bool readOnly = false)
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
                ? WindowsWireGuardSessionJournalError::NotFound
                : WindowsWireGuardSessionJournalError::
                      StorageFailure,
        };
    }
    if (machine ? (!parent || !validWindowsPrivateHandle(handle.get(), false, true)) : !windowsCurrentUserStateHandleOwned(handle.get(), false)) {
        return {
            .error =
                WindowsWireGuardSessionJournalError::
                    StorageFailure,
        };
    }
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(handle.get(), &size) ||
        size.QuadPart <= 0 ||
        static_cast<std::uint64_t>(size.QuadPart) >
            MaximumJournalBytes ||
        static_cast<std::uint64_t>(size.QuadPart) >
            static_cast<std::uint64_t>(
                (std::numeric_limits<DWORD>::max)())) {
        return invalidRecord();
    }
    std::vector<std::uint8_t> bytes(
        static_cast<std::size_t>(size.QuadPart), 0U);
    DWORD read = 0U;
    if (!ReadFile(
            handle.get(),
            bytes.data(),
            static_cast<DWORD>(bytes.size()),
            &read,
            nullptr) ||
        read != bytes.size()) {
        return {
            .error =
                WindowsWireGuardSessionJournalError::
                    StorageFailure,
        };
    }
    auto parsed = parseRecord(bytes);
    if (parsed.loaded() && !readOnly && (machine ? !recoverWindowsInheritedPrivateHandle(handle.get(), false, true) : !applyProtectedDacl(path,false)))
        return {.error = WindowsWireGuardSessionJournalError::StorageFailure};
    return parsed;
}

[[nodiscard]] WindowsWireGuardSessionJournalError
saveToPath(
    const std::filesystem::path& path,
    const WindowsWireGuardSessionJournalRecord& record)
{
    const auto bytes = serializeRecord(record);
    if (!bytes.has_value()) {
        return WindowsWireGuardSessionJournalError::
            InvalidRecord;
    }
    if ((windowsMachinePrivateStateRequired(path) ? !writeWindowsSystemPrivateBlobAtomic(path, *bytes) : (profile::storage::atomicWriteFile(path,*bytes)!=profile::storage::AtomicWriteError::None || !applyProtectedDacl(path,false)))) {
        return WindowsWireGuardSessionJournalError::
            StorageFailure;
    }
    return WindowsWireGuardSessionJournalError::None;
}

[[nodiscard]] bool sameOperation(
    const WindowsWireGuardSessionJournalRecord& first,
    const WindowsWireGuardSessionJournalRecord& second)
    noexcept
{
    return first.operation == second.operation &&
        first.idempotencyKey == second.idempotencyKey &&
        first.selection == second.selection;
}

[[nodiscard]] bool canReplaceWith(
    const WindowsWireGuardSessionJournalRecord& current,
    const WindowsWireGuardSessionJournalRecord& next)
    noexcept
{
    if (current.phase !=
        WindowsWireGuardSessionJournalPhase::
            Acknowledged) {
        return false;
    }
    if (current.state ==
        WindowsWireGuardConnectionState::Disconnected) {
        return next.operation == WindowsWireGuardSessionOperation::Connect ||
            next.operation == WindowsWireGuardSessionOperation::ReleaseProtection;
    }
    if (current.state ==
            WindowsWireGuardConnectionState::Connected ||
        current.state ==
            WindowsWireGuardConnectionState::
                CleanupRequired) {
        return next.operation ==
                WindowsWireGuardSessionOperation::
                    Disconnect &&
            next.selection == current.selection;
    }
    return false;
}

} // namespace

bool isValidWindowsWireGuardSessionIdempotencyKey(
    const WindowsWireGuardSessionOperation operation,
    const std::string& idempotencyKey) noexcept
{
    if (operation != WindowsWireGuardSessionOperation::Connect &&
        operation != WindowsWireGuardSessionOperation::Disconnect &&
        operation != WindowsWireGuardSessionOperation::ReleaseProtection) {
        return false;
    }
    constexpr std::string_view ConnectPrefix =
        "connect-session:";
    constexpr std::string_view PromotePrefix =
        "promote-standby:";
    constexpr std::string_view DisconnectPrefix =
        "disconnect-session:";
    constexpr std::string_view ReleasePrefix = "release-protection:";
    const std::string_view prefix =
        operation == WindowsWireGuardSessionOperation::Connect
        ? ConnectPrefix
        : operation == WindowsWireGuardSessionOperation::Disconnect
            ? DisconnectPrefix : ReleasePrefix;
    if (idempotencyKey.starts_with(prefix) &&
        canonicalUuidV4(
            std::string_view(idempotencyKey).substr(
                prefix.size()))) {
        return true;
    }
    return operation == WindowsWireGuardSessionOperation::Connect &&
        idempotencyKey.starts_with(PromotePrefix) &&
        idempotencyKey.size() <= 128U &&
        std::ranges::all_of(idempotencyKey, [](const char character) {
            return (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9') ||
                character == '.' || character == '_' ||
                character == ':' || character == '-';
        });
}

bool isValidWindowsWireGuardSessionJournalRecord(
    const WindowsWireGuardSessionJournalRecord& record)
    noexcept
{
    if (!validEnumValues(record) ||
        !isValidWindowsWireGuardSessionIdempotencyKey(
            record.operation,
            record.idempotencyKey) ||
        (record.operation == WindowsWireGuardSessionOperation::ReleaseProtection
            ? record.selection != WindowsWireGuardSessionSelection{}
            : !isValidWindowsWireGuardSessionSelection(record.selection))) {
        return false;
    }
    if (record.phase ==
        WindowsWireGuardSessionJournalPhase::Prepared) {
        return record.result ==
                WindowsWireGuardSessionError::
                    RecoveryRequired &&
            record.adapterError ==
                WindowsWireGuardAdapterError::None &&
            (record.operation !=
                     WindowsWireGuardSessionOperation::Disconnect
                 ? record.state ==
                       WindowsWireGuardConnectionState::
                           Disconnected
                 : record.state ==
                           WindowsWireGuardConnectionState::
                               Connected ||
                       record.state ==
                           WindowsWireGuardConnectionState::
                               CleanupRequired);
    }
    if (record.phase ==
        WindowsWireGuardSessionJournalPhase::Recovered) {
        return record.state ==
                WindowsWireGuardConnectionState::
                    Disconnected &&
            record.adapterError ==
                WindowsWireGuardAdapterError::None &&
            (record.operation !=
                     WindowsWireGuardSessionOperation::Disconnect
                 ? record.result ==
                       WindowsWireGuardSessionError::
                           RecoveryFailure
                 : record.result ==
                       WindowsWireGuardSessionError::None);
    }
    return validAppliedOutcome(
        record,
        record.phase ==
            WindowsWireGuardSessionJournalPhase::
                Acknowledged);
}

WindowsWireGuardSessionJournal::
    WindowsWireGuardSessionJournal(
        std::filesystem::path rootDirectory)
    : rootDirectory_(std::move(rootDirectory))
{
    if (rootDirectory_.empty() ||
        !rootDirectory_.is_absolute() ||
        rootDirectory_.filename().empty() ||
        rootDirectory_.wstring().size() >
            MaximumRootPathCharacters) {
        throw std::invalid_argument(
            "invalid WireGuard session-journal configuration");
    }
}

WindowsWireGuardSessionJournalLoad
WindowsWireGuardSessionJournal::load()
{
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) {
            return {
                .error =
                    WindowsWireGuardSessionJournalError::
                        StorageFailure,
            };
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return {
                .error =
                    WindowsWireGuardSessionJournalError::
                        StorageFailure,
            };
        }
        return loadFromPath(journalPath());
    } catch (...) {
        return {
            .error =
                WindowsWireGuardSessionJournalError::
                    StorageFailure,
        };
    }
}

WindowsWireGuardSessionJournalLoad WindowsWireGuardSessionJournal::loadReadOnly()
{
    try { return loadFromPath(journalPath(), true); }
    catch (...) { return {.error = WindowsWireGuardSessionJournalError::StorageFailure}; }
}

WindowsWireGuardSessionJournalError
WindowsWireGuardSessionJournal::prepare(
    const WindowsWireGuardSessionOperation operation,
    const std::string& idempotencyKey,
    const WindowsWireGuardSessionSelection& selection)
{
    try {
        WindowsWireGuardSessionJournalRecord next{
            .operation = operation,
            .phase =
                WindowsWireGuardSessionJournalPhase::Prepared,
            .state =
                operation !=
                    WindowsWireGuardSessionOperation::Disconnect
                ? WindowsWireGuardConnectionState::Disconnected
                : WindowsWireGuardConnectionState::Connected,
            .result =
                WindowsWireGuardSessionError::
                    RecoveryRequired,
            .idempotencyKey = idempotencyKey,
            .selection = selection,
        };
        if (!isValidWindowsWireGuardSessionJournalRecord(
                next) ||
            !ensureProtectedDirectory(rootDirectory_)) {
            return WindowsWireGuardSessionJournalError::
                InvalidRecord;
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return WindowsWireGuardSessionJournalError::
                StorageFailure;
        }
        const auto existing = loadFromPath(journalPath());
        if (existing.loaded()) {
            if (sameOperation(*existing.record, next)) {
                return WindowsWireGuardSessionJournalError::None;
            }
            if (!canReplaceWith(*existing.record, next)) {
                return WindowsWireGuardSessionJournalError::
                    Conflict;
            }
            if (existing.record->state ==
                WindowsWireGuardConnectionState::
                    CleanupRequired) {
                next.state =
                    WindowsWireGuardConnectionState::
                        CleanupRequired;
            }
        } else if (
            existing.error !=
            WindowsWireGuardSessionJournalError::NotFound) {
            return existing.error;
        } else if (
            operation ==
            WindowsWireGuardSessionOperation::Disconnect) {
            return WindowsWireGuardSessionJournalError::
                InvalidTransition;
        }
        return saveToPath(journalPath(), next);
    } catch (...) {
        return WindowsWireGuardSessionJournalError::
            StorageFailure;
    }
}

WindowsWireGuardSessionJournalError
WindowsWireGuardSessionJournal::markApplied(
    const std::string& idempotencyKey,
    const WindowsWireGuardSessionError result,
    const WindowsWireGuardAdapterError adapterError,
    const WindowsWireGuardConnectionState state)
{
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) {
            return WindowsWireGuardSessionJournalError::
                StorageFailure;
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return WindowsWireGuardSessionJournalError::
                StorageFailure;
        }
        auto existing = loadFromPath(journalPath());
        if (!existing.loaded()) {
            return existing.error ==
                    WindowsWireGuardSessionJournalError::
                        NotFound
                ? WindowsWireGuardSessionJournalError::
                      InvalidTransition
                : existing.error;
        }
        auto& record = *existing.record;
        if (record.idempotencyKey != idempotencyKey) {
            return WindowsWireGuardSessionJournalError::
                Conflict;
        }
        if (record.phase !=
            WindowsWireGuardSessionJournalPhase::Prepared) {
            return record.result == result &&
                    record.adapterError == adapterError &&
                    record.state == state
                ? WindowsWireGuardSessionJournalError::None
                : WindowsWireGuardSessionJournalError::
                      InvalidTransition;
        }
        record.phase =
            WindowsWireGuardSessionJournalPhase::Applied;
        record.result = result;
        record.adapterError = adapterError;
        record.state = state;
        return saveToPath(journalPath(), record);
    } catch (...) {
        return WindowsWireGuardSessionJournalError::
            StorageFailure;
    }
}

WindowsWireGuardSessionJournalError
WindowsWireGuardSessionJournal::markConnectTerminated(
    const std::string& idempotencyKey,
    const WindowsWireGuardSessionError result,
    const WindowsWireGuardAdapterError adapterError,
    const WindowsWireGuardConnectionState state)
{
    const bool typedTerminal =
        result == WindowsWireGuardSessionError::AdapterFailure ||
        result ==
            WindowsWireGuardSessionError::HealthUnavailable ||
        result ==
            WindowsWireGuardSessionError::
                ConnectDeadlineExceeded ||
        result == WindowsWireGuardSessionError::ProfileNotYetValid ||
        result == WindowsWireGuardSessionError::ProfileExpired ||
        result == WindowsWireGuardSessionError::ClockUntrusted ||
        result == WindowsWireGuardSessionError::JournalFailure ||
        result ==
            WindowsWireGuardSessionError::CleanupFailure;
    if (!typedTerminal ||
        (result ==
                 WindowsWireGuardSessionError::CleanupFailure
             ? state != WindowsWireGuardConnectionState::
                   CleanupRequired ||
                   adapterError ==
                       WindowsWireGuardAdapterError::None
             : result == WindowsWireGuardSessionError::AdapterFailure
                 ? state != WindowsWireGuardConnectionState::Disconnected ||
                     adapterError == WindowsWireGuardAdapterError::None
                 : state !=
                       WindowsWireGuardConnectionState::
                           Disconnected ||
                   adapterError !=
                       WindowsWireGuardAdapterError::None)) {
        return WindowsWireGuardSessionJournalError::
            InvalidRecord;
    }
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) {
            return WindowsWireGuardSessionJournalError::
                StorageFailure;
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return WindowsWireGuardSessionJournalError::
                StorageFailure;
        }
        auto existing = loadFromPath(journalPath());
        if (!existing.loaded()) {
            return existing.error ==
                    WindowsWireGuardSessionJournalError::NotFound
                ? WindowsWireGuardSessionJournalError::
                      InvalidTransition
                : existing.error;
        }
        auto& record = *existing.record;
        if (record.idempotencyKey != idempotencyKey) {
            return WindowsWireGuardSessionJournalError::Conflict;
        }
        if (record.operation !=
                WindowsWireGuardSessionOperation::Connect ||
            (record.phase !=
                 WindowsWireGuardSessionJournalPhase::Applied &&
             record.phase !=
                 WindowsWireGuardSessionJournalPhase::
                     Acknowledged)) {
            return WindowsWireGuardSessionJournalError::
                InvalidTransition;
        }
        if (record.result == result &&
            record.adapterError == adapterError &&
            record.state == state) {
            return WindowsWireGuardSessionJournalError::None;
        }
        const bool firstTerminalObservation = record.result == WindowsWireGuardSessionError::None &&
            record.adapterError == WindowsWireGuardAdapterError::None &&
            record.state == WindowsWireGuardConnectionState::Connected;
        const bool retryingExactCleanup = record.result == WindowsWireGuardSessionError::CleanupFailure &&
            record.state == WindowsWireGuardConnectionState::CleanupRequired;
        if (!firstTerminalObservation && !retryingExactCleanup) {
            return WindowsWireGuardSessionJournalError::
                InvalidTransition;
        }
        record.result = result;
        record.adapterError = adapterError;
        record.state = state;
        return saveToPath(journalPath(), record);
    } catch (...) {
        return WindowsWireGuardSessionJournalError::
            StorageFailure;
    }
}

WindowsWireGuardSessionJournalError
WindowsWireGuardSessionJournal::markRecovered(
    const std::string& idempotencyKey)
{
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) {
            return WindowsWireGuardSessionJournalError::
                StorageFailure;
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return WindowsWireGuardSessionJournalError::
                StorageFailure;
        }
        auto existing = loadFromPath(journalPath());
        if (!existing.loaded()) {
            return existing.error ==
                    WindowsWireGuardSessionJournalError::
                        NotFound
                ? WindowsWireGuardSessionJournalError::
                      InvalidTransition
                : existing.error;
        }
        auto& record = *existing.record;
        if (record.idempotencyKey != idempotencyKey) {
            return WindowsWireGuardSessionJournalError::
                Conflict;
        }
        if (record.phase ==
            WindowsWireGuardSessionJournalPhase::Recovered) {
            return WindowsWireGuardSessionJournalError::None;
        }
        record.state =
            WindowsWireGuardConnectionState::Disconnected;
        if (record.phase ==
            WindowsWireGuardSessionJournalPhase::
                Acknowledged) {
            if (record.operation == WindowsWireGuardSessionOperation::Disconnect) {
                // A retried Stop may finish cleanup after its failed receipt
                // was acknowledged. Recovery proof completes that operation.
                record.result = WindowsWireGuardSessionError::None;
                record.adapterError = WindowsWireGuardAdapterError::None;
            }
            return saveToPath(journalPath(), record);
        }
        record.adapterError =
            WindowsWireGuardAdapterError::None;
        record.phase =
            WindowsWireGuardSessionJournalPhase::Recovered;
        record.result =
            record.operation !=
                WindowsWireGuardSessionOperation::Disconnect
            ? WindowsWireGuardSessionError::RecoveryFailure
            : WindowsWireGuardSessionError::None;
        return saveToPath(journalPath(), record);
    } catch (...) {
        return WindowsWireGuardSessionJournalError::
            StorageFailure;
    }
}

WindowsWireGuardSessionJournalError
WindowsWireGuardSessionJournal::markAcknowledged(
    const std::string& idempotencyKey)
{
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) {
            return WindowsWireGuardSessionJournalError::
                StorageFailure;
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return WindowsWireGuardSessionJournalError::
                StorageFailure;
        }
        auto existing = loadFromPath(journalPath());
        if (!existing.loaded()) {
            return existing.error ==
                    WindowsWireGuardSessionJournalError::
                        NotFound
                ? WindowsWireGuardSessionJournalError::
                      InvalidTransition
                : existing.error;
        }
        auto& record = *existing.record;
        if (record.idempotencyKey != idempotencyKey) {
            return WindowsWireGuardSessionJournalError::
                Conflict;
        }
        if (record.phase ==
            WindowsWireGuardSessionJournalPhase::
                Acknowledged) {
            return WindowsWireGuardSessionJournalError::None;
        }
        if (record.phase !=
                WindowsWireGuardSessionJournalPhase::Applied &&
            record.phase !=
                WindowsWireGuardSessionJournalPhase::
                    Recovered) {
            return WindowsWireGuardSessionJournalError::
                InvalidTransition;
        }
        record.phase =
            WindowsWireGuardSessionJournalPhase::
                Acknowledged;
        return saveToPath(journalPath(), record);
    } catch (...) {
        return WindowsWireGuardSessionJournalError::
            StorageFailure;
    }
}

WindowsWireGuardSessionJournalError
WindowsWireGuardSessionJournal::mirrorPromotedActive(
    const std::string& idempotencyKey,
    const WindowsWireGuardSessionSelection& selection)
{
    try {
        WindowsWireGuardSessionJournalRecord next{
            .operation = WindowsWireGuardSessionOperation::Connect,
            .phase = WindowsWireGuardSessionJournalPhase::Applied,
            .state = WindowsWireGuardConnectionState::Connected,
            .result = WindowsWireGuardSessionError::None,
            .adapterError = WindowsWireGuardAdapterError::None,
            .idempotencyKey = idempotencyKey,
            .selection = selection,
        };
        if (!isValidWindowsWireGuardSessionJournalRecord(next) ||
            !ensureProtectedDirectory(rootDirectory_)) {
            return WindowsWireGuardSessionJournalError::
                InvalidRecord;
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return WindowsWireGuardSessionJournalError::
                StorageFailure;
        }
        return saveToPath(journalPath(), next);
    } catch (...) {
        return WindowsWireGuardSessionJournalError::
            StorageFailure;
    }
}

WindowsWireGuardSessionJournalError
WindowsWireGuardSessionJournal::normalizeRecoveredForRollback(
    const std::string& idempotencyKey)
{
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) {
            return WindowsWireGuardSessionJournalError::StorageFailure;
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return WindowsWireGuardSessionJournalError::StorageFailure;
        }
        auto existing = loadFromPath(journalPath());
        if (!existing.loaded()) {
            return existing.error;
        }
        auto& record = *existing.record;
        if (record.idempotencyKey != idempotencyKey) {
            return WindowsWireGuardSessionJournalError::Conflict;
        }
        if (record.phase != WindowsWireGuardSessionJournalPhase::Acknowledged ||
            record.state != WindowsWireGuardConnectionState::Disconnected) {
            return WindowsWireGuardSessionJournalError::InvalidTransition;
        }
        if (record.operation != WindowsWireGuardSessionOperation::Connect ||
            !record.idempotencyKey.starts_with("promote-standby:")) {
            return WindowsWireGuardSessionJournalError::None;
        }

        const auto digest = profile::sha256(record.idempotencyKey);
        if (!digest.has_value()) {
            return WindowsWireGuardSessionJournalError::StorageFailure;
        }
        constexpr char Hex[] = "0123456789abcdef";
        std::string recoveredKey = "connect-session:";
        for (std::size_t index = 0U; index < 16U; ++index) {
            if (index == 4U || index == 6U || index == 8U || index == 10U) {
                recoveredKey.push_back('-');
            }
            std::uint8_t value = (*digest)[index];
            if (index == 6U) {
                value = static_cast<std::uint8_t>((value & 0x0fU) | 0x40U);
            } else if (index == 8U) {
                value = static_cast<std::uint8_t>((value & 0x3fU) | 0x80U);
            }
            recoveredKey.push_back(Hex[value >> 4U]);
            recoveredKey.push_back(Hex[value & 0x0fU]);
        }
        // This is a completed recovery receipt, never a new connect intent.
        // Derive its legacy key from the operation so retries stay stable.
        record.idempotencyKey = std::move(recoveredKey);
        return saveToPath(journalPath(), record);
    } catch (...) {
        return WindowsWireGuardSessionJournalError::StorageFailure;
    }
}

std::filesystem::path
WindowsWireGuardSessionJournal::journalPath() const
{
    return rootDirectory_ /
        "wireguard-session-journal.v1";
}

} // namespace devour::agent

#endif
