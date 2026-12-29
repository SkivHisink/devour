#include "agent/windows/WindowsWireGuardStandbyJournal.h"

#ifdef _WIN32

#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/ProtocolDescriptor.h"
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
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::array<std::uint8_t, 8> RecordMagic{
    'R', 'B', 'S', 'T', '0', '0', '0', '2',
};
constexpr std::array<std::uint8_t, 8> LegacyRecordMagic{
    'R', 'B', 'S', 'T', '0', '0', '0', '1',
};
constexpr std::uintmax_t MaximumJournalBytes = 4096U;
constexpr std::size_t ChecksumBytes = 32U;
constexpr std::size_t MaximumIdempotencyKeyBytes = 128U;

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

    [[nodiscard]] HANDLE get() const noexcept { return handle_; }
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

using LocalPointer = std::unique_ptr<void, LocalFreeDeleter>;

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
            ".wireguard-standby-journal.lock";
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
            ".wireguard-standby-journal.lock";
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
        reinterpret_cast<const char*>(bytes.data() + offset),
        length);
    offset += length;
    return true;
}

[[nodiscard]] bool validIdempotencyKey(
    const std::string& value) noexcept
{
    if (value.empty() ||
        value.size() > MaximumIdempotencyKeyBytes) {
        return false;
    }
    return std::ranges::all_of(value, [](const char character) {
        return (character >= 'a' && character <= 'z') ||
            (character >= '0' && character <= '9') ||
            character == '.' || character == '_' ||
            character == ':' || character == '-';
    });
}

[[nodiscard]] bool validEnumValues(
    const WindowsWireGuardStandbyJournalRecord& record)
    noexcept
{
    return record.operation >=
            WindowsWireGuardStandbyOperation::PrepareReserve &&
        record.operation <=
            WindowsWireGuardStandbyOperation::Promote &&
        record.phase >=
            WindowsWireGuardStandbyJournalPhase::Intent &&
        record.phase <=
            WindowsWireGuardStandbyJournalPhase::RolledBack &&
        record.result >= LocalAgentSessionError::None &&
        record.result <= LocalAgentSessionError::ClockUntrusted &&
        record.adapterError >= VpnAdapterError::None &&
        record.adapterError <=
            VpnAdapterError::ForeignVpnInventoryUnavailable;
}

[[nodiscard]] bool validOperationPhase(
    const WindowsWireGuardStandbyJournalRecord& record)
    noexcept
{
    switch (record.operation) {
    case WindowsWireGuardStandbyOperation::PrepareReserve:
        return record.reserve.has_value() &&
            !record.active.has_value() &&
            (record.phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        ReservePreparing ||
                record.phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        ReserveReady ||
                record.phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        Acknowledged ||
                record.phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        ProtectedTerminal);
    case WindowsWireGuardStandbyOperation::DropReserve:
        return record.reserve.has_value() &&
            !record.active.has_value() &&
            (record.phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        DropPrepared ||
                record.phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        DropApplied ||
                record.phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        Acknowledged ||
                record.phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        ProtectedTerminal);
    case WindowsWireGuardStandbyOperation::Promote:
        return record.active.has_value() &&
            record.reserve.has_value() &&
            (record.phase ==
                    WindowsWireGuardStandbyJournalPhase::Intent ||
                record.phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        FreshnessVerified ||
                record.phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        OldSuspended ||
                record.phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        ReserveCommitted ||
                record.phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        ActivePublished ||
                record.phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        OldDestroyed ||
                record.phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        Acknowledged ||
                record.phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        ProtectedTerminal ||
                record.phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        RolledBack);
    }
    return false;
}

void appendIdentity(
    std::vector<std::uint8_t>& bytes,
    const std::optional<LocalAgentTunnelIdentity>& identity)
{
    bytes.push_back(identity.has_value() ? 1U : 0U);
    appendU64(bytes, identity ? identity->selection.manifestVersion : 0U);
    appendU64(bytes, identity ? identity->generation : 0U);
    appendU64(bytes, identity ? identity->interfaceId : 0U);
    if (identity) {
        for (const std::string* value : {
                 &identity->selection.profileId,
                 &identity->selection.deviceId,
                 &identity->selection.candidateId}) {
            bytes.insert(
                bytes.end(), value->begin(), value->end());
        }
    }
}

[[nodiscard]] bool readIdentity(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset,
    std::optional<LocalAgentTunnelIdentity>& identity)
{
    std::uint8_t present = 0U;
    LocalAgentTunnelIdentity parsed;
    if (!readU8(bytes, offset, present) ||
        (present != 0U && present != 1U) ||
        !readU64(bytes, offset, parsed.selection.manifestVersion) ||
        !readU64(bytes, offset, parsed.generation) ||
        !readU64(bytes, offset, parsed.interfaceId)) {
        return false;
    }
    if (present == 0U) {
        identity.reset();
        return parsed.selection.manifestVersion == 0U &&
            parsed.generation == 0U && parsed.interfaceId == 0U;
    }
    if (!readString(bytes, offset, 36U, parsed.selection.profileId) ||
        !readString(bytes, offset, 36U, parsed.selection.deviceId) ||
        !readString(bytes, offset, 36U, parsed.selection.candidateId) ||
        !isValidLocalAgentTunnelIdentity(parsed, false)) {
        return false;
    }
    identity = std::move(parsed);
    return true;
}

[[nodiscard]] std::optional<std::vector<std::uint8_t>>
serializeRecord(
    const WindowsWireGuardStandbyJournalRecord& record)
{
    if (!isValidWindowsWireGuardStandbyJournalRecord(record)) {
        return std::nullopt;
    }
    std::vector<std::uint8_t> bytes;
    bytes.reserve(512U);
    bytes.insert(
        bytes.end(), RecordMagic.begin(), RecordMagic.end());
    bytes.push_back(static_cast<std::uint8_t>(record.operation));
    bytes.push_back(static_cast<std::uint8_t>(record.phase));
    bytes.push_back(static_cast<std::uint8_t>(record.result));
    bytes.push_back(static_cast<std::uint8_t>(record.adapterError));
    std::uint8_t flags = 0U;
    if (record.oldActiveRetained) flags |= 1U;
    if (record.protectedTerminal) flags |= 2U;
    if (record.acknowledged) flags |= 4U;
    bytes.push_back(flags);
    bytes.insert(bytes.end(), 3U, 0U);
    appendU16(
        bytes,
        static_cast<std::uint16_t>(
            record.idempotencyKey.size()));
    appendIdentity(bytes, record.active);
    appendIdentity(bytes, record.reserve);
    bytes.insert(
        bytes.end(),
        record.idempotencyKey.begin(),
        record.idempotencyKey.end());
    for (const auto* protocol : {&record.activeProtocol, &record.reserveProtocol}) {
        bytes.push_back(static_cast<std::uint8_t>(protocol->size()));
        bytes.insert(bytes.end(), protocol->begin(), protocol->end());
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

[[nodiscard]] WindowsWireGuardStandbyJournalLoad
invalidRecord() noexcept
{
    return {
        .error =
            WindowsWireGuardStandbyJournalError::InvalidRecord,
    };
}

[[nodiscard]] WindowsWireGuardStandbyJournalLoad
parseRecord(const std::span<const std::uint8_t> bytes)
{
    constexpr std::size_t MinimumBytes =
        RecordMagic.size() + 8U + 2U + 50U +
        ChecksumBytes;
    if (bytes.size() < MinimumBytes ||
        bytes.size() > MaximumJournalBytes ||
        (!std::ranges::equal(RecordMagic, bytes.first(RecordMagic.size())) &&
            !std::ranges::equal(LegacyRecordMagic, bytes.first(RecordMagic.size())))) {
        return invalidRecord();
    }
    const bool legacy = std::ranges::equal(LegacyRecordMagic,
        bytes.first(RecordMagic.size()));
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
        fields[7] != 0U || (fields[4] & ~7U) != 0U) {
        return invalidRecord();
    }
    std::uint16_t keyLength = 0U;
    WindowsWireGuardStandbyJournalRecord record{
        .operation =
            static_cast<WindowsWireGuardStandbyOperation>(
                fields[0]),
        .phase =
            static_cast<WindowsWireGuardStandbyJournalPhase>(
                fields[1]),
        .result = static_cast<LocalAgentSessionError>(
            fields[2]),
        .adapterError =
            static_cast<VpnAdapterError>(fields[3]),
        .oldActiveRetained = (fields[4] & 1U) != 0U,
        .protectedTerminal = (fields[4] & 2U) != 0U,
        .acknowledged = (fields[4] & 4U) != 0U,
    };
    if (!readU16(content, offset, keyLength) ||
        keyLength == 0U ||
        keyLength > MaximumIdempotencyKeyBytes ||
        !readIdentity(content, offset, record.active) ||
        !readIdentity(content, offset, record.reserve) ||
        !readString(
            content, offset, keyLength, record.idempotencyKey)) {
        return invalidRecord();
    }
    if (!legacy) {
        for (auto* protocol : {&record.activeProtocol, &record.reserveProtocol}) {
            std::uint8_t length = 0U;
            if (!readU8(content, offset, length) || length == 0U || length > 64U ||
                !readString(content, offset, length, *protocol)) return invalidRecord();
        }
    }
    if (offset != content.size() ||
        !isValidWindowsWireGuardStandbyJournalRecord(
            record)) {
        return invalidRecord();
    }
    return {
        .record = std::move(record),
        .error = WindowsWireGuardStandbyJournalError::None,
    };
}

[[nodiscard]] WindowsWireGuardStandbyJournalLoad
loadFromPath(const std::filesystem::path& path)
{
    const bool machine=windowsMachinePrivateStateRequired(path);
    const auto parent = machine ? holdWindowsProtectedPath(path.parent_path(), true) : std::shared_ptr<void>{};
    // JournalLock owns mutations; a read-only antivirus/indexer is not a
    // competing writer. Bounded sharing retry handles its transient opens.
    UniqueHandle handle(openWindowsStateFileForRead(path, true));
    if (!handle.valid()) {
        const DWORD error = GetLastError();
        return {
            .error =
                error == ERROR_FILE_NOT_FOUND ||
                    error == ERROR_PATH_NOT_FOUND
                ? WindowsWireGuardStandbyJournalError::NotFound
                : WindowsWireGuardStandbyJournalError::
                      StorageFailure,
        };
    }
    if (machine ? (!parent || !validWindowsPrivateHandle(handle.get(), false, true)) : !windowsCurrentUserStateHandleOwned(handle.get(), false)) {
        return {
            .error =
                WindowsWireGuardStandbyJournalError::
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
                WindowsWireGuardStandbyJournalError::
                    StorageFailure,
        };
    }
    auto parsed = parseRecord(bytes);
    if (parsed.loaded() && (machine ? !recoverWindowsInheritedPrivateHandle(handle.get(), false, true) : !applyProtectedDacl(path,false)))
        return {.error = WindowsWireGuardStandbyJournalError::StorageFailure};
    return parsed;
}

[[nodiscard]] WindowsWireGuardStandbyJournalError
saveToPath(
    const std::filesystem::path& path,
    const WindowsWireGuardStandbyJournalRecord& record)
{
    const auto bytes = serializeRecord(record);
    if (!bytes.has_value()) {
        return WindowsWireGuardStandbyJournalError::
            InvalidRecord;
    }
    if ((windowsMachinePrivateStateRequired(path) ? !writeWindowsSystemPrivateBlobAtomic(path, *bytes) : (profile::storage::atomicWriteFile(path,*bytes)!=profile::storage::AtomicWriteError::None || !applyProtectedDacl(path,false)))) {
        return WindowsWireGuardStandbyJournalError::
            StorageFailure;
    }
    return WindowsWireGuardStandbyJournalError::None;
}

struct RecordMutationResult {
    WindowsWireGuardStandbyJournalError error{
        WindowsWireGuardStandbyJournalError::None};
    bool save{false};
};

template <typename Mutator>
[[nodiscard]] WindowsWireGuardStandbyJournalError
mutateRecord(
    const std::filesystem::path& rootDirectory,
    const std::filesystem::path& path,
    Mutator mutator)
{
    if (!ensureProtectedDirectory(rootDirectory)) {
        return WindowsWireGuardStandbyJournalError::
            StorageFailure;
    }
    JournalLock lock(rootDirectory);
    if (!lock.locked()) {
        return WindowsWireGuardStandbyJournalError::
            StorageFailure;
    }
    auto loaded = loadFromPath(path);
    if (!loaded.loaded()) {
        return loaded.error;
    }
    auto record = std::move(*loaded.record);
    const auto mutation = mutator(record);
    if (mutation.error !=
            WindowsWireGuardStandbyJournalError::None ||
        !mutation.save) {
        return mutation.error;
    }
    return saveToPath(path, record);
}

[[nodiscard]] bool sameOperation(
    const WindowsWireGuardStandbyJournalRecord& first,
    const WindowsWireGuardStandbyJournalRecord& second)
    noexcept
{
    return first.operation == second.operation &&
        first.idempotencyKey == second.idempotencyKey &&
        first.active == second.active &&
        first.reserve == second.reserve &&
        first.activeProtocol == second.activeProtocol &&
        first.reserveProtocol == second.reserveProtocol;
}

[[nodiscard]] bool sameTunnelRole(
    const LocalAgentTunnelIdentity& first,
    const LocalAgentTunnelIdentity& second) noexcept
{
    return first.selection == second.selection &&
        first.generation == second.generation;
}

[[nodiscard]] bool terminal(
    const WindowsWireGuardStandbyJournalPhase phase) noexcept
{
    return phase ==
            WindowsWireGuardStandbyJournalPhase::Acknowledged ||
        phase ==
            WindowsWireGuardStandbyJournalPhase::RolledBack;
}

// Cleanup names the role by its generation. A rebind that was written but
// could not be verified leaves only the manifest version different.
[[nodiscard]] bool sameRetiredRole(
    const LocalAgentTunnelIdentity& first,
    const LocalAgentTunnelIdentity& second) noexcept
{
    return first.selection.profileId == second.selection.profileId &&
        first.selection.deviceId == second.selection.deviceId &&
        first.selection.candidateId == second.selection.candidateId &&
        first.generation == second.generation;
}

[[nodiscard]] bool reusableForNewOperation(
    const WindowsWireGuardStandbyJournalRecord& record)
    noexcept
{
    return record.phase ==
            WindowsWireGuardStandbyJournalPhase::Acknowledged ||
        (record.phase ==
                WindowsWireGuardStandbyJournalPhase::RolledBack &&
            record.acknowledged);
}

[[nodiscard]] WindowsWireGuardStandbyJournalError
updatePhase(
    const std::filesystem::path& rootDirectory,
    const std::filesystem::path& path,
    const std::string& idempotencyKey,
    const WindowsWireGuardStandbyJournalPhase expected,
    const WindowsWireGuardStandbyJournalPhase next)
{
    if (!ensureProtectedDirectory(rootDirectory)) {
        return WindowsWireGuardStandbyJournalError::
            StorageFailure;
    }
    JournalLock lock(rootDirectory);
    if (!lock.locked()) {
        return WindowsWireGuardStandbyJournalError::
            StorageFailure;
    }
    auto loaded = loadFromPath(path);
    if (!loaded.loaded()) {
        return loaded.error;
    }
    auto record = std::move(*loaded.record);
    if (record.idempotencyKey != idempotencyKey) {
        return WindowsWireGuardStandbyJournalError::Conflict;
    }
    if (record.phase == next) {
        return WindowsWireGuardStandbyJournalError::None;
    }
    if (record.phase != expected) {
        return WindowsWireGuardStandbyJournalError::
            InvalidTransition;
    }
    record.phase = next;
    return saveToPath(path, record);
}

} // namespace

bool isValidWindowsWireGuardStandbyJournalRecord(
    const WindowsWireGuardStandbyJournalRecord& record)
    noexcept
{
    return validEnumValues(record) &&
        validOperationPhase(record) &&
        isCanonicalExecutableProtocolCode(record.activeProtocol) &&
        isCanonicalExecutableProtocolCode(record.reserveProtocol) &&
        validIdempotencyKey(record.idempotencyKey) &&
        (!record.active.has_value() ||
            isValidLocalAgentTunnelIdentity(*record.active, false)) &&
        (!record.reserve.has_value() ||
            isValidLocalAgentTunnelIdentity(*record.reserve, false)) &&
        (record.operation != WindowsWireGuardStandbyOperation::Promote ||
            (record.active.has_value() &&
                record.reserve.has_value() &&
                isCompatibleLocalAgentPromotionIdentityPair(
                    *record.active, *record.reserve))) &&
        (record.result == LocalAgentSessionError::None ||
            record.phase ==
                WindowsWireGuardStandbyJournalPhase::
                    ProtectedTerminal ||
            record.phase ==
                WindowsWireGuardStandbyJournalPhase::
                    RolledBack) &&
        (record.adapterError == VpnAdapterError::None ||
            record.result != LocalAgentSessionError::None) &&
        (!record.protectedTerminal ||
            record.phase ==
                WindowsWireGuardStandbyJournalPhase::
                    ProtectedTerminal) &&
        (!record.acknowledged ||
            record.phase !=
                WindowsWireGuardStandbyJournalPhase::Intent);
}

WindowsWireGuardStandbyJournal::WindowsWireGuardStandbyJournal(
    std::filesystem::path rootDirectory)
    : rootDirectory_(std::move(rootDirectory))
{
}

std::filesystem::path
WindowsWireGuardStandbyJournal::journalPath() const
{
    return rootDirectory_ /
        "wireguard-standby-journal.v1";
}

WindowsWireGuardStandbyJournalLoad
WindowsWireGuardStandbyJournal::load()
{
    if (!ensureProtectedDirectory(rootDirectory_)) {
        return {
            .error = WindowsWireGuardStandbyJournalError::
                StorageFailure,
        };
    }
    JournalLock lock(rootDirectory_);
    if (!lock.locked()) {
        return {
            .error = WindowsWireGuardStandbyJournalError::
                StorageFailure,
        };
    }
    return loadFromPath(journalPath());
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::prepareReserve(
    const std::string& idempotencyKey,
    const LocalAgentTunnelIdentity& reserve)
{
    return prepareReserveForProtocol(idempotencyKey, reserve, "wg_adaptive");
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::prepareReserveForProtocol(
    const std::string& idempotencyKey,
    const LocalAgentTunnelIdentity& reserve, const std::string_view protocol)
{
    return prepareReserveForProtocols(idempotencyKey, reserve, "wg_adaptive", protocol);
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::prepareReserveForProtocols(
    const std::string& idempotencyKey, const LocalAgentTunnelIdentity& reserve,
    const std::string_view activeProtocol, const std::string_view reserveProtocol)
{
    if (!isValidLocalAgentTunnelIdentity(reserve, false)) {
        return WindowsWireGuardStandbyJournalError::
            InvalidRecord;
    }
    if (!ensureProtectedDirectory(rootDirectory_)) {
        return WindowsWireGuardStandbyJournalError::
            StorageFailure;
    }
    JournalLock lock(rootDirectory_);
    if (!lock.locked()) {
        return WindowsWireGuardStandbyJournalError::
            StorageFailure;
    }
    WindowsWireGuardStandbyJournalRecord next{
        .operation =
            WindowsWireGuardStandbyOperation::PrepareReserve,
        .phase =
            WindowsWireGuardStandbyJournalPhase::
                ReservePreparing,
        .idempotencyKey = idempotencyKey,
        .reserve = reserve,
        .activeProtocol = std::string(activeProtocol),
        .reserveProtocol = std::string(reserveProtocol),
    };
    if (!isValidWindowsWireGuardStandbyJournalRecord(next)) {
        return WindowsWireGuardStandbyJournalError::
            InvalidRecord;
    }
    const auto loaded = loadFromPath(journalPath());
    if (loaded.loaded()) {
        const bool samePrepareReserve =
            loaded.record->operation ==
                WindowsWireGuardStandbyOperation::
                    PrepareReserve &&
            loaded.record->idempotencyKey ==
                next.idempotencyKey &&
            loaded.record->reserve.has_value() &&
            next.reserve.has_value() &&
            loaded.record->activeProtocol == next.activeProtocol &&
            loaded.record->reserveProtocol == next.reserveProtocol &&
            sameTunnelRole(
                *loaded.record->reserve,
                *next.reserve);
        if (loaded.record->idempotencyKey == idempotencyKey && !samePrepareReserve)
            return WindowsWireGuardStandbyJournalError::Conflict;
        if (samePrepareReserve &&
            (loaded.record->phase == next.phase ||
                loaded.record->phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        ReserveReady ||
                loaded.record->phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        Acknowledged)) {
            return WindowsWireGuardStandbyJournalError::None;
        }
        if (!reusableForNewOperation(*loaded.record)) {
            return WindowsWireGuardStandbyJournalError::Conflict;
        }
    } else if (loaded.error !=
        WindowsWireGuardStandbyJournalError::NotFound) {
        return loaded.error;
    }
    return saveToPath(journalPath(), next);
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::markReserveReady(
    const std::string& idempotencyKey,
    const LocalAgentTunnelIdentity& reserve)
{
    if (!isValidLocalAgentTunnelIdentity(reserve, true)) {
        return WindowsWireGuardStandbyJournalError::
            InvalidRecord;
    }
    if (!ensureProtectedDirectory(rootDirectory_)) {
        return WindowsWireGuardStandbyJournalError::
            StorageFailure;
    }
    JournalLock lock(rootDirectory_);
    if (!lock.locked()) {
        return WindowsWireGuardStandbyJournalError::
            StorageFailure;
    }
    auto loaded = loadFromPath(journalPath());
    if (!loaded.loaded()) {
        return loaded.error;
    }
    auto record = std::move(*loaded.record);
    if (record.idempotencyKey != idempotencyKey ||
        !record.reserve.has_value() ||
        !sameTunnelRole(*record.reserve, reserve) ||
        (record.reserve->interfaceId != 0U &&
            record.reserve->interfaceId != reserve.interfaceId)) {
        return WindowsWireGuardStandbyJournalError::Conflict;
    }
    if (record.phase ==
        WindowsWireGuardStandbyJournalPhase::ReserveReady) {
        return WindowsWireGuardStandbyJournalError::None;
    }
    if (record.phase !=
        WindowsWireGuardStandbyJournalPhase::ReservePreparing) {
        return WindowsWireGuardStandbyJournalError::
            InvalidTransition;
    }
    record.phase =
        WindowsWireGuardStandbyJournalPhase::ReserveReady;
    record.reserve = reserve;
    return saveToPath(journalPath(), record);
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::rebindReadyReserve(
    const std::string& idempotencyKey,
    const LocalAgentTunnelIdentity& reserve,
    const std::uint64_t manifestVersion)
{
    auto rebound = reserve;
    rebound.selection.manifestVersion = manifestVersion;
    if (manifestVersion <= reserve.selection.manifestVersion ||
        !isValidLocalAgentTunnelIdentity(rebound, true)) {
        return WindowsWireGuardStandbyJournalError::InvalidRecord;
    }
    return mutateRecord(
        rootDirectory_,
        journalPath(),
        [&](WindowsWireGuardStandbyJournalRecord& record) {
            if (record.idempotencyKey != idempotencyKey ||
                record.operation != WindowsWireGuardStandbyOperation::PrepareReserve ||
                record.phase != WindowsWireGuardStandbyJournalPhase::ReserveReady ||
                !record.acknowledged || record.reserve != reserve) {
                return RecordMutationResult{
                    .error = WindowsWireGuardStandbyJournalError::Conflict};
            }
            record.reserve = rebound;
            return RecordMutationResult{.save = true};
        });
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::prepareDrop(
    const std::string& idempotencyKey,
    const LocalAgentTunnelIdentity& reserve)
{
    return prepareDropForProtocol(idempotencyKey, reserve, "wg_adaptive");
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::prepareDropForProtocol(
    const std::string& idempotencyKey,
    const LocalAgentTunnelIdentity& reserve, const std::string_view protocol)
{
    if (!isValidLocalAgentTunnelIdentity(reserve, false) ||
        !isCanonicalExecutableProtocolCode(protocol)) {
        return WindowsWireGuardStandbyJournalError::
            InvalidRecord;
    }
    if (!ensureProtectedDirectory(rootDirectory_)) {
        return WindowsWireGuardStandbyJournalError::
            StorageFailure;
    }
    JournalLock lock(rootDirectory_);
    if (!lock.locked()) {
        return WindowsWireGuardStandbyJournalError::
            StorageFailure;
    }
    WindowsWireGuardStandbyJournalRecord next{
        .operation =
            WindowsWireGuardStandbyOperation::DropReserve,
        .phase =
            WindowsWireGuardStandbyJournalPhase::
                DropPrepared,
        .idempotencyKey = idempotencyKey,
        .reserve = reserve,
        .reserveProtocol = std::string(protocol),
    };
    const auto loaded = loadFromPath(journalPath());
    if (loaded.loaded()) {
        const bool sameReserve = loaded.record->reserve.has_value() &&
            loaded.record->reserveProtocol == protocol &&
            sameRetiredRole(*loaded.record->reserve, reserve) &&
            (loaded.record->reserve->interfaceId == 0U ||
                reserve.interfaceId == 0U ||
                loaded.record->reserve->interfaceId == reserve.interfaceId);
        if (sameReserve) next.activeProtocol = loaded.record->activeProtocol;
        const bool sameDrop = sameReserve &&
            loaded.record->operation ==
                WindowsWireGuardStandbyOperation::DropReserve &&
            loaded.record->idempotencyKey == idempotencyKey;
        if (loaded.record->idempotencyKey == idempotencyKey && !sameDrop)
            return WindowsWireGuardStandbyJournalError::Conflict;
        if (sameDrop && loaded.record->phase !=
                WindowsWireGuardStandbyJournalPhase::ProtectedTerminal) {
            return WindowsWireGuardStandbyJournalError::None;
        }
        const bool cancelPrepare = sameReserve &&
            loaded.record->operation ==
                WindowsWireGuardStandbyOperation::PrepareReserve &&
            (loaded.record->phase ==
                    WindowsWireGuardStandbyJournalPhase::ReservePreparing ||
                loaded.record->phase ==
                    WindowsWireGuardStandbyJournalPhase::ReserveReady ||
                loaded.record->phase ==
                    WindowsWireGuardStandbyJournalPhase::ProtectedTerminal);
        // A delivered cleanup failure is debt for this reserve. A later
        // request with its own key must still be able to finish it.
        const bool retryDrop = sameReserve &&
            loaded.record->operation == WindowsWireGuardStandbyOperation::DropReserve &&
            loaded.record->phase == WindowsWireGuardStandbyJournalPhase::ProtectedTerminal &&
            loaded.record->acknowledged;
        if (!reusableForNewOperation(*loaded.record) &&
            !cancelPrepare && !sameDrop && !retryDrop) {
            return WindowsWireGuardStandbyJournalError::Conflict;
        }
    } else if (!loaded.loaded() && loaded.error !=
        WindowsWireGuardStandbyJournalError::NotFound) {
        return loaded.error;
    }
    return saveToPath(journalPath(), next);
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::markDropApplied(
    const std::string& idempotencyKey)
{
    return updatePhase(
        rootDirectory_,
        journalPath(),
        idempotencyKey,
        WindowsWireGuardStandbyJournalPhase::DropPrepared,
        WindowsWireGuardStandbyJournalPhase::DropApplied);
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::preparePromotion(
    const std::string& idempotencyKey,
    const LocalAgentTunnelIdentity& active,
    const LocalAgentTunnelIdentity& reserve)
{
    return preparePromotionForProtocols(idempotencyKey, active, reserve,
        "wg_adaptive", "wg_adaptive");
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::preparePromotionForProtocols(
    const std::string& idempotencyKey,
    const LocalAgentTunnelIdentity& active,
    const LocalAgentTunnelIdentity& reserve,
    const std::string_view activeProtocol, const std::string_view reserveProtocol)
{
    if (!isCompatibleLocalAgentPromotionIdentityPair(
            active, reserve)) {
        return WindowsWireGuardStandbyJournalError::
            InvalidRecord;
    }
    if (!ensureProtectedDirectory(rootDirectory_)) {
        return WindowsWireGuardStandbyJournalError::
            StorageFailure;
    }
    JournalLock lock(rootDirectory_);
    if (!lock.locked()) {
        return WindowsWireGuardStandbyJournalError::
            StorageFailure;
    }
    WindowsWireGuardStandbyJournalRecord next{
        .operation = WindowsWireGuardStandbyOperation::Promote,
        .phase = WindowsWireGuardStandbyJournalPhase::Intent,
        .idempotencyKey = idempotencyKey,
        .active = active,
        .reserve = reserve,
        .activeProtocol = std::string(activeProtocol),
        .reserveProtocol = std::string(reserveProtocol),
    };
    if (!isValidWindowsWireGuardStandbyJournalRecord(next)) {
        return WindowsWireGuardStandbyJournalError::
            InvalidRecord;
    }
    const auto loaded = loadFromPath(journalPath());
    if (loaded.loaded()) {
        if (loaded.record->idempotencyKey == idempotencyKey && !sameOperation(*loaded.record, next))
            return WindowsWireGuardStandbyJournalError::Conflict;
        if (sameOperation(*loaded.record, next) &&
            loaded.record->phase == next.phase) {
            return WindowsWireGuardStandbyJournalError::None;
        }
        if (!reusableForNewOperation(*loaded.record) &&
            !(loaded.record->operation ==
                    WindowsWireGuardStandbyOperation::
                        PrepareReserve &&
                loaded.record->phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        ReserveReady &&
                loaded.record->activeProtocol == activeProtocol &&
                loaded.record->reserveProtocol == reserveProtocol &&
                loaded.record->reserve == reserve)) {
            return WindowsWireGuardStandbyJournalError::Conflict;
        }
    } else if (loaded.error !=
        WindowsWireGuardStandbyJournalError::NotFound) {
        return loaded.error;
    }
    return saveToPath(journalPath(), next);
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::markFreshnessVerified(
    const std::string& idempotencyKey)
{
    return updatePhase(
        rootDirectory_,
        journalPath(),
        idempotencyKey,
        WindowsWireGuardStandbyJournalPhase::Intent,
        WindowsWireGuardStandbyJournalPhase::FreshnessVerified);
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::markOldSuspended(
    const std::string& idempotencyKey)
{
    return updatePhase(
        rootDirectory_,
        journalPath(),
        idempotencyKey,
        WindowsWireGuardStandbyJournalPhase::FreshnessVerified,
        WindowsWireGuardStandbyJournalPhase::OldSuspended);
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::markReserveCommitted(
    const std::string& idempotencyKey)
{
    return updatePhase(
        rootDirectory_,
        journalPath(),
        idempotencyKey,
        WindowsWireGuardStandbyJournalPhase::OldSuspended,
        WindowsWireGuardStandbyJournalPhase::ReserveCommitted);
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::markActivePublished(
    const std::string& idempotencyKey)
{
    return updatePhase(
        rootDirectory_,
        journalPath(),
        idempotencyKey,
        WindowsWireGuardStandbyJournalPhase::ReserveCommitted,
        WindowsWireGuardStandbyJournalPhase::ActivePublished);
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::markOldDestroyed(
    const std::string& idempotencyKey)
{
    return updatePhase(
        rootDirectory_,
        journalPath(),
        idempotencyKey,
        WindowsWireGuardStandbyJournalPhase::ActivePublished,
        WindowsWireGuardStandbyJournalPhase::OldDestroyed);
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::markProtectedTerminal(
    const std::string& idempotencyKey,
    const LocalAgentSessionError result,
    const VpnAdapterError adapterError)
{
    if (result == LocalAgentSessionError::None) {
        return WindowsWireGuardStandbyJournalError::
            InvalidRecord;
    }
    return mutateRecord(
        rootDirectory_,
        journalPath(),
        [&](WindowsWireGuardStandbyJournalRecord& record) {
            if (record.idempotencyKey != idempotencyKey ||
                terminal(record.phase)) {
                return RecordMutationResult{
                    .error =
                        WindowsWireGuardStandbyJournalError::
                            Conflict};
            }
            record.phase =
                WindowsWireGuardStandbyJournalPhase::
                    ProtectedTerminal;
            record.result = result;
            record.adapterError = adapterError;
            record.protectedTerminal = true;
            return RecordMutationResult{.save = true};
        });
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::markRolledBack(
    const std::string& idempotencyKey,
    const bool oldActiveRetained,
    const LocalAgentSessionError result,
    const VpnAdapterError adapterError)
{
    if (result == LocalAgentSessionError::None) {
        return WindowsWireGuardStandbyJournalError::InvalidRecord;
    }
    return mutateRecord(
        rootDirectory_,
        journalPath(),
        [&](WindowsWireGuardStandbyJournalRecord& record) {
            if (record.idempotencyKey != idempotencyKey ||
                terminal(record.phase)) {
                return RecordMutationResult{
                    .error =
                        WindowsWireGuardStandbyJournalError::
                            Conflict};
            }
            record.phase =
                WindowsWireGuardStandbyJournalPhase::RolledBack;
            record.result = result;
            record.adapterError = adapterError;
            record.oldActiveRetained = oldActiveRetained;
            return RecordMutationResult{.save = true};
        });
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::markAcknowledged(
    const std::string& idempotencyKey)
{
    return mutateRecord(
        rootDirectory_,
        journalPath(),
        [&](WindowsWireGuardStandbyJournalRecord& record) {
            if (record.idempotencyKey != idempotencyKey) {
                return RecordMutationResult{
                    .error =
                        WindowsWireGuardStandbyJournalError::
                            Conflict};
            }
            if (record.acknowledged) {
                return RecordMutationResult{};
            }
            if (record.operation ==
                    WindowsWireGuardStandbyOperation::
                        PrepareReserve &&
                (record.phase ==
                        WindowsWireGuardStandbyJournalPhase::
                            ReservePreparing ||
                    record.phase ==
                        WindowsWireGuardStandbyJournalPhase::
                            ReserveReady)) {
                record.acknowledged = true;
                return RecordMutationResult{.save = true};
            }
            if (record.phase ==
                WindowsWireGuardStandbyJournalPhase::
                    Acknowledged) {
                record.acknowledged = true;
                return RecordMutationResult{.save = true};
            }
            if (record.phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        ProtectedTerminal ||
                record.phase ==
                    WindowsWireGuardStandbyJournalPhase::
                        RolledBack) {
                record.acknowledged = true;
                return RecordMutationResult{.save = true};
            }
            if (record.operation ==
                    WindowsWireGuardStandbyOperation::Promote &&
                record.phase !=
                    WindowsWireGuardStandbyJournalPhase::
                        OldDestroyed &&
                record.phase !=
                    WindowsWireGuardStandbyJournalPhase::
                        ProtectedTerminal &&
                record.phase !=
                    WindowsWireGuardStandbyJournalPhase::
                        RolledBack) {
                return RecordMutationResult{
                    .error =
                        WindowsWireGuardStandbyJournalError::
                            InvalidTransition};
            }
            if (record.operation ==
                    WindowsWireGuardStandbyOperation::
                        DropReserve &&
                record.phase !=
                    WindowsWireGuardStandbyJournalPhase::
                        DropApplied &&
                record.phase !=
                    WindowsWireGuardStandbyJournalPhase::
                        ProtectedTerminal &&
                record.phase !=
                    WindowsWireGuardStandbyJournalPhase::
                        RolledBack) {
                return RecordMutationResult{
                    .error =
                        WindowsWireGuardStandbyJournalError::
                            InvalidTransition};
            }
            if (record.operation ==
                WindowsWireGuardStandbyOperation::
                    PrepareReserve) {
                // A prepare receipt never completes runtime cleanup/promotion work.
                return RecordMutationResult{};
            }
            record.phase =
                WindowsWireGuardStandbyJournalPhase::
                    Acknowledged;
            record.acknowledged = true;
            return RecordMutationResult{.save = true};
        });
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::markRecoveredAfterCleanup()
{
    return finalizeCleanupForDowngrade(rootDirectory_);
}

WindowsWireGuardStandbyJournalError
WindowsWireGuardStandbyJournal::finalizeCleanupForDowngrade(
    const std::filesystem::path& rootDirectory)
{
    if (!ensureProtectedDirectory(rootDirectory)) {
        return WindowsWireGuardStandbyJournalError::
            StorageFailure;
    }
    JournalLock lock(rootDirectory);
    if (!lock.locked()) {
        return WindowsWireGuardStandbyJournalError::
            StorageFailure;
    }
    const auto path =
        rootDirectory / "wireguard-standby-journal.v1";
    const auto loaded = loadFromPath(path);
    if (loaded.error ==
        WindowsWireGuardStandbyJournalError::NotFound) {
        return WindowsWireGuardStandbyJournalError::None;
    }
    if (!loaded.loaded()) {
        return loaded.error;
    }
    if (!DeleteFileW(path.c_str()) &&
        GetLastError() != ERROR_FILE_NOT_FOUND) {
        return WindowsWireGuardStandbyJournalError::
            StorageFailure;
    }
    return WindowsWireGuardStandbyJournalError::None;
}

} // namespace devour::agent

#endif
