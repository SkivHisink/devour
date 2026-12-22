#include "agent/windows/WindowsStageProfileJournal.h"
#include "agent/windows/WindowsClientUsersPolicy.h"
#include "agent/windows/WindowsProtectionStateFileIo.h"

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
#include <map>
#include <memory>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <system_error>
#include <utility>
#include <vector>

namespace devour::agent {
namespace {

constexpr std::array<std::uint8_t, 8> RecordMagic{
    'R', 'B', 'S', 'J', '0', '0', '0', '3',
};
constexpr std::array<std::uint8_t, 8> LocalSourceRecordMagic{
    'R', 'B', 'S', 'J', '0', '0', '0', '4',
};
constexpr std::array<std::uint8_t, 8> ProfileHistoryMagic{
    'R', 'B', 'S', 'J', '0', '0', '0', '5',
};
constexpr std::array<std::uint8_t, 8> SameBootRecordMagic{
    'R', 'B', 'S', 'J', '0', '0', '0', '2',
};
constexpr std::array<std::uint8_t, 8> LegacyRecordMagic{
    'R', 'B', 'S', 'J', '0', '0', '0', '1',
};
constexpr std::size_t MaximumRootPathCharacters = 240U;
// How far the stored high water may trail elapsed time within one boot.
constexpr std::uint64_t ValidityAnchorIntervalSeconds = 30U;
constexpr std::uintmax_t MaximumRecordBytes =
    MaximumAgentRequestBytes + 4096U;
constexpr std::uintmax_t MaximumSourceJournalBytes =
    2U * MaximumRecordBytes + 64U;
constexpr std::size_t ChecksumBytes = 32U;
constexpr std::size_t MaximumBootIdBytes = 64U;
constexpr std::size_t MaximumRetiredProfiles = 64U;
constexpr std::size_t ProfileHistoryRowBytes = 32U + 2U * sizeof(std::uint64_t);
constexpr std::uintmax_t MaximumJournalBytes = MaximumSourceJournalBytes +
    ProfileHistoryMagic.size() + 8U + MaximumRetiredProfiles * ProfileHistoryRowBytes + ChecksumBytes;

struct ProfileFloor {
    std::uint64_t version{};
    std::uint64_t epoch{};
};

using ProfileHistory = std::map<LocalAgentPayloadDigest, ProfileFloor>;

[[nodiscard]] ProfileFloor profileFloor(const StageProfileRequest& request) noexcept
{
    return {request.manifestVersion, request.validity ? request.validity->epoch : 0U};
}

[[nodiscard]] bool validAnchor(const ProfileValidityClockSample& anchor)
{
    return isValidProfileValidityClockSample(anchor);
}

StageProfileJournalError adoptSameBootAcceptance(StageProfileJournalRecord& record,
    const std::shared_ptr<IProfileValidityClock>& clock)
{
    if (record.legacyRetired || record.validityAcceptancePolicy || !record.request.validity ||
        !record.validityAnchor || record.phase == StageProfileJournalPhase::Prepared ||
        record.result != LocalAgentError::None || record.validityFailure != LocalAgentSessionError::None)
        return StageProfileJournalError::InvalidRecord;
    // Older accepted state may be adopted only while its original boot proof
    // is still strictly verifiable. A plausible wall clock on another boot is
    // insufficient, even if the old operation reported success.
    ProfileValidityLease accepted(clock);
    if (accepted.restore(record.request.validity, *record.validityAnchor) != LocalAgentSessionError::None)
        return StageProfileJournalError::InvalidRecord;
    const auto checkpoint = accepted.checkpoint();
    if (!checkpoint) return StageProfileJournalError::InvalidRecord;
    const auto verified = clock->verifyAcceptedIssuance(checkpoint->bootId,
        record.request.validity->bootElapsedMilliseconds, record.request.validity->bootSessionId);
    if (!verified) return StageProfileJournalError::StorageFailure;
    if (!*verified) return StageProfileJournalError::InvalidRecord;
    record.validityAnchor = checkpoint;
    record.validityAcceptancePolicy = ProfileValidityAcceptancePolicy{
        .originalOfflineUsableUntilUnixSeconds = record.request.validity->offlineUsableUntilUnixSeconds,
        .originalBootId = checkpoint->bootId};
    return StageProfileJournalError::None;
}

[[nodiscard]] bool validValidityFailure(const LocalAgentSessionError failure)
{
    return failure == LocalAgentSessionError::None ||
        failure == LocalAgentSessionError::ProfileExpired ||
        failure == LocalAgentSessionError::ClockUntrusted;
}

void appendU64(std::vector<std::uint8_t>& bytes, const std::uint64_t value)
{
    for (std::size_t index = 0U; index < 8U; ++index) {
        bytes.push_back(static_cast<std::uint8_t>(
            value >> ((7U - index) * 8U)));
    }
}

[[nodiscard]] bool readU64(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset,
    std::uint64_t& value)
{
    if (offset > bytes.size() || bytes.size() - offset < 8U) {
        return false;
    }
    value = 0U;
    for (std::size_t index = 0U; index < 8U; ++index) {
        value = (value << 8U) | bytes[offset++];
    }
    return true;
}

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
            rootDirectory / ".stage-profile-journal.lock";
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
            rootDirectory / ".stage-profile-journal.lock";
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
        static_cast<std::uint8_t>((value >> 8U) & 0xffU));
    destination.push_back(
        static_cast<std::uint8_t>(value & 0xffU));
}

void appendU32(
    std::vector<std::uint8_t>& destination,
    const std::uint32_t value)
{
    for (int shift = 24; shift >= 0; shift -= 8) {
        destination.push_back(static_cast<std::uint8_t>(
            (value >> static_cast<unsigned int>(shift)) &
            0xffU));
    }
}

[[nodiscard]] bool readU16(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset,
    std::uint16_t& value)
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

[[nodiscard]] bool readU32(
    const std::span<const std::uint8_t> bytes,
    std::size_t& offset,
    std::uint32_t& value)
{
    if (offset > bytes.size() ||
        bytes.size() - offset < 4U) {
        return false;
    }
    value = 0U;
    for (std::size_t index = 0U; index < 4U; ++index) {
        value = static_cast<std::uint32_t>(
            (value << 8U) | bytes[offset + index]);
    }
    offset += 4U;
    return true;
}

[[nodiscard]] bool recordMatches(
    const StageProfileJournalRecord& record,
    const std::string& idempotencyKey,
    const LocalAgentPayloadDigest& payloadDigest) noexcept
{
    return record.idempotencyKey == idempotencyKey &&
        CRYPTO_memcmp(
            record.payloadDigest.data(),
            payloadDigest.data(),
            payloadDigest.size()) == 0;
}

[[nodiscard]] std::optional<std::vector<std::uint8_t>>
serializeRecord(const StageProfileJournalRecord& record)
{
    if (record.legacyRetired || record.request.validity.has_value() !=
            record.validityAnchor.has_value() ||
        !validValidityFailure(record.validityFailure) ||
        (!record.request.validity.has_value() &&
            record.validityFailure != LocalAgentSessionError::None) ||
        (record.validityAnchor.has_value() &&
            !validAnchor(*record.validityAnchor)) ||
        (record.validityAcceptancePolicy &&
            (!record.request.validity || record.phase == StageProfileJournalPhase::Prepared ||
             record.result != LocalAgentError::None ||
             !isValidProfileValidityAcceptancePolicy(*record.validityAcceptancePolicy, *record.request.validity)))) {
        return std::nullopt;
    }
    if (record.idempotencyKey.empty() ||
        record.idempotencyKey.size() > 128U ||
        record.idempotencyKey !=
            stageProfileIdempotencyKey(record.request)) {
        return std::nullopt;
    }
    const auto computedDigest =
        stageProfilePayloadDigest(record.request);
    if (!computedDigest.has_value() ||
        CRYPTO_memcmp(
            computedDigest->data(),
            record.payloadDigest.data(),
            record.payloadDigest.size()) != 0) {
        return std::nullopt;
    }
    const auto payload =
        encodeStageProfilePayload(record.request);
    if (payload.empty() ||
        payload.size() > MaximumAgentRequestBytes ||
        payload.size() >
            (std::numeric_limits<std::uint32_t>::max)()) {
        return std::nullopt;
    }

    const auto phase =
        static_cast<std::uint8_t>(record.phase);
    const auto result =
        static_cast<std::uint8_t>(record.result);
    if (phase <
            static_cast<std::uint8_t>(
                StageProfileJournalPhase::Prepared) ||
        phase >
            static_cast<std::uint8_t>(
                StageProfileJournalPhase::Acknowledged) ||
        result >
            static_cast<std::uint8_t>(
                LocalAgentError::ProfileNotYetValid) ||
        (record.phase ==
                StageProfileJournalPhase::Prepared &&
            record.result != LocalAgentError::Rejected)) {
        return std::nullopt;
    }

    std::vector<std::uint8_t> serialized;
    serialized.reserve(
        RecordMagic.size() + 4U +
        record.payloadDigest.size() + 2U + 4U +
        record.idempotencyKey.size() + payload.size() +
        ChecksumBytes);
    serialized.insert(
        serialized.end(), RecordMagic.begin(), RecordMagic.end());
    serialized.push_back(phase);
    serialized.push_back(result);
    serialized.push_back(record.validityAnchor.has_value() ? 1U : 0U);
    serialized.push_back(static_cast<std::uint8_t>(record.validityFailure));
    serialized.insert(
        serialized.end(),
        record.payloadDigest.begin(),
        record.payloadDigest.end());
    appendU16(
        serialized,
        static_cast<std::uint16_t>(
            record.idempotencyKey.size()));
    appendU32(
        serialized,
        static_cast<std::uint32_t>(payload.size()));
    serialized.push_back(record.validityAcceptancePolicy
        ? static_cast<std::uint8_t>(record.validityAcceptancePolicy->version) : 0U);
    appendU64(serialized, record.validityAcceptancePolicy
        ? record.validityAcceptancePolicy->originalOfflineUsableUntilUnixSeconds : 0U);
    appendU16(serialized, record.validityAcceptancePolicy ?
        static_cast<std::uint16_t>(record.validityAcceptancePolicy->originalBootId.size()) : 0U);
    if (record.validityAcceptancePolicy)
        serialized.insert(serialized.end(), record.validityAcceptancePolicy->originalBootId.begin(),
            record.validityAcceptancePolicy->originalBootId.end());
    if (record.validityAnchor.has_value()) {
        const auto& anchor = *record.validityAnchor;
        appendU64(serialized, anchor.wallUnixSeconds);
        appendU64(serialized, anchor.elapsedMilliseconds);
        appendU16(serialized, static_cast<std::uint16_t>(anchor.bootId.size()));
        serialized.insert(serialized.end(), anchor.bootId.begin(), anchor.bootId.end());
    }
    serialized.insert(
        serialized.end(),
        record.idempotencyKey.begin(),
        record.idempotencyKey.end());
    serialized.insert(
        serialized.end(), payload.begin(), payload.end());

    const std::string_view authenticated(
        reinterpret_cast<const char*>(serialized.data()),
        serialized.size());
    const auto checksum = profile::sha256(authenticated);
    if (!checksum.has_value()) {
        return std::nullopt;
    }
    serialized.insert(
        serialized.end(), checksum->begin(), checksum->end());
    return serialized;
}

[[nodiscard]] StageProfileJournalLoad parseRecord(
    const std::span<const std::uint8_t> serialized)
{
    constexpr std::size_t FixedBytes =
        RecordMagic.size() + 4U +
        LocalAgentPayloadDigest{}.size() + 2U + 4U +
        ChecksumBytes;
    if (serialized.size() < FixedBytes ||
        serialized.size() > MaximumRecordBytes) {
        return {
            .error =
                StageProfileJournalError::InvalidRecord,
        };
    }
    const bool legacy = std::ranges::equal(
        LegacyRecordMagic, serialized.first(LegacyRecordMagic.size()));
    const bool sameBootOnly = std::ranges::equal(
        SameBootRecordMagic, serialized.first(SameBootRecordMagic.size()));
    if (!legacy && !sameBootOnly && !std::ranges::equal(
            RecordMagic, serialized.first(RecordMagic.size()))) {
        return {.error = StageProfileJournalError::InvalidRecord};
    }
    const auto content =
        serialized.first(serialized.size() - ChecksumBytes);
    const auto expectedChecksum =
        serialized.last(ChecksumBytes);
    const std::string_view authenticated(
        reinterpret_cast<const char*>(content.data()),
        content.size());
    const auto actualChecksum = profile::sha256(authenticated);
    if (!actualChecksum.has_value() ||
        CRYPTO_memcmp(
            actualChecksum->data(),
            expectedChecksum.data(),
            ChecksumBytes) != 0) {
        return {
            .error =
                StageProfileJournalError::InvalidRecord,
        };
    }

    std::size_t offset = RecordMagic.size();
    const std::uint8_t phase = serialized[offset++];
    const std::uint8_t result = serialized[offset++];
    const std::uint8_t anchorPresent = serialized[offset++];
    const auto validityFailure = static_cast<LocalAgentSessionError>(serialized[offset++]);
    if ((legacy && (anchorPresent != 0U ||
            validityFailure != LocalAgentSessionError::None ||
            (result != static_cast<std::uint8_t>(LocalAgentError::None) &&
                result != static_cast<std::uint8_t>(LocalAgentError::Rejected)))) ||
        anchorPresent > 1U ||
        !validValidityFailure(validityFailure) ||
        (anchorPresent == 0U && validityFailure != LocalAgentSessionError::None) ||
        phase <
            static_cast<std::uint8_t>(
                StageProfileJournalPhase::Prepared) ||
        phase >
            static_cast<std::uint8_t>(
                StageProfileJournalPhase::Acknowledged) ||
        result >
            static_cast<std::uint8_t>(
                LocalAgentError::ProfileNotYetValid)) {
        return {
            .error =
                StageProfileJournalError::InvalidRecord,
        };
    }

    LocalAgentPayloadDigest digest{};
    if (content.size() - offset < digest.size()) {
        return {
            .error =
                StageProfileJournalError::InvalidRecord,
        };
    }
    std::copy_n(
        content.begin() +
            static_cast<std::ptrdiff_t>(offset),
        digest.size(),
        digest.begin());
    offset += digest.size();

    std::uint16_t keyBytes = 0U;
    std::uint32_t payloadBytes = 0U;
    if (!readU16(content, offset, keyBytes) ||
        !readU32(content, offset, payloadBytes) ||
        keyBytes == 0U || keyBytes > 128U ||
        payloadBytes == 0U ||
        payloadBytes > MaximumAgentRequestBytes ||
        offset > content.size()) {
        return {
            .error = StageProfileJournalError::InvalidRecord,
        };
    }
    std::optional<ProfileValidityAcceptancePolicy> acceptancePolicy;
    if (!legacy && !sameBootOnly) {
        if (offset >= content.size()) return {.error = StageProfileJournalError::InvalidRecord};
        const auto policyVersion = content[offset++];
        std::uint64_t originalDeadline = 0U;
        std::uint16_t originalBootBytes = 0U;
        if (!readU64(content, offset, originalDeadline) || !readU16(content, offset, originalBootBytes) ||
            policyVersion > 1U || (policyVersion == 0U && (originalDeadline != 0U || originalBootBytes != 0U)) ||
            (policyVersion != 0U && originalBootBytes != MaximumBootIdBytes) ||
            offset > content.size() || originalBootBytes > content.size() - offset)
            return {.error = StageProfileJournalError::InvalidRecord};
        if (policyVersion != 0U) acceptancePolicy = ProfileValidityAcceptancePolicy{
            .version = policyVersion, .originalOfflineUsableUntilUnixSeconds = originalDeadline,
            .originalBootId = std::string(reinterpret_cast<const char*>(content.data() + offset), originalBootBytes)};
        offset += originalBootBytes;
    }
    std::optional<ProfileValidityClockSample> validityAnchor;
    if (anchorPresent != 0U) {
        ProfileValidityClockSample anchor;
        std::uint16_t bootIdBytes = 0U;
        if (!readU64(content, offset, anchor.wallUnixSeconds) ||
            !readU64(content, offset, anchor.elapsedMilliseconds) ||
            !readU16(content, offset, bootIdBytes) ||
            bootIdBytes == 0U || bootIdBytes > MaximumBootIdBytes ||
            offset > content.size() || content.size() - offset < bootIdBytes) {
            return {.error = StageProfileJournalError::InvalidRecord};
        }
        anchor.bootId.assign(
            reinterpret_cast<const char*>(content.data() + offset), bootIdBytes);
        offset += bootIdBytes;
        if (!validAnchor(anchor)) {
            return {.error = StageProfileJournalError::InvalidRecord};
        }
        validityAnchor = std::move(anchor);
    }
    if (content.size() - offset !=
            static_cast<std::size_t>(keyBytes) +
                static_cast<std::size_t>(payloadBytes)) {
        return {
            .error =
                StageProfileJournalError::InvalidRecord,
        };
    }
    std::string idempotencyKey(
        reinterpret_cast<const char*>(
            content.data() + offset),
        keyBytes);
    offset += keyBytes;
    LocalAgentWireBytes payload(
        content.begin() +
            static_cast<std::ptrdiff_t>(offset),
        content.end());
    if (legacy) {
        // The v5 payload is an exact canonical six-field array. Validate its
        // unchanged metadata/candidate grammar through a LOCAL copy only; do
        // not make the v6 wire decoder accept v5 or reuse its ciphertext/AAD.
        const auto originalDigest = profile::sha256(std::string_view(
            reinterpret_cast<const char*>(payload.data()), payload.size()));
        if (payload.front() != 0x86U || !originalDigest.has_value() ||
            CRYPTO_memcmp(originalDigest->data(), digest.data(), digest.size()) != 0) {
            return {.error = StageProfileJournalError::InvalidRecord};
        }
        payload.front() = 0x87U;
        payload.push_back(0xf6U); // schema1 has no validity; validation only
        auto validated = decodeStageProfilePayload(payload);
        if (!validated.decoded() || validated.value->validity.has_value() ||
            idempotencyKey != stageProfileIdempotencyKey(*validated.value) ||
            (phase == static_cast<std::uint8_t>(StageProfileJournalPhase::Prepared) &&
                result != static_cast<std::uint8_t>(LocalAgentError::Rejected))) {
            return {.error = StageProfileJournalError::InvalidRecord};
        }
        // No legacy envelope escapes this parser. The disk bytes, including
        // the old phase/result and original digest, remain untouched until a
        // newly authenticated higher schema2 version atomically replaces them.
        validated.value->candidates.clear();
        return {
            .record = StageProfileJournalRecord{
                .phase = StageProfileJournalPhase::Acknowledged,
                .result = LocalAgentError::ProfileExpired,
                .idempotencyKey = std::move(idempotencyKey),
                .payloadDigest = digest,
                .request = std::move(*validated.value),
                .legacyRetired = true,
            },
        };
    }
    auto request = decodeStageProfilePayload(payload);
    if (!request.decoded() ||
        request.value->validity.has_value() != validityAnchor.has_value() ||
        idempotencyKey !=
            stageProfileIdempotencyKey(*request.value)) {
        return {
            .error =
                StageProfileJournalError::InvalidRecord,
        };
    }
    const auto computedDigest =
        stageProfilePayloadDigest(*request.value);
    if (!computedDigest.has_value() ||
        CRYPTO_memcmp(
            computedDigest->data(),
            digest.data(),
            digest.size()) != 0) {
        return {
            .error =
                StageProfileJournalError::InvalidRecord,
        };
    }
    const auto parsedPhase =
        static_cast<StageProfileJournalPhase>(phase);
    const auto parsedResult =
        static_cast<LocalAgentError>(result);
    if (acceptancePolicy &&
        (!request.value->validity || parsedPhase == StageProfileJournalPhase::Prepared ||
         parsedResult != LocalAgentError::None ||
         !isValidProfileValidityAcceptancePolicy(*acceptancePolicy, *request.value->validity)))
        return {.error = StageProfileJournalError::InvalidRecord};
    if (parsedPhase ==
            StageProfileJournalPhase::Prepared &&
        parsedResult != LocalAgentError::Rejected) {
        return {
            .error =
                StageProfileJournalError::InvalidRecord,
        };
    }
    return {
        .record =
            StageProfileJournalRecord{
                .phase = parsedPhase,
                .result = parsedResult,
                .idempotencyKey =
                    std::move(idempotencyKey),
                .payloadDigest = digest,
                .request = std::move(*request.value),
                .validityAnchor = std::move(validityAnchor),
                .validityFailure = validityFailure,
                .validityAcceptancePolicy = acceptancePolicy,
            },
        .error = StageProfileJournalError::None,
    };
}

// The outer record keeps the high-water marks of displaced managed profiles.
// The inner local-source record retains the full current managed floor because
// reselecting it must reuse the original validity anchor and terminal state.
[[nodiscard]] StageProfileJournalLoad parseJournal(
    std::span<const std::uint8_t> bytes,
    std::vector<std::uint8_t>* managedFloor,
    std::vector<std::uint8_t>* activeRecord,
    ProfileHistory* history)
{
    if (managedFloor) managedFloor->clear();
    if (activeRecord) activeRecord->clear();
    if (history) history->clear();
    if (bytes.size() >= ProfileHistoryMagic.size() &&
        std::ranges::equal(ProfileHistoryMagic, bytes.first(ProfileHistoryMagic.size()))) {
        if (bytes.size() < ProfileHistoryMagic.size() + 8U + ChecksumBytes ||
            bytes.size() > MaximumJournalBytes)
            return {.error = StageProfileJournalError::InvalidRecord};
        const auto content = bytes.first(bytes.size() - ChecksumBytes);
        const auto checksum = profile::sha256(std::string_view(
            reinterpret_cast<const char*>(content.data()), content.size()));
        if (!checksum || CRYPTO_memcmp(checksum->data(), bytes.last(ChecksumBytes).data(), ChecksumBytes) != 0)
            return {.error = StageProfileJournalError::InvalidRecord};

        std::size_t offset = ProfileHistoryMagic.size();
        std::uint32_t sourceBytes = 0U;
        std::uint32_t count = 0U;
        if (!readU32(content, offset, sourceBytes) || !readU32(content, offset, count) ||
            sourceBytes == 0U || sourceBytes > MaximumSourceJournalBytes ||
            count == 0U || count > MaximumRetiredProfiles ||
            content.size() - offset != sourceBytes + count * ProfileHistoryRowBytes)
            return {.error = StageProfileJournalError::InvalidRecord};
        bytes = content.subspan(offset, sourceBytes);
        offset += sourceBytes;
        ProfileHistory parsed;
        for (std::uint32_t index = 0; index < count; ++index) {
            LocalAgentPayloadDigest key{};
            std::ranges::copy(content.subspan(offset, key.size()), key.begin());
            offset += key.size();
            ProfileFloor floor;
            if (!readU64(content, offset, floor.version) || !readU64(content, offset, floor.epoch) ||
                floor.version == 0U || !parsed.emplace(key, floor).second)
                return {.error = StageProfileJournalError::InvalidRecord};
        }
        if (history) *history = std::move(parsed);
    }
    if (bytes.size() < LocalSourceRecordMagic.size() ||
        !std::ranges::equal(LocalSourceRecordMagic, bytes.first(LocalSourceRecordMagic.size()))) {
        auto parsed = parseRecord(bytes);
        if (parsed.loaded() && parsed.record->request.localKeySource)
            return {.error = StageProfileJournalError::InvalidRecord};
        if (parsed.loaded() && activeRecord) activeRecord->assign(bytes.begin(), bytes.end());
        return parsed;
    }
    constexpr auto headerBytes = LocalSourceRecordMagic.size() + 8U;
    if (bytes.size() < headerBytes + ChecksumBytes || bytes.size() > MaximumSourceJournalBytes)
        return {.error = StageProfileJournalError::InvalidRecord};
    const auto content = bytes.first(bytes.size() - ChecksumBytes);
    const auto checksum = profile::sha256(std::string_view(
        reinterpret_cast<const char*>(content.data()), content.size()));
    if (!checksum || CRYPTO_memcmp(checksum->data(), bytes.last(ChecksumBytes).data(), ChecksumBytes) != 0)
        return {.error = StageProfileJournalError::InvalidRecord};
    std::size_t offset = LocalSourceRecordMagic.size();
    std::uint32_t activeBytes = 0U;
    std::uint32_t floorBytes = 0U;
    if (!readU32(content, offset, activeBytes) || !readU32(content, offset, floorBytes) ||
        activeBytes == 0U || activeBytes > MaximumRecordBytes || floorBytes > MaximumRecordBytes ||
        content.size() - offset != static_cast<std::size_t>(activeBytes) + floorBytes)
        return {.error = StageProfileJournalError::InvalidRecord};
    const auto active = content.subspan(offset, activeBytes);
    auto parsed = parseRecord(active);
    if (!parsed.loaded() || !parsed.record->request.localKeySource || parsed.record->legacyRetired)
        return {.error = StageProfileJournalError::InvalidRecord};
    offset += activeBytes;
    const auto floor = content.subspan(offset, floorBytes);
    if (!floor.empty()) {
        const auto checkedFloor = parseRecord(floor);
        if (!checkedFloor.loaded() || checkedFloor.record->request.localKeySource)
            return {.error = StageProfileJournalError::InvalidRecord};
    }
    if (managedFloor) managedFloor->assign(floor.begin(), floor.end());
    if (activeRecord) activeRecord->assign(active.begin(), active.end());
    return parsed;
}

[[nodiscard]] StageProfileJournalLoad loadFromPath(
    const std::filesystem::path& path, const bool readOnly = false,
    std::vector<std::uint8_t>* managedFloor = nullptr,
    std::vector<std::uint8_t>* activeRecord = nullptr,
    ProfileHistory* history = nullptr)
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
                ? StageProfileJournalError::NotFound
                : StageProfileJournalError::StorageFailure,
        };
    }
    if (machine ? (!parent || !validWindowsPrivateHandle(handle.get(), false, true)) : !windowsCurrentUserStateHandleOwned(handle.get(), false))
        return {.error = StageProfileJournalError::StorageFailure};
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(handle.get(), &size) ||
        size.QuadPart <= 0 ||
        static_cast<std::uint64_t>(size.QuadPart) >
            MaximumJournalBytes ||
        static_cast<std::uint64_t>(size.QuadPart) >
            static_cast<std::uint64_t>(
                (std::numeric_limits<DWORD>::max)())) {
        return {
            .error =
                StageProfileJournalError::InvalidRecord,
        };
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
                StageProfileJournalError::StorageFailure,
        };
    }
    auto parsed = parseJournal(bytes, managedFloor, activeRecord, history);
    if (parsed.loaded() && !readOnly && (machine ? !recoverWindowsInheritedPrivateHandle(handle.get(), false, true) : !applyProtectedDacl(path,false)))
        return {.error = StageProfileJournalError::StorageFailure};
    return parsed;
}

[[nodiscard]] StageProfileJournalError saveToPath(
    const std::filesystem::path& path,
    const StageProfileJournalRecord& record,
    const std::vector<std::uint8_t>* explicitManagedFloor = nullptr,
    const ProfileHistory* explicitHistory = nullptr)
{
    auto bytes = serializeRecord(record);
    if (!bytes.has_value()) {
        return StageProfileJournalError::InvalidRecord;
    }
    std::vector<std::uint8_t> previousFloor;
    ProfileHistory previousHistory;
    const bool preserveManaged = record.request.localKeySource && !explicitManagedFloor;
    if (!explicitHistory || preserveManaged) {
        std::vector<std::uint8_t> active;
        const auto previous = loadFromPath(path, false,
            preserveManaged ? &previousFloor : nullptr, preserveManaged ? &active : nullptr, &previousHistory);
        if (previous.loaded()) {
            if (preserveManaged && !previous.record->request.localKeySource) previousFloor = std::move(active);
        } else if (previous.error != StageProfileJournalError::NotFound) {
            return previous.error;
        }
    }
    if (record.request.localKeySource) {
        const auto& floor = explicitManagedFloor ? *explicitManagedFloor : previousFloor;
        if (!floor.empty()) {
            const auto checked = parseRecord(floor);
            if (!checked.loaded() || checked.record->request.localKeySource)
                return StageProfileJournalError::InvalidRecord;
        }
        std::vector<std::uint8_t> wrapped(LocalSourceRecordMagic.begin(), LocalSourceRecordMagic.end());
        appendU32(wrapped, static_cast<std::uint32_t>(bytes->size()));
        appendU32(wrapped, static_cast<std::uint32_t>(floor.size()));
        wrapped.insert(wrapped.end(), bytes->begin(), bytes->end());
        wrapped.insert(wrapped.end(), floor.begin(), floor.end());
        const auto checksum = profile::sha256(std::string_view(
            reinterpret_cast<const char*>(wrapped.data()), wrapped.size()));
        if (!checksum) return StageProfileJournalError::StorageFailure;
        wrapped.insert(wrapped.end(), checksum->begin(), checksum->end());
        bytes = std::move(wrapped);
    }
    const auto& history = explicitHistory ? *explicitHistory : previousHistory;
    if (!history.empty()) {
        if (history.size() > MaximumRetiredProfiles) return StageProfileJournalError::StorageFailure;
        std::vector<std::uint8_t> wrapped(ProfileHistoryMagic.begin(), ProfileHistoryMagic.end());
        appendU32(wrapped, static_cast<std::uint32_t>(bytes->size()));
        appendU32(wrapped, static_cast<std::uint32_t>(history.size()));
        wrapped.insert(wrapped.end(), bytes->begin(), bytes->end());
        for (const auto& [key, floor] : history) {
            wrapped.insert(wrapped.end(), key.begin(), key.end());
            appendU64(wrapped, floor.version);
            appendU64(wrapped, floor.epoch);
        }
        const auto checksum = profile::sha256(std::string_view(
            reinterpret_cast<const char*>(wrapped.data()), wrapped.size()));
        if (!checksum) return StageProfileJournalError::StorageFailure;
        wrapped.insert(wrapped.end(), checksum->begin(), checksum->end());
        bytes = std::move(wrapped);
    }
    if ((windowsMachinePrivateStateRequired(path) ? !writeWindowsSystemPrivateBlobAtomic(path, *bytes) : (profile::storage::atomicWriteFile(path,*bytes)!=profile::storage::AtomicWriteError::None || !applyProtectedDacl(path,false)))) {
        return StageProfileJournalError::StorageFailure;
    }
    return StageProfileJournalError::None;
}

[[nodiscard]] bool samePayload(
    const StageProfileRequest& first,
    const StageProfileRequest& second)
{
    return encodeStageProfilePayload(first) ==
        encodeStageProfilePayload(second);
}

} // namespace

WindowsStageProfileJournal::WindowsStageProfileJournal(
    std::filesystem::path rootDirectory,
    std::shared_ptr<IProfileValidityClock> validityClock)
    : rootDirectory_(std::move(rootDirectory)),
      validityClock_(validityClock
          ? std::move(validityClock)
          : std::make_shared<SystemProfileValidityClock>())
{
    if (rootDirectory_.empty() ||
        !rootDirectory_.is_absolute() ||
        rootDirectory_.filename().empty() ||
        rootDirectory_.wstring().size() >
            MaximumRootPathCharacters) {
        throw std::invalid_argument(
            "invalid stage-journal configuration");
    }
}

StageProfileJournalLoad WindowsStageProfileJournal::load()
{
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) {
            return {
                .error =
                    StageProfileJournalError::StorageFailure,
            };
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return {
                .error =
                    StageProfileJournalError::StorageFailure,
            };
        }
        return loadFromPath(journalPath());
    } catch (...) {
        return {
            .error =
                StageProfileJournalError::StorageFailure,
        };
    }
}

StageProfileJournalLoad WindowsStageProfileJournal::loadReadOnly()
{
    try { return loadFromPath(journalPath(), true); }
    catch (...) { return {.error = StageProfileJournalError::StorageFailure}; }
}

StageProfileJournalLoad WindowsStageProfileJournal::loadManagedFloor()
{
    try {
        if (!ensureProtectedDirectory(rootDirectory_))
            return {.error = StageProfileJournalError::StorageFailure};
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) return {.error = StageProfileJournalError::StorageFailure};
        std::vector<std::uint8_t> floor;
        auto active = loadFromPath(journalPath(), false, &floor);
        if (!active.loaded() || !active.record->request.localKeySource) return active;
        return floor.empty() ? StageProfileJournalLoad{.error = StageProfileJournalError::NotFound} : parseRecord(floor);
    } catch (...) {
        return {.error = StageProfileJournalError::StorageFailure};
    }
}

StageProfileJournalError WindowsStageProfileJournal::importLegacyFrom(
    const std::filesystem::path& originalRoot)
{
    try {
        if (originalRoot == rootDirectory_ || !ensureProtectedDirectory(rootDirectory_))
            return StageProfileJournalError::StorageFailure;
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) return StageProfileJournalError::StorageFailure;
        WindowsStageProfileJournal original(originalRoot, validityClock_);
        ProfileHistory sourceHistory;
        std::vector<std::uint8_t> sourceManagedFloor;
        const auto source = loadFromPath(original.journalPath(), true,
            &sourceManagedFloor, nullptr, &sourceHistory);
        if (source.error == StageProfileJournalError::NotFound) return StageProfileJournalError::None;
        if (!source.loaded()) return source.error;
        const auto current = loadFromPath(journalPath());
        if (current.loaded()) {
            const auto& old = source.record->request;
            const auto& next = current.record->request;
            const auto epoch = [](const auto& request) { return request.validity ? request.validity->epoch : 0U; };
            if (next.profileId != old.profileId || next.deviceId != old.deviceId ||
                next.manifestVersion < old.manifestVersion || epoch(next) < epoch(old))
                return StageProfileJournalError::Conflict;
            if (next.manifestVersion == old.manifestVersion &&
                (!samePayload(next, old) || current.record->payloadDigest != source.record->payloadDigest))
                return StageProfileJournalError::Conflict;
            return StageProfileJournalError::None; // retain the higher scoped floor and terminal flags
        }
        if (current.error != StageProfileJournalError::NotFound) return current.error;
        const auto saved = saveToPath(journalPath(), *source.record, &sourceManagedFloor, &sourceHistory);
        if (saved != StageProfileJournalError::None) return saved;
        const auto checked = loadFromPath(journalPath());
        return checked.loaded() && checked.record->payloadDigest == source.record->payloadDigest &&
            checked.record->phase == source.record->phase && checked.record->validityFailure == source.record->validityFailure
            ? StageProfileJournalError::None : StageProfileJournalError::StorageFailure;
    } catch (...) { return StageProfileJournalError::StorageFailure; }
}

StageProfileJournalError WindowsStageProfileJournal::prepare(
    const std::string& idempotencyKey,
    const LocalAgentPayloadDigest& payloadDigest,
    const StageProfileRequest& request)
{
    return prepare(idempotencyKey, payloadDigest, request, false);
}

StageProfileJournalError WindowsStageProfileJournal::prepare(
    const std::string& idempotencyKey,
    const LocalAgentPayloadDigest& payloadDigest,
    const StageProfileRequest& request,
    const bool allowUnacknowledgedSupersession)
{
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) {
            return StageProfileJournalError::StorageFailure;
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return StageProfileJournalError::StorageFailure;
        }
        std::vector<std::uint8_t> managedFloor;
        ProfileHistory history;
        auto existing = loadFromPath(journalPath(), false, &managedFloor, nullptr, &history);
        const auto replayMatches = [&](const StageProfileJournalRecord& record) {
            return record.idempotencyKey == idempotencyKey &&
                sameStageProfileAuthority(record.request, request) &&
                (record.payloadDigest == payloadDigest ||
                    stageProfilePayloadDigest(request) == std::optional{payloadDigest});
        };
        const bool selectingManaged = existing.loaded() && existing.record->request.localKeySource &&
            !request.localKeySource;
        std::optional<StageProfileJournalRecord> activeLocal;
        if (existing.loaded() && existing.record->phase != StageProfileJournalPhase::Acknowledged &&
            !replayMatches(*existing.record) &&
            !allowUnacknowledgedSupersession)
            return StageProfileJournalError::Conflict;
        if (selectingManaged) {
            activeLocal = std::move(*existing.record);
            existing = managedFloor.empty()
                ? StageProfileJournalLoad{.error = StageProfileJournalError::NotFound}
                : parseRecord(managedFloor);
        } else if (existing.loaded() && !existing.record->request.localKeySource && request.localKeySource) {
            // Managed version/epoch numbers and local server revisions belong
            // to different authorities. saveToPath retains the managed bytes.
            existing = {.error = StageProfileJournalError::NotFound};
        }
        if (existing.loaded()) {
            if (existing.record->legacyRetired &&
                (request.profileId != existing.record->request.profileId ||
                    request.deviceId != existing.record->request.deviceId ||
                    request.manifestVersion <= existing.record->request.manifestVersion ||
                    !request.validity.has_value())) {
                return StageProfileJournalError::Conflict;
            }
            if (recordMatches(
                    *existing.record,
                    idempotencyKey,
                    payloadDigest) || replayMatches(*existing.record)) {
                if (!sameStageProfileAuthority(existing.record->request, request)) {
                    return StageProfileJournalError::Conflict;
                }
                if (existing.record->validityFailure != LocalAgentSessionError::None) {
                    return StageProfileJournalError::InvalidRecord;
                }
                if (selectingManaged && (existing.record->phase != StageProfileJournalPhase::Acknowledged ||
                        existing.record->result != LocalAgentError::None))
                    return StageProfileJournalError::InvalidTransition;
                if (request.validity.has_value()) {
                    ProfileValidityLease lease(validityClock_);
                    const auto failure = existing.record->validityAnchor.has_value()
                        ? lease.restore(request.validity, *existing.record->validityAnchor,
                            existing.record->validityAcceptancePolicy)
                        : LocalAgentSessionError::ClockUntrusted;
                    if (failure != LocalAgentSessionError::None) {
                        if (failure == LocalAgentSessionError::ProfileExpired ||
                            failure == LocalAgentSessionError::ClockUntrusted) {
                            existing.record->validityFailure = failure;
                            if (existing.record->phase == StageProfileJournalPhase::Prepared) {
                                existing.record->result = LocalAgentError::Rejected;
                            }
                            existing.record->phase = StageProfileJournalPhase::Acknowledged;
                            // A rejected managed reselect must leave the local
                            // source active while durably retiring its floor.
                            const auto updatedFloor = selectingManaged ? serializeRecord(*existing.record) : std::nullopt;
                            if (selectingManaged && !updatedFloor) return StageProfileJournalError::InvalidRecord;
                            const auto saved = selectingManaged
                                ? saveToPath(journalPath(), *activeLocal, &*updatedFloor)
                                : saveToPath(journalPath(), *existing.record);
                            if (saved != StageProfileJournalError::None) {
                                return saved;
                            }
                        }
                        return StageProfileJournalError::InvalidRecord;
                    }
                    if (!existing.record->validityAcceptancePolicy &&
                        existing.record->phase != StageProfileJournalPhase::Prepared &&
                        existing.record->result == LocalAgentError::None) {
                        const auto adopted = adoptSameBootAcceptance(*existing.record, validityClock_);
                        return adopted == StageProfileJournalError::None
                            ? saveToPath(journalPath(), *existing.record) : adopted;
                    }
                    if (existing.record->validityAcceptancePolicy) {
                        const auto checkpoint = lease.checkpoint();
                        if (!checkpoint) return StageProfileJournalError::InvalidRecord;
                        if (checkpoint->bootId != existing.record->validityAnchor->bootId ||
                            checkpoint->wallUnixSeconds > existing.record->validityAnchor->wallUnixSeconds) {
                            existing.record->validityAnchor = checkpoint;
                            return saveToPath(journalPath(), *existing.record);
                        }
                    }
                }
                return selectingManaged ? saveToPath(journalPath(), *existing.record) : StageProfileJournalError::None;
            }
            if (existing.record->phase !=
                StageProfileJournalPhase::Acknowledged) {
                const bool differentLocalServers = existing.record->request.localKeySource && request.localKeySource &&
                    existing.record->request.localKeySource != request.localKeySource;
                if (!allowUnacknowledgedSupersession ||
                    (!differentLocalServers && (existing.record->request.profileId != request.profileId ||
                        existing.record->request.deviceId != request.deviceId))) {
                    return StageProfileJournalError::Conflict;
                }
            }
            if (existing.record->request.profileId == request.profileId) {
                const auto previous = profileFloor(existing.record->request);
                const auto next = profileFloor(request);
                if (next.version <= previous.version || next.epoch < previous.epoch) {
                    return StageProfileJournalError::Conflict;
                }
            }
        } else if (
            existing.error != StageProfileJournalError::NotFound) {
            return existing.error;
        }

        ProfileValidityLease lease(validityClock_);
        if (lease.begin(request.validity) != LocalAgentSessionError::None ||
            lease.checkNewConnection() != LocalAgentSessionError::None) {
            return StageProfileJournalError::InvalidRecord;
        }
        if (!request.localKeySource) {
            // The manifest authority keys version and epoch by profile ID,
            // including across device enrollment and active source changes.
            const auto nextKey = profile::sha256(request.profileId);
            if (!nextKey) return StageProfileJournalError::StorageFailure;
            if (const auto retired = history.find(*nextKey); retired != history.end()) {
                const auto next = profileFloor(request);
                if (next.version <= retired->second.version || next.epoch < retired->second.epoch)
                    return StageProfileJournalError::Conflict;
                history.erase(retired);
            }
            if (existing.loaded() && existing.record->request.profileId != request.profileId) {
                const auto& previous = existing.record->request;
                const auto previousKey = profile::sha256(previous.profileId);
                if (!previousKey || history.size() >= MaximumRetiredProfiles)
                    return StageProfileJournalError::StorageFailure;
                if (!history.emplace(*previousKey, profileFloor(previous)).second)
                    return StageProfileJournalError::InvalidRecord;
            }
        }
        const StageProfileJournalRecord prepared{
            .phase = StageProfileJournalPhase::Prepared,
            .result = LocalAgentError::Rejected,
            .idempotencyKey = idempotencyKey,
            .payloadDigest = payloadDigest,
            .request =
                [&] {
                    auto payload =
                        encodeStageProfilePayload(request);
                    auto decoded =
                        decodeStageProfilePayload(payload);
                    if (!decoded.decoded()) {
                        throw std::invalid_argument(
                            "invalid stage request");
                    }
                    return std::move(*decoded.value);
                }(),
            .validityAnchor = lease.anchor(),
        };
        return saveToPath(journalPath(), prepared, nullptr, &history);
    } catch (const std::invalid_argument&) {
        return StageProfileJournalError::InvalidRecord;
    } catch (...) {
        return StageProfileJournalError::StorageFailure;
    }
}

StageProfileJournalError WindowsStageProfileJournal::abandon(
    const std::string& idempotencyKey,
    const LocalAgentPayloadDigest& payloadDigest,
    const LocalAgentError failure)
{
    if (failure == LocalAgentError::None) {
        return StageProfileJournalError::InvalidRecord;
    }
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) {
            return StageProfileJournalError::StorageFailure;
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return StageProfileJournalError::StorageFailure;
        }
        auto loaded = loadFromPath(journalPath());
        if (!loaded.loaded()) {
            return loaded.error == StageProfileJournalError::NotFound
                ? StageProfileJournalError::InvalidTransition : loaded.error;
        }
        auto& record = *loaded.record;
        if (!recordMatches(record, idempotencyKey, payloadDigest)) {
            return StageProfileJournalError::Conflict;
        }
        if (record.legacyRetired ||
            record.phase == StageProfileJournalPhase::Acknowledged) {
            return StageProfileJournalError::InvalidTransition;
        }
        record.phase = StageProfileJournalPhase::Acknowledged;
        record.result = failure;
        record.validityAcceptancePolicy.reset();
        return saveToPath(journalPath(), record);
    } catch (...) {
        return StageProfileJournalError::StorageFailure;
    }
}

StageProfileJournalError
WindowsStageProfileJournal::markApplied(
    const std::string& idempotencyKey,
    const LocalAgentPayloadDigest& payloadDigest,
    const LocalAgentError result)
{
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) {
            return StageProfileJournalError::StorageFailure;
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return StageProfileJournalError::StorageFailure;
        }
        auto loaded = loadFromPath(journalPath());
        if (!loaded.loaded()) {
            return loaded.error ==
                    StageProfileJournalError::NotFound
                ? StageProfileJournalError::InvalidTransition
                : loaded.error;
        }
        auto& record = *loaded.record;
        if (record.legacyRetired) {
            return StageProfileJournalError::InvalidTransition;
        }
        if (!recordMatches(
                record, idempotencyKey, payloadDigest)) {
            return StageProfileJournalError::Conflict;
        }
        if (record.phase ==
                StageProfileJournalPhase::Acknowledged ||
            record.phase == StageProfileJournalPhase::Applied) {
            if (record.result != result) return StageProfileJournalError::Conflict;
            if (result == LocalAgentError::None && record.request.validity && !record.validityAcceptancePolicy) {
                const auto adopted = adoptSameBootAcceptance(record, validityClock_);
                return adopted == StageProfileJournalError::None ? saveToPath(journalPath(), record) : adopted;
            }
            return StageProfileJournalError::None;
        }
        if (record.phase !=
            StageProfileJournalPhase::Prepared) {
            return StageProfileJournalError::InvalidTransition;
        }
        record.phase = StageProfileJournalPhase::Applied;
        record.result = result;
        if (result == LocalAgentError::None && record.request.validity) {
            const auto adopted = adoptSameBootAcceptance(record, validityClock_);
            if (adopted != StageProfileJournalError::None) return adopted;
        }
        return saveToPath(journalPath(), record);
    } catch (...) {
        return StageProfileJournalError::StorageFailure;
    }
}

StageProfileJournalError
WindowsStageProfileJournal::markAcknowledged(
    const std::string& idempotencyKey,
    const LocalAgentPayloadDigest& payloadDigest)
{
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) {
            return StageProfileJournalError::StorageFailure;
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return StageProfileJournalError::StorageFailure;
        }
        auto loaded = loadFromPath(journalPath());
        if (!loaded.loaded()) {
            return loaded.error ==
                    StageProfileJournalError::NotFound
                ? StageProfileJournalError::InvalidTransition
                : loaded.error;
        }
        auto& record = *loaded.record;
        if (record.legacyRetired) {
            return StageProfileJournalError::InvalidTransition;
        }
        if (!recordMatches(
                record, idempotencyKey, payloadDigest)) {
            return StageProfileJournalError::Conflict;
        }
        if (record.phase ==
            StageProfileJournalPhase::Acknowledged) {
            return StageProfileJournalError::None;
        }
        if (record.phase != StageProfileJournalPhase::Applied) {
            return StageProfileJournalError::InvalidTransition;
        }
        record.phase =
            StageProfileJournalPhase::Acknowledged;
        return saveToPath(journalPath(), record);
    } catch (...) {
        return StageProfileJournalError::StorageFailure;
    }
}

std::filesystem::path
WindowsStageProfileJournal::journalPath() const
{
    return rootDirectory_ / "stage-profile.journal";
}

StageProfileJournalError WindowsStageProfileJournal::invalidateValidity(
    const LocalAgentSessionSelection& selection,
    const LocalAgentSessionError failure)
{
    if (failure == LocalAgentSessionError::None || !validValidityFailure(failure)) {
        return StageProfileJournalError::InvalidRecord;
    }
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) {
            return StageProfileJournalError::StorageFailure;
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return StageProfileJournalError::StorageFailure;
        }
        std::vector<std::uint8_t> floor;
        auto existing = loadFromPath(journalPath(), false, &floor);
        if (!existing.loaded()) {
            return existing.error;
        }
        std::optional<StageProfileJournalRecord> activeLocal;
        if (existing.record->request.localKeySource) {
            if (floor.empty()) return StageProfileJournalError::None;
            activeLocal = std::move(*existing.record);
            existing = parseRecord(floor);
            if (!existing.loaded()) return existing.error;
        }
        auto& record = *existing.record;
        if (record.request.profileId != selection.profileId ||
            record.request.deviceId != selection.deviceId ||
            record.request.manifestVersion != selection.manifestVersion) {
            // A fresh accepted successor already replaced this stage. Never
            // attach an old tunnel's terminal observation to that successor.
            return StageProfileJournalError::None;
        }
        if (!record.request.validity.has_value()) {
            return StageProfileJournalError::InvalidRecord;
        }
        if (record.validityFailure != LocalAgentSessionError::None) {
            return StageProfileJournalError::None;
        }
        record.validityFailure = failure;
        if (record.phase == StageProfileJournalPhase::Prepared) {
            record.result = LocalAgentError::Rejected;
        }
        record.phase = StageProfileJournalPhase::Acknowledged;
        if (activeLocal) {
            const auto updatedFloor = serializeRecord(record);
            return updatedFloor ? saveToPath(journalPath(), *activeLocal, &*updatedFloor)
                                : StageProfileJournalError::InvalidRecord;
        }
        return saveToPath(journalPath(), record);
    } catch (...) {
        return StageProfileJournalError::StorageFailure;
    }
}

StageProfileJournalError WindowsStageProfileJournal::checkpointValidity(
    const LocalAgentSessionSelection& selection,
    const ProfileValidityClockSample& checkpoint)
{
    if (!validAnchor(checkpoint)) {
        return StageProfileJournalError::InvalidRecord;
    }
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) {
            return StageProfileJournalError::StorageFailure;
        }
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) {
            return StageProfileJournalError::StorageFailure;
        }
        auto existing = loadFromPath(journalPath());
        if (!existing.loaded()) {
            return existing.error;
        }
        auto& record = *existing.record;
        if (record.request.profileId != selection.profileId ||
            record.request.deviceId != selection.deviceId ||
            record.request.manifestVersion != selection.manifestVersion) {
            return StageProfileJournalError::None;
        }
        if (!record.request.validity.has_value() || !record.validityAnchor.has_value() ||
            record.validityFailure != LocalAgentSessionError::None) {
            return StageProfileJournalError::InvalidRecord;
        }
        const auto& previous = *record.validityAnchor;
        if (record.validityAcceptancePolicy) {
            // Recheck against the actual clock, not a caller-nominated boot or
            // future timestamp. Persist elapsed-derived high water as well.
            ProfileValidityLease verified(validityClock_);
            const auto restored = verified.restore(record.request.validity, previous, record.validityAcceptancePolicy);
            // An already established tunnel keeps only its original signed
            // continuation grace. A checkpoint cannot turn that into a new
            // connection, but must preserve its high water until hard expiry.
            const auto admitted = restored == LocalAgentSessionError::ProfileExpired
                ? verified.checkContinuation() : restored;
            if (admitted != LocalAgentSessionError::None) {
                if (admitted == LocalAgentSessionError::ClockUntrusted || admitted == LocalAgentSessionError::ProfileExpired) {
                    record.validityFailure = admitted;
                    if (record.phase != StageProfileJournalPhase::Acknowledged) {
                        // This stage has not delivered a successful receipt.
                        // Preserve a failed outcome if the checkpoint itself
                        // observes terminal validity after apply succeeded.
                        record.result = localAgentStageValidityError(admitted);
                        record.validityAcceptancePolicy.reset();
                    }
                    record.phase = StageProfileJournalPhase::Acknowledged;
                    const auto saved = saveToPath(journalPath(), record);
                    if (saved != StageProfileJournalError::None) return saved;
                }
                return StageProfileJournalError::InvalidRecord;
            }
            const auto current = verified.checkpoint();
            // A caller's lease that began from the signed issuance keeps that
            // lead (issuedAt + signed age); this restore drops it and floors
            // elapsed time once more, so with a server clock ahead of the PC the
            // caller lands one second later for part of every second. Only our
            // own `current` is ever stored, so a caller ahead of it is harmless;
            // rejecting it failed every replay at those moments (21.10).
            if (!current || checkpoint.bootId != current->bootId ||
                checkpoint.elapsedMilliseconds > current->elapsedMilliseconds ||
                checkpoint.wallUnixSeconds < previous.wallUnixSeconds ||
                (checkpoint.bootId == previous.bootId && checkpoint.elapsedMilliseconds < previous.elapsedMilliseconds))
                return StageProfileJournalError::InvalidRecord;
            // Within one boot elapsed time restores the high water by itself, so
            // the stored anchor may trail by less than one interval. A new boot
            // or a forward clock correction of any size is stored at once.
            if (isElapsedProfileValidityAdvance(previous, *current) &&
                current->wallUnixSeconds - previous.wallUnixSeconds < ValidityAnchorIntervalSeconds)
                return StageProfileJournalError::None;
            record.validityAnchor = current;
            return saveToPath(journalPath(), record);
        }
        if (checkpoint.bootId != previous.bootId ||
            checkpoint.elapsedMilliseconds < previous.elapsedMilliseconds ||
            checkpoint.wallUnixSeconds < previous.wallUnixSeconds) {
            return StageProfileJournalError::InvalidRecord;
        }
        const auto elapsedSeconds =
            (checkpoint.elapsedMilliseconds - previous.elapsedMilliseconds) / 1000U;
        if (elapsedSeconds > (std::numeric_limits<std::uint64_t>::max)() -
                previous.wallUnixSeconds) {
            return StageProfileJournalError::InvalidRecord;
        }
        if (checkpoint.wallUnixSeconds <= previous.wallUnixSeconds + elapsedSeconds) {
            return StageProfileJournalError::None;
        }
        record.validityAnchor = checkpoint;
        return saveToPath(journalPath(), record);
    } catch (...) {
        return StageProfileJournalError::StorageFailure;
    }
}

StageProfileJournalError WindowsStageProfileJournal::revalidateClockFailure(
    const LocalAgentSessionSelection& selection,
    const ProfileValidityClockSample& checkpoint)
{
    if (!validAnchor(checkpoint)) return StageProfileJournalError::InvalidRecord;
    try {
        if (!ensureProtectedDirectory(rootDirectory_)) return StageProfileJournalError::StorageFailure;
        JournalLock lock(rootDirectory_);
        if (!lock.locked()) return StageProfileJournalError::StorageFailure;
        auto loaded = loadFromPath(journalPath());
        if (!loaded.loaded()) return loaded.error;
        auto& record = *loaded.record;
        if (record.request.profileId != selection.profileId || record.request.deviceId != selection.deviceId ||
            record.request.manifestVersion != selection.manifestVersion) return StageProfileJournalError::Conflict;
        if (record.validityAcceptancePolicy || record.legacyRetired || record.phase != StageProfileJournalPhase::Acknowledged ||
            record.result != LocalAgentError::None || record.validityFailure != LocalAgentSessionError::ClockUntrusted ||
            !record.request.validity || !record.validityAnchor) return StageProfileJournalError::InvalidRecord;
        const auto& anchor = *record.validityAnchor;
        const auto& validity = *record.request.validity;
        if (checkpoint.bootId != anchor.bootId || checkpoint.elapsedMilliseconds < anchor.elapsedMilliseconds)
            return StageProfileJournalError::InvalidRecord;
        const auto elapsed = (checkpoint.elapsedMilliseconds - anchor.elapsedMilliseconds) / 1000U;
        if (elapsed > (std::numeric_limits<std::uint64_t>::max)() - anchor.wallUnixSeconds ||
            checkpoint.wallUnixSeconds < anchor.wallUnixSeconds + elapsed ||
            checkpoint.wallUnixSeconds < validity.notBeforeUnixSeconds ||
            checkpoint.wallUnixSeconds >= validity.offlineUsableUntilUnixSeconds ||
            checkpoint.wallUnixSeconds >= validity.notAfterUnixSeconds) return StageProfileJournalError::InvalidRecord;
        // Caller proved this checkpoint with a newly constructed authenticated
        // lease. Only move its durable high-water mark forward; credentials,
        // digest, epoch, manifest and every signed bound remain byte-for-byte.
        record.validityAnchor = checkpoint;
        record.validityFailure = LocalAgentSessionError::None;
        return saveToPath(journalPath(), record);
    } catch (...) {
        return StageProfileJournalError::StorageFailure;
    }
}

} // namespace devour::agent

#endif
