#include "client/UpdateAuthorizationRecordCodec.h"

#include "client/UpdateReleaseManifest.h"

#include <algorithm>
#include <cstring>
#include <limits>
#include <string_view>
#include <vector>

namespace devour::client {
namespace {
constexpr std::array<std::uint8_t, 8U> Magic{'R','B','U','A','U','T','H','1'};
constexpr std::uint16_t Version = 2U;
constexpr std::size_t MaximumRecordBytes = 128U * 1024U;

void putU16(std::vector<std::uint8_t>& out, const std::uint16_t value) { out.push_back(static_cast<std::uint8_t>(value)); out.push_back(static_cast<std::uint8_t>(value >> 8U)); }
void putU32(std::vector<std::uint8_t>& out, const std::uint32_t value) { for (unsigned i = 0; i < 4U; ++i) out.push_back(static_cast<std::uint8_t>(value >> (i * 8U))); }
void putU64(std::vector<std::uint8_t>& out, const std::uint64_t value) { for (unsigned i = 0; i < 8U; ++i) out.push_back(static_cast<std::uint8_t>(value >> (i * 8U))); }
bool hasRemaining(const std::span<const std::uint8_t> bytes, const std::size_t offset, const std::size_t required) noexcept
{ return offset <= bytes.size() && bytes.size() - offset >= required; }
bool getU16(std::span<const std::uint8_t> bytes, std::size_t& offset, std::uint16_t& out) { if (!hasRemaining(bytes, offset, 2U)) return false; out = bytes[offset] | (static_cast<std::uint16_t>(bytes[offset + 1]) << 8U); offset += 2U; return true; }
bool getU32(std::span<const std::uint8_t> bytes, std::size_t& offset, std::uint32_t& out) { if (!hasRemaining(bytes, offset, 4U)) return false; out = 0U; for (unsigned i = 0; i < 4U; ++i) out |= static_cast<std::uint32_t>(bytes[offset + i]) << (i * 8U); offset += 4U; return true; }
bool getU64(std::span<const std::uint8_t> bytes, std::size_t& offset, std::uint64_t& out) { if (!hasRemaining(bytes, offset, 8U)) return false; out = 0U; for (unsigned i = 0; i < 8U; ++i) out |= static_cast<std::uint64_t>(bytes[offset + i]) << (i * 8U); offset += 8U; return true; }
void putString(std::vector<std::uint8_t>& out, const std::string& value) { putU16(out, static_cast<std::uint16_t>(value.size())); out.insert(out.end(), value.begin(), value.end()); }
bool getString(std::span<const std::uint8_t> bytes, std::size_t& offset, std::string& out) { std::uint16_t size = 0; if (!getU16(bytes, offset, size) || !hasRemaining(bytes, offset, size)) return false; out.assign(reinterpret_cast<const char*>(bytes.data() + offset), size); offset += size; return true; }
void putBytes(std::vector<std::uint8_t>& out, const std::vector<std::uint8_t>& value) { putU32(out, static_cast<std::uint32_t>(value.size())); out.insert(out.end(), value.begin(), value.end()); }
bool getBytes(std::span<const std::uint8_t> bytes, std::size_t& offset, std::vector<std::uint8_t>& out) { std::uint32_t size = 0; if (!getU32(bytes, offset, size) || !hasRemaining(bytes, offset, size)) return false; out.assign(bytes.begin() + static_cast<std::ptrdiff_t>(offset), bytes.begin() + static_cast<std::ptrdiff_t>(offset + size)); offset += size; return true; }
bool digestZero(const std::array<std::uint8_t, 32U>& digest) { return std::ranges::all_of(digest, [](const auto byte) { return byte == 0U; }); }
} // namespace

bool isValidUpdateOperationId(const std::string_view value) noexcept
{
    if (value.size() < 8U || value.size() > 96U) return false;
    return std::ranges::all_of(value, [](const char ch) {
        return (ch >= 'a' && ch <= 'z') || (ch >= '0' && ch <= '9') || ch == '-' || ch == '_';
    });
}

bool isValidUpdateAuthorizationRecord(const UpdateAuthorizationRecord& record) noexcept
{
    if ((record.installerProcessId==0)!=(record.installerCreationFileTime==0) || record.installerProcessId>0xffffffffULL ||
        ((record.pendingPhase==UpdateAuthorizationPhase::Empty || record.pendingPhase==UpdateAuthorizationPhase::PendingPrepared ||
          record.pendingPhase==UpdateAuthorizationPhase::FloorReserved) && record.installerProcessId))return false;
    if (record.authorizedFloor < BaselineUpdateReleaseSeq || record.authorizedFloor > MaxUpdateReleaseSeq ||
        !isCanonicalUpdateUuid(record.machineRolloutId) || record.lastTrustedUnixSeconds == 0U ||
        record.pendingSeq > MaxUpdateReleaseSeq || record.completedSeq > MaxUpdateReleaseSeq ||
        record.trustStoreVersion == 0U || record.compatibilityVersion == 0U || record.channel.size() > 16U ||
        (!record.channel.empty() && !isSupportedUpdateChannel(record.channel)) ||
        record.pendingManifestBytes.size() > MaxUpdatePendingManifestBytes ||
        record.artifactSourcePath.size() > MaxUpdateArtifactSourcePathBytes ||
        record.protectedStagedFilename.size() > MaxUpdateArtifactSourcePathBytes) return false;
    if (record.completedSeq != 0U && (record.completedSeq > record.authorizedFloor || digestZero(record.completedDigest))) return false;
    if (record.pendingPhase == UpdateAuthorizationPhase::Empty) return record.pendingSeq == 0U && record.operationId.empty() &&
        record.pendingManifestBytes.empty() && record.artifactSourcePath.empty() && record.protectedStagedFilename.empty() &&
        digestZero(record.artifactDigest) && digestZero(record.callerPrincipalDigest) && digestZero(record.callerLogonDigest);
    return (record.pendingPhase == UpdateAuthorizationPhase::PendingPrepared ||
            record.pendingPhase == UpdateAuthorizationPhase::FloorReserved ||
            record.pendingPhase == UpdateAuthorizationPhase::Installing ||
            record.pendingPhase == UpdateAuthorizationPhase::FailedRecoverable ||
            record.pendingPhase == UpdateAuthorizationPhase::FailedIndeterminate) &&
        record.pendingSeq >= BaselineUpdateReleaseSeq && record.pendingSeq <= MaxUpdateReleaseSeq &&
        !digestZero(record.pendingDigest) && isValidUpdateOperationId(record.operationId) && record.previousVersion.size() <= 32U &&
        !record.pendingManifestBytes.empty() && !digestZero(record.artifactDigest) &&
        !digestZero(record.callerPrincipalDigest) && !digestZero(record.callerLogonDigest);
}

std::vector<std::uint8_t> encodeUpdateAuthorizationRecord(const UpdateAuthorizationRecord& record)
{
    if (!isValidUpdateAuthorizationRecord(record)) return {};
    std::vector<std::uint8_t> out;
    out.insert(out.end(), Magic.begin(), Magic.end());
    putU16(out, Version);
    putU64(out, record.authorizedFloor);
    putString(out, record.machineRolloutId);
    putU64(out, record.lastTrustedUnixSeconds);
    putU64(out, record.completedSeq);
    out.insert(out.end(), record.completedDigest.begin(), record.completedDigest.end());
    putString(out, record.completedVersion);
    out.push_back(static_cast<std::uint8_t>(record.pendingPhase));
    putU64(out, record.pendingSeq);
    out.insert(out.end(), record.pendingDigest.begin(), record.pendingDigest.end());
    putString(out, record.operationId);
    putString(out, record.previousVersion);
    putString(out, record.channel);
    putBytes(out, record.pendingManifestBytes);
    putString(out, record.artifactSourcePath);
    putString(out, record.protectedStagedFilename);
    out.insert(out.end(), record.artifactDigest.begin(), record.artifactDigest.end());
    out.insert(out.end(), record.callerPrincipalDigest.begin(), record.callerPrincipalDigest.end());
    out.insert(out.end(), record.callerLogonDigest.begin(), record.callerLogonDigest.end());
    putU32(out, record.trustStoreVersion);
    putU32(out, record.compatibilityVersion);
    putU64(out,record.installerProcessId);putU64(out,record.installerCreationFileTime);
    return out.size() <= MaximumRecordBytes ? out : std::vector<std::uint8_t>{};
}

UpdateAuthorizationDecodeResult decodeUpdateAuthorizationRecord(const std::span<const std::uint8_t> bytes) noexcept
{
    if (bytes.size() > MaximumRecordBytes) return {.error = UpdateAuthorizationCodecError::Oversize};
    if (bytes.size() < Magic.size() + 2U) return {.error = UpdateAuthorizationCodecError::InvalidShape};
    if (!std::equal(Magic.begin(), Magic.end(), bytes.begin())) return {.error = UpdateAuthorizationCodecError::InvalidShape};
    std::size_t offset = Magic.size(); std::uint16_t version = 0;
    UpdateAuthorizationRecord record;
    if (!getU16(bytes, offset, version)) return {.error = UpdateAuthorizationCodecError::InvalidShape};
    if (version != Version && version != 1U) return {.error = UpdateAuthorizationCodecError::UnsupportedVersion};
    if (!getU64(bytes, offset, record.authorizedFloor) || !getString(bytes, offset, record.machineRolloutId) ||
        !getU64(bytes, offset, record.lastTrustedUnixSeconds) || !getU64(bytes, offset, record.completedSeq) ||
        !hasRemaining(bytes, offset, record.completedDigest.size())) return {.error = UpdateAuthorizationCodecError::InvalidShape};
    std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset), record.completedDigest.size(), record.completedDigest.begin()); offset += record.completedDigest.size();
    if (!getString(bytes, offset, record.completedVersion) || !hasRemaining(bytes, offset, 1U)) return {.error = UpdateAuthorizationCodecError::InvalidShape};
    record.pendingPhase = static_cast<UpdateAuthorizationPhase>(bytes[offset++]);
    if (!getU64(bytes, offset, record.pendingSeq) || !hasRemaining(bytes, offset, record.pendingDigest.size())) return {.error = UpdateAuthorizationCodecError::InvalidShape};
    std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset), record.pendingDigest.size(), record.pendingDigest.begin()); offset += record.pendingDigest.size();
    if (!getString(bytes, offset, record.operationId) || !getString(bytes, offset, record.previousVersion) ||
        !getString(bytes, offset, record.channel) || !getBytes(bytes, offset, record.pendingManifestBytes) ||
        !getString(bytes, offset, record.artifactSourcePath) || !getString(bytes, offset, record.protectedStagedFilename) ||
        !hasRemaining(bytes, offset, record.artifactDigest.size() + record.callerPrincipalDigest.size() + record.callerLogonDigest.size())) return {.error = UpdateAuthorizationCodecError::InvalidShape};
    std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset), record.artifactDigest.size(), record.artifactDigest.begin()); offset += record.artifactDigest.size();
    std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset), record.callerPrincipalDigest.size(), record.callerPrincipalDigest.begin()); offset += record.callerPrincipalDigest.size();
    std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset), record.callerLogonDigest.size(), record.callerLogonDigest.begin()); offset += record.callerLogonDigest.size();
    if (!getU32(bytes, offset, record.trustStoreVersion) || !getU32(bytes, offset, record.compatibilityVersion) ||
        (version==2U && (!getU64(bytes,offset,record.installerProcessId) || !getU64(bytes,offset,record.installerCreationFileTime))) || offset != bytes.size()) return {.error = UpdateAuthorizationCodecError::InvalidShape};
    if (!isValidUpdateAuthorizationRecord(record)) return {.error = UpdateAuthorizationCodecError::InvalidShape};
    return {.record = std::move(record), .error = UpdateAuthorizationCodecError::None};
}

} // namespace devour::client
