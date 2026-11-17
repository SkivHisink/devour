#include "client/UpdateAuthorizationStore.h"

#include "client/UpdateReleaseManifest.h"
#include "profile/OpenSslCrypto.h"

#include <algorithm>
#include <array>
#include <cstring>
#include <optional>
#include <utility>

namespace devour::client {
namespace {
[[nodiscard]] bool zeroDigest(const std::array<std::uint8_t, 32U>& digest) noexcept
{ return std::ranges::all_of(digest, [](const auto byte) { return byte == 0U; }); }

class BackendUnlockGuard final {
public:
    explicit BackendUnlockGuard(IUpdateAuthorizationBackend& backend) noexcept : backend_(&backend) {}
    BackendUnlockGuard(const BackendUnlockGuard&) = delete;
    BackendUnlockGuard& operator=(const BackendUnlockGuard&) = delete;
    ~BackendUnlockGuard() { if (backend_) backend_->unlock(); }
private:
    IUpdateAuthorizationBackend* backend_;
};
[[nodiscard]] UpdateAuthorizationStoreError mapBackend(const UpdateAuthorizationBackendError error) noexcept
{
    switch (error) {
    case UpdateAuthorizationBackendError::None: return UpdateAuthorizationStoreError::None;
    case UpdateAuthorizationBackendError::NotFound: return UpdateAuthorizationStoreError::NotFound;
    case UpdateAuthorizationBackendError::LockFailure:
    case UpdateAuthorizationBackendError::StorageFailure:
    case UpdateAuthorizationBackendError::ReadbackMismatch: return UpdateAuthorizationStoreError::BackendFailure;
    }
    return UpdateAuthorizationStoreError::BackendFailure;
}
constexpr std::array<std::uint8_t, 8U> FloorMagic{'R','B','U','A','F','L','R','1'};
[[nodiscard]] std::optional<std::array<std::uint8_t, 32U>> recordDigest(const UpdateAuthorizationRecord& record)
{
    const auto encoded = encodeUpdateAuthorizationRecord(record);
    if (encoded.empty()) return std::nullopt;
    return profile::sha256(std::string_view(reinterpret_cast<const char*>(encoded.data()), encoded.size()));
}
void putU64(std::vector<std::uint8_t>& out, const std::uint64_t value)
{ for (unsigned i = 0; i < 8U; ++i) out.push_back(static_cast<std::uint8_t>(value >> (i * 8U))); }
bool getU64(std::span<const std::uint8_t> bytes, std::size_t& offset, std::uint64_t& out)
{ if (bytes.size() - offset < 8U) return false; out = 0U; for (unsigned i = 0; i < 8U; ++i) out |= static_cast<std::uint64_t>(bytes[offset + i]) << (i * 8U); offset += 8U; return true; }
[[nodiscard]] std::vector<std::uint8_t> encodeFloor(const UpdateAuthorizationFloor& floor)
{
    if (floor.authorizedFloor < BaselineUpdateReleaseSeq || zeroDigest(floor.recordDigest)) return {};
    std::vector<std::uint8_t> out; out.insert(out.end(), FloorMagic.begin(), FloorMagic.end());
    out.push_back(static_cast<std::uint8_t>(floor.phase)); putU64(out, floor.authorizedFloor);
    out.insert(out.end(), floor.recordDigest.begin(), floor.recordDigest.end()); return out;
}
[[nodiscard]] std::optional<UpdateAuthorizationFloor> decodeFloor(std::span<const std::uint8_t> bytes)
{
    if (bytes.size() != FloorMagic.size() + 1U + 8U + 32U || !std::equal(FloorMagic.begin(), FloorMagic.end(), bytes.begin())) return std::nullopt;
    std::size_t offset = FloorMagic.size(); UpdateAuthorizationFloor floor; floor.phase = static_cast<UpdateAuthorizationFloorPhase>(bytes[offset++]);
    if (floor.phase != UpdateAuthorizationFloorPhase::Prepared && floor.phase != UpdateAuthorizationFloorPhase::Completed) return std::nullopt;
    if (!getU64(bytes, offset, floor.authorizedFloor) || bytes.size() - offset != floor.recordDigest.size()) return std::nullopt;
    std::copy_n(bytes.begin() + static_cast<std::ptrdiff_t>(offset), floor.recordDigest.size(), floor.recordDigest.begin());
    if (floor.authorizedFloor < BaselineUpdateReleaseSeq || zeroDigest(floor.recordDigest)) return std::nullopt;
    return floor;
}
[[nodiscard]] bool validProvisioningContext(const UpdateAuthorizationProvisioningContext& context) noexcept
{
    return isCanonicalUpdateUuid(context.machineRolloutId) && context.lastTrustedUnixSeconds != 0U;
}
[[nodiscard]] bool validReserveRequest(const UpdateAuthorizationReserveRequest& request) noexcept
{
    return request.releaseSeq >= BaselineUpdateReleaseSeq && request.releaseSeq <= MaxUpdateReleaseSeq &&
        !zeroDigest(request.manifestDigest) && isValidUpdateOperationId(request.operationId) &&
        isSupportedUpdateChannel(request.channel) && !request.manifestBytes.empty() &&
        request.manifestBytes.size() <= MaxUpdatePendingManifestBytes &&
        request.artifactSourcePath.size() <= MaxUpdateArtifactSourcePathBytes &&
        request.protectedStagedFilename.size() <= MaxUpdateArtifactSourcePathBytes &&
        !zeroDigest(request.artifactDigest) && !zeroDigest(request.callerPrincipalDigest) &&
        !zeroDigest(request.callerLogonDigest);
}
[[nodiscard]] bool samePreparedRequest(const UpdateAuthorizationRecord& record, const UpdateAuthorizationReserveRequest& request)
{
    return record.pendingSeq == request.releaseSeq && record.pendingDigest == request.manifestDigest &&
        record.operationId == request.operationId && record.previousVersion == request.previousVersion &&
        record.channel == request.channel && record.pendingManifestBytes == request.manifestBytes &&
        record.artifactSourcePath == request.artifactSourcePath &&
        (record.protectedStagedFilename == request.protectedStagedFilename || record.protectedStagedFilename.empty()) &&
        record.artifactDigest == request.artifactDigest && record.callerPrincipalDigest == request.callerPrincipalDigest &&
        record.callerLogonDigest == request.callerLogonDigest;
}
} // namespace

UpdateAuthorizationStore::UpdateAuthorizationStore(IUpdateAuthorizationBackend& backend) : backend_(backend) {}

UpdateAuthorizationLoadResult UpdateAuthorizationStore::load()
{
    const auto locked = backend_.lock();
    if (locked != UpdateAuthorizationBackendError::None) return {.error = mapBackend(locked)};
    const BackendUnlockGuard unlock(backend_);
    return loadLocked();
}

UpdateAuthorizationLoadResult UpdateAuthorizationStore::loadLocked()
{
    const auto floorBytes = backend_.readFloor(128U);
    const auto loaded = backend_.readRecord(MaxUpdateAuthorizationRecordBytes);
    if (floorBytes.error == UpdateAuthorizationBackendError::NotFound &&
        loaded.error == UpdateAuthorizationBackendError::NotFound) return {.error = UpdateAuthorizationStoreError::NotFound};
    if (floorBytes.error == UpdateAuthorizationBackendError::NotFound ||
        loaded.error == UpdateAuthorizationBackendError::NotFound) return {.error = UpdateAuthorizationStoreError::InvalidRecord};
    if (!floorBytes.loaded() || !loaded.loaded()) return {.error = UpdateAuthorizationStoreError::BackendFailure};
    const auto floor = decodeFloor(floorBytes.bytes);
    if (!floor || floor->phase != UpdateAuthorizationFloorPhase::Completed) return {.error = UpdateAuthorizationStoreError::InvalidRecord};
    const auto decoded = decodeUpdateAuthorizationRecord(loaded.bytes);
    if (!decoded.decoded()) return {.error = UpdateAuthorizationStoreError::InvalidRecord};
    // Authenticate the exact persisted version bytes, not a re-encoding with
    // this reader's newer codec. The next write atomically migrates both seals.
    const auto digest = profile::sha256(std::string_view(
        reinterpret_cast<const char*>(loaded.bytes.data()),loaded.bytes.size()));
    if (!digest || *digest != floor->recordDigest || decoded.record->authorizedFloor != floor->authorizedFloor) return {.error = UpdateAuthorizationStoreError::InvalidRecord};
    return {.record = *decoded.record, .error = UpdateAuthorizationStoreError::None};
}

UpdateAuthorizationStoreError UpdateAuthorizationStore::writeLocked(const UpdateAuthorizationRecord& record)
{
    const auto encoded = encodeUpdateAuthorizationRecord(record);
    const auto digest = recordDigest(record);
    if (encoded.empty() || !digest) return UpdateAuthorizationStoreError::InvalidRecord;
    const auto preparedBytes = encodeFloor({.phase = UpdateAuthorizationFloorPhase::Prepared, .authorizedFloor = record.authorizedFloor, .recordDigest = *digest});
    if (preparedBytes.empty()) return UpdateAuthorizationStoreError::InvalidRecord;
    const auto preparedWrite = backend_.writeFloorAtomic(preparedBytes);
    if (preparedWrite != UpdateAuthorizationBackendError::None) return mapBackend(preparedWrite);
    const auto written = backend_.writeRecordAtomic(encoded);
    if (written != UpdateAuthorizationBackendError::None) return mapBackend(written);
    const auto completedBytes = encodeFloor({.phase = UpdateAuthorizationFloorPhase::Completed, .authorizedFloor = record.authorizedFloor, .recordDigest = *digest});
    const auto completedWrite = backend_.writeFloorAtomic(completedBytes);
    if (completedWrite != UpdateAuthorizationBackendError::None) return mapBackend(completedWrite);
    const auto readback = loadLocked();
    if (!readback.loaded() || readback.record.authorizedFloor != record.authorizedFloor || readback.record.pendingSeq != record.pendingSeq || readback.record.operationId != record.operationId || readback.record.pendingDigest != record.pendingDigest) return UpdateAuthorizationStoreError::BackendFailure;
    return UpdateAuthorizationStoreError::None;
}

UpdateAuthorizationStoreError UpdateAuthorizationStore::initializeBaselineFromTrustedProvisioning(
    const UpdateAuthorizationProvisioningContext& context,
    const bool retainedInstallHistoryPresent)
{
    if (!validProvisioningContext(context)) return UpdateAuthorizationStoreError::InvalidRecord;
    const auto locked = backend_.lock();
    if (locked != UpdateAuthorizationBackendError::None) return mapBackend(locked);
    const BackendUnlockGuard unlock(backend_);
    const auto existing = loadLocked();
    if (existing.loaded()) return UpdateAuthorizationStoreError::None;
    if (retainedInstallHistoryPresent) return UpdateAuthorizationStoreError::BackendFailure;
    if (existing.error != UpdateAuthorizationStoreError::NotFound) return existing.error;
    UpdateAuthorizationRecord record; record.authorizedFloor = BaselineUpdateReleaseSeq;
    record.machineRolloutId = context.machineRolloutId;
    record.lastTrustedUnixSeconds = context.lastTrustedUnixSeconds;
    return writeLocked(record);
}

UpdateAuthorizationReserveResult UpdateAuthorizationStore::prepare(const UpdateAuthorizationReserveRequest& request)
{
    if (!validReserveRequest(request)) return {.error = UpdateAuthorizationStoreError::InvalidRecord};
    const auto locked = backend_.lock(); if (locked != UpdateAuthorizationBackendError::None) return {.error = mapBackend(locked)};
    const BackendUnlockGuard unlock(backend_);
    auto loaded = loadLocked(); UpdateAuthorizationRecord record;
    if (loaded.loaded()) record = loaded.record; else return {.error = loaded.error};
    if (record.pendingPhase != UpdateAuthorizationPhase::Empty) {
        if (record.pendingPhase == UpdateAuthorizationPhase::PendingPrepared && samePreparedRequest(record, request)) {
            return {.record = record, .error = UpdateAuthorizationStoreError::None, .idempotent = true};
        }
        return {.record = record, .error = UpdateAuthorizationStoreError::Conflict};
    }
    if (request.releaseSeq <= record.authorizedFloor) return {.record = record, .error = UpdateAuthorizationStoreError::FloorRollback};
    record.pendingSeq = request.releaseSeq; record.pendingDigest = request.manifestDigest;
    record.pendingPhase = UpdateAuthorizationPhase::PendingPrepared; record.operationId = request.operationId;
    record.previousVersion = request.previousVersion; record.channel = request.channel;
    record.pendingManifestBytes = request.manifestBytes; record.artifactSourcePath = request.artifactSourcePath;
    record.protectedStagedFilename = request.protectedStagedFilename; record.artifactDigest = request.artifactDigest;
    record.callerPrincipalDigest = request.callerPrincipalDigest; record.callerLogonDigest = request.callerLogonDigest;
    const auto written = writeLocked(record); return {.record = record, .error = written, .idempotent = false};
}

UpdateAuthorizationReserveResult UpdateAuthorizationStore::reserve(const UpdateAuthorizationReserveRequest& request)
{
    if (!validReserveRequest(request)) return {.error = UpdateAuthorizationStoreError::InvalidRecord};
    const auto locked = backend_.lock(); if (locked != UpdateAuthorizationBackendError::None) return {.error = mapBackend(locked)};
    const BackendUnlockGuard unlock(backend_);
    auto loaded = loadLocked(); UpdateAuthorizationRecord record;
    if (loaded.loaded()) record = loaded.record; else return {.error = loaded.error};
    if (record.pendingPhase == UpdateAuthorizationPhase::FloorReserved && samePreparedRequest(record, request)) {
        if(record.protectedStagedFilename.empty() && !request.protectedStagedFilename.empty()){
            record.protectedStagedFilename=request.protectedStagedFilename;
            return {.record=record,.error=writeLocked(record),.idempotent=true};
        }
        return {.record = record, .error = UpdateAuthorizationStoreError::None, .idempotent = true};
    }
    if (record.pendingPhase == UpdateAuthorizationPhase::Installing && samePreparedRequest(record, request)) return {.record = record, .error = UpdateAuthorizationStoreError::Conflict};
    if (record.pendingPhase != UpdateAuthorizationPhase::PendingPrepared || !samePreparedRequest(record, request)) return {.record = record, .error = UpdateAuthorizationStoreError::Conflict};
    if (request.releaseSeq <= record.authorizedFloor) return {.record = record, .error = UpdateAuthorizationStoreError::FloorRollback};
    record.authorizedFloor = request.releaseSeq; record.pendingPhase = UpdateAuthorizationPhase::FloorReserved;
    record.protectedStagedFilename = request.protectedStagedFilename;
    const auto written = writeLocked(record); return {.record = record, .error = written, .idempotent = false};
}

UpdateAuthorizationStoreError UpdateAuthorizationStore::recordTrustedClock(const std::uint64_t unixSeconds)
{
    if (unixSeconds == 0U) return UpdateAuthorizationStoreError::InvalidRecord;
    const auto locked = backend_.lock(); if (locked != UpdateAuthorizationBackendError::None) return mapBackend(locked);
    const BackendUnlockGuard unlock(backend_);
    auto loaded = loadLocked(); if (!loaded.loaded()) return loaded.error;
    if (unixSeconds < loaded.record.lastTrustedUnixSeconds) return UpdateAuthorizationStoreError::FloorRollback;
    if (unixSeconds == loaded.record.lastTrustedUnixSeconds) return UpdateAuthorizationStoreError::None;
    loaded.record.lastTrustedUnixSeconds = unixSeconds; return writeLocked(loaded.record);
}

UpdateAuthorizationStoreError UpdateAuthorizationStore::markInstalling(const std::string_view operationId, std::uint64_t processId, std::uint64_t creationTime)
{
    const auto locked = backend_.lock(); if (locked != UpdateAuthorizationBackendError::None) return mapBackend(locked);
    const BackendUnlockGuard unlock(backend_);
    auto loaded = loadLocked(); if (!loaded.loaded()) return loaded.error;
    if (loaded.record.operationId != operationId || loaded.record.pendingPhase != UpdateAuthorizationPhase::FloorReserved) return UpdateAuthorizationStoreError::Conflict;
    if(!processId || processId>0xffffffffULL || !creationTime)return UpdateAuthorizationStoreError::InvalidRecord;
    loaded.record.installerProcessId=processId;loaded.record.installerCreationFileTime=creationTime;
    loaded.record.pendingPhase = UpdateAuthorizationPhase::Installing; return writeLocked(loaded.record);
}

UpdateAuthorizationStoreError UpdateAuthorizationStore::markLaunchFailed(std::string_view operationId, bool noInstaller, bool neverResumed) {
    if(!noInstaller)return UpdateAuthorizationStoreError::Conflict;
    const auto locked=backend_.lock();if(locked!=UpdateAuthorizationBackendError::None)return mapBackend(locked);
    const BackendUnlockGuard unlock(backend_);auto loaded=loadLocked();if(!loaded.loaded())return loaded.error;
    if(loaded.record.operationId!=operationId || (loaded.record.pendingPhase!=UpdateAuthorizationPhase::FloorReserved &&
        loaded.record.pendingPhase!=UpdateAuthorizationPhase::Installing))return UpdateAuthorizationStoreError::Conflict;
    if(loaded.record.pendingPhase==UpdateAuthorizationPhase::Installing && !loaded.record.installerProcessId)
        return UpdateAuthorizationStoreError::Conflict;
    if(neverResumed){loaded.record.installerProcessId=0;loaded.record.installerCreationFileTime=0;}
    loaded.record.pendingPhase=UpdateAuthorizationPhase::FailedRecoverable;return writeLocked(loaded.record);
}
UpdateAuthorizationStoreError UpdateAuthorizationStore::resumeFailed(std::string_view operationId, bool noInstaller) {
    if(!noInstaller)return UpdateAuthorizationStoreError::Conflict;
    const auto locked=backend_.lock();if(locked!=UpdateAuthorizationBackendError::None)return mapBackend(locked);
    const BackendUnlockGuard unlock(backend_);auto loaded=loadLocked();if(!loaded.loaded())return loaded.error;
    if(loaded.record.operationId!=operationId || loaded.record.pendingPhase!=UpdateAuthorizationPhase::FailedRecoverable || loaded.record.installerProcessId)
        return UpdateAuthorizationStoreError::Conflict;
    loaded.record.installerProcessId=0;loaded.record.installerCreationFileTime=0;loaded.record.protectedStagedFilename.clear();
    loaded.record.pendingPhase=UpdateAuthorizationPhase::FloorReserved;return writeLocked(loaded.record);
}
UpdateAuthorizationStoreError UpdateAuthorizationStore::markLegacyIndeterminate(std::string_view operationId, bool idle) {
    if(!idle)return UpdateAuthorizationStoreError::Conflict;
    const auto locked=backend_.lock();if(locked!=UpdateAuthorizationBackendError::None)return mapBackend(locked);
    const BackendUnlockGuard unlock(backend_);auto loaded=loadLocked();if(!loaded.loaded())return loaded.error;
    if(loaded.record.operationId!=operationId || loaded.record.installerProcessId ||
       (loaded.record.pendingPhase!=UpdateAuthorizationPhase::Installing &&
        loaded.record.pendingPhase!=UpdateAuthorizationPhase::FailedIndeterminate))return UpdateAuthorizationStoreError::Conflict;
    loaded.record.pendingPhase=UpdateAuthorizationPhase::FailedIndeterminate;
    return writeLocked(loaded.record);
}

UpdateAuthorizationStoreError UpdateAuthorizationStore::complete(const UpdateInstalledProof& proof)
{
    const auto locked = backend_.lock(); if (locked != UpdateAuthorizationBackendError::None) return mapBackend(locked);
    const BackendUnlockGuard unlock(backend_);
    auto loaded = loadLocked(); if (!loaded.loaded()) return loaded.error;
    if (loaded.record.operationId != proof.operationId || (loaded.record.pendingPhase != UpdateAuthorizationPhase::Installing &&
         loaded.record.pendingPhase!=UpdateAuthorizationPhase::FailedIndeterminate &&
         !(loaded.record.pendingPhase==UpdateAuthorizationPhase::FailedRecoverable && loaded.record.installerProcessId)) ||
        proof.manifestDigest!=loaded.record.pendingDigest || proof.installedVersion.empty() ||
        !proof.registeredProductMatches || !proof.registeredUpgradeMatches || !proof.installedPayloadMatches ||
        !proof.runtimePinsMatch || !proof.servicesMatch || !proof.receiptMatches) return UpdateAuthorizationStoreError::Conflict;
    loaded.record.installerProcessId=0;loaded.record.installerCreationFileTime=0;
    loaded.record.completedSeq = loaded.record.pendingSeq; loaded.record.completedDigest = loaded.record.pendingDigest; loaded.record.completedVersion = proof.installedVersion; loaded.record.pendingSeq = 0U; loaded.record.pendingDigest = {}; loaded.record.pendingPhase = UpdateAuthorizationPhase::Empty; loaded.record.operationId.clear(); loaded.record.previousVersion.clear(); loaded.record.pendingManifestBytes.clear(); loaded.record.artifactSourcePath.clear(); loaded.record.protectedStagedFilename.clear(); loaded.record.artifactDigest = {}; loaded.record.callerPrincipalDigest = {}; loaded.record.callerLogonDigest = {};
    return writeLocked(loaded.record);
}

} // namespace devour::client
