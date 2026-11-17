#pragma once

#include "client/UpdateAuthorizationRecordCodec.h"
#include "client/UpdateReleaseManifest.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace devour::client {

inline constexpr std::size_t MaxUpdateAuthorizationRecordBytes = 128U * 1024U;

enum class UpdateAuthorizationBackendError {
    None,
    NotFound,
    LockFailure,
    StorageFailure,
    ReadbackMismatch,
};

struct UpdateAuthorizationBackendLoad {
    std::vector<std::uint8_t> bytes;
    UpdateAuthorizationBackendError error{UpdateAuthorizationBackendError::NotFound};
    [[nodiscard]] bool loaded() const noexcept { return error == UpdateAuthorizationBackendError::None; }
};

enum class UpdateAuthorizationFloorPhase : std::uint8_t {
    Prepared = 1,
    Completed = 2,
};

struct UpdateAuthorizationFloor {
    UpdateAuthorizationFloorPhase phase{UpdateAuthorizationFloorPhase::Completed};
    std::uint64_t authorizedFloor{BaselineUpdateReleaseSeq};
    std::array<std::uint8_t, 32U> recordDigest{};
};

class IUpdateAuthorizationBackend {
public:
    [[nodiscard]] virtual UpdateAuthorizationBackendError lock() = 0;
    virtual void unlock() noexcept {}
    [[nodiscard]] virtual UpdateAuthorizationBackendLoad readRecord(std::size_t maximumBytes) = 0;
    [[nodiscard]] virtual UpdateAuthorizationBackendLoad readFloor(std::size_t maximumBytes) = 0;
    [[nodiscard]] virtual UpdateAuthorizationBackendError writeRecordAtomic(std::span<const std::uint8_t> bytes) = 0;
    [[nodiscard]] virtual UpdateAuthorizationBackendError writeFloorAtomic(std::span<const std::uint8_t> bytes) = 0;
    virtual ~IUpdateAuthorizationBackend() = default;
};

enum class UpdateAuthorizationStoreError {
    None,
    NotFound,
    InvalidRecord,
    BackendFailure,
    Conflict,
    FloorRollback,
};

struct UpdateAuthorizationLoadResult {
    UpdateAuthorizationRecord record;
    UpdateAuthorizationStoreError error{UpdateAuthorizationStoreError::None};
    [[nodiscard]] bool loaded() const noexcept { return error == UpdateAuthorizationStoreError::None; }
};

struct UpdateAuthorizationProvisioningContext {
    std::string machineRolloutId;
    std::uint64_t lastTrustedUnixSeconds{0U};
};

struct UpdateAuthorizationReserveRequest {
    std::uint64_t releaseSeq{0U};
    std::array<std::uint8_t, 32U> manifestDigest{};
    std::string operationId;
    std::string previousVersion;
    std::string channel;
    std::vector<std::uint8_t> manifestBytes;
    std::string artifactSourcePath;
    std::string protectedStagedFilename;
    std::array<std::uint8_t, 32U> artifactDigest{};
    std::array<std::uint8_t, 32U> callerPrincipalDigest{};
    std::array<std::uint8_t, 32U> callerLogonDigest{};
};

struct UpdateAuthorizationReserveResult {
    UpdateAuthorizationRecord record;
    UpdateAuthorizationStoreError error{UpdateAuthorizationStoreError::None};
    bool idempotent{false};
    [[nodiscard]] bool reserved() const noexcept { return error == UpdateAuthorizationStoreError::None; }
};

struct UpdateInstalledProof {
    std::string operationId;
    std::string installedVersion;
    std::array<std::uint8_t,32U> manifestDigest{};
    bool registeredProductMatches{false}, registeredUpgradeMatches{false};
    bool installedPayloadMatches{false}, runtimePinsMatch{false};
    bool servicesMatch{false}, receiptMatches{false};
};

class UpdateAuthorizationStore final {
public:
    explicit UpdateAuthorizationStore(IUpdateAuthorizationBackend& backend);
    [[nodiscard]] UpdateAuthorizationLoadResult load();
    [[nodiscard]] UpdateAuthorizationStoreError initializeBaselineFromTrustedProvisioning(
        const UpdateAuthorizationProvisioningContext& context,
        bool retainedInstallHistoryPresent);
    [[nodiscard]] UpdateAuthorizationReserveResult prepare(const UpdateAuthorizationReserveRequest& request);
    [[nodiscard]] UpdateAuthorizationReserveResult reserve(const UpdateAuthorizationReserveRequest& request);
    [[nodiscard]] UpdateAuthorizationStoreError recordTrustedClock(std::uint64_t unixSeconds);
    [[nodiscard]] UpdateAuthorizationStoreError markInstalling(std::string_view operationId, std::uint64_t processId, std::uint64_t creationFileTime);
    [[nodiscard]] UpdateAuthorizationStoreError markLaunchFailed(std::string_view operationId, bool noInstallerRunningVerified, bool neverResumedVerified = false);
    [[nodiscard]] UpdateAuthorizationStoreError resumeFailed(std::string_view operationId, bool noInstallerRunningVerified);
    [[nodiscard]] UpdateAuthorizationStoreError markLegacyIndeterminate(std::string_view operationId, bool windowsInstallerIdleVerified);
    [[nodiscard]] UpdateAuthorizationStoreError complete(const UpdateInstalledProof& proof);
private:
    [[nodiscard]] UpdateAuthorizationStoreError writeLocked(const UpdateAuthorizationRecord& record);
    [[nodiscard]] UpdateAuthorizationLoadResult loadLocked();
    IUpdateAuthorizationBackend& backend_;
};

} // namespace devour::client
