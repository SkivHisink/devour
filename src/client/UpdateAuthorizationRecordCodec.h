#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <vector>

namespace devour::client {

inline constexpr std::size_t MaxUpdatePendingManifestBytes = 64U * 1024U;
inline constexpr std::size_t MaxUpdateArtifactSourcePathBytes = 1024U;

enum class UpdateAuthorizationPhase : std::uint8_t {
    Empty = 0,
    PendingPrepared = 1,
    FloorReserved = 2,
    Installing = 3,
    Completed = 4,
    FailedRecoverable = 5,
    // Legacy V1 Installing had no PID receipt. Preserve evidence, forbid retry.
    FailedIndeterminate = 6,
};

struct UpdateAuthorizationRecord {
    std::uint64_t authorizedFloor{1U};
    std::string machineRolloutId;
    std::uint64_t lastTrustedUnixSeconds{0U};
    std::uint64_t completedSeq{0U};
    std::string completedVersion;
    std::array<std::uint8_t, 32U> completedDigest{};
    UpdateAuthorizationPhase pendingPhase{UpdateAuthorizationPhase::Empty};
    std::uint64_t pendingSeq{0U};
    std::array<std::uint8_t, 32U> pendingDigest{};
    std::string operationId;
    std::string previousVersion;
    std::string channel;
    std::vector<std::uint8_t> pendingManifestBytes;
    std::string artifactSourcePath;
    std::string protectedStagedFilename;
    std::array<std::uint8_t, 32U> artifactDigest{};
    std::array<std::uint8_t, 32U> callerPrincipalDigest{};
    std::array<std::uint8_t, 32U> callerLogonDigest{};
    std::uint64_t installerProcessId{0U};
    std::uint64_t installerCreationFileTime{0U};
    std::uint32_t trustStoreVersion{1U};
    std::uint32_t compatibilityVersion{1U};
};

enum class UpdateAuthorizationCodecError {
    None,
    InvalidShape,
    Oversize,
    UnsupportedVersion,
};

struct UpdateAuthorizationDecodeResult {
    std::optional<UpdateAuthorizationRecord> record;
    UpdateAuthorizationCodecError error{UpdateAuthorizationCodecError::None};
    [[nodiscard]] bool decoded() const noexcept { return record.has_value() && error == UpdateAuthorizationCodecError::None; }
};

[[nodiscard]] std::vector<std::uint8_t> encodeUpdateAuthorizationRecord(const UpdateAuthorizationRecord& record);
[[nodiscard]] UpdateAuthorizationDecodeResult decodeUpdateAuthorizationRecord(std::span<const std::uint8_t> bytes) noexcept;
[[nodiscard]] bool isValidUpdateOperationId(std::string_view value) noexcept;
[[nodiscard]] bool isValidUpdateAuthorizationRecord(const UpdateAuthorizationRecord& record) noexcept;

} // namespace devour::client
