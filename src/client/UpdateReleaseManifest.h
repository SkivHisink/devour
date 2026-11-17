#pragma once

#include "profile/ManifestTrust.h"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::client {

inline constexpr std::string_view UpdateReleaseKind = "devour-update-release";
inline constexpr std::uint32_t UpdateReleaseSchema = 2U;
inline constexpr std::string_view UpdateReleaseAudience = "devour-windows-update";
inline constexpr std::string_view UpdateReleasePlatform = "windows";
inline constexpr std::string_view UpdateReleaseArch = "x64";
inline constexpr std::string_view UpdateReleaseStableChannel = "stable";
inline constexpr std::string_view UpdateReleaseCanaryChannel = "canary";
inline constexpr std::string_view DevourWindowsUpgradeCode =
    "3293ea6a-a489-504c-b448-46c35eb18fb8";
inline constexpr std::uint64_t MaxUpdateReleaseSeq = 9007199254740991ULL;
inline constexpr std::uint64_t BaselineUpdateReleaseSeq = 1ULL;
inline constexpr std::uint64_t MaxUpdateArtifactBytes = 200ULL * 1024ULL * 1024ULL;
inline constexpr std::chrono::seconds MaxUpdateReleaseValidity{30LL * 24LL * 60LL * 60LL};
inline constexpr std::size_t MaxUpdateReleaseManifestBytes = 64U * 1024U;

struct UpdateCompatibility {
    std::uint32_t ipc{6U};
    std::uint32_t protectionStore{2U};
    std::uint32_t sessionJournal{1U};
    std::uint32_t awgEngine{4U};
    std::uint32_t allowedSidsStore{1U};
    bool strictPauseRequired{false};
    bool strictProtectionReleaseRequired{false};
    bool unsafeCleanupRequired{false};
};

struct UpdateArtifactIdentity {
    std::string type;
    std::string filename;
    std::uint64_t size{0U};
    std::string sha256;
    std::string productCode;
    std::string upgradeCode;
    std::string productVersion;
};

struct UpdateRollout { std::string nameSpace; std::uint32_t pct{0U}; };
struct UpdateReleaseNotes { std::string ru; std::string en; };
struct UpdateRollbackIntent { bool allowed{false}; std::optional<std::string> targetVersion; std::optional<std::string> reason; };
struct UpdateReleaseSignature { std::string keyId; std::array<std::uint8_t, 64U> signature{}; };

struct UpdateReleaseManifest {
    std::uint64_t releaseSeq{0U};
    std::string version;
    std::string minInstalledVersion;
    std::string channel;
    std::string platform;
    std::string arch;
    std::chrono::system_clock::time_point issuedAt;
    std::chrono::system_clock::time_point expiresAt;
    UpdateArtifactIdentity artifact;
    std::vector<std::string> urls;
    UpdateRollout rollout;
    UpdateCompatibility compatibility;
    UpdateReleaseNotes notes;
    UpdateRollbackIntent rollback;
    UpdateReleaseSignature signature;
    std::string canonicalUnsignedPayload;
    std::array<std::uint8_t, 32U> canonicalUnsignedSha256{};
};

enum class UpdateReleaseError {
    None, DocumentTooLarge, InvalidJson, DuplicateKey, NestingTooDeep,
    InvalidShape, UnsupportedSchema, WrongKind, WrongAudience, WrongChannel,
    WrongPlatform, WrongArch, InvalidTimestamp, InvalidValidityWindow,
    InvalidEncoding, InvalidArtifact, UnsafeUrl, UnsupportedSignature,
    UnknownSigningKey, BadSignature, CryptoFailure, IssuedInFuture, Expired,
    RollbackNotNewer, RolloutBlocked, VersionStoreFailure, ReservedConflict,
    OperationRejected,
};

struct UpdateReleaseParseResult {
    std::optional<UpdateReleaseManifest> manifest;
    UpdateReleaseError error{UpdateReleaseError::None};
    [[nodiscard]] bool parsed() const noexcept { return manifest.has_value() && error == UpdateReleaseError::None; }
};

[[nodiscard]] UpdateReleaseParseResult parseUpdateReleaseManifest(
    std::string_view document,
    std::size_t maxDocumentBytes = MaxUpdateReleaseManifestBytes,
    int maxJsonDepth = 8) noexcept;

[[nodiscard]] bool isCanonicalUpdateUuid(std::string_view value) noexcept;
[[nodiscard]] bool isCanonicalUpdateSha256(std::string_view value) noexcept;
[[nodiscard]] bool isSupportedUpdateChannel(std::string_view value) noexcept;
[[nodiscard]] std::string_view updateReleaseErrorCode(UpdateReleaseError error) noexcept;

} // namespace devour::client