#pragma once

#include "profile/ProfileManifest.h"

#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>

namespace devour::profile {

enum class ManifestError {
    None,
    DocumentTooLarge,
    InvalidJson,
    DuplicateKey,
    NestingTooDeep,
    InvalidShape,
    UnsupportedSchema,
    InvalidTimestamp,
    InvalidEncoding,
    InvalidCandidateCount,
    DuplicateCandidate,
    UnsupportedSignature,
    UnknownSigningKey,
    BadSignature,
    CryptoFailure,
    WrongProfile,
    WrongDevice,
    WrongRecipientKey,
    ClientTooOld,
    UnsupportedProtocol,
    InsufficientFaultDiversity,
    IssuedInFuture,
    NotYetValid,
    Expired,
    InvalidValidityWindow,
    Rollback,
    VersionConflict,
    VersionStoreFailure,
};

enum class VersionDecision {
    Advanced,
    Idempotent,
    Rollback,
    Conflict,
    Failure,
};

enum class VersionResetDecision {
    Reset,
    NotFound,
    InvalidRequest,
    Failure,
};

enum class VersionRecordPresence {
    Absent,
    Present,
    Failure,
};

struct AuthorizedManifestVersionReset {
    std::string profileId;
    std::string lifecycleOperationId;
};

class IManifestVersionStore {
public:
    // Read and validate an existing floor without advancing or resetting it.
    // Unsupported stores and unreadable/corrupt records fail closed.
    [[nodiscard]] virtual VersionRecordPresence recordPresence(
        std::string_view)
    {
        return VersionRecordPresence::Failure;
    }

    // Cache-only authorization requires an exact existing record. This must
    // not create/advance/replace/reset a floor: a newer candidate requires
    // network revalidation. Presence preflight is not sufficient because the
    // protected record may disappear before the candidate is checked.
    // Unsupported implementations fail closed.
    [[nodiscard]] virtual VersionDecision checkExisting(
        std::string_view,
        std::uint64_t,
        std::span<const std::uint8_t, 32>)
    {
        return VersionDecision::Failure;
    }

    [[nodiscard]] virtual VersionDecision checkAndAdvance(
        std::string_view profileId,
        std::uint64_t version,
        std::span<const std::uint8_t, 32> canonicalDigest) = 0;

    // Schema 2 adds an independently monotonic signing epoch. Stores that do
    // not implement the extended record fail closed instead of silently
    // discarding the epoch. Schema-1 callers continue to use checkAndAdvance.
    [[nodiscard]] virtual VersionDecision checkAndAdvanceEpoch(
        std::string_view,
        std::uint64_t,
        std::uint64_t,
        std::span<const std::uint8_t, 32>)
    {
        return VersionDecision::Failure;
    }

    virtual ~IManifestVersionStore() = default;
};

class IManifestVersionReset {
public:
    [[nodiscard]] virtual VersionResetDecision resetAuthorized(
        const AuthorizedManifestVersionReset& request) = 0;
    virtual ~IManifestVersionReset() = default;
};

class IWallClock {
public:
    [[nodiscard]] virtual std::chrono::system_clock::time_point now() const = 0;
    virtual ~IWallClock() = default;
};

class SystemWallClock final : public IWallClock {
public:
    [[nodiscard]] std::chrono::system_clock::time_point now() const override
    {
        return std::chrono::system_clock::now();
    }
};

struct ManifestTrustPolicy {
    std::size_t maxDocumentBytes{5U * 1024U * 1024U};
    int maxJsonDepth{8};
    std::chrono::seconds maxForwardClockSkew{300};
    std::chrono::hours maxValidity{48};
    std::chrono::hours maxContinueExistingGrace{24};
    std::string expectedDeviceId;
    std::string expectedRecipientKeyId;
    SemanticVersion currentClientVersion;
    std::unordered_set<std::string> supportedProtocols;
    // Schema 2 is parsed and verified by the shared trust core, but remains an
    // explicit rollout capability until its signed deadlines are enforced by
    // the privileged-agent connection path. Production compositions therefore
    // keep the schema-1-only default.
    std::unordered_set<std::uint32_t> supportedSchemas{1U};
};

using Ed25519PublicKey = std::array<std::uint8_t, 32>;
using TrustedSigningKeys =
    std::unordered_map<std::string, Ed25519PublicKey>;

struct ManifestAcceptance {
    std::optional<ProfileManifest> manifest;
    ManifestError error{ManifestError::None};
    bool idempotent{false};

    [[nodiscard]] bool accepted() const noexcept
    {
        return manifest.has_value() && error == ManifestError::None;
    }
};

class ManifestTrustService {
public:
    ManifestTrustService(
        ManifestTrustPolicy policy,
        TrustedSigningKeys trustedKeys,
        IManifestVersionStore& versionStore,
        const IWallClock& clock);

    [[nodiscard]] ManifestAcceptance accept(std::string_view document);
    [[nodiscard]] ManifestAcceptance acceptForProfile(
        std::string_view expectedProfileId,
        std::string_view document);

private:
    [[nodiscard]] ManifestAcceptance acceptImpl(
        std::string_view document,
        std::optional<std::string_view> expectedProfileId);

    ManifestTrustPolicy policy_;
    TrustedSigningKeys trustedKeys_;
    IManifestVersionStore& versionStore_;
    const IWallClock& clock_;
};

[[nodiscard]] std::string_view manifestErrorCode(ManifestError error) noexcept;
[[nodiscard]] std::string_view versionResetDecisionCode(
    VersionResetDecision decision) noexcept;
[[nodiscard]] std::string redactedManifestSummary(
    const ProfileManifest& manifest);

} // namespace devour::profile
