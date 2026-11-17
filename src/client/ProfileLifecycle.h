#pragma once

#include "profile/ManifestCache.h"
#include "profile/ManifestTrust.h"

#include <optional>
#include <string>
#include <string_view>

namespace devour::client {

enum class ProfileLifecycleError {
    None,
    TrustRejected,
    CacheFailure,
    ResetFailure,
};

struct ProfileLifecycleResult {
    std::optional<profile::ProfileManifest> manifest;
    ProfileLifecycleError error{ProfileLifecycleError::None};
    profile::ManifestError trustError{profile::ManifestError::None};
    profile::ManifestCacheError cacheError{
        profile::ManifestCacheError::None};
    profile::VersionResetDecision resetDecision{
        profile::VersionResetDecision::NotFound};
    bool idempotent{false};

    [[nodiscard]] bool accepted() const noexcept
    {
        return manifest.has_value() &&
            error == ProfileLifecycleError::None;
    }
};

class IProfileLifecycle {
public:
    [[nodiscard]] virtual ProfileLifecycleResult install(
        std::string_view deviceId,
        std::string_view profileId,
        std::string_view encryptionKeyId,
        std::string_view signedManifest) = 0;

    [[nodiscard]] virtual ProfileLifecycleResult load(
        std::string_view deviceId,
        std::string_view profileId,
        std::string_view encryptionKeyId) = 0;

    [[nodiscard]] virtual ProfileLifecycleError clearAuthorized(
        std::string_view profileId,
        std::string_view lifecycleOperationId) = 0;

    virtual ~IProfileLifecycle() = default;
};

class ProfileLifecycle final : public IProfileLifecycle {
public:
    ProfileLifecycle(
        profile::ManifestTrustPolicy basePolicy,
        profile::TrustedSigningKeys trustedKeys,
        profile::FileManifestCache& cache,
        profile::IManifestVersionStore& versionStore,
        profile::IManifestVersionReset& versionReset,
        const profile::IWallClock& clock);

    [[nodiscard]] ProfileLifecycleResult install(
        std::string_view deviceId,
        std::string_view profileId,
        std::string_view encryptionKeyId,
        std::string_view signedManifest) override;

    [[nodiscard]] ProfileLifecycleResult load(
        std::string_view deviceId,
        std::string_view profileId,
        std::string_view encryptionKeyId) override;

    [[nodiscard]] ProfileLifecycleError clearAuthorized(
        std::string_view profileId,
        std::string_view lifecycleOperationId) override;

private:
    [[nodiscard]] profile::ManifestTrustService makeTrustService(
        std::string_view deviceId,
        std::string_view encryptionKeyId);

    profile::ManifestTrustPolicy basePolicy_;
    profile::TrustedSigningKeys trustedKeys_;
    profile::FileManifestCache& cache_;
    profile::IManifestVersionStore& versionStore_;
    profile::IManifestVersionReset& versionReset_;
    const profile::IWallClock& clock_;
};

[[nodiscard]] std::string_view profileLifecycleErrorCode(
    ProfileLifecycleError error) noexcept;

} // namespace devour::client
