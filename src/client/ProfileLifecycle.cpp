#include "client/ProfileLifecycle.h"

#include <utility>
#if defined(__ANDROID__)
#include <android/log.h>
#endif

namespace devour::client {
namespace {

ProfileLifecycleResult mapTrustedResult(
    profile::TrustedManifestResult result)
{
#if defined(__ANDROID__)
    __android_log_print(result.trustError == profile::ManifestError::None &&
            result.cacheError == profile::ManifestCacheError::None ? ANDROID_LOG_INFO : ANDROID_LOG_WARN,
        "DevourProfile", "code=130 event=verify trust=%u cache=%u accepted=%d idempotent=%d",
        static_cast<unsigned>(result.trustError), static_cast<unsigned>(result.cacheError),
        result.manifest.has_value() ? 1 : 0, result.idempotent ? 1 : 0);
#endif
    if (result.trustError != profile::ManifestError::None) {
        return {
            .error = ProfileLifecycleError::TrustRejected,
            .trustError = result.trustError,
            .cacheError = result.cacheError,
        };
    }
    if (result.cacheError != profile::ManifestCacheError::None) {
        return {
            .error = ProfileLifecycleError::CacheFailure,
            .trustError = result.trustError,
            .cacheError = result.cacheError,
        };
    }
    return {
        .manifest = std::move(result.manifest),
        .error = ProfileLifecycleError::None,
        .trustError = profile::ManifestError::None,
        .cacheError = profile::ManifestCacheError::None,
        .idempotent = result.idempotent,
    };
}

} // namespace

ProfileLifecycle::ProfileLifecycle(
    profile::ManifestTrustPolicy basePolicy,
    profile::TrustedSigningKeys trustedKeys,
    profile::FileManifestCache& cache,
    profile::IManifestVersionStore& versionStore,
    profile::IManifestVersionReset& versionReset,
    const profile::IWallClock& clock)
    : basePolicy_(std::move(basePolicy))
    , trustedKeys_(std::move(trustedKeys))
    , cache_(cache)
    , versionStore_(versionStore)
    , versionReset_(versionReset)
    , clock_(clock)
{
}

ProfileLifecycleResult ProfileLifecycle::install(
    const std::string_view deviceId,
    const std::string_view profileId,
    const std::string_view encryptionKeyId,
    const std::string_view signedManifest)
{
    try {
        auto trust =
            makeTrustService(deviceId, encryptionKeyId);
        profile::TrustedManifestCache trustedCache(trust, cache_);
        return mapTrustedResult(
            trustedCache.acceptAndStore(profileId, signedManifest));
    } catch (...) {
        return {.error = ProfileLifecycleError::TrustRejected,
            .trustError = profile::ManifestError::VersionStoreFailure};
    }
}

ProfileLifecycleResult ProfileLifecycle::load(
    const std::string_view deviceId,
    const std::string_view profileId,
    const std::string_view encryptionKeyId)
{
    try {
        auto trust =
            makeTrustService(deviceId, encryptionKeyId);
        profile::TrustedManifestCache trustedCache(trust, cache_);
        return mapTrustedResult(trustedCache.loadAndAccept(profileId));
    } catch (...) {
        return {.error = ProfileLifecycleError::TrustRejected,
            .trustError = profile::ManifestError::VersionStoreFailure};
    }
}

ProfileLifecycleError ProfileLifecycle::clearAuthorized(
    const std::string_view profileId,
    const std::string_view lifecycleOperationId)
{
    const auto cacheDecision = cache_.remove(profileId);
    if (cacheDecision != profile::ManifestCacheError::None &&
        cacheDecision != profile::ManifestCacheError::NotFound) {
        return ProfileLifecycleError::CacheFailure;
    }

    const auto resetDecision = versionReset_.resetAuthorized(
        {
            .profileId = std::string(profileId),
            .lifecycleOperationId =
                std::string(lifecycleOperationId),
        });
    if (resetDecision != profile::VersionResetDecision::Reset &&
        resetDecision != profile::VersionResetDecision::NotFound) {
        return ProfileLifecycleError::ResetFailure;
    }
    return ProfileLifecycleError::None;
}

profile::ManifestTrustService ProfileLifecycle::makeTrustService(
    const std::string_view deviceId,
    const std::string_view encryptionKeyId)
{
    auto policy = basePolicy_;
    policy.expectedDeviceId = deviceId;
    policy.expectedRecipientKeyId = encryptionKeyId;
    return profile::ManifestTrustService(
        std::move(policy), trustedKeys_, versionStore_, clock_);
}

std::string_view profileLifecycleErrorCode(
    const ProfileLifecycleError error) noexcept
{
    switch (error) {
    case ProfileLifecycleError::None:
        return "none";
    case ProfileLifecycleError::TrustRejected:
        return "trust_rejected";
    case ProfileLifecycleError::CacheFailure:
        return "cache_failure";
    case ProfileLifecycleError::ResetFailure:
        return "reset_failure";
    }
    return "unknown";
}

} // namespace devour::client
