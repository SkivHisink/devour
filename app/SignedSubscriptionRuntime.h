#pragma once

#include "client/ClientApi.h"
#include "client/ClientSubscription.h"
#include "profile/ManifestCache.h"
#include "profile/ManifestTrust.h"

#include <chrono>
#include <cstddef>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>

namespace devour::app {

enum class SubscriptionProvenance { Unavailable, LegacyInformational, SignedSchema2 };

struct ClientSubscriptionResourceSnapshot {
    std::optional<client::SignedSubscriptionSnapshot> signedValue;
    std::optional<client::SubscriptionStatus> legacyValue;
    SubscriptionProvenance provenance{SubscriptionProvenance::Unavailable};
    std::string audience;
    bool available{false};
    bool authenticated{false};
    // Fresh/actionable signed data requires both immutable leases, durable
    // cache and consistent wall-time projection; legacy never sets it.
    bool freshSigned{false};
    // A clean schema2 unavailable response after acquisition withdraws action
    // authority. Only authenticated modified200 + durable store clears it.
    bool capabilityUnavailable{false};
    // Internal per-call provenance for the lifecycle's process-wide latch.
    // True only for this call's accepted Modified200 with durable cache and
    // a confirmed intact protected floor; cache/304/failures never set it.
    bool durableModifiedResponse{false};
    bool legacyFallbackBlocked{true};
    profile::VersionRecordPresence signedFloorPresence{profile::VersionRecordPresence::Failure};
    // Both deadlines are captured once per immutable signed version. UI
    // delivery, cache reads, repeated200/304 and wall rollback never reanchor.
    std::optional<std::chrono::steady_clock::time_point> freshnessDeadline;
    // min(metadata expiry, Active paid expiry / Grace grace end); Suspended
    // uses metadata expiry. An inner boundary cannot revive after rollback.
    std::optional<std::chrono::steady_clock::time_point> actionableDeadline;
    client::ClientApiError apiError{client::ClientApiError::None};
    client::ClientApiError legacyApiError{client::ClientApiError::None};
    client::SignedPolicyError trustError{client::SignedPolicyError::None};
    profile::ManifestCacheError cacheError{profile::ManifestCacheError::None};
};

using SubscriptionSignedFetch = std::function<client::ClientApiResult<client::SignedResourceResponse>(std::string_view etag)>;
using SubscriptionLegacyFetch = std::function<client::ClientApiResult<client::SubscriptionStatus>()>;
using SubscriptionSteadyClock = std::function<std::chrono::steady_clock::time_point()>;

struct SignedSubscriptionConfiguration {
    std::filesystem::path cacheDirectory;
    profile::TrustedSigningKeys signingKeys;
    profile::SemanticVersion currentClientVersion;
    std::size_t maximumDocumentBytes{64U * 1024U};
    std::function<bool(const std::function<void()>&)> storageMutationAdmission;
};

// Synchronous work for the existing serial lifecycle worker, with no native
// agent/network/listener/thread creation. Up to32 device scopes are retained;
// new scopes beyond that ceiling fail closed without evicting old leases.
class SignedSubscriptionRuntime final {
public:
    SignedSubscriptionRuntime(SignedSubscriptionConfiguration configuration,
        profile::IManifestVersionStore& versionStore, const profile::IWallClock& wallClock,
        SubscriptionSignedFetch signedFetch, SubscriptionLegacyFetch legacyFetch,
        SubscriptionSteadyClock steadyClock = {});
    ~SignedSubscriptionRuntime();
    SignedSubscriptionRuntime(const SignedSubscriptionRuntime&) = delete;
    SignedSubscriptionRuntime& operator=(const SignedSubscriptionRuntime&) = delete;

    [[nodiscard]] ClientSubscriptionResourceSnapshot loadCached(std::string_view canonicalDeviceId);
    // Explicit withdrawal must be revalidated with a signed Modified200.
    // The caller can force an unconditional request for a process-wide latch
    // retained across runtime recreation; local404 also omits the ETag.
    [[nodiscard]] ClientSubscriptionResourceSnapshot refresh(std::string_view canonicalDeviceId,
        bool forceUnconditional=false);

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace devour::app
