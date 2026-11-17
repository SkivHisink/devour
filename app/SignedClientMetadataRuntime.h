#pragma once

#include "client/ClientApi.h"
#include "client/ClientNoticesStatus.h"
#include "profile/ManifestCache.h"
#include "profile/ManifestTrust.h"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::app {

template <typename Value>
struct ClientMetadataResourceSnapshot {
    std::optional<Value> value;
    bool available{false};
    bool fresh{false};
    // Authenticated transport confirmed that no document is published. This
    // is a healthy empty result while freshnessDeadline remains live; it does
    // not grant any document, display or action authority.
    bool empty{false};
    client::ClientApiError apiError{client::ClientApiError::None};
    client::SignedPolicyError trustError{client::SignedPolicyError::None};
    profile::ManifestCacheError cacheError{profile::ManifestCacheError::None};
    // Captured process-local authority. UI delivery must not reanchor it.
    std::optional<std::chrono::steady_clock::time_point> freshnessDeadline;
};

struct NoticeEndDeadline {
    std::string audience;
    std::string id;
    std::uint64_t revision{0U};
    std::chrono::steady_clock::time_point deadline;
};

struct ClientMetadataSnapshot {
    ClientMetadataResourceSnapshot<client::NoticeSnapshot> notices;
    ClientMetadataResourceSnapshot<client::StatusSnapshot> status;
    client::NoticeContext context;
    std::string audience;
    std::string locale;
    // Separate immutable row authority survives envelope/locale replacement.
    std::vector<NoticeEndDeadline> noticeEndDeadlines;
};

using ClientMetadataFetch = std::function<client::ClientApiResult<client::SignedResourceResponse>(
    client::ClientSignedResource, std::string_view etag, std::string_view locale)>;
using ClientMetadataSteadyClock = std::function<std::chrono::steady_clock::time_point()>;

struct SignedClientMetadataConfiguration {
    std::filesystem::path cacheDirectory;
    profile::TrustedSigningKeys signingKeys;
    profile::SemanticVersion currentClientVersion;
    // Conservative client ceiling, distinct from the formal maximum shape.
    // A bounded server notice source can project beyond C1's 64 KiB limit.
    // Status retains its separate 64 KiB ceiling.
    std::size_t maximumDocumentBytes{768U * 1024U};
    std::chrono::seconds maximumStatusAge{300};
    std::function<bool(const std::function<void()>&)> storageMutationAdmission;
};

// Synchronous orchestration for the existing lifecycle worker. Network, wall
// time and monotonic time are injectable; this class never calls an agent or
// creates a listener/thread/network transport itself.
// Process memory retains at most 32 device/locale states and 4096 immutable
// notice row deadlines. Beyond those budgets new namespaces fail closed and
// new rows are hidden; existing expiry tombstones are never evicted.
class SignedClientMetadataRuntime final {
public:
    SignedClientMetadataRuntime(SignedClientMetadataConfiguration configuration,
        profile::IManifestVersionStore& versionStore, const profile::IWallClock& wallClock,
        ClientMetadataFetch fetch, ClientMetadataSteadyClock steadyClock = {});
    ~SignedClientMetadataRuntime();
    SignedClientMetadataRuntime(const SignedClientMetadataRuntime&) = delete;
    SignedClientMetadataRuntime& operator=(const SignedClientMetadataRuntime&) = delete;

    [[nodiscard]] ClientMetadataSnapshot loadCached(std::string_view canonicalDeviceId,
        std::string_view locale, client::NoticeContext context,
        std::vector<std::string> trustedActionOrigins = {});
    [[nodiscard]] ClientMetadataSnapshot refresh(std::string_view canonicalDeviceId,
        std::string_view locale, client::NoticeContext context,
        std::vector<std::string> trustedActionOrigins = {});

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace devour::app
