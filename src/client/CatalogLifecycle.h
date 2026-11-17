#pragma once

#include "client/ClientApi.h"
#include "client/ClientRuntime.h"
#include "profile/CatalogTrust.h"
#include "profile/ManifestCache.h"

#include <optional>
#include <string_view>

namespace devour::client {

enum class CatalogLifecycleError {
    None,
    ApiFailure,
    TrustRejected,
    CacheFailure,
};

enum class CatalogSource {
    None,
    Network,
    Cache,
};

struct CatalogLifecycleResult {
    std::optional<profile::PublicCatalog> catalog;
    CatalogLifecycleError error{CatalogLifecycleError::None};
    ClientApiError apiError{ClientApiError::None};
    profile::CatalogError trustError{profile::CatalogError::None};
    profile::ManifestCacheError cacheError{
        profile::ManifestCacheError::None};
    CatalogSource source{CatalogSource::None};
    std::optional<std::chrono::milliseconds> retryAfter;

    [[nodiscard]] bool accepted() const noexcept
    {
        return catalog.has_value() &&
            error == CatalogLifecycleError::None &&
            trustError == profile::CatalogError::None &&
            cacheError == profile::ManifestCacheError::None &&
            source != CatalogSource::None;
    }
};

class CatalogLifecycle {
public:
    CatalogLifecycle(
        IClientApi& api,
        profile::CatalogTrustService& trustService,
        profile::FileManifestCache& cache,
        IRequestIdGenerator& requestIds);

    [[nodiscard]] CatalogLifecycleResult
    refresh() noexcept;
    [[nodiscard]] CatalogLifecycleResult
    loadTrustedCache() noexcept;

private:
    [[nodiscard]] CatalogLifecycleResult acceptAndStore(
        std::string_view document) noexcept;
    [[nodiscard]] CatalogLifecycleResult loadCached(
        ClientApiError networkError,
        bool missingIsApiFailure = true) noexcept;

    IClientApi& api_;
    profile::CatalogTrustService& trustService_;
    profile::FileManifestCache& cache_;
    IRequestIdGenerator& requestIds_;
};

[[nodiscard]] std::string_view catalogLifecycleErrorCode(
    CatalogLifecycleError error) noexcept;
[[nodiscard]] std::string_view catalogSourceCode(
    CatalogSource source) noexcept;

} // namespace devour::client
