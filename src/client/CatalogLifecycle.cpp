#include "client/CatalogLifecycle.h"

#include <utility>

namespace devour::client {
namespace {

bool mayUseCache(const ClientApiError error) noexcept
{
    return error == ClientApiError::TransportFailure ||
        error == ClientApiError::RequestTimeout ||
        error == ClientApiError::ServerUnavailable ||
        error == ClientApiError::RateLimited;
}

CatalogLifecycleResult fromAcceptance(
    profile::CatalogAcceptance acceptance,
    const CatalogSource source,
    const ClientApiError networkError = ClientApiError::None)
{
    if (!acceptance.accepted()) {
        return {
            .error = CatalogLifecycleError::TrustRejected,
            .apiError = networkError,
            .trustError = acceptance.error,
            .source = CatalogSource::None,
        };
    }
    return {
        .catalog = std::move(acceptance.catalog),
        .error = CatalogLifecycleError::None,
        .apiError = networkError,
        .trustError = profile::CatalogError::None,
        .cacheError = profile::ManifestCacheError::None,
        .source = source,
    };
}

} // namespace

CatalogLifecycle::CatalogLifecycle(
    IClientApi& api,
    profile::CatalogTrustService& trustService,
    profile::FileManifestCache& cache,
    IRequestIdGenerator& requestIds)
    : api_(api)
    , trustService_(trustService)
    , cache_(cache)
    , requestIds_(requestIds)
{
}

CatalogLifecycleResult CatalogLifecycle::refresh() noexcept
{
    try {
        const auto response = api_.fetchCatalog(
            {.requestId = requestIds_.nextUuid()});
        if (!response.succeeded()) {
            if (mayUseCache(response.error)) {
                auto result = loadCached(response.error);
                result.retryAfter = response.retryAfter;
                return result;
            }
            return {
                .error = CatalogLifecycleError::ApiFailure,
                .apiError = response.error,
                .retryAfter = response.retryAfter,
            };
        }
        return acceptAndStore(response.value->signedCatalog);
    } catch (...) {
        return {
            .error = CatalogLifecycleError::ApiFailure,
            .apiError = ClientApiError::TransportFailure,
        };
    }
}

CatalogLifecycleResult CatalogLifecycle::loadTrustedCache() noexcept
{
    return loadCached(ClientApiError::None, false);
}

CatalogLifecycleResult CatalogLifecycle::acceptAndStore(
    const std::string_view document) noexcept
{
    try {
        auto acceptance = trustService_.accept(document);
        if (!acceptance.accepted()) {
            return {
                .error = CatalogLifecycleError::TrustRejected,
                .trustError = acceptance.error,
            };
        }
        const auto cacheError =
            cache_.store(trustService_.stateId(), document);
        if (cacheError != profile::ManifestCacheError::None) {
            return {
                .error = CatalogLifecycleError::CacheFailure,
                .cacheError = cacheError,
            };
        }
        return fromAcceptance(
            std::move(acceptance), CatalogSource::Network);
    } catch (...) {
        return {
            .error = CatalogLifecycleError::TrustRejected,
            .trustError = profile::CatalogError::VersionStoreFailure,
        };
    }
}

CatalogLifecycleResult CatalogLifecycle::loadCached(
    const ClientApiError networkError,
    const bool missingIsApiFailure) noexcept
{
    try {
        auto cached = cache_.load(trustService_.stateId());
        if (!cached.loaded()) {
            if (networkError == ClientApiError::None && cached.error == profile::ManifestCacheError::NotFound)
                return {}; // Normal optional startup-cache miss.
            return {
                .error = cached.error ==
                        profile::ManifestCacheError::NotFound &&
                        missingIsApiFailure
                    ? CatalogLifecycleError::ApiFailure
                    : CatalogLifecycleError::CacheFailure,
                .apiError = networkError,
                .cacheError = cached.error,
            };
        }
        auto acceptance = trustService_.accept(cached.document);
        if (!acceptance.accepted() && acceptance.error == profile::CatalogError::Expired) {
            if (networkError == ClientApiError::None) return {};
            return {.error=CatalogLifecycleError::ApiFailure,.apiError=networkError};
        }
        return fromAcceptance(std::move(acceptance), CatalogSource::Cache, networkError);
    } catch (...) {
        return {
            .error = CatalogLifecycleError::CacheFailure,
            .apiError = networkError,
            .cacheError = profile::ManifestCacheError::ReadFailure,
        };
    }
}

std::string_view catalogLifecycleErrorCode(
    const CatalogLifecycleError error) noexcept
{
    switch (error) {
    case CatalogLifecycleError::None:
        return "none";
    case CatalogLifecycleError::ApiFailure:
        return "api_failure";
    case CatalogLifecycleError::TrustRejected:
        return "trust_rejected";
    case CatalogLifecycleError::CacheFailure:
        return "cache_failure";
    }
    return "unknown";
}

std::string_view catalogSourceCode(const CatalogSource source) noexcept
{
    switch (source) {
    case CatalogSource::None:
        return "none";
    case CatalogSource::Network:
        return "network";
    case CatalogSource::Cache:
        return "cache";
    }
    return "unknown";
}

} // namespace devour::client
