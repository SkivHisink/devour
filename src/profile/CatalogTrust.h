#pragma once

#include "profile/ManifestTrust.h"

#include <chrono>
#include <cstddef>
#include <optional>
#include <string>
#include <string_view>
#include <unordered_set>
#include <vector>

namespace devour::profile {

struct PublicCatalog {
    std::uint32_t schema{1};
    std::chrono::system_clock::time_point issuedAt;
    std::chrono::system_clock::time_point expiresAt;
    SemanticVersion minimumClientVersion;
    std::vector<std::string> protocols;
};

enum class CatalogError {
    None,
    DocumentTooLarge,
    InvalidJson,
    DuplicateKey,
    NestingTooDeep,
    InvalidShape,
    UnsupportedSchema,
    InvalidTimestamp,
    InvalidEncoding,
    DuplicateProtocol,
    UnsupportedSignature,
    UnknownSigningKey,
    BadSignature,
    CryptoFailure,
    ClientTooOld,
    UnsupportedProtocol,
    IssuedInFuture,
    Expired,
    InvalidValidityWindow,
    Rollback,
    VersionConflict,
    VersionStoreFailure,
};

struct CatalogTrustPolicy {
    std::size_t maxDocumentBytes{64U * 1024U};
    int maxJsonDepth{4};
    std::chrono::seconds maxForwardClockSkew{300};
    std::chrono::seconds maxValidity{3600};
    std::string stateId;
    SemanticVersion currentClientVersion;
    std::unordered_set<std::string> supportedProtocols;
};

struct CatalogAcceptance {
    std::optional<PublicCatalog> catalog;
    CatalogError error{CatalogError::None};
    bool idempotent{false};

    [[nodiscard]] bool accepted() const noexcept
    {
        return catalog.has_value() && error == CatalogError::None;
    }
};

class CatalogTrustService {
public:
    CatalogTrustService(
        CatalogTrustPolicy policy,
        TrustedSigningKeys trustedKeys,
        IManifestVersionStore& versionStore,
        const IWallClock& clock);

    [[nodiscard]] CatalogAcceptance accept(std::string_view document);
    [[nodiscard]] std::string_view stateId() const noexcept;

private:
    CatalogTrustPolicy policy_;
    TrustedSigningKeys trustedKeys_;
    IManifestVersionStore& versionStore_;
    const IWallClock& clock_;
};

[[nodiscard]] std::string_view catalogErrorCode(
    CatalogError error) noexcept;

} // namespace devour::profile
