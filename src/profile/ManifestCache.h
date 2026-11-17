#pragma once

#include "profile/ManifestTrust.h"

#include <cstddef>
#include <filesystem>
#include <functional>
#include <optional>
#include <string>
#include <string_view>

namespace devour::profile {

enum class ManifestCacheError {
    None,
    InvalidProfileId,
    NotFound,
    DocumentTooLarge,
    CreateDirectoryFailure,
    UnsafePath,
    ReadFailure,
    WriteFailure,
    FlushFailure,
    ReplaceFailure,
    RemoveFailure,
    WriteAdmissionDenied,
};

struct ManifestCacheRead {
    std::string document;
    ManifestCacheError error{ManifestCacheError::None};

    [[nodiscard]] bool loaded() const noexcept
    {
        return error == ManifestCacheError::None;
    }
};

class FileManifestCache final {
public:
    // Admission synchronously executes the mutation under runtime writer authority.
    // An unset callback preserves the existing in-process composition.
    explicit FileManifestCache(
        std::filesystem::path rootDirectory,
        std::size_t maxDocumentBytes = 5U * 1024U * 1024U,
        std::function<bool(const std::function<void()>&)> storageMutationAdmission = {});

    [[nodiscard]] ManifestCacheError store(
        std::string_view profileId,
        std::string_view document) const;

    [[nodiscard]] ManifestCacheRead load(
        std::string_view profileId) const;

    [[nodiscard]] ManifestCacheError remove(
        std::string_view profileId) const;

private:
    [[nodiscard]] ManifestCacheError runMutation(
        const std::function<ManifestCacheError()>& mutation) const;

    [[nodiscard]] std::optional<std::filesystem::path> pathFor(
        std::string_view profileId) const;

    std::filesystem::path rootDirectory_;
    std::size_t maxDocumentBytes_;
    std::function<bool(const std::function<void()>&)> storageMutationAdmission_;
};

struct TrustedManifestResult {
    std::optional<ProfileManifest> manifest;
    ManifestError trustError{ManifestError::None};
    ManifestCacheError cacheError{ManifestCacheError::None};
    bool idempotent{false};

    [[nodiscard]] bool accepted() const noexcept
    {
        return manifest.has_value() && trustError == ManifestError::None &&
            cacheError == ManifestCacheError::None;
    }
};

class TrustedManifestCache final {
public:
    TrustedManifestCache(
        ManifestTrustService& trustService,
        FileManifestCache& cache);

    [[nodiscard]] TrustedManifestResult acceptAndStore(
        std::string_view expectedProfileId,
        std::string_view document);

    [[nodiscard]] TrustedManifestResult loadAndAccept(
        std::string_view expectedProfileId);

private:
    ManifestTrustService& trustService_;
    FileManifestCache& cache_;
};

[[nodiscard]] std::string_view manifestCacheErrorCode(
    ManifestCacheError error) noexcept;

} // namespace devour::profile
