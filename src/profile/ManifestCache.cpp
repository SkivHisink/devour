#include "profile/ManifestCache.h"

#include "profile/StorageSupport.h"

#include <cstdint>
#include <stdexcept>
#include <utility>

namespace devour::profile {
namespace {

ManifestCacheError mapAtomicWriteError(
    const storage::AtomicWriteError error) noexcept
{
    switch (error) {
    case storage::AtomicWriteError::None:
        return ManifestCacheError::None;
    case storage::AtomicWriteError::CreateDirectoryFailure:
        return ManifestCacheError::CreateDirectoryFailure;
    case storage::AtomicWriteError::UnsafePath:
        return ManifestCacheError::UnsafePath;
    case storage::AtomicWriteError::OpenFailure:
    case storage::AtomicWriteError::WriteFailure:
        return ManifestCacheError::WriteFailure;
    case storage::AtomicWriteError::FlushFailure:
        return ManifestCacheError::FlushFailure;
    case storage::AtomicWriteError::ReplaceFailure:
        return ManifestCacheError::ReplaceFailure;
    }
    return ManifestCacheError::WriteFailure;
}

ManifestCacheError mapBoundedReadError(
    const storage::BoundedReadError error) noexcept
{
    switch (error) {
    case storage::BoundedReadError::None:
        return ManifestCacheError::None;
    case storage::BoundedReadError::NotFound:
        return ManifestCacheError::NotFound;
    case storage::BoundedReadError::UnsafePath:
        return ManifestCacheError::UnsafePath;
    case storage::BoundedReadError::TooLarge:
        return ManifestCacheError::DocumentTooLarge;
    case storage::BoundedReadError::OpenFailure:
    case storage::BoundedReadError::ReadFailure:
        return ManifestCacheError::ReadFailure;
    }
    return ManifestCacheError::ReadFailure;
}

ManifestCacheError mapRemoveError(
    const storage::RemoveFileError error) noexcept
{
    switch (error) {
    case storage::RemoveFileError::None:
        return ManifestCacheError::None;
    case storage::RemoveFileError::NotFound:
        return ManifestCacheError::NotFound;
    case storage::RemoveFileError::UnsafePath:
        return ManifestCacheError::UnsafePath;
    case storage::RemoveFileError::RemoveFailure:
    case storage::RemoveFileError::FlushFailure:
        return ManifestCacheError::RemoveFailure;
    }
    return ManifestCacheError::RemoveFailure;
}

TrustedManifestResult fromAcceptance(ManifestAcceptance acceptance)
{
    if (!acceptance.accepted()) {
        return {.trustError = acceptance.error};
    }
    return {
        .manifest = std::move(acceptance.manifest),
        .trustError = ManifestError::None,
        .cacheError = ManifestCacheError::None,
        .idempotent = acceptance.idempotent,
    };
}

} // namespace

FileManifestCache::FileManifestCache(
    std::filesystem::path rootDirectory,
    const std::size_t maxDocumentBytes,
    std::function<bool(const std::function<void()>&)> storageMutationAdmission)
    : rootDirectory_(std::move(rootDirectory))
    , maxDocumentBytes_(maxDocumentBytes)
    , storageMutationAdmission_(std::move(storageMutationAdmission))
{
    if (rootDirectory_.empty() || !rootDirectory_.is_absolute() ||
        maxDocumentBytes_ == 0U) {
        throw std::invalid_argument("invalid manifest cache configuration");
    }
}

ManifestCacheError FileManifestCache::runMutation(
    const std::function<ManifestCacheError()>& mutation) const
{
    if (!storageMutationAdmission_) return mutation();
    auto result = ManifestCacheError::WriteAdmissionDenied;
    bool invoked = false;
    try {
        const auto admitted = storageMutationAdmission_([&] {
            if (invoked) return;
            invoked = true;
            result = mutation();
        });
        if (!admitted || !invoked) return ManifestCacheError::WriteAdmissionDenied;
    } catch (...) {
        return ManifestCacheError::WriteAdmissionDenied;
    }
    return result;
}

ManifestCacheError FileManifestCache::store(
    const std::string_view profileId,
    const std::string_view document) const
{
    const auto path = pathFor(profileId);
    if (!path) {
        return ManifestCacheError::InvalidProfileId;
    }
    if (document.size() > maxDocumentBytes_) {
        return ManifestCacheError::DocumentTooLarge;
    }

    const auto bytes = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(document.data()),
        document.size());
    return runMutation([&] { return mapAtomicWriteError(storage::atomicWriteFile(*path, bytes)); });
}

ManifestCacheRead FileManifestCache::load(
    const std::string_view profileId) const
{
    const auto path = pathFor(profileId);
    if (!path) {
        return {.error = ManifestCacheError::InvalidProfileId};
    }

    auto read = storage::readFileBounded(*path, maxDocumentBytes_);
    if (!read.loaded()) {
        return {.error = mapBoundedReadError(read.error)};
    }
    return {
        .document = std::string(read.bytes.cbegin(), read.bytes.cend()),
    };
}

ManifestCacheError FileManifestCache::remove(
    const std::string_view profileId) const
{
    const auto path = pathFor(profileId);
    if (!path) {
        return ManifestCacheError::InvalidProfileId;
    }
    return runMutation([&] { return mapRemoveError(storage::removeFile(*path)); });
}

std::optional<std::filesystem::path> FileManifestCache::pathFor(
    const std::string_view profileId) const
{
    const auto key = storage::profileStorageKey(profileId);
    if (!key) {
        return std::nullopt;
    }
    return rootDirectory_ / (*key + ".manifest.json");
}

TrustedManifestCache::TrustedManifestCache(
    ManifestTrustService& trustService,
    FileManifestCache& cache)
    : trustService_(trustService)
    , cache_(cache)
{
}

TrustedManifestResult TrustedManifestCache::acceptAndStore(
    const std::string_view expectedProfileId,
    const std::string_view document)
{
    auto acceptance =
        trustService_.acceptForProfile(expectedProfileId, document);
    if (!acceptance.accepted()) {
        return {.trustError = acceptance.error};
    }

    const auto cacheError = cache_.store(expectedProfileId, document);
    if (cacheError != ManifestCacheError::None) {
        return {.cacheError = cacheError};
    }
    return fromAcceptance(std::move(acceptance));
}

TrustedManifestResult TrustedManifestCache::loadAndAccept(
    const std::string_view expectedProfileId)
{
    auto cached = cache_.load(expectedProfileId);
    if (!cached.loaded()) {
        return {.cacheError = cached.error};
    }
    return fromAcceptance(
        trustService_.acceptForProfile(expectedProfileId, cached.document));
}

std::string_view manifestCacheErrorCode(
    const ManifestCacheError error) noexcept
{
    switch (error) {
    case ManifestCacheError::None:
        return "none";
    case ManifestCacheError::InvalidProfileId:
        return "invalid_profile_id";
    case ManifestCacheError::NotFound:
        return "not_found";
    case ManifestCacheError::DocumentTooLarge:
        return "document_too_large";
    case ManifestCacheError::CreateDirectoryFailure:
        return "create_directory_failure";
    case ManifestCacheError::UnsafePath:
        return "unsafe_path";
    case ManifestCacheError::ReadFailure:
        return "read_failure";
    case ManifestCacheError::WriteFailure:
        return "write_failure";
    case ManifestCacheError::FlushFailure:
        return "flush_failure";
    case ManifestCacheError::ReplaceFailure:
        return "replace_failure";
    case ManifestCacheError::RemoveFailure:
        return "remove_failure";
    case ManifestCacheError::WriteAdmissionDenied:
        return "write_admission_denied";
    }
    return "unknown";
}

} // namespace devour::profile
