#include "profile/ManifestVersionAtomicStore.h"

#include "profile/ManifestVersionRecordCodec.h"
#include "profile/OpenSslCrypto.h"
#include "profile/StorageSupport.h"

#include <algorithm>
#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string_view>
#include <utility>

namespace devour::profile {
namespace {

constexpr std::size_t MaximumConfiguredCasAttempts = 64U;

[[nodiscard]] std::optional<std::array<std::uint8_t, 32>> bindingFor(
    const std::span<const std::uint8_t> record) noexcept
{
    return sha256(std::string_view(
        reinterpret_cast<const char*>(record.data()), record.size()));
}

[[nodiscard]] SecretBytes makeRecord(
    const std::string_view profileId,
    const std::uint64_t version,
    const std::uint64_t epoch,
    const std::span<const std::uint8_t, 32> digest)
{
    manifest_version_record::Record record{
        .version = version,
        .epoch = epoch,
    };
    std::ranges::copy(digest, record.digest.begin());
    return SecretBytes(
        manifest_version_record::serialize(profileId, record));
}

} // namespace

ManifestVersionAtomicStore::ManifestVersionAtomicStore(
    IManifestVersionRecordBackend& backend,
    const std::size_t maximumCasAttempts)
    : backend_(backend),
      maximumCasAttempts_(maximumCasAttempts)
{
    if (maximumCasAttempts_ == 0U ||
        maximumCasAttempts_ > MaximumConfiguredCasAttempts) {
        throw std::invalid_argument(
            "invalid manifest-version CAS attempt bound");
    }
}

VersionRecordPresence ManifestVersionAtomicStore::recordPresence(
    const std::string_view stateId)
{
    try {
        const auto storageKey = storage::profileStorageKey(stateId);
        if (!storageKey) {
            return VersionRecordPresence::Failure;
        }
        auto loaded = backend_.load(*storageKey);
        if (loaded.error == ManifestVersionRecordBackendError::NotFound) {
            return VersionRecordPresence::Absent;
        }
        if (!loaded.loaded() ||
            !manifest_version_record::parse(stateId, loaded.record.bytes())) {
            return VersionRecordPresence::Failure;
        }
        return VersionRecordPresence::Present;
    } catch (...) {
        return VersionRecordPresence::Failure;
    }
}

VersionDecision ManifestVersionAtomicStore::checkExisting(
    const std::string_view stateId,
    const std::uint64_t version,
    const std::span<const std::uint8_t, 32> canonicalDigest)
{
    try {
        const auto storageKey = storage::profileStorageKey(stateId);
        if (!storageKey || version == 0U) {
            return VersionDecision::Failure;
        }
        // One protected load supplies the record used for the comparison.
        // Never retry with add/replace, including after a NotFound result.
        auto loaded = backend_.load(*storageKey);
        if (!loaded.loaded()) {
            return VersionDecision::Failure;
        }
        const auto existing = manifest_version_record::parse(
            stateId, loaded.record.bytes());
        if (!existing) {
            return VersionDecision::Failure;
        }
        const auto decision = manifest_version_record::evaluateAdvance(
            *existing, version, canonicalDigest);
        return decision == VersionDecision::Advanced
            ? VersionDecision::Failure : decision;
    } catch (...) {
        return VersionDecision::Failure;
    }
}

VersionDecision ManifestVersionAtomicStore::checkAndAdvance(
    const std::string_view profileId,
    const std::uint64_t version,
    const std::span<const std::uint8_t, 32> canonicalDigest)
{
    return checkAndAdvanceEpoch(
        profileId, version, 0U, canonicalDigest);
}

VersionDecision ManifestVersionAtomicStore::checkAndAdvanceEpoch(
    const std::string_view profileId,
    const std::uint64_t version,
    const std::uint64_t epoch,
    const std::span<const std::uint8_t, 32> canonicalDigest)
{
    try {
        const auto storageKey = storage::profileStorageKey(profileId);
        if (!storageKey || version == 0U) {
            return VersionDecision::Failure;
        }

        for (std::size_t attempt = 0; attempt < maximumCasAttempts_;
             ++attempt) {
            auto loaded = backend_.load(*storageKey);
            if (loaded.error ==
                ManifestVersionRecordBackendError::NotFound) {
                auto record = makeRecord(
                    profileId, version, epoch, canonicalDigest);
                const auto binding = bindingFor(record.bytes());
                if (!binding) {
                    return VersionDecision::Failure;
                }
                const auto result = backend_.addIfAbsent(
                    *storageKey, record.bytes(), *binding);
                if (result == ManifestVersionRecordBackendError::None) {
                    return VersionDecision::Advanced;
                }
                if (result ==
                    ManifestVersionRecordBackendError::Conflict) {
                    continue;
                }
                return VersionDecision::Failure;
            }
            if (!loaded.loaded()) {
                return VersionDecision::Failure;
            }

            const auto existing = manifest_version_record::parse(
                profileId, loaded.record.bytes());
            if (!existing) {
                return VersionDecision::Failure;
            }
            const auto decision = manifest_version_record::evaluateAdvance(
                *existing, version, epoch, canonicalDigest);
            if (decision != VersionDecision::Advanced) {
                return decision;
            }

            auto replacement = makeRecord(
                profileId, version, epoch, canonicalDigest);
            const auto expectedBinding = bindingFor(loaded.record.bytes());
            const auto replacementBinding =
                bindingFor(replacement.bytes());
            if (!expectedBinding || !replacementBinding) {
                return VersionDecision::Failure;
            }
            const auto result = backend_.replaceIfBindingMatches(
                *storageKey,
                replacement.bytes(),
                *expectedBinding,
                *replacementBinding);
            if (result == ManifestVersionRecordBackendError::None) {
                return VersionDecision::Advanced;
            }
            if (result != ManifestVersionRecordBackendError::Conflict) {
                return VersionDecision::Failure;
            }
        }
        return VersionDecision::Failure;
    } catch (...) {
        return VersionDecision::Failure;
    }
}

VersionResetDecision ManifestVersionAtomicStore::resetAuthorized(
    const AuthorizedManifestVersionReset& request)
{
    try {
        const auto storageKey =
            storage::profileStorageKey(request.profileId);
        if (!storageKey ||
            !manifest_version_record::isValidLifecycleOperationId(
                request.lifecycleOperationId)) {
            return VersionResetDecision::InvalidRequest;
        }

        for (std::size_t attempt = 0; attempt < maximumCasAttempts_;
             ++attempt) {
            auto loaded = backend_.load(*storageKey);
            if (loaded.error ==
                ManifestVersionRecordBackendError::NotFound) {
                return VersionResetDecision::NotFound;
            }
            if (!loaded.loaded() ||
                !manifest_version_record::parse(
                    request.profileId, loaded.record.bytes())) {
                return VersionResetDecision::Failure;
            }
            const auto binding = bindingFor(loaded.record.bytes());
            if (!binding) {
                return VersionResetDecision::Failure;
            }
            const auto result = backend_.removeIfBindingMatches(
                *storageKey, *binding);
            if (result == ManifestVersionRecordBackendError::None) {
                return VersionResetDecision::Reset;
            }
            if (result != ManifestVersionRecordBackendError::NotFound &&
                result != ManifestVersionRecordBackendError::Conflict) {
                return VersionResetDecision::Failure;
            }
        }
        return VersionResetDecision::Failure;
    } catch (...) {
        return VersionResetDecision::Failure;
    }
}

} // namespace devour::profile
