#pragma once

#include "profile/ManifestTrust.h"
#include "profile/SecretBytes.h"

#include <cstddef>
#include <cstdint>
#include <span>
#include <string_view>

namespace devour::profile {

enum class ManifestVersionRecordBackendError {
    None,
    NotFound,
    Conflict,
    Failure,
};

struct ManifestVersionRecordBackendLoad {
    SecretBytes record;
    ManifestVersionRecordBackendError error{
        ManifestVersionRecordBackendError::NotFound};

    [[nodiscard]] bool loaded() const noexcept
    {
        return record.size() > 0U &&
            error == ManifestVersionRecordBackendError::None;
    }
};

class IManifestVersionRecordBackend {
public:
    [[nodiscard]] virtual ManifestVersionRecordBackendLoad load(
        std::string_view storageKey) = 0;
    [[nodiscard]] virtual ManifestVersionRecordBackendError addIfAbsent(
        std::string_view storageKey,
        std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> binding) = 0;
    [[nodiscard]] virtual ManifestVersionRecordBackendError
    replaceIfBindingMatches(
        std::string_view storageKey,
        std::span<const std::uint8_t> record,
        std::span<const std::uint8_t> expectedBinding,
        std::span<const std::uint8_t> replacementBinding) = 0;
    [[nodiscard]] virtual ManifestVersionRecordBackendError
    removeIfBindingMatches(
        std::string_view storageKey,
        std::span<const std::uint8_t> binding) = 0;
    virtual ~IManifestVersionRecordBackend() = default;
};

// Provides platform-neutral anti-rollback decisions over an atomic record
// backend. The backend must make add/replace/remove individually atomic.
class ManifestVersionAtomicStore final
    : public IManifestVersionStore
    , public IManifestVersionReset {
public:
    explicit ManifestVersionAtomicStore(
        IManifestVersionRecordBackend& backend,
        std::size_t maximumCasAttempts = 8U);

    [[nodiscard]] VersionRecordPresence recordPresence(
        std::string_view stateId) override;
    [[nodiscard]] VersionDecision checkExisting(
        std::string_view stateId,
        std::uint64_t version,
        std::span<const std::uint8_t, 32> canonicalDigest) override;
    [[nodiscard]] VersionDecision checkAndAdvance(
        std::string_view profileId,
        std::uint64_t version,
        std::span<const std::uint8_t, 32> canonicalDigest) override;
    [[nodiscard]] VersionDecision checkAndAdvanceEpoch(
        std::string_view profileId,
        std::uint64_t version,
        std::uint64_t epoch,
        std::span<const std::uint8_t, 32> canonicalDigest) override;
    [[nodiscard]] VersionResetDecision resetAuthorized(
        const AuthorizedManifestVersionReset& request) override;

private:
    IManifestVersionRecordBackend& backend_;
    std::size_t maximumCasAttempts_;
};

} // namespace devour::profile
