#pragma once

#ifdef _WIN32

#include "profile/ManifestTrust.h"

#include <filesystem>
#include <string>
#include <string_view>

namespace devour::profile {

class WindowsDpapiManifestVersionStore final
    : public IManifestVersionStore
    , public IManifestVersionReset {
public:
    explicit WindowsDpapiManifestVersionStore(
        std::filesystem::path rootDirectory);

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

    // The caller must verify enrollment/revocation authorization before
    // constructing this explicit lifecycle request.
    [[nodiscard]] VersionResetDecision resetAuthorized(
        const AuthorizedManifestVersionReset& request) override;

private:
    [[nodiscard]] std::filesystem::path statePath(
        std::string_view storageKey) const;

    std::filesystem::path rootDirectory_;
};

} // namespace devour::profile

#endif
