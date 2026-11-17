#pragma once

#if defined(__APPLE__)

#include "profile/ManifestTrust.h"

#include <cstdint>
#include <memory>
#include <span>
#include <string>
#include <string_view>

namespace devour::profile {

class AppleKeychainManifestVersionStore final
    : public IManifestVersionStore
    , public IManifestVersionReset {
public:
    explicit AppleKeychainManifestVersionStore(
        std::string service,
        std::string accessGroup = {});
    ~AppleKeychainManifestVersionStore() override;

    AppleKeychainManifestVersionStore(
        const AppleKeychainManifestVersionStore&) = delete;
    AppleKeychainManifestVersionStore& operator=(
        const AppleKeychainManifestVersionStore&) = delete;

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
    class Impl;
    std::unique_ptr<Impl> impl_;
};

} // namespace devour::profile

#endif
