#pragma once

#include "client/UpdateReleaseManifest.h"

#include <chrono>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace devour::client {

struct UpdateReleaseTrustPolicy {
    std::string expectedAudience{std::string(UpdateReleaseAudience)};
    std::string expectedChannel{std::string(UpdateReleaseStableChannel)};
    std::string expectedPlatform{std::string(UpdateReleasePlatform)};
    std::string expectedArch{std::string(UpdateReleaseArch)};
    std::string expectedUpgradeCode{std::string(DevourWindowsUpgradeCode)};
    std::string installedVersion;
    std::uint64_t currentAuthorizedFloor{BaselineUpdateReleaseSeq};
    bool trustedClock{true};
    bool policyRolloutAllowed{false};
    std::string rolloutDeviceId;
    std::uint64_t lastTrustedUnixSeconds{0U};
    std::chrono::seconds maxForwardClockSkew{300};
    std::chrono::seconds maxValidity{MaxUpdateReleaseValidity};
    profile::TrustedSigningKeys trustedUpdateKeys;
};

struct UpdateReleaseAcceptance {
    std::optional<UpdateReleaseManifest> manifest;
    UpdateReleaseError error{UpdateReleaseError::None};
    [[nodiscard]] bool accepted() const noexcept { return manifest.has_value() && error == UpdateReleaseError::None; }
};

class UpdateReleaseTrustService final {
public:
    UpdateReleaseTrustService(UpdateReleaseTrustPolicy policy, const profile::IWallClock& clock);
    [[nodiscard]] UpdateReleaseAcceptance accept(std::string_view document) const noexcept;
    [[nodiscard]] UpdateReleaseAcceptance acceptParsed(UpdateReleaseManifest manifest) const noexcept;
private:
    [[nodiscard]] UpdateReleaseAcceptance acceptAuthoritativeParsed(UpdateReleaseManifest manifest) const noexcept;
    UpdateReleaseTrustPolicy policy_;
    const profile::IWallClock& clock_;
};

[[nodiscard]] std::optional<std::uint32_t> updateReleaseRolloutBucket(
    std::string_view rolloutNamespace, std::string_view canonicalDeviceId) noexcept;

} // namespace devour::client