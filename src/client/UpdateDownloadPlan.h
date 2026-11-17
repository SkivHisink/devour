#pragma once

#include "client/UpdateReleaseManifest.h"

#include <cstdint>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::client {

enum class UpdateDownloadPlanError {
    None,
    InvalidRequest,
    UnsafeUrl,
    RedirectLimitExceeded,
    RedirectNotAllowlisted,
    UnsafeResolvedAddress,
    SizeMismatch,
    HashMismatch,
    Cancelled,
};

struct UpdateDownloadTarget {
    std::string url;
    std::uint64_t expectedSize{0U};
    std::string expectedSha256;
};

struct UpdateDownloadPlan {
    std::vector<UpdateDownloadTarget> mirrors;
    std::uint32_t maximumRedirects{3U};
    std::uint64_t maximumArtifactBytes{MaxUpdateArtifactBytes};
};

struct UpdateDownloadRedirectDecision {
    UpdateDownloadPlanError error{UpdateDownloadPlanError::None};
    std::uint32_t redirectCount{0U};
    [[nodiscard]] bool accepted() const noexcept { return error == UpdateDownloadPlanError::None; }
};

[[nodiscard]] std::optional<UpdateDownloadPlan> makeUpdateDownloadPlan(const UpdateReleaseManifest& manifest) noexcept;
[[nodiscard]] UpdateDownloadPlanError validateUpdateDownloadUrl(std::string_view url) noexcept;
[[nodiscard]] UpdateDownloadPlanError validateUpdateResolvedAddress(std::string_view ipAddress) noexcept;
[[nodiscard]] UpdateDownloadRedirectDecision validateUpdateRedirect(
    const UpdateDownloadPlan& plan,
    std::string_view currentUrl,
    std::string_view nextUrl,
    std::uint32_t previousRedirects) noexcept;
[[nodiscard]] UpdateDownloadPlanError validateCompletedUpdateDownload(
    const UpdateDownloadTarget& target,
    std::uint64_t observedSize,
    std::string_view observedSha256) noexcept;
[[nodiscard]] std::string_view updateDownloadPlanErrorCode(UpdateDownloadPlanError error) noexcept;

} // namespace devour::client