#pragma once

#if defined(__ANDROID__)

#include "client/ClientApi.h"
#include "profile/SecretBytes.h"

#include <cstdint>
#include <memory>
#include <optional>
#include <span>

namespace devour::app {

struct AndroidProfileRenewalPlan {
    profile::SecretBytes bytes;
    // Preparing a route token registers an Android network callback. Keep its
    // owner until Java has consumed the tokens into Parcelable Networks.
    std::shared_ptr<void> platformOwner;
};

// The private service supplies bounded identity metadata and an attempt fence.
// Only the authenticated existing lifecycle may prepare the renewed handoffs.
[[nodiscard]] std::optional<AndroidProfileRenewalPlan> prepareAndroidProfileRenewal(
    std::span<const std::uint8_t> request,
    const client::ClientApiRequestControl& control);

[[nodiscard]] bool isAndroidProfileRenewalInvocation(int argc, char* argv[]) noexcept;
[[nodiscard]] int runAndroidProfileRenewal(int argc, char* argv[]);

} // namespace devour::app

#endif
