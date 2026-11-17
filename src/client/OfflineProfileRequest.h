#pragma once

#include "client/SignedProfileImportFile.h"

#include <cstdint>
#include <string>

namespace devour::client {

// Deliberately contains no credential, bearer token or key material. This
// document selects an already-enrolled identity; it cannot authorize issuance.
struct OfflineProfileRequestMetadata {
    std::string deviceId;
    std::string profileId;
    std::string recipientKeyId;
    std::string bootSessionId;
    std::uint64_t bootElapsedMilliseconds{0U};
    std::uint64_t minimumManifestVersion{0U};
};

[[nodiscard]] SignedProfileImportDocument makeOfflineProfileRequestDocument(
    const OfflineProfileRequestMetadata& metadata) noexcept;

} // namespace devour::client
