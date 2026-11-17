#include "client/OfflineProfileRequest.h"

#include "profile/ProfileManifest.h"
#include "profile/StorageSupport.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <limits>

namespace devour::client {

SignedProfileImportDocument makeOfflineProfileRequestDocument(
    const OfflineProfileRequestMetadata& metadata) noexcept
{
    try {
        const auto alphaNumeric = [](const char value) {
            return (value >= 'a' && value <= 'z') || (value >= '0' && value <= '9');
        };
        if (!profile::storage::isCanonicalUuid(metadata.deviceId) ||
            !profile::storage::isCanonicalUuid(metadata.profileId) ||
            metadata.recipientKeyId.empty() || metadata.recipientKeyId.size() > 64U ||
            !alphaNumeric(metadata.recipientKeyId.front()) ||
            !std::ranges::all_of(metadata.recipientKeyId, [&](const char value) {
                return alphaNumeric(value) || value == '.' || value == '_' || value == '-';
            }) || !profile::isValidManifestBootSessionId(metadata.bootSessionId) ||
            metadata.minimumManifestVersion == 0U || metadata.minimumManifestVersion >
                static_cast<std::uint64_t>((std::numeric_limits<std::int64_t>::max)())) {
            return {.error = SignedProfileImportError::InvalidInput};
        }
        const nlohmann::json request{
            {"schema", 1}, {"kind", "devour-offline-profile-request"},
            {"device_id", metadata.deviceId}, {"profile_id", metadata.profileId},
            {"recipient_key_id", metadata.recipientKeyId},
            {"boot_session_id", metadata.bootSessionId},
            {"boot_elapsed_milliseconds", metadata.bootElapsedMilliseconds},
            {"minimum_manifest_version", metadata.minimumManifestVersion},
        };
        return {.document = request.dump()};
    } catch (...) {
        return {.error = SignedProfileImportError::Unavailable};
    }
}

} // namespace devour::client
