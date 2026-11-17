#pragma once

#include "profile/ManifestTrust.h"

#include <string_view>

namespace devour::profile {

// Build-provisioned roots only. Neither manifests nor API responses may add
// keys to this ring. A current key is mandatory; the optional next key is an
// overlap pin, not a preference or an unauthenticated root-update mechanism.
// Throws std::invalid_argument for malformed/incomplete or duplicate pins.
[[nodiscard]] TrustedSigningKeys trustedSigningKeysFromConfiguration(
    std::string_view currentKeyId,
    std::string_view currentPublicKeyHex,
    std::string_view nextKeyId = {},
    std::string_view nextPublicKeyHex = {});

} // namespace devour::profile
