#pragma once

#include "profile/ManifestTrust.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <string>
#include <string_view>

namespace devour::profile {

struct ParsedSignedManifest {
    ProfileManifest manifest;
    std::string canonicalUnsignedPayload;
    std::string signingKeyId;
    std::array<std::uint8_t, 64> signature{};
};

struct ManifestParseResult {
    std::optional<ParsedSignedManifest> parsed;
    ManifestError error{ManifestError::None};
};

class ManifestParser {
public:
    [[nodiscard]] static ManifestParseResult parse(
        std::string_view document,
        std::size_t maxDocumentBytes,
        int maxJsonDepth);
};

} // namespace devour::profile

