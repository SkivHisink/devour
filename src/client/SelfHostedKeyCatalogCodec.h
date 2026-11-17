#pragma once

#include "client/SelfHostedKeyCatalog.h"

#include <optional>
#include <string_view>

namespace devour::client {

enum class SelfHostedKeyCatalogCodecError {
    None,
    Empty,
    TooLarge,
    UnsupportedVersion,
    Malformed,
    DuplicateKey,
    InvalidRecord,
    InternalFailure,
};

struct SelfHostedKeyCatalogEncodeResult {
    profile::SecretBytes bytes;
    SelfHostedKeyCatalogCodecError error{SelfHostedKeyCatalogCodecError::None};
    [[nodiscard]] bool encoded() const noexcept
    {
        return bytes.size() != 0U && error == SelfHostedKeyCatalogCodecError::None;
    }
};

struct SelfHostedKeyCatalogDecodeResult {
    std::optional<SelfHostedKeyCatalog> catalog;
    SelfHostedKeyCatalogCodecError error{SelfHostedKeyCatalogCodecError::None};
    [[nodiscard]] bool decoded() const noexcept
    {
        return catalog.has_value() && error == SelfHostedKeyCatalogCodecError::None;
    }
};

// This is a bounded plaintext codec, not an encrypted store. Output contains
// private material and must remain in zeroing memory or be protected by the
// platform store before any persistence. It never reads/writes files.
class SelfHostedKeyCatalogCodec final {
public:
    [[nodiscard]] static SelfHostedKeyCatalogEncodeResult encode(
        const SelfHostedKeyCatalog& catalog) noexcept;
    [[nodiscard]] static SelfHostedKeyCatalogDecodeResult decode(
        const profile::SecretBytes& bytes) noexcept;
};

[[nodiscard]] std::string_view selfHostedKeyCatalogCodecErrorCode(
    SelfHostedKeyCatalogCodecError error) noexcept;

} // namespace devour::client
