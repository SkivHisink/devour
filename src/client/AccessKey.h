#pragma once

#include "client/DeviceIdentity.h"
#include "profile/SecretBytes.h"

#include <array>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

namespace devour::client {

// V2 wire bits, MSB first: version 10, secret128, one or two IPv4:port
// endpoints (32+16 bits each), CRC20, zero padding (2 or 4 bits). The CRC
// covers every preceding bit: polynomial 0x9BDF3, init/xorout 0, no reflection.
// Endpoint count is determined by the exact 40/50-symbol length. Render four
// Crockford Base32 symbols per group, with '-' separators.
//
// Identity derivations remain v1: first16 SHA256(id.v1 NUL secret) for keyId,
// SHA256(sign.v1 NUL secret) for the Ed25519 seed. Endpoints do not alter key
// identity or possession proofs. The endpoints select where TLS identity is
// checked; the checksum never authenticates a server.
inline constexpr std::size_t AccessKeySecretBytes = 16U;
inline constexpr std::size_t LegacyAccessKeyCharacters = 28U;
inline constexpr std::size_t AccessKeyOneEndpointCharacters = 40U;
inline constexpr std::size_t AccessKeyTwoEndpointCharacters = 50U;
inline constexpr std::size_t AccessKeyCharacters = AccessKeyTwoEndpointCharacters;
inline constexpr std::size_t AccessKeyGroupCharacters = 4U;
inline constexpr std::size_t AccessKeyIdCharacters = 32U;
inline constexpr std::size_t MaxAccessKeyInputBytes = 1024U;

enum class AccessKeyInputKind {
    Key,
    TelegramInvite,
    PairingCode,
    Link,
    Oversized,
};

struct FriendInviteClientCapabilities {
    bool signedTrialStatus{false};
    bool applicationInviteRedemption{false};
};

[[nodiscard]] constexpr FriendInviteClientCapabilities
currentFriendInviteClientCapabilities() noexcept
{
    return {};
}

enum class AccessKeyError {
    None,
    Empty,
    TooShort,
    TooLong,
    InvalidCharacter,
    ChecksumMismatch,
    DerivationFailure,
    LegacyFormat,
    UnsupportedVersion,
    InvalidEndpoint,
    NonCanonicalPadding,
};

struct AccessKeyEndpoint {
    std::array<std::uint8_t, 4> ipv4{};
    std::uint16_t port{0};

    bool operator==(const AccessKeyEndpoint&) const = default;
};

// What survives parsing. The secret itself deliberately does not: everything
// the client needs downstream is derived here, so no caller can leak it.
struct AccessKeyMaterial {
    std::string keyId;
    DevicePublicKey signingPublicKey{};
    profile::SecretBytes signingPrivateKey;
    // Canonical HTTPS origins decoded from the key, in issuer preference order.
    std::vector<std::string> bootstrapOrigins;
};

struct AccessKeyParse {
    std::optional<AccessKeyMaterial> material;
    AccessKeyError error{AccessKeyError::None};

    [[nodiscard]] bool parsed() const noexcept
    {
        return material.has_value() && error == AccessKeyError::None;
    }
};

// Cheap input boundary used before formatting/parsing. It intentionally only
// classifies Telegram invite/link/pairing-code shapes; it does not extract
// endpoints, invite tokens or authority from them.
[[nodiscard]] AccessKeyInputKind accessKeyInputKind(
    std::string_view text) noexcept;

// Strict wire parser: accepts ASCII case, spaces/dashes and Crockford aliases
// O -> 0, I/L -> 1. Human paste labels and Cyrillic visual equivalents belong
// to normalizeAccessKeyInput; they are never accepted by this API implicitly.
[[nodiscard]] AccessKeyParse parseAccessKey(std::string_view text) noexcept;

// Canonical rendering for tooling/tests. Explicit endpoints are mandatory:
// no application default or compiled server can supply the bootstrap route.
[[nodiscard]] std::string formatAccessKey(
    std::span<const std::uint8_t> secret,
    std::span<const AccessKeyEndpoint> endpoints);

// UI boundary: pass the original draft, including whitespace. Regroups partial
// ASCII input; accepts Key:/Access key:/AccessKey:/Ключ: labels, paired quotes,
// whitespace and explicit Cyrillic equivalents АВЕКМНОРСТУХ (either case).
// A whole grouped key may be extracted from surrounding plain text. Ambiguous,
// oversized or invalid input is preserved (bounded to MaxAccessKeyInputBytes+1)
// for rejection; no character, key suffix or checksum is guessed or repaired.
// Parse/complete/submit the returned text, rather than the original draft.
[[nodiscard]] std::string normalizeAccessKeyInput(std::string_view text);

// True once the input holds a full key that also passes its own checksum, which
// is what an "Activate" button should gate on.
[[nodiscard]] bool isCompleteAccessKeyInput(std::string_view text) noexcept;

[[nodiscard]] bool isValidAccessKeyId(std::string_view keyId) noexcept;

// Binds a proof of possession to the request it authorises.
//
// Without this the proof authorises "an enrolment", not "this enrolment":
// anyone who observed one could attach it to their own device keys and take a
// slot on the subscription. Carried as the proof's nonce, which the service
// recomputes from the request body, so a proof lifted from one request is
// worthless against another.
//
// Every field the service later trusts is covered, including the platform and
// version strings: they reach the provisioner and are stored on the device, so
// an intermediary who raced a captured proof with an altered body could
// otherwise change what this device claims to be and let the real client
// finish the enrolment.
//
// The issuing service derives the same value in client_api/access_key.py.
[[nodiscard]] std::optional<std::string> accessKeyProofNonce(
    const DevicePublicKey& signingPublicKey,
    std::string_view encryptionKeyId,
    std::string_view platform,
    std::string_view appVersion);

[[nodiscard]] std::string_view accessKeyErrorCode(
    AccessKeyError error) noexcept;

} // namespace devour::client
