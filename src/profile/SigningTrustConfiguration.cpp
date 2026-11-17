#include "profile/SigningTrustConfiguration.h"

#include <algorithm>
#include <cstdint>
#include <stdexcept>
#include <string>

namespace devour::profile {
namespace {

[[nodiscard]] bool validKeyId(const std::string_view value) noexcept
{
    const auto alphaNumeric = [](const char character) {
        return (character >= 'a' && character <= 'z') ||
            (character >= '0' && character <= '9');
    };
    return !value.empty() && value.size() <= 64U && alphaNumeric(value.front()) &&
        std::ranges::all_of(value, [alphaNumeric](const char character) {
            return alphaNumeric(character) || character == '.' ||
                character == '_' || character == '-';
        });
}

[[nodiscard]] std::uint8_t hexNibble(const char value)
{
    if (value >= '0' && value <= '9') {
        return static_cast<std::uint8_t>(value - '0');
    }
    if (value >= 'a' && value <= 'f') {
        return static_cast<std::uint8_t>(value - 'a' + 10);
    }
    if (value >= 'A' && value <= 'F') {
        return static_cast<std::uint8_t>(value - 'A' + 10);
    }
    throw std::invalid_argument("signing public key must be hexadecimal");
}

[[nodiscard]] Ed25519PublicKey parsePin(
    const std::string_view keyId, const std::string_view keyHex)
{
    if (!validKeyId(keyId) || keyHex.size() != 64U) {
        throw std::invalid_argument("invalid signing key configuration");
    }
    Ed25519PublicKey key{};
    for (std::size_t index = 0U; index < key.size(); ++index) {
        key[index] = static_cast<std::uint8_t>(
            (hexNibble(keyHex[index * 2U]) << 4U) |
            hexNibble(keyHex[index * 2U + 1U]));
    }
    return key;
}

} // namespace

TrustedSigningKeys trustedSigningKeysFromConfiguration(
    const std::string_view currentKeyId,
    const std::string_view currentPublicKeyHex,
    const std::string_view nextKeyId,
    const std::string_view nextPublicKeyHex)
{
    const auto current = parsePin(currentKeyId, currentPublicKeyHex);
    TrustedSigningKeys keys{{std::string(currentKeyId), current}};
    if (nextKeyId.empty() && nextPublicKeyHex.empty()) {
        return keys;
    }
    const auto next = parsePin(nextKeyId, nextPublicKeyHex);
    if (currentKeyId == nextKeyId || current == next) {
        throw std::invalid_argument("current and next signing pins must be distinct");
    }
    keys.emplace(std::string(nextKeyId), next);
    return keys;
}

} // namespace devour::profile
