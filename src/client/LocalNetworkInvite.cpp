#include "client/LocalNetworkInvite.h"

#include <array>
#include <cstdint>
#include <span>
#include <utility>
#include <vector>

namespace devour::client {
namespace {

constexpr std::string_view KeyPrefix = "RBLN1.";
constexpr std::string_view QrPrefix = "devour://local-network/join?invite=";
constexpr std::string_view Base64UrlAlphabet =
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
constexpr std::size_t EncodedBearerBytes = 43U;

[[nodiscard]] bool isLowerHex(const char value) noexcept
{
    return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f');
}

[[nodiscard]] bool isCanonicalUuid(const std::string_view value) noexcept
{
    if (value.size() != 36U || value[14] < '1' || value[14] > '8' ||
        (value[19] != '8' && value[19] != '9' &&
            value[19] != 'a' && value[19] != 'b')) {
        return false;
    }
    for (std::size_t index = 0U; index < value.size(); ++index) {
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            if (value[index] != '-') return false;
        } else if (!isLowerHex(value[index])) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool isEntryCharacter(const char value) noexcept
{
    return (value >= 'a' && value <= 'z') || (value >= '0' && value <= '9');
}

[[nodiscard]] bool isCanonicalEntryCode(const std::string_view value) noexcept
{
    if (value.empty() || value.size() > 32U || !isEntryCharacter(value.front())) {
        return false;
    }
    for (const char character : value) {
        if (!isEntryCharacter(character) && character != '_' && character != '-') {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool isCanonicalBearer(const std::string_view value) noexcept
{
    if (value.size() != EncodedBearerBytes) return false;
    for (const char character : value) {
        if (Base64UrlAlphabet.find(character) == std::string_view::npos) {
            return false;
        }
    }
    // Exactly 32 bytes leave two zero padding bits in the final sextet. Reject
    // aliases that permissive base64 decoders would otherwise silently accept.
    return Base64UrlAlphabet.find(value.back()) % 4U == 0U;
}

[[nodiscard]] profile::SecretBytes decodeBearer(const std::string_view value)
{
    // The caller validates every character and the padding bits before any
    // secret is copied. One allocation suffices; no throwing growth follows it.
    std::vector<std::uint8_t> decoded;
    decoded.reserve(LocalNetworkInviteSecretBytes);
    std::uint32_t accumulator = 0U;
    unsigned int bits = 0U;
    for (const char character : value) {
        accumulator = (accumulator << 6U) |
            static_cast<std::uint32_t>(Base64UrlAlphabet.find(character));
        bits += 6U;
        if (bits >= 8U) {
            bits -= 8U;
            decoded.push_back(static_cast<std::uint8_t>(accumulator >> bits));
            accumulator &= (1U << bits) - 1U;
        }
    }
    return profile::SecretBytes(std::move(decoded));
}

void appendBearer(std::string& output, const std::span<const std::uint8_t> bytes)
{
    std::uint32_t accumulator = 0U;
    unsigned int bits = 0U;
    for (const std::uint8_t byte : bytes) {
        accumulator = (accumulator << 8U) | byte;
        bits += 8U;
        while (bits >= 6U) {
            bits -= 6U;
            output.push_back(Base64UrlAlphabet[(accumulator >> bits) & 63U]);
        }
        accumulator &= (1U << bits) - 1U;
    }
    if (bits != 0U) {
        output.push_back(Base64UrlAlphabet[accumulator << (6U - bits)]);
    }
}

[[nodiscard]] std::optional<std::string> render(
    const LocalNetworkInvite& invite, const std::string_view prefix)
{
    if (!isCanonicalUuid(invite.deploymentId) ||
        !isCanonicalEntryCode(invite.entryCode) ||
        !isCanonicalUuid(invite.networkId) ||
        invite.bearer.size() != LocalNetworkInviteSecretBytes) {
        return std::nullopt;
    }
    std::string output;
    output.reserve(prefix.size() + KeyPrefix.size() +
        invite.deploymentId.size() + invite.entryCode.size() +
        invite.networkId.size() + 3U + EncodedBearerBytes);
    output.append(prefix);
    output.append(KeyPrefix);
    output.append(invite.deploymentId);
    output.push_back('.');
    output.append(invite.entryCode);
    output.push_back('.');
    output.append(invite.networkId);
    output.push_back('.');
    appendBearer(output, invite.bearer.bytes());
    return output;
}

} // namespace

LocalNetworkInviteParse parseLocalNetworkInvite(std::string_view input) noexcept
{
    const auto rejected = [](const LocalNetworkInviteError error) {
        return LocalNetworkInviteParse{std::nullopt, error};
    };
    if (input.empty()) return rejected(LocalNetworkInviteError::Empty);
    if (input.size() > MaximumLocalNetworkInviteInputBytes) {
        return rejected(LocalNetworkInviteError::TooLarge);
    }
    if (input.starts_with(QrPrefix)) input.remove_prefix(QrPrefix.size());
    if (!input.starts_with(KeyPrefix)) {
        return rejected(LocalNetworkInviteError::Malformed);
    }
    input.remove_prefix(KeyPrefix.size());
    std::array<std::string_view, 4> fields;
    for (std::size_t index = 0U; index + 1U < fields.size(); ++index) {
        const auto separator = input.find('.');
        if (separator == std::string_view::npos) {
            return rejected(LocalNetworkInviteError::Malformed);
        }
        fields[index] = input.substr(0U, separator);
        input.remove_prefix(separator + 1U);
    }
    fields.back() = input;
    if (!isCanonicalUuid(fields[0])) {
        return rejected(LocalNetworkInviteError::InvalidDeploymentId);
    }
    if (!isCanonicalEntryCode(fields[1])) {
        return rejected(LocalNetworkInviteError::InvalidEntryCode);
    }
    if (!isCanonicalUuid(fields[2])) {
        return rejected(LocalNetworkInviteError::InvalidNetworkId);
    }
    if (!isCanonicalBearer(fields[3])) {
        return rejected(LocalNetworkInviteError::InvalidBearer);
    }
    try {
        LocalNetworkInvite invite;
        invite.deploymentId = fields[0];
        invite.entryCode = fields[1];
        invite.networkId = fields[2];
        invite.bearer = decodeBearer(fields[3]);
        return {std::move(invite), LocalNetworkInviteError::None};
    } catch (...) {
        return rejected(LocalNetworkInviteError::InternalFailure);
    }
}

bool localNetworkInviteMatchesAudience(
    const LocalNetworkInvite& invite,
    const std::string_view expectedDeploymentId,
    const std::string_view expectedEntryCode) noexcept
{
    return isCanonicalUuid(expectedDeploymentId) &&
        isCanonicalEntryCode(expectedEntryCode) &&
        invite.deploymentId == expectedDeploymentId &&
        invite.entryCode == expectedEntryCode;
}

std::optional<std::string> renderLocalNetworkInviteKey(const LocalNetworkInvite& invite)
{
    return render(invite, {});
}

std::optional<std::string> renderLocalNetworkInviteQrPayload(const LocalNetworkInvite& invite)
{
    return render(invite, QrPrefix);
}

std::string_view localNetworkInviteErrorCode(const LocalNetworkInviteError error) noexcept
{
    switch (error) {
    case LocalNetworkInviteError::None: return "none";
    case LocalNetworkInviteError::Empty: return "local_network_invite_empty";
    case LocalNetworkInviteError::TooLarge: return "local_network_invite_too_large";
    case LocalNetworkInviteError::Malformed: return "local_network_invite_malformed";
    case LocalNetworkInviteError::InvalidDeploymentId: return "local_network_invite_invalid_deployment";
    case LocalNetworkInviteError::InvalidEntryCode: return "local_network_invite_invalid_entry";
    case LocalNetworkInviteError::InvalidNetworkId: return "local_network_invite_invalid_network";
    case LocalNetworkInviteError::InvalidBearer: return "local_network_invite_invalid_bearer";
    case LocalNetworkInviteError::InternalFailure: return "local_network_invite_internal_failure";
    }
    return "local_network_invite_unknown_error";
}

} // namespace devour::client
