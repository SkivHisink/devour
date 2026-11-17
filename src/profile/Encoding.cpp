#include "profile/Encoding.h"

#include <array>
#include <cstddef>

namespace devour::profile {
namespace {

constexpr int decodeCharacter(const char character) noexcept
{
    if (character >= 'A' && character <= 'Z') {
        return character - 'A';
    }
    if (character >= 'a' && character <= 'z') {
        return character - 'a' + 26;
    }
    if (character >= '0' && character <= '9') {
        return character - '0' + 52;
    }
    if (character == '+') {
        return 62;
    }
    if (character == '/') {
        return 63;
    }
    return -1;
}

} // namespace

std::optional<std::vector<std::uint8_t>> decodeBase64Strict(
    const std::string_view encoded)
{
    if (encoded.size() % 4U != 0U) {
        return std::nullopt;
    }

    std::vector<std::uint8_t> decoded;
    decoded.reserve((encoded.size() / 4U) * 3U);

    for (std::size_t offset = 0; offset < encoded.size(); offset += 4U) {
        const bool isLast = offset + 4U == encoded.size();
        const char third = encoded[offset + 2U];
        const char fourth = encoded[offset + 3U];
        const int firstValue = decodeCharacter(encoded[offset]);
        const int secondValue = decodeCharacter(encoded[offset + 1U]);

        if (firstValue < 0 || secondValue < 0) {
            return std::nullopt;
        }

        if (third == '=') {
            if (!isLast || fourth != '=' || (secondValue & 0x0F) != 0) {
                return std::nullopt;
            }
            decoded.push_back(static_cast<std::uint8_t>(
                (firstValue << 2) | (secondValue >> 4)));
            continue;
        }

        const int thirdValue = decodeCharacter(third);
        if (thirdValue < 0) {
            return std::nullopt;
        }

        decoded.push_back(static_cast<std::uint8_t>(
            (firstValue << 2) | (secondValue >> 4)));

        if (fourth == '=') {
            if (!isLast || (thirdValue & 0x03) != 0) {
                return std::nullopt;
            }
            decoded.push_back(static_cast<std::uint8_t>(
                ((secondValue & 0x0F) << 4) | (thirdValue >> 2)));
            continue;
        }

        const int fourthValue = decodeCharacter(fourth);
        if (fourthValue < 0) {
            return std::nullopt;
        }

        decoded.push_back(static_cast<std::uint8_t>(
            ((secondValue & 0x0F) << 4) | (thirdValue >> 2)));
        decoded.push_back(static_cast<std::uint8_t>(
            ((thirdValue & 0x03) << 6) | fourthValue));
    }

    return decoded;
}

} // namespace devour::profile
