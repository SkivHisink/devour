#include "client/AccessKey.h"

#include "client/ClientEncoding.h"
#include "profile/OpenSslCrypto.h"

#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <memory>
#include <string>
#include <vector>

namespace devour::client {
namespace {

using KeyPointer = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;

constexpr std::string_view Alphabet =
    "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
constexpr std::string_view IdDomain = "devour.access-key.id.v1";
constexpr std::string_view SigningDomain = "devour.access-key.sign.v1";
constexpr std::string_view BindingDomain = "devour.access-key.bind.v1";
constexpr std::uint32_t CrcPolynomial = 0x9bdf3U;
constexpr std::uint32_t CrcMask = 0xfffffU;

// Return value >= 32 means "not a character of the alphabet".
[[nodiscard]] std::uint8_t alphabetValue(const char character) noexcept
{
    char upper = character;
    if (upper >= 'a' && upper <= 'z') {
        upper = static_cast<char>(upper - 'a' + 'A');
    }
    // Crockford's substitutions for the characters he removed to keep the
    // alphabet unambiguous when read aloud or copied by hand.
    if (upper == 'O') {
        upper = '0';
    } else if (upper == 'I' || upper == 'L') {
        upper = '1';
    }
    const auto position = Alphabet.find(upper);
    return position == std::string_view::npos
        ? static_cast<std::uint8_t>(0xffU)
        : static_cast<std::uint8_t>(position);
}

[[nodiscard]] bool isSeparator(const char character) noexcept
{
    return character == '-' || character == ' ' || character == '\t' ||
        character == '\r' || character == '\n';
}

[[nodiscard]] char asciiLower(const char character) noexcept
{
    return character >= 'A' && character <= 'Z'
        ? static_cast<char>(character - 'A' + 'a')
        : character;
}

[[nodiscard]] bool asciiEqualsIgnoreCase(
    const char left, const char right) noexcept
{
    return asciiLower(left) == asciiLower(right);
}

[[nodiscard]] bool containsIgnoreCase(
    const std::string_view text, const std::string_view needle) noexcept
{
    if (needle.empty()) {
        return true;
    }
    if (needle.size() > text.size()) {
        return false;
    }
    for (std::size_t offset = 0; offset <= text.size() - needle.size();
         ++offset) {
        bool matches = true;
        for (std::size_t index = 0; index < needle.size(); ++index) {
            if (!asciiEqualsIgnoreCase(text[offset + index], needle[index])) {
                matches = false;
                break;
            }
        }
        if (matches) {
            return true;
        }
    }
    return false;
}

[[nodiscard]] bool hasUriOrPathPunctuation(const char character) noexcept
{
    return character == ':' || character == '/' || character == '\\' ||
        character == '@' || character == '.';
}

[[nodiscard]] bool isAsciiAlphanumeric(const char character) noexcept
{
    return (character >= '0' && character <= '9') ||
        (character >= 'A' && character <= 'Z') ||
        (character >= 'a' && character <= 'z');
}

struct InputCodepoint {
    std::uint32_t value;
    std::size_t bytes;
};

[[nodiscard]] InputCodepoint inputCodepoint(
    const std::string_view text, const std::size_t offset) noexcept
{
    const auto first = static_cast<std::uint8_t>(text[offset]);
    if (first < 0x80U) {
        return {first, 1U};
    }
    const std::size_t bytes = first >= 0xc2U && first <= 0xdfU ? 2U
        : first >= 0xe0U && first <= 0xefU ? 3U
        : first >= 0xf0U && first <= 0xf4U ? 4U : 0U;
    if (bytes == 0U || bytes > text.size() - offset) {
        return {0xffffffffU, 1U};
    }
    std::uint32_t value = first & (0x7fU >> bytes);
    for (std::size_t index = 1U; index < bytes; ++index) {
        const auto next = static_cast<std::uint8_t>(text[offset + index]);
        if ((next & 0xc0U) != 0x80U) {
            return {0xffffffffU, 1U};
        }
        value = (value << 6U) | (next & 0x3fU);
    }
    if ((bytes == 2U && value < 0x80U) ||
        (bytes == 3U && value < 0x800U) ||
        (bytes == 4U && value < 0x10000U) ||
        (value >= 0xd800U && value <= 0xdfffU) || value > 0x10ffffU) {
        return {0xffffffffU, 1U};
    }
    return {value, bytes};
}

[[nodiscard]] bool isInputWhitespace(const char character) noexcept
{
    return character == ' ' || character == '\t' || character == '\r' ||
        character == '\n' || character == '\v' || character == '\f';
}

[[nodiscard]] std::string_view trimInput(std::string_view text) noexcept
{
    while (!text.empty() && isInputWhitespace(text.front())) {
        text.remove_prefix(1U);
    }
    while (!text.empty() && isInputWhitespace(text.back())) {
        text.remove_suffix(1U);
    }
    return text;
}

[[nodiscard]] std::uint32_t inputLower(const std::uint32_t value) noexcept
{
    return (value >= 'A' && value <= 'Z') ||
        (value >= 0x410U && value <= 0x42fU) ? value + 0x20U : value;
}

[[nodiscard]] std::string_view withoutInputLabel(
    const std::string_view text) noexcept
{
    // These labels describe the field; they never supply key material.
    for (const std::string_view label : {std::string_view("key"),
             std::string_view("access key"), std::string_view("accesskey"),
             std::string_view("\xd0\xba\xd0\xbb\xd1\x8e\xd1\x87")}) {
        std::size_t offset = 0U;
        std::size_t labelOffset = 0U;
        while (offset < text.size() && labelOffset < label.size()) {
            const auto actual = inputCodepoint(text, offset);
            const auto expected = inputCodepoint(label, labelOffset);
            if (inputLower(actual.value) != inputLower(expected.value)) {
                break;
            }
            offset += actual.bytes;
            labelOffset += expected.bytes;
        }
        if (labelOffset == label.size()) {
            auto rest = trimInput(text.substr(offset));
            if (!rest.empty() && rest.front() == ':') {
                return trimInput(rest.substr(1U));
            }
        }
    }
    return text;
}

[[nodiscard]] std::string_view withoutInputQuotes(
    std::string_view text) noexcept
{
    text = trimInput(text);
    if (text.size() >= 2U && text.front() == text.back() &&
        (text.front() == '"' || text.front() == '\'' || text.front() == '`')) {
        return trimInput(text.substr(1U, text.size() - 2U));
    }
    return text;
}

[[nodiscard]] std::string mapHumanKeyInput(const std::string_view text)
{
    std::string mapped;
    mapped.reserve(text.size());
    for (std::size_t offset = 0U; offset < text.size();) {
        const auto codepoint = inputCodepoint(text, offset);
        char replacement = '\0';
        // Explicit visual equivalents only. No transliteration or correction
        // of characters, version bits, endpoints, padding or checksum.
        switch (inputLower(codepoint.value)) {
        case 0x430U: replacement = 'A'; break;
        case 0x432U: replacement = 'B'; break;
        case 0x435U: replacement = 'E'; break;
        case 0x43aU: replacement = 'K'; break;
        case 0x43cU: replacement = 'M'; break;
        case 0x43dU: replacement = 'H'; break;
        case 0x43eU: replacement = 'O'; break;
        case 0x440U: replacement = 'P'; break;
        case 0x441U: replacement = 'C'; break;
        case 0x442U: replacement = 'T'; break;
        case 0x443U: replacement = 'Y'; break;
        case 0x445U: replacement = 'X'; break;
        case '\v': case '\f':
        case 0xa0U: case 0x2028U: case 0x2029U: case 0x202fU:
            replacement = ' '; break;
        default: break;
        }
        if (replacement != '\0') {
            mapped.push_back(replacement);
        } else {
            mapped.append(text.substr(offset, codepoint.bytes));
        }
        offset += codepoint.bytes;
    }
    return mapped;
}

struct InputToken {
    std::size_t begin;
    std::size_t end;
};

// Extract only whole runs of four-symbol groups (the final v2 group may have
// two symbols). Choosing a checksum-valid substring would guess the user's
// intent when a paste contains two keys, so candidates are counted by shape.
[[nodiscard]] std::optional<std::string_view> wholeGroupedKey(
    const std::string_view text)
{
    std::vector<InputToken> tokens;
    for (std::size_t offset = 0U; offset < text.size();) {
        if (alphabetValue(text[offset]) > 31U) {
            ++offset;
            continue;
        }
        const std::size_t begin = offset++;
        while (offset < text.size() && alphabetValue(text[offset]) <= 31U) {
            ++offset;
        }
        tokens.push_back({begin, offset});
    }
    const auto separated = [text](const InputToken left, const InputToken right) {
        return right.begin > left.end && std::ranges::all_of(
            text.substr(left.end, right.begin - left.end), isSeparator);
    };
    const auto attachedWord = [](const char character) {
        return isAsciiAlphanumeric(character) ||
            static_cast<std::uint8_t>(character) >= 0x80U;
    };
    std::optional<std::string_view> candidate;
    bool competingInput = false;
    for (std::size_t index = 0U; index < tokens.size();) {
        const std::size_t first = index;
        std::size_t symbols = tokens[index].end - tokens[index].begin;
        if (symbols == AccessKeyGroupCharacters) {
            while (index + 1U < tokens.size() &&
                tokens[index + 1U].end - tokens[index + 1U].begin == AccessKeyGroupCharacters &&
                separated(tokens[index], tokens[index + 1U])) {
                symbols += AccessKeyGroupCharacters;
                ++index;
            }
            if (index + 1U < tokens.size() &&
                tokens[index + 1U].end - tokens[index + 1U].begin == 2U &&
                separated(tokens[index], tokens[index + 1U])) {
                symbols += 2U;
                ++index;
            }
        }
        const std::size_t begin = tokens[first].begin;
        const std::size_t end = tokens[index].end;
        const bool boundary = (begin == 0U || !attachedWord(text[begin - 1U])) &&
            (end == text.size() || !attachedWord(text[end]));
        if (symbols >= LegacyAccessKeyCharacters) {
            if (candidate || !boundary ||
                (symbols != AccessKeyOneEndpointCharacters &&
                    symbols != AccessKeyTwoEndpointCharacters &&
                    symbols != LegacyAccessKeyCharacters)) {
                competingInput = true;
            } else {
                candidate = text.substr(begin, end - begin);
            }
        }
        ++index;
    }
    return competingInput ? std::nullopt : candidate;
}

[[nodiscard]] std::optional<std::array<std::uint8_t, 32>> domainDigest(
    const std::string_view domain,
    const std::span<const std::uint8_t> secret)
{
    std::string message;
    message.reserve(domain.size() + 1U + secret.size());
    message.append(domain);
    message.push_back('\0');
    for (const std::uint8_t value : secret) {
        message.push_back(static_cast<char>(value));
    }
    return profile::sha256(message);
}

[[nodiscard]] std::string hex(const std::span<const std::uint8_t> bytes)
{
    constexpr std::string_view Digits = "0123456789abcdef";
    std::string encoded;
    encoded.reserve(bytes.size() * 2U);
    for (const std::uint8_t value : bytes) {
        encoded.push_back(Digits[(value >> 4U) & 0x0fU]);
        encoded.push_back(Digits[value & 0x0fU]);
    }
    return encoded;
}

// Characters of the alphabet only, with separators removed and aliases applied.
[[nodiscard]] std::vector<std::uint8_t> collectSymbols(
    const std::string_view text,
    bool& sawInvalidCharacter)
{
    std::vector<std::uint8_t> symbols;
    symbols.reserve(text.size());
    for (const char character : text) {
        if (isSeparator(character)) {
            continue;
        }
        const std::uint8_t value = alphabetValue(character);
        if (value > 31U) {
            sawInvalidCharacter = true;
            continue;
        }
        symbols.push_back(value);
    }
    return symbols;
}

[[nodiscard]] std::string group(const std::string& characters)
{
    std::string rendered;
    rendered.reserve(characters.size() + characters.size() / 4U);
    for (std::size_t index = 0; index < characters.size(); ++index) {
        if (index != 0U && index % AccessKeyGroupCharacters == 0U) {
            rendered.push_back('-');
        }
        rendered.push_back(characters[index]);
    }
    return rendered;
}

[[nodiscard]] bool validEndpoint(const AccessKeyEndpoint& endpoint) noexcept
{
    const bool allZero = std::ranges::all_of(
        endpoint.ipv4, [](const std::uint8_t octet) { return octet == 0U; });
    const bool allOne = std::ranges::all_of(
        endpoint.ipv4, [](const std::uint8_t octet) { return octet == 255U; });
    return endpoint.port != 0U && !allZero && !allOne;
}

[[nodiscard]] std::string endpointOrigin(const AccessKeyEndpoint& endpoint)
{
    return "https://" + std::to_string(endpoint.ipv4[0]) + "." +
        std::to_string(endpoint.ipv4[1]) + "." +
        std::to_string(endpoint.ipv4[2]) + "." +
        std::to_string(endpoint.ipv4[3]) + ":" +
        std::to_string(endpoint.port);
}

void appendBits(
    std::vector<std::uint8_t>& bits,
    const std::uint32_t value,
    const unsigned int count)
{
    for (unsigned int remaining = count; remaining > 0U; --remaining) {
        bits.push_back(static_cast<std::uint8_t>(
            (value >> (remaining - 1U)) & 1U));
    }
}

[[nodiscard]] std::uint32_t readBits(
    const std::span<const std::uint8_t> bits,
    std::size_t& offset,
    const unsigned int count) noexcept
{
    std::uint32_t value = 0U;
    for (unsigned int index = 0U; index < count; ++index) {
        value = (value << 1U) | bits[offset++];
    }
    return value;
}

[[nodiscard]] std::uint32_t checksum(
    const std::span<const std::uint8_t> bits) noexcept
{
    std::uint32_t remainder = 0U;
    for (const std::uint8_t bit : bits) {
        const std::uint32_t feedback = ((remainder >> 19U) & 1U) ^ bit;
        remainder = (remainder << 1U) & CrcMask;
        if (feedback != 0U) {
            remainder ^= CrcPolynomial;
        }
    }
    return remainder;
}

[[nodiscard]] bool isLegacyKey(
    const std::span<const std::uint8_t> symbols)
{
    if (symbols.size() != LegacyAccessKeyCharacters) {
        return false;
    }
    std::vector<std::uint8_t> bits;
    bits.reserve(130U);
    for (const std::uint8_t symbol : symbols.first(26U)) {
        appendBits(bits, symbol, 5U);
    }
    std::array<std::uint8_t, AccessKeySecretBytes> secret{};
    std::size_t offset = 0U;
    for (std::uint8_t& byte : secret) {
        byte = static_cast<std::uint8_t>(readBits(bits, offset, 8U));
    }
    const auto digest = domainDigest("devour.access-key.check.v1", secret);
    if (!digest) {
        return false;
    }
    const std::uint32_t expected =
        (static_cast<std::uint32_t>((*digest)[0]) << 2U) |
        (static_cast<std::uint32_t>((*digest)[1]) >> 6U);
    return symbols[26U] == ((expected >> 5U) & 0x1fU) &&
        symbols[27U] == (expected & 0x1fU);
}

[[nodiscard]] std::optional<DevicePublicKey> publicKeyFromSeed(
    const std::span<const std::uint8_t> seed)
{
    KeyPointer key(
        EVP_PKEY_new_raw_private_key(
            EVP_PKEY_ED25519,
            nullptr,
            seed.data(),
            seed.size()),
        EVP_PKEY_free);
    if (!key) {
        return std::nullopt;
    }
    DevicePublicKey publicKey{};
    std::size_t size = publicKey.size();
    if (EVP_PKEY_get_raw_public_key(key.get(), publicKey.data(), &size) != 1 ||
        size != publicKey.size()) {
        return std::nullopt;
    }
    return publicKey;
}

} // namespace

AccessKeyInputKind accessKeyInputKind(const std::string_view text) noexcept
{
    if (text.size() > MaxAccessKeyInputBytes) {
        return AccessKeyInputKind::Oversized;
    }
    if (containsIgnoreCase(text, "inv_") ||
        containsIgnoreCase(text, "t.me") ||
        containsIgnoreCase(text, "telegram.me")) {
        return AccessKeyInputKind::TelegramInvite;
    }
    if (std::ranges::any_of(text, [](const char character) {
            return hasUriOrPathPunctuation(character);
        })) {
        return AccessKeyInputKind::Link;
    }

    std::size_t alphanumericSymbols = 0U;
    std::optional<std::uint8_t> firstSymbol;
    bool validKeyShape = true;
    for (const char character : text) {
        if (isAsciiAlphanumeric(character)) {
            ++alphanumericSymbols;
        }
        if (isSeparator(character)) {
            continue;
        }
        const std::uint8_t value = alphabetValue(character);
        if (value > 31U) {
            validKeyShape = false;
        } else if (!firstSymbol) {
            firstSymbol = value;
        }
    }
    const bool partialTwoEndpointKey =
        alphanumericSymbols > AccessKeyOneEndpointCharacters &&
        alphanumericSymbols < AccessKeyTwoEndpointCharacters &&
        validKeyShape && firstSymbol && (*firstSymbol >> 3U) == 2U;
    if (alphanumericSymbols >= AccessKeyOneEndpointCharacters &&
        alphanumericSymbols != AccessKeyOneEndpointCharacters &&
        alphanumericSymbols != AccessKeyTwoEndpointCharacters &&
        !partialTwoEndpointKey) {
        return AccessKeyInputKind::PairingCode;
    }
    return AccessKeyInputKind::Key;
}

AccessKeyParse parseAccessKey(const std::string_view text) noexcept
{
    try {
        const AccessKeyInputKind inputKind = accessKeyInputKind(text);
        if (inputKind == AccessKeyInputKind::Oversized) {
            return {.error = AccessKeyError::TooLong};
        }
        if (inputKind != AccessKeyInputKind::Key) {
            return {.error = AccessKeyError::InvalidCharacter};
        }

        bool sawInvalidCharacter = false;
        const auto symbols = collectSymbols(text, sawInvalidCharacter);
        if (symbols.empty() && !sawInvalidCharacter) {
            return {.error = AccessKeyError::Empty};
        }
        if (sawInvalidCharacter) {
            return {.error = AccessKeyError::InvalidCharacter};
        }
        if (isLegacyKey(symbols)) {
            return {.error = AccessKeyError::LegacyFormat};
        }
        if (symbols.size() != AccessKeyOneEndpointCharacters &&
            symbols.size() < AccessKeyTwoEndpointCharacters) {
            return {.error = AccessKeyError::TooShort};
        }
        if (symbols.size() > AccessKeyCharacters) {
            return {.error = AccessKeyError::TooLong};
        }

        const std::size_t endpointCount =
            symbols.size() == AccessKeyOneEndpointCharacters ? 1U : 2U;
        const std::size_t payloadBitCount = 2U + 128U + endpointCount * 48U;
        const std::size_t meaningfulBitCount = payloadBitCount + 20U;
        std::vector<std::uint8_t> bits;
        bits.reserve(symbols.size() * 5U);
        for (const std::uint8_t symbol : symbols) {
            appendBits(bits, symbol, 5U);
        }
        if (std::ranges::any_of(
                std::span(bits).subspan(meaningfulBitCount),
                [](const std::uint8_t bit) { return bit != 0U; })) {
            return {.error = AccessKeyError::NonCanonicalPadding};
        }
        std::size_t offset = 0U;
        if (readBits(bits, offset, 2U) != 2U) {
            return {.error = AccessKeyError::UnsupportedVersion};
        }
        std::size_t checkOffset = payloadBitCount;
        if (checksum(std::span(bits).first(payloadBitCount)) !=
            readBits(bits, checkOffset, 20U)) {
            return {.error = AccessKeyError::ChecksumMismatch};
        }

        std::array<std::uint8_t, AccessKeySecretBytes> secret{};
        for (std::uint8_t& byte : secret) {
            byte = static_cast<std::uint8_t>(readBits(bits, offset, 8U));
        }
        std::vector<AccessKeyEndpoint> endpoints;
        std::vector<std::string> origins;
        for (std::size_t index = 0U; index < endpointCount; ++index) {
            AccessKeyEndpoint endpoint;
            for (std::uint8_t& octet : endpoint.ipv4) {
                octet = static_cast<std::uint8_t>(readBits(bits, offset, 8U));
            }
            endpoint.port = static_cast<std::uint16_t>(
                readBits(bits, offset, 16U));
            if (!validEndpoint(endpoint) ||
                std::ranges::find(endpoints, endpoint) != endpoints.end()) {
                return {.error = AccessKeyError::InvalidEndpoint};
            }
            endpoints.push_back(endpoint);
            origins.push_back(endpointOrigin(endpoint));
        }

        const auto keyId = domainDigest(IdDomain, secret);
        const auto seed = domainDigest(SigningDomain, secret);
        if (!keyId || !seed) {
            return {.error = AccessKeyError::DerivationFailure};
        }
        const auto publicKey = publicKeyFromSeed(*seed);
        if (!publicKey) {
            return {.error = AccessKeyError::DerivationFailure};
        }

        AccessKeyMaterial material{
            .keyId = hex(std::span(keyId->data(), AccessKeySecretBytes)),
            .signingPublicKey = *publicKey,
            .signingPrivateKey = profile::SecretBytes(
                std::vector<std::uint8_t>(seed->begin(), seed->end())),
            .bootstrapOrigins = std::move(origins),
        };
        return {.material = std::move(material)};
    } catch (...) {
        return {.error = AccessKeyError::DerivationFailure};
    }
}

std::string formatAccessKey(
    const std::span<const std::uint8_t> secret,
    const std::span<const AccessKeyEndpoint> endpoints)
{
    if (secret.size() != AccessKeySecretBytes ||
        endpoints.empty() || endpoints.size() > 2U ||
        std::ranges::any_of(endpoints, [](const AccessKeyEndpoint& endpoint) {
            return !validEndpoint(endpoint);
        }) ||
        (endpoints.size() == 2U && endpoints[0] == endpoints[1])) {
        return {};
    }
    std::vector<std::uint8_t> bits;
    bits.reserve(250U);
    appendBits(bits, 2U, 2U);
    for (const std::uint8_t value : secret) {
        appendBits(bits, value, 8U);
    }
    for (const AccessKeyEndpoint& endpoint : endpoints) {
        for (const std::uint8_t octet : endpoint.ipv4) {
            appendBits(bits, octet, 8U);
        }
        appendBits(bits, endpoint.port, 16U);
    }
    const std::uint32_t check = checksum(bits);
    appendBits(bits, check, 20U);
    while (bits.size() % 5U != 0U) {
        bits.push_back(0U);
    }

    std::string characters;
    characters.reserve(bits.size() / 5U);
    std::size_t offset = 0U;
    while (offset < bits.size()) {
        characters.push_back(Alphabet[readBits(bits, offset, 5U)]);
    }
    return group(characters);
}

std::string normalizeAccessKeyInput(const std::string_view text)
{
    const auto unchanged = [text] {
        return std::string(text.substr(0U,
            (std::min)(text.size(), MaxAccessKeyInputBytes + 1U)));
    };
    if (text.size() > MaxAccessKeyInputBytes) {
        return unchanged();
    }
    auto labeledText = withoutInputQuotes(text);
    labeledText = withoutInputQuotes(withoutInputLabel(labeledText));
    const std::string mapped = mapHumanKeyInput(labeledText);
    const auto keyText = withoutInputQuotes(mapped);
    const auto inputKind = accessKeyInputKind(keyText);
    if (inputKind == AccessKeyInputKind::TelegramInvite ||
        inputKind == AccessKeyInputKind::Link) {
        return unchanged();
    }
    bool sawInvalidCharacter = false;
    auto symbols = collectSymbols(keyText, sawInvalidCharacter);
    if (sawInvalidCharacter) {
        const auto candidate = wholeGroupedKey(keyText);
        if (!candidate) {
            return unchanged();
        }
        sawInvalidCharacter = false;
        symbols = collectSymbols(*candidate, sawInvalidCharacter);
    } else if (inputKind != AccessKeyInputKind::Key) {
        return unchanged();
    }
    if (sawInvalidCharacter || symbols.size() > AccessKeyCharacters) {
        return unchanged();
    }
    std::string characters;
    characters.reserve(symbols.size());
    for (const std::uint8_t symbol : symbols) {
        characters.push_back(Alphabet[symbol]);
    }
    return group(characters);
}

bool isCompleteAccessKeyInput(const std::string_view text) noexcept
{
    return parseAccessKey(text).parsed();
}

std::optional<std::string> accessKeyProofNonce(
    const DevicePublicKey& signingPublicKey,
    const std::string_view encryptionKeyId,
    const std::string_view platform,
    const std::string_view appVersion)
{
    const std::string signingKey = base64UrlEncode(signingPublicKey);
    std::string message;
    message.append(BindingDomain);
    for (const std::string_view field :
         {std::string_view(signingKey),
          encryptionKeyId,
          platform,
          appVersion}) {
        message.push_back('\0');
        message.append(field);
    }
    const auto digest = profile::sha256(message);
    if (!digest) {
        return std::nullopt;
    }
    return base64UrlEncode(*digest);
}

bool isValidAccessKeyId(const std::string_view keyId) noexcept
{
    return keyId.size() == AccessKeyIdCharacters &&
        std::ranges::all_of(keyId, [](const char character) {
            return (character >= '0' && character <= '9') ||
                (character >= 'a' && character <= 'f');
        });
}

std::string_view accessKeyErrorCode(const AccessKeyError error) noexcept
{
    switch (error) {
    case AccessKeyError::None:
        return "none";
    case AccessKeyError::Empty:
        return "empty";
    case AccessKeyError::TooShort:
        return "too_short";
    case AccessKeyError::TooLong:
        return "too_long";
    case AccessKeyError::InvalidCharacter:
        return "invalid_character";
    case AccessKeyError::ChecksumMismatch:
        return "checksum_mismatch";
    case AccessKeyError::DerivationFailure:
        return "derivation_failure";
    case AccessKeyError::LegacyFormat:
        return "legacy_format";
    case AccessKeyError::UnsupportedVersion:
        return "unsupported_version";
    case AccessKeyError::InvalidEndpoint:
        return "invalid_endpoint";
    case AccessKeyError::NonCanonicalPadding:
        return "non_canonical_padding";
    }
    return "unknown";
}

} // namespace devour::client
