#include "client/AccessKey.h"

#include "client/ClientEncoding.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <cstdint>
#include <fstream>
#include <functional>
#include <iostream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using devour::client::AccessKeyEndpoint;
using devour::client::AccessKeyError;
using devour::client::AccessKeyInputKind;
using devour::client::AccessKeySecretBytes;
using devour::client::MaxAccessKeyInputBytes;
using devour::client::accessKeyErrorCode;
using devour::client::accessKeyInputKind;
using devour::client::formatAccessKey;
using devour::client::isCompleteAccessKeyInput;
using devour::client::isValidAccessKeyId;
using devour::client::normalizeAccessKeyInput;
using devour::client::parseAccessKey;

constexpr std::string_view Alphabet = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
constexpr std::array<AccessKeyEndpoint, 2> Endpoints{{
    {{{192U, 0U, 2U, 10U}}, 8443U},
    {{{198U, 51U, 100U, 20U}}, 443U},
}};

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::array<std::uint8_t, AccessKeySecretBytes> secretOf(const std::uint8_t seed)
{
    std::array<std::uint8_t, AccessKeySecretBytes> secret{};
    for (std::size_t index = 0; index < secret.size(); ++index) {
        secret[index] = static_cast<std::uint8_t>(seed + index * 7U);
    }
    return secret;
}

std::string stripSeparators(const std::string_view text)
{
    std::string characters;
    for (const char character : text) {
        if (character != '-') {
            characters.push_back(character);
        }
    }
    return characters;
}

unsigned int number(const std::string_view text, const int base = 10)
{
    unsigned int value = 0U;
    const auto result = std::from_chars(text.data(), text.data() + text.size(), value, base);
    expect(result.ec == std::errc{} && result.ptr == text.data() + text.size(),
        "invalid public fixture number");
    return value;
}

AccessKeyEndpoint endpointFromOrigin(const std::string& origin)
{
    expect(origin.starts_with("https://"), "fixture endpoint must use HTTPS");
    const std::string_view address(origin.data() + 8U, origin.size() - 8U);
    AccessKeyEndpoint endpoint;
    std::size_t start = 0U;
    for (std::size_t index = 0U; index < endpoint.ipv4.size(); ++index) {
        const std::size_t end = address.find(index == 3U ? ':' : '.', start);
        expect(end != std::string_view::npos, "fixture IPv4 separator missing");
        const unsigned int octet = number(address.substr(start, end - start));
        expect(octet <= 255U, "fixture IPv4 octet exceeds one byte");
        endpoint.ipv4[index] = static_cast<std::uint8_t>(octet);
        start = end + 1U;
    }
    const unsigned int port = number(address.substr(start));
    expect(port > 0U && port <= 65535U, "fixture port invalid");
    endpoint.port = static_cast<std::uint16_t>(port);
    return endpoint;
}

void sharedVectorsMatchTheIssuingService()
{
    std::ifstream input(DEVOUR_ACCESS_KEY_VECTOR_PATH, std::ios::binary);
    expect(input.good(), "shared access-key vector file missing");
    const auto fixture = nlohmann::json::parse(input);
    expect(fixture.at("format") == "devour.access-key.v2", "shared vector schema changed");
    expect(fixture.at("vectors").size() >= 2U, "one/two endpoint vectors required");
    for (const auto& vector : fixture.at("vectors")) {
        const std::string secretHex = vector.at("secretHex");
        expect(secretHex.size() == AccessKeySecretBytes * 2U, "fixture secret length invalid");
        std::array<std::uint8_t, AccessKeySecretBytes> secret{};
        for (std::size_t index = 0U; index < secret.size(); ++index) {
            secret[index] = static_cast<std::uint8_t>(number(
                std::string_view(secretHex).substr(index * 2U, 2U), 16));
        }
        std::vector<AccessKeyEndpoint> endpoints;
        std::vector<std::string> origins;
        for (const auto& value : vector.at("endpoints")) {
            const std::string origin = value;
            endpoints.push_back(endpointFromOrigin(origin));
            origins.push_back(origin);
        }
        const std::string wire = vector.at("wire");
        expect(formatAccessKey(secret, endpoints) == wire,
            "wire encoding differs from the shared server vector");
        const auto parsed = parseAccessKey(wire);
        expect(parsed.parsed(), "shared v2 vector refused");
        expect(parsed.material->keyId == vector.at("key_id").get<std::string>(), "shared key id changed");
        expect(devour::client::base64UrlEncode(parsed.material->signingPublicKey) ==
            vector.at("verifier_x").get<std::string>(), "shared verifier changed");
        expect(parsed.material->bootstrapOrigins == origins, "shared endpoints changed");
        expect(vector.at("payloadBits").get<std::size_t>() == 130U + 48U * endpoints.size(),
            "shared payload bit count changed");
        expect(vector.at("paddingBits").get<std::size_t>() == (endpoints.size() == 1U ? 2U : 4U),
            "shared padding bit count changed");
    }
}

void oneAndTwoEndpointsRoundTripWithExactLengths()
{
    for (const std::size_t count : {1U, 2U}) {
        const auto endpoints = std::span(Endpoints).first(count);
        const std::string wire = formatAccessKey(secretOf(0x11U), endpoints);
        expect(wire.size() == (count == 1U ? 49U : 62U), "display length changed");
        expect(stripSeparators(wire).size() == (count == 1U ? 40U : 50U),
            "normalized length changed");
        for (std::size_t index = 4U; index < wire.size(); index += 5U) {
            expect(wire[index] == '-', "group separator missing");
        }
        const auto parsed = parseAccessKey(wire);
        expect(parsed.parsed(), "formatted v2 key must parse");
        expect(parsed.material->bootstrapOrigins.size() == count, "endpoint count changed");
        expect(parsed.material->bootstrapOrigins[0] == "https://192.0.2.10:8443",
            "first endpoint must be a canonical HTTPS origin");
        expect(count == 1U || parsed.material->bootstrapOrigins[1] == "https://198.51.100.20:443",
            "second endpoint order changed");
        expect(parsed.material->signingPrivateKey.size() == 32U &&
            isValidAccessKeyId(parsed.material->keyId), "derived key material invalid");
    }
}

void endpointsDoNotChangeIdentityOrProofDerivations()
{
    const auto secret = secretOf(0x40U);
    const auto one = parseAccessKey(formatAccessKey(secret, std::span(Endpoints).first(1U)));
    const auto two = parseAccessKey(formatAccessKey(secret, Endpoints));
    expect(one.parsed() && two.parsed(), "both endpoint counts must parse");
    expect(one.material->keyId == two.material->keyId &&
        one.material->signingPublicKey == two.material->signingPublicKey &&
        std::ranges::equal(one.material->signingPrivateKey.bytes(), two.material->signingPrivateKey.bytes()),
        "bootstrap addresses must not change existing key identities");
    const auto other = parseAccessKey(formatAccessKey(secretOf(0x41U), Endpoints));
    expect(other.parsed() && other.material->keyId != one.material->keyId &&
        other.material->signingPublicKey != one.material->signingPublicKey,
        "different secrets must derive different identities");

    devour::client::DevicePublicKey signingKey{};
    for (std::size_t index = 0U; index < signingKey.size(); ++index) {
        signingKey[index] = static_cast<std::uint8_t>(0x20U + index);
    }
    const auto nonce = devour::client::accessKeyProofNonce(signingKey,
        "x25519-abababababababababababababababababababababababababababab", "windows", "0.2.0");
    expect(nonce && *nonce == "ZNDBokrE58h-SEcfrJQTGk2hS5CPB7BR3Mys0barndo",
        "v1 possession-proof binding must remain byte identical");
    expect(devour::client::accessKeyProofNonce(signingKey,
        "x25519-abababababababababababababababababababababababababababab", "linux", "0.2.0") != nonce,
        "platform must remain bound to the proof");
    expect(devour::client::accessKeyProofNonce(signingKey,
        "x25519-abababababababababababababababababababababababababababab", "windows", "9.9.9") != nonce,
        "version must remain bound to the proof");
}

void aliasesCaseAndSeparatorsRemainAccepted()
{
    const std::string canonical = formatAccessKey(secretOf(0U), Endpoints);
    const auto reference = parseAccessKey(canonical);
    expect(reference.parsed(), "reference key invalid");
    std::string lowercase = canonical;
    std::ranges::transform(lowercase, lowercase.begin(), [](const char character) {
        return character >= 'A' && character <= 'Z' ? static_cast<char>(character - 'A' + 'a') : character;
    });
    std::string spaced;
    for (const char character : stripSeparators(canonical)) {
        spaced.push_back(character);
        spaced.append(" \t\r\n");
    }
    for (const auto& text : {stripSeparators(canonical), lowercase, spaced}) {
        const auto parsed = parseAccessKey(text);
        expect(parsed.parsed() && parsed.material->keyId == reference.material->keyId &&
            parsed.material->bootstrapOrigins == reference.material->bootstrapOrigins,
            "case and separators must not change key material or addresses");
    }
    expect(canonical.find('0') != std::string::npos && canonical.find('1') != std::string::npos,
        "alias regression fixture needs both digits");
    for (const auto& [digit, aliases] : std::vector<std::pair<char, std::string>>{{'0', "Oo"}, {'1', "IiLl"}}) {
        for (const char alias : aliases) {
            std::string text = canonical;
            std::ranges::replace(text, digit, alias);
            const auto parsed = parseAccessKey(text);
            expect(parsed.parsed() && parsed.material->keyId == reference.material->keyId,
                "Crockford alias changed identity");
        }
    }
    std::string invalid = canonical;
    invalid[0] = 'U';
    expect(parseAccessKey(invalid).error == AccessKeyError::InvalidCharacter,
        "U is not a Crockford alias");
}

void checksumCoversSecretAndEveryAddressSymbol()
{
    for (const std::size_t count : {1U, 2U}) {
        const std::string bare = stripSeparators(formatAccessKey(secretOf(0x2fU), std::span(Endpoints).first(count)));
        for (std::size_t index = 0U; index < bare.size(); ++index) {
            std::string damaged = bare;
            const auto value = Alphabet.find(damaged[index]);
            damaged[index] = Alphabet[(value + 1U) % Alphabet.size()];
            expect(!parseAccessKey(damaged).parsed(),
                "one altered symbol, including the address/checksum/padding, must always be refused");
        }
        for (std::size_t index = 0U; index + 1U < bare.size(); ++index) {
            if (bare[index] != bare[index + 1U]) {
                std::string damaged = bare;
                std::swap(damaged[index], damaged[index + 1U]);
                expect(!parseAccessKey(damaged).parsed(), "adjacent-symbol transposition must be refused");
            }
        }
    }
}

void versionPaddingAndLegacyAreExplicit()
{
    for (const std::size_t count : {1U, 2U}) {
        std::string bare = stripSeparators(formatAccessKey(secretOf(0x31U), std::span(Endpoints).first(count)));
        const auto last = Alphabet.find(bare.back());
        bare.back() = Alphabet[last | 1U];
        expect(parseAccessKey(bare).error == AccessKeyError::NonCanonicalPadding,
            "nonzero spare bits must never be accepted");
        bare = stripSeparators(formatAccessKey(secretOf(0x31U), std::span(Endpoints).first(count)));
        bare[0] = Alphabet[Alphabet.find(bare[0]) & 7U];
        expect(parseAccessKey(bare).error == AccessKeyError::UnsupportedVersion,
            "wrong version marker must be reported");
    }
    const auto legacy = parseAccessKey("208H-44RM-2MB1-E60S-38DH-R78Y-3WTM");
    expect(!legacy.parsed() && !legacy.material && legacy.error == AccessKeyError::LegacyFormat,
        "valid old key must be recognised but never used for activation");
    expect(parseAccessKey(std::string(28U, 'A')).error == AccessKeyError::TooShort,
        "partial v2 key must not show the legacy warning merely at symbol 28");
}

void invalidEndpointsCannotBeIssued()
{
    const auto secret = secretOf(0x20U);
    expect(formatAccessKey(secret, {}).empty(), "endpoint list is mandatory");
    const std::array<AccessKeyEndpoint, 3> tooMany{{Endpoints[0], Endpoints[1], {{{203U, 0U, 113U, 3U}}, 8443U}}};
    expect(formatAccessKey(secret, tooMany).empty(), "more than two endpoints must be refused");
    const std::array<AccessKeyEndpoint, 2> duplicate{{Endpoints[0], Endpoints[0]}};
    expect(formatAccessKey(secret, duplicate).empty(), "duplicate endpoint must be refused");
    for (const AccessKeyEndpoint endpoint : std::array<AccessKeyEndpoint, 3>{{
        {{{192U, 0U, 2U, 10U}}, 0U}, {{{0U, 0U, 0U, 0U}}, 443U}, {{{255U, 255U, 255U, 255U}}, 443U}}}) {
        expect(formatAccessKey(secret, std::span(&endpoint, 1U)).empty(),
            "zero port and unspecified/broadcast address must be refused");
    }
    const auto shortSecret = std::span(secret).first(15U);
    expect(formatAccessKey(shortSecret, Endpoints).empty(), "secret must remain exactly 128 bits");
}

void typingAndInputBoundariesPreserveV2()
{
    expect(normalizeAccessKeyInput("a b-c d e") == "ABCD-E", "partial input must regroup");
    expect(normalizeAccessKeyInput("\"ab*cd\"") == "\"ab*cd\"",
        "unknown characters must survive for rejection, not join separate key fragments");
    expect(parseAccessKey("").error == AccessKeyError::Empty &&
        parseAccessKey(" -- \t").error == AccessKeyError::Empty, "empty input must remain distinct");
    for (const std::size_t count : {1U, 2U}) {
        const std::string key = formatAccessKey(secretOf(0x52U), std::span(Endpoints).first(count));
        expect(accessKeyInputKind(key) == AccessKeyInputKind::Key && isCompleteAccessKeyInput(key),
            "40/50-symbol keys must not be mistaken for pairing codes");
        expect(normalizeAccessKeyInput(key) == key && normalizeAccessKeyInput('"' + key + '"') == key,
            "complete v2 keys must not be truncated while formatting");
        expect(!isCompleteAccessKeyInput(key.substr(0U, 10U)), "partial key must not be complete");
    }
    const std::string twoEndpointBare = stripSeparators(formatAccessKey(secretOf(0x52U), Endpoints));
    for (const std::size_t length : {41U, 49U}) {
        const std::string partial = twoEndpointBare.substr(0U, length);
        expect(accessKeyInputKind(partial) == AccessKeyInputKind::Key &&
            parseAccessKey(partial).error == AccessKeyError::TooShort &&
            stripSeparators(normalizeAccessKeyInput(partial)) == partial,
            "typing the second endpoint must remain incomplete key input, not pairing-code guidance");
        std::string otherPrefix = partial;
        otherPrefix[0] = 'A';
        expect(accessKeyInputKind(otherPrefix) == AccessKeyInputKind::PairingCode &&
            normalizeAccessKeyInput(otherPrefix) == otherPrefix,
            "non-v2 long input must retain pairing-code guidance");
    }
    for (const std::string& invite : {std::string("INV_abc123"), std::string("https://t.me/Devour?start=inv_ABC")}) {
        expect(accessKeyInputKind(invite) == AccessKeyInputKind::TelegramInvite &&
            normalizeAccessKeyInput(invite) == invite && !parseAccessKey(invite).parsed(),
            "Telegram invite must be preserved for guidance, never normalized into a key");
    }
    for (const std::string& link : {std::string("https://example.invalid/access"), std::string("folder\\key")}) {
        expect(accessKeyInputKind(link) == AccessKeyInputKind::Link &&
            normalizeAccessKeyInput(link) == link && !parseAccessKey(link).parsed(), "link/path must stay blocked");
    }
    const std::string pairing(51U, 'A');
    expect(accessKeyInputKind(pairing) == AccessKeyInputKind::PairingCode &&
        normalizeAccessKeyInput(pairing) == pairing && !parseAccessKey(pairing).parsed(),
        "long pairing code must not be truncated into a valid access key");
    const std::string oversized(MaxAccessKeyInputBytes + 50U, 'A');
    const auto normalized = normalizeAccessKeyInput(oversized);
    expect(accessKeyInputKind(oversized) == AccessKeyInputKind::Oversized &&
        normalized.size() == MaxAccessKeyInputBytes + 1U &&
        parseAccessKey(normalized).error == AccessKeyError::TooLong, "oversized boundary must remain bounded and rejected");
}

void pastedLabelsWhitespaceAndVisualAliasesArePresentationOnly()
{
    for (const std::size_t count : {1U, 2U}) {
        const std::string key = formatAccessKey(secretOf(0x52U), std::span(Endpoints).first(count));
        std::string wrapped;
        for (const char character : key) {
            wrapped.push_back(character);
            wrapped.append(" \t\r\n");
        }
        for (const std::string& paste : {
                 std::string("Key: ") + key,
                 std::string("ACCESS KEY :\n\"") + key + "\"\n",
                 std::string("accesskey:\t") + wrapped,
                 std::string("\xd0\x9a\xd0\xbb\xd1\x8e\xd1\x87: \n") + wrapped,
                 std::string("\xd0\x9a\xd0\x9b\xd0\xae\xd0\xa7:\n") + key,
                 std::string("[\n") + key + "\n]"}) {
            const auto normalized = normalizeAccessKeyInput(paste);
            expect(normalized == key && isCompleteAccessKeyInput(normalized),
                "one whole pasted v2 key must normalize without changing its content");
            expect(!parseAccessKey(paste).parsed(),
                "the raw wire parser must not implicitly accept paste labels or decoration");
        }
        std::string nonbreaking;
        for (const char character : key) {
            nonbreaking += character == '-' ? "\xc2\xa0\xe2\x80\xa8" : std::string(1U, character);
        }
        expect(normalizeAccessKeyInput(nonbreaking) == key,
            "pasted nonbreaking spaces and Unicode line separators must be presentation only");

        const std::vector<std::pair<char, std::string>> aliases{
            {'A', "\xd0\x90"}, {'B', "\xd0\x92"}, {'E', "\xd0\x95"},
            {'K', "\xd0\x9a"}, {'M', "\xd0\x9c"}, {'H', "\xd0\x9d"},
            {'0', "\xd0\x9e"}, {'P', "\xd0\xa0"}, {'C', "\xd0\xa1"},
            {'T', "\xd0\xa2"}, {'Y', "\xd0\xa3"}, {'X', "\xd0\xa5"}};
        std::string visual;
        bool substituted = false;
        for (const char character : key) {
            const auto alias = std::ranges::find_if(aliases, [character](const auto& item) {
                return item.first == character;
            });
            if (alias == aliases.end()) {
                visual.push_back(character);
            } else {
                visual += alias->second;
                substituted = true;
            }
        }
        expect(substituted && normalizeAccessKeyInput(visual) == key &&
            !parseAccessKey(visual).parsed(),
            "Cyrillic visual aliases must be explicit UI normalization, preserving the exact v2 key");
        const auto canonical = parseAccessKey(key);
        const auto normalized = parseAccessKey(normalizeAccessKeyInput(visual));
        expect(canonical.parsed() && normalized.parsed() &&
            canonical.material->keyId == normalized.material->keyId &&
            canonical.material->bootstrapOrigins == normalized.material->bootstrapOrigins &&
            canonical.material->signingPublicKey == normalized.material->signingPublicKey,
            "paste normalization must not change identity, addresses or proof material");
    }
    expect(normalizeAccessKeyInput(
        "\xd0\x90\xd0\x92\xd0\x95\xd0\x9a\xd0\x9c\xd0\x9d\xd0\x9e\xd0\xa0\xd0\xa1\xd0\xa2\xd0\xa3\xd0\xa5") == "ABEK-MH0P-CTYX" &&
        normalizeAccessKeyInput(
        "\xd0\xb0\xd0\xb2\xd0\xb5\xd0\xba\xd0\xbc\xd0\xbd\xd0\xbe\xd1\x80\xd1\x81\xd1\x82\xd1\x83\xd1\x85") == "ABEK-MH0P-CTYX",
        "the complete supported uppercase/lowercase visual alias table must remain deterministic");
    const std::string oldPaste = "\xd0\x9a\xd0\xbb\xd1\x8e\xd1\x87: 208H-44RM-2MB1-E60S-38DH-R78Y-3WTM";
    expect(parseAccessKey(normalizeAccessKeyInput(oldPaste)).error == AccessKeyError::LegacyFormat,
        "a pasted v1 key must retain the explicit old-format diagnosis");
}

void ambiguousAndDamagedPastesNeverBecomeAChosenKey()
{
    const std::string one = formatAccessKey(secretOf(0x52U), std::span(Endpoints).first(1U));
    const std::string two = formatAccessKey(secretOf(0x53U), Endpoints);
    std::string damaged = two;
    damaged[1U] = damaged[1U] == 'A' ? 'B' : 'A';
    for (const std::string& paste : {one + "\n" + one, one + ";\n" + two,
             "[" + one + "] [" + damaged + "]", "Key: " + one + "\nKey: " + two}) {
        expect(normalizeAccessKeyInput(paste) == paste &&
            !isCompleteAccessKeyInput(normalizeAccessKeyInput(paste)),
            "two possible keys must be rejected even when one has a bad checksum or both are identical");
    }
    for (const std::string& paste : {two + 'A', two.substr(0U, 10U) + "*" + two.substr(10U),
             two.substr(0U, 10U) + "\xd0\x96" + two.substr(10U),
             std::string("Key: https://example.invalid/") + two,
             std::string("Key: INV_") + two}) {
        expect(normalizeAccessKeyInput(paste) == paste &&
            !isCompleteAccessKeyInput(normalizeAccessKeyInput(paste)),
            "extra symbols, unsupported Cyrillic, URLs and invitations must not be silently removed");
    }
    expect(!parseAccessKey(damaged).parsed() &&
        !isCompleteAccessKeyInput(normalizeAccessKeyInput("Key: " + damaged)),
        "normalization must never repair a checksum");
    std::string malformed = two;
    malformed.insert(10U, "\xc0\xaf");
    expect(normalizeAccessKeyInput(malformed) == malformed &&
        !isCompleteAccessKeyInput(normalizeAccessKeyInput(malformed)),
        "invalid UTF-8 must survive for rejection instead of becoming a separator");
}

void diagnosticsCarryNoKeyMaterial()
{
    for (const AccessKeyError error : {AccessKeyError::None, AccessKeyError::Empty,
        AccessKeyError::TooShort, AccessKeyError::TooLong, AccessKeyError::InvalidCharacter,
        AccessKeyError::ChecksumMismatch, AccessKeyError::DerivationFailure, AccessKeyError::LegacyFormat,
        AccessKeyError::UnsupportedVersion, AccessKeyError::InvalidEndpoint, AccessKeyError::NonCanonicalPadding}) {
        const auto code = accessKeyErrorCode(error);
        expect(!code.empty() && code != "unknown" && std::ranges::all_of(code, [](const char value) {
            return (value >= 'a' && value <= 'z') || value == '_';
        }), "every error must have a bounded public diagnostic identifier");
    }
    expect(!isValidAccessKeyId("") && !isValidAccessKeyId(std::string(32U, 'A')) &&
        isValidAccessKeyId(std::string(32U, 'a')), "key ID format changed");
    constexpr auto capabilities = devour::client::currentFriendInviteClientCapabilities();
    static_assert(!capabilities.signedTrialStatus && !capabilities.applicationInviteRedemption);
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"shared service vectors", sharedVectorsMatchTheIssuingService},
        {"one and two endpoint round trip", oneAndTwoEndpointsRoundTripWithExactLengths},
        {"identity and proof derivations unchanged", endpointsDoNotChangeIdentityOrProofDerivations},
        {"Crockford aliases and input shapes", aliasesCaseAndSeparatorsRemainAccepted},
        {"whole-content checksum", checksumCoversSecretAndEveryAddressSymbol},
        {"version padding and legacy", versionPaddingAndLegacyAreExplicit},
        {"invalid endpoint issuance", invalidEndpointsCannotBeIssued},
        {"typing and input boundaries", typingAndInputBoundariesPreserveV2},
        {"pasted labels whitespace and Cyrillic visuals", pastedLabelsWhitespaceAndVisualAliasesArePresentationOnly},
        {"ambiguous and damaged pastes", ambiguousAndDamagedPastesNeverBecomeAChosenKey},
        {"bounded diagnostics", diagnosticsCarryNoKeyMaterial},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
