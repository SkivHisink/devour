#include "client/PairingContract.h"
#include "profile/ManifestParser.h"

#include <nlohmann/json.hpp>

#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <limits>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using Json = nlohmann::json;
using devour::profile::ManifestError;
using devour::profile::ManifestParser;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] std::string fixture(const std::string_view name)
{
    std::ifstream stream(std::filesystem::path(DEVOUR_TEST_FIXTURE_DIR) /
                             std::string(name), std::ios::binary);
    expect(static_cast<bool>(stream), "cannot open manifest parser fixture");
    std::string contents{std::istreambuf_iterator<char>(stream),
                         std::istreambuf_iterator<char>()};
    while (!contents.empty() && (contents.back() == '\r' || contents.back() == '\n')) {
        contents.pop_back();
    }
    return contents;
}

[[nodiscard]] Json schema2()
{
    auto document = Json::parse(fixture("profile-v2.canonical.json"));
    // These tests exercise parsing, not signature verification. Reuse a valid
    // signature encoding; ManifestTrustTests separately sign and verify v2.
    document["signature"] =
        Json::parse(fixture("profile-v1.valid.json")).at("signature");
    document["signature"]["canonicalization"] = "devour-json-v2";
    return document;
}

[[nodiscard]] devour::profile::ManifestParseResult parse(const Json& document)
{
    return ManifestParser::parse(document.dump(), 5U * 1024U * 1024U, 8);
}

void parsesServerDescriptionsWithBotCanonicalBytes()
{
    const auto vectors = Json::parse(fixture("server-description-profile-vectors.json"));
    for (const auto& vector : vectors) {
        const auto& document = vector.at("input");
        const auto wire = document.dump(2, ' ', true);
        const auto parsed = ManifestParser::parse(wire, 5U * 1024U * 1024U, 8);
        expect(parsed.parsed.has_value(), "valid server description did not parse");
        expect(parsed.parsed->canonicalUnsignedPayload == vector.at("unsigned_bytes").get<std::string>(),
            "canonical UTF-8 bytes differ from the bot");
        expect(devour::client::signedManifestSha256(parsed.parsed->canonicalUnsignedPayload) ==
            vector.at("unsigned_sha256").get<std::string>(),
            "unsigned UTF-8 digest differs from the bot");
        expect(document.dump() == vector.at("signed_bytes").get<std::string>() &&
            devour::client::signedManifestSha256(wire) == vector.at("signed_sha256").get<std::string>(),
            "pairing receipt digest differs from the bot");
        const auto& description = parsed.parsed->manifest.candidates.front().description;
        const auto& expected = document.at("candidates").at(0).at("description");
        expect(description.size() == expected.size() &&
            devour::profile::localizedServerDescription(description, "ja") == expected.at("ja").get<std::string>() &&
            devour::profile::localizedServerDescription(description, "de") == expected.at("en").get<std::string>(),
            "description model lost a translation or English fallback");

        auto legacy = document;
        legacy["candidates"][0].erase("description");
        expect(parse(legacy).parsed.has_value(), "old manifest must still parse");

        std::string emojiText;
        for (int i = 0; i < 48; ++i) emojiText += "\xf0\x9f\x8c\x8f";
        auto boundary = document;
        boundary["candidates"][0]["description"]["en"] = emojiText;
        expect(parse(boundary).parsed.has_value(), "48 non-BMP code points must parse");
        boundary["candidates"][0]["description"]["en"] = emojiText + "a";
        expect(!parse(boundary).parsed, "49 code points must fail");
    }
}

void rejectsMalformedServerDescriptions()
{
    for (const Json& invalid : std::vector<Json>{
             nullptr, "description", Json::array(), Json::object(), {{"ru", "text"}},
             {{"en", 3}}, {{"en", ""}}, {{"en", std::string(49U, 'x')}},
             {{"en", "en"}, {"ENG", "text"}}, {{"en", "en"}, {"zz", false}},
             {{"en", "en"}, {"aa", "a"}, {"ab", "b"}, {"ac", "c"}, {"ad", "d"},
                 {"ae", "e"}, {"af", "f"}, {"ag", "g"}, {"ah", "h"}},
             {{"en", "bad\nline"}}, {{"en", "x\x7f"}}, {{"en", "x\xc2\x80"}},
             {{"en", "x\xc2\x85"}}, {{"en", "x\xc2\x9b"}}, {{"en", "x\xc2\x9f"}},
             {{"en", "x\xe2\x80\xa8"}}, {{"en", "x\xe2\x80\xa9"}},
             {{"en", " leading"}}, {{"en", "trailing\xe3\x80\x80"}}}) {
        auto document = schema2();
        document["candidates"][0]["description"] = invalid;
        expect(!parse(document).parsed, "accepted invalid server description: " + invalid.dump());
    }
    auto document = schema2();
    document["candidates"][0]["description"] = {{"en", "surrogate-marker"}};
    auto wire = document.dump();
    wire.replace(wire.find("surrogate-marker"), std::string_view("surrogate-marker").size(), "\\ud83d");
    expect(ManifestParser::parse(wire, 5U * 1024U * 1024U, 8).error == ManifestError::InvalidJson,
        "accepted a lone surrogate");

    document["candidates"][0].erase("description");
    document["candidates"][0]["display_name"] = "Google \xd0\x95\xd0\xa1";
    expect(!parse(document).parsed, "non-ASCII outside descriptions must fail");
}

void parsesOptionalServerDirectoryMetadata()
{
    auto document = schema2();
    const auto legacy = parse(document);
    expect(legacy.parsed.has_value() &&
        legacy.parsed->manifest.candidates.front().countryCode.empty() &&
        legacy.parsed->manifest.candidates.front().pingHost.empty(),
        "legacy manifests must not acquire inferred directory metadata");

    document["candidates"][0]["country_code"] = "nl";
    for (const std::string_view host : {"entry.example.test", "192.0.2.10", "2001:db8::1"}) {
        document["candidates"][0]["ping_host"] = host;
        const auto result = parse(document);
        expect(result.parsed.has_value(), "valid directory metadata did not parse");
        const auto& candidate = result.parsed->manifest.candidates.front();
        expect(candidate.countryCode == "nl" && candidate.pingHost == host,
            "directory metadata was discarded or changed");
        expect(result.parsed->canonicalUnsignedPayload != legacy.parsed->canonicalUnsignedPayload,
            "directory metadata is absent from the signed canonical payload");
    }

    for (const auto& invalid : std::vector<Json>{nullptr, "NL", "nl ", "n1", "nld"}) {
        document["candidates"][0]["country_code"] = invalid;
        expect(parse(document).error == ManifestError::InvalidShape, "accepted malformed country code");
    }
    document["candidates"][0]["country_code"] = "nl";
    for (const auto& invalid : std::vector<Json>{nullptr, "", "entry", "entry..test",
             "https://entry.test", "entry.test:443", "[2001:db8::1]", "2001:::1", "2001::1%scope",
             "256.0.0.1", std::string(254U, 'a')}) {
        document["candidates"][0]["ping_host"] = invalid;
        expect(parse(document).error == ManifestError::InvalidShape, "accepted malformed ping host: " + invalid.dump());
    }
}

void parsesSignedBootIdentityIntoCanonicalPayload()
{
    const auto parsed = parse(schema2());
    expect(parsed.error == ManifestError::None && parsed.parsed.has_value() &&
               parsed.parsed->manifest.validityV2.has_value(),
           "canonical schema-2 profile did not parse");
    expect(parsed.parsed->manifest.validityV2->bootSessionId == std::string(64U, 'a'),
           "parser discarded or transformed the signed boot identity");
    expect(parsed.parsed->manifest.validityV2->bootElapsedMilliseconds == 100000U,
           "parser discarded or transformed the signed elapsed sample");
    expect(parsed.parsed->canonicalUnsignedPayload == fixture("profile-v2.canonical.json"),
           "boot identity is absent from the exact signed canonical payload");
    auto replacement = schema2();
    replacement["boot_session_id"] = std::string(64U, 'b');
    const auto changed = parse(replacement);
    expect(changed.parsed.has_value() &&
               changed.parsed->canonicalUnsignedPayload !=
                   parsed.parsed->canonicalUnsignedPayload,
           "changing the boot identity did not change the signed payload");
    replacement = schema2();
    replacement["boot_elapsed_milliseconds"] = 100001U;
    const auto changedElapsed = parse(replacement);
    expect(changedElapsed.parsed.has_value() &&
               changedElapsed.parsed->canonicalUnsignedPayload !=
                   parsed.parsed->canonicalUnsignedPayload,
           "changing the elapsed sample did not change the signed payload");
}

void rejectsMissingBootIdentity()
{
    auto document = schema2();
    document.erase("boot_session_id");
    expect(parse(document).error == ManifestError::InvalidShape,
           "schema 2 accepted a missing boot identity");
}

void rejectsNoncanonicalBootIdentity()
{
    for (const std::string& nonce : std::vector<std::string>{
             "", std::string(63U, 'a'), std::string(65U, 'a'),
             std::string(64U, 'A'), std::string(64U, 'g'),
             std::string(31U, 'a') + "-" + std::string(32U, 'a'),
             std::string(63U, 'a') + "\n", std::string(63U, 'a') + '\0',
         }) {
        auto document = schema2();
        document["boot_session_id"] = nonce;
        expect(parse(document).error == ManifestError::InvalidShape,
               "schema 2 accepted a noncanonical boot identity");
    }
}

void rejectsWrongBootIdentityTypes()
{
    for (const auto& nonce : std::vector<Json>{
             nullptr, true, 42, Json::array(), Json::object(),
         }) {
        auto document = schema2();
        document["boot_session_id"] = nonce;
        expect(parse(document).error == ManifestError::InvalidShape,
               "schema 2 accepted a non-string boot identity");
    }
}

void rejectsDuplicateBootIdentity()
{
    const std::string original = schema2().dump();
    const std::string duplicate = "{\"boot_session_id\":\"" +
        std::string(64U, 'b') + "\"," + original.substr(1U);
    expect(ManifestParser::parse(duplicate, 5U * 1024U * 1024U, 8).error ==
               ManifestError::DuplicateKey,
           "duplicate signed boot identities were interpreted ambiguously");
}

void acceptsFullUnsignedElapsedRange()
{
    for (const auto elapsed : std::vector<std::uint64_t>{
             0U, 100000U, (std::numeric_limits<std::uint64_t>::max)(),
         }) {
        auto document = schema2();
        document["boot_elapsed_milliseconds"] = elapsed;
        const auto parsed = parse(document);
        expect(parsed.parsed.has_value() &&
                   parsed.parsed->manifest.validityV2->bootElapsedMilliseconds == elapsed,
               "parser narrowed the signed uint64 elapsed sample");
        expect(Json::parse(parsed.parsed->canonicalUnsignedPayload)
                       .at("boot_elapsed_milliseconds").get<std::uint64_t>() == elapsed,
               "canonical elapsed sample lost integer precision");
    }
}

void rejectsMissingOrWrongElapsedTypes()
{
    auto document = schema2();
    document.erase("boot_elapsed_milliseconds");
    expect(parse(document).error == ManifestError::InvalidShape,
           "schema 2 accepted a missing signed elapsed sample");
    for (const auto& elapsed : std::vector<Json>{
             nullptr, true, -1, 0.0, 100000.0, 0.5, "100000",
             Json::array(), Json::object(),
         }) {
        document = schema2();
        document["boot_elapsed_milliseconds"] = elapsed;
        expect(parse(document).error == ManifestError::InvalidShape,
               "schema 2 accepted a negative or non-unsigned-integer elapsed sample");
    }
}

void rejectsOverflowingElapsedSample()
{
    std::string document = schema2().dump();
    const std::string original = "\"boot_elapsed_milliseconds\":100000";
    const auto offset = document.find(original);
    expect(offset != std::string::npos, "elapsed fixture no longer has expected value");
    document.replace(offset, original.size(),
                     "\"boot_elapsed_milliseconds\":18446744073709551616");
    expect(ManifestParser::parse(document, 5U * 1024U * 1024U, 8).error ==
               ManifestError::InvalidShape,
           "overflowing elapsed integer was truncated or accepted as floating point");
}

void rejectsDuplicateElapsedSample()
{
    const std::string original = schema2().dump();
    const std::string duplicate = "{\"boot_elapsed_milliseconds\":0," + original.substr(1U);
    expect(ManifestParser::parse(duplicate, 5U * 1024U * 1024U, 8).error ==
               ManifestError::DuplicateKey,
           "duplicate signed elapsed samples were interpreted ambiguously");
}

void preservesSchemaOneAndRejectsMixedFormats()
{
    auto legacy = Json::parse(fixture("profile-v1.valid.json"));
    expect(parse(legacy).error == ManifestError::None,
           "schema-1 compatibility changed when adding the boot identity");
    legacy["boot_session_id"] = std::string(64U, 'a');
    expect(parse(legacy).error == ManifestError::InvalidShape,
           "schema 1 silently accepted the schema-2 boot identity");
    legacy.erase("boot_session_id");
    legacy["boot_elapsed_milliseconds"] = 100000U;
    expect(parse(legacy).error == ManifestError::InvalidShape,
           "schema 1 silently accepted the schema-2 elapsed sample");
    auto mixed = schema2();
    mixed["expires_at"] = "2026-07-26T11:00:00Z";
    expect(parse(mixed).error == ManifestError::InvalidShape,
           "schema 2 accepted the mixed legacy validity format");
}

void manualValidityObjectsRequireCanonicalBootIdentity()
{
    devour::profile::ManifestValidityV2 validity;
    expect(!devour::profile::isValidManifestBootSessionId(validity.bootSessionId),
           "default manually constructed validity acquired a boot identity");
    validity.bootSessionId = std::string(64U, 'a');
    expect(devour::profile::isValidManifestBootSessionId(validity.bootSessionId),
           "canonical manually constructed validity was rejected");
    validity.bootSessionId[8] = 'A';
    expect(!devour::profile::isValidManifestBootSessionId(validity.bootSessionId),
           "manual validity accepted a noncanonical boot identity");
}

void acceptsFortyCandidatesAndRejectsTheFortyFirst()
{
    for (auto document : std::vector<Json>{
             Json::parse(fixture("profile-v1.valid.json")), schema2()}) {
        const auto prototype = document["candidates"][0];
        document["candidates"] = Json::array();
        for (std::size_t index = 0U; index < 40U; ++index) {
            auto entry = prototype;
            const auto suffix = std::to_string(100000000000ULL + index);
            entry["candidate_id"] = "aaaaaaaa-aaaa-4aaa-8aaa-" + suffix;
            document["candidates"].push_back(std::move(entry));
        }
        const auto parsed = parse(document);
        expect(parsed.parsed.has_value() &&
                   parsed.parsed->manifest.candidates.size() == 40U,
               "expanded multi-protocol manifest was refused at its new bound");
        document["candidates"].push_back(prototype);
        expect(parse(document).error == ManifestError::InvalidCandidateCount,
               "manifest admitted a candidate beyond the shared server bound");
    }
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"server descriptions match the bot canonical UTF-8", parsesServerDescriptionsWithBotCanonicalBytes},
        {"malformed server descriptions fail closed", rejectsMalformedServerDescriptions},
        {"optional server directory metadata", parsesOptionalServerDirectoryMetadata},
        {"boot identity is signed canonical payload", parsesSignedBootIdentityIntoCanonicalPayload},
        {"missing boot identity fails closed", rejectsMissingBootIdentity},
        {"noncanonical boot identity fails closed", rejectsNoncanonicalBootIdentity},
        {"wrong boot identity type fails closed", rejectsWrongBootIdentityTypes},
        {"duplicate boot identity fails closed", rejectsDuplicateBootIdentity},
        {"signed elapsed sample keeps uint64 range", acceptsFullUnsignedElapsedRange},
        {"missing or invalid elapsed sample fails closed", rejectsMissingOrWrongElapsedTypes},
        {"overflowing elapsed sample fails closed", rejectsOverflowingElapsedSample},
        {"duplicate elapsed sample fails closed", rejectsDuplicateElapsedSample},
        {"schema 1 and schema 2 remain exact", preservesSchemaOneAndRejectsMixedFormats},
        {"manual validity requires canonical identity", manualValidityObjectsRequireCanonicalBootIdentity},
        {"multi-protocol candidate capacity", acceptsFortyCandidatesAndRejectsTheFortyFirst},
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
