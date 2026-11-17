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
