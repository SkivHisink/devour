#include "profile/CatalogTrust.h"
#include "profile/SigningTrustConfiguration.h"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <memory>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {
using namespace std::chrono_literals;
using namespace devour::profile;
using Json = nlohmann::json;

constexpr std::string_view CurrentId = "manifest-test-2026";
constexpr std::string_view CurrentHex =
    "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";
constexpr std::string_view NextId = "manifest-next-2026";
constexpr std::string_view CatalogGoldenSignature =
    "+Ya9Zf477CtmN762fveS0462WQUVkhBOdzYnpjux9bcHkN77krzBLvLIaWRvG+AC+"
    "N2AvhhDJfsw0+KpejvTDg==";

void expect(const bool condition, const std::string_view message)
{
    if (!condition) throw std::runtime_error(std::string(message));
}

void expectInvalid(const std::function<void()>& call)
{
    try {
        call();
    } catch (const std::invalid_argument&) {
        return;
    }
    throw std::runtime_error("invalid signing pins were accepted");
}

std::string hex(const std::span<const std::uint8_t> bytes)
{
    constexpr std::string_view digits = "0123456789abcdef";
    std::string result;
    for (const auto byte : bytes) {
        result.push_back(digits[byte >> 4U]);
        result.push_back(digits[byte & 15U]);
    }
    return result;
}

std::string uppercase(std::string text)
{
    for (char& character : text) {
        if (character >= 'a' && character <= 'f') {
            character = static_cast<char>(character - 'a' + 'A');
        }
    }
    return text;
}

struct TestSigner {
    using KeyPointer = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    KeyPointer key{nullptr, EVP_PKEY_free};
    Ed25519PublicKey publicKey{};

    TestSigner()
    {
        // Public deterministic test-only seed; never loaded from a key file.
        std::array<std::uint8_t, 32> seed{};
        seed.fill(0x42U);
        key.reset(EVP_PKEY_new_raw_private_key(
            EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()));
        std::size_t size = publicKey.size();
        expect(key && EVP_PKEY_get_raw_public_key(key.get(), publicKey.data(), &size) == 1 &&
            size == publicKey.size(), "test signer initialization failed");
    }

    std::string sign(Json document, const std::string_view keyId = NextId) const
    {
        document.erase("signature");
        const auto payload = document.dump();
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)> context(
            EVP_MD_CTX_new(), EVP_MD_CTX_free);
        expect(context && EVP_DigestSignInit(
            context.get(), nullptr, nullptr, nullptr, key.get()) == 1,
            "test signing context initialization failed");
        std::array<std::uint8_t, 64> signature{};
        std::size_t size = signature.size();
        expect(EVP_DigestSign(context.get(), signature.data(), &size,
            reinterpret_cast<const unsigned char*>(payload.data()), payload.size()) == 1 &&
            size == signature.size(), "test signing failed");
        // EVP writes a trailing null in addition to the encoded text.
        std::string encoded(((signature.size() + 2U) / 3U) * 4U + 1U, '\0');
        const int encodedSize = EVP_EncodeBlock(
            reinterpret_cast<unsigned char*>(encoded.data()), signature.data(),
            static_cast<int>(signature.size()));
        expect(encodedSize > 0, "test base64 encoding failed");
        encoded.resize(static_cast<std::size_t>(encodedSize));
        document["signature"] = {
            {"alg", "ed25519"},
            {"canonicalization", document.at("schema") == 2 ? "devour-json-v2" : "devour-json-v1"},
            {"key_id", keyId}, {"value", encoded},
        };
        return document.dump();
    }

    TrustedSigningKeys ring() const
    {
        return trustedSigningKeysFromConfiguration(CurrentId, CurrentHex, NextId, hex(publicKey));
    }
};

Json goldenManifest()
{
    std::ifstream input(std::filesystem::path(DEVOUR_TEST_FIXTURE_DIR) / "profile-v1.valid.json");
    expect(input.good(), "manifest fixture not found");
    Json document;
    input >> document;
    return document;
}

Json goldenCatalog()
{
    return {
        {"schema", 1}, {"issued_at", "2026-07-28T10:11:12Z"},
        {"expires_at", "2026-07-28T10:16:12Z"}, {"minimum_client_version", "0.2.0"},
        {"protocols", Json::array({"wireguard"})},
        {"signature", {{"alg", "ed25519"}, {"canonicalization", "devour-json-v1"},
            {"key_id", CurrentId}, {"value", CatalogGoldenSignature}}},
    };
}

class FixedClock final : public IWallClock {
public:
    explicit FixedClock(const bool catalog = false)
        : catalog_(catalog) {}
    std::chrono::system_clock::time_point now() const override
    {
        using namespace std::chrono;
        return catalog_ ? sys_days(year{2026} / July / day{28}) + 10h + 12min :
            sys_days(year{2026} / July / day{25}) + 12h + 30min;
    }
private:
    bool catalog_;
};

class CountingVersionStore final : public IManifestVersionStore {
public:
    VersionDecision checkAndAdvance(std::string_view, std::uint64_t,
        std::span<const std::uint8_t, 32>) override
    {
        ++calls;
        return VersionDecision::Advanced;
    }
    VersionDecision checkAndAdvanceEpoch(std::string_view, std::uint64_t,
        std::uint64_t, std::span<const std::uint8_t, 32>) override
    {
        ++calls;
        return VersionDecision::Advanced;
    }
    unsigned calls{0U};
};

ManifestAcceptance acceptManifest(const std::string_view document,
    const TrustedSigningKeys& keys, CountingVersionStore& versions)
{
    FixedClock clock;
    ManifestTrustService service({
        .expectedDeviceId = "22222222-2222-4222-8222-222222222222",
        .expectedRecipientKeyId = "device-key-1",
        .currentClientVersion = {0, 3, 0},
        .supportedProtocols = {"wg_adaptive"},
        .supportedSchemas = {1U, 2U},
    }, keys, versions, clock);
    return service.accept(document);
}

CatalogAcceptance acceptCatalog(const std::string_view document,
    const TrustedSigningKeys& keys, CountingVersionStore& versions)
{
    FixedClock clock(true);
    CatalogTrustService service({
        .stateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        .currentClientVersion = {0, 3, 0},
        .supportedProtocols = {"wireguard"},
    }, keys, versions, clock);
    return service.accept(document);
}

void currentOnlyRemainsCompatible()
{
    const auto keys = trustedSigningKeysFromConfiguration(CurrentId, CurrentHex);
    expect(keys.size() == 1U && hex(keys.at(std::string(CurrentId))) == CurrentHex,
        "current-only pin changed");
    const auto zero = trustedSigningKeysFromConfiguration("0", std::string(64U, '0'));
    expect(zero.size() == 1U, "configuration introduced a new raw-key policy");
}

void bothPinsDecodeWithoutHexCaseDependence()
{
    TestSigner signer;
    const auto keys = trustedSigningKeysFromConfiguration(CurrentId, uppercase(std::string(CurrentHex)),
        NextId, uppercase(hex(signer.publicKey)));
    expect(keys.size() == 2U && keys.at(std::string(NextId)) == signer.publicKey &&
        hex(keys.at(std::string(CurrentId))) == CurrentHex, "rollover pins decoded incorrectly");
}

void incompletePinsFailClosed()
{
    TestSigner signer;
    const auto next = hex(signer.publicKey);
    expectInvalid([] { (void)trustedSigningKeysFromConfiguration({}, {}); });
    expectInvalid([] { (void)trustedSigningKeysFromConfiguration(CurrentId, {}); });
    expectInvalid([] { (void)trustedSigningKeysFromConfiguration({}, CurrentHex); });
    expectInvalid([&] { (void)trustedSigningKeysFromConfiguration({}, {}, NextId, next); });
    expectInvalid([] { (void)trustedSigningKeysFromConfiguration(CurrentId, CurrentHex, NextId, {}); });
    expectInvalid([&] { (void)trustedSigningKeysFromConfiguration(CurrentId, CurrentHex, {}, next); });
}

void malformedKeyIdsFailClosed()
{
    TestSigner signer;
    const std::vector<std::string> invalid{
        "Upper", "_prefix", ".prefix", "-prefix", "two words", "key;list", "key/path",
        "key\nline", "key\"quote", std::string(65U, 'a'), std::string("key\0id", 6U),
    };
    for (const auto& id : invalid) {
        expectInvalid([&] { (void)trustedSigningKeysFromConfiguration(id, CurrentHex); });
        expectInvalid([&] { (void)trustedSigningKeysFromConfiguration(CurrentId, CurrentHex, id, hex(signer.publicKey)); });
    }
    expect(trustedSigningKeysFromConfiguration(std::string(64U, 'a'), CurrentHex).size() == 1U,
        "maximum-length valid key ID rejected");
}

void malformedPublicKeysFailClosed()
{
    const std::vector<std::string> invalid{
        "", std::string(63U, 'a'), std::string(65U, 'a'), std::string(64U, 'g'),
        " " + std::string(63U, 'a'), std::string(63U, 'a') + "\n",
        std::string(63U, 'a') + std::string(1U, '\0'), "0x" + std::string(62U, 'a'),
    };
    for (const auto& key : invalid) {
        expectInvalid([&] { (void)trustedSigningKeysFromConfiguration(CurrentId, key); });
        expectInvalid([&] { (void)trustedSigningKeysFromConfiguration(CurrentId, CurrentHex, NextId, key); });
    }
}

void duplicateIdsAndRawBytesFailClosed()
{
    TestSigner signer;
    expectInvalid([&] { (void)trustedSigningKeysFromConfiguration(CurrentId, CurrentHex,
        CurrentId, hex(signer.publicKey)); });
    expectInvalid([] { (void)trustedSigningKeysFromConfiguration(CurrentId, CurrentHex,
        NextId, CurrentHex); });
    expectInvalid([] { (void)trustedSigningKeysFromConfiguration(CurrentId, CurrentHex,
        NextId, uppercase(std::string(CurrentHex))); });
}

void rolloverAcceptsCurrentAndNextManifestSignatures()
{
    TestSigner signer;
    CountingVersionStore versions;
    expect(acceptManifest(goldenManifest().dump(), signer.ring(), versions).accepted(),
        "current signature rejected during overlap");
    expect(acceptManifest(signer.sign(goldenManifest()), signer.ring(), versions).accepted(),
        "next signature rejected during overlap");
    auto schema2 = goldenManifest();
    schema2["schema"] = 2;
    schema2.erase("expires_at");
    schema2["not_before"] = "2026-07-25T12:05:00Z";
    schema2["refresh_after"] = "2026-07-25T13:00:00Z";
    schema2["offline_usable_until"] = "2026-07-26T11:00:00Z";
    schema2["continue_existing_until"] = "2026-07-26T12:00:00Z";
    schema2["not_after"] = "2026-07-26T18:00:00Z";
    schema2["epoch"] = 7;
    schema2["boot_session_id"] = std::string(64U, 'a');
    schema2["boot_elapsed_milliseconds"] = 100000U;
    expect(acceptManifest(signer.sign(schema2), signer.ring(), versions).accepted(),
        "next schema-2 signature rejected during overlap");
    expect(versions.calls == 3U, "accepted profiles missed protected version state");
}

void rolloverAcceptsCurrentAndNextCatalogSignatures()
{
    TestSigner signer;
    CountingVersionStore versions;
    expect(acceptCatalog(goldenCatalog().dump(), signer.ring(), versions).accepted(),
        "current catalog signature rejected during overlap");
    expect(acceptCatalog(signer.sign(goldenCatalog()), signer.ring(), versions).accepted(),
        "next catalog signature rejected during overlap");
    expect(versions.calls == 2U, "accepted catalogs missed version state");
}

void unknownAndBadSignaturesNeverReachVersionState()
{
    TestSigner signer;
    CountingVersionStore versions;
    expect(acceptManifest(signer.sign(goldenManifest(), "unknown-key"), signer.ring(), versions).error ==
        ManifestError::UnknownSigningKey, "unknown manifest key accepted");
    expect(acceptManifest(signer.sign(goldenManifest(), CurrentId), signer.ring(), versions).error ==
        ManifestError::BadSignature, "next signer impersonated current manifest key");
    expect(acceptCatalog(signer.sign(goldenCatalog(), "unknown-key"), signer.ring(), versions).error ==
        CatalogError::UnknownSigningKey, "unknown catalog key accepted");
    expect(acceptCatalog(signer.sign(goldenCatalog(), CurrentId), signer.ring(), versions).error ==
        CatalogError::BadSignature, "next signer impersonated current catalog key");
    expect(versions.calls == 0U, "rejected signature advanced version state");
}

void removingOldPinRejectsPreviouslyTrustedSigner()
{
    TestSigner signer;
    const auto nextOnly = trustedSigningKeysFromConfiguration(NextId, hex(signer.publicKey));
    CountingVersionStore versions;
    expect(acceptManifest(goldenManifest().dump(), nextOnly, versions).error ==
        ManifestError::UnknownSigningKey, "removed manifest pin remains trusted");
    expect(acceptCatalog(goldenCatalog().dump(), nextOnly, versions).error ==
        CatalogError::UnknownSigningKey, "removed catalog pin remains trusted");
    expect(versions.calls == 0U, "removed key reached version state");
    expect(acceptManifest(signer.sign(goldenManifest()), nextOnly, versions).accepted(),
        "promoted next pin did not become current");
}
} // namespace

int main()
{
    const std::vector<std::pair<const char*, std::function<void()>>> tests{
        {"current-only configuration compatible", currentOnlyRemainsCompatible},
        {"current and next decode", bothPinsDecodeWithoutHexCaseDependence},
        {"incomplete pins fail closed", incompletePinsFailClosed},
        {"malformed IDs fail closed", malformedKeyIdsFailClosed},
        {"malformed public keys fail closed", malformedPublicKeysFailClosed},
        {"duplicate IDs and bytes rejected", duplicateIdsAndRawBytesFailClosed},
        {"manifest signatures roll over", rolloverAcceptsCurrentAndNextManifestSignatures},
        {"catalog signatures roll over", rolloverAcceptsCurrentAndNextCatalogSignatures},
        {"unknown and bad signatures rejected before state", unknownAndBadSignaturesNeverReachVersionState},
        {"removed pin no longer trusted", removingOldPinRejectsPreviouslyTrustedSigner},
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
