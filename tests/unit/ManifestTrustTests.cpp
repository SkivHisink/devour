#include "profile/Encoding.h"
#include "profile/ManifestParser.h"
#include "profile/ManifestTrust.h"
#include "agent/mobile/MobileProtocolHandoff.h"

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
#include <map>
#include <memory>
#include <span>
#include <sstream>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using Json = nlohmann::json;
using namespace std::chrono_literals;
using devour::profile::Ed25519PublicKey;
using devour::profile::IManifestVersionStore;
using devour::profile::IWallClock;
using devour::profile::ManifestAcceptance;
using devour::profile::ManifestError;
using devour::profile::ManifestTrustPolicy;
using devour::profile::ManifestTrustService;
using devour::profile::SemanticVersion;
using devour::profile::TrustedSigningKeys;
using devour::profile::VersionDecision;

constexpr std::string_view ProfileId =
    "11111111-1111-4111-8111-111111111111";
constexpr std::string_view DeviceId =
    "22222222-2222-4222-8222-222222222222";
constexpr std::string_view RecipientKeyId = "device-key-1";
constexpr std::string_view FirstCiphertext = "AQIDBA==";
constexpr std::string_view SigningKeyId = "manifest-test-2026";

constexpr std::array<std::uint8_t, 32> SigningSeed{
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
    0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
    0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60,
};

constexpr Ed25519PublicKey SigningPublicKey{
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
    0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
    0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
};

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::string loadFixture(const std::string_view filename)
{
    const std::filesystem::path fixture =
        std::filesystem::path(DEVOUR_TEST_FIXTURE_DIR) /
        std::string(filename);
    std::ifstream stream(fixture, std::ios::binary);
    if (!stream) {
        throw std::runtime_error("unable to open manifest fixture");
    }
    std::ostringstream buffer;
    buffer << stream.rdbuf();
    return buffer.str();
}

std::string loadGoldenManifest()
{
    return loadFixture("profile-v1.valid.json");
}

Json loadGoldenJson()
{
    return Json::parse(loadGoldenManifest());
}

Json schema2Document()
{
    Json document = loadGoldenJson();
    document["schema"] = 2;
    document.erase("expires_at");
    document["refresh_after"] = "2026-07-25T13:00:00Z";
    document["not_before"] = "2026-07-25T12:05:00Z";
    document["not_after"] = "2026-07-26T18:00:00Z";
    document["offline_usable_until"] = "2026-07-26T11:00:00Z";
    document["continue_existing_until"] = "2026-07-26T12:00:00Z";
    document["epoch"] = 7;
    document["boot_session_id"] = std::string(64U, 'a');
    document["boot_elapsed_milliseconds"] = 100000U;
    return document;
}

std::string encodeBase64(const std::span<const std::uint8_t> bytes)
{
    std::string encoded(((bytes.size() + 2U) / 3U) * 4U, '\0');
    const int size = EVP_EncodeBlock(
        reinterpret_cast<unsigned char*>(encoded.data()),
        bytes.data(),
        static_cast<int>(bytes.size()));
    if (size < 0 || static_cast<std::size_t>(size) != encoded.size()) {
        throw std::runtime_error("test base64 encoding failed");
    }
    return encoded;
}

std::array<std::uint8_t, 64> signPayload(
    const std::string_view payload)
{
    using KeyPointer =
        std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using ContextPointer =
        std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

    KeyPointer key(
        EVP_PKEY_new_raw_private_key(
            EVP_PKEY_ED25519,
            nullptr,
            SigningSeed.data(),
            SigningSeed.size()),
        EVP_PKEY_free);
    ContextPointer context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    if (!key || !context ||
        EVP_DigestSignInit(
            context.get(), nullptr, nullptr, nullptr, key.get()) != 1) {
        throw std::runtime_error("test Ed25519 initialization failed");
    }

    std::array<std::uint8_t, 64> signature{};
    std::size_t signatureSize = signature.size();
    if (EVP_DigestSign(
            context.get(),
            signature.data(),
            &signatureSize,
            reinterpret_cast<const unsigned char*>(payload.data()),
            payload.size()) != 1 ||
        signatureSize != signature.size()) {
        throw std::runtime_error("test Ed25519 signing failed");
    }
    return signature;
}

std::string signManifest(Json document)
{
    Json unsignedDocument = document;
    unsignedDocument.erase("signature");
    const std::string canonicalPayload = unsignedDocument.dump();
    const auto signature = signPayload(canonicalPayload);
    document["signature"] = {
        {"alg", "ed25519"},
        {"canonicalization",
         document.at("schema") == 2
             ? "devour-json-v2"
             : "devour-json-v1"},
        {"key_id", SigningKeyId},
        {"value", encodeBase64(signature)},
    };
    return document.dump(2);
}

class FixedClock final : public IWallClock {
public:
    [[nodiscard]] std::chrono::system_clock::time_point now() const override
    {
        using namespace std::chrono;
        return sys_days(year{2026} / July / day{25}) + 12h + 30min;
    }
};

struct VersionRecord {
    std::uint64_t version{0};
    std::uint64_t epoch{0};
    std::array<std::uint8_t, 32> digest{};
};

class InMemoryVersionStore final : public IManifestVersionStore {
public:
    [[nodiscard]] VersionDecision checkAndAdvance(
        const std::string_view profileId,
        const std::uint64_t version,
        const std::span<const std::uint8_t, 32> canonicalDigest) override
    {
        return advance(profileId, version, 0U, canonicalDigest);
    }

    [[nodiscard]] VersionDecision checkAndAdvanceEpoch(
        const std::string_view profileId,
        const std::uint64_t version,
        const std::uint64_t epoch,
        const std::span<const std::uint8_t, 32> canonicalDigest) override
    {
        return advance(profileId, version, epoch, canonicalDigest);
    }

private:
    [[nodiscard]] VersionDecision advance(
        const std::string_view profileId,
        const std::uint64_t version,
        const std::uint64_t epoch,
        const std::span<const std::uint8_t, 32> canonicalDigest)
    {
        ++calls;
        if (throwFailure) {
            throw std::runtime_error("simulated version-store exception");
        }
        if (fail) {
            return VersionDecision::Failure;
        }

        const std::string key(profileId);
        const auto existing = records.find(key);
        if (existing == records.end()) {
            VersionRecord record{
                .version = version,
                .epoch = epoch,
            };
            std::ranges::copy(canonicalDigest, record.digest.begin());
            records.emplace(key, record);
            return VersionDecision::Advanced;
        }
        if (version < existing->second.version) {
            return VersionDecision::Rollback;
        }
        if (version > existing->second.version) {
            if (epoch < existing->second.epoch) {
                return VersionDecision::Rollback;
            }
            existing->second.version = version;
            existing->second.epoch = epoch;
            std::ranges::copy(
                canonicalDigest, existing->second.digest.begin());
            return VersionDecision::Advanced;
        }
        if (epoch == existing->second.epoch &&
            std::ranges::equal(canonicalDigest, existing->second.digest)) {
            return VersionDecision::Idempotent;
        }
        return VersionDecision::Conflict;
    }

public:
    bool fail{false};
    bool throwFailure{false};
    std::size_t calls{0};
    std::map<std::string, VersionRecord> records;
};

class LegacyOnlyVersionStore final : public IManifestVersionStore {
public:
    [[nodiscard]] VersionDecision checkAndAdvance(
        std::string_view,
        std::uint64_t,
        std::span<const std::uint8_t, 32>) override
    {
        legacyCalled = true;
        return VersionDecision::Advanced;
    }

    bool legacyCalled{false};
};

struct TestContext {
    ManifestTrustPolicy policy{
        .expectedDeviceId = std::string(DeviceId),
        .expectedRecipientKeyId = std::string(RecipientKeyId),
        .currentClientVersion = SemanticVersion{0, 1, 0},
        .supportedProtocols = {"wg_adaptive"},
        .supportedSchemas = {1U, 2U},
    };
    TrustedSigningKeys keys{
        {std::string(SigningKeyId), SigningPublicKey},
    };
    InMemoryVersionStore store;
    FixedClock clock;

    ManifestAcceptance accept(const std::string_view document)
    {
        ManifestTrustService service(policy, keys, store, clock);
        return service.accept(document);
    }
};

void expectRejectedBeforeVersionStore(
    const std::string_view document,
    const ManifestError expectedError)
{
    TestContext context;
    const auto result = context.accept(document);
    expect(!result.accepted(), "manifest unexpectedly accepted");
    expect(
        result.error == expectedError,
        "unexpected rejection code: expected " +
            std::string(devour::profile::manifestErrorCode(expectedError)) +
            ", got " +
            std::string(devour::profile::manifestErrorCode(result.error)));
    expect(
        context.store.calls == 0U,
        "rejected manifest reached the version store");
    expect(
        context.store.records.empty(),
        "rejected manifest advanced version state");
}

void goldenManifestIsAcceptedAndDecoded()
{
    TestContext context;
    const auto result = context.accept(loadGoldenManifest());

    expect(
        result.accepted(),
        "golden manifest was rejected: " +
            std::string(devour::profile::manifestErrorCode(result.error)));
    expect(!result.idempotent, "first acceptance was idempotent");
    expect(result.manifest->version == 42U, "typed version differs");
    expect(
        result.manifest->candidates.size() == 2U,
        "typed candidate count differs");
    expect(
        result.manifest->exitPolicy.region == "de" &&
            result.manifest->exitPolicy.serverManagedFailover,
        "typed exit policy differs");
    expect(
        result.manifest->failover.connectGrace == 30s,
        "typed connect grace differs");
    expect(
        result.manifest->candidates.front().probePolicy ==
            devour::profile::CandidateProbePolicy::
                TunnelNativeHttps204,
        "typed candidate probe policy differs");
    const std::array<std::uint8_t, 4> expected{1U, 2U, 3U, 4U};
    expect(
        std::ranges::equal(
            result.manifest->candidates.front().configEnvelope.ciphertext.bytes(),
            expected),
        "credential envelope was not decoded");
    expect(context.store.calls == 1U, "accepted manifest was not persisted");
}

void schema2ManifestIsAcceptedAndDecoded()
{
    TestContext context;
    const auto result = context.accept(
        signManifest(schema2Document()));

    expect(
        result.accepted(),
        "schema-2 manifest was rejected: " +
            std::string(
                devour::profile::manifestErrorCode(result.error)));
    expect(
        result.manifest->schema == 2U &&
            result.manifest->validityV2.has_value(),
        "schema-2 validity model was not decoded");
    expect(
        result.manifest->validityV2->epoch == 7U,
        "schema-2 epoch differs");
    expect(
        result.manifest->expiresAt ==
            std::chrono::system_clock::time_point{},
        "schema-2 reinterpreted the schema-1 expires_at member");
    expect(context.store.calls == 1U, "schema-2 manifest was not persisted");
}

void productionIssuerSchema2SignatureInteroperates()
{
    const Json fixture = Json::parse(loadFixture("devour-manifest-v6-vector.json"));
    const Json signedManifest = fixture.at("signed_manifest");
    expect(fixture.at("protocol_version") == 6U && signedManifest.at("schema") == 2U,
        "production vector does not target protocol6/schema2");
    const auto parsed = devour::profile::ManifestParser::parse(
        signedManifest.dump(), 5U * 1024U * 1024U, 8);
    expect(parsed.parsed.has_value() && parsed.parsed->canonicalUnsignedPayload ==
        fixture.at("canonical_manifest").get<std::string>(),
        "production issuer canonical bytes differ from actual C++ parser");

    const std::string encodedKey = fixture.at("signing_public_key_hex").get<std::string>();
    expect(encodedKey.size() == 64U, "production test signing public key has wrong size");
    Ed25519PublicKey publicKey{};
    for (std::size_t index = 0U; index < publicKey.size(); ++index) {
        publicKey[index] = static_cast<std::uint8_t>(
            std::stoul(encodedKey.substr(index * 2U, 2U), nullptr, 16));
    }
    struct ProducerClock final : IWallClock {
        std::chrono::system_clock::time_point current;
        [[nodiscard]] std::chrono::system_clock::time_point now() const override
        {
            return current;
        }
    } clock;
    clock.current = parsed.parsed->manifest.issuedAt + 30min;
    ManifestTrustPolicy policy{
        .expectedDeviceId = signedManifest.at("device_id").get<std::string>(),
        .expectedRecipientKeyId = fixture.at("recipient_key_id").get<std::string>(),
        .currentClientVersion = SemanticVersion{0, 1, 0},
        .supportedProtocols = {"wg_adaptive"},
        .supportedSchemas = {1U, 2U},
    };
    TrustedSigningKeys keys{
        {signedManifest.at("signature").at("key_id").get<std::string>(), publicKey},
    };
    InMemoryVersionStore store;
    ManifestTrustService service(policy, keys, store, clock);
    const std::string profileId = signedManifest.at("profile_id").get<std::string>();
    const auto accepted = service.acceptForProfile(profileId, signedManifest.dump());
    expect(accepted.accepted() && !accepted.idempotent && accepted.manifest->validityV2 &&
        accepted.manifest->validityV2->epoch == 7U && accepted.manifest->version == 42U &&
        accepted.manifest->candidates.size() == 2U,
        "production issuer signature failed actual C++ trust verification: " +
            std::string(devour::profile::manifestErrorCode(accepted.error)));
    expect(store.calls == 1U && store.records.at(profileId).epoch == 7U,
        "production signed epoch/version did not persist after verification");
    const auto replay = service.acceptForProfile(profileId, signedManifest.dump());
    expect(replay.accepted() && replay.idempotent && store.calls == 2U,
        "exact production issuer replay did not remain idempotent");

    const auto rejectWithoutAdvancing = [&](const Json& document, const ManifestError error) {
        const auto calls = store.calls;
        const auto rejected = service.acceptForProfile(profileId, document.dump());
        expect(!rejected.accepted() && rejected.error == error && store.calls == calls,
            "altered production vector reached acceptance/version state: " +
                std::string(devour::profile::manifestErrorCode(rejected.error)));
    };
    Json changed = signedManifest;
    changed["epoch"] = 8U;
    rejectWithoutAdvancing(changed, ManifestError::BadSignature);
    changed = signedManifest;
    changed["boot_session_id"] = std::string(64U, 'b');
    rejectWithoutAdvancing(changed, ManifestError::BadSignature);
    changed = signedManifest;
    changed["boot_elapsed_milliseconds"] = 100001U;
    rejectWithoutAdvancing(changed, ManifestError::BadSignature);
    changed = signedManifest;
    changed["refresh_after"] = "2026-07-31T13:00:01Z";
    rejectWithoutAdvancing(changed, ManifestError::BadSignature);
    changed = signedManifest;
    std::string ciphertext = changed["candidates"][0]["config_envelope"]["ciphertext"].get<std::string>();
    ciphertext[0] = ciphertext[0] == 'A' ? 'B' : 'A';
    changed["candidates"][0]["config_envelope"]["ciphertext"] = ciphertext;
    rejectWithoutAdvancing(changed, ManifestError::BadSignature);
    changed = signedManifest;
    changed["signature"]["canonicalization"] = "devour-json-v1";
    rejectWithoutAdvancing(changed, ManifestError::UnsupportedSignature);

    clock.current = parsed.parsed->manifest.validityV2->notBefore - 1s;
    rejectWithoutAdvancing(signedManifest, ManifestError::NotYetValid);
    clock.current = parsed.parsed->manifest.validityV2->offlineUsableUntil;
    rejectWithoutAdvancing(signedManifest, ManifestError::Expired);
    clock.current = parsed.parsed->manifest.issuedAt + 30min;
    policy.supportedSchemas = {1U};
    ManifestTrustService legacyConsumer(policy, keys, store, clock);
    const auto calls = store.calls;
    expect(legacyConsumer.accept(signedManifest.dump()).error == ManifestError::UnsupportedSchema &&
        store.calls == calls, "production schema2 bypassed legacy consumer capability");
}

void schema2RequiresExplicitCapability()
{
    TestContext context;
    context.policy.supportedSchemas = {1U};
    const auto result = context.accept(
        signManifest(schema2Document()));
    expect(
        result.error == ManifestError::UnsupportedSchema,
        "schema 2 bypassed the explicit rollout capability");
    expect(
        context.store.calls == 0U,
        "rollout-gated schema 2 reached the version store");
}

void schema2RequiresAnEpochAwareVersionStore()
{
    ManifestTrustPolicy policy{
        .expectedDeviceId = std::string(DeviceId),
        .expectedRecipientKeyId = std::string(RecipientKeyId),
        .currentClientVersion = SemanticVersion{0, 1, 0},
        .supportedProtocols = {"wg_adaptive"},
        .supportedSchemas = {1U, 2U},
    };
    TrustedSigningKeys keys{
        {std::string(SigningKeyId), SigningPublicKey},
    };
    LegacyOnlyVersionStore store;
    FixedClock clock;
    ManifestTrustService service(policy, keys, store, clock);
    const auto result = service.accept(signManifest(schema2Document()));
    expect(
        result.error == ManifestError::VersionStoreFailure,
        "schema 2 silently discarded epoch state in a legacy store");
    expect(
        !store.legacyCalled,
        "schema 2 fell back to the schema-1 version operation");
}

void schema2EpochIsMonotonicAndBlocksSchemaDowngrade()
{
    TestContext context;
    expect(
        context.accept(signManifest(schema2Document())).accepted(),
        "unable to seed schema-2 epoch state");

    Json lowerEpoch = schema2Document();
    lowerEpoch["version"] = 43;
    lowerEpoch["epoch"] = 6;
    expect(
        context.accept(signManifest(std::move(lowerEpoch))).error ==
            ManifestError::Rollback,
        "lower schema-2 epoch was not rejected as rollback");

    Json schemaDowngrade = loadGoldenJson();
    schemaDowngrade["version"] = 43;
    expect(
        context.accept(signManifest(std::move(schemaDowngrade))).error ==
            ManifestError::Rollback,
        "schema-1 manifest advanced after persisted schema-2 epoch");

    Json sameEpoch = schema2Document();
    sameEpoch["version"] = 43;
    expect(
        context.accept(signManifest(std::move(sameEpoch))).accepted(),
        "higher manifest version in the current epoch did not advance");
    expect(
        context.store.records.at(std::string(ProfileId)).epoch == 7U,
        "accepted schema-2 epoch was not persisted");
}

void probePolicyTokensAreExactlyMapped()
{
    TestContext context;
    Json connectivityOnly = loadGoldenJson();
    connectivityOnly["candidates"][0]["probe_policy"] =
        "tunnel-native+https204+connectivity-only";
    const auto accepted = context.accept(
        signManifest(std::move(connectivityOnly)));
    expect(
        accepted.accepted(),
        "connectivity-only probe policy was rejected: " +
            std::string(
                devour::profile::manifestErrorCode(
                    accepted.error)));
    expect(
        accepted.manifest->candidates.front().probePolicy ==
            devour::profile::CandidateProbePolicy::
                TunnelNativeHttps204ConnectivityOnly,
        "connectivity-only token did not map to its policy");
    expect(
        accepted.manifest->candidates.back().probePolicy ==
            devour::profile::CandidateProbePolicy::
                TunnelNativeHttps204,
        "the sibling candidate's probe policy was rewritten");

    for (const std::string_view unknown :
         {"tunnel-native+https204+connectivity",
          "tunnel-native+https-204+connectivity-only",
          "TUNNEL-NATIVE+HTTPS204",
          "connectivity-only",
          ""}) {
        Json document = loadGoldenJson();
        document["candidates"][0]["probe_policy"] =
            std::string(unknown);
        expectRejectedBeforeVersionStore(
            document.dump(), ManifestError::InvalidShape);
    }

    Json numeric = loadGoldenJson();
    numeric["candidates"][0]["probe_policy"] = 1;
    expectRejectedBeforeVersionStore(
        numeric.dump(), ManifestError::InvalidShape);

    Json missing = loadGoldenJson();
    missing["candidates"][0].erase("probe_policy");
    expectRejectedBeforeVersionStore(
        missing.dump(), ManifestError::InvalidShape);
}

void canonicalPayloadMatchesIndependentFixture()
{
    const auto parsed = devour::profile::ManifestParser::parse(
        loadGoldenManifest(), 5U * 1024U * 1024U, 8);
    expect(parsed.parsed.has_value(), "golden manifest did not parse");
    std::string expected = loadFixture("profile-v1.canonical.json");
    while (!expected.empty() &&
        (expected.back() == '\r' || expected.back() == '\n')) {
        expected.pop_back();
    }
    expect(
        parsed.parsed->canonicalUnsignedPayload == expected,
        "canonical payload drifted from the independent fixture");
}

void schema2CanonicalPayloadMatchesIndependentFixture()
{
    Json document = schema2Document();
    document["signature"] = {
        {"alg", "ed25519"},
        {"canonicalization", "devour-json-v2"},
        {"key_id", SigningKeyId},
        {"value", std::string(86U, 'A') + "=="},
    };
    const auto parsed = devour::profile::ManifestParser::parse(
        document.dump(), 5U * 1024U * 1024U, 8);
    expect(parsed.parsed.has_value(), "schema-2 manifest did not parse");
    std::string expected = loadFixture("profile-v2.canonical.json");
    while (!expected.empty() &&
        (expected.back() == '\r' || expected.back() == '\n')) {
        expected.pop_back();
    }
    expect(
        parsed.parsed->canonicalUnsignedPayload == expected,
        "schema-2 canonical payload drifted from the independent fixture");
}

void signedDescriptionIsAuthenticatedBeforeExposure()
{
    auto document = schema2Document();
    document["candidates"][0]["description"] = {{"en", "Google via EU"}, {"ja", "\xe6\x97\xa5\xf0\x9f\x8c\x8f"}};
    const auto signedDocument = signManifest(document);
    TestContext context;
    expect(context.accept(signedDocument).accepted(), "description-bearing manifest failed signature verification");

    auto tampered = Json::parse(signedDocument);
    tampered["candidates"][0]["description"]["ja"] = "Changed";
    expectRejectedBeforeVersionStore(tampered.dump(), ManifestError::BadSignature);
}

void badSignatureIsRejected()
{
    Json document = loadGoldenJson();
    std::string signature = document["signature"]["value"];
    signature.front() = signature.front() == '1' ? '2' : '1';
    document["signature"]["value"] = signature;
    expectRejectedBeforeVersionStore(
        document.dump(), ManifestError::BadSignature);
}

void unsupportedSignatureMetadataIsRejected()
{
    Json algorithm = loadGoldenJson();
    algorithm["signature"]["alg"] = "ed448";
    expectRejectedBeforeVersionStore(
        algorithm.dump(), ManifestError::UnsupportedSignature);

    Json canonicalization = loadGoldenJson();
    canonicalization["signature"]["canonicalization"] = "rfc8785";
    expectRejectedBeforeVersionStore(
        canonicalization.dump(), ManifestError::UnsupportedSignature);

    Json schema2 = schema2Document();
    schema2["signature"]["canonicalization"] = "devour-json-v1";
    expectRejectedBeforeVersionStore(
        schema2.dump(), ManifestError::UnsupportedSignature);
}

void unknownSigningKeyIsRejected()
{
    Json document = loadGoldenJson();
    document["signature"]["key_id"] = "unknown-key";
    expectRejectedBeforeVersionStore(
        document.dump(), ManifestError::UnknownSigningKey);
}

void wrongDeviceIsRejected()
{
    Json document = loadGoldenJson();
    document["device_id"] = "99999999-9999-4999-8999-999999999999";
    expectRejectedBeforeVersionStore(
        signManifest(std::move(document)), ManifestError::WrongDevice);
}

void wrongRecipientIsRejected()
{
    Json document = loadGoldenJson();
    document["candidates"][1]["config_envelope"]["recipient_key_id"] =
        "another-key";
    expectRejectedBeforeVersionStore(
        signManifest(std::move(document)), ManifestError::WrongRecipientKey);
}

void minimumClientVersionIsEnforced()
{
    Json document = loadGoldenJson();
    document["min_client_version"] = "0.2.0";
    expectRejectedBeforeVersionStore(
        signManifest(std::move(document)), ManifestError::ClientTooOld);
}

void protocolCapabilityIsEnforced()
{
    Json document = loadGoldenJson();
    for (auto& candidate : document["candidates"]) {
        candidate["protocol"] = "xray_client";
    }
    expectRejectedBeforeVersionStore(
        signManifest(std::move(document)), ManifestError::UnsupportedProtocol);
}

void signedXrayEntriesPreserveOneExitPolicy()
{
    for (const bool schema2 : {false, true}) {
        Json document = schema2 ? schema2Document() : loadGoldenJson();
        document["candidates"][0]["protocol"] = "vmess";
        document["candidates"][0]["transport"] = "tcp";
        document["candidates"][1]["protocol"] = "trojan";
        document["candidates"][1]["transport"] = "tcp-tls";
        const std::string signedDocument = signManifest(document);
        TestContext context;
        context.policy.supportedProtocols = {"vmess", "trojan"};
        const auto result = context.accept(signedDocument);
        expect(result.accepted() && result.manifest.has_value(),
               "signed VMess/Trojan entry profile was rejected");
        const auto& manifest = *result.manifest;
        expect(manifest.candidates.size() == 2U &&
                   manifest.candidates[0].protocol == "vmess" &&
                   manifest.candidates[0].transport == devour::profile::CandidateTransport::Tcp &&
                   manifest.candidates[1].protocol == "trojan" &&
                   manifest.candidates[1].transport == devour::profile::CandidateTransport::TcpTls,
               "signed Xray entry protocol or transport changed during verification");
        expect(manifest.exitPolicy.region == "de" &&
                   manifest.exitPolicy.serverManagedFailover &&
                   manifest.validityV2.has_value() == schema2 &&
                   context.store.calls == 1U,
               "new entry protocols changed shared exit, validity or version persistence");
        const std::array<std::uint8_t, 4> expectedCiphertext{1U, 2U, 3U, 4U};
        expect(std::ranges::equal(
                   manifest.candidates[0].configEnvelope.ciphertext.bytes(), expectedCiphertext),
               "new entry protocol changed the signed encrypted envelope");

        for (const bool changeExit : {false, true}) {
            Json tampered = Json::parse(signedDocument);
            if (changeExit) {
                tampered["exit_policy"]["region"] = "nl";
            } else {
                tampered["candidates"][0]["protocol"] = "trojan";
            }
            TestContext tamperedContext;
            tamperedContext.policy.supportedProtocols = {"vmess", "trojan"};
            const auto rejected = tamperedContext.accept(tampered.dump());
            expect(rejected.error == ManifestError::BadSignature &&
                       tamperedContext.store.calls == 0U,
                   "entry protocol or shared exit could be changed without a new signature");
        }
    }
}

void oldCapabilitiesFilterNewXrayEntriesWithoutLosingLegacyRoutes()
{
    Json document = loadGoldenJson();
    for (auto& candidate : document["candidates"]) {
        candidate["protocol"] = "xray_client";
        candidate["transport"] = "tcp-tls";
    }
    Json vmess = document["candidates"][0];
    vmess["candidate_id"] = "55555555-5555-4555-8555-555555555555";
    vmess["protocol"] = "vmess";
    Json trojan = document["candidates"][1];
    trojan["candidate_id"] = "66666666-6666-4666-8666-666666666666";
    trojan["protocol"] = "trojan";
    document["candidates"].push_back(std::move(vmess));
    document["candidates"].push_back(std::move(trojan));
    const std::string signedDocument = signManifest(std::move(document));

    TestContext legacyContext;
    legacyContext.policy.supportedProtocols = {"xray_client"};
    const auto legacy = legacyContext.accept(signedDocument);
    expect(legacy.accepted() && legacy.manifest->candidates.size() == 2U &&
               std::ranges::all_of(legacy.manifest->candidates, [](const auto& entry) {
                   return entry.protocol == "xray_client";
               }) && legacy.manifest->exitPolicy.region == "de",
           "new signed Xray entries broke a legacy client's two usable VLESS routes");

    TestContext updatedContext;
    updatedContext.policy.supportedProtocols = {"xray_client", "vmess", "trojan"};
    const auto updated = updatedContext.accept(signedDocument);
    expect(updated.accepted() && updated.manifest->candidates.size() == 4U,
           "new Xray capabilities did not retain all signed entry routes");

    TestContext insufficientContext;
    insufficientContext.policy.supportedProtocols = {"vmess"};
    const auto insufficient = insufficientContext.accept(signedDocument);
    expect(insufficient.error == ManifestError::InsufficientFaultDiversity &&
               insufficientContext.store.calls == 0U,
           "Xray capability filtering weakened the required fault-domain diversity");

    TestContext unsupportedContext;
    const auto unsupported = unsupportedContext.accept(signedDocument);
    expect(unsupported.error == ManifestError::UnsupportedProtocol &&
               unsupportedContext.store.calls == 0U,
           "unsupported Xray entries advanced profile version state");
}

void androidCapabilitiesKeepAllSixProvisionedCandidateKinds()
{
    Json document = loadGoldenJson();
    const Json baseCandidate = document["candidates"][0];
    document["candidates"] = Json::array();
    struct Route { const char* entry; const char* protocol; const char* transport; };
    const std::array<Route, 6U> routes{{
        {"enx2", "wg_adaptive", "udp"},
        {"emx", "wg_adaptive", "udp"},
        {"enx3", "wg_adaptive", "udp"},
        {"enx3", "amneziawg", "udp"},
        {"enx3", "xray_client", "tcp-tls"},
        {"enx", "hy2_client", "udp-quic"},
    }};
    for (std::size_t index = 0U; index < routes.size(); ++index) {
        Json route = baseCandidate;
        route["candidate_id"] = "55555555-5555-4555-8555-55555555555" + std::to_string(index);
        route["entry_code"] = routes[index].entry;
        route["fault_domain"] = std::string("provider/") + routes[index].entry;
        route["protocol"] = routes[index].protocol;
        route["transport"] = routes[index].transport;
        route["priority"] = index;
        // Optional display metadata must not be an eligibility requirement.
        if (index == 1U) route["display_name"] = "Moscow";
        document["candidates"].push_back(std::move(route));
    }
    const auto supported = devour::agent::mobile::mobileRuntimeProtocolCodes();
    TestContext context;
    context.policy.supportedProtocols = {supported.begin(), supported.end()};
    auto accepted = context.accept(signManifest(document));
    expect(accepted.accepted() && accepted.manifest->candidates.size() == routes.size(),
        "Android dropped a supported signed WG/AWG/Xray/HY2 route");
    for (std::size_t index = 0U; index < routes.size(); ++index) {
        const auto& actual = accepted.manifest->candidates[index];
        expect(actual.entryCode == routes[index].entry && actual.protocol == routes[index].protocol,
            "Android changed signed candidate entry/protocol/order");
    }

    Json unsupported = baseCandidate;
    unsupported["candidate_id"] = "66666666-6666-4666-8666-666666666666";
    unsupported["protocol"] = "vmess";
    unsupported["transport"] = "tcp-tls";
    document["candidates"].push_back(std::move(unsupported));
    TestContext filteredContext;
    filteredContext.policy.supportedProtocols = context.policy.supportedProtocols;
    auto filtered = filteredContext.accept(signManifest(document));
    expect(filtered.accepted() && filtered.manifest->candidates.size() == routes.size(),
        "unavailable mobile codec discarded otherwise runnable entries");

    Json wrongRecipient = document;
    wrongRecipient["candidates"].back()["config_envelope"]["recipient_key_id"] = "other-key";
    TestContext recipientContext;
    recipientContext.policy.supportedProtocols = context.policy.supportedProtocols;
    expect(recipientContext.accept(signManifest(std::move(wrongRecipient))).error ==
            ManifestError::WrongRecipientKey && recipientContext.store.calls == 0U,
        "filtering hid an invalid recipient on an unsupported candidate");
    Json tampered = Json::parse(signManifest(document));
    tampered["candidates"][0]["entry_code"] = "tampered";
    TestContext signatureContext;
    signatureContext.policy.supportedProtocols = context.policy.supportedProtocols;
    expect(signatureContext.accept(tampered.dump()).error == ManifestError::BadSignature &&
            signatureContext.store.calls == 0U,
        "capability filtering bypassed verification of the original full signed candidate set");
}

void faultDomainDiversityIsEnforced()
{
    Json document = loadGoldenJson();
    document["candidates"][1]["fault_domain"] = "provider-a/enx";
    expectRejectedBeforeVersionStore(
        signManifest(std::move(document)),
        ManifestError::InsufficientFaultDiversity);
}

void timeWindowIsEnforced()
{
    Json expired = loadGoldenJson();
    expired["expires_at"] = "2026-07-25T12:30:00Z";
    expectRejectedBeforeVersionStore(
        signManifest(std::move(expired)), ManifestError::Expired);

    Json future = loadGoldenJson();
    future["issued_at"] = "2026-07-25T12:36:00Z";
    future["expires_at"] = "2026-07-26T12:36:00Z";
    expectRejectedBeforeVersionStore(
        signManifest(std::move(future)), ManifestError::IssuedInFuture);

    Json excessiveValidity = loadGoldenJson();
    excessiveValidity["expires_at"] = "2026-07-27T12:00:01Z";
    expectRejectedBeforeVersionStore(
        signManifest(std::move(excessiveValidity)),
        ManifestError::InvalidValidityWindow);
}

void schema2TimeWindowIsEnforced()
{
    Json notYetValid = schema2Document();
    notYetValid["not_before"] = "2026-07-25T12:31:00Z";
    notYetValid["refresh_after"] = "2026-07-25T13:00:00Z";
    expectRejectedBeforeVersionStore(
        signManifest(std::move(notYetValid)),
        ManifestError::NotYetValid);

    Json expired = schema2Document();
    expired["refresh_after"] = "2026-07-25T12:10:00Z";
    expired["offline_usable_until"] = "2026-07-25T12:29:00Z";
    expired["continue_existing_until"] = "2026-07-25T12:40:00Z";
    expired["not_after"] = "2026-07-25T13:00:00Z";
    expectRejectedBeforeVersionStore(
        signManifest(std::move(expired)), ManifestError::Expired);

    Json refreshBeforeEpoch = schema2Document();
    refreshBeforeEpoch["refresh_after"] = "2026-07-25T12:04:59Z";
    expectRejectedBeforeVersionStore(
        signManifest(std::move(refreshBeforeEpoch)),
        ManifestError::InvalidValidityWindow);

    Json offlineBeforeRefresh = schema2Document();
    offlineBeforeRefresh["offline_usable_until"] =
        "2026-07-25T13:00:00Z";
    expectRejectedBeforeVersionStore(
        signManifest(std::move(offlineBeforeRefresh)),
        ManifestError::InvalidValidityWindow);

    Json continuationAfterCredential = schema2Document();
    continuationAfterCredential["continue_existing_until"] =
        "2026-07-26T18:00:01Z";
    expectRejectedBeforeVersionStore(
        signManifest(std::move(continuationAfterCredential)),
        ManifestError::InvalidValidityWindow);

    Json excessiveOfflineWindow = schema2Document();
    excessiveOfflineWindow["offline_usable_until"] =
        "2026-07-27T12:00:01Z";
    excessiveOfflineWindow["continue_existing_until"] =
        "2026-07-27T13:00:00Z";
    excessiveOfflineWindow["not_after"] = "2026-07-27T14:00:00Z";
    expectRejectedBeforeVersionStore(
        signManifest(std::move(excessiveOfflineWindow)),
        ManifestError::InvalidValidityWindow);

    Json excessiveContinuation = schema2Document();
    excessiveContinuation["continue_existing_until"] =
        "2026-07-27T11:00:01Z";
    excessiveContinuation["not_after"] = "2026-07-27T12:00:00Z";
    expectRejectedBeforeVersionStore(
        signManifest(std::move(excessiveContinuation)),
        ManifestError::InvalidValidityWindow);
}

void rollbackAndEquivocationAreRejected()
{
    TestContext context;
    const auto initial = context.accept(loadGoldenManifest());
    expect(initial.accepted(), "initial version was rejected");

    Json rollback = loadGoldenJson();
    rollback["version"] = 41;
    const auto rollbackResult =
        context.accept(signManifest(std::move(rollback)));
    expect(
        rollbackResult.error == ManifestError::Rollback,
        "lower version was not classified as rollback");

    Json reEnrolledRollback = loadGoldenJson();
    reEnrolledRollback["device_id"] =
        "99999999-9999-4999-8999-999999999999";
    reEnrolledRollback["version"] = 41;
    context.policy.expectedDeviceId =
        "99999999-9999-4999-8999-999999999999";
    const auto reEnrolledRollbackResult =
        context.accept(signManifest(std::move(reEnrolledRollback)));
    expect(
        reEnrolledRollbackResult.error == ManifestError::Rollback,
        "device re-enrollment split profile rollback history");

    context.policy.expectedDeviceId = std::string(DeviceId);
    Json conflict = loadGoldenJson();
    conflict["strategy"] = "stable";
    const auto conflictResult =
        context.accept(signManifest(std::move(conflict)));
    expect(
        conflictResult.error == ManifestError::VersionConflict,
        "same-version change was not classified as conflict");
    expect(
        context.store.records.begin()->second.version == 42U,
        "rejected version changed persisted state");
}

void higherVersionAdvancesState()
{
    TestContext context;
    expect(
        context.accept(loadGoldenManifest()).accepted(),
        "initial version was rejected");

    Json next = loadGoldenJson();
    next["version"] = 43;
    const auto advanced = context.accept(signManifest(std::move(next)));
    expect(advanced.accepted(), "higher version was rejected");
    expect(!advanced.idempotent, "higher version was marked idempotent");
    expect(
        context.store.records.begin()->second.version == 43U,
        "higher version did not advance persisted state");
}

void exactReplayIsIdempotent()
{
    TestContext context;
    const std::string document = loadGoldenManifest();
    expect(context.accept(document).accepted(), "initial version was rejected");
    const auto replay = context.accept(document);
    expect(replay.accepted(), "exact replay was rejected");
    expect(replay.idempotent, "exact replay was not marked idempotent");
}

void malformedDocumentsAreRejected()
{
    expectRejectedBeforeVersionStore("{", ManifestError::InvalidJson);

    Json timestamp = loadGoldenJson();
    timestamp["issued_at"] = "2026-07-25 12:00:00Z";
    expectRejectedBeforeVersionStore(
        timestamp.dump(), ManifestError::InvalidTimestamp);

    Json base64 = loadGoldenJson();
    base64["signature"]["value"] = std::string(88U, '!');
    expectRejectedBeforeVersionStore(
        base64.dump(), ManifestError::InvalidEncoding);

    Json envelopeBase64 = loadGoldenJson();
    envelopeBase64["candidates"][0]["config_envelope"]["ciphertext"] = "AB==";
    expectRejectedBeforeVersionStore(
        envelopeBase64.dump(), ManifestError::InvalidEncoding);

    Json floatingPoint = loadGoldenJson();
    floatingPoint["version"] = 42.0;
    expectRejectedBeforeVersionStore(
        floatingPoint.dump(), ManifestError::InvalidShape);

    Json nullValue = loadGoldenJson();
    nullValue["strategy"] = nullptr;
    expectRejectedBeforeVersionStore(
        nullValue.dump(), ManifestError::InvalidShape);

    std::string commented = loadGoldenManifest();
    commented.insert(commented.find('{') + 1U, "/*comment*/");
    expectRejectedBeforeVersionStore(commented, ManifestError::InvalidJson);

    std::string trailingComma = loadGoldenManifest();
    trailingComma.insert(trailingComma.find_last_of('}'), ",");
    expectRejectedBeforeVersionStore(
        trailingComma, ManifestError::InvalidJson);

    expect(
        !devour::profile::decodeBase64Strict("AB==").has_value(),
        "non-canonical base64 pad bits were accepted");
}

void duplicateAndUnknownFieldsAreRejected()
{
    expectRejectedBeforeVersionStore(
        R"({"schema":1,"schema":1})", ManifestError::DuplicateKey);

    std::string nestedDuplicate = loadGoldenManifest();
    const std::string region = R"("region": "de",)";
    const auto regionPosition = nestedDuplicate.find(region);
    expect(
        regionPosition != std::string::npos,
        "unable to construct nested duplicate-key fixture");
    nestedDuplicate.insert(
        regionPosition + region.size(), R"("region": "us",)");
    expectRejectedBeforeVersionStore(
        nestedDuplicate, ManifestError::DuplicateKey);

    std::string deepDuplicate = loadGoldenManifest();
    const std::string recipient =
        R"("recipient_key_id": "device-key-1",)";
    const auto recipientPosition = deepDuplicate.find(recipient);
    expect(
        recipientPosition != std::string::npos,
        "unable to construct deep duplicate-key fixture");
    deepDuplicate.insert(
        recipientPosition + recipient.size(),
        R"("recipient_key_id": "another-key",)");
    expectRejectedBeforeVersionStore(
        deepDuplicate, ManifestError::DuplicateKey);

    Json unknown = loadGoldenJson();
    unknown["unexpected"] = true;
    expectRejectedBeforeVersionStore(
        unknown.dump(), ManifestError::InvalidShape);

    Json nestedUnknown = loadGoldenJson();
    nestedUnknown["candidates"][0]["config_envelope"]["unexpected"] = true;
    expectRejectedBeforeVersionStore(
        nestedUnknown.dump(), ManifestError::InvalidShape);

    Json schema = loadGoldenJson();
    schema["schema"] = 3;
    expectRejectedBeforeVersionStore(
        schema.dump(), ManifestError::UnsupportedSchema);

    Json mixedSchema = schema2Document();
    mixedSchema["expires_at"] = "2026-07-26T12:00:00Z";
    expectRejectedBeforeVersionStore(
        mixedSchema.dump(), ManifestError::InvalidShape);

    Json legacyShapeLabeledSchema2 = loadGoldenJson();
    legacyShapeLabeledSchema2["schema"] = 2;
    expectRejectedBeforeVersionStore(
        legacyShapeLabeledSchema2.dump(), ManifestError::InvalidShape);
}

void configuredBoundsAreEnforced()
{
    TestContext sizeContext;
    const std::string golden = loadGoldenManifest();
    sizeContext.policy.maxDocumentBytes = golden.size() - 1U;
    const auto sizeResult = sizeContext.accept(golden);
    expect(
        sizeResult.error == ManifestError::DocumentTooLarge,
        "document size bound was not enforced");
    expect(sizeContext.store.calls == 0U, "oversized input reached store");

    TestContext depthContext;
    depthContext.policy.maxJsonDepth = 3;
    const auto depthResult =
        depthContext.accept(R"({"a":{"b":{"c":{"d":1}}}})");
    expect(
        depthResult.error == ManifestError::NestingTooDeep,
        "JSON depth bound was not enforced");
    expect(depthContext.store.calls == 0U, "deep input reached store");

    Json shortConnectGrace = loadGoldenJson();
    shortConnectGrace["failover"]["connect_grace_sec"] = 4;
    expectRejectedBeforeVersionStore(
        shortConnectGrace.dump(), ManifestError::InvalidShape);

    Json longConnectGrace = loadGoldenJson();
    longConnectGrace["failover"]["connect_grace_sec"] = 121;
    expectRejectedBeforeVersionStore(
        longConnectGrace.dump(), ManifestError::InvalidShape);
}

void candidateCollectionRulesAreEnforced()
{
    Json duplicate = loadGoldenJson();
    duplicate["candidates"][1]["candidate_id"] =
        duplicate["candidates"][0]["candidate_id"];
    expectRejectedBeforeVersionStore(
        duplicate.dump(), ManifestError::DuplicateCandidate);

    Json tooFew = loadGoldenJson();
    tooFew["candidates"].erase(tooFew["candidates"].begin() + 1);
    expectRejectedBeforeVersionStore(
        tooFew.dump(), ManifestError::InvalidCandidateCount);

    Json tooMany = loadGoldenJson();
    while (tooMany["candidates"].size() <= 40U) {
        tooMany["candidates"].push_back(tooMany["candidates"][0]);
    }
    expectRejectedBeforeVersionStore(
        tooMany.dump(), ManifestError::InvalidCandidateCount);
}

void versionStoreFailureFailsClosed()
{
    TestContext context;
    context.store.fail = true;
    const auto result = context.accept(loadGoldenManifest());
    expect(
        result.error == ManifestError::VersionStoreFailure,
        "version-store failure was not surfaced");
    expect(
        context.store.records.empty(),
        "failed version-store operation advanced state");

    TestContext throwingContext;
    throwingContext.store.throwFailure = true;
    const auto thrownResult = throwingContext.accept(loadGoldenManifest());
    expect(
        thrownResult.error == ManifestError::VersionStoreFailure,
        "version-store exception escaped the trust boundary");
    expect(
        throwingContext.store.records.empty(),
        "throwing version-store operation advanced state");
}

void diagnosticsAreStableAndRedacted()
{
    TestContext context;
    auto result = context.accept(loadGoldenManifest());
    expect(result.accepted(), "golden manifest was rejected");

    const std::string summary =
        devour::profile::redactedManifestSummary(*result.manifest);
    expect(summary == "schema=1;version=42;candidates=2;strategy=auto",
        "redacted summary is unstable");
    for (const std::string_view sensitive :
         {ProfileId, DeviceId, RecipientKeyId, FirstCiphertext}) {
        expect(
            summary.find(sensitive) == std::string::npos,
            "redacted summary contains sensitive manifest material");
    }
    expect(
        devour::profile::manifestErrorCode(ManifestError::BadSignature) ==
            "bad_signature",
        "stable error code changed");

    TestContext schema2Context;
    auto schema2 = schema2Context.accept(
        signManifest(schema2Document()));
    expect(schema2.accepted(), "schema-2 diagnostics fixture was rejected");
    expect(
        devour::profile::redactedManifestSummary(*schema2.manifest) ==
            "schema=2;version=42;candidates=2;strategy=auto;epoch=7",
        "schema-2 redacted summary is unstable");
    expect(
        devour::profile::manifestErrorCode(ManifestError::NotYetValid) ==
            "not_yet_valid",
        "schema-2 not-yet-valid error code changed");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"golden manifest accepted and decoded", goldenManifestIsAcceptedAndDecoded},
        {"schema-2 manifest accepted and decoded", schema2ManifestIsAcceptedAndDecoded},
        {"production issuer schema-2 signature interop", productionIssuerSchema2SignatureInteroperates},
        {"schema-2 requires explicit capability", schema2RequiresExplicitCapability},
        {"schema-2 requires epoch-aware store", schema2RequiresAnEpochAwareVersionStore},
        {"schema-2 epoch is monotonic", schema2EpochIsMonotonicAndBlocksSchemaDowngrade},
        {"probe policy tokens exactly mapped", probePolicyTokensAreExactlyMapped},
        {"canonical payload matches independent fixture", canonicalPayloadMatchesIndependentFixture},
        {"schema-2 canonical payload matches independent fixture", schema2CanonicalPayloadMatchesIndependentFixture},
        {"signed description is authenticated", signedDescriptionIsAuthenticatedBeforeExposure},
        {"bad signature rejected", badSignatureIsRejected},
        {"unsupported signature metadata rejected", unsupportedSignatureMetadataIsRejected},
        {"unknown signing key rejected", unknownSigningKeyIsRejected},
        {"wrong device rejected", wrongDeviceIsRejected},
        {"wrong recipient rejected", wrongRecipientIsRejected},
        {"minimum client version enforced", minimumClientVersionIsEnforced},
        {"protocol capability enforced", protocolCapabilityIsEnforced},
        {"signed Xray entries preserve one exit", signedXrayEntriesPreserveOneExitPolicy},
        {"legacy capabilities filter new Xray entries", oldCapabilitiesFilterNewXrayEntriesWithoutLosingLegacyRoutes},
        {"Android retains all six provisioned candidate kinds", androidCapabilitiesKeepAllSixProvisionedCandidateKinds},
        {"fault-domain diversity enforced", faultDomainDiversityIsEnforced},
        {"time window enforced", timeWindowIsEnforced},
        {"schema-2 time window enforced", schema2TimeWindowIsEnforced},
        {"rollback and equivocation rejected", rollbackAndEquivocationAreRejected},
        {"higher version advances state", higherVersionAdvancesState},
        {"exact replay idempotent", exactReplayIsIdempotent},
        {"malformed documents rejected", malformedDocumentsAreRejected},
        {"duplicate and unknown fields rejected", duplicateAndUnknownFieldsAreRejected},
        {"configured bounds enforced", configuredBoundsAreEnforced},
        {"candidate collection rules enforced", candidateCollectionRulesAreEnforced},
        {"version-store failure fails closed", versionStoreFailureFailsClosed},
        {"diagnostics stable and redacted", diagnosticsAreStableAndRedacted},
    };

    std::size_t passed = 0;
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
