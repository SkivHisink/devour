#include "profile/CatalogTrust.h"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <functional>
#include <iostream>
#include <map>
#include <memory>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using Json = nlohmann::json;
using namespace std::chrono_literals;
using devour::profile::CatalogAcceptance;
using devour::profile::CatalogError;
using devour::profile::CatalogTrustPolicy;
using devour::profile::CatalogTrustService;
using devour::profile::Ed25519PublicKey;
using devour::profile::IManifestVersionStore;
using devour::profile::IWallClock;
using devour::profile::SemanticVersion;
using devour::profile::TrustedSigningKeys;
using devour::profile::VersionDecision;

constexpr std::string_view CatalogStateId =
    "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view SigningKeyId = "catalog-2026-07";
constexpr std::string_view PythonGoldenSignature =
    "+Ya9Zf477CtmN762fveS0462WQUVkhBOdzYnpjux9bcHkN77krzBLvLIaWRvG+AC+"
    "N2AvhhDJfsw0+KpejvTDg==";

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

Json unsignedCatalog()
{
    return {
        {"schema", 1},
        {"issued_at", "2026-07-28T10:11:12Z"},
        {"expires_at", "2026-07-28T10:16:12Z"},
        {"minimum_client_version", "0.2.0"},
        {"protocols", Json::array({"wireguard"})},
    };
}

std::string signCatalog(Json document)
{
    document.erase("signature");
    const auto signature = signPayload(document.dump());
    document["signature"] = {
        {"alg", "ed25519"},
        {"canonicalization", "devour-json-v1"},
        {"key_id", SigningKeyId},
        {"value", encodeBase64(signature)},
    };
    return document.dump();
}

std::string pythonGoldenCatalog()
{
    Json document = unsignedCatalog();
    document["signature"] = {
        {"alg", "ed25519"},
        {"canonicalization", "devour-json-v1"},
        {"key_id", SigningKeyId},
        {"value", PythonGoldenSignature},
    };
    return document.dump();
}

class FixedClock final : public IWallClock {
public:
    [[nodiscard]] std::chrono::system_clock::time_point now() const override
    {
        using namespace std::chrono;
        return sys_days(year{2026} / July / day{28}) + 10h + 12min;
    }
};

struct VersionRecord {
    std::uint64_t version{0};
    std::array<std::uint8_t, 32> digest{};
};

class InMemoryVersionStore final : public IManifestVersionStore {
public:
    [[nodiscard]] VersionDecision checkAndAdvance(
        const std::string_view profileId,
        const std::uint64_t version,
        const std::span<const std::uint8_t, 32> canonicalDigest) override
    {
        ++calls;
        lastStateId = std::string(profileId);
        if (throwFailure) {
            throw std::runtime_error("simulated catalog state failure");
        }
        if (fail) {
            return VersionDecision::Failure;
        }
        auto existing = records.find(lastStateId);
        if (existing == records.end()) {
            VersionRecord record{.version = version};
            std::ranges::copy(canonicalDigest, record.digest.begin());
            records.emplace(lastStateId, record);
            return VersionDecision::Advanced;
        }
        if (version < existing->second.version) {
            return VersionDecision::Rollback;
        }
        if (version > existing->second.version) {
            existing->second.version = version;
            std::ranges::copy(
                canonicalDigest, existing->second.digest.begin());
            return VersionDecision::Advanced;
        }
        return std::ranges::equal(
                   canonicalDigest, existing->second.digest)
            ? VersionDecision::Idempotent
            : VersionDecision::Conflict;
    }

    bool fail{false};
    bool throwFailure{false};
    std::size_t calls{0};
    std::string lastStateId;
    std::map<std::string, VersionRecord> records;
};

struct TestContext {
    CatalogTrustPolicy policy{
        .stateId = std::string(CatalogStateId),
        .currentClientVersion = SemanticVersion{0, 2, 0},
        .supportedProtocols = {"wireguard", "amneziawg"},
    };
    TrustedSigningKeys keys{
        {std::string(SigningKeyId), SigningPublicKey},
    };
    InMemoryVersionStore store;
    FixedClock clock;

    CatalogAcceptance accept(const std::string_view document)
    {
        CatalogTrustService service(policy, keys, store, clock);
        return service.accept(document);
    }
};

void expectRejectedBeforeState(
    const std::string_view document,
    const CatalogError expectedError)
{
    TestContext context;
    const auto result = context.accept(document);
    expect(!result.accepted(), "catalog unexpectedly accepted");
    expect(
        result.error == expectedError,
        "unexpected catalog rejection: " +
            std::string(devour::profile::catalogErrorCode(result.error)));
    expect(context.store.calls == 0U, "rejected catalog reached state store");
}

void pythonGoldenIsAcceptedAndDecoded()
{
    TestContext context;
    const auto result = context.accept(pythonGoldenCatalog());
    expect(result.accepted(), "Python golden catalog was rejected");
    expect(!result.idempotent, "first catalog acceptance was idempotent");
    expect(
        result.catalog->schema == 1U &&
            result.catalog->minimumClientVersion ==
                SemanticVersion{0, 2, 0} &&
            result.catalog->protocols ==
                std::vector<std::string>{"wireguard"},
        "accepted catalog fields drifted");
    expect(
        context.store.lastStateId == CatalogStateId,
        "catalog state identity drifted");
    expect(
        signCatalog(unsignedCatalog()) == pythonGoldenCatalog(),
        "C++ catalog signature diverged from Python issuer vector");
}

void signatureTrustFailuresAreRejected()
{
    Json badSignature = Json::parse(pythonGoldenCatalog());
    std::string value = badSignature["signature"]["value"];
    value.front() = value.front() == 'A' ? 'B' : 'A';
    badSignature["signature"]["value"] = value;
    expectRejectedBeforeState(
        badSignature.dump(), CatalogError::BadSignature);

    Json unknown = Json::parse(pythonGoldenCatalog());
    unknown["signature"]["key_id"] = "unknown-key";
    expectRejectedBeforeState(
        unknown.dump(), CatalogError::UnknownSigningKey);

    Json algorithm = Json::parse(pythonGoldenCatalog());
    algorithm["signature"]["alg"] = "ed448";
    expectRejectedBeforeState(
        algorithm.dump(), CatalogError::UnsupportedSignature);

    Json encoding = Json::parse(pythonGoldenCatalog());
    encoding["signature"]["value"] = std::string(88U, '!');
    expectRejectedBeforeState(
        encoding.dump(), CatalogError::InvalidEncoding);
}

void strictShapeAndDuplicateKeysAreRejected()
{
    Json unknown = unsignedCatalog();
    unknown["unexpected"] = true;
    expectRejectedBeforeState(
        signCatalog(std::move(unknown)), CatalogError::InvalidShape);

    Json duplicateProtocol = unsignedCatalog();
    duplicateProtocol["protocols"] =
        Json::array({"wireguard", "wireguard"});
    expectRejectedBeforeState(
        signCatalog(std::move(duplicateProtocol)),
        CatalogError::DuplicateProtocol);

    Json emptyProtocols = unsignedCatalog();
    emptyProtocols["protocols"] = Json::array();
    expectRejectedBeforeState(
        signCatalog(std::move(emptyProtocols)),
        CatalogError::InvalidShape);

    std::string duplicateKey = pythonGoldenCatalog();
    const auto schemaPosition = duplicateKey.find("\"schema\":1");
    expect(
        schemaPosition != std::string::npos,
        "golden catalog schema field missing");
    duplicateKey.insert(schemaPosition, "\"schema\":1,");
    expectRejectedBeforeState(
        duplicateKey, CatalogError::DuplicateKey);
}

void minimumClientAndCapabilitiesAreEnforced()
{
    Json tooNew = unsignedCatalog();
    tooNew["minimum_client_version"] = "0.3.0";
    expectRejectedBeforeState(
        signCatalog(std::move(tooNew)), CatalogError::ClientTooOld);

    Json unsupported = unsignedCatalog();
    unsupported["protocols"] = Json::array({"openvpn"});
    expectRejectedBeforeState(
        signCatalog(std::move(unsupported)),
        CatalogError::UnsupportedProtocol);
}

void validityWindowAndClockAreEnforced()
{
    Json expired = unsignedCatalog();
    expired["expires_at"] = "2026-07-28T10:12:00Z";
    expectRejectedBeforeState(
        signCatalog(std::move(expired)), CatalogError::Expired);

    Json future = unsignedCatalog();
    future["issued_at"] = "2026-07-28T10:18:00Z";
    future["expires_at"] = "2026-07-28T10:19:00Z";
    expectRejectedBeforeState(
        signCatalog(std::move(future)), CatalogError::IssuedInFuture);

    Json reversed = unsignedCatalog();
    reversed["expires_at"] = "2026-07-28T10:11:12Z";
    expectRejectedBeforeState(
        signCatalog(std::move(reversed)),
        CatalogError::InvalidValidityWindow);

    Json tooLong = unsignedCatalog();
    tooLong["expires_at"] = "2026-07-28T11:11:13Z";
    expectRejectedBeforeState(
        signCatalog(std::move(tooLong)),
        CatalogError::InvalidValidityWindow);
}

void rollbackConflictAdvanceAndReplayAreBoundToIssuedTime()
{
    TestContext context;
    Json newer = unsignedCatalog();
    newer["issued_at"] = "2026-07-28T10:11:30Z";
    newer["expires_at"] = "2026-07-28T10:16:30Z";
    const std::string newerSigned = signCatalog(newer);
    const auto first = context.accept(newerSigned);
    expect(first.accepted() && !first.idempotent, "new catalog rejected");

    const auto replay = context.accept(newerSigned);
    expect(
        replay.accepted() && replay.idempotent,
        "exact catalog replay was not idempotent");

    const auto rollback = context.accept(pythonGoldenCatalog());
    expect(
        rollback.error == CatalogError::Rollback,
        "older still-valid catalog was not rollback");

    newer["protocols"] = Json::array({"amneziawg"});
    const auto conflict = context.accept(signCatalog(std::move(newer)));
    expect(
        conflict.error == CatalogError::VersionConflict,
        "same-issued-time equivocation was not conflict");

    Json advanced = unsignedCatalog();
    advanced["issued_at"] = "2026-07-28T10:11:45Z";
    advanced["expires_at"] = "2026-07-28T10:16:45Z";
    const auto advance = context.accept(signCatalog(std::move(advanced)));
    expect(
        advance.accepted() && !advance.idempotent,
        "later catalog did not advance state");
}

void versionStoreFailureFailsClosed()
{
    TestContext failed;
    failed.store.fail = true;
    expect(
        failed.accept(pythonGoldenCatalog()).error ==
            CatalogError::VersionStoreFailure,
        "catalog state failure was accepted");

    TestContext throwing;
    throwing.store.throwFailure = true;
    expect(
        throwing.accept(pythonGoldenCatalog()).error ==
            CatalogError::VersionStoreFailure,
        "catalog state exception escaped fail closed");
}

void parserBoundsAndPolicyConfigurationFailClosed()
{
    TestContext bounded;
    bounded.policy.maxDocumentBytes = 16U;
    expect(
        bounded.accept(pythonGoldenCatalog()).error ==
            CatalogError::DocumentTooLarge,
        "catalog document bound was ignored");
    expect(bounded.store.calls == 0U, "oversized catalog reached state");

    TestContext nested;
    nested.policy.maxJsonDepth = 0;
    expect(
        nested.accept(pythonGoldenCatalog()).error ==
            CatalogError::NestingTooDeep,
        "catalog nesting bound was ignored");

    bool invalidPolicyRejected = false;
    try {
        TestContext context;
        context.policy.stateId = "not-a-uuid";
        CatalogTrustService service(
            context.policy, context.keys, context.store, context.clock);
        static_cast<void>(service);
    } catch (const std::invalid_argument&) {
        invalidPolicyRejected = true;
    }
    expect(
        invalidPolicyRejected,
        "invalid catalog state identity was accepted");
}

void diagnosticsAreStable()
{
    expect(
        devour::profile::catalogErrorCode(CatalogError::BadSignature) ==
                "bad_signature" &&
            devour::profile::catalogErrorCode(CatalogError::Rollback) ==
                "rollback" &&
            devour::profile::catalogErrorCode(
                CatalogError::VersionStoreFailure) ==
                "version_store_failure",
        "catalog diagnostic codes drifted");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"Python golden accepted and decoded", pythonGoldenIsAcceptedAndDecoded},
        {"signature trust failures rejected", signatureTrustFailuresAreRejected},
        {"strict shape and duplicate keys rejected", strictShapeAndDuplicateKeysAreRejected},
        {"minimum client and capabilities enforced", minimumClientAndCapabilitiesAreEnforced},
        {"validity window and clock enforced", validityWindowAndClockAreEnforced},
        {"rollback conflict advance replay bound", rollbackConflictAdvanceAndReplayAreBoundToIssuedTime},
        {"version store failure fails closed", versionStoreFailureFailsClosed},
        {"parser bounds and policy fail closed", parserBoundsAndPolicyConfigurationFailClosed},
        {"diagnostics stable", diagnosticsAreStable},
    };

    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
