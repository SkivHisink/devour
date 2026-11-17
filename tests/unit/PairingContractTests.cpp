#include "client/PairingContract.h"
#include "client/ClientEncoding.h"
#include "profile/Encoding.h"
#include "profile/ManifestTrust.h"
#include "profile/OpenSslCrypto.h"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#include <array>
#include <chrono>
#include <cstdint>
#include <iostream>
#include <map>
#include <memory>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <vector>

namespace {

using Json = nlohmann::json;
using namespace std::chrono_literals;
using namespace devour::client;
using namespace devour::profile;

constexpr std::string_view KeyId = "rfc8032-w1-pairing-test";
constexpr std::array<std::uint8_t, 32> Seed{
    0x9d, 0x61, 0xb1, 0x9d, 0xef, 0xfd, 0x5a, 0x60,
    0xba, 0x84, 0x4a, 0xf4, 0x92, 0xec, 0x2c, 0xc4,
    0x44, 0x49, 0xc5, 0x69, 0x7b, 0x32, 0x69, 0x19,
    0x70, 0x3b, 0xac, 0x03, 0x1c, 0xae, 0x7f, 0x60};
constexpr Ed25519PublicKey PublicKey{
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7,
    0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a,
    0x0e, 0xe1, 0x72, 0xf3, 0xda, 0xa6, 0x23, 0x25,
    0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a};
constexpr std::string_view Code = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789ABCD";
constexpr std::string_view PairingId = "11111111-1111-4111-8111-111111111111";
constexpr std::string_view ChallengeId = "22222222-2222-4222-8222-222222222222";
constexpr std::string_view OperationId = "33333333-3333-4333-8333-333333333333";
constexpr std::string_view DeviceId = "44444444-4444-4444-8444-444444444444";
constexpr std::string_view ProfileId = "55555555-5555-4555-8555-555555555555";
constexpr std::string_view RefreshFamilyId = "66666666-6666-4666-8666-666666666666";
constexpr std::string_view Nonce = "PAIRINGSTATUSNONCE1234567890ABCDEFGH";
constexpr std::string_view IssuedAt = "2026-10-09T00:00:00Z";
constexpr std::string_view AsOf = "2026-10-09T00:00:00Z";
constexpr std::string_view EnvelopeExpiresAt = "2026-10-09T00:04:00Z";
constexpr std::string_view PairingExpiresAt = "2026-10-09T00:05:00Z";
constexpr std::int64_t PairingExpiresUnix = 1791504300;

using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Md = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

std::vector<std::uint8_t> bytes(const std::string_view value)
{
    return std::vector<std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(value.data()),
        reinterpret_cast<const std::uint8_t*>(value.data() + value.size()));
}

SecretBytes secret(const std::string_view value)
{
    return SecretBytes(bytes(value));
}

std::string base64(const std::span<const std::uint8_t> value)
{
    std::string out(((value.size() + 2U) / 3U) * 4U, '\0');
    const int count = EVP_EncodeBlock(
        reinterpret_cast<unsigned char*>(out.data()), value.data(),
        static_cast<int>(value.size()));
    expect(count >= 0 && static_cast<std::size_t>(count) == out.size(),
        "test base64 failed");
    return out;
}

Json sign(Json value)
{
    value.erase("signature");
    const auto canonical = value.dump(-1, ' ', false);
    Key key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                Seed.data(), Seed.size()),
        EVP_PKEY_free);
    Md context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    expect(key && context &&
            EVP_DigestSignInit(
                context.get(), nullptr, nullptr, nullptr, key.get()) == 1,
        "test sign init failed");
    std::array<std::uint8_t, 64> signature{};
    std::size_t count = signature.size();
    expect(EVP_DigestSign(context.get(), signature.data(), &count,
               reinterpret_cast<const unsigned char*>(canonical.data()),
               canonical.size()) == 1 &&
            count == signature.size(),
        "test sign failed");
    value["signature"] = Json{
        {"alg", "ed25519"},
        {"canonicalization", "devour-json-v1"},
        {"key_id", std::string(KeyId)},
        {"value", base64(signature)},
    };
    return value;
}

DeviceIdentityMaterial identity()
{
    auto generated = generateDeviceIdentity();
    expect(generated.generated(), "device identity generation failed");
    return std::move(*generated.identity);
}

std::string fingerprint(const DeviceIdentityMaterial& material)
{
    auto claim = pairingClaimBody(
        std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(Code.data()), Code.size()),
        material, "windows", "0.3.47");
    expect(claim.has_value(), "claim body was not generated");
    return claim->fingerprint;
}

std::string hexDigest(const std::string_view value)
{
    const auto digest = sha256(value);
    expect(digest.has_value(), "test sha256 failed");
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    out.reserve(64U);
    for (const auto byte : *digest) {
        out.push_back(digits[byte >> 4U]);
        out.push_back(digits[byte & 15U]);
    }
    return out;
}

std::string pairingReceipt(
    const DeviceIdentityMaterial& material,
    std::string state = "claimed",
    std::uint64_t version = 1U,
    std::string audience = std::string(PairingId),
    std::string fp = {})
{
    if (fp.empty()) {
        fp = fingerprint(material);
    }
    return sign(Json{
        {"kind", "devour-pairing"},
        {"schema", 1},
        {"audience", audience},
        {"version", version},
        {"source_revision", 0},
        {"source_publication_version", 0},
        {"issued_at", std::string(IssuedAt)},
        {"expires_at", std::string(EnvelopeExpiresAt)},
        {"pairing",
            Json{
                {"pairing_id", std::string(PairingId)},
                {"challenge_id", std::string(ChallengeId)},
                {"state", std::move(state)},
                {"nonce", std::string(Nonce)},
                {"fingerprint", std::move(fp)},
                {"expires_at", std::string(PairingExpiresAt)},
                {"as_of", std::string(AsOf)},
            }},
    }).dump();
}

EnrollmentCompletion completionFixture(
    const DeviceIdentityMaterial& material,
    const std::string& signedManifest = "{\"schema\":1,\"manifest\":\"fixture\"}")
{
    return EnrollmentCompletion{
        .deviceId = std::string(DeviceId),
        .profileId = std::string(ProfileId),
        .encryptionKeyId = material.encryptionKeyId,
        .session = SessionTokens{
            .accessToken = secret("access-token-for-pairing-tests-123456"),
            .accessExpiresAtUnixSeconds = PairingExpiresUnix + 3600,
            .refreshCredential = secret("refresh-credential-for-pairing-tests"),
            .refreshFamilyId = std::string(RefreshFamilyId),
        },
        .signedManifest = signedManifest,
    };
}

std::string completionReceipt(
    const DeviceIdentityMaterial& material,
    const EnrollmentCompletion& completion,
    std::uint64_t version = 1U,
    std::string requestSha256 = {},
    std::string manifestSha = {},
    std::string fp = {})
{
    if (fp.empty()) {
        fp = fingerprint(material);
    }
    const std::string grant(64U, 'a');
    if (requestSha256.empty()) {
        requestSha256 = pairingCompletionRequestSha256(
            "77777777-7777-4777-8777-777777777777", PairingId, fp,
            grant);
    }
    if (manifestSha.empty()) {
        manifestSha = signedManifestSha256(completion.signedManifest);
    }
    return sign(Json{
        {"kind", "devour-pairing-completion"},
        {"schema", 1},
        {"audience", std::string(PairingId)},
        {"version", version},
        {"source_revision", 0},
        {"source_publication_version", 0},
        {"issued_at", std::string(IssuedAt)},
        {"expires_at", std::string(EnvelopeExpiresAt)},
        {"completion",
            Json{
                {"pairing_id", std::string(PairingId)},
                {"challenge_id", std::string(ChallengeId)},
                {"operation_id", std::string(OperationId)},
                {"device_id", completion.deviceId},
                {"profile_id", completion.profileId},
                {"request_sha256", std::move(requestSha256)},
                {"fingerprint", std::move(fp)},
                {"grant_sha256", grant},
                {"manifest_sha256", std::move(manifestSha)},
                {"as_of", std::string(AsOf)},
            }},
    }).dump();
}

class Clock final : public IWallClock {
public:
    [[nodiscard]] std::chrono::system_clock::time_point now() const override
    {
        return std::chrono::sys_days(std::chrono::year{2026} / 10 / 9) + 1min;
    }
};

struct Record {
    std::uint64_t version{0};
    std::array<std::uint8_t, 32> digest{};
};

class Store final : public IManifestVersionStore {
public:
    [[nodiscard]] VersionDecision checkAndAdvance(
        const std::string_view id,
        const std::uint64_t version,
        const std::span<const std::uint8_t, 32> digest) override
    {
        ++calls;
        lastId = std::string(id);
        const auto found = records.find(lastId);
        if (found != records.end()) {
            if (version < found->second.version) {
                return VersionDecision::Rollback;
            }
            if (version == found->second.version) {
                return std::ranges::equal(digest, found->second.digest)
                    ? VersionDecision::Idempotent
                    : VersionDecision::Conflict;
            }
        }
        Record record{.version = version};
        std::ranges::copy(digest, record.digest.begin());
        records.insert_or_assign(lastId, record);
        return VersionDecision::Advanced;
    }

    std::size_t calls{0};
    std::string lastId;
    std::map<std::string, Record> records;
};

class TrustFixture final {
public:
    TrustFixture()
        : trust(policy, keys, store, clock)
    {
    }

    SignedPolicyTrustPolicy policy{
        .currentClientVersion = {0, 3, 47},
        .deviceId = std::string(DeviceId),
    };
    TrustedSigningKeys keys{{std::string(KeyId), PublicKey}};
    Store store;
    Clock clock;
    SignedPolicyTrustService trust;
};

void claimBodyUsesExactBoundCodeAndCanonicalNonce()
{
    auto material = identity();
    const auto codeBytes = std::span<const std::uint8_t>(
        reinterpret_cast<const std::uint8_t*>(Code.data()), Code.size());
    const auto claim = pairingClaimBody(codeBytes, material, "windows", "0.3.47");
    expect(claim.has_value(), "valid claim body rejected");
    expect(claim->canonicalJson.find(std::string(Code)) != std::string::npos,
        "claim body lost exact pairing code");
    expect(claim->canonicalJson.find(" ") == std::string::npos,
        "claim body is not compact canonical JSON");
    expect(claim->dpopNonce.size() == 64U,
        "pairing DPoP nonce is not a SHA-256 hex digest");
    expect(claim->fingerprint.size() == 43U,
        "local signing fingerprint is not base64url SHA-256");
    auto otherCode = std::string(Code);
    otherCode[39] = otherCode[39] == 'A' ? 'B' : 'A';
    const auto changed = pairingClaimBody(
        std::span<const std::uint8_t>(
            reinterpret_cast<const std::uint8_t*>(otherCode.data()),
            otherCode.size()),
        material, "windows", "0.3.47");
    expect(changed.has_value() && changed->dpopNonce != claim->dpopNonce,
        "claim nonce did not bind exact canonical claim bytes");
}

void androidClaimKeepsExactPlatformAndProofBinding()
{
    auto material = identity();
    const auto codeBytes = bytes(Code);
    const auto android = pairingClaimBody(codeBytes, material, "android", "0.4.4");
    const auto windows = pairingClaimBody(codeBytes, material, "windows", "0.4.4");
    expect(android.has_value() && windows.has_value(),
        "Android pairing was rejected by the platform contract");
    const auto body = Json::parse(android->canonicalJson);
    expect(body.at("platform") == "android" && body.at("app_version") == "0.4.4" &&
            body.at("code").get<std::string>() == Code,
        "Android pairing did not preserve its canonical claims");
    expect(android->dpopNonce != windows->dpopNonce && android->sha256 != windows->sha256 &&
            android->fingerprint == windows->fingerprint,
        "platform was not bound to the canonical claim and DPoP nonce");
    for (const std::string_view unsupported : {"Android", "android ", "ios", "unknown"}) {
        expect(!pairingClaimBody(codeBytes, material, unsupported, "0.4.4"),
            "unsupported platform bypassed the pairing contract");
    }
}

void pairingReceiptBindingPrecedesFloorAdvance()
{
    auto material = identity();
    TrustFixture fixture;
    const auto valid = acceptPairingReceipt(fixture.trust,
        pairingReceipt(material), material, PairingId, PairingExpiresUnix + 60);
    expect(valid.accepted(), "valid pairing receipt rejected");
    expect(fixture.store.calls == 1U, "valid receipt did not advance floor");

    TrustFixture badFixture;
    const auto before = badFixture.store.calls;
    const auto rejected = acceptPairingReceipt(badFixture.trust,
        pairingReceipt(material, "claimed", 1U, std::string(PairingId),
            std::string(43U, 'A')),
        material, PairingId, PairingExpiresUnix + 60);
    expect(!rejected.accepted(), "wrong fingerprint receipt accepted");
    expect(badFixture.store.calls == before,
        "wrong fingerprint advanced the signed policy floor");

    TrustFixture audienceFixture;
    const auto wrongAudience = acceptPairingReceipt(audienceFixture.trust,
        pairingReceipt(material, "claimed", 1U,
            "99999999-9999-4999-8999-999999999999"),
        material, PairingId, PairingExpiresUnix + 60);
    expect(!wrongAudience.accepted(), "wrong audience receipt accepted");
    expect(audienceFixture.store.calls == 0U,
        "wrong audience advanced the signed policy floor");

    auto futureAsOfJson = Json::parse(pairingReceipt(material));
    futureAsOfJson["pairing"]["as_of"] = "2026-10-09T00:00:01Z";
    TrustFixture asOfFixture;
    const auto futureAsOf = acceptPairingReceipt(asOfFixture.trust,
        sign(futureAsOfJson).dump(), material, PairingId,
        PairingExpiresUnix + 60);
    expect(!futureAsOf.accepted(),
        "pairing as_of after envelope issued_at accepted");
    expect(asOfFixture.store.calls == 0U,
        "future pairing as_of advanced the signed policy floor");
}

void completionReceiptBindsRequestManifestAndGrantBeforeAdoption()
{
    auto material = identity();
    const auto completion = completionFixture(material);
    TrustFixture fixture;
    const auto valid = acceptPairingCompletionReceipt(fixture.trust,
        completionReceipt(material, completion), material, PairingId,
        ChallengeId, "77777777-7777-4777-8777-777777777777", completion);
    expect(valid.accepted(), "valid completion receipt rejected");
    expect(valid.receipt->deviceId == DeviceId,
        "completion receipt device id not projected");
    expect(fixture.store.calls == 1U,
        "valid completion receipt did not advance floor");

    TrustFixture requestFixture;
    const auto badRequest = acceptPairingCompletionReceipt(requestFixture.trust,
        completionReceipt(material, completion, 1U, std::string(64U, 'b')),
        material, PairingId, ChallengeId,
        "77777777-7777-4777-8777-777777777777", completion);
    expect(!badRequest.accepted(), "wrong request digest accepted");
    expect(requestFixture.store.calls == 0U,
        "wrong request digest advanced floor");

    TrustFixture manifestFixture;
    const auto badManifest = acceptPairingCompletionReceipt(
        manifestFixture.trust,
        completionReceipt(material, completion, 1U, {}, std::string(64U, 'c')),
        material, PairingId, ChallengeId,
        "77777777-7777-4777-8777-777777777777", completion);
    expect(!badManifest.accepted(), "wrong manifest digest accepted");
    expect(manifestFixture.store.calls == 0U,
        "wrong manifest digest advanced floor");

    auto futureAsOfJson = Json::parse(completionReceipt(material, completion));
    futureAsOfJson["completion"]["as_of"] = "2026-10-09T00:00:01Z";
    TrustFixture asOfFixture;
    const auto futureAsOf = acceptPairingCompletionReceipt(asOfFixture.trust,
        sign(futureAsOfJson).dump(), material, PairingId, ChallengeId,
        "77777777-7777-4777-8777-777777777777", completion);
    expect(!futureAsOf.accepted(),
        "completion as_of after envelope issued_at accepted");
    expect(asOfFixture.store.calls == 0U,
        "future completion as_of advanced floor");

    auto wrongDevice = completionFixture(material);
    wrongDevice.deviceId = "88888888-8888-4888-8888-888888888888";
    TrustFixture deviceFixture;
    const auto badDevice = acceptPairingCompletionReceipt(deviceFixture.trust,
        completionReceipt(material, completion, 1U), material, PairingId,
        ChallengeId, "77777777-7777-4777-8777-777777777777",
        wrongDevice);
    expect(!badDevice.accepted(), "wrong completion device accepted");
    expect(deviceFixture.store.calls == 0U,
        "wrong completion device advanced floor");
}

void sourceCountersMustRemainZeroBeforeFloorAdvance()
{
    auto material = identity();
    const auto completion = completionFixture(material);
    for (const auto field : {"source_revision", "source_publication_version"}) {
        auto pairing = Json::parse(pairingReceipt(material));
        pairing[field] = 1;
        TrustFixture pairingTrust;
        expect(!acceptPairingReceipt(pairingTrust.trust, sign(pairing).dump(),
                   material, PairingId, PairingExpiresUnix + 60).accepted(),
            "nonzero pairing source counter accepted");
        expect(pairingTrust.store.calls == 0U, "invalid pairing counter advanced floor");
        auto receipt = Json::parse(completionReceipt(material, completion));
        receipt[field] = 1;
        TrustFixture completionTrust;
        expect(!acceptPairingCompletionReceipt(completionTrust.trust,
                   sign(receipt).dump(), material, PairingId, ChallengeId,
                   "77777777-7777-4777-8777-777777777777", completion).accepted(),
            "nonzero completion source counter accepted");
        expect(completionTrust.store.calls == 0U, "invalid completion counter advanced floor");
    }
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string_view, void (*)()>> tests{
        {"claim body binds exact canonical bytes", claimBodyUsesExactBoundCodeAndCanonicalNonce},
        {"Android pairing binds the exact supported platform", androidClaimKeepsExactPlatformAndProofBinding},
        {"pairing receipt validates bindings before floor", pairingReceiptBindingPrecedesFloorAdvance},
        {"completion receipt validates bindings before floor", completionReceiptBindsRequestManifestAndGrantBeforeAdoption},
        {"pairing source counters stay zero", sourceCountersMustRemainZeroBeforeFloorAdvance},
    };
    for (const auto& [name, test] : tests) {
        try {
            test();
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
            return 1;
        }
    }
    return 0;
}
