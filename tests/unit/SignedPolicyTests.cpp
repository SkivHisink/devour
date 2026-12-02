#include "client/SignedPolicy.h"
#include "profile/Encoding.h"
#include "profile/ManifestCache.h"
#include "profile/ManifestVersionAtomicStore.h"
#include "profile/OpenSslCrypto.h"
#include "profile/StorageSupport.h"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
#include <iterator>
#include <map>
#include <memory>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using Json = nlohmann::json;
using namespace std::chrono_literals;
using namespace devour::client;
using namespace devour::profile;
constexpr std::string_view KeyId = "rfc8032-w1-client-config-test";
constexpr std::string_view DeviceId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
// Published RFC 8032 section 7.1 TEST 1 vector, never a production secret.
constexpr std::array<std::uint8_t, 32> Seed{
    0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,
    0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,0x70,0x3b,0xac,0x03,0x1c,0xae,0x7f,0x60};
constexpr Ed25519PublicKey PublicKey{
    0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,
    0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a};
constexpr std::array<std::uint8_t, 32> OfflineSeed{
    1,2,3,4,5,6,7,8,9,10,11,12,13,14,15,16,17,18,19,20,21,22,23,24,25,26,27,28,29,30,31,32};
using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
using Md = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
void expect(const bool condition, const std::string& message)
{ if (!condition) throw std::runtime_error(message); }
std::string base64(const std::span<const std::uint8_t> bytes)
{
    std::string value(((bytes.size() + 2U) / 3U) * 4U, '\0');
    const int count = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(value.data()), bytes.data(), static_cast<int>(bytes.size()));
    expect(count >= 0 && static_cast<std::size_t>(count) == value.size(), "test base64 failed");
    return value;
}
Json sign(Json value, const std::string_view id = KeyId, const std::array<std::uint8_t,32>& seed = Seed)
{
    value.erase("signature");
    const auto canonical = value.dump();
    Key key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, seed.data(), seed.size()), EVP_PKEY_free);
    Md context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    expect(key && context && EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, key.get()) == 1, "test sign init failed");
    std::array<std::uint8_t,64> signature{}; std::size_t count = signature.size();
    expect(EVP_DigestSign(context.get(), signature.data(), &count,
        reinterpret_cast<const unsigned char*>(canonical.data()), canonical.size()) == 1 && count == signature.size(), "test sign failed");
    value["signature"] = {{"alg","ed25519"},{"canonicalization","devour-json-v1"},{"key_id",id},{"value",base64(signature)}};
    return value;
}
Ed25519PublicKey offlinePublicKey()
{
    Key key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, OfflineSeed.data(), OfflineSeed.size()), EVP_PKEY_free);
    Ed25519PublicKey result{}; std::size_t size = result.size();
    expect(key && EVP_PKEY_get_raw_public_key(key.get(), result.data(), &size) == 1 && size == result.size(), "test public key failed");
    return result;
}
Json fixture(const std::string_view name)
{
#ifdef DEVOUR_W1_FIXTURE_DIR
    const auto path = std::filesystem::path(DEVOUR_W1_FIXTURE_DIR) / name;
#else
    const auto path = std::filesystem::path(__FILE__).parent_path().parent_path() / "fixtures" / "w1" / name;
#endif
    std::ifstream input(path, std::ios::binary);
    expect(input.good(), "missing public fixture: " + path.string());
    return Json::parse(input);
}
Json config() { return fixture("client-config-golden.json"); }
std::string hexDigest(const std::string_view value)
{
    const auto digest = sha256(value); expect(digest.has_value(), "test sha256 failed");
    constexpr std::string_view digits = "0123456789abcdef"; std::string out;
    for (const auto byte : *digest) { out += digits[byte >> 4U]; out += digits[byte & 15U]; }
    return out;
}
class Clock final : public IWallClock {
public:
    std::chrono::system_clock::time_point time = std::chrono::sys_days(std::chrono::year{2026}/10/8) + 12h + 1min;
    std::chrono::system_clock::time_point now() const override { return time; }
};
struct Record { std::uint64_t version; std::array<std::uint8_t,32> digest; };
class Store final : public IManifestVersionStore {
public:
    VersionDecision checkAndAdvance(const std::string_view id, const std::uint64_t version,
        const std::span<const std::uint8_t,32> digest) override
    {
        ++calls; lastId = id;
        if (throws) throw std::runtime_error("fixture store failure");
        if (fails) return VersionDecision::Failure;
        const auto found = records.find(lastId);
        if (found != records.end()) {
            if (version < found->second.version) return VersionDecision::Rollback;
            if (version == found->second.version) return std::ranges::equal(digest, found->second.digest) ? VersionDecision::Idempotent : VersionDecision::Conflict;
        }
        Record record{version,{}}; std::ranges::copy(digest, record.digest.begin());
        records.insert_or_assign(lastId, record); return VersionDecision::Advanced;
    }
    std::size_t calls{0}; bool fails{false}; bool throws{false}; std::string lastId; std::map<std::string,Record> records;
};
struct Context {
    SignedPolicyTrustPolicy policy{.currentClientVersion = {0,3,47}, .deviceId = std::string(DeviceId)};
    TrustedSigningKeys keys{{std::string(KeyId),PublicKey}}; Store store; Clock clock;
    ClientConfigAcceptance accept(const Json& value, const bool cached = false)
    {
        SignedPolicyTrustService trust(policy, keys, store, clock);
        return cached ? trust.acceptCachedClientConfig(value.dump()) : trust.acceptClientConfig(value.dump());
    }
};

class TemporaryDirectory final {
public:
    TemporaryDirectory()
    {
        static std::atomic<std::uint64_t> sequence{0};
        parent_ = std::filesystem::temp_directory_path();
        expect(parent_.is_absolute() && parent_.root_name() != "W:" && parent_.root_name() != "w:",
            "unsafe test temporary directory");
        const auto serial = static_cast<std::uint64_t>(std::chrono::steady_clock::now().time_since_epoch().count()) +
            sequence.fetch_add(1U, std::memory_order_relaxed);
        path_ = parent_ / ("devour-w1-policy-cache-tests-" + std::to_string(serial));
        expect(std::filesystem::create_directory(path_), "unable to create unique test directory");
    }
    TemporaryDirectory(const TemporaryDirectory&) = delete;
    TemporaryDirectory& operator=(const TemporaryDirectory&) = delete;
    ~TemporaryDirectory()
    {
        // Remove only the newly created explicit child, never its TEMP parent.
        if (path_.parent_path() == parent_ && path_.filename().string().starts_with("devour-w1-policy-cache-tests-")) {
            std::error_code ignored;
            std::filesystem::remove_all(path_, ignored);
        }
    }
    const std::filesystem::path& path() const noexcept { return path_; }
private:
    std::filesystem::path parent_;
    std::filesystem::path path_;
};

// Persistent synthetic backend for exercising the real record codec/store
// over reconstructed instances. It is a single-thread test fixture, not a
// protected production backend or a concurrency/DPAPI substitute.
class PersistentFixtureBackend final : public IManifestVersionRecordBackend {
public:
    explicit PersistentFixtureBackend(std::filesystem::path directory) : directory_(std::move(directory)) {}
    ManifestVersionRecordBackendLoad load(const std::string_view key) override
    {
        const auto row = read(key);
        if (row.error != ManifestVersionRecordBackendError::None) return {.error = row.error};
        return {.record = SecretBytes(row.record), .error = ManifestVersionRecordBackendError::None};
    }
    ManifestVersionRecordBackendError addIfAbsent(const std::string_view key,
        const std::span<const std::uint8_t> record, const std::span<const std::uint8_t> binding) override
    {
        const auto old = read(key);
        if (old.error == ManifestVersionRecordBackendError::None) return ManifestVersionRecordBackendError::Conflict;
        if (old.error != ManifestVersionRecordBackendError::NotFound) return ManifestVersionRecordBackendError::Failure;
        return write(key, record, binding);
    }
    ManifestVersionRecordBackendError replaceIfBindingMatches(const std::string_view key,
        const std::span<const std::uint8_t> record, const std::span<const std::uint8_t> expectedBinding,
        const std::span<const std::uint8_t> replacementBinding) override
    {
        const auto old = read(key);
        if (old.error != ManifestVersionRecordBackendError::None) return ManifestVersionRecordBackendError::Failure;
        if (!std::ranges::equal(old.binding, expectedBinding)) return ManifestVersionRecordBackendError::Conflict;
        return write(key, record, replacementBinding);
    }
    ManifestVersionRecordBackendError removeIfBindingMatches(const std::string_view key,
        const std::span<const std::uint8_t> binding) override
    {
        const auto old = read(key);
        if (old.error != ManifestVersionRecordBackendError::None) return old.error;
        if (!std::ranges::equal(old.binding, binding)) return ManifestVersionRecordBackendError::Conflict;
        if (failWrites) return ManifestVersionRecordBackendError::Failure;
        return storage::removeFile(pathFor(key)) == storage::RemoveFileError::None
            ? ManifestVersionRecordBackendError::None : ManifestVersionRecordBackendError::Failure;
    }
    bool failLoads{false};
    bool failWrites{false};
    std::size_t successfulWrites{0U};
    std::filesystem::path pathFor(const std::string_view key) const { return directory_ / (std::string(key) + ".fixture-floor.json"); }
private:
    struct Row {
        std::vector<std::uint8_t> record;
        std::vector<std::uint8_t> binding;
        ManifestVersionRecordBackendError error{ManifestVersionRecordBackendError::NotFound};
    };
    Row read(const std::string_view key) const
    {
        if (failLoads) return {.error = ManifestVersionRecordBackendError::Failure};
        const auto raw = storage::readFileBounded(pathFor(key), 4096U);
        if (raw.error == storage::BoundedReadError::NotFound) return {};
        if (!raw.loaded()) return {.error = ManifestVersionRecordBackendError::Failure};
        try {
            const auto value = Json::parse(raw.bytes.begin(), raw.bytes.end());
            if (!value.is_object() || value.size() != 2U || !value.contains("record") || !value.contains("binding"))
                return {.error = ManifestVersionRecordBackendError::Failure};
            return {value["record"].get<std::vector<std::uint8_t>>(), value["binding"].get<std::vector<std::uint8_t>>(), ManifestVersionRecordBackendError::None};
        } catch (...) { return {.error = ManifestVersionRecordBackendError::Failure}; }
    }
    ManifestVersionRecordBackendError write(const std::string_view key, const std::span<const std::uint8_t> record,
        const std::span<const std::uint8_t> binding)
    {
        if (failWrites) return ManifestVersionRecordBackendError::Failure;
        const auto value = Json{{"record",std::vector<std::uint8_t>(record.begin(),record.end())},
            {"binding",std::vector<std::uint8_t>(binding.begin(),binding.end())}}.dump();
        const auto bytes = std::span<const std::uint8_t>(reinterpret_cast<const std::uint8_t*>(value.data()),value.size());
        if (storage::atomicWriteFile(pathFor(key),bytes) != storage::AtomicWriteError::None) return ManifestVersionRecordBackendError::Failure;
        ++successfulWrites;
        return ManifestVersionRecordBackendError::None;
    }
    std::filesystem::path directory_;
};
void reject(const Json& value, const SignedPolicyError error, const bool resign = true)
{
    Context context; const auto result = context.accept(resign ? sign(value) : value);
    expect(!result.accepted() && !result.authenticated() && !result.config, "invalid config acquired authority");
    expect(result.error == error, "unexpected error: " + std::string(signedPolicyErrorCode(result.error)) +
        "; expected: " + std::string(signedPolicyErrorCode(error)));
    expect(context.store.calls == 0U, "invalid document changed durable floor");
}
void signedLocationsDescriptionsMatchBotCanonicalBytes()
{
    const auto vector = fixture("server-description-locations-vector.json");
    const auto document = vector.at("input");
    auto unsignedDocument = document;
    unsignedDocument.erase("signature");
    expect(unsignedDocument.dump() == vector.at("unsigned_bytes").get<std::string>() &&
        hexDigest(unsignedDocument.dump()) == vector.at("unsigned_sha256").get<std::string>(),
        "locations signing bytes or digest differ from the bot");
    expect(document.dump() == vector.at("signed_bytes").get<std::string>() &&
        hexDigest(document.dump()) == vector.at("signed_sha256").get<std::string>(),
        "locations ETag input or digest differs from the bot");

    const auto accept = [](const Json& value) {
        Context context;
        SignedPolicyTrustService trust(context.policy, context.keys, context.store, context.clock);
        const auto result = trust.acceptLocations(value.dump(2, ' ', true), DeviceId);
        expect(context.store.calls == (result ? 1U : 0U), "invalid locations advanced the signed floor");
        return result;
    };
    const auto accepted = accept(document);
    expect(accepted && accepted->at("ams").size() == 3U &&
        accepted->at("ams").at("ja") == document.at("locations").at(0).at("description").at("ja").get<std::string>(),
        "bot signature or unknown description language was lost");
    auto tampered = document;
    tampered["locations"][0]["description"]["en"] = "Changed";
    expect(!accept(tampered), "description was excluded from signature verification");

    const auto signLocations = [](const Json& value) {
        auto signedValue = sign(value);
        signedValue["signature"]["canonicalization"] = "robbot-json-v1";
        return signedValue;
    };
    auto legacy = document;
    legacy["locations"][0].erase("description");
    const auto old = accept(signLocations(legacy));
    expect(old && old->at("ams").empty(), "legacy signed locations changed");
    for (const Json& invalid : std::vector<Json>{
            "text", {{"ru", "text"}}, {{"en", std::string(49U, 'x')}},
            {{"en", "x\xc2\x80"}}, {{"en", "x\xc2\x9b"}}, {{"en", "x\xc2\x9f"}}}) {
        auto bad = document;
        bad["locations"][0]["description"] = invalid;
        expect(!accept(signLocations(bad)), "signed locations accepted an invalid description");
    }
}

void pythonGoldenCompatibility()
{
    const auto doc = config(); const auto meta = fixture("client-config-golden-meta.json");
    auto unsignedDoc = doc; unsignedDoc.erase("signature");
    expect(unsignedDoc.dump() == meta.at("canonical_unsigned_json").get<std::string>(), "Python/C++ unsigned canonicalization diverged");
    expect(hexDigest(unsignedDoc.dump()) == meta.at("canonical_unsigned_sha256").get<std::string>(), "Python unsigned digest diverged");
    expect(hexDigest(doc.dump()) == meta.at("canonical_signed_sha256").get<std::string>(), "Python full-document ETag digest diverged");
    expect(sign(doc) == doc, "C++ signature differs from independently generated Python vector");
    Context context; auto result = context.accept(doc);
    expect(result.accepted() && result.authenticated() && !result.idempotent, "Python vector rejected");
    const auto& accepted = *result.config;
    expect(accepted.version == 42U && accepted.sourceRevision == 7U && accepted.sourcePublicationVersion == 7U, "version/source confusion");
    expect(accepted.minVersion == SemanticVersion{0,3,46} && accepted.recommendedVersion == SemanticVersion{0,3,47}, "semver projection drift");
    expect(accepted.apiEndpoints.size() == 2U && accepted.apiEndpoints[0].priority == 10U && accepted.support.tg == "https://t.me/fixture_bot", "endpoint/support projection drift");
    expect(context.store.lastId == *signedEnvelopeStateId("devour-client-config",1,"devour"), "wrong durable floor namespace");
    expect(accepted.riskyOperationsAllowed({0,3,47}, context.clock.now()), "fresh current version restricted");
}
void signatureAndTrustFailClosed()
{
    auto value = config(); value["min_version"] = "9.0.0"; reject(value, SignedPolicyError::BadSignature, false);
    value = config(); value["signature"]["key_id"] = "unknown"; reject(value, SignedPolicyError::UnknownSigningKey, false);
    value = config(); value["signature"]["alg"] = "none"; reject(value, SignedPolicyError::UnsupportedSignature, false);
    value = config(); value["signature"]["canonicalization"] = "jcs"; reject(value, SignedPolicyError::UnsupportedSignature, false);
    value = config(); value["signature"]["value"] = std::string(88,'!'); reject(value, SignedPolicyError::InvalidEncoding, false);
    value = config(); value["signature"]["value"] = ""; reject(value, SignedPolicyError::InvalidEncoding, false);
    value = config(); value["signature"]["extra"] = true; reject(value, SignedPolicyError::InvalidShape, false);
}
void strictEnvelopeAndNestedShapes()
{
    for (const auto field : {"unexpected", "ETag", "X-RB-Config-Version"}) {
        Context context;
        auto value = config(); value[field] = "future-metadata";
        const auto signedValue = sign(value);
        expect(context.accept(signedValue).accepted(), "authenticated envelope extension rejected");
        auto tampered = signedValue; tampered[field] = "altered-after-signing";
        expect(context.accept(tampered).error == SignedPolicyError::BadSignature,
            "unknown extension was stripped before signature verification");
    }
    auto value = config(); value.erase("source_revision"); reject(value,SignedPolicyError::InvalidShape);
    value = config(); value["kind"] = "devour-notices"; reject(value,SignedPolicyError::WrongKind);
    value = config(); value["audience"] = DeviceId; reject(value,SignedPolicyError::WrongAudience);
    value = config(); value["schema"] = 2; reject(value,SignedPolicyError::UnsupportedSchema);
    value = config(); value["source_publication_version"] = 8; reject(value,SignedPolicyError::InvalidShape);
    for (const auto field : {"schema", "version", "source_revision", "source_publication_version", "ttl_s"}) {
        value = config(); value[field] = true; reject(value,SignedPolicyError::InvalidShape);
    }
    for (const auto field : {"version", "source_revision", "source_publication_version"}) {
        value = config(); value[field] = 0; reject(value,SignedPolicyError::InvalidShape);
        value = config(); value[field] = 9007199254740992ULL; reject(value,SignedPolicyError::InvalidShape);
    }
    for (const auto pointer : {"/flags/feature.alpha/extra", "/support/extra", "/api_endpoints/0/extra"}) {
        Context context; value = config(); value[Json::json_pointer(pointer)] = true;
        auto signedValue = sign(value);
        expect(context.accept(signedValue).accepted(), "authenticated nested extension rejected");
        signedValue[Json::json_pointer(pointer)] = false;
        expect(context.accept(signedValue).error == SignedPolicyError::BadSignature,
            "nested extension did not remain inside the signature");
    }
}
void duplicateKeysAndParserBounds()
{
    Context context; SignedPolicyTrustService trust(context.policy,context.keys,context.store,context.clock);
    auto raw = config().dump(); raw.insert(1U,"\"version\":42,");
    expect(trust.acceptClientConfig(raw).error == SignedPolicyError::DuplicateKey, "duplicate envelope key accepted");
    raw = config().dump(); const auto position = raw.find("\"on\":true"); expect(position != std::string::npos,"fixture on missing");
    raw.insert(position,"\"on\":false,");
    expect(trust.acceptClientConfig(raw).error == SignedPolicyError::DuplicateKey, "duplicate nested key accepted");
    expect(trust.acceptClientConfig("{").error == SignedPolicyError::InvalidJson, "malformed JSON accepted");
    expect(trust.acceptClientConfig("/*x*/" + config().dump()).error == SignedPolicyError::InvalidJson, "JSON comments accepted");
    context.policy.maxDocumentBytes = 16U;
    expect(context.accept(config()).error == SignedPolicyError::DocumentTooLarge,"size bound ignored");
    context.policy.maxDocumentBytes = 65536U; context.policy.maxJsonDepth = 1;
    expect(context.accept(config()).error == SignedPolicyError::NestingTooDeep,"depth bound ignored");
    expect(context.store.calls == 0U,"parser rejection touched version floor");
}
void canonicalAsciiAndJsonNumbers()
{
    auto value = config(); value["support"]["web"] = "https://example.com/\xC3\xA9";
    reject(value,SignedPolicyError::InvalidEncoding);
    value = config(); value["flags"]["feature.alpha"]["rollout_pct"] = 1.0;
    reject(value,SignedPolicyError::InvalidEncoding);
    Context context; SignedPolicyTrustService trust(context.policy,context.keys,context.store,context.clock);
    auto raw = config().dump(4);
    expect(trust.acceptClientConfig(raw).accepted(),"whitespace changed signed canonical meaning");
    raw = config().dump(); const auto pos = raw.find("devour-client-config");
    raw.replace(pos,1U,"\\u0064");
    expect(trust.acceptClientConfig(raw).accepted(),"equivalent ASCII escape changed signed meaning");
}
void strictSemverAndVersionRestrictions()
{
    for (const auto invalid : {"01.3.47","0.03.47","0.3.047","0.3","0.3.47.0","0.3.47-beta","0.3.47+build","-1.0.0","1000000.0.0"," 0.3.47","0.3.47 "}) {
        expect(!parsePolicySemanticVersion(invalid), "invalid release semver parsed");
        auto value = config(); value["min_version"] = invalid; reject(value,SignedPolicyError::InvalidShape);
    }
    expect(parsePolicySemanticVersion("999999.999999.999999").has_value(),"valid six-digit max semver rejected");
    Context context; auto value = config(); value["min_version"] = "0.3.48";
    auto result = context.accept(sign(value));
    expect(result.accepted() && result.config->updateRecommended({0,3,47}) && !result.config->riskyOperationsAllowed({0,3,47},context.clock.now()),"minimum version discarded policy or allowed risk");
    context = Context{}; result = context.accept(config());
    expect(!result.config->riskyOperationsAllowed({0,3,45},context.clock.now()),"blocked version allowed risk");
    expect(result.config->updateRecommended({0,3,45}),"blocked version did not request update");
    expect(!result.config->updateRecommended({0,3,47}),"current recommended version shows update");
}
void exactFullDigestRolloutAndExpiry()
{
    expect(policyRolloutBucket(DeviceId) == 46U,"Python full-digest bucket diverged");
    expect(policyRolloutBucket("00000000-0000-4000-8000-000000000001") == 77U,"server handoff full-digest bucket diverged");
    expect(!policyRolloutBucket("AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA") && !policyRolloutBucket("bad-device"),"noncanonical device admitted to rollout");
    Context context; auto value = config();
    value["flags"]["at_bucket"] = {{"on",true},{"rollout_pct",46}};
    value["flags"]["after_bucket"] = {{"on",true},{"rollout_pct",47}};
    value["flags"]["zero"] = {{"on",true},{"rollout_pct",0}};
    const auto result = context.accept(sign(value)); expect(result.accepted(),"valid rollout config rejected");
    const auto& c = *result.config;
    expect(!c.flagEnabled("at_bucket",DeviceId,context.clock.now()) && c.flagEnabled("after_bucket",DeviceId,context.clock.now()),"rollout boundary is not strict less-than");
    expect(c.flagEnabled("feature.alpha",DeviceId,context.clock.now()) && !c.flagEnabled("feature.beta",DeviceId,context.clock.now()) && !c.flagEnabled("feature.off",DeviceId,context.clock.now()),"server expected flag states diverged");
    expect(!c.flagEnabled("zero",DeviceId,context.clock.now()) && !c.flagEnabled("unknown",DeviceId,context.clock.now()),"unknown/zero flag enabled");
    expect(!c.flagEnabled("feature.alpha",DeviceId,c.expiresAt),"expired flags remain enabled");
    for (const auto invalid : {-1,101}) { value = config();value["flags"]["feature.alpha"]["rollout_pct"] = invalid;reject(value,SignedPolicyError::InvalidShape); }
    value = config();value["flags"]["feature.alpha"]["on"] = 1;reject(value,SignedPolicyError::InvalidShape);
}
void validityAndAuthenticatedCache()
{
    auto value = config(); value["expires_at"] = "2026-10-08T12:01:00Z"; reject(value,SignedPolicyError::Expired);
    value = config(); value["issued_at"] = "2026-10-08T12:06:01Z"; value["expires_at"] = "2026-10-08T12:11:01Z"; reject(value,SignedPolicyError::IssuedInFuture);
    value = config(); value["expires_at"] = "2026-10-08T12:05:01Z"; reject(value,SignedPolicyError::InvalidValidityWindow);
    value = config(); value["expires_at"] = "2026-10-08T12:00:00Z"; reject(value,SignedPolicyError::InvalidValidityWindow);
    value = config(); value["issued_at"] = "2026-02-30T12:00:00Z"; reject(value,SignedPolicyError::InvalidTimestamp);
    value = config(); value["ttl_s"] = 59; reject(value,SignedPolicyError::InvalidShape);
    value = config(); value["ttl_s"] = 86401; reject(value,SignedPolicyError::InvalidShape);
    Context context; context.clock.time += 5min;
    const auto fresh = context.accept(config());
    expect(fresh.error == SignedPolicyError::Expired && !fresh.config && context.store.calls == 0U,"fresh-only trusted expired cache");
    const auto cached = context.accept(config(),true);
    expect(!cached.accepted() && cached.authenticated() && cached.config && cached.error == SignedPolicyError::Expired,"cache mode lost authenticated restrictions");
    expect(!cached.config->riskyOperationsAllowed({0,3,47},context.clock.now()) && !cached.config->flagEnabled("feature.alpha",DeviceId,context.clock.now()),"cache expiry granted operations");
    value = config(); value["min_version"] = "9.0.0";
    expect(!context.accept(value,true).authenticated(),"forged cache acquired authenticated restrictions");
}
void durableReplayConflictAndFailure()
{
    Context context; auto first = context.accept(config()); expect(first.accepted() && !first.idempotent,"first policy rejected");
    auto second = context.accept(config());expect(second.accepted() && second.idempotent,"identical policy not idempotent");
    auto value = config();value["version"] = 41;
    expect(context.accept(sign(value)).error == SignedPolicyError::Rollback,"signed rollback accepted");
    value = config();value["recommended_version"] = "0.3.48";
    expect(context.accept(sign(value)).error == SignedPolicyError::VersionConflict,"same-version equivocation accepted");
    value["version"] = 43; expect(context.accept(sign(value)).accepted(),"higher publication did not advance");
    expect(context.accept(config(),true).error == SignedPolicyError::Rollback,"cache mode bypassed rollback floor");
    Context failed;failed.store.fails = true;expect(failed.accept(config()).error == SignedPolicyError::VersionStoreFailure,"store failure granted policy");
    failed.store.fails = false;failed.store.throws = true;expect(failed.accept(config()).error == SignedPolicyError::VersionStoreFailure,"store exception granted policy");
}
void safeApiOriginsAndCanonicalPins()
{
    for (const auto invalid : {"http://api.example.com","https://localhost","https://127.0.0.1","https://10.1.2.3","https://172.16.0.1","https://192.168.1.1","https://169.254.1.1","https://0.0.0.0","https://100.64.0.1","https://224.0.0.1","https://192.0.2.1","https://2130706433","https://0177.0.0.1","https://0x7f000001","https://127.0x0.0.1","https://127.1","https://api.local","https://api.internal","https://user:pass@api.example.com","https://api.example.com/v1","https://api.example.com?x=1","https://api.example.com#x","https://api.example.com:0","https://api.example.com:65536","https://api.example.com:0443","https://api.example.com\\@127.0.0.1","https://api.example.com.","https://[::1]","https://[::ffff:127.0.0.1]","https://[fd00::1]","https://[fe80::1]","https://[2001:db8::1]"}) {
        auto value=config();value["api_endpoints"][0]["url"]=invalid;reject(value,SignedPolicyError::UnsafeUrl);
    }
    auto value=config();value["api_endpoints"][0]["url"]="https://API.Example.com/";
    Context context;auto result=context.accept(sign(value));
    expect(result.accepted() && result.config->apiEndpoints[0].url=="https://api.example.com","origin normalization incorrect");
    value=config();value["api_endpoints"][0]["url"]="https://[2606:4700:4700::1111]";
    context=Context{};expect(context.accept(sign(value)).accepted(),"public global-unicast IPv6 rejected");
    value=config();value["api_endpoints"][0]["url"]="https://8.8.8.8";
    context=Context{};expect(context.accept(sign(value)).accepted(),"public IPv4 rejected");
    value=config();value["api_endpoints"][1]["url"]="https://API.example.com/";reject(value,SignedPolicyError::UnsafeUrl);
    for(const auto invalid:{"sha256/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh9=","sha256/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8","md5/AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="}) {
        value=config();value["api_endpoints"][0]["pin"]=invalid;reject(value,SignedPolicyError::InvalidPin);
    }
    value=config();value["api_endpoints"][0]["prio"]=1001;reject(value,SignedPolicyError::InvalidShape);
}
void safeSupportUrls()
{
    for(const auto invalid:{"https://evil.example/fixture_bot","https://t.me/a","https://t.me/fixture_bot/extra","https://t.me:8443/fixture_bot","https://t.me/fixture%5fbot"}) {
        auto value=config();value["support"]["tg"]=invalid;reject(value,SignedPolicyError::UnsafeUrl);
    }
    for(const auto invalid:{"javascript:alert(1)","https://support.example.com/a%0ab","https://support.example.com/a%5cb","https://user@support.example.com/help","https://127.0.0.1/help"}) {
        auto value=config();value["support"]["web"]=invalid;reject(value,SignedPolicyError::UnsafeUrl);
    }
    auto value=config();value["support"]={{"tg",nullptr},{"web",nullptr}};
    Context context;expect(context.accept(sign(value)).accepted(),"inert support defaults rejected");
}
Json update()
{
    Json claim={{"kind","devour-release-claim"},{"schema",1},{"version","0.3.48"},{"sha256",std::string(64,'a')},
        {"artifact",{{"type","msi"},{"arch","x64"},{"filename","Devour-0.3.48.msi"},{"size",4096}}}};
    claim=sign(claim,"offline-fixture",OfflineSeed);
    return {{"version","0.3.48"},{"urls",Json::array({"https://downloads.example.com/Devour-0.3.48.msi"})},
        {"sha256",std::string(64,'a')},{"release_claim",claim}};
}
Json updateFeed()
{
    return {{"url", "https://releases.example.com/latest/update-manifest.json"},
        {"page_url", "https://releases.example.com/latest"},
        {"redirect_origins", Json::array({"https://assets.example.com"})}};
}
void optionalUpdateFeedDiscoveryAuthority()
{
    Context context;
    auto result = context.accept(config());
    expect(result.accepted() && !result.config->updateFeed, "legacy policy unexpectedly enabled update discovery");
    auto value = config(); value["update_feed"] = nullptr;
    context = Context{}; result = context.accept(sign(value));
    expect(result.accepted() && !result.config->updateFeed, "null feed unexpectedly enabled update discovery");
    value["update_feed"] = updateFeed();
    context = Context{}; result = context.accept(sign(value));
    expect(result.accepted() && result.config->updateFeed && !result.config->update,
        "feed discovery required release authority or granted an update offer");
    const PolicyUpdateFeed expected{"https://releases.example.com/latest/update-manifest.json",
        "https://releases.example.com/latest", {"https://assets.example.com"}};
    expect(*result.config->updateFeed == expected, "feed projection changed signed discovery values");
    auto tampered = sign(value); tampered["update_feed"]["url"] = "https://evil.example.com/feed.json";
    context = Context{};
    expect(context.accept(tampered).error == SignedPolicyError::BadSignature && context.store.calls == 0U,
        "feed escaped operator signature verification");
    value["update_feed"]["redirect_origins"] = Json::array();
    context = Context{}; expect(context.accept(sign(value)).accepted(), "feed without cross-origin redirects rejected");
    value["update_feed"] = {{"url", "https://[2606:4700:4700::1111]/feed.json?channel=stable"},
        {"page_url", "https://8.8.8.8:8443/releases"}, {"redirect_origins", Json::array({
            "https://a.example.com", "https://b.example.com:443", "https://c.example.com:8443", "https://[2606:4700:4700::1111]"})}};
    context = Context{}; expect(context.accept(sign(value)).accepted(), "public address feed or four redirect origins rejected");
}
void updateFeedUrlsAndShapeFailClosed()
{
    for (const auto field : {"url", "page_url"}) {
        for (const auto invalid : {"http://releases.example.com/feed", "https://localhost/feed", "https://api.local/feed",
                 "https://api.internal/feed", "https://127.0.0.1/feed", "https://[::1]/feed", "https://2130706433/feed",
                 "https://127.0x0.0.1/feed", "https://user@releases.example.com/feed", "https://releases.example.com/feed#fragment",
                 "https://releases.example.com/feed%0a", "https://releases.example.com/feed%5c", "https://releases.example.com/feed%zz"}) {
            auto value = config(); value["update_feed"] = updateFeed(); value["update_feed"][field] = invalid;
            reject(value, SignedPolicyError::UnsafeUrl);
        }
        auto value = config(); value["update_feed"] = updateFeed();
        value["update_feed"][field] = "https://releases.example.com/" + std::string(2048U, 'a');
        reject(value, SignedPolicyError::UnsafeUrl);
    }
    for (const auto invalid : {"https://assets.example.com/", "https://ASSETS.example.com", "https://assets.example.com/path",
             "https://assets.example.com?query", "https://assets.example.com#", "https://192.168.1.1", "https://assets.lan"}) {
        auto value = config(); value["update_feed"] = updateFeed(); value["update_feed"]["redirect_origins"] = Json::array({invalid});
        reject(value, SignedPolicyError::UnsafeUrl);
    }
    auto value = config(); value["update_feed"] = updateFeed(); value["update_feed"]["extra"] = true;
    reject(value, SignedPolicyError::InvalidShape);
    value["update_feed"] = updateFeed(); value["update_feed"].erase("page_url"); reject(value, SignedPolicyError::InvalidShape);
    value["update_feed"] = updateFeed(); value["update_feed"]["url"] = 1; reject(value, SignedPolicyError::InvalidShape);
    value["update_feed"] = updateFeed(); value["update_feed"]["redirect_origins"] = "https://assets.example.com";
    reject(value, SignedPolicyError::InvalidShape);
    value["update_feed"]["redirect_origins"] = Json::array({"https://a.example.com", "https://b.example.com", "https://c.example.com", "https://d.example.com", "https://e.example.com"});
    reject(value, SignedPolicyError::InvalidShape);
    value["update_feed"]["redirect_origins"] = Json::array({"https://assets.example.com", "https://assets.example.com"});
    reject(value, SignedPolicyError::UnsafeUrl);
    value["update_feed"]["redirect_origins"] = Json::array({"https://assets.example.com", "https://assets.example.com:443"});
    reject(value, SignedPolicyError::UnsafeUrl);
}
void releaseAuthorityStaysIndependentAndInert()
{
    auto value=config();value["update"]=update(); Context context;
    auto result=context.accept(sign(value));
    expect(result.accepted() && result.config->update && !result.config->update->releaseVerified,"online policy acquired offline release authority");
    context=Context{};context.policy.offlineReleaseKeys={{"offline-fixture",offlinePublicKey()}};
    result=context.accept(sign(value));expect(result.accepted() && result.config->update->releaseVerified,"independent release signature not verified");
    value["update"]["release_claim"]["signature"]["value"]=std::string(86,'A')+"==";
    context=Context{};context.policy.offlineReleaseKeys={{"offline-fixture",offlinePublicKey()}};
    result=context.accept(sign(value));
    expect(result.accepted() && result.config->riskyOperationsAllowed({0,3,47},context.clock.now()) && !result.config->update->releaseVerified,"bad release claim erased safety policy or gained privilege");
    bool invalid=false;
    try { context.policy.offlineReleaseKeys={{"alias-of-online",PublicKey}};SignedPolicyTrustService trust(context.policy,context.keys,context.store,context.clock); }
    catch(const std::invalid_argument&) {invalid=true;}
    expect(invalid,"online public bytes accepted under offline alias");
    value=config();value["update"]=update();value["update"]["release_claim"]["sha256"]=std::string(64,'b');reject(value,SignedPolicyError::InvalidReleaseClaim);
    value=config();value["update"]=update();value["update"]["release_claim"]["artifact"]["filename"]="../evil.msi";reject(value,SignedPolicyError::InvalidReleaseClaim);
    value=config();value["update"]=update();value["update"]["urls"][0]="https://127.0.0.1/evil.msi";reject(value,SignedPolicyError::UnsafeUrl);
}
void reusableEnvelopeNamespacesAndExactPayloads()
{
    const auto configId=signedEnvelopeStateId("devour-client-config",1,"devour");
    const auto ruId=signedEnvelopeStateId("devour-notices",1,DeviceId,"ru");
    const auto enId=signedEnvelopeStateId("devour-notices",1,DeviceId,"en");
    expect(configId && ruId && enId && *configId!=*ruId && *ruId!=*enId,"resource/locale floor collision");
    expect(signedEnvelopeStateId("devour-notices",2,DeviceId,"ru")!=ruId,"schema floor collision");
    Context context;SignedPolicyTrustService trust(context.policy,context.keys,context.store,context.clock);
    const SignedEnvelopeContract contract{.kind="devour-notices",.schema=1,.audience=std::string(DeviceId),.locale="ru",.payloadFields={"notices"},
        .validatePayload=[](const Json& value){return value["notices"].is_array() && value["notices"].empty()?SignedPolicyError::None:SignedPolicyError::InvalidShape;}};
    Json value={{"kind","devour-notices"},{"schema",1},{"audience",DeviceId},{"locale","ru"},{"version",1},{"source_revision",0},{"source_publication_version",0},
        {"issued_at","2026-10-08T12:00:00Z"},{"expires_at","2026-10-08T12:05:00Z"},{"notices",Json::array()}};
    auto result=trust.acceptEnvelope(sign(value).dump(),contract);expect(result.accepted() && context.store.lastId==*ruId,"generic exact signed envelope rejected");
    value["locale"]="en";expect(trust.acceptEnvelope(sign(value).dump(),contract).error==SignedPolicyError::WrongLocale,"wrong locale accepted");
    value["locale"]="ru";value["version"]=2;value["new_field"]=true;
    auto extended = sign(value);
    expect(trust.acceptEnvelope(extended.dump(),contract).accepted(),"authenticated generic extension rejected");
    extended["new_field"]=false;
    expect(trust.acceptEnvelope(extended.dump(),contract).error==SignedPolicyError::BadSignature,"generic extension escaped signature verification");
    value.erase("new_field");value["notices"]=Json::array({{{"unexpected",true}}});
    expect(trust.acceptEnvelope(sign(value).dump(),contract).error==SignedPolicyError::InvalidShape && context.store.calls==2U,"payload validator was bypassed or advanced floor");
}

void fileCacheAndPersistentFloorSurviveRestart()
{
    TemporaryDirectory directory;
    Context settings;
    const auto state = *signedEnvelopeStateId("devour-client-config",1,"devour");
    const auto cacheDirectory = directory.path()/"policy-cache";
    const auto floorDirectory = directory.path()/"protected-fixture-records";
    const auto original = config().dump();
    {
        PersistentFixtureBackend backend(floorDirectory);
        ManifestVersionAtomicStore store(backend);
        SignedPolicyTrustService trust(settings.policy,settings.keys,store,settings.clock);
        FileManifestCache cache(cacheDirectory);
        expect(store.recordPresence(state)==VersionRecordPresence::Absent,"new fixture floor is not absent");
        expect(trust.acceptClientConfig(original).accepted(),"first persistent policy rejected");
        expect(cache.store(state,original)==ManifestCacheError::None,"unable to store signed policy fixture");
        expect(store.recordPresence(state)==VersionRecordPresence::Present && backend.successfulWrites==1U,"acceptance failed to persist exactly one floor");
    }
    {
        // Reconstruct every object. Neither a trust-service cache nor the old
        // backend object contributes to the restart decision.
        PersistentFixtureBackend backend(floorDirectory);
        ManifestVersionAtomicStore store(backend);
        SignedPolicyTrustService trust(settings.policy,settings.keys,store,settings.clock);
        FileManifestCache cache(cacheDirectory);
        const auto loaded = cache.load(state);
        expect(loaded.loaded() && loaded.document==original,"restart lost exact signed bytes");
        const auto restored = trust.acceptCachedClientConfig(loaded.document);
        expect(restored.accepted() && restored.idempotent && backend.successfulWrites==0U,"restart did not enforce idempotent existing floor");
        auto newer = config();newer["version"]=43;
        expect(trust.acceptClientConfig(sign(newer).dump()).accepted(),"newer signed policy failed to advance persistent floor");
        // Leave the original still-valid signed cache untouched deliberately.
    }
    {
        PersistentFixtureBackend backend(floorDirectory);
        ManifestVersionAtomicStore store(backend);
        SignedPolicyTrustService trust(settings.policy,settings.keys,store,settings.clock);
        FileManifestCache cache(cacheDirectory);
        const auto loaded = cache.load(state);
        expect(loaded.loaded(),"stale signed cache disappeared instead of being checked");
        const auto replay = trust.acceptCachedClientConfig(loaded.document);
        expect(replay.error==SignedPolicyError::Rollback && !replay.authenticated() && !replay.config,"restart accepted cached version below durable floor");
        expect(store.recordPresence(state)==VersionRecordPresence::Present && backend.successfulWrites==0U,"rejected saved replay erased or rewrote protected floor");
    }
}

void lostCacheAndUnreadableFloorNeverBecomeFreshAbsence()
{
    TemporaryDirectory directory;Context settings;
    const auto state = *signedEnvelopeStateId("devour-client-config",1,"devour");
    const auto cacheDirectory = directory.path()/"policy-cache";
    const auto floorDirectory = directory.path()/"protected-fixture-records";
    const auto original = config().dump();
    {
        PersistentFixtureBackend backend(floorDirectory);ManifestVersionAtomicStore store(backend);
        SignedPolicyTrustService trust(settings.policy,settings.keys,store,settings.clock);FileManifestCache cache(cacheDirectory);
        expect(trust.acceptClientConfig(original).accepted() && cache.store(state,original)==ManifestCacheError::None,"unable to seed cache-loss integration");
        expect(cache.remove(state)==ManifestCacheError::None,"unable to remove only test policy cache");
    }
    PersistentFixtureBackend backend(floorDirectory);ManifestVersionAtomicStore store(backend);FileManifestCache cache(cacheDirectory);
    expect(cache.load(state).error==ManifestCacheError::NotFound && store.recordPresence(state)==VersionRecordPresence::Present,
        "missing cache erased durable evidence of previously received policy");
    SignedPolicyTrustService trust(settings.policy,settings.keys,store,settings.clock);
    backend.failLoads=true;
    expect(store.recordPresence(state)==VersionRecordPresence::Failure,"unreadable floor became trusted absence");
    const auto failure=trust.acceptCachedClientConfig(original);
    expect(failure.error==SignedPolicyError::VersionStoreFailure && !failure.authenticated(),"signed cached policy bypassed unreadable floor");
    backend.failLoads=false;
    expect(store.recordPresence(state)==VersionRecordPresence::Present && backend.successfulWrites==0U,"failed protected read modified persistent record");
    const auto storageKey=storage::profileStorageKey(state);expect(storageKey.has_value(),"policy namespace is not a valid storage ID");
    constexpr std::array<std::uint8_t,3> corrupt{'{','!','}'};
    expect(storage::atomicWriteFile(backend.pathFor(*storageKey),corrupt)==storage::AtomicWriteError::None,"unable to seed corrupt synthetic floor");
    PersistentFixtureBackend corruptBackend(floorDirectory);ManifestVersionAtomicStore reopened(corruptBackend);
    SignedPolicyTrustService corruptTrust(settings.policy,settings.keys,reopened,settings.clock);
    expect(reopened.recordPresence(state)==VersionRecordPresence::Failure,"corrupt persistent floor became absence");
    const auto corruptResult=corruptTrust.acceptClientConfig(original);
    expect(corruptResult.error==SignedPolicyError::VersionStoreFailure && !corruptResult.config && corruptBackend.successfulWrites==0U,
        "corrupt floor was overwritten with fresh accepted policy");
}

void failedCacheWriteCannotEraseAdvancedFloor()
{
    TemporaryDirectory directory;Context settings;
    const auto state=*signedEnvelopeStateId("devour-client-config",1,"devour");
    const auto cacheDirectory=directory.path()/"policy-cache";
    const auto floorDirectory=directory.path()/"protected-fixture-records";
    const auto original=config().dump();
    auto newer=config();newer["version"]=43;const auto newDocument=sign(newer).dump();
    {
        PersistentFixtureBackend backend(floorDirectory);ManifestVersionAtomicStore store(backend);
        SignedPolicyTrustService trust(settings.policy,settings.keys,store,settings.clock);FileManifestCache cache(cacheDirectory);
        expect(trust.acceptClientConfig(original).accepted() && cache.store(state,original)==ManifestCacheError::None,"unable to seed failed-cache integration");
        expect(trust.acceptClientConfig(newDocument).accepted(),"new policy did not advance floor before cache write");
        const auto obstruction=directory.path()/"blocked-cache-directory";
        {std::ofstream stream(obstruction,std::ios::binary);stream<<"synthetic write obstruction";expect(stream.good(),"unable to create cache-write obstruction");}
        FileManifestCache unwritableCache(obstruction);
        expect(unwritableCache.store(state,newDocument)!=ManifestCacheError::None,"cache write through regular-file parent unexpectedly succeeded");
        expect(store.recordPresence(state)==VersionRecordPresence::Present,"cache-write failure erased floor presence");
    }
    PersistentFixtureBackend backend(floorDirectory);ManifestVersionAtomicStore store(backend);
    SignedPolicyTrustService trust(settings.policy,settings.keys,store,settings.clock);FileManifestCache cache(cacheDirectory);
    const auto loaded=cache.load(state);expect(loaded.loaded() && loaded.document==original,"failed write unexpectedly replaced old cache bytes");
    expect(trust.acceptCachedClientConfig(loaded.document).error==SignedPolicyError::Rollback,"write failure weakened floor on restart");
    const auto retried=trust.acceptClientConfig(newDocument);
    expect(retried.accepted() && retried.idempotent && backend.successfulWrites==0U,"retry after cache failure failed to use advanced floor");
    expect(cache.store(state,newDocument)==ManifestCacheError::None,"unable to recover cache with exact accepted version");
    expect(trust.acceptCachedClientConfig(cache.load(state).document).accepted(),"recovered cache did not verify");
    auto newerStill=config();newerStill["version"]=44;backend.failWrites=true;
    const auto failedAdvance=trust.acceptClientConfig(sign(newerStill).dump());
    expect(failedAdvance.error==SignedPolicyError::VersionStoreFailure && !failedAdvance.config,"protected-floor write failure acquired policy authority");
    backend.failWrites=false;
    expect(trust.acceptClientConfig(newDocument).idempotent && store.recordPresence(state)==VersionRecordPresence::Present,
        "protected write failure damaged previously accepted durable version");
}
void utcDatesDoNotOverflowTheNativeSystemClock()
{
    const auto representable = [](const int year) {
        const auto value = std::chrono::sys_seconds(std::chrono::sys_days(std::chrono::year(year) / 1 / 1)) + std::chrono::hours(12);
        const auto earliest = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::duration::min());
        const auto latest = std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::duration::max());
        return value.time_since_epoch() >= earliest &&
            (value + std::chrono::minutes(5)).time_since_epoch() <= latest;
    };
    auto value = config();
    value["issued_at"] = "0001-01-01T12:00:00Z";
    value["expires_at"] = "0001-01-01T12:05:00Z";
    reject(value, representable(1) ? SignedPolicyError::Expired : SignedPolicyError::InvalidTimestamp);
    value["issued_at"] = "9999-01-01T12:00:00Z";
    value["expires_at"] = "9999-01-01T12:05:00Z";
    reject(value, representable(9999) ? SignedPolicyError::IssuedInFuture : SignedPolicyError::InvalidTimestamp);
    // Both dates fit the common native clock ranges, while this interval
    // overflows a signed nanosecond duration. Reject before subtraction.
    value = config();
    value["issued_at"] = "1677-09-22T00:00:00Z";
    value["expires_at"] = "2262-04-11T00:00:00Z";
    reject(value, SignedPolicyError::InvalidValidityWindow);
    reject(value, SignedPolicyError::InvalidValidityWindow, false);
    Context maximumClock;
    maximumClock.clock.time = std::chrono::system_clock::time_point::max();
    expect(maximumClock.accept(config()).error == SignedPolicyError::Expired,
        "forward skew overflow revived a document at the native clock maximum");
    Context minimumClock;
    minimumClock.clock.time = std::chrono::system_clock::time_point::min();
    expect(minimumClock.accept(config()).error == SignedPolicyError::IssuedInFuture,
        "clock minimum overflow accepted a future document");
}
} // namespace

int main()
{
    const std::vector<std::pair<std::string,std::function<void()>>> tests{
        {"independent Python signed fixture compatibility",pythonGoldenCompatibility},
        {"signed locations descriptions match the bot",signedLocationsDescriptionsMatchBotCanonicalBytes},
        {"signature and key trust fail closed",signatureAndTrustFailClosed},
        {"strict envelope and nested shape",strictEnvelopeAndNestedShapes},
        {"duplicate JSON keys and parser bounds",duplicateKeysAndParserBounds},
        {"ASCII canonicalization and JSON numbers",canonicalAsciiAndJsonNumbers},
        {"strict release semver and safety restrictions",strictSemverAndVersionRestrictions},
        {"full digest rollout bucket and expiration",exactFullDigestRolloutAndExpiry},
        {"signed validity and authenticated cache",validityAndAuthenticatedCache},
        {"durable replay conflict and store failure",durableReplayConflictAndFailure},
        {"safe API origins and canonical SPKI pins",safeApiOriginsAndCanonicalPins},
        {"safe support URLs",safeSupportUrls},
        {"optional signed update feed discovery authority",optionalUpdateFeedDiscoveryAuthority},
        {"update feed URL and shape validation",updateFeedUrlsAndShapeFailClosed},
        {"independent release authority and inert update",releaseAuthorityStaysIndependentAndInert},
        {"reusable exact envelope and namespace floors",reusableEnvelopeNamespacesAndExactPayloads},
        {"file cache and persistent floor survive restart",fileCacheAndPersistentFloorSurviveRestart},
        {"lost cache and unreadable floor remain fail closed",lostCacheAndUnreadableFloorNeverBecomeFreshAbsence},
        {"failed cache write cannot erase advanced floor",failedCacheWriteCannotEraseAdvancedFloor},
        {"UTC timestamps fit the native system clock",utcDatesDoNotOverflowTheNativeSystemClock},
    };
    std::size_t passed=0;
    for(const auto& [name,test]:tests) {
        try {test();++passed;std::cout<<"[PASS] "<<name<<'\n';}
        catch(const std::exception& error) {std::cerr<<"[FAIL] "<<name<<": "<<error.what()<<'\n';}
    }
    std::cout<<passed<<'/'<<tests.size()<<" tests passed\n";return passed==tests.size()?0:1;
}
