#include "client/ClientSubscription.h"
#include "client/AccessKey.h"
#include "profile/OpenSslCrypto.h"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iostream>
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
using namespace devour::client;
using namespace devour::profile;
using namespace std::chrono_literals;
constexpr std::string_view Device = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view OtherDevice = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
constexpr std::string_view KeyId = "rfc8032-w1-c4-c5-test";
// Public RFC8032 section 7.1 TEST1 synthetic vector, not production material.
constexpr std::array<std::uint8_t, 32> Seed{
    0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,
    0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,0x70,0x3b,0xac,0x03,0x1c,0xae,0x7f,0x60};
constexpr Ed25519PublicKey PublicKey{
    0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,
    0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a};
void expect(const bool value, const std::string& message)
{ if (!value) throw std::runtime_error(message); }
std::string base64(const std::string_view bytes)
{
    std::string out(((bytes.size() + 2U) / 3U) * 4U, '\0');
    if (bytes.empty()) return out;
    const auto count = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()),
        reinterpret_cast<const unsigned char*>(bytes.data()), static_cast<int>(bytes.size()));
    expect(count >= 0 && static_cast<std::size_t>(count) == out.size(), "test encoding failed");
    return out;
}
Json sign(Json value)
{
    value.erase("signature");
    const auto payload = value.dump();
    using Key = std::unique_ptr<EVP_PKEY, decltype(&EVP_PKEY_free)>;
    using Md = std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
    Key key(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr, Seed.data(), Seed.size()), EVP_PKEY_free);
    Md context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
    expect(key && context && EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, key.get()) == 1, "test signing init failed");
    std::array<std::uint8_t, 64> signature{};
    std::size_t size = signature.size();
    expect(EVP_DigestSign(context.get(), signature.data(), &size,
        reinterpret_cast<const unsigned char*>(payload.data()), payload.size()) == 1 && size == signature.size(), "test signing failed");
    value["signature"] = {{"alg", "ed25519"}, {"canonicalization", "devour-json-v1"}, {"key_id", KeyId},
        {"value", base64(std::string_view(reinterpret_cast<const char*>(signature.data()), signature.size()))}};
    return value;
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
Json subscription() { return fixture("subscription-golden.json"); }
std::string digest(const std::string_view value)
{
    const auto bytes = sha256(value);
    expect(bytes.has_value(), "test digest failed");
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    for (const auto byte : *bytes) { out += digits[byte >> 4U]; out += digits[byte & 15U]; }
    return out;
}
std::chrono::system_clock::time_point epoch(const std::int64_t value)
{ return std::chrono::system_clock::time_point(std::chrono::duration_cast<std::chrono::system_clock::duration>(std::chrono::seconds(value))); }
bool nativeFits(const std::int64_t value)
{
    using Native = std::chrono::system_clock::duration;
    return std::chrono::seconds(value) >= std::chrono::ceil<std::chrono::seconds>(Native::min()) &&
        std::chrono::seconds(value) <= std::chrono::floor<std::chrono::seconds>(Native::max());
}
class Clock final : public IWallClock {
public:
    std::chrono::system_clock::time_point time = epoch(1791460860);
    std::chrono::system_clock::time_point now() const override { return time; }
};
struct Record { std::uint64_t version; std::array<std::uint8_t, 32> digest; };
class Store final : public IManifestVersionStore {
public:
    VersionDecision checkAndAdvance(const std::string_view id, const std::uint64_t version,
        const std::span<const std::uint8_t, 32> hash) override
    {
        ++calls;
        lastId = id;
        if (throws) throw std::runtime_error("synthetic store fault");
        if (fails) return VersionDecision::Failure;
        const auto found = records.find(lastId);
        if (found != records.end()) {
            if (version < found->second.version) return VersionDecision::Rollback;
            if (version == found->second.version)
                return std::ranges::equal(hash, found->second.digest) ? VersionDecision::Idempotent : VersionDecision::Conflict;
        }
        Record record{version, {}};
        std::ranges::copy(hash, record.digest.begin());
        records.insert_or_assign(lastId, record);
        return VersionDecision::Advanced;
    }
    std::size_t calls{0};
    bool fails{false}, throws{false};
    std::string lastId;
    std::map<std::string, Record> records;
};
struct Context {
    SignedPolicyTrustPolicy trustPolicy{.maxDocumentBytes = 768U * 1024U, .currentClientVersion = {0,3,47}, .deviceId = std::string(Device)};
    ClientSubscriptionPolicy policy{std::string(Device)};
    TrustedSigningKeys keys{{std::string(KeyId), PublicKey}};
    Store store;
    Clock clock;
    SubscriptionAcceptance raw(const std::string_view document, const bool cached = false)
    {
        SignedPolicyTrustService trust(trustPolicy, keys, store, clock);
        ClientSubscriptionTrustService service(trust, policy);
        return cached ? service.acceptCachedSubscription(document) : service.acceptSubscription(document);
    }
    SubscriptionAcceptance accept(const Json& value, const bool cached = false)
    { return raw(value.dump(), cached); }
};
void reject(Json value, const std::optional<SignedPolicyError> error = std::nullopt, const bool resign = true)
{
    Context context;
    const auto result = context.accept(resign ? sign(std::move(value)) : value);
    expect(!result.accepted() && !result.authenticated() && !result.snapshot, "invalid subscription acquired typed authority");
    if (error) expect(result.error == *error, "wrong subscription error: " + std::string(signedPolicyErrorCode(result.error)));
    expect(context.store.calls == 0U, "invalid subscription advanced floor");
}
void trialLikePlanCannotAuthorizeFriendInviteStatus()
{
    auto doc = subscription();
    doc["subscription"]["plan"]["title_b64"] = base64("Friend invitation Trial B");
    doc["subscription"]["plan"]["titles_b64"]["en"] = base64("Trial B 14 days");
    doc["subscription"]["expires_at"] = "2026-10-22T12:00:00Z";
    doc["subscription"]["grace_until"] = nullptr;
    doc["subscription"]["traffic"]["limit_bytes"] = 10ULL * 1073741824ULL;
    doc["subscription"]["device_limit"] = 1;
    doc["subscription"]["auto_renew"] = false;
    Context context;
    const auto result = context.accept(sign(doc));
    expect(result.accepted() && result.snapshot->consistency == SubscriptionConsistency::Consistent &&
        result.snapshot->traffic.limitBytes == 10ULL * 1073741824ULL &&
        result.snapshot->plan.titleUtf8 == "Friend invitation Trial B", "ordinary trial-like metadata rejected");
    const auto capabilities = currentFriendInviteClientCapabilities();
    expect(!capabilities.signedTrialStatus && !capabilities.applicationInviteRedemption,
        "plan title/quota/deadline acquired unsupported Trial B or app redemption authority");
    for (const auto field : {"trial_b", "grant_kind", "invite_id", "conversion"}) {
        auto unsupported = doc;
        unsupported["subscription"][field] = "trial_b";
        reject(std::move(unsupported));
    }
    doc["application_invite_url"] = "https://t.me/fixture_bot?start=inv_synthetic";
    reject(std::move(doc));
}

void independentPythonGoldenCompatibility()
{
    const auto doc = subscription(), meta = fixture("subscription-golden-meta.json");
    auto unsignedDoc = doc;
    unsignedDoc.erase("signature");
    expect(unsignedDoc.dump() == meta.at("canonical_unsigned_json").get<std::string>(), "Python canonical JSON diverged");
    expect(digest(unsignedDoc.dump()) == meta.at("canonical_unsigned_sha256").get<std::string>(), "Python unsigned digest diverged");
    expect(digest(doc.dump()) == meta.at("canonical_signed_sha256").get<std::string>(), "Python ETag digest diverged");
    expect(sign(doc) == doc, "C++ and Python signature diverged");
    Context context;
    const auto accepted = context.accept(doc);
    expect(accepted.accepted() && accepted.authenticated(), "Python signed subscription rejected");
    const auto& value = *accepted.snapshot;
    expect(value.version == 45U && value.audience == Device && value.issuedAt == epoch(1791460800) &&
        value.metadataExpiresAt == epoch(1791461100) && value.asOf == value.issuedAt, "outer/asOf fixture timestamps diverged");
    expect(value.paidExpiresAt == epoch(1791720000) && value.graceUntil == epoch(1791806400), "paid/grace fixture timestamps diverged");
    expect(value.plan.titleUtf8 == meta.at("expected_decoded_title").get<std::string>(), "default Unicode title diverged");
    for (const auto& [locale, title] : value.plan.titlesUtf8)
        expect(title == meta.at("expected_decoded_titles").at(locale).get<std::string>(), "localized Unicode title diverged");
    expect(value.plan.titlesUtf8.size() == 5U && value.traffic.usedBytes == 1073741824ULL &&
        value.traffic.deviceUsedBytes == 268435456ULL && value.traffic.limitBytes == 10737418240ULL &&
        value.deviceLimit == 3U && value.autoRenew, "fixture counters/nullable metadata diverged");
    expect(value.consistency == SubscriptionConsistency::Consistent && value.dataFreshAt(context.clock.now()), "consistent active fixture stale");
    expect(subscriptionActionExpiresAt(value) == value.metadataExpiresAt, "shorter metadata TTL not selected as action boundary");
    expect(context.store.lastId == *signedEnvelopeStateId("devour-subscription", 2U, Device), "subscription floor namespace diverged");
}
void exactShapesCountersAndNullability()
{
    const auto meta = fixture("subscription-golden-meta.json");
    for (const auto& vector : meta.at("shape_negative_vectors")) {
        auto doc = subscription();
        doc[Json::json_pointer(vector.at("path").get<std::string>())] = vector.at("value");
        reject(std::move(doc));
    }
    for (const auto field : {"kind", "subscription", "signature"}) {
        auto doc = subscription(); doc.erase(field); reject(std::move(doc), SignedPolicyError::InvalidShape, false);
    }
    auto doc = subscription(); doc["extra"] = 1; reject(doc, SignedPolicyError::InvalidShape);
    doc = subscription(); doc["locale"] = "ru"; reject(doc, SignedPolicyError::InvalidShape);
    for (const auto field : {"source_revision", "source_publication_version"}) {
        for (const Json invalid : std::array<Json, 4>{true, 1, -1, 0.0}) {
            doc = subscription(); doc[field] = invalid; reject(doc);
        }
    }
    for (const auto path : {"/subscription/traffic/used_bytes", "/subscription/traffic/device_used_bytes", "/subscription/traffic/limit_bytes"}) {
        for (const Json invalid : std::array<Json, 4>{true, -1, 1.5, 9007199254740992ULL}) {
            doc = subscription(); doc[Json::json_pointer(path)] = invalid; reject(doc);
        }
    }
    doc = subscription(); doc["subscription"]["traffic"]["unexpected"] = 1; reject(doc, SignedPolicyError::InvalidShape);
    doc = subscription(); doc["subscription"]["plan"]["titles_b64"]["es"] = base64("Plan"); reject(doc, SignedPolicyError::InvalidShape);
    doc = subscription(); doc["subscription"]["plan"]["titles_b64"] = Json::object(); reject(doc, SignedPolicyError::InvalidShape);
    for (const Json invalid : std::array<Json, 5>{0, 33, true, 1.0, "3"}) {
        doc = subscription(); doc["subscription"]["device_limit"] = invalid; reject(doc);
    }
    doc = subscription(); doc["subscription"]["auto_renew"] = 1; reject(doc, SignedPolicyError::InvalidShape);
    doc = subscription(); doc["subscription"]["entitlement_state"] = "unknown"; reject(doc, SignedPolicyError::InvalidShape);
    doc = subscription();
    doc["subscription"]["grace_until"] = nullptr;
    doc["subscription"]["renew_url"] = nullptr;
    doc["subscription"]["device_limit"] = nullptr;
    doc["subscription"]["traffic"] = {{"used_bytes", 9007199254740991ULL}, {"device_used_bytes", 9007199254740991ULL}, {"limit_bytes", nullptr}};
    Context context; const auto accepted = context.accept(sign(doc));
    expect(accepted.accepted() && !accepted.snapshot->graceUntil && !accepted.snapshot->renewUrl &&
        !accepted.snapshot->deviceLimit && !accepted.snapshot->traffic.limitBytes, "valid null/unlimited/max counters rejected");
    doc["subscription"]["traffic"]["limit_bytes"] = 1;
    context = Context{};
    const auto overQuota = context.accept(sign(doc));
    expect(overQuota.accepted() && overQuota.snapshot->traffic.usedBytes == 9007199254740991ULL &&
        overQuota.snapshot->traffic.limitBytes == 1U, "over-quota counters silently rejected or clamped");
}
void canonicalBase64StrictUnicodeAndPlainTitle()
{
    for (const auto invalid : {"", "Zg", "Zh==", "Zg===", "Zg==\n", "____", "AA=="}) {
        auto doc = subscription(); doc["subscription"]["plan"]["title_b64"] = invalid;
        reject(doc, SignedPolicyError::InvalidEncoding);
    }
    const std::array<std::string, 8> invalidUtf8{
        std::string("\xc0\xaf", 2), std::string("\xe0\x80\xaf", 3), std::string("\xed\xa0\x80", 3),
        std::string("\xf4\x90\x80\x80", 4), std::string("\xf5\x80\x80\x80", 4),
        std::string("\x80", 1), std::string("\xe2\x82", 2), std::string("x\x7f", 2)};
    for (const auto& invalid : invalidUtf8) {
        auto doc = subscription(); doc["subscription"]["plan"]["title_b64"] = base64(invalid);
        reject(doc, SignedPolicyError::InvalidEncoding);
    }
    for (const char control : std::array<char, 4>{'\0', '\t', '\r', '\n'}) {
        auto doc = subscription(); doc["subscription"]["plan"]["titles_b64"]["en"] = base64(std::string(1U, control));
        reject(doc, SignedPolicyError::InvalidEncoding);
    }
    const std::string emoji("\xf0\x9f\x98\x80", 4);
    std::string title;
    for (std::size_t i = 0; i < 64U; ++i) title += emoji;
    auto doc = subscription(); doc["subscription"]["plan"]["title_b64"] = base64(title);
    Context context; const auto accepted = context.accept(sign(doc));
    expect(accepted.accepted() && accepted.snapshot->plan.titleUtf8 == title && title.size() == 256U, "64 four-byte scalars rejected");
    doc["subscription"]["plan"]["title_b64"] = base64(title + emoji); reject(doc, SignedPolicyError::InvalidEncoding);
    doc = subscription(); doc["subscription"]["plan"]["title_b64"] = base64(std::string(65U, 'x')); reject(doc, SignedPolicyError::InvalidEncoding);
    const std::string plain = std::string("<b>Plan</b>") + std::string("\xc2\x85", 2);
    doc = subscription(); doc["subscription"]["plan"]["title_b64"] = base64(plain);
    context = Context{};
    const auto plainAccepted = context.accept(sign(doc));
    expect(plainAccepted.accepted() && plainAccepted.snapshot->plan.titleUtf8 == plain, "server-compatible plain title contract strengthened incorrectly");
}
void safeRenewUrlSyntaxAndCurrentAuthority()
{
    const auto longest = "https://t.me/" + std::string(32U, 'A') + "?start=topup" + std::string(59U, '-');
    expect(isSafeSubscriptionRenewUrl("https://t.me/Abcde?start=topup") && isSafeSubscriptionRenewUrl(longest), "renew URL valid boundaries rejected");
    const std::array<std::string, 27> invalid{
        "http://t.me/fixture_bot?start=topup", "HTTPS://t.me/fixture_bot?start=topup", "https://T.ME/fixture_bot?start=topup",
        "https://t.me:443/fixture_bot?start=topup", "https://user@t.me/fixture_bot?start=topup", "https://t.me.evil.test/fixture_bot?start=topup",
        "https://t.me/abcd?start=topup", "https://t.me/1abcd?start=topup", "https://t.me/_abcd?start=topup",
        "https://t.me/fixture-bot?start=topup", "https://t.me/fixture_bot/?start=topup", "https://t.me//fixture_bot?start=topup",
        "https://t.me/fixture_bot?start=other", "https://t.me/fixture_bot?start=topup&x=1", "https://t.me/fixture_bot?x=1&start=topup",
        "https://t.me/fixture_bot?start=topup#fragment", "https://t.me/fixture_bot?start=topup%5ffoo", "https://t.me/fixture_bot?start=topup foo",
        "https://t.me/fixture_bot?start=topup\\foo", "https://t.me/fixture_bot?start=topup\n", "https://t.me/fixture_bot?start=topup?",
        "https://t.me/fixture_bot", "tg://resolve?domain=fixture_bot&start=topup", "https://t.me/fixture_bot?START=topup",
        "https://t.me/" + std::string(33U, 'a') + "?start=topup", "https://t.me/fixture_bot?start=topup" + std::string(60U, 'a'),
        "https://t.me/fixture_bot?start=topup" + std::string("\xc3\xa9", 2)};
    for (const auto& url : invalid) {
        expect(!isSafeSubscriptionRenewUrl(url), "unsafe URL predicate admitted: " + url);
        auto doc = subscription(); doc["subscription"]["renew_url"] = url;
        reject(doc); // Unicode is rejected by outer ASCII canonicalization.
    }
    Context context; const auto value = *context.accept(subscription()).snapshot;
    expect(subscriptionRenewAllowed(value, Device, context.clock.now(), true), "fresh scoped renewal denied");
    expect(!subscriptionRenewAllowed(value, Device, context.clock.now(), false) &&
        !subscriptionRenewAllowed(value, OtherDevice, context.clock.now(), true) &&
        !subscriptionRenewAllowed(value, Device, value.metadataExpiresAt, true), "stale/unscoped renewal allowed");
    auto mutated = value; mutated.renewUrl = "https://example.com/";
    expect(!subscriptionRenewAllowed(mutated, Device, context.clock.now(), true), "click failed to revalidate retained URL");
    mutated = value; mutated.renewUrl.reset();
    expect(!subscriptionRenewAllowed(mutated, Device, context.clock.now(), true), "null renewal actionable");
}
void outerValidityAuthenticatedCacheAndSoftAsOf()
{
    auto doc = subscription(); doc["expires_at"] = "2026-10-08T12:00:00Z"; reject(doc, SignedPolicyError::InvalidValidityWindow);
    doc = subscription(); doc["expires_at"] = "2026-10-09T12:00:01Z"; reject(doc, SignedPolicyError::InvalidValidityWindow);
    doc = subscription(); doc["issued_at"] = "2026-02-30T12:00:00Z"; reject(doc, SignedPolicyError::InvalidTimestamp);
    doc = subscription(); doc["issued_at"] = "2026-10-08T12:06:01Z"; doc["expires_at"] = "2026-10-08T12:10:00Z";
    reject(doc, SignedPolicyError::IssuedInFuture);
    Context context; context.clock.time = epoch(1791460800);
    doc = subscription(); doc["expires_at"] = "2026-10-08T12:00:01Z";
    expect(context.accept(sign(doc)).accepted(), "one-second outer TTL rejected");
    context = Context{}; context.clock.time = epoch(1791461100);
    expect(context.accept(subscription()).error == SignedPolicyError::Expired && context.store.calls == 0U, "fresh-only admitted expired cache");
    const auto cached = context.accept(subscription(), true);
    expect(cached.authenticated() && !cached.accepted() && cached.error == SignedPolicyError::Expired &&
        !cached.snapshot->metadataFreshAt(context.clock.now()) && !cached.snapshot->dataFreshAt(context.clock.now()), "expired cache acquired action authority");
    auto forged = subscription(); forged["subscription"]["auto_renew"] = false;
    expect(!context.accept(forged, true).authenticated(), "forged expired cache authenticated");
    for (const auto& [asOf, expected] : std::array<std::pair<std::string, SubscriptionConsistency>, 2>{
        std::pair{std::string("2026-10-08T12:00:01Z"), SubscriptionConsistency::AsOfAfterIssued},
        std::pair{std::string("2026-10-08T11:59:59Z"), SubscriptionConsistency::AsOfBeforeIssued}}) {
        context = Context{}; doc = subscription(); doc["subscription"]["as_of"] = asOf;
        const auto accepted = context.accept(sign(doc));
        expect(accepted.accepted() && accepted.snapshot->consistency == expected && context.store.calls == 1U &&
            !accepted.snapshot->dataFreshAt(context.clock.now()) && !subscriptionActionExpiresAt(*accepted.snapshot), "soft asOf anomaly acquired authority or erased floor");
    }
}
void entitlementConsistencyAndActionBoundaries()
{
    auto doc = subscription(); doc["expires_at"] = "2026-10-08T13:00:00Z";
    doc["subscription"]["expires_at"] = "2026-10-08T12:02:00Z";
    doc["subscription"]["grace_until"] = "2026-10-08T12:03:00Z";
    Context context; const auto active = context.accept(sign(doc));
    expect(active.accepted() && active.snapshot->metadataFreshAt(epoch(1791460920)) &&
        !active.snapshot->dataFreshAt(epoch(1791460920)) && subscriptionActionExpiresAt(*active.snapshot) == epoch(1791460920), "long outer TTL revived expired active phase");
    auto graceDoc = doc; graceDoc["subscription"]["entitlement_state"] = "grace";
    graceDoc["subscription"]["expires_at"] = "2026-10-08T11:59:00Z";
    context = Context{}; const auto grace = context.accept(sign(graceDoc));
    expect(grace.accepted() && grace.snapshot->dataFreshAt(context.clock.now()) &&
        subscriptionActionExpiresAt(*grace.snapshot) == epoch(1791460980) &&
        !grace.snapshot->dataFreshAt(epoch(1791460980)), "long outer TTL revived expired grace phase");
    auto suspendedDoc = doc; suspendedDoc["subscription"]["entitlement_state"] = "suspended";
    context = Context{}; const auto suspended = context.accept(sign(suspendedDoc));
    expect(suspended.accepted() && suspended.snapshot->dataFreshAt(context.clock.now()) &&
        subscriptionActionExpiresAt(*suspended.snapshot) == suspended.snapshot->metadataExpiresAt, "signed early suspension incorrectly inferred active");
    expect(subscriptionEntitlementStateCode(suspended.snapshot->entitlementState) == "suspended", "entitlement state code diverged");
    const std::array<std::pair<std::string, Json>, 4> anomalous{
        std::pair{std::string("/subscription/grace_until"), Json("2026-10-08T12:01:00Z")},
        std::pair{std::string("/subscription/expires_at"), Json("2026-10-08T12:00:00Z")},
        std::pair{std::string("/subscription/entitlement_state"), Json("grace")},
        std::pair{std::string("/subscription/as_of"), Json("2026-10-08T11:00:00Z")}};
    for (const auto& [path, replacement] : anomalous) {
        auto invalid = doc; invalid[Json::json_pointer(path)] = replacement;
        context = Context{}; const auto accepted = context.accept(sign(invalid));
        expect(accepted.accepted() && accepted.authenticated() && context.store.calls == 1U &&
            accepted.snapshot->consistency != SubscriptionConsistency::Consistent &&
            !subscriptionActionExpiresAt(*accepted.snapshot) && !subscriptionRenewAllowed(*accepted.snapshot, Device, context.clock.now(), true),
            "inconsistent authenticated metadata acquired actions");
    }
    auto manual = *grace.snapshot; manual.graceUntil.reset();
    expect(!subscriptionActionExpiresAt(manual) && !manual.dataFreshAt(context.clock.now()), "missing grace boundary dangling actionable");
    manual = *active.snapshot; manual.version = 0U;
    expect(!subscriptionActionExpiresAt(manual), "empty snapshot has action boundary");
}
void exactFarCalendarAndNativeRange()
{
    // Independent epoch constants avoid reproducing the parser's calendar bug.
    constexpr std::int64_t FarMidnight = 253370764800LL, FarNoon = 253370808000LL;
    constexpr std::int64_t LastSecond = 253402300799LL, FirstSecond = -62135596800LL;
    auto doc = subscription(); doc["subscription"]["expires_at"] = "9999-01-01T12:00:00Z";
    doc["subscription"]["grace_until"] = "9999-12-31T23:59:59Z";
    Context context; const auto far = context.accept(sign(doc));
    if (nativeFits(FarNoon) && nativeFits(LastSecond)) {
        expect(far.accepted() && far.snapshot->paidExpiresAt == epoch(FarNoon) && far.snapshot->graceUntil == epoch(LastSecond), "far paid/grace dates wrapped before native conversion");
        const auto exactDay = std::chrono::sys_seconds(std::chrono::sys_days(std::chrono::year{9999}/1/1));
        expect(exactDay.time_since_epoch().count() == FarMidnight, "independent far date epoch diverged");
        expect(far.snapshot->dataFreshAt(context.clock.now()), "far active paid expiry incorrectly elapsed");
    } else expect(far.error == SignedPolicyError::InvalidTimestamp && !far.snapshot && context.store.calls == 0U, "native unrepresentable far dates advanced floor");
    doc = subscription(); doc["subscription"]["as_of"] = "9999-01-01T12:00:00Z";
    context = Context{}; const auto asOf = context.accept(sign(doc));
    if (nativeFits(FarNoon)) expect(asOf.accepted() && asOf.snapshot->asOf == epoch(FarNoon) &&
        asOf.snapshot->consistency == SubscriptionConsistency::AsOfAfterIssued && !subscriptionActionExpiresAt(*asOf.snapshot), "far asOf wrapped or gained action authority");
    else expect(asOf.error == SignedPolicyError::InvalidTimestamp && context.store.calls == 0U, "unrepresentable asOf advanced floor");
    doc = subscription(); doc["subscription"]["expires_at"] = "0001-01-01T00:00:00Z";
    doc["subscription"]["grace_until"] = nullptr; doc["subscription"]["entitlement_state"] = "suspended";
    context = Context{}; const auto ancient = context.accept(sign(doc));
    if (nativeFits(FirstSecond)) expect(ancient.accepted() && ancient.snapshot->paidExpiresAt == epoch(FirstSecond), "ancient paid date epoch wrapped");
    else expect(ancient.error == SignedPolicyError::InvalidTimestamp && context.store.calls == 0U, "unrepresentable ancient date advanced floor");
    for (const auto invalid : {"0000-01-01T00:00:00Z", "2026-02-29T12:00:00Z", "2026-10-08T24:00:00Z", "2026-10-08T12:00:60Z", "2026-10-08T12:00:00+00:00"}) {
        doc = subscription(); doc["subscription"]["expires_at"] = invalid; reject(doc, SignedPolicyError::InvalidTimestamp);
    }
}
void signaturesReplayStoreFaultsAndNamespaceIsolation()
{
    auto doc = subscription(); doc["subscription"]["auto_renew"] = false; reject(doc, SignedPolicyError::BadSignature, false);
    doc = subscription(); doc["signature"]["key_id"] = "missing-key"; reject(doc, SignedPolicyError::UnknownSigningKey, false);
    doc = subscription(); doc["signature"]["alg"] = "rsa"; reject(doc, SignedPolicyError::UnsupportedSignature, false);
    doc = subscription(); doc["kind"] = "devour-notices"; reject(doc, SignedPolicyError::WrongKind);
    doc = subscription(); doc["schema"] = 1; reject(doc, SignedPolicyError::UnsupportedSchema);
    doc = subscription(); doc["audience"] = OtherDevice; reject(doc, SignedPolicyError::WrongAudience);
    Context context; expect(context.accept(subscription()).accepted(), "first subscription rejected");
    expect(context.accept(subscription()).idempotent, "identical subscription not idempotent");
    doc = subscription(); doc["version"] = 44; expect(context.accept(sign(doc)).error == SignedPolicyError::Rollback, "subscription replay accepted");
    doc = subscription(); doc["subscription"]["auto_renew"] = false;
    expect(context.accept(sign(doc)).error == SignedPolicyError::VersionConflict, "same-version conflict accepted");
    doc["version"] = 46; expect(context.accept(sign(doc)).accepted(), "higher subscription did not advance");
    expect(context.accept(subscription(), true).error == SignedPolicyError::Rollback, "cached mode bypassed floor");
    Context failed; failed.store.fails = true;
    expect(failed.accept(subscription()).error == SignedPolicyError::VersionStoreFailure, "floor failure granted subscription");
    failed.store.fails = false; failed.store.throws = true;
    expect(failed.accept(subscription()).error == SignedPolicyError::VersionStoreFailure, "floor exception granted subscription");
    const auto id = signedEnvelopeStateId("devour-subscription", 2U, Device);
    expect(id && id != signedEnvelopeStateId("devour-subscription", 1U, Device) &&
        id != signedEnvelopeStateId("devour-subscription", 2U, OtherDevice) &&
        id != signedEnvelopeStateId("devour-status", 1U, "devour"), "schema/device/resource floors alias");
}
void duplicateKeysResourceBoundsAndAudienceConfiguration()
{
    Context context;
    auto duplicate = subscription().dump(); duplicate.insert(1U, "\"version\":45,");
    expect(context.raw(duplicate).error == SignedPolicyError::DuplicateKey && context.store.calls == 0U, "duplicate envelope key advanced floor");
    auto inner = subscription().dump(); const auto position = inner.find("\"used_bytes\":");
    inner.insert(position, "\"used_bytes\":1,");
    expect(context.raw(inner).error == SignedPolicyError::DuplicateKey && context.store.calls == 0U, "duplicate nested counter advanced floor");
    const auto padded = subscription().dump() + std::string(64U * 1024U, ' ');
    expect(context.raw(padded).error == SignedPolicyError::DocumentTooLarge && context.store.calls == 0U, "subscription borrowed notices 768KiB bound");
    expect(context.raw(subscription().dump(4)).accepted(), "whitespace changed signed canonical meaning");
    for (const std::string invalid : std::array<std::string, 3>{"", "bad-device", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"}) {
        SignedPolicyTrustService trust(context.trustPolicy, context.keys, context.store, context.clock);
        bool threw = false;
        try { ClientSubscriptionTrustService service(trust, {invalid}); }
        catch (const std::invalid_argument&) { threw = true; }
        expect(threw, "noncanonical configured audience accepted");
    }
}
} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"independent Python subscription golden", independentPythonGoldenCompatibility},
        {"trial-like metadata has no friend-invite authority", trialLikePlanCannotAuthorizeFriendInviteStatus},
        {"exact shapes counters nullability", exactShapesCountersAndNullability},
        {"canonical base64 Unicode plain title", canonicalBase64StrictUnicodeAndPlainTitle},
        {"safe renewal current authority", safeRenewUrlSyntaxAndCurrentAuthority},
        {"outer validity cache soft asOf", outerValidityAuthenticatedCacheAndSoftAsOf},
        {"entitlement consistency action boundaries", entitlementConsistencyAndActionBoundaries},
        {"exact far calendar native range", exactFarCalendarAndNativeRange},
        {"signature replay store namespace", signaturesReplayStoreFaultsAndNamespaceIsolation},
        {"duplicates bounds audience configuration", duplicateKeysResourceBoundsAndAudienceConfiguration},
    };
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
