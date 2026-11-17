#include "client/DiagnosticsContract.h"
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
constexpr std::string_view KeyId = "rfc8032-w1-c4-c5-test";
// Public RFC8032 section 7.1 TEST1 synthetic vector; not production material.
constexpr std::array<std::uint8_t, 32> Seed{
    0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,
    0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,0x70,0x3b,0xac,0x03,0x1c,0xae,0x7f,0x60};
constexpr Ed25519PublicKey PublicKey{
    0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,
    0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a};
void expect(const bool value, const std::string& message)
{ if (!value) throw std::runtime_error(message); }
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
Json metadata() { return fixture("diagnostics-ticket-golden-meta.json"); }
Json ticket() { return fixture("diagnostics-ticket-golden.json"); }
Json packageDocument() { return metadata()["diagnostics_request"]; }
DiagnosticsPackage package()
{
    const auto parsed = parseDiagnosticsPackage(packageDocument().dump());
    expect(parsed.accepted(), "public request fixture rejected");
    return *parsed.package;
}
PreparedDiagnosticsRequest prepared()
{
    const auto key = DiagnosticsIdempotencyKey::parse(metadata()["idempotency_key"].get<std::string>());
    expect(key.has_value(), "public fixture key invalid");
    auto result = prepareDiagnosticsRequest(package(), *key);
    expect(result.accepted(), "public fixture preparation failed");
    return std::move(*result.request);
}
std::string base64(const std::string_view bytes)
{
    std::string out(((bytes.size() + 2U) / 3U) * 4U, '\0');
    const auto count = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()),
        reinterpret_cast<const unsigned char*>(bytes.data()), static_cast<int>(bytes.size()));
    expect(count >= 0 && static_cast<std::size_t>(count) == out.size(), "synthetic encoding failed");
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
    expect(key && context && EVP_DigestSignInit(context.get(), nullptr, nullptr, nullptr, key.get()) == 1, "synthetic signing init failed");
    std::array<std::uint8_t, 64> signature{};
    std::size_t size = signature.size();
    expect(EVP_DigestSign(context.get(), signature.data(), &size,
        reinterpret_cast<const unsigned char*>(payload.data()), payload.size()) == 1 && size == signature.size(), "synthetic signing failed");
    value["signature"] = {{"alg", "ed25519"}, {"canonicalization", "devour-json-v1"}, {"key_id", KeyId},
        {"value", base64(std::string_view(reinterpret_cast<const char*>(signature.data()), signature.size()))}};
    return value;
}
std::string digest(const std::string_view value)
{
    const auto bytes = sha256(value);
    expect(bytes.has_value(), "test digest failed");
    constexpr std::string_view digits = "0123456789abcdef";
    std::string result;
    for (const auto byte : *bytes) { result += digits[byte >> 4U]; result += digits[byte & 15U]; }
    return result;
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
    std::chrono::system_clock::time_point value = epoch(1791460860);
    std::chrono::system_clock::time_point now() const override { return value; }
};
struct Record { std::uint64_t version; DiagnosticsRequestDigest digest; };
class Store final : public IManifestVersionStore {
public:
    VersionDecision checkAndAdvance(const std::string_view id, const std::uint64_t version,
        const std::span<const std::uint8_t, 32> hash) override
    {
        ++calls; lastId = id;
        if (throws) throw std::runtime_error("synthetic protected-store fault");
        if (fails) return VersionDecision::Failure;
        const auto found = records.find(lastId);
        if (found != records.end()) {
            if (version < found->second.version) return VersionDecision::Rollback;
            if (version == found->second.version)
                return std::ranges::equal(hash, found->second.digest) ? VersionDecision::Idempotent : VersionDecision::Conflict;
        }
        Record record{version, {}};
        std::ranges::copy(hash, record.digest.begin()); records.insert_or_assign(lastId, record);
        return VersionDecision::Advanced;
    }
    std::size_t calls{0};
    std::string lastId;
    bool fails{false}, throws{false};
    std::map<std::string, Record> records;
};
struct Context {
    SignedPolicyTrustPolicy policy{.maxDocumentBytes = 768U * 1024U,
        .currentClientVersion = {0,3,47}, .deviceId = std::string(Device)};
    TrustedSigningKeys keys{{std::string(KeyId), PublicKey}};
    Clock clock;
    Store store;
    DiagnosticsReceiptAcceptance raw(const std::string_view document, const PreparedDiagnosticsRequest& request,
        const std::uint16_t status = 201U)
    {
        SignedPolicyTrustService trust(policy, keys, store, clock);
        ClientDiagnosticsReceiptTrustService service(trust, {std::string(Device)});
        return service.acceptCreatedReceipt(status, document, request);
    }
    DiagnosticsReceiptAcceptance accept(const Json& document, const PreparedDiagnosticsRequest& request)
    { return raw(document.dump(), request); }
};
void independentPythonCanonicalPackageAndReceipt()
{
    const auto meta = metadata();
    const auto request = prepared();
    expect(request.canonicalBody() == meta["canonical_request_json"].get<std::string>(), "Python package canonical bytes differ");
    expect(request.requestDigestHex() == meta["expected_request_sha256"].get<std::string>(), "Python binding hash differs");
    expect(digest(meta["canonical_request_binding_json"].get<std::string>()) == request.requestDigestHex(), "independent binding preimage differs");
    auto unsignedTicket = ticket(); unsignedTicket.erase("signature");
    expect(unsignedTicket.dump() == meta["canonical_unsigned_json"].get<std::string>(), "Python signed canonical bytes differ");
    Context context;
    const auto accepted = context.accept(ticket(), request);
    expect(accepted.accepted() && accepted.ticket->ticket == meta["expected_ticket"].get<std::string>() &&
        accepted.ticket->requestDigest == request.requestDigest() && accepted.ticket->version == 46U, "Python receipt incompatible");
    expect(accepted.ticket->retentionExpiresAt == epoch(1792065600) && accepted.ticket->metadataFreshAt(context.clock.now()), "receipt retention/freshness incorrect");
    expect(context.raw(ticket().dump(4), request).idempotent, "whitespace altered canonical trust");
    expect(context.store.lastId == *signedEnvelopeStateId("devour-diagnostics-ticket", 1U, Device), "wrong independent receipt floor");
}
void callerKeyAndExactPackageBind()
{
    const auto request = prepared();
    const auto otherKey = DiagnosticsIdempotencyKey::parse("diagnostic-fixture-c5-0002");
    expect(otherKey.has_value(), "test key failed");
    const auto changedKey = prepareDiagnosticsRequest(package(), *otherKey);
    expect(changedKey.accepted() && changedKey.request->canonicalBody() == request.canonicalBody() &&
        changedKey.request->requestDigest() != request.requestDigest(), "caller key was not bound");
    auto changed = package(); changed.checks.front().durationMs += 1U;
    const auto changedBody = prepareDiagnosticsRequest(changed, request.idempotencyKey());
    expect(changedBody.accepted() && changedBody.request->requestDigest() != request.requestDigest(), "exact measured body was not bound");
    changed = package(); changed.counters.reset();
    const auto absent = prepareDiagnosticsRequest(changed, request.idempotencyKey());
    changed.counters = DiagnosticCounters{};
    const auto empty = prepareDiagnosticsRequest(changed, request.idempotencyKey());
    expect(absent.accepted() && empty.accepted() && absent.request->requestDigest() != empty.request->requestDigest(), "omitted and empty counters collapsed");
    // Independent known vector in the server contract tests, distinct from
    // the multi-stage signed public fixture used above.
    auto known = package(); known.appVersion = {0,3,46}; known.checks.resize(1U);
    const auto knownKey = DiagnosticsIdempotencyKey::parse("diagnostic-fixture-0001");
    const auto knownRequest = prepareDiagnosticsRequest(known, *knownKey);
    expect(knownRequest.accepted() && knownRequest.request->requestDigestHex() ==
        "050df51ba37dd74b6949c02cae7b1514654e68a74a7c6cd47ba9b9ff38f7a089", "second independent server binding vector differs");
    auto owner = prepared(); auto moved = std::move(owner);
    expect(moved.requestDigest() == request.requestDigest(), "owned request changed on move");
    // A moved-from standard string may legally retain its value. If ownership
    // transfer invalidates any immutable binding, it must fail before trust.
    if (owner.canonicalBody() != request.canonicalBody() || owner.idempotencyKey().value() != request.idempotencyKey().value()) {
        Context context;
        expect(context.accept(ticket(), owner).error == DiagnosticsReceiptError::InvalidRequestBinding && context.store.calls == 0U, "invalid moved-from request authorized receipt");
    }
}
void exactServerNegativeVectorsAndPrivacy()
{
    const auto meta = metadata();
    for (const auto& vector : meta["request_shape_negative_vectors"]) {
        const auto mutated = packageDocument().patch(Json::array({vector}));
        expect(!parseDiagnosticsPackage(mutated.dump()).accepted(), "server request negative accepted: " + vector["name"].get<std::string>());
    }
    for (const std::string field : std::array<std::string, 7>{"user_ip", "endpoint", "logs", "device_id", "account", "key", "hostname"}) {
        auto changed = packageDocument(); changed[field] = "PUBLIC-SYNTHETIC-PRIVACY-SENTINEL";
        expect(!parseDiagnosticsPackage(changed.dump()).accepted(), "free-form privacy field admitted: " + field);
    }
    auto changed = packageDocument(); changed["checks"][0]["message"] = "fixture";
    expect(parseDiagnosticsPackage(changed.dump()).error == DiagnosticsPackageError::InvalidShape, "free-form check text admitted");
    const auto request = prepared();
    const auto body = request.canonicalBody();
    expect(body.find("request_sha256") == std::string_view::npos && body.find("idempotency_key") == std::string_view::npos &&
        body.find(Device) == std::string_view::npos, "preview leaked internal submission bindings");
}
void literalTypesClosedEnumsAndLocalConsistency()
{
    for (const std::string pointer : std::array<std::string, 4>{"/schema", "/checks/0/duration_ms", "/counters/tx_bytes", "/counters/switches"}) {
        auto changed = packageDocument(); changed[Json::json_pointer(pointer)] = true;
        expect(!parseDiagnosticsPackage(changed.dump()).accepted(), "boolean accepted as integer");
        changed[Json::json_pointer(pointer)] = 1.0;
        expect(!parseDiagnosticsPackage(changed.dump()).accepted(), "float accepted as integer");
    }
    auto changed = packageDocument(); changed["checks"][0]["error"] = "dns_failed";
    const auto parsed = parseDiagnosticsPackage(changed.dump());
    expect(parsed.accepted(), "client parser changed documented server-shape semantics");
    expect(serializeDiagnosticsPackage(*parsed.package).error == DiagnosticsPackageError::InvalidCheckSemantics, "contradictory positive report emitted");
    for (const auto invalid : std::array<DiagnosticUploadProtocol, 2>{static_cast<DiagnosticUploadProtocol>(3), static_cast<DiagnosticUploadProtocol>(-1)}) {
        auto value = package(); value.protocol = invalid;
        expect(serializeDiagnosticsPackage(value).error == DiagnosticsPackageError::InvalidEnum, "unknown typed protocol emitted");
    }
    for (const std::string version : std::array<std::string, 4>{"0.3", "0.3.47-rc1", "1000000.3.47", "v0.3.47"}) {
        changed = packageDocument(); changed["app_version"] = version;
        expect(!parseDiagnosticsPackage(changed.dump()).accepted(), "noncontract version accepted");
    }
}
void boundsDuplicatesAndMalformedUnicode()
{
    const auto source = packageDocument().dump();
    expect(parseDiagnosticsPackage(source + std::string(32768U - source.size(), ' ')).accepted(), "exact 32KiB document rejected");
    expect(parseDiagnosticsPackage(source + std::string(32769U - source.size(), ' ')).error == DiagnosticsPackageError::TooLarge, "32KiB limit bypassed");
    auto duplicate = source; duplicate.insert(1U, "\"schema\":1,");
    expect(parseDiagnosticsPackage(duplicate).error == DiagnosticsPackageError::DuplicateKey, "duplicate root key admitted");
    duplicate = source; duplicate.insert(duplicate.find("\"duration_ms\":"), "\"duration_ms\":1,");
    expect(parseDiagnosticsPackage(duplicate).error == DiagnosticsPackageError::DuplicateKey, "duplicate check key admitted");
    expect(parseDiagnosticsPackage("{\"checks\":[[[[[[0]]]]]]}").error == DiagnosticsPackageError::TooDeep, "deep JSON accepted");
    Json broad = Json::array(); for (unsigned i = 0; i < 300U; ++i) broad.push_back(0U);
    expect(parseDiagnosticsPackage(broad.dump()).error == DiagnosticsPackageError::TooManyNodes, "node budget bypassed");
    auto badUnicode = source; const auto position = badUnicode.find("windows"); badUnicode.replace(position, 7U, std::string("\xc0\xaf", 2U));
    expect(parseDiagnosticsPackage(badUnicode).error == DiagnosticsPackageError::InvalidJson, "malformed UTF8 accepted");
    auto changed = packageDocument(); changed["checks"] = Json::array();
    for (unsigned i = 0; i < 13U; ++i) changed["checks"].push_back(packageDocument()["checks"][0]);
    expect(!parseDiagnosticsPackage(changed.dump()).accepted(), "check array budget bypassed");
}
void numericBoundsAndCallerKeyGrammar()
{
    auto value = package(); value.counters = DiagnosticCounters{9007199254740991ULL, 0U, 1000000U};
    expect(serializeDiagnosticsPackage(value).accepted(), "maximum supported counters rejected");
    value.counters->txBytes = 9007199254740992ULL;
    expect(serializeDiagnosticsPackage(value).error == DiagnosticsPackageError::InvalidCounter, "imprecise counter admitted");
    value = package(); value.checks.front().durationMs = 300000U;
    expect(serializeDiagnosticsPackage(value).accepted(), "maximum duration rejected");
    value.checks.front().durationMs = 300001U;
    expect(serializeDiagnosticsPackage(value).error == DiagnosticsPackageError::InvalidDuration, "duration clipped instead of rejected");
    expect(DiagnosticsIdempotencyKey::parse(std::string(16U, 'a')).has_value() &&
        DiagnosticsIdempotencyKey::parse(std::string(128U, 'a')).has_value(), "valid key length boundary rejected");
    for (const std::string invalid : std::array<std::string, 7>{"short", std::string(129U, 'a'), "diagnostic key invalid", "diagnostic/key/0001", "diagnostic?key0001", "diagnostic\r\n0001", "диагностика-0001"})
        expect(!DiagnosticsIdempotencyKey::parse(invalid), "unsafe caller key accepted");
}
void bindingBeforeProtectedFloor()
{
    const auto request = prepared();
    auto wrong = ticket(); wrong["version"] = 999U; wrong["diagnostics"]["request_sha256"] = std::string(64U, '0'); wrong = sign(wrong);
    Context context;
    expect(context.accept(wrong, request).error == DiagnosticsReceiptError::BindingMismatch && context.store.calls == 0U, "wrong binding poisoned protected floor");
    expect(context.accept(ticket(), request).accepted(), "wrong binding prevented later genuine receipt");
    auto changed = package(); changed.counters.reset();
    const auto other = prepareDiagnosticsRequest(changed, request.idempotencyKey());
    Context fresh;
    expect(fresh.accept(ticket(), *other.request).error == DiagnosticsReceiptError::BindingMismatch && fresh.store.calls == 0U, "server receipt authorized another selected body");
}
void signedExactReceiptShapesAndValidity()
{
    const auto request = prepared();
    const auto meta = metadata();
    for (const auto& vector : meta["shape_negative_vectors"]) {
        Context context;
        const auto mutated = sign(ticket().patch(Json::array({vector})));
        expect(!context.accept(mutated, request).accepted() && context.store.calls == 0U,
            "signed server receipt negative advanced floor: " + vector["name"].get<std::string>());
    }
    const std::vector<std::pair<std::string, Json>> invalid{
        {"/diagnostics/as_of", "2026-10-08T12:01:00Z"}, {"/diagnostics/expires_at", "2026-10-08T12:00:00Z"},
        {"/diagnostics/expires_at", "2026-10-08T12:04:00Z"}, {"/diagnostics/as_of", "2026-02-30T12:00:00Z"},
        {"/diagnostics/as_of", "2026-10-08T12:00:60Z"}, {"/source_publication_version", 1U},
        {"/diagnostics/ticket", "RB-AAAAAAAAAAA"}, {"/diagnostics/ticket", "RB-AAAAAAAAAAAA/"},
        {"/diagnostics/request_sha256", std::string(64U, 'A')}, {"/audience", "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb"},
    };
    for (const auto& [path, replacement] : invalid) {
        auto changed = ticket(); changed[Json::json_pointer(path)] = replacement; Context context;
        expect(!context.accept(sign(changed), request).accepted() && context.store.calls == 0U, "invalid receipt semantic advanced floor: " + path);
    }
    auto changed = ticket(); changed["diagnostics"]["ticket"] = "RB-AAAAAAAAAAAA";
    Context boundary;
    expect(boundary.accept(sign(changed), request).accepted(), "minimum valid ticket length rejected");
}
void transport201NoEtagAndResourceCap()
{
    const auto request = prepared();
    for (const auto status : std::array<std::uint16_t, 5>{200U, 202U, 204U, 409U, 500U}) {
        Context context;
        expect(context.raw(ticket().dump(), request, status).error == DiagnosticsReceiptError::InvalidTransportStatus && context.store.calls == 0U, "non201 authorized a receipt");
    }
    Context context;
    expect(context.accept(ticket(), request).accepted(), "receipt required nonexistent ETag header");
    Context large;
    expect(large.raw(ticket().dump() + std::string(32768U, ' '), request).trustError == SignedPolicyError::DocumentTooLarge && large.store.calls == 0U,
        "receipt borrowed broader notices bound");
    auto duplicate = ticket().dump(); duplicate.insert(1U, "\"version\":1000,");
    Context repeated;
    expect(repeated.raw(duplicate, request).trustError == SignedPolicyError::DuplicateKey && repeated.store.calls == 0U, "duplicate receipt advanced floor");
}
void sixtySecondLostResponseExpiredRetryUnconfirmed()
{
    const auto request = prepared();
    auto production = ticket(); production["expires_at"] = "2026-10-08T12:01:00Z"; production = sign(production);
    Context firstSeen;
    firstSeen.clock.value = epoch(1791460861);
    const auto late = firstSeen.accept(production, request);
    expect(late.error == DiagnosticsReceiptError::ReceiptExpired && !late.ticket && firstSeen.store.calls == 0U, "expired first-seen receipt authorized a ticket");
    expect(request.requestDigestHex() == metadata()["expected_request_sha256"].get<std::string>() &&
        request.idempotencyKey().value() == metadata()["idempotency_key"].get<std::string>(), "late replay changed original pending identity");
    Context acceptedEarlier; acceptedEarlier.clock.value = epoch(1791460859);
    expect(acceptedEarlier.accept(production, request).accepted(), "fresh TTL60 receipt rejected");
    const auto calls = acceptedEarlier.store.calls; acceptedEarlier.clock.value = epoch(1791460860);
    const auto replay = acceptedEarlier.accept(production, request);
    expect(replay.error == DiagnosticsReceiptError::ReceiptExpired && !replay.ticket && acceptedEarlier.store.calls == calls, "receipt API silently used expired authenticated-cache mode");
}
void signaturesReplayConflictAndProtectedStoreFailures()
{
    const auto request = prepared();
    Context context;
    auto tamper = ticket(); tamper["diagnostics"]["ticket"] = "RB-AAAAAAAAAAAA";
    expect(context.accept(tamper, request).trustError == SignedPolicyError::BadSignature && context.store.calls == 0U, "tampered receipt trusted");
    auto unknown = ticket(); unknown["signature"]["key_id"] = "not-a-trusted-key";
    expect(context.accept(unknown, request).trustError == SignedPolicyError::UnknownSigningKey && context.store.calls == 0U, "unknown key trusted");
    expect(context.accept(ticket(), request).accepted() && context.accept(ticket(), request).idempotent, "identical signed retry rejected");
    auto newer = ticket(); newer["version"] = 47U;
    expect(context.accept(sign(newer), request).accepted(), "newer correctly bound receipt rejected");
    expect(context.accept(ticket(), request).trustError == SignedPolicyError::Rollback, "old receipt replay accepted");
    newer["diagnostics"]["ticket"] = "RB-AAAAAAAAAAAA";
    expect(context.accept(sign(newer), request).trustError == SignedPolicyError::VersionConflict, "same-version different receipt accepted");
    for (const bool throws : std::array<bool, 2>{false, true}) {
        Context fault; fault.store.fails = !throws; fault.store.throws = throws;
        expect(fault.accept(ticket(), request).trustError == SignedPolicyError::VersionStoreFailure, "unprotected receipt authorized ticket");
    }
}
void exactFarCalendarAndAudienceConfiguration()
{
    const auto request = prepared();
    auto far = ticket();
    far["issued_at"] = "9999-12-31T23:54:00Z"; far["expires_at"] = "9999-12-31T23:59:00Z";
    far["diagnostics"]["as_of"] = "9999-12-31T23:54:00Z"; far["diagnostics"]["expires_at"] = "9999-12-31T23:59:59Z";
    Context context;
    if (nativeFits(253402300799LL)) {
        context.clock.value = epoch(253402300500LL);
        const auto result = context.accept(sign(far), request);
        expect(result.accepted() && result.ticket->retentionExpiresAt == epoch(253402300799LL) &&
            result.ticket->asOf == epoch(253402300440LL), "far native calendar wrapped before seconds promotion");
    } else expect(context.accept(sign(far), request).trustError == SignedPolicyError::InvalidTimestamp && context.store.calls == 0U, "unrepresentable calendar advanced floor");
    auto early = ticket(); early["issued_at"] = "0001-01-01T00:00:00Z"; early["expires_at"] = "0001-01-01T00:05:00Z";
    early["diagnostics"]["as_of"] = "0001-01-01T00:00:00Z"; early["diagnostics"]["expires_at"] = "0001-01-02T00:00:00Z";
    Context earliest;
    if (nativeFits(-62135596800LL)) {
        earliest.clock.value = epoch(-62135596740LL);
        const auto result = earliest.accept(sign(early), request);
        expect(result.accepted() && result.ticket->asOf == epoch(-62135596800LL) &&
            result.ticket->retentionExpiresAt == epoch(-62135510400LL), "early calendar or ordered negative retention arithmetic wrapped");
    } else expect(earliest.accept(sign(early), request).trustError == SignedPolicyError::InvalidTimestamp && earliest.store.calls == 0U,
        "unrepresentable early calendar advanced floor");
    for (const std::string invalid : std::array<std::string, 3>{"", "bad-audience", "AAAAAAAA-AAAA-4AAA-8AAA-AAAAAAAAAAAA"}) {
        SignedPolicyTrustService trust(context.policy, context.keys, context.store, context.clock);
        bool threw = false; try { ClientDiagnosticsReceiptTrustService service(trust, {invalid}); }
        catch (const std::invalid_argument&) { threw = true; }
        expect(threw, "noncanonical receipt audience configured");
    }
}
} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"independent Python canonical package receipt", independentPythonCanonicalPackageAndReceipt},
        {"exact caller key package counters binding", callerKeyAndExactPackageBind},
        {"server negative vectors privacy allowlist", exactServerNegativeVectorsAndPrivacy},
        {"literal types closed enums consistency", literalTypesClosedEnumsAndLocalConsistency},
        {"JSON bounds duplicates malformed Unicode", boundsDuplicatesAndMalformedUnicode},
        {"numeric boundaries caller key grammar", numericBoundsAndCallerKeyGrammar},
        {"request binding before protected floor", bindingBeforeProtectedFloor},
        {"signed exact receipt shapes validity", signedExactReceiptShapesAndValidity},
        {"HTTP201 no ETag resource cap", transport201NoEtagAndResourceCap},
        {"TTL60 lost response expired retry unconfirmed", sixtySecondLostResponseExpiredRetryUnconfirmed},
        {"signatures replay conflict store failures", signaturesReplayConflictAndProtectedStoreFailures},
        {"far native UTC audience configuration", exactFarCalendarAndAudienceConfiguration},
    };
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try { test(); ++passed; std::cout << "[PASS] " << name << '\n'; }
        catch (const std::exception& error) { std::cerr << "[FAIL] " << name << ": " << error.what() << '\n'; }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
