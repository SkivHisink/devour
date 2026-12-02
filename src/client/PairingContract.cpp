#include "client/PairingContract.h"

#include "client/ClientEncoding.h"
#include "profile/OpenSslCrypto.h"
#include "profile/StorageSupport.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <optional>
#include <ranges>
#include <span>
#include <string>
#include <string_view>

namespace devour::client {
namespace {

using Json = nlohmann::json;

[[nodiscard]] bool digit(const char c) noexcept
{
    return c >= '0' && c <= '9';
}

[[nodiscard]] int hex(const char c) noexcept
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }
    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }
    return -1;
}

[[nodiscard]] bool canonicalUuid(const std::string_view value) noexcept
{
    return profile::storage::isCanonicalUuid(value);
}

[[nodiscard]] bool isHexSha256(const std::string_view value) noexcept
{
    return value.size() == 64U &&
        std::ranges::all_of(value, [](const char character) {
            return (character >= '0' && character <= '9') ||
                (character >= 'a' && character <= 'f');
        });
}

[[nodiscard]] bool isToken(const std::string_view value,
    const std::size_t minimum, const std::size_t maximum,
    const std::string_view punctuation) noexcept
{
    return value.size() >= minimum && value.size() <= maximum &&
        std::ranges::all_of(value, [punctuation](const char character) {
            return (character >= 'A' && character <= 'Z') ||
                (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9') ||
                punctuation.find(character) != std::string_view::npos;
        });
}

[[nodiscard]] bool isPairingCode(
    const std::span<const std::uint8_t> code) noexcept
{
    return code.size() == 40U &&
        std::ranges::all_of(code, [](const std::uint8_t character) {
            return (character >= 'A' && character <= 'Z') ||
                (character >= '0' && character <= '9');
        });
}

[[nodiscard]] std::string lowerHex(
    const std::array<std::uint8_t, 32>& bytes)
{
    constexpr std::string_view digits = "0123456789abcdef";
    std::string out;
    out.reserve(64U);
    for (const auto byte : bytes) {
        out.push_back(digits[byte >> 4U]);
        out.push_back(digits[byte & 0x0fU]);
    }
    return out;
}

[[nodiscard]] std::optional<std::int64_t> timestampUnixSeconds(
    const std::string_view value)
{
    if (value.size() != 20U || value[4] != '-' || value[7] != '-' ||
        value[10] != 'T' || value[13] != ':' || value[16] != ':' ||
        value[19] != 'Z') {
        return std::nullopt;
    }
    const auto part = [value](const std::size_t offset,
                          const std::size_t size)
        -> std::optional<unsigned> {
        unsigned result = 0;
        const auto text = value.substr(offset, size);
        if (!std::ranges::all_of(text, digit)) {
            return std::nullopt;
        }
        const auto parsed =
            std::from_chars(text.data(), text.data() + text.size(), result);
        return parsed.ec == std::errc{} &&
                parsed.ptr == text.data() + text.size()
            ? std::optional(result)
            : std::nullopt;
    };
    const auto y = part(0, 4);
    const auto m = part(5, 2);
    const auto d = part(8, 2);
    const auto h = part(11, 2);
    const auto min = part(14, 2);
    const auto sec = part(17, 2);
    if (!y || !m || !d || !h || !min || !sec || *y == 0U ||
        *h > 23U || *min > 59U || *sec > 59U) {
        return std::nullopt;
    }
    const std::chrono::year_month_day date{
        std::chrono::year(static_cast<int>(*y)),
        std::chrono::month(*m),
        std::chrono::day(*d),
    };
    if (!date.ok()) {
        return std::nullopt;
    }
    const auto seconds =
        std::chrono::sys_seconds(std::chrono::sys_days(date)) +
        std::chrono::hours(*h) + std::chrono::minutes(*min) +
        std::chrono::seconds(*sec);
    return seconds.time_since_epoch().count();
}

[[nodiscard]] bool readString(const Json& object,
    const std::string_view key, std::string& out)
{
    const auto iterator = object.find(std::string(key));
    if (iterator == object.end() || !iterator->is_string()) {
        return false;
    }
    out = iterator->get<std::string>();
    return true;
}

[[nodiscard]] bool publicKeyToken(const std::string_view value) noexcept
{
    return value.size() == 43U &&
        std::ranges::all_of(value, [](const char character) {
            return (character >= 'A' && character <= 'Z') ||
                (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9') ||
                character == '-' || character == '_';
        });
}

[[nodiscard]] bool validPairingPayload(const Json& value,
    PairingReceiptContext& out, const std::string_view expectedFingerprint,
    const std::string_view expectedPairingId,
    const std::int64_t maximumExpiresAt)
{
    for (const auto key : {"source_revision", "source_publication_version"}) {
        const auto field = value.find(key);
        if (field == value.end() || !field->is_number_integer() || *field != 0) {
            return false;
        }
    }
    const auto pairing = value.find("pairing");
    if (pairing == value.end() || !pairing->is_object() ||
        pairing->size() != 7U) {
        return false;
    }
    std::string expiresAt;
    if (!readString(*pairing, "pairing_id", out.pairingId) ||
        !readString(*pairing, "challenge_id", out.challengeId) ||
        !readString(*pairing, "state", out.state) ||
        !readString(*pairing, "nonce", out.nonce) ||
        !readString(*pairing, "fingerprint", out.fingerprint) ||
        !readString(*pairing, "expires_at", expiresAt)) {
        return false;
    }
    std::string asOf;
    std::string outerIssuedAt;
    std::string outerExpiresAt;
    if (!readString(value, "issued_at", outerIssuedAt) ||
        !readString(value, "expires_at", outerExpiresAt)) {
        return false;
    }
    const auto outerIssued = timestampUnixSeconds(outerIssuedAt);
    const auto outerDeadline = timestampUnixSeconds(outerExpiresAt);
    if (!readString(*pairing, "as_of", asOf) ||
        !outerIssued || !outerDeadline) {
        return false;
    }
    const auto asOfTime = timestampUnixSeconds(asOf);
    if (!asOfTime) {
        return false;
    }
    const auto deadline = timestampUnixSeconds(expiresAt);
    if (!deadline) {
        return false;
    }
    out.expiresAtUnixSeconds = *deadline;
    if (!canonicalUuid(out.pairingId) ||
        !expectedPairingId.empty() && out.pairingId != expectedPairingId ||
        !canonicalUuid(out.challengeId) ||
        (out.state != "claimed" && out.state != "approved" &&
            out.state != "rejected" && out.state != "consumed" &&
            out.state != "blocked") ||
        !isToken(out.nonce, 32U, 128U, "_-") ||
        !publicKeyToken(out.fingerprint) ||
        out.fingerprint != expectedFingerprint ||
        (maximumExpiresAt > 0 && out.expiresAtUnixSeconds > maximumExpiresAt)) {
        return false;
    }
    if (*asOfTime > *outerIssued ||
        (out.state == "claimed" || out.state == "approved") &&
            (*deadline <= *asOfTime || *outerDeadline > *deadline)) {
        return false;
    }
    return true;
}

[[nodiscard]] bool validCompletionPayload(const Json& value,
    PairingCompletionReceiptContext& out,
    const std::string_view expectedFingerprint,
    const std::string_view expectedPairingId,
    const std::string_view expectedChallengeId,
    const std::string_view expectedRequestSha256,
    const EnrollmentCompletion& completion)
{
    for (const auto key : {"source_revision", "source_publication_version"}) {
        const auto field = value.find(key);
        if (field == value.end() || !field->is_number_integer() || *field != 0) {
            return false;
        }
    }
    const auto payload = value.find("completion");
    if (payload == value.end() || !payload->is_object() ||
        payload->size() != 10U) {
        return false;
    }
    std::string outerIssuedAt;
    std::string asOf;
    if (!readString(value, "issued_at", outerIssuedAt)) {
        return false;
    }
    const auto outerIssued = timestampUnixSeconds(outerIssuedAt);
    if (!readString(*payload, "pairing_id", out.pairingId) ||
        !readString(*payload, "challenge_id", out.challengeId) ||
        !readString(*payload, "operation_id", out.operationId) ||
        !readString(*payload, "device_id", out.deviceId) ||
        !readString(*payload, "profile_id", out.profileId) ||
        !readString(*payload, "request_sha256", out.requestSha256) ||
        !readString(*payload, "fingerprint", out.fingerprint) ||
        !readString(*payload, "grant_sha256", out.grantSha256) ||
        !readString(*payload, "manifest_sha256", out.manifestSha256) ||
        !readString(*payload, "as_of", asOf) ||
        !outerIssued) {
        return false;
    }
    const auto asOfTime = timestampUnixSeconds(asOf);
    if (!asOfTime || *asOfTime > *outerIssued) {
        return false;
    }
    return canonicalUuid(out.pairingId) &&
        out.pairingId == expectedPairingId &&
        canonicalUuid(out.challengeId) &&
        out.challengeId == expectedChallengeId &&
        canonicalUuid(out.operationId) &&
        canonicalUuid(out.deviceId) &&
        out.deviceId == completion.deviceId &&
        canonicalUuid(out.profileId) &&
        out.profileId == completion.profileId &&
        publicKeyToken(out.fingerprint) &&
        out.fingerprint == expectedFingerprint &&
        isHexSha256(out.grantSha256) &&
        isHexSha256(out.requestSha256) &&
        out.requestSha256 == expectedRequestSha256 &&
        isHexSha256(out.manifestSha256) &&
        out.manifestSha256 == signedManifestSha256(
            completion.signedManifest);
}

[[nodiscard]] std::string signingFingerprint(
    const DeviceIdentityMaterial& identity)
{
    const Json jwk{
        {"crv", "Ed25519"},
        {"kty", "OKP"},
        {"x", base64UrlEncode(identity.signingPublicKey)},
    };
    const auto digest = profile::sha256(jwk.dump(-1, ' ', true));
    return digest ? base64UrlEncode(*digest) : std::string{};
}

} // namespace

std::optional<PairingClaimBody> pairingClaimBody(
    const std::span<const std::uint8_t> code,
    const DeviceIdentityMaterial& identity,
    const std::string_view platform,
    const std::string_view appVersion)
{
    if (!isPairingCode(code) ||
        !isValidDeviceIdentityMaterial(identity) ||
        (platform != "windows" && platform != "macos" &&
            platform != "linux" && platform != "android") ||
        !isToken(appVersion, 5U, 32U, ".")) {
        return std::nullopt;
    }
    const Json body{
        {"app_version", std::string(appVersion)},
        {"code", std::string(
            reinterpret_cast<const char*>(code.data()), code.size())},
        {"device_encryption_public_key",
            base64UrlEncode(identity.encryptionPublicKey)},
        {"device_signing_jwk",
            {
                {"crv", "Ed25519"},
                {"kty", "OKP"},
                {"x", base64UrlEncode(identity.signingPublicKey)},
            }},
        {"encryption_key_id", identity.encryptionKeyId},
        {"platform", std::string(platform)},
    };
    try {
        const auto canonical = body.dump(-1, ' ', true);
        const auto digest =
            profile::sha256("pairing-claim-v1:" + canonical);
        const auto bodyDigest = profile::sha256(canonical);
        const auto fingerprint = signingFingerprint(identity);
        if (!digest || !bodyDigest || fingerprint.empty()) {
            return std::nullopt;
        }
        return PairingClaimBody{
            .canonicalJson = canonical,
            .sha256 = lowerHex(*bodyDigest),
            .dpopNonce = lowerHex(*digest),
            .fingerprint = fingerprint,
        };
    } catch (...) {
        return std::nullopt;
    }
}

std::string pairingCompletionRequestSha256(
    const std::string_view idempotencyKey,
    const std::string_view pairingId,
    const std::string_view fingerprint,
    const std::string_view grantSha256)
{
    try {
        if (!isToken(idempotencyKey, 16U, 128U, "._:-") ||
            !canonicalUuid(pairingId) || !publicKeyToken(fingerprint) ||
            !isHexSha256(grantSha256)) {
            return {};
        }
        const Json preimage{
            {"fingerprint", std::string(fingerprint)},
            {"grant_sha256", std::string(grantSha256)},
            {"idempotency_key", std::string(idempotencyKey)},
            {"pairing_id", std::string(pairingId)},
        };
        const auto digest = profile::sha256(
            "pairing-completion-v1:" + preimage.dump(-1, ' ', true));
        return digest ? lowerHex(*digest) : std::string{};
    } catch (...) {
        return {};
    }
}

std::string signedManifestSha256(const std::string_view signedManifest)
{
    // The receipt binds the full document, including the signature, in the
    // issuer's compact sorted-key UTF-8 representation.
    const auto document = Json::parse(signedManifest, nullptr, false);
    if (!document.is_object()) return {};
    const auto digest = profile::sha256(document.dump());
    return digest ? lowerHex(*digest) : std::string{};
}

PairingReceiptAcceptance acceptPairingReceipt(
    SignedPolicyTrustService& trust,
    const std::string_view signedReceipt,
    const DeviceIdentityMaterial& identity,
    const std::string_view expectedPairingId,
    const std::int64_t maximumExpiresAtUnixSeconds)
{
    const auto expectedFingerprint = signingFingerprint(identity);
    PairingReceiptContext context;
    if (expectedFingerprint.empty()) {
        return {.error = PairingContractError::CryptoFailure};
    }
    std::string audience(expectedPairingId);
    if (audience.empty()) {
        try {
            const auto document = Json::parse(signedReceipt);
            if (!document.is_object() || !document["audience"].is_string() ||
                !document["pairing"].is_object() ||
                !document["pairing"]["pairing_id"].is_string() ||
                document["audience"] != document["pairing"]["pairing_id"]) {
                return {.error = PairingContractError::InvalidReceipt};
            }
            audience = document["audience"].get<std::string>();
        } catch (...) {
            return {.error = PairingContractError::InvalidReceipt};
        }
        if (!canonicalUuid(audience)) {
            return {.error = PairingContractError::InvalidReceipt};
        }
    }
    const SignedEnvelopeContract contract{
        .kind = "devour-pairing",
        .schema = 1,
        .audience = audience,
        .payloadFields = {"pairing"},
        .validatePayload =
            [&](const Json& value) {
                if (!validPairingPayload(value, context,
                        expectedFingerprint, audience,
                        maximumExpiresAtUnixSeconds)) {
                    return SignedPolicyError::InvalidShape;
                }
                return SignedPolicyError::None;
            },
    };
    const auto accepted = trust.acceptEnvelope(signedReceipt, contract);
    if (!accepted.accepted()) {
        return {
            .error = PairingContractError::TrustRejected,
            .trustError = accepted.error,
        };
    }
    return {.receipt = std::move(context)};
}

PairingCompletionReceiptAcceptance acceptPairingCompletionReceipt(
    SignedPolicyTrustService& trust,
    const std::string_view signedReceipt,
    const DeviceIdentityMaterial& identity,
    const std::string_view expectedPairingId,
    const std::string_view expectedChallengeId,
    const std::string_view expectedCompletionIdempotencyKey,
    const EnrollmentCompletion& completion,
    const SignedEnvelopeMode mode,
    const bool existingFloorOnly)
{
    const auto expectedFingerprint = signingFingerprint(identity);
    if (expectedFingerprint.empty()) {
        return {.error = PairingContractError::CryptoFailure};
    }

    PairingCompletionReceiptContext context;
    std::string expectedRequestSha256;
    const SignedEnvelopeContract contract{
        .kind = "devour-pairing-completion",
        .schema = 1,
        .audience = std::string(expectedPairingId),
        .payloadFields = {"completion"},
        .validatePayload =
            [&](const Json& value) {
                std::string grantSha256;
                const auto payload = value.find("completion");
                if (payload == value.end() || !payload->is_object() ||
                    !readString(*payload, "grant_sha256", grantSha256)) {
                    return SignedPolicyError::InvalidShape;
                }
                expectedRequestSha256 = pairingCompletionRequestSha256(
                    expectedCompletionIdempotencyKey, expectedPairingId,
                    expectedFingerprint, grantSha256);
                if (expectedRequestSha256.empty() ||
                    !validCompletionPayload(value, context,
                        expectedFingerprint, expectedPairingId,
                        expectedChallengeId, expectedRequestSha256,
                        completion)) {
                    return SignedPolicyError::InvalidShape;
                }
                return SignedPolicyError::None;
            },
    };
    const auto accepted = existingFloorOnly
        ? trust.acceptExistingEnvelope(signedReceipt, contract, mode)
        : trust.acceptEnvelope(signedReceipt, contract, mode);
    const bool authenticated = mode == SignedEnvelopeMode::AuthenticatedCache
        ? accepted.authenticated()
        : accepted.accepted();
    if (!authenticated) {
        return {
            .error = PairingContractError::TrustRejected,
            .trustError = accepted.error,
        };
    }
    return {.receipt = std::move(context)};
}

std::string_view pairingContractErrorCode(
    const PairingContractError error) noexcept
{
    switch (error) {
    case PairingContractError::None:
        return "none";
    case PairingContractError::InvalidInput:
        return "invalid_input";
    case PairingContractError::CryptoFailure:
        return "crypto_failure";
    case PairingContractError::InvalidReceipt:
        return "invalid_receipt";
    case PairingContractError::TrustRejected:
        return "trust_rejected";
    }
    return "unknown";
}

} // namespace devour::client
