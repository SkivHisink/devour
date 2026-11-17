#include "profile/CatalogTrust.h"

#include "profile/Encoding.h"
#include "profile/OpenSslCrypto.h"
#include "profile/StorageSupport.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <limits>
#include <ranges>
#include <stdexcept>
#include <string>
#include <string_view>
#include <unordered_map>
#include <unordered_set>
#include <utility>

namespace devour::profile {
namespace {

using Json = nlohmann::json;
using ParseEvent = Json::parse_event_t;

struct DuplicateKeyException {
};

struct NestingDepthException {
};

struct ParsedSignedCatalog {
    PublicCatalog catalog;
    std::string canonicalUnsignedPayload;
    std::string signingKeyId;
    std::array<std::uint8_t, 64> signature{};
};

struct CatalogParseResult {
    std::optional<ParsedSignedCatalog> parsed;
    CatalogError error{CatalogError::None};
};

bool hasExactKeys(
    const Json& value,
    const std::initializer_list<std::string_view> expected)
{
    if (!value.is_object() || value.size() != expected.size()) {
        return false;
    }
    return std::ranges::all_of(expected, [&value](const auto key) {
        return value.contains(std::string(key));
    });
}

bool readString(
    const Json& object,
    const std::string_view key,
    std::string& destination)
{
    const auto iterator = object.find(std::string(key));
    if (iterator == object.end() || !iterator->is_string()) {
        return false;
    }
    destination = iterator->get<std::string>();
    return true;
}

bool readUnsigned(
    const Json& object,
    const std::string_view key,
    const std::uint64_t minimum,
    const std::uint64_t maximum,
    std::uint64_t& destination)
{
    const auto iterator = object.find(std::string(key));
    if (iterator == object.end() || !iterator->is_number_unsigned()) {
        return false;
    }
    const auto value = iterator->get<std::uint64_t>();
    if (value < minimum || value > maximum) {
        return false;
    }
    destination = value;
    return true;
}

bool isAsciiLowerOrDigit(const char character) noexcept
{
    return (character >= 'a' && character <= 'z') ||
        (character >= '0' && character <= '9');
}

template <typename ExtraPredicate>
bool isBoundedToken(
    const std::string_view value,
    const std::size_t minimumLength,
    const std::size_t maximumLength,
    ExtraPredicate&& extraAllowed)
{
    if (value.size() < minimumLength || value.size() > maximumLength ||
        !isAsciiLowerOrDigit(value.front())) {
        return false;
    }
    return std::ranges::all_of(value, [&extraAllowed](const char character) {
        return isAsciiLowerOrDigit(character) || extraAllowed(character);
    });
}

std::optional<SemanticVersion> parseSemanticVersion(
    const std::string_view value)
{
    SemanticVersion parsed;
    std::array<std::uint32_t*, 3> fields{
        &parsed.major, &parsed.minor, &parsed.patch};
    std::size_t start = 0;
    for (std::size_t fieldIndex = 0; fieldIndex < fields.size(); ++fieldIndex) {
        const std::size_t end = fieldIndex + 1U == fields.size()
            ? value.size()
            : value.find('.', start);
        if (end == std::string_view::npos || end == start) {
            return std::nullopt;
        }
        std::uint32_t component = 0;
        const auto result = std::from_chars(
            value.data() + start, value.data() + end, component);
        if (result.ec != std::errc{} ||
            result.ptr != value.data() + end) {
            return std::nullopt;
        }
        *fields[fieldIndex] = component;
        start = end + 1U;
    }
    return start == value.size() + 1U
        ? std::optional(parsed)
        : std::nullopt;
}

std::optional<std::chrono::system_clock::time_point> parseTimestamp(
    const std::string_view value)
{
    if (value.size() != 20U || value[4] != '-' || value[7] != '-' ||
        value[10] != 'T' || value[13] != ':' || value[16] != ':' ||
        value[19] != 'Z') {
        return std::nullopt;
    }

    const auto parsePart = [&value](
                               const std::size_t offset,
                               const std::size_t count)
        -> std::optional<unsigned> {
        unsigned part = 0;
        const auto result = std::from_chars(
            value.data() + offset,
            value.data() + offset + count,
            part);
        if (result.ec != std::errc{} ||
            result.ptr != value.data() + offset + count) {
            return std::nullopt;
        }
        return part;
    };

    const auto yearValue = parsePart(0, 4);
    const auto monthValue = parsePart(5, 2);
    const auto dayValue = parsePart(8, 2);
    const auto hourValue = parsePart(11, 2);
    const auto minuteValue = parsePart(14, 2);
    const auto secondValue = parsePart(17, 2);
    if (!yearValue || !monthValue || !dayValue || !hourValue ||
        !minuteValue || !secondValue || *yearValue == 0U ||
        *hourValue > 23U || *minuteValue > 59U || *secondValue > 59U) {
        return std::nullopt;
    }

    const std::chrono::year_month_day calendarDate{
        std::chrono::year(static_cast<int>(*yearValue)),
        std::chrono::month(*monthValue),
        std::chrono::day(*dayValue)};
    if (!calendarDate.ok()) {
        return std::nullopt;
    }
    return std::chrono::sys_days(calendarDate) +
        std::chrono::hours(*hourValue) +
        std::chrono::minutes(*minuteValue) +
        std::chrono::seconds(*secondValue);
}

bool parseSignature(
    const Json& value,
    ParsedSignedCatalog& result,
    CatalogError& error)
{
    if (!hasExactKeys(
            value, {"alg", "canonicalization", "key_id", "value"})) {
        error = CatalogError::InvalidShape;
        return false;
    }

    std::string algorithm;
    std::string canonicalization;
    std::string signatureValue;
    if (!readString(value, "alg", algorithm) ||
        !readString(value, "canonicalization", canonicalization) ||
        !readString(value, "key_id", result.signingKeyId) ||
        !readString(value, "value", signatureValue)) {
        error = CatalogError::InvalidShape;
        return false;
    }
    if (algorithm != "ed25519" ||
        canonicalization != "devour-json-v1") {
        error = CatalogError::UnsupportedSignature;
        return false;
    }
    if (!isBoundedToken(
            result.signingKeyId, 1U, 64U, [](const char character) {
                return character == '.' || character == '_' ||
                    character == '-';
            })) {
        error = CatalogError::InvalidShape;
        return false;
    }
    if (signatureValue.size() != 88U) {
        error = CatalogError::InvalidEncoding;
        return false;
    }
    const auto decoded = decodeBase64Strict(signatureValue);
    if (!decoded || decoded->size() != result.signature.size()) {
        error = CatalogError::InvalidEncoding;
        return false;
    }
    std::ranges::copy(*decoded, result.signature.begin());
    return true;
}

CatalogParseResult parseCatalog(
    const std::string_view document,
    const std::size_t maxDocumentBytes,
    const int maxJsonDepth)
{
    if (document.size() > maxDocumentBytes) {
        return {.error = CatalogError::DocumentTooLarge};
    }
    if (maxJsonDepth < 0) {
        return {.error = CatalogError::NestingTooDeep};
    }

    std::unordered_map<int, std::unordered_set<std::string>> objectKeys;
    const auto callback = [&objectKeys, maxJsonDepth](
                              const int depth,
                              const ParseEvent event,
                              Json& parsed) {
        if (depth > maxJsonDepth) {
            throw NestingDepthException{};
        }
        if (event == ParseEvent::object_start) {
            objectKeys[depth + 1].clear();
        } else if (event == ParseEvent::key) {
            auto& keys = objectKeys[depth];
            if (!keys.insert(parsed.get<std::string>()).second) {
                throw DuplicateKeyException{};
            }
        } else if (event == ParseEvent::object_end) {
            objectKeys.erase(depth + 1);
        }
        return true;
    };

    Json parsedJson;
    try {
        parsedJson = Json::parse(
            document.begin(), document.end(), callback, true, false);
    } catch (const DuplicateKeyException&) {
        return {.error = CatalogError::DuplicateKey};
    } catch (const NestingDepthException&) {
        return {.error = CatalogError::NestingTooDeep};
    } catch (...) {
        return {.error = CatalogError::InvalidJson};
    }

    if (!hasExactKeys(
            parsedJson,
            {
                "schema",
                "issued_at",
                "expires_at",
                "minimum_client_version",
                "protocols",
                "signature",
            })) {
        return {.error = CatalogError::InvalidShape};
    }

    ParsedSignedCatalog parsed;
    std::uint64_t schema = 0;
    if (!readUnsigned(
            parsedJson,
            "schema",
            0U,
            std::numeric_limits<std::uint32_t>::max(),
            schema)) {
        return {.error = CatalogError::InvalidShape};
    }
    if (schema != 1U) {
        return {.error = CatalogError::UnsupportedSchema};
    }
    parsed.catalog.schema = static_cast<std::uint32_t>(schema);

    std::string issuedAt;
    std::string expiresAt;
    std::string minimumClientVersion;
    if (!readString(parsedJson, "issued_at", issuedAt) ||
        !readString(parsedJson, "expires_at", expiresAt) ||
        !readString(
            parsedJson,
            "minimum_client_version",
            minimumClientVersion)) {
        return {.error = CatalogError::InvalidShape};
    }
    const auto parsedIssuedAt = parseTimestamp(issuedAt);
    const auto parsedExpiresAt = parseTimestamp(expiresAt);
    if (!parsedIssuedAt || !parsedExpiresAt) {
        return {.error = CatalogError::InvalidTimestamp};
    }
    parsed.catalog.issuedAt = *parsedIssuedAt;
    parsed.catalog.expiresAt = *parsedExpiresAt;
    const auto parsedVersion =
        parseSemanticVersion(minimumClientVersion);
    if (!parsedVersion) {
        return {.error = CatalogError::InvalidShape};
    }
    parsed.catalog.minimumClientVersion = *parsedVersion;

    const auto protocols = parsedJson.find("protocols");
    if (protocols == parsedJson.end() || !protocols->is_array() ||
        protocols->empty() || protocols->size() > 64U) {
        return {.error = CatalogError::InvalidShape};
    }
    std::unordered_set<std::string> seenProtocols;
    parsed.catalog.protocols.reserve(protocols->size());
    for (const auto& protocolValue : *protocols) {
        if (!protocolValue.is_string()) {
            return {.error = CatalogError::InvalidShape};
        }
        std::string protocol = protocolValue.get<std::string>();
        if (!isBoundedToken(
                protocol, 2U, 64U, [](const char character) {
                    return character == '_' || character == '-';
                })) {
            return {.error = CatalogError::InvalidShape};
        }
        if (!seenProtocols.insert(protocol).second) {
            return {.error = CatalogError::DuplicateProtocol};
        }
        parsed.catalog.protocols.push_back(std::move(protocol));
    }

    CatalogError signatureError = CatalogError::None;
    if (!parseSignature(
            parsedJson.at("signature"), parsed, signatureError)) {
        return {.error = signatureError};
    }
    parsedJson.erase("signature");
    try {
        parsed.canonicalUnsignedPayload = parsedJson.dump(
            -1, ' ', false, Json::error_handler_t::strict);
    } catch (...) {
        return {.error = CatalogError::InvalidJson};
    }
    return {
        .parsed = std::move(parsed),
        .error = CatalogError::None,
    };
}

} // namespace

CatalogTrustService::CatalogTrustService(
    CatalogTrustPolicy policy,
    TrustedSigningKeys trustedKeys,
    IManifestVersionStore& versionStore,
    const IWallClock& clock)
    : policy_(std::move(policy))
    , trustedKeys_(std::move(trustedKeys))
    , versionStore_(versionStore)
    , clock_(clock)
{
    if (policy_.maxDocumentBytes == 0U || policy_.maxJsonDepth < 0 ||
        policy_.maxForwardClockSkew < std::chrono::seconds::zero() ||
        policy_.maxValidity <= std::chrono::seconds::zero() ||
        !storage::isCanonicalUuid(policy_.stateId) ||
        policy_.supportedProtocols.empty() || trustedKeys_.empty()) {
        throw std::invalid_argument("invalid catalog trust configuration");
    }
}

CatalogAcceptance CatalogTrustService::accept(
    const std::string_view document)
{
    auto parseResult = parseCatalog(
        document, policy_.maxDocumentBytes, policy_.maxJsonDepth);
    if (!parseResult.parsed) {
        return {.error = parseResult.error};
    }

    auto parsed = std::move(*parseResult.parsed);
    const auto signingKey = trustedKeys_.find(parsed.signingKeyId);
    if (signingKey == trustedKeys_.end()) {
        return {.error = CatalogError::UnknownSigningKey};
    }
    const auto verification = verifyEd25519(
        signingKey->second,
        parsed.signature,
        parsed.canonicalUnsignedPayload);
    if (verification == SignatureVerification::Invalid) {
        return {.error = CatalogError::BadSignature};
    }
    if (verification == SignatureVerification::Error) {
        return {.error = CatalogError::CryptoFailure};
    }

    if (policy_.currentClientVersion <
        parsed.catalog.minimumClientVersion) {
        return {.error = CatalogError::ClientTooOld};
    }
    // Protocols this device cannot run are dropped from the list, so a newer
    // operator catalog never locks an older client out; only a catalog with
    // nothing usable left is refused.
    std::erase_if(parsed.catalog.protocols, [this](const std::string& protocol) {
        return !policy_.supportedProtocols.contains(protocol);
    });
    if (parsed.catalog.protocols.empty()) {
        return {.error = CatalogError::UnsupportedProtocol};
    }
    if (parsed.catalog.expiresAt <= parsed.catalog.issuedAt ||
        parsed.catalog.expiresAt - parsed.catalog.issuedAt >
            policy_.maxValidity) {
        return {.error = CatalogError::InvalidValidityWindow};
    }
    const auto now = clock_.now();
    if (parsed.catalog.issuedAt >
        now + policy_.maxForwardClockSkew) {
        return {.error = CatalogError::IssuedInFuture};
    }
    if (now >= parsed.catalog.expiresAt) {
        return {.error = CatalogError::Expired};
    }

    const auto issuedSeconds =
        std::chrono::duration_cast<std::chrono::seconds>(
            parsed.catalog.issuedAt.time_since_epoch())
            .count();
    if (issuedSeconds <= 0) {
        return {.error = CatalogError::InvalidTimestamp};
    }
    const auto digest = sha256(parsed.canonicalUnsignedPayload);
    if (!digest) {
        return {.error = CatalogError::CryptoFailure};
    }

    VersionDecision decision = VersionDecision::Failure;
    try {
        decision = versionStore_.checkAndAdvance(
            policy_.stateId,
            static_cast<std::uint64_t>(issuedSeconds),
            *digest);
    } catch (...) {
        return {.error = CatalogError::VersionStoreFailure};
    }
    switch (decision) {
    case VersionDecision::Advanced:
        return {
            .catalog = std::move(parsed.catalog),
            .error = CatalogError::None,
            .idempotent = false,
        };
    case VersionDecision::Idempotent:
        return {
            .catalog = std::move(parsed.catalog),
            .error = CatalogError::None,
            .idempotent = true,
        };
    case VersionDecision::Rollback:
        return {.error = CatalogError::Rollback};
    case VersionDecision::Conflict:
        return {.error = CatalogError::VersionConflict};
    case VersionDecision::Failure:
        return {.error = CatalogError::VersionStoreFailure};
    }
    return {.error = CatalogError::VersionStoreFailure};
}

std::string_view CatalogTrustService::stateId() const noexcept
{
    return policy_.stateId;
}

std::string_view catalogErrorCode(const CatalogError error) noexcept
{
    switch (error) {
    case CatalogError::None:
        return "none";
    case CatalogError::DocumentTooLarge:
        return "document_too_large";
    case CatalogError::InvalidJson:
        return "invalid_json";
    case CatalogError::DuplicateKey:
        return "duplicate_key";
    case CatalogError::NestingTooDeep:
        return "nesting_too_deep";
    case CatalogError::InvalidShape:
        return "invalid_shape";
    case CatalogError::UnsupportedSchema:
        return "unsupported_schema";
    case CatalogError::InvalidTimestamp:
        return "invalid_timestamp";
    case CatalogError::InvalidEncoding:
        return "invalid_encoding";
    case CatalogError::DuplicateProtocol:
        return "duplicate_protocol";
    case CatalogError::UnsupportedSignature:
        return "unsupported_signature";
    case CatalogError::UnknownSigningKey:
        return "unknown_signing_key";
    case CatalogError::BadSignature:
        return "bad_signature";
    case CatalogError::CryptoFailure:
        return "crypto_failure";
    case CatalogError::ClientTooOld:
        return "client_too_old";
    case CatalogError::UnsupportedProtocol:
        return "unsupported_protocol";
    case CatalogError::IssuedInFuture:
        return "issued_in_future";
    case CatalogError::Expired:
        return "expired";
    case CatalogError::InvalidValidityWindow:
        return "invalid_validity_window";
    case CatalogError::Rollback:
        return "rollback";
    case CatalogError::VersionConflict:
        return "version_conflict";
    case CatalogError::VersionStoreFailure:
        return "version_store_failure";
    }
    return "unknown";
}

} // namespace devour::profile
