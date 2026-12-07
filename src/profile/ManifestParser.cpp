#include "profile/ManifestParser.h"

#include "profile/Encoding.h"
#include "profile/ServerDescriptionJson.h"
#include "profile/ServerDirectoryMetadata.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <cstdint>
#include <limits>
#include <optional>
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

// Every required key present and no key outside required + optional.
bool hasKnownKeys(
    const Json& value,
    const std::initializer_list<std::string_view> required,
    const std::initializer_list<std::string_view> optional)
{
    if (!value.is_object()) {
        return false;
    }
    const bool allRequired = std::ranges::all_of(required, [&value](const auto key) {
        return value.contains(std::string(key));
    });
    if (!allRequired) {
        return false;
    }
    for (const auto& item : value.items()) {
        const std::string_view key = item.key();
        const auto matches = [key](const auto candidate) { return candidate == key; };
        if (!std::ranges::any_of(required, matches) &&
            !std::ranges::any_of(optional, matches)) {
            return false;
        }
    }
    return true;
}

// 1..64 Unicode code points of already UTF-8-validated text, no control
// characters. Matches the "display_name"/"city" schema bounds.
bool isDisplayText(const std::string& text)
{
    std::size_t codePoints = 0;
    for (const char character : text) {
        const auto byte = static_cast<unsigned char>(character);
        if (byte < 0x20U || byte == 0x7FU) {
            return false;
        }
        if ((byte & 0xC0U) != 0x80U) {
            ++codePoints;
        }
    }
    return codePoints >= 1U && codePoints <= 64U;
}

bool readOptionalDisplayText(
    const Json& object,
    const std::string_view key,
    std::string& destination)
{
    const auto iterator = object.find(std::string(key));
    if (iterator == object.end()) {
        destination.clear();
        return true;
    }
    if (!iterator->is_string()) {
        return false;
    }
    destination = iterator->get<std::string>();
    return isDisplayText(destination);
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

bool readBoolean(
    const Json& object,
    const std::string_view key,
    bool& destination)
{
    const auto iterator = object.find(std::string(key));
    if (iterator == object.end() || !iterator->is_boolean()) {
        return false;
    }
    destination = iterator->get<bool>();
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

bool isUuid(const std::string_view value)
{
    if (value.size() != 36U) {
        return false;
    }
    for (std::size_t index = 0; index < value.size(); ++index) {
        if (index == 8U || index == 13U || index == 18U || index == 23U) {
            if (value[index] != '-') {
                return false;
            }
            continue;
        }
        const char character = value[index];
        const bool isHex =
            (character >= '0' && character <= '9') ||
            (character >= 'a' && character <= 'f') ||
            (character >= 'A' && character <= 'F');
        if (!isHex) {
            return false;
        }
    }
    return true;
}

std::optional<SemanticVersion> parseSemanticVersion(
    const std::string_view value)
{
    SemanticVersion parsed;
    std::array<std::uint32_t*, 3> fields{
        &parsed.major, &parsed.minor, &parsed.patch};
    std::size_t start = 0;

    for (std::size_t fieldIndex = 0; fieldIndex < fields.size(); ++fieldIndex) {
        const std::size_t end =
            fieldIndex + 1U == fields.size() ? value.size() : value.find('.', start);
        if (end == std::string_view::npos || end == start) {
            return std::nullopt;
        }

        std::uint32_t component = 0;
        const auto result = std::from_chars(
            value.data() + start, value.data() + end, component);
        if (result.ec != std::errc{} || result.ptr != value.data() + end) {
            return std::nullopt;
        }
        *fields[fieldIndex] = component;
        start = end + 1U;
    }

    return start == value.size() + 1U ? std::optional(parsed) : std::nullopt;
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
                               const std::size_t count) -> std::optional<unsigned> {
        unsigned part = 0;
        const auto result = std::from_chars(
            value.data() + offset, value.data() + offset + count, part);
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

bool parseExitPolicy(
    const Json& value,
    ExitPolicy& policy,
    ManifestError& error)
{
    if (!hasExactKeys(value, {"region", "server_managed_failover"}) ||
        !readString(value, "region", policy.region) ||
        !isBoundedToken(policy.region, 2U, 32U, [](const char character) {
            return character == '-';
        }) ||
        !readBoolean(
            value, "server_managed_failover", policy.serverManagedFailover) ||
        !policy.serverManagedFailover) {
        error = ManifestError::InvalidShape;
        return false;
    }
    return true;
}

bool parseFailoverPolicy(
    const Json& value,
    ManifestFailoverPolicy& policy,
    ManifestError& error)
{
    if (!hasExactKeys(
            value,
            {
                "failure_threshold",
                "connect_grace_sec",
                "candidate_cooldown_sec",
                "minimum_dwell_sec",
                "max_switches_per_15m",
                "preempt_to_primary",
            })) {
        error = ManifestError::InvalidShape;
        return false;
    }

    std::uint64_t failureThreshold = 0;
    std::uint64_t connectGrace = 0;
    std::uint64_t cooldown = 0;
    std::uint64_t minimumDwell = 0;
    std::uint64_t maxSwitches = 0;
    if (!readUnsigned(value, "failure_threshold", 1U, 10U, failureThreshold) ||
        !readUnsigned(value, "connect_grace_sec", 5U, 120U, connectGrace) ||
        !readUnsigned(
            value, "candidate_cooldown_sec", 10U, 3600U, cooldown) ||
        !readUnsigned(value, "minimum_dwell_sec", 0U, 3600U, minimumDwell) ||
        !readUnsigned(
            value, "max_switches_per_15m", 1U, 30U, maxSwitches) ||
        !readBoolean(
            value, "preempt_to_primary", policy.preemptToPrimary)) {
        error = ManifestError::InvalidShape;
        return false;
    }

    policy.failureThreshold = static_cast<std::uint32_t>(failureThreshold);
    policy.connectGrace = std::chrono::seconds(connectGrace);
    policy.candidateCooldown = std::chrono::seconds(cooldown);
    policy.minimumDwell = std::chrono::seconds(minimumDwell);
    policy.maxSwitchesPer15Minutes = static_cast<std::uint32_t>(maxSwitches);
    return true;
}

bool parseEnvelope(
    const Json& value,
    CredentialEnvelope& envelope,
    ManifestError& error)
{
    if (!hasExactKeys(
            value, {"version", "recipient_key_id", "ciphertext"})) {
        error = ManifestError::InvalidShape;
        return false;
    }

    std::uint64_t version = 0;
    std::string encodedCiphertext;
    if (!readUnsigned(value, "version", 1U, 1U, version) ||
        !readString(value, "recipient_key_id", envelope.recipientKeyId) ||
        !isBoundedToken(
            envelope.recipientKeyId,
            1U,
            64U,
            [](const char character) {
                return character == '.' || character == '_' || character == '-';
            }) ||
        !readString(value, "ciphertext", encodedCiphertext)) {
        error = ManifestError::InvalidShape;
        return false;
    }

    if (encodedCiphertext.size() < 4U ||
        encodedCiphertext.size() > 262144U) {
        error = ManifestError::InvalidEncoding;
        return false;
    }
    auto decoded = decodeBase64Strict(encodedCiphertext);
    if (!decoded) {
        error = ManifestError::InvalidEncoding;
        return false;
    }

    envelope.version = static_cast<std::uint32_t>(version);
    envelope.ciphertext = SecretBytes(std::move(*decoded));
    return true;
}

bool parseCandidate(
    const Json& value,
    ProfileCandidate& candidate,
    ManifestError& error)
{
    if (!hasKnownKeys(
            value,
            {
                "candidate_id",
                "entry_code",
                "fault_domain",
                "protocol",
                "priority",
                "transport",
                "config_envelope",
                "probe_policy",
            },
            {"display_name", "city", "description", "country_code", "ping_host"}) ||
        !readOptionalDisplayText(value, "display_name", candidate.displayName) ||
        !readOptionalDisplayText(value, "city", candidate.city) ||
        !readServerDescription(value, candidate.description) ||
        !readOptionalServerCountry(value, candidate.countryCode) ||
        !readOptionalServerPingHost(value, candidate.pingHost) ||
        !readString(value, "candidate_id", candidate.id) ||
        !isUuid(candidate.id) ||
        !readString(value, "entry_code", candidate.entryCode) ||
        !isBoundedToken(candidate.entryCode, 2U, 32U, [](const char character) {
            return character == '_' || character == '-';
        }) ||
        !readString(value, "fault_domain", candidate.faultDomain) ||
        !isBoundedToken(
            candidate.faultDomain,
            1U,
            64U,
            [](const char character) {
                return character == '.' || character == '_' ||
                    character == '/' || character == '-';
            }) ||
        !readString(value, "protocol", candidate.protocol) ||
        !isBoundedToken(candidate.protocol, 2U, 64U, [](const char character) {
            return character == '_' || character == '-';
        })) {
        error = ManifestError::InvalidShape;
        return false;
    }

    std::uint64_t priority = 0;
    if (!readUnsigned(value, "priority", 0U, 1000U, priority)) {
        error = ManifestError::InvalidShape;
        return false;
    }
    candidate.priority = static_cast<std::uint32_t>(priority);

    std::string transport;
    if (!readString(value, "transport", transport)) {
        error = ManifestError::InvalidShape;
        return false;
    }
    if (transport == "udp") {
        candidate.transport = CandidateTransport::Udp;
    } else if (transport == "udp-quic") {
        candidate.transport = CandidateTransport::UdpQuic;
    } else if (transport == "tcp") {
        candidate.transport = CandidateTransport::Tcp;
    } else if (transport == "tcp-tls") {
        candidate.transport = CandidateTransport::TcpTls;
    } else {
        error = ManifestError::InvalidShape;
        return false;
    }

    std::string probePolicy;
    if (!readString(value, "probe_policy", probePolicy)) {
        error = ManifestError::InvalidShape;
        return false;
    }
    if (probePolicy == "tunnel-native+https204") {
        candidate.probePolicy =
            CandidateProbePolicy::TunnelNativeHttps204;
    } else if (
        probePolicy == "tunnel-native+https204+connectivity-only") {
        candidate.probePolicy =
            CandidateProbePolicy::
                TunnelNativeHttps204ConnectivityOnly;
    } else {
        error = ManifestError::InvalidShape;
        return false;
    }

    return parseEnvelope(
        value.at("config_envelope"), candidate.configEnvelope, error);
}

bool parseSignature(
    const Json& value,
    const std::string_view expectedCanonicalization,
    ParsedSignedManifest& result,
    ManifestError& error)
{
    if (!hasExactKeys(
            value, {"alg", "canonicalization", "key_id", "value"})) {
        error = ManifestError::InvalidShape;
        return false;
    }

    std::string algorithm;
    std::string canonicalization;
    std::string signatureValue;
    if (!readString(value, "alg", algorithm) ||
        !readString(value, "canonicalization", canonicalization) ||
        !readString(value, "key_id", result.signingKeyId) ||
        !readString(value, "value", signatureValue)) {
        error = ManifestError::InvalidShape;
        return false;
    }
    if (algorithm != "ed25519" ||
        canonicalization != expectedCanonicalization) {
        error = ManifestError::UnsupportedSignature;
        return false;
    }
    if (!isBoundedToken(
            result.signingKeyId, 1U, 64U, [](const char character) {
                return character == '.' || character == '_' || character == '-';
            })) {
        error = ManifestError::InvalidShape;
        return false;
    }
    if (signatureValue.size() != 88U) {
        error = ManifestError::InvalidEncoding;
        return false;
    }

    auto signatureBytes = decodeBase64Strict(signatureValue);
    if (!signatureBytes || signatureBytes->size() != result.signature.size()) {
        error = ManifestError::InvalidEncoding;
        return false;
    }
    std::ranges::copy(*signatureBytes, result.signature.begin());
    return true;
}

bool parseManifest(
    const Json& document,
    ParsedSignedManifest& result,
    ManifestError& error)
{
    std::uint64_t schema = 0;
    if (!readUnsigned(
            document,
            "schema",
            0U,
            std::numeric_limits<std::uint32_t>::max(),
            schema)) {
        error = ManifestError::InvalidShape;
        return false;
    }
    if (schema != 1U && schema != 2U) {
        error = ManifestError::UnsupportedSchema;
        return false;
    }
    result.manifest.schema = static_cast<std::uint32_t>(schema);

    const bool hasExpectedShape = schema == 1U
        ? hasExactKeys(
              document,
              {
                  "schema",
                  "profile_id",
                  "device_id",
                  "version",
                  "issued_at",
                  "expires_at",
                  "min_client_version",
                  "strategy",
                  "exit_policy",
                  "failover",
                  "candidates",
                  "signature",
              })
        : hasExactKeys(
              document,
              {
                  "schema",
                  "profile_id",
                  "device_id",
                  "version",
                  "issued_at",
                  "refresh_after",
                  "not_before",
                  "not_after",
                  "offline_usable_until",
                  "continue_existing_until",
                  "epoch",
                  "boot_session_id",
                  "boot_elapsed_milliseconds",
                  "min_client_version",
                  "strategy",
                  "exit_policy",
                  "failover",
                  "candidates",
                  "signature",
              });
    if (!hasExpectedShape) {
        error = ManifestError::InvalidShape;
        return false;
    }

    if (!readString(document, "profile_id", result.manifest.profileId) ||
        !isUuid(result.manifest.profileId) ||
        !readString(document, "device_id", result.manifest.deviceId) ||
        !isUuid(result.manifest.deviceId)) {
        error = ManifestError::InvalidShape;
        return false;
    }

    if (!readUnsigned(
            document,
            "version",
            1U,
            static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()),
            result.manifest.version)) {
        error = ManifestError::InvalidShape;
        return false;
    }

    std::string issuedAt;
    if (!readString(document, "issued_at", issuedAt)) {
        error = ManifestError::InvalidShape;
        return false;
    }
    const auto parsedIssuedAt = parseTimestamp(issuedAt);
    if (!parsedIssuedAt) {
        error = ManifestError::InvalidTimestamp;
        return false;
    }
    result.manifest.issuedAt = *parsedIssuedAt;

    if (schema == 1U) {
        std::string expiresAt;
        if (!readString(document, "expires_at", expiresAt)) {
            error = ManifestError::InvalidShape;
            return false;
        }
        const auto parsedExpiresAt = parseTimestamp(expiresAt);
        if (!parsedExpiresAt) {
            error = ManifestError::InvalidTimestamp;
            return false;
        }
        result.manifest.expiresAt = *parsedExpiresAt;
    } else {
        std::string refreshAfter;
        std::string notBefore;
        std::string notAfter;
        std::string offlineUsableUntil;
        std::string continueExistingUntil;
        std::uint64_t epoch = 0U;
        std::string bootSessionId;
        std::uint64_t bootElapsedMilliseconds = 0U;
        if (!readString(document, "refresh_after", refreshAfter) ||
            !readString(document, "not_before", notBefore) ||
            !readString(document, "not_after", notAfter) ||
            !readString(
                document, "offline_usable_until", offlineUsableUntil) ||
            !readString(
                document,
                "continue_existing_until",
                continueExistingUntil) ||
            !readUnsigned(
                document,
                "epoch",
                1U,
                static_cast<std::uint64_t>(
                    std::numeric_limits<std::int64_t>::max()),
                epoch) ||
            !readString(document, "boot_session_id", bootSessionId) ||
            !isValidManifestBootSessionId(bootSessionId) ||
            !readUnsigned(document, "boot_elapsed_milliseconds", 0U,
                (std::numeric_limits<std::uint64_t>::max)(),
                bootElapsedMilliseconds)) {
            error = ManifestError::InvalidShape;
            return false;
        }

        const auto parsedRefreshAfter = parseTimestamp(refreshAfter);
        const auto parsedNotBefore = parseTimestamp(notBefore);
        const auto parsedNotAfter = parseTimestamp(notAfter);
        const auto parsedOfflineUsableUntil =
            parseTimestamp(offlineUsableUntil);
        const auto parsedContinueExistingUntil =
            parseTimestamp(continueExistingUntil);
        if (!parsedRefreshAfter || !parsedNotBefore || !parsedNotAfter ||
            !parsedOfflineUsableUntil ||
            !parsedContinueExistingUntil) {
            error = ManifestError::InvalidTimestamp;
            return false;
        }
        result.manifest.validityV2 = ManifestValidityV2{
            .refreshAfter = *parsedRefreshAfter,
            .notBefore = *parsedNotBefore,
            .notAfter = *parsedNotAfter,
            .offlineUsableUntil = *parsedOfflineUsableUntil,
            .continueExistingUntil = *parsedContinueExistingUntil,
            .epoch = epoch,
            .bootSessionId = std::move(bootSessionId),
            .bootElapsedMilliseconds = bootElapsedMilliseconds,
        };
    }

    std::string minimumClientVersion;
    if (!readString(
            document, "min_client_version", minimumClientVersion)) {
        error = ManifestError::InvalidShape;
        return false;
    }
    const auto parsedMinimumVersion =
        parseSemanticVersion(minimumClientVersion);
    if (!parsedMinimumVersion) {
        error = ManifestError::InvalidShape;
        return false;
    }
    result.manifest.minimumClientVersion = *parsedMinimumVersion;

    std::string strategy;
    if (!readString(document, "strategy", strategy)) {
        error = ManifestError::InvalidShape;
        return false;
    }
    if (strategy == "auto") {
        result.manifest.strategy = ProfileStrategy::Auto;
    } else if (strategy == "stable") {
        result.manifest.strategy = ProfileStrategy::Stable;
    } else if (strategy == "manual") {
        result.manifest.strategy = ProfileStrategy::Manual;
    } else {
        error = ManifestError::InvalidShape;
        return false;
    }

    if (!parseExitPolicy(
            document.at("exit_policy"), result.manifest.exitPolicy, error) ||
        !parseFailoverPolicy(
            document.at("failover"), result.manifest.failover, error)) {
        return false;
    }

    const Json& candidates = document.at("candidates");
    if (!candidates.is_array() || candidates.size() < 2U ||
        candidates.size() > 40U) {
        error = ManifestError::InvalidCandidateCount;
        return false;
    }

    result.manifest.candidates.reserve(candidates.size());
    std::unordered_set<std::string> candidateIds;
    for (const auto& candidateJson : candidates) {
        ProfileCandidate candidate;
        if (!parseCandidate(candidateJson, candidate, error)) {
            return false;
        }
        if (!candidateIds.insert(candidate.id).second) {
            error = ManifestError::DuplicateCandidate;
            return false;
        }
        result.manifest.candidates.push_back(std::move(candidate));
    }

    return parseSignature(
        document.at("signature"),
        schema == 1U ? "devour-json-v1" : "devour-json-v2",
        result,
        error);
}

} // namespace

ManifestParseResult ManifestParser::parse(
    const std::string_view document,
    const std::size_t maxDocumentBytes,
    const int maxJsonDepth)
{
    if (document.size() > maxDocumentBytes) {
        return {.error = ManifestError::DocumentTooLarge};
    }
    if (maxJsonDepth < 0) {
        return {.error = ManifestError::NestingTooDeep};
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
        return {.error = ManifestError::DuplicateKey};
    } catch (const NestingDepthException&) {
        return {.error = ManifestError::NestingTooDeep};
    } catch (...) {
        return {.error = ManifestError::InvalidJson};
    }

    ParsedSignedManifest parsedManifest;
    ManifestError error = ManifestError::None;
    if (!parseManifest(parsedJson, parsedManifest, error)) {
        return {.error = error};
    }
    if (!hasAsciiOutsideServerDescriptions(parsedJson, "candidates")) {
        return {.error = ManifestError::InvalidShape};
    }

    parsedJson.erase("signature");
    try {
        parsedManifest.canonicalUnsignedPayload = parsedJson.dump(
            -1, ' ', false, Json::error_handler_t::strict);
    } catch (...) {
        return {.error = ManifestError::InvalidJson};
    }

    return {
        .parsed = std::move(parsedManifest),
        .error = ManifestError::None,
    };
}

} // namespace devour::profile
