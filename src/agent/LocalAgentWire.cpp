#include "agent/LocalAgentWire.h"
#include "agent/BoundedCborArray.h"
#include "agent/ProtocolDescriptor.h"
#include "agent/TrafficJournalWirePayload.h"

#include <nlohmann/json.hpp>
#include <openssl/evp.h>

#include <algorithm>
#include <cctype>
#include <limits>
#include <memory>
#include <span>
#include <stdexcept>
#include <string_view>
#include <unordered_set>
#include <utility>

namespace devour::agent {
namespace {

using Json = nlohmann::json;

constexpr std::uint64_t WireMessageClientHello = 0U;
constexpr std::uint64_t WireMessageServerHello = 1U;
constexpr std::uint64_t WireMessageClientFinish = 2U;
constexpr std::uint64_t WireMessageRequest = 3U;
constexpr std::uint64_t WireMessageResponse = 4U;
constexpr std::uint64_t WireMessageResponseAcknowledgement = 5U;
constexpr std::uint64_t
    WireMessageResponseAcknowledgementReceipt = 6U;
constexpr std::size_t MaximumRequestIdBytes = 36U;
constexpr std::size_t MaximumIdempotencyKeyBytes = 128U;
// Connect/Prepare can nest frame, payload, policy, routing extension, rule
// list, rule and matcher list. Include both rule arrays and the regular
// request envelope in the routing budget before allocating the JSON tree.
constexpr std::size_t MaximumFrameArrayDepth = 7U;
constexpr std::size_t MaximumFrameItems = std::max(
    5U + MaximumTrafficJournalPayloadItems,
    MaximumRoutingMatchersTotal + 5U * MaximumRoutingRules +
        3U * MaximumSplitTunnelPrefixes + MaximumSplitTunnelDomains +
        MaximumSplitTunnelExecutables + 4U * MaximumAgentCandidates + 100U);
constexpr std::string_view OpenVpnLanStatusTag = "openvpn_lan_status_v1";
constexpr std::string_view StandbyCapabilitiesTag =
    "standby_capabilities_v1";
constexpr std::string_view StandbyStatusTag = "standby_status_v1";
constexpr std::string_view StandbyResultTag = "standby_result_v1";
constexpr std::string_view StandbyHealthTag = "standby_health_v1";
constexpr std::string_view StandbyPromotionTag =
    "standby_promotion_v1";
constexpr std::string_view DiagnosticCapabilitiesTag = "diagnostic_capabilities_v1";
constexpr std::string_view DiagnosticJobTag = "diagnostic_job_v1";
constexpr std::string_view CounterHealthTag = "counter_health_v1";
constexpr std::string_view CounterHealthLivenessTag = "counter_health_v2";
constexpr std::string_view CounterHealthEgressTag = "counter_health_v3";
constexpr std::string_view CounterHealthNameRulesDnsTag = "counter_health_v4";
constexpr std::string_view NameRulesDnsRequestTag = "name_rules_dns_v1";
constexpr std::string_view StandbyHealthProofTag = "standby_health_v2";
constexpr std::string_view StandbyHealthAgeTag = "standby_health_v3";
constexpr std::string_view StandbyHealthErrorTag = "standby_health_v4";
constexpr std::string_view StandbyHealthKindTag = "standby_health_v5";
constexpr std::string_view StandbyProofAgeRequestTag = "standby_proof_age_v1";
constexpr std::string_view StandbyProofErrorRequestTag = "standby_proof_diagnostics_v1";
constexpr std::string_view StandbyProofKindRequestTag = "standby_proof_diagnostics_v2";

// The raw inline LAN profile exists only on the pinned local transport. Wipe
// the parser/encoder's temporary copy on every return, including rejection.
struct LanProfileJsonWiper {
    Json& message;
    ~LanProfileJsonWiper() {
        if (message.is_array() && message.size() == 5U &&
            message[4].is_array() && !message[4].empty() && message[4][0].is_binary()) {
            auto& bytes = message[4][0].get_binary();
            profile::secureWipe(std::span<std::uint8_t>(bytes.data(), bytes.size()));
        }
    }
};

[[nodiscard]] Json parseFrame(const LocalAgentWireBytes& frame)
{
    if (frame.size() > MaximumAgentRequestBytes ||
        !hasBoundedCborArray<MaximumFrameArrayDepth>(frame, MaximumFrameItems)) {
        return Json(Json::value_t::discarded);
    }
    return Json::from_cbor(frame, true, false);
}

[[nodiscard]] bool isExactArray(
    const Json& value,
    const std::size_t size) noexcept
{
    return value.is_array() && value.size() == size;
}

[[nodiscard]] bool readUnsigned(
    const Json& value,
    const std::uint64_t maximum,
    std::uint64_t& result)
{
    if (!value.is_number_unsigned()) {
        return false;
    }
    result = value.get<std::uint64_t>();
    return result <= maximum;
}

[[nodiscard]] bool readSigned(
    const Json& value,
    std::int64_t& result)
{
    if (value.is_number_unsigned()) {
        const auto number = value.get<std::uint64_t>();
        if (number >
            static_cast<std::uint64_t>(
                (std::numeric_limits<std::int64_t>::max)())) {
            return false;
        }
        result = static_cast<std::int64_t>(number);
        return true;
    }
    if (!value.is_number_integer()) {
        return false;
    }
    result = value.get<std::int64_t>();
    return true;
}

[[nodiscard]] bool readString(
    const Json& value,
    const std::size_t minimum,
    const std::size_t maximum,
    std::string& result)
{
    if (!value.is_string()) {
        return false;
    }
    const auto& text = value.get_ref<const std::string&>();
    if (text.size() < minimum || text.size() > maximum) return false;
    result = text;
    return true;
}

[[nodiscard]] bool readBinary(
    const Json& value,
    const std::size_t expected,
    LocalAgentNonce& result)
{
    if (!value.is_binary()) {
        return false;
    }
    const auto& binary = value.get_binary();
    if (binary.size() != expected) {
        return false;
    }
    std::ranges::copy(binary, result.begin());
    return true;
}

[[nodiscard]] bool isLowerToken(
    const std::string_view value,
    const std::size_t minimum,
    const std::size_t maximum,
    const std::string_view punctuation) noexcept
{
    if (value.size() < minimum || value.size() > maximum ||
        !((value.front() >= 'a' && value.front() <= 'z') ||
            (value.front() >= '0' && value.front() <= '9'))) {
        return false;
    }
    return std::ranges::all_of(
        value,
        [punctuation](const char character) {
            return (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9') ||
                punctuation.find(character) !=
                    std::string_view::npos;
        });
}

[[nodiscard]] bool isCanonicalUuid(
    const std::string_view value) noexcept
{
    if (value.size() != 36U || value[8] != '-' ||
        value[13] != '-' || value[18] != '-' ||
        value[23] != '-') {
        return false;
    }
    for (std::size_t index = 0; index < value.size(); ++index) {
        if (index == 8U || index == 13U || index == 18U ||
            index == 23U) {
            continue;
        }
        const char character = value[index];
        if (!((character >= '0' && character <= '9') ||
                (character >= 'a' && character <= 'f'))) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] bool decodeTransport(
    const Json& value,
    profile::CandidateTransport& transport)
{
    std::uint64_t code = 0;
    if (!readUnsigned(value, 3U, code)) {
        return false;
    }
    transport = static_cast<profile::CandidateTransport>(code);
    return true;
}

[[nodiscard]] std::uint64_t encodeTransport(
    const profile::CandidateTransport transport)
{
    return static_cast<std::uint64_t>(transport);
}

[[nodiscard]] bool decodeProbePolicy(
    const Json& value,
    AgentHealthProbePolicy& policy)
{
    std::uint64_t code = 0U;
    if (!readUnsigned(
            value,
            static_cast<std::uint64_t>(
                AgentHealthProbePolicy::
                    TunnelNativeHttps204ConnectivityOnly),
            code)) {
        return false;
    }
    // The bound above only caps the range; the wire must carry exactly a
    // known policy, never an unassigned value that happens to fit.
    if (!isKnownAgentHealthProbePolicy(
            static_cast<std::uint8_t>(code))) {
        return false;
    }
    policy = static_cast<AgentHealthProbePolicy>(code);
    return true;
}

[[nodiscard]] std::uint64_t encodeProbePolicy(
    const AgentHealthProbePolicy policy)
{
    return static_cast<std::uint64_t>(policy);
}

[[nodiscard]] Json encodeProfileValidity(
    const std::optional<AgentProfileValidity>& validity)
{
    if (!validity.has_value()) {
        return nullptr;
    }
    return Json::array({
        validity->issuedAtUnixSeconds,
        validity->refreshAfterUnixSeconds,
        validity->notBeforeUnixSeconds,
        validity->offlineUsableUntilUnixSeconds,
        validity->continueExistingUntilUnixSeconds,
        validity->notAfterUnixSeconds,
        validity->epoch,
        validity->bootSessionId,
        validity->bootElapsedMilliseconds,
    });
}

[[nodiscard]] bool decodeProfileValidity(
    const Json& value,
    std::optional<AgentProfileValidity>& validity)
{
    if (value.is_null()) {
        validity.reset();
        return true;
    }
    AgentProfileValidity decoded;
    constexpr auto Maximum =
        (std::numeric_limits<std::uint64_t>::max)();
    if (!isExactArray(value, 9U) ||
        !readUnsigned(value[0], Maximum, decoded.issuedAtUnixSeconds) ||
        !readUnsigned(value[1], Maximum, decoded.refreshAfterUnixSeconds) ||
        !readUnsigned(value[2], Maximum, decoded.notBeforeUnixSeconds) ||
        !readUnsigned(value[3], Maximum, decoded.offlineUsableUntilUnixSeconds) ||
        !readUnsigned(value[4], Maximum, decoded.continueExistingUntilUnixSeconds) ||
        !readUnsigned(value[5], Maximum, decoded.notAfterUnixSeconds) ||
        !readUnsigned(value[6], Maximum, decoded.epoch) ||
        !readString(value[7], 64U, 64U, decoded.bootSessionId) ||
        !readUnsigned(value[8], Maximum, decoded.bootElapsedMilliseconds) ||
        !isValidAgentProfileValidity(decoded)) {
        return false;
    }
    validity = decoded;
    return true;
}

[[nodiscard]] Json encodeStagePayload(
    const StageProfileRequest& request)
{
    Json candidates = Json::array();
    for (const AgentProfileCandidate& candidate :
         request.candidates) {
        candidates.push_back(Json::array({
            candidate.id,
            candidate.entryCode,
            candidate.faultDomain,
            candidate.protocol,
            candidate.priority,
            encodeTransport(candidate.transport),
            encodeProbePolicy(candidate.probePolicy),
            candidate.envelopeVersion,
            candidate.recipientKeyId,
            Json::binary(std::vector<std::uint8_t>(
                candidate.encryptedConfiguration.bytes().begin(),
                candidate.encryptedConfiguration.bytes().end())),
        }));
    }
    auto payload = Json::array({
        request.profileId,
        request.deviceId,
        request.manifestVersion,
        request.expectedExitRegion,
        request.connectGraceSeconds,
        std::move(candidates),
        encodeProfileValidity(request.validity),
    });
    if (request.operatorEgressProbe) {
        if (!isValidOperatorEgressProbe(*request.operatorEgressProbe))
            throw std::invalid_argument("invalid operator egress origin");
        payload.push_back(Json::array({request.operatorEgressProbe->origin,
            request.operatorEgressProbe->leafSha256, request.operatorEgressProbe->spkiSha256}));
    }
    if (request.localKeySource) {
        if (!isValidLocalKeyStage(request)) throw std::invalid_argument("invalid local key source");
        payload.push_back(nullptr);
        payload.push_back(Json::array({"local-key-pool-v1", request.localKeySource->serverId}));
    }
    return payload;
}

[[nodiscard]] bool decodeCandidate(
    const Json& value,
    AgentProfileCandidate& candidate)
{
    if (!isExactArray(value, 10U) ||
        !readString(value[0], 36U, 36U, candidate.id) ||
        !isCanonicalUuid(candidate.id) ||
        !readString(
            value[1], 2U, 32U, candidate.entryCode) ||
        !isLowerToken(
            candidate.entryCode, 2U, 32U, "_-") ||
        !readString(
            value[2], 1U, 64U, candidate.faultDomain) ||
        !isLowerToken(
            candidate.faultDomain, 1U, 64U, "._/-") ||
        !readString(
            value[3], 2U, 64U, candidate.protocol) ||
        !isLowerToken(
            candidate.protocol, 2U, 64U, "_-")) {
        return false;
    }

    std::uint64_t priority = 0;
    std::uint64_t envelopeVersion = 0;
    if (!readUnsigned(value[4], 1000U, priority) ||
        !decodeTransport(value[5], candidate.transport) ||
        !decodeProbePolicy(
            value[6], candidate.probePolicy) ||
        !readUnsigned(value[7], 1U, envelopeVersion) ||
        envelopeVersion != 1U ||
        !readString(
            value[8], 1U, 64U, candidate.recipientKeyId) ||
        !isLowerToken(
            candidate.recipientKeyId, 1U, 64U, "._-") ||
        !value[9].is_binary()) {
        return false;
    }

    auto& binary = value[9].get_binary();
    if (binary.empty() ||
        binary.size() > MaximumEnvelopeBytes) {
        return false;
    }
    candidate.priority = static_cast<std::uint32_t>(priority);
    candidate.envelopeVersion =
        static_cast<std::uint32_t>(envelopeVersion);
    candidate.encryptedConfiguration =
        profile::SecretBytes(std::move(binary));
    return true;
}

[[nodiscard]] bool decodeStagePayload(
    Json& value,
    StageProfileRequest& request)
{
    if ((!isExactArray(value, 7U) && !isExactArray(value, 8U) && !isExactArray(value, 9U)) ||
        !readString(
            value[0], 36U, 36U, request.profileId) ||
        !isCanonicalUuid(request.profileId) ||
        !readString(
             value[1], 36U, 36U, request.deviceId) ||
        !isCanonicalUuid(request.deviceId) ||
        !readString(
            value[3],
            2U,
            MaximumExitRegionBytes,
            request.expectedExitRegion) ||
        !isLowerToken(
            request.expectedExitRegion,
            2U,
            MaximumExitRegionBytes,
            "-")) {
        return false;
    }

    std::uint64_t manifestVersion = 0;
    std::uint64_t connectGraceSeconds = 0;
    if (!readUnsigned(
            value[2],
            (std::numeric_limits<std::uint64_t>::max)(),
            manifestVersion) ||
        manifestVersion == 0U ||
        !readUnsigned(
            value[4],
            MaximumConnectGraceSeconds,
            connectGraceSeconds) ||
        connectGraceSeconds < MinimumConnectGraceSeconds ||
        !value[5].is_array() ||
        value[5].size() < (value.size() == 9U ? 1U : 2U) ||
        value[5].size() > MaximumAgentCandidates ||
        !decodeProfileValidity(value[6], request.validity)) {
        return false;
    }
    request.manifestVersion = manifestVersion;
    request.connectGraceSeconds =
        static_cast<std::uint32_t>(connectGraceSeconds);
    if (value.size() == 8U) {
        OperatorEgressProbe probe;
        if (!isExactArray(value[7], 3U) || !readString(value[7][0], 9U, 1024U, probe.origin) ||
            !readString(value[7][1], 0U, 64U, probe.leafSha256) ||
            !readString(value[7][2], 0U, 64U, probe.spkiSha256) || !isValidOperatorEgressProbe(probe)) return false;
        request.operatorEgressProbe = std::move(probe);
    }
    if (value.size() == 9U) {
        LocalKeySource source;
        if (!value[7].is_null() || !isExactArray(value[8], 2U) ||
            !value[8][0].is_string() || value[8][0].get<std::string>() != "local-key-pool-v1" ||
            !readString(value[8][1], 36U, 36U, source.serverId) || !isCanonicalUuid(source.serverId)) return false;
        request.localKeySource = std::move(source);
    }
    request.candidates.reserve(value[5].size());

    std::unordered_set<std::string> candidateIds;
    std::string recipientKeyId;
    for (Json& candidateJson : value[5]) {
        AgentProfileCandidate candidate;
        if (!decodeCandidate(candidateJson, candidate) ||
            !candidateIds.insert(candidate.id).second) {
            return false;
        }
        if (recipientKeyId.empty()) {
            recipientKeyId = candidate.recipientKeyId;
        } else if (recipientKeyId != candidate.recipientKeyId) {
            return false;
        }
        request.candidates.push_back(std::move(candidate));
    }
    return !request.localKeySource || isValidLocalKeyStage(request);
}

[[nodiscard]] bool decodeContext(
    const Json& value,
    LocalAgentRequestContext& context)
{
    if (!isExactArray(value, 3U) ||
        !readString(
            value[0],
            MaximumRequestIdBytes,
            MaximumRequestIdBytes,
            context.requestId) ||
        !isCanonicalRequestId(context.requestId) ||
        !readSigned(value[1], context.deadlineUnixMilliseconds) ||
        !readString(
            value[2],
            0U,
            MaximumIdempotencyKeyBytes,
            context.idempotencyKey)) {
        return false;
    }
    return std::ranges::all_of(
        context.idempotencyKey,
        [](const char character) {
            return std::isalnum(
                       static_cast<unsigned char>(character)) != 0 ||
                character == '.' || character == '_' ||
                character == ':' || character == '-';
        });
}

[[nodiscard]] Json encodeContext(
    const LocalAgentRequestContext& context)
{
    return Json::array({
        context.requestId,
        context.deadlineUnixMilliseconds,
        context.idempotencyKey,
    });
}

[[nodiscard]] std::optional<LocalAgentError>
decodeError(const Json& value)
{
    std::uint64_t code = 0;
    if (!readUnsigned(
            value,
            static_cast<std::uint64_t>(
                LocalAgentError::RoutingRulesRollbackFailed),
            code)) {
        return std::nullopt;
    }
    return static_cast<LocalAgentError>(code);
}

[[nodiscard]] Json encodeCapabilities(
    const LocalAgentCapabilities& capabilities)
{
    const Json bootId = capabilities.profileBootId.has_value()
        ? Json(*capabilities.profileBootId) : Json(nullptr);
    const Json bootElapsed = capabilities.profileBootElapsedMilliseconds.has_value()
        ? Json(*capabilities.profileBootElapsedMilliseconds) : Json(nullptr);
    auto encoded = Json::array({
        capabilities.available,
        capabilities.protocolVersion,
        capabilities.maximumRequestBytes,
        capabilities.supportedProtocols,
        capabilities.sessionCommandsAvailable,
        capabilities.healthCommandAvailable,
        bootId,
        bootElapsed,
    });
    if (!capabilities.unavailableProtocols.empty()) {
        if (!isValidLocalAgentUnavailableProtocols(capabilities))
            throw std::invalid_argument("invalid unavailable protocol capabilities");
        auto descriptors = Json::array();
        for (const auto& item : capabilities.unavailableProtocols)
            descriptors.push_back(Json::array({item.protocol, item.reasonCode}));
        encoded.push_back(std::move(descriptors));
    }
    return encoded;
}

[[nodiscard]] bool decodeCapabilities(
    const Json& value,
    LocalAgentCapabilities& capabilities)
{
    if ((!isExactArray(value, 8U) && !isExactArray(value, 9U)) ||
        !value[0].is_boolean() ||
        !value[4].is_boolean() ||
        !value[5].is_boolean()) {
        return false;
    }
    capabilities.available = value[0].get<bool>();
    capabilities.sessionCommandsAvailable =
        value[4].get<bool>();
    capabilities.healthCommandAvailable =
        value[5].get<bool>();
    if (value[6].is_null() != value[7].is_null()) {
        return false;
    }
    if (!value[6].is_null()) {
        std::string bootId;
        std::uint64_t bootElapsed = 0U;
        if (!readString(value[6], 64U, 64U, bootId) ||
            !isValidProfileBootSessionId(bootId) ||
            !readUnsigned(value[7], (std::numeric_limits<std::uint64_t>::max)(), bootElapsed)) {
            return false;
        }
        capabilities.profileBootId = std::move(bootId);
        capabilities.profileBootElapsedMilliseconds = bootElapsed;
    }

    std::uint64_t protocolVersion = 0;
    std::uint64_t maximumRequestBytes = 0;
    if (!readUnsigned(
            value[1],
            (std::numeric_limits<std::uint32_t>::max)(),
            protocolVersion) ||
        !readUnsigned(
            value[2],
            MaximumAgentRequestBytes,
            maximumRequestBytes) ||
        !value[3].is_array() ||
        value[3].size() > MaximumAgentCandidates) {
        return false;
    }
    capabilities.protocolVersion =
        static_cast<std::uint32_t>(protocolVersion);
    capabilities.maximumRequestBytes =
        static_cast<std::size_t>(maximumRequestBytes);

    std::unordered_set<std::string> uniqueProtocols;
    for (const Json& protocolJson : value[3]) {
        std::string protocol;
        if (!readString(protocolJson, 2U, 64U, protocol) ||
            !isLowerToken(protocol, 2U, 64U, "_-") ||
            !uniqueProtocols.insert(protocol).second) {
            return false;
        }
        capabilities.supportedProtocols.push_back(
            std::move(protocol));
    }
    if (value.size() == 9U) {
        if (!value[8].is_array() || value[8].size() > protocolDescriptors().size()) return false;
        for (const auto& descriptor : value[8]) {
            LocalAgentUnavailableProtocol item;
            if (!isExactArray(descriptor, 2U) || !readString(descriptor[0], 2U, 64U, item.protocol) ||
                !readString(descriptor[1], 1U, MaximumAgentUnavailableReasonBytes, item.reasonCode)) return false;
            capabilities.unavailableProtocols.push_back(std::move(item));
        }
        if (!isValidLocalAgentUnavailableProtocols(capabilities)) return false;
    }
    return (!capabilities.sessionCommandsAvailable ||
            !capabilities.supportedProtocols.empty()) &&
        (!capabilities.healthCommandAvailable ||
            capabilities.sessionCommandsAvailable);
}

[[nodiscard]] Json encodeSessionSelection(
    const LocalAgentSessionSelection& selection)
{
    return Json::array({
        selection.profileId,
        selection.deviceId,
        selection.manifestVersion,
        selection.candidateId,
    });
}

[[nodiscard]] bool decodeSessionSelection(
    const Json& value,
    LocalAgentSessionSelection& selection)
{
    if (!isExactArray(value, 4U) ||
        !readString(
            value[0], 36U, 36U, selection.profileId) ||
        !isCanonicalUuid(selection.profileId) ||
        !readString(
            value[1], 36U, 36U, selection.deviceId) ||
        !isCanonicalUuid(selection.deviceId) ||
        !readString(
            value[3], 36U, 36U, selection.candidateId) ||
        !isCanonicalUuid(selection.candidateId)) {
        return false;
    }
    std::uint64_t manifestVersion = 0U;
    if (!readUnsigned(
            value[2],
            (std::numeric_limits<std::uint64_t>::max)(),
            manifestVersion) ||
        manifestVersion == 0U) {
        return false;
    }
    selection.manifestVersion = manifestVersion;
    return true;
}

[[nodiscard]] Json encodeConnectionSplitPolicy(const SplitTunnelPolicy& policy)
{
    if (!isValidSplitTunnelPolicy(policy)) throw std::invalid_argument("invalid connection split policy");
    Json prefixes = Json::array();
    for (const auto& prefix : policy.prefixes)
        prefixes.push_back(Json::array({prefix.address, prefix.length}));
    // Keep legacy Off/range-only Exclude byte shape unchanged. Domain Exclude
    // uses the explicit selector extension, which old decoders refuse rather
    // than silently dropping suffix authority.
    Json result = Json::array({static_cast<std::uint64_t>(policy.mode), std::move(prefixes)});
    Json ipv6 = Json::array();
    for (const auto& prefix : policy.ipv6Prefixes)
        ipv6.push_back(Json::array({Json::binary(std::vector<std::uint8_t>(prefix.address.begin(), prefix.address.end())), prefix.length}));
    if (policy.mode == SplitTunnelMode::Include || !policy.domains.empty()) {
        result.push_back(std::move(ipv6));
        result.push_back(policy.domains);
    }
    if (policy.applicationsMode != SplitTunnelMode::Off)
        result.push_back(Json::array({"applications_v1", static_cast<std::uint64_t>(policy.applicationsMode), policy.executables}));
    // A legacy decoder refuses unsupported policy combinations instead of
    // connecting without the user's rules or application selectors.
    if (policy.routingRulesEnabled) {
        Json rules = Json::array();
        for (const auto& rule : policy.routingRules) {
            auto encoded = Json::array({static_cast<std::uint64_t>(rule.action), rule.domains, rule.ips});
            if (rule.network != RoutingRuleNetwork::Any) encoded.push_back(static_cast<std::uint64_t>(rule.network));
            rules.push_back(std::move(encoded));
        }
        result.push_back(Json::array({"routing_rules_v1", static_cast<std::uint64_t>(policy.routingFinal), std::move(rules)}));
    }
    return result;
}

[[nodiscard]] bool decodeRoutingRulesExtension(const Json& extension, SplitTunnelPolicy& policy)
{
    std::uint64_t final = 0U;
    if (!isExactArray(extension, 3U) || extension[0] != "routing_rules_v1" ||
        !readUnsigned(extension[1], static_cast<std::uint64_t>(RoutingRuleAction::Block), final) ||
        !extension[2].is_array() || extension[2].size() > MaximumRoutingRules) return false;
    policy.routingRulesEnabled = true;
    policy.routingFinal = static_cast<RoutingRuleAction>(final);
    policy.routingRules.reserve(extension[2].size());
    std::size_t total = 0U;
    for (const auto& encoded : extension[2]) {
        std::uint64_t action = 0U;
        std::uint64_t network = static_cast<std::uint64_t>(RoutingRuleNetwork::Any);
        if ((!isExactArray(encoded, 3U) && !isExactArray(encoded, 4U)) ||
            !readUnsigned(encoded[0], static_cast<std::uint64_t>(RoutingRuleAction::Block), action) ||
            !encoded[1].is_array() || !encoded[2].is_array() ||
            encoded[1].size() + encoded[2].size() > MaximumRoutingRuleMatchers ||
            (encoded.size() == 4U &&
                !readUnsigned(encoded[3], static_cast<std::uint64_t>(RoutingRuleNetwork::Udp), network))) return false;
        total += encoded[1].size() + encoded[2].size();
        if (total > MaximumRoutingMatchersTotal) return false;
        RoutingRule rule{.action = static_cast<RoutingRuleAction>(action),
            .network = static_cast<RoutingRuleNetwork>(network)};
        rule.domains.reserve(encoded[1].size());
        rule.ips.reserve(encoded[2].size());
        for (const auto& matcher : encoded[1]) {
            std::string decoded;
            if (!readString(matcher, 1U, MaximumRoutingMatcherBytes, decoded)) return false;
            rule.domains.push_back(std::move(decoded));
        }
        for (const auto& matcher : encoded[2]) {
            std::string decoded;
            if (!readString(matcher, 1U, 64U, decoded)) return false;
            rule.ips.push_back(std::move(decoded));
        }
        policy.routingRules.push_back(std::move(rule));
    }
    return true;
}

[[nodiscard]] bool decodeConnectionSplitPolicy(const Json& value, SplitTunnelPolicy& policy)
{
    std::uint64_t mode = 0U;
    if (!value.is_array() || value.size() < 2U || value.size() > 6U ||
        !readUnsigned(value[0], static_cast<std::uint64_t>(SplitTunnelMode::Include), mode) ||
        !value[1].is_array() || value[1].size() > MaximumSplitTunnelPrefixes) return false;
    const bool domainExtension = mode == static_cast<std::uint64_t>(SplitTunnelMode::Include) ||
        (mode == static_cast<std::uint64_t>(SplitTunnelMode::Exclude) && value.size() >= 4U &&
            value[2].is_array() && (value[2].empty() || !value[2][0].is_string()));
    const std::size_t legacySize = domainExtension ? 4U : 2U;
    // Up to two tagged extensions follow: applications_v1, then routing_rules_v1.
    if (value.size() < legacySize || value.size() > legacySize + 2U) return false;
    policy = {.mode = static_cast<SplitTunnelMode>(mode)};
    for (const auto& prefix : value[1]) {
        std::uint64_t address = 0U, length = 0U;
        if (!isExactArray(prefix, 2U) || !readUnsigned(prefix[0], 0xffffffffULL, address) ||
            !readUnsigned(prefix[1], 32U, length)) return false;
        policy.prefixes.push_back({static_cast<std::uint32_t>(address), static_cast<std::uint8_t>(length)});
    }
    if (domainExtension) {
        if (!value[2].is_array() || value[2].size() > MaximumSplitTunnelPrefixes ||
            !value[3].is_array() || value[3].size() > MaximumSplitTunnelDomains ||
            value[1].size() + value[2].size() + value[3].size() > MaximumSplitTunnelPrefixes) return false;
        for (const auto& prefix : value[2]) {
            std::uint64_t length = 0U;
            if (!isExactArray(prefix, 2U) || !prefix[0].is_binary() || prefix[0].get_binary().size() != 16U ||
                !readUnsigned(prefix[1], 128U, length)) return false;
            SplitTunnelIpv6Prefix decoded{.length = static_cast<std::uint8_t>(length)};
            std::copy(prefix[0].get_binary().begin(), prefix[0].get_binary().end(), decoded.address.begin());
            policy.ipv6Prefixes.push_back(decoded);
        }
        for (const auto& domain : value[3]) {
            std::string decoded;
            if (!readString(domain, 1U, MaximumSplitTunnelDomainBytes, decoded)) return false;
            policy.domains.push_back(std::move(decoded));
        }
        if (policy.mode == SplitTunnelMode::Exclude && policy.domains.empty()) return false;
    }
    std::size_t next = legacySize;
    if (next < value.size() && isExactArray(value[next], 3U) && value[next][0] == "applications_v1") {
        const auto& applications = value[next++];
        std::uint64_t applicationMode = 0U;
        if (!isExactArray(applications, 3U) || applications[0] != "applications_v1" ||
            !readUnsigned(applications[1], static_cast<std::uint64_t>(SplitTunnelMode::Include), applicationMode) ||
            applicationMode == static_cast<std::uint64_t>(SplitTunnelMode::Off) ||
            !applications[2].is_array() || applications[2].size() > MaximumSplitTunnelExecutables) return false;
        policy.applicationsMode = static_cast<SplitTunnelMode>(applicationMode);
        for (const auto& path : applications[2]) {
            std::string decoded;
            if (!readString(path, 1U, MaximumSplitTunnelExecutableBytes, decoded)) return false;
            policy.executables.push_back(std::move(decoded));
        }
    }
    if (next < value.size()) {
        if (!decodeRoutingRulesExtension(value[next++], policy)) return false;
    }
    if (next != value.size()) return false;
    return isValidSplitTunnelPolicy(policy);
}

[[nodiscard]] bool decodeConnectionPayload(const Json& value, const std::string_view tag,
    LocalAgentSessionSelection& selection, SplitTunnelPolicy& policy)
{
    policy = {}; // Legacy v6 requests never inherit a previous caller's policy.
    if (isExactArray(value, 3U))
        return value[0].is_string() && value[0].get<std::string>() == tag &&
            decodeSessionSelection(value[1], selection) && decodeConnectionSplitPolicy(value[2], policy);
    return decodeSessionSelection(value, selection);
}

[[nodiscard]] Json encodeSessionResult(
    const LocalAgentSessionResult& result)
{
    Json selection = nullptr;
    if (result.selection.has_value()) {
        selection =
            encodeSessionSelection(*result.selection);
    }
    return Json::array({
        "session",
        static_cast<std::uint64_t>(result.state),
        static_cast<std::uint64_t>(result.sessionError),
        result.adapterErrorCode,
        std::move(selection),
    });
}

[[nodiscard]] Json encodeTunnelRoute(const LocalAgentTunnelRoute& route)
{
    return Json::array({encodeSessionSelection(route.selection), route.interfaceId,
        route.sourceAddresses, route.dnsServers});
}

[[nodiscard]] bool decodeTunnelRoute(const Json& value, LocalAgentTunnelRoute& route)
{
    if (!isExactArray(value, 4U) || !decodeSessionSelection(value[0], route.selection) ||
        !readUnsigned(value[1], (std::numeric_limits<std::uint64_t>::max)(), route.interfaceId)) {
        return false;
    }
    const auto readAddresses = [](const Json& addresses, std::vector<std::string>& result) {
        if (!addresses.is_array() || addresses.empty() ||
            addresses.size() > MaximumTunnelRouteAddresses) return false;
        for (const auto& value : addresses) {
            std::string address;
            if (!readString(value, 1U, MaximumTunnelRouteAddressBytes, address)) return false;
            result.push_back(std::move(address));
        }
        return true;
    };
    return readAddresses(value[2], route.sourceAddresses) &&
        readAddresses(value[3], route.dnsServers) && isValidLocalAgentTunnelRoute(route);
}

[[nodiscard]] bool decodeSessionResult(
    const Json& value,
    LocalAgentSessionResult& result)
{
    if (!isExactArray(value, 5U) ||
        !value[0].is_string() ||
        value[0].get_ref<const std::string&>() != "session") {
        return false;
    }
    std::uint64_t state = 0U;
    std::uint64_t sessionError = 0U;
    if (!readUnsigned(
            value[1],
            static_cast<std::uint64_t>(
                LocalAgentConnectionState::
                    CleanupRequired),
            state) ||
        state <
            static_cast<std::uint64_t>(
                LocalAgentConnectionState::Disconnected) ||
        !readUnsigned(
            value[2],
            static_cast<std::uint64_t>(
                LocalAgentSessionError::
                    ClockUntrusted),
            sessionError) ||
        !readString(
            value[3],
            0U,
            64U,
            result.adapterErrorCode) ||
        (!result.adapterErrorCode.empty() &&
         !isLowerToken(
             result.adapterErrorCode, 1U, 64U, "_"))) {
        return false;
    }
    result.state =
        static_cast<LocalAgentConnectionState>(state);
    result.sessionError =
        static_cast<LocalAgentSessionError>(sessionError);
    if (result.sessionError ==
            LocalAgentSessionError::None &&
        !result.adapterErrorCode.empty()) {
        return false;
    }
    if (result.state ==
            LocalAgentConnectionState::Connected &&
        result.sessionError !=
            LocalAgentSessionError::None) {
        return false;
    }
    if (result.sessionError ==
            LocalAgentSessionError::
                ConnectDeadlineExceeded &&
        (result.state !=
             LocalAgentConnectionState::Disconnected ||
         !result.adapterErrorCode.empty())) {
        return false;
    }
    if (value[4].is_null()) {
        return result.state ==
            LocalAgentConnectionState::Disconnected;
    }
    LocalAgentSessionSelection selection;
    if (!decodeSessionSelection(value[4], selection) ||
        result.state ==
            LocalAgentConnectionState::Disconnected) {
        return false;
    }
    result.selection.emplace(std::move(selection));
    return true;
}

[[nodiscard]] Json encodeHealthResult(
    const LocalAgentHealthResult& result, const bool includeDiagnostic = false)
{
    if (!result.snapshot.has_value()) {
        return Json::array({
            "health",
            static_cast<std::uint64_t>(result.sessionError),
            result.adapterErrorCode,
            nullptr,
            false,
            false,
            false,
            false,
            false,
            true,
            0U,
            0U,
        });
    }
    return Json::array({
        "health",
        static_cast<std::uint64_t>(result.sessionError),
        !includeDiagnostic && result.adapterErrorCode == "egress_probe_failed"
            ? std::string{} : result.adapterErrorCode,
        encodeSessionSelection(result.snapshot->selection),
        result.snapshot->engineHealthy,
        result.snapshot->nativeAuthenticated,
        result.snapshot->rxObserved,
        result.snapshot->dnsHealthy,
        result.snapshot->egressProbeHealthy,
        result.snapshot->hardFailure,
        result.snapshot->rxBytes,
        result.snapshot->txBytes,
    });
}

[[nodiscard]] Json encodeTrafficCounterIdentity(
    const traffic::TrafficCounterIdentity& identity)
{
    return Json::array({
        static_cast<std::uint64_t>(
            traffic::trafficCounterProvenanceCode(
                identity.provenance)),
        Json::binary(std::vector<std::uint8_t>(
            identity.epoch.begin(), identity.epoch.end())),
    });
}

[[nodiscard]] bool decodeTrafficCounterIdentity(
    const Json& value,
    traffic::TrafficCounterIdentity& identity)
{
    std::uint64_t provenance = 0U;
    traffic::TrafficCounterEpoch epoch{};
    if (!isExactArray(value, 2U) ||
        !readUnsigned(
            value[0],
            traffic::trafficCounterProvenanceCode(
                traffic::TrafficCounterProvenance::InterfaceProcess),
            provenance) ||
        !readBinary(value[1], traffic::TrafficCounterEpochBytes, epoch)) {
        return false;
    }
    const auto decoded = traffic::trafficCounterProvenanceFromCode(
        static_cast<std::uint8_t>(provenance));
    if (!decoded.has_value()) {
        return false;
    }
    identity = traffic::TrafficCounterIdentity{
        .provenance = *decoded,
        .epoch = epoch,
    };
    return identity.provenance !=
        traffic::TrafficCounterProvenance::Unavailable ||
        traffic::isZeroTrafficCounterEpoch(identity.epoch);
}

[[nodiscard]] Json encodeCounterHealthResult(
    const LocalAgentHealthResult& result, const bool includeEgressProof = false,
    const bool includeNameRulesDnsState = false)
{
    const auto identity = result.snapshot.has_value()
        ? result.snapshot->counterIdentity
        : traffic::TrafficCounterIdentity{};
    if (includeEgressProof && result.snapshot) {
        auto payload = Json::array({includeNameRulesDnsState ? CounterHealthNameRulesDnsTag : CounterHealthEgressTag,
            encodeHealthResult(result, true),
            encodeTrafficCounterIdentity(identity),
            Json::array({result.snapshot->peerStatisticsAvailable,
                result.snapshot->handshakeAgeBucket, result.snapshot->probeFresh}),
            result.snapshot->actualExitRegion});
        if (includeNameRulesDnsState) {
            payload.push_back(static_cast<std::uint8_t>(result.snapshot->nameRulesDnsState));
        }
        return payload;
    }
    if (result.snapshot && (!result.snapshot->peerStatisticsAvailable ||
            result.snapshot->handshakeAgeBucket != 0U || result.snapshot->probeFresh)) {
        return Json::array({
            CounterHealthLivenessTag, encodeHealthResult(result),
            encodeTrafficCounterIdentity(identity),
            Json::array({result.snapshot->peerStatisticsAvailable,
                result.snapshot->handshakeAgeBucket, result.snapshot->probeFresh}),
        });
    }
    return Json::array({
        CounterHealthTag,
        encodeHealthResult(result),
        encodeTrafficCounterIdentity(identity),
    });
}

[[nodiscard]] bool decodeHealthResult(const Json& value, LocalAgentHealthResult& result);

[[nodiscard]] bool decodeCounterHealthResult(
    const Json& value,
    LocalAgentHealthResult& result,
    const bool allowNameRulesDnsState = false)
{
    const bool withNameRulesDns = allowNameRulesDnsState && isExactArray(value, 6U) && value[0].is_string() &&
        value[0].get_ref<const std::string&>() == CounterHealthNameRulesDnsTag;
    const bool withEgress = withNameRulesDns || (isExactArray(value, 5U) && value[0].is_string() &&
        value[0].get_ref<const std::string&>() == CounterHealthEgressTag);
    const bool withLiveness = withEgress || (isExactArray(value, 4U) && value[0].is_string() &&
        value[0].get_ref<const std::string&>() == CounterHealthLivenessTag);
    if ((!withLiveness && !isExactArray(value, 3U)) ||
        !value[0].is_string() ||
        (!withLiveness && value[0].get_ref<const std::string&>() != CounterHealthTag) ||
        !decodeHealthResult(value[1], result)) {
        return false;
    }
    traffic::TrafficCounterIdentity identity;
    if (!decodeTrafficCounterIdentity(value[2], identity)) {
        return false;
    }
    if (result.snapshot.has_value()) {
        result.snapshot->counterIdentity = identity;
    } else if (identity.provenance !=
            traffic::TrafficCounterProvenance::Unavailable ||
        !traffic::isZeroTrafficCounterEpoch(identity.epoch)) {
        return false;
    }
    if (withLiveness) {
        std::uint64_t bucket = 0U;
        if (!result.snapshot || !isExactArray(value[3], 3U) ||
            !value[3][0].is_boolean() || !readUnsigned(value[3][1], 4U, bucket) ||
            !value[3][2].is_boolean()) return false;
        auto& snapshot = *result.snapshot;
        snapshot.peerStatisticsAvailable = value[3][0].get<bool>();
        snapshot.handshakeAgeBucket = static_cast<std::uint8_t>(bucket);
        snapshot.probeFresh = value[3][2].get<bool>();
        // A successful recent probe can precede a native hard failure. Carry
        // both observations; the hard verdict still has priority downstream.
        if (snapshot.probeFresh && (!snapshot.dnsHealthy || !snapshot.egressProbeHealthy)) return false;
    }
    if (withEgress) {
        auto& snapshot = *result.snapshot;
        if (!readString(value[4], 0U, 2U, snapshot.actualExitRegion) ||
            (!snapshot.actualExitRegion.empty() && (snapshot.actualExitRegion.size() != 2U ||
                !std::ranges::all_of(snapshot.actualExitRegion, [](const char c) { return c >= 'a' && c <= 'z'; }) || !snapshot.probeFresh ||
                !snapshot.dnsHealthy || !snapshot.egressProbeHealthy))) return false;
    }
    if (withNameRulesDns) {
        std::uint64_t state = 0U;
        if (!readUnsigned(value[5], static_cast<std::uint8_t>(LocalAgentNameRulesDnsState::ProtectedDnsUnavailable), state)) {
            return false;
        }
        result.snapshot->nameRulesDnsState = static_cast<LocalAgentNameRulesDnsState>(state);
    }
    return true;
}

[[nodiscard]] bool decodeHealthResult(
    const Json& value,
    LocalAgentHealthResult& result)
{
    if (!isExactArray(value, 12U) ||
        !value[0].is_string() ||
        value[0].get_ref<const std::string&>() != "health") {
        return false;
    }
    std::uint64_t sessionError = 0U;
    std::uint64_t rxBytes = 0U;
    std::uint64_t txBytes = 0U;
    if (!readUnsigned(
            value[1],
            static_cast<std::uint64_t>(
                LocalAgentSessionError::
                    ClockUntrusted),
            sessionError) ||
        !readString(
            value[2], 0U, 64U, result.adapterErrorCode) ||
        (!result.adapterErrorCode.empty() &&
            !isLowerToken(
                result.adapterErrorCode, 1U, 64U, "_")) ||
        !value[4].is_boolean() ||
        !value[5].is_boolean() ||
        !value[6].is_boolean() ||
        !value[7].is_boolean() ||
        !value[8].is_boolean() ||
        !value[9].is_boolean() ||
        !readUnsigned(
            value[10],
            (std::numeric_limits<std::uint64_t>::max)(),
            rxBytes) ||
        !readUnsigned(
            value[11],
            (std::numeric_limits<std::uint64_t>::max)(),
            txBytes)) {
        return false;
    }
    result.sessionError =
        static_cast<LocalAgentSessionError>(sessionError);
    const bool engineHealthy = value[4].get<bool>();
    const bool nativeAuthenticated = value[5].get<bool>();
    const bool rxObserved = value[6].get<bool>();
    const bool dnsHealthy = value[7].get<bool>();
    const bool egressProbeHealthy = value[8].get<bool>();
    const bool hardFailure = value[9].get<bool>();
    if (result.sessionError != LocalAgentSessionError::None) {
        return value[3].is_null() &&
            !engineHealthy && !nativeAuthenticated &&
            !rxObserved && !dnsHealthy &&
            !egressProbeHealthy && hardFailure &&
            rxBytes == 0U && txBytes == 0U;
    }
    // The existing fixed category can accompany native health as a separate
    // diagnostic. No new wire fields, arbitrary text or probe-derived native
    // authority are accepted; proof freshness still requires both checks.
    const bool diagnosticFailure = result.adapterErrorCode == "egress_probe_failed" &&
        engineHealthy && !hardFailure && (!dnsHealthy || !egressProbeHealthy);
    if ((!result.adapterErrorCode.empty() && !diagnosticFailure) ||
        value[3].is_null() ||
        (hardFailure && engineHealthy) ||
        rxObserved != (rxBytes != 0U)) {
        return false;
    }
    LocalAgentSessionSelection selection;
    if (!decodeSessionSelection(value[3], selection)) {
        return false;
    }
    result.snapshot =
        LocalAgentHealthSnapshot{
            .selection = std::move(selection),
            .engineHealthy = engineHealthy,
            .nativeAuthenticated =
                nativeAuthenticated,
            .rxObserved = rxObserved,
            .dnsHealthy = dnsHealthy,
            .egressProbeHealthy =
                egressProbeHealthy,
            .hardFailure = hardFailure,
            .rxBytes = rxBytes,
            .txBytes = txBytes,
        };
    return true;
}

[[nodiscard]] Json encodeTunnelIdentity(
    const LocalAgentTunnelIdentity& identity)
{
    return Json::array({
        encodeSessionSelection(identity.selection),
        identity.generation,
        identity.interfaceId == 0U
            ? Json(nullptr)
            : Json(identity.interfaceId),
    });
}

[[nodiscard]] bool decodeTunnelIdentity(
    const Json& value,
    LocalAgentTunnelIdentity& identity,
    const bool requireInterfaceId)
{
    if (!isExactArray(value, 3U) ||
        !decodeSessionSelection(value[0], identity.selection) ||
        !readUnsigned(
            value[1],
            (std::numeric_limits<std::uint64_t>::max)(),
            identity.generation)) {
        return false;
    }
    if (value[2].is_null()) {
        identity.interfaceId = 0U;
    } else if (!readUnsigned(
                   value[2],
                   (std::numeric_limits<std::uint64_t>::max)(),
                   identity.interfaceId)) {
        return false;
    }
    return isValidLocalAgentTunnelIdentity(
        identity, requireInterfaceId);
}

[[nodiscard]] Json encodeStandbyStatus(
    const LocalAgentStandbyStatus& status)
{
    return Json::array({
        StandbyStatusTag,
        static_cast<std::uint64_t>(status.state),
        status.active.has_value()
            ? encodeTunnelIdentity(*status.active)
            : Json(nullptr),
        status.reserve.has_value()
            ? encodeTunnelIdentity(*status.reserve)
            : Json(nullptr),
        status.detailCode,
    });
}

[[nodiscard]] bool decodeStandbyStatus(
    const Json& value,
    LocalAgentStandbyStatus& status)
{
    if (!isExactArray(value, 5U) ||
        !value[0].is_string() ||
        value[0].get_ref<const std::string&>() !=
            StandbyStatusTag) {
        return false;
    }
    std::uint64_t state = 0U;
    if (!readUnsigned(
            value[1],
            static_cast<std::uint64_t>(
                LocalAgentStandbyState::ProtectedTerminal),
            state) ||
        !isKnownLocalAgentStandbyState(
            static_cast<std::uint8_t>(state)) ||
        !readString(
            value[4], 0U, 64U, status.detailCode) ||
        (!status.detailCode.empty() &&
            !isLowerToken(status.detailCode, 1U, 64U, "_"))) {
        return false;
    }
    status.state = static_cast<LocalAgentStandbyState>(state);
    if (!value[2].is_null()) {
        LocalAgentTunnelIdentity active;
        if (!decodeTunnelIdentity(value[2], active, false)) {
            return false;
        }
        status.active.emplace(std::move(active));
    }
    if (!value[3].is_null()) {
        LocalAgentTunnelIdentity reserve;
        if (!decodeTunnelIdentity(value[3], reserve, false)) {
            return false;
        }
        status.reserve.emplace(std::move(reserve));
    }
    if (status.state == LocalAgentStandbyState::Unavailable ||
        status.state == LocalAgentStandbyState::Empty) {
        return !status.reserve.has_value();
    }
    if (status.state == LocalAgentStandbyState::Ready) {
        if (!status.reserve.has_value() ||
            !isValidLocalAgentTunnelIdentity(
                *status.reserve, true)) {
            return false;
        }
        if (status.active.has_value()) {
            return isCompatibleLocalAgentPromotionIdentityPair(
                *status.active, *status.reserve);
        }
        return true;
    }
    if (status.state == LocalAgentStandbyState::Promoting) {
        return status.active.has_value() &&
            status.reserve.has_value() &&
            isCompatibleLocalAgentPromotionIdentityPair(
                *status.active, *status.reserve);
    }
    return true;
}

[[nodiscard]] bool validAdapterErrorCode(
    const std::string& value) noexcept
{
    return value.empty() || isLowerToken(value, 1U, 64U, "_");
}

[[nodiscard]] Json encodeStandbyCapabilities(
    const LocalAgentStandbyCapabilities& capabilities)
{
    Json result = Json::array({
        StandbyCapabilitiesTag,
        capabilities.extensionVersion,
        capabilities.prepareCommandAvailable,
        capabilities.healthCommandAvailable,
        capabilities.promoteCommandAvailable,
        capabilities.dropCommandAvailable,
        capabilities.asynchronousPrepare,
        capabilities.wireGuardReserveAvailable,
        capabilities.activeAwgWireGuardReserveAvailable,
        capabilities.maximumReserveTunnels,
    });
    if (capabilities.extensionVersion == 2U) {
        Json pairs = Json::array();
        for (const auto& pair : capabilities.protocolPairs) {
            pairs.push_back(Json::array({pair.activeProtocol, pair.reserveProtocol}));
        }
        result.push_back(std::move(pairs));
    }
    return result;
}

[[nodiscard]] bool decodeStandbyCapabilities(
    const Json& value,
    LocalAgentStandbyCapabilities& capabilities)
{
    std::uint64_t extensionVersion = 0U;
    std::uint64_t maximumReserveTunnels = 0U;
    if ((!isExactArray(value, 10U) && !isExactArray(value, 11U)) ||
        !value[0].is_string() ||
        value[0].get_ref<const std::string&>() !=
            StandbyCapabilitiesTag ||
        !readUnsigned(value[1], 2U, extensionVersion) || extensionVersion == 0U ||
        (extensionVersion == 1U ? value.size() != 10U : value.size() != 11U) ||
        !value[2].is_boolean() ||
        !value[3].is_boolean() ||
        !value[4].is_boolean() ||
        !value[5].is_boolean() ||
        !value[6].is_boolean() ||
        !value[7].is_boolean() ||
        !value[8].is_boolean() ||
        !readUnsigned(value[9], 2U, maximumReserveTunnels)) {
        return false;
    }
    capabilities.extensionVersion =
        static_cast<std::uint32_t>(extensionVersion);
    capabilities.prepareCommandAvailable = value[2].get<bool>();
    capabilities.healthCommandAvailable = value[3].get<bool>();
    capabilities.promoteCommandAvailable = value[4].get<bool>();
    capabilities.dropCommandAvailable = value[5].get<bool>();
    capabilities.asynchronousPrepare = value[6].get<bool>();
    capabilities.wireGuardReserveAvailable = value[7].get<bool>();
    capabilities.activeAwgWireGuardReserveAvailable =
        value[8].get<bool>();
    capabilities.maximumReserveTunnels =
        static_cast<std::uint8_t>(maximumReserveTunnels);
    capabilities.available =
        capabilities.prepareCommandAvailable ||
        capabilities.healthCommandAvailable ||
        capabilities.promoteCommandAvailable ||
        capabilities.dropCommandAvailable;
    if (extensionVersion == 2U) {
        const auto protocolCount = protocolDescriptors().size();
        if (!value[10].is_array() || value[10].size() > protocolCount * protocolCount) return false;
        capabilities.protocolPairs.clear();
        std::unordered_set<std::string> seen;
        for (const auto& item : value[10]) {
            LocalAgentStandbyProtocolPair pair;
            if (!isExactArray(item, 2U) ||
                !readString(item[0], 2U, 64U, pair.activeProtocol) ||
                !readString(item[1], 2U, 64U, pair.reserveProtocol) ||
                findProtocolDescriptor(pair.activeProtocol) == nullptr ||
                findProtocolDescriptor(pair.reserveProtocol) == nullptr ||
                !seen.insert(pair.activeProtocol + ":" + pair.reserveProtocol).second) return false;
            capabilities.protocolPairs.push_back(std::move(pair));
        }
        if (!capabilities.available) {
            return maximumReserveTunnels == 0U && capabilities.protocolPairs.empty() &&
                !capabilities.wireGuardReserveAvailable && !capabilities.activeAwgWireGuardReserveAvailable;
        }
        return maximumReserveTunnels == 1U && !capabilities.protocolPairs.empty() &&
            capabilities.prepareCommandAvailable && capabilities.healthCommandAvailable &&
            capabilities.promoteCommandAvailable && capabilities.dropCommandAvailable &&
            (!capabilities.wireGuardReserveAvailable || localAgentStandbyPairSupported(capabilities, "wg_adaptive", "wg_adaptive")) &&
            (!capabilities.activeAwgWireGuardReserveAvailable || localAgentStandbyPairSupported(capabilities, "amneziawg", "wg_adaptive"));
    }
    return (!capabilities.available &&
               maximumReserveTunnels == 0U) ||
        (capabilities.wireGuardReserveAvailable &&
            maximumReserveTunnels > 0U);
}

[[nodiscard]] Json encodeStandbyResult(
    const LocalAgentStandbyResult& result)
{
    return Json::array({
        StandbyResultTag,
        static_cast<std::uint64_t>(result.sessionError),
        result.adapterErrorCode,
        encodeStandbyStatus(result.status),
    });
}

[[nodiscard]] bool decodeStandbyResult(
    const Json& value,
    LocalAgentStandbyResult& result)
{
    std::uint64_t sessionError = 0U;
    if (!isExactArray(value, 4U) ||
        !value[0].is_string() ||
        value[0].get_ref<const std::string&>() !=
            StandbyResultTag ||
        !readUnsigned(
            value[1],
            static_cast<std::uint64_t>(
                LocalAgentSessionError::ClockUntrusted),
            sessionError) ||
        !readString(
            value[2], 0U, 64U, result.adapterErrorCode) ||
        !validAdapterErrorCode(result.adapterErrorCode) ||
        !decodeStandbyStatus(value[3], result.status)) {
        return false;
    }
    result.sessionError =
        static_cast<LocalAgentSessionError>(sessionError);
    if (result.sessionError == LocalAgentSessionError::None) {
        return result.adapterErrorCode.empty();
    }
    return true;
}

[[nodiscard]] Json encodeStandbyHealthResult(
    const LocalAgentStandbyHealthResult& result, const bool includeEgressProof,
    const LocalAgentStandbyProofDetails details)
{
    using Details = LocalAgentStandbyProofDetails;
    Json health = nullptr;
    if (result.reserveHealth.has_value()) {
        LocalAgentHealthResult nested{
            .snapshot = result.reserveHealth,
        };
        health = (includeEgressProof || details != Details::None)
            ? encodeCounterHealthResult(nested, true) : encodeHealthResult(nested);
    }
    auto value = Json::array({
        details == Details::Kind ? StandbyHealthKindTag :
            details == Details::Diagnostics ? StandbyHealthErrorTag :
            details == Details::Age ? StandbyHealthAgeTag :
            includeEgressProof ? StandbyHealthProofTag : StandbyHealthTag,
        static_cast<std::uint64_t>(result.sessionError),
        result.adapterErrorCode,
        encodeStandbyStatus(result.status),
        std::move(health),
    });
    if (details != Details::None) {
        value.push_back(result.reserveHealth && result.reserveHealth->probeAgeMilliseconds
            ? Json(*result.reserveHealth->probeAgeMilliseconds) : Json(nullptr));
    }
    if (details == Details::Diagnostics || details == Details::Kind)
        value.push_back(result.reserveHealth ? result.reserveHealth->lastProofError : 0U);
    if (details == Details::Kind)
        value.push_back(static_cast<std::uint64_t>(result.reserveHealth
            ? result.reserveHealth->proofKind : EgressProofKind::None));
    return value;
}

[[nodiscard]] bool decodeStandbyHealthResult(
    const Json& value,
    LocalAgentStandbyHealthResult& result)
{
    std::uint64_t sessionError = 0U;
    const bool withKind = isExactArray(value, 8U) && value[0].is_string() &&
        value[0].get_ref<const std::string&>() == StandbyHealthKindTag;
    const bool withError = withKind || (isExactArray(value, 7U) && value[0].is_string() &&
        value[0].get_ref<const std::string&>() == StandbyHealthErrorTag);
    const bool withAge = withError || (isExactArray(value, 6U) && value[0].is_string() &&
        value[0].get_ref<const std::string&>() == StandbyHealthAgeTag);
    if ((!withAge && !isExactArray(value, 5U)) ||
        !value[0].is_string() ||
        (!withAge && value[0].get_ref<const std::string&>() != StandbyHealthTag &&
         value[0].get_ref<const std::string&>() != StandbyHealthProofTag) ||
        !readUnsigned(
            value[1],
            static_cast<std::uint64_t>(
                LocalAgentSessionError::ClockUntrusted),
            sessionError) ||
        !readString(
            value[2], 0U, 64U, result.adapterErrorCode) ||
        !validAdapterErrorCode(result.adapterErrorCode) ||
        !decodeStandbyStatus(value[3], result.status)) {
        return false;
    }
    result.sessionError =
        static_cast<LocalAgentSessionError>(sessionError);
    if (!value[4].is_null()) {
        LocalAgentHealthResult nested;
        const bool proof = withAge || value[0].get_ref<const std::string&>() == StandbyHealthProofTag;
        if (!(proof ? decodeCounterHealthResult(value[4], nested) : decodeHealthResult(value[4], nested)) ||
            !nested.snapshot.has_value()) {
            return false;
        }
        result.reserveHealth = std::move(nested.snapshot);
    }
    if (withAge && !value[5].is_null()) {
        std::uint64_t age = 0U;
        if (!result.reserveHealth || !readUnsigned(value[5], UINT32_MAX, age)) return false;
        result.reserveHealth->probeAgeMilliseconds = static_cast<std::uint32_t>(age);
    }
    if (withError) {
        std::uint64_t proofError = 0U;
        if (!readUnsigned(value[6], UINT32_MAX, proofError) || (proofError && !result.reserveHealth))
            return false;
        if (result.reserveHealth) result.reserveHealth->lastProofError = static_cast<std::uint32_t>(proofError);
    }
    if (withKind) {
        std::uint64_t kind = 0U;
        if (!readUnsigned(value[7], static_cast<std::uint64_t>(EgressProofKind::BoundUdpDns), kind) ||
            (kind != 0U && (!result.reserveHealth || !result.reserveHealth->probeAgeMilliseconds)))
            return false;
        if (result.reserveHealth) result.reserveHealth->proofKind = static_cast<EgressProofKind>(kind);
    }
    if (result.sessionError == LocalAgentSessionError::None) {
        return result.adapterErrorCode.empty();
    }
    return true;
}

[[nodiscard]] Json encodePromotionResult(
    const LocalAgentPromotionResult& result)
{
    return Json::array({
        StandbyPromotionTag,
        static_cast<std::uint64_t>(result.sessionError),
        result.adapterErrorCode,
        encodeStandbyStatus(result.status),
        result.promoted,
        result.oldActiveRetained,
        result.protectedTerminal,
        result.rollbackAttempted,
        result.rollbackSucceeded,
    });
}

[[nodiscard]] bool decodePromotionResult(
    const Json& value,
    LocalAgentPromotionResult& result)
{
    std::uint64_t sessionError = 0U;
    if (!isExactArray(value, 9U) ||
        !value[0].is_string() ||
        value[0].get_ref<const std::string&>() !=
            StandbyPromotionTag ||
        !readUnsigned(
            value[1],
            static_cast<std::uint64_t>(
                LocalAgentSessionError::ClockUntrusted),
            sessionError) ||
        !readString(
            value[2], 0U, 64U, result.adapterErrorCode) ||
        !validAdapterErrorCode(result.adapterErrorCode) ||
        !decodeStandbyStatus(value[3], result.status) ||
        !value[4].is_boolean() || !value[5].is_boolean() ||
        !value[6].is_boolean() || !value[7].is_boolean() ||
        !value[8].is_boolean()) {
        return false;
    }
    result.sessionError =
        static_cast<LocalAgentSessionError>(sessionError);
    result.promoted = value[4].get<bool>();
    result.oldActiveRetained = value[5].get<bool>();
    result.protectedTerminal = value[6].get<bool>();
    result.rollbackAttempted = value[7].get<bool>();
    result.rollbackSucceeded = value[8].get<bool>();
    if (result.sessionError == LocalAgentSessionError::None) {
        return result.adapterErrorCode.empty() && result.promoted &&
            !result.oldActiveRetained &&
            !result.protectedTerminal &&
            !result.rollbackAttempted &&
            !result.rollbackSucceeded;
    }
    if (result.rollbackSucceeded && !result.rollbackAttempted) {
        return false;
    }
    return !result.promoted ||
        result.protectedTerminal || result.rollbackAttempted;
}

[[nodiscard]] Json encodeDiagnosticCapabilities(const ConnectionDiagnosticCapabilities& capabilities)
{
    if (!isValidConnectionDiagnosticCapabilities(capabilities)) throw std::invalid_argument("invalid diagnostic capabilities");
    return Json::array({DiagnosticCapabilitiesTag, capabilities.available, capabilities.version,
        capabilities.supportedStageMask, capabilities.supportedProtocolMask, capabilities.maximumTotalMilliseconds,
        capabilities.maximumStageMilliseconds, capabilities.cancellable, capabilities.maximumConcurrentJobs});
}

[[nodiscard]] bool decodeDiagnosticCapabilities(const Json& value, ConnectionDiagnosticCapabilities& capabilities)
{
    std::uint64_t version = 0U, stageMask = 0U, protocolMask = 0U, total = 0U, stage = 0U, concurrency = 0U;
    if (!isExactArray(value, 9U) || !value[0].is_string() || value[0].get_ref<const std::string&>() != DiagnosticCapabilitiesTag ||
        !value[1].is_boolean() || !readUnsigned(value[2], 255U, version) || !readUnsigned(value[3], 255U, stageMask) ||
        !readUnsigned(value[4], 255U, protocolMask) || !readUnsigned(value[5], 65535U, total) ||
        !readUnsigned(value[6], 65535U, stage) || !value[7].is_boolean() || !readUnsigned(value[8], 255U, concurrency)) return false;
    capabilities = {.available = value[1].get<bool>(), .version = static_cast<std::uint8_t>(version),
        .supportedStageMask = static_cast<std::uint8_t>(stageMask), .supportedProtocolMask = static_cast<std::uint8_t>(protocolMask),
        .maximumTotalMilliseconds = static_cast<std::uint16_t>(total), .maximumStageMilliseconds = static_cast<std::uint16_t>(stage),
        .cancellable = value[7].get<bool>(), .maximumConcurrentJobs = static_cast<std::uint8_t>(concurrency)};
    return isValidConnectionDiagnosticCapabilities(capabilities);
}

[[nodiscard]] Json encodeDiagnosticTimestamp(const std::optional<std::int64_t>& timestamp)
{ return timestamp ? Json(*timestamp) : Json(nullptr); }

[[nodiscard]] bool decodeDiagnosticTimestamp(const Json& value, std::optional<std::int64_t>& timestamp)
{
    if (value.is_null()) { timestamp.reset(); return true; }
    std::int64_t exact = 0;
    if (!readSigned(value, exact) || exact < 0) return false;
    timestamp = exact;
    return true;
}

[[nodiscard]] Json encodeDiagnosticStatus(const ConnectionDiagnosticJobStatus& status)
{
    Json stages = Json::array();
    for (const auto& stage : status.stages) stages.push_back(Json::array({static_cast<std::uint8_t>(stage.stage),
        static_cast<std::uint8_t>(stage.outcome), static_cast<std::uint8_t>(stage.reason), stage.durationMilliseconds,
        encodeDiagnosticTimestamp(stage.startedSteadyNanoseconds), encodeDiagnosticTimestamp(stage.completedSteadyNanoseconds)}));
    return Json::array({status.job, status.revision, static_cast<std::uint8_t>(status.state),
        static_cast<std::uint8_t>(status.protocol), status.elapsedMilliseconds, std::move(stages), status.draining,
        static_cast<std::uint8_t>(status.timingProvenance), encodeDiagnosticTimestamp(status.startedSteadyNanoseconds),
        encodeDiagnosticTimestamp(status.completedSteadyNanoseconds)});
}

[[nodiscard]] bool decodeDiagnosticStatus(const Json& value, ConnectionDiagnosticJobStatus& status)
{
    std::uint64_t revision = 0U, state = 0U, protocol = 0U, elapsed = 0U, timing = 0U;
    if (!isExactArray(value, 10U) || !readString(value[0], 36U, 36U, status.job) ||
        !readUnsigned(value[1], (std::numeric_limits<std::uint32_t>::max)(), revision) ||
        !readUnsigned(value[2], static_cast<std::uint8_t>(DiagnosticJobState::TimedOut), state) ||
        !readUnsigned(value[3], static_cast<std::uint8_t>(DiagnosticProtocol::AmneziaWireGuard), protocol) ||
        !readUnsigned(value[4], ConnectionDiagnosticTotalBudgetMilliseconds, elapsed) || !isExactArray(value[5], 4U) ||
        !value[6].is_boolean() || !readUnsigned(value[7], static_cast<std::uint8_t>(ConnectionDiagnosticTimingProvenance::WindowsQpcSteadyNanoseconds), timing) ||
        !decodeDiagnosticTimestamp(value[8], status.startedSteadyNanoseconds) ||
        !decodeDiagnosticTimestamp(value[9], status.completedSteadyNanoseconds)) return false;
    status.revision = static_cast<std::uint32_t>(revision);
    status.state = static_cast<DiagnosticJobState>(state);
    status.protocol = static_cast<DiagnosticProtocol>(protocol);
    status.elapsedMilliseconds = static_cast<std::uint32_t>(elapsed);
    status.draining = value[6].get<bool>();
    status.timingProvenance = static_cast<ConnectionDiagnosticTimingProvenance>(timing);
    for (std::size_t index = 0U; index < status.stages.size(); ++index) {
        const auto& item = value[5][index];
        auto& stage = status.stages[index];
        std::uint64_t code = 0U, outcome = 0U, reason = 0U, duration = 0U;
        if (!isExactArray(item, 6U) || !readUnsigned(item[0], 3U, code) ||
            !readUnsigned(item[1], static_cast<std::uint8_t>(ConnectionDiagnosticOutcome::Cancelled), outcome) ||
            !readUnsigned(item[2], static_cast<std::uint8_t>(ConnectionDiagnosticReason::DrainPending), reason) ||
            !readUnsigned(item[3], ConnectionDiagnosticStageBudgetMilliseconds, duration) ||
            !decodeDiagnosticTimestamp(item[4], stage.startedSteadyNanoseconds) ||
            !decodeDiagnosticTimestamp(item[5], stage.completedSteadyNanoseconds)) return false;
        stage.stage = static_cast<ConnectionDiagnosticStage>(code);
        stage.outcome = static_cast<ConnectionDiagnosticOutcome>(outcome);
        stage.reason = static_cast<ConnectionDiagnosticReason>(reason);
        stage.durationMilliseconds = static_cast<std::uint32_t>(duration);
    }
    return isValidConnectionDiagnosticJobStatus(status);
}

[[nodiscard]] Json encodeDiagnosticJob(const ConnectionDiagnosticJobResult& result)
{
    if (!isValidConnectionDiagnosticJobResult(result)) throw std::invalid_argument("invalid diagnostic job result");
    return Json::array({DiagnosticJobTag, static_cast<std::uint8_t>(result.error),
        result.status ? encodeDiagnosticStatus(*result.status) : Json(nullptr)});
}

[[nodiscard]] bool decodeDiagnosticJob(const Json& value, ConnectionDiagnosticJobResult& result)
{
    std::uint64_t error = 0U;
    if (!isExactArray(value, 3U) || !value[0].is_string() || value[0].get_ref<const std::string&>() != DiagnosticJobTag ||
        !readUnsigned(value[1], static_cast<std::uint8_t>(ConnectionDiagnosticError::Stopping), error)) return false;
    result.error = static_cast<ConnectionDiagnosticError>(error);
    if (!value[2].is_null()) {
        result.status.emplace();
        if (!decodeDiagnosticStatus(value[2], *result.status)) return false;
    }
    return isValidConnectionDiagnosticJobResult(result);
}

[[nodiscard]] Json encodeEncryptionIdentity(
    const AgentEncryptionIdentity& identity)
{
    return Json::array({
        identity.keyId,
        Json::binary(std::vector<std::uint8_t>(
            identity.publicKey.begin(),
            identity.publicKey.end())),
    });
}

[[nodiscard]] bool decodeEncryptionIdentity(
    const Json& value,
    AgentEncryptionIdentity& identity)
{
    if (!isExactArray(value, 2U) ||
        !readString(value[0], 1U, 64U, identity.keyId) ||
        !value[1].is_binary()) {
        return false;
    }
    const auto& publicKey = value[1].get_binary();
    if (publicKey.size() != identity.publicKey.size()) {
        return false;
    }
    std::ranges::copy(
        publicKey, identity.publicKey.begin());
    return isValidAgentEncryptionIdentity(identity);
}

[[nodiscard]] LocalAgentWireBytes toCbor(const Json& value)
{
    return Json::to_cbor(value);
}

[[nodiscard]] Json encodeProtectionGeneration(const protection::Generation& generation)
{
    return Json::array({Json::binary(std::vector<std::uint8_t>(generation.machineSessionId.begin(),
        generation.machineSessionId.end())), generation.value});
}

[[nodiscard]] bool decodeProtectionGeneration(const Json& value, protection::Generation& generation)
{
    if (!isExactArray(value, 2U) || !value[0].is_binary() || value[0].get_binary().size() != 16U ||
        !readUnsigned(value[1], (std::numeric_limits<std::uint64_t>::max)(), generation.value)) return false;
    std::ranges::copy(value[0].get_binary(), generation.machineSessionId.begin());
    return true;
}

[[nodiscard]] Json encodeProtectionSnapshot(const ProtectionSnapshot& snapshot)
{
    if (!validProtectionSnapshot(snapshot)) throw std::invalid_argument("invalid protection snapshot");
    const auto& c = snapshot.capabilities;
    auto encoded = Json::array({"protection_status_v2", snapshot.available, static_cast<std::uint64_t>(snapshot.mode),
        static_cast<std::uint64_t>(snapshot.phase), encodeProtectionGeneration(snapshot.generation),
        Json::array({c.status, c.mode, c.normalPause, c.strictPause, c.ownerReattach, c.guardedEngineAvailable}),
        static_cast<std::uint64_t>(snapshot.observed), snapshot.remainingPauseSeconds,
        snapshot.profileExpired, snapshot.lanRestoreRequired, static_cast<std::uint64_t>(snapshot.error)});
    // Status without an owner-Stop watermark retains its legacy shape. The
    // watermark follows the optional reconnect receipt, using a null receipt
    // placeholder when these independent authorities are reported separately.
    const bool stopCleanup = snapshot.ownerStopCleanup != OwnerStopCleanup::None;
    if (snapshot.normalRequestReleased || snapshot.reconnectEpoch || snapshot.lastOwnerStop || snapshot.explicitStartAuthority || stopCleanup)
        encoded.push_back(snapshot.normalRequestReleased);
    if (snapshot.reconnectEpoch || snapshot.lastOwnerStop || snapshot.explicitStartAuthority)
        encoded.push_back(snapshot.reconnectEpoch ? encodeProtectionGeneration(*snapshot.reconnectEpoch) : Json(nullptr));
    if (snapshot.lastOwnerStop || snapshot.explicitStartAuthority)
        encoded.push_back(snapshot.lastOwnerStop ? encodeProtectionGeneration(*snapshot.lastOwnerStop) : Json(nullptr));
    if (snapshot.explicitStartAuthority || stopCleanup)
        encoded.push_back(snapshot.explicitStartAuthority ? encodeProtectionGeneration(*snapshot.explicitStartAuthority) : Json(nullptr));
    if (stopCleanup) encoded.push_back(static_cast<std::uint64_t>(snapshot.ownerStopCleanup));
    return encoded;
}

[[nodiscard]] bool decodeProtectionSnapshot(const Json& value, ProtectionSnapshot& snapshot)
{
    std::uint64_t mode{}, phase{}, observed{}, remaining{}, error{};
    if (!value.is_array() || value.size() < 11U || value.size() > 16U || !value[0].is_string() || value[0] != "protection_status_v2" ||
        (value.size() >= 12U && !value[11].is_boolean()) ||
        !value[1].is_boolean() || !value[8].is_boolean() || !value[9].is_boolean() ||
        !readUnsigned(value[2], static_cast<std::uint64_t>(protection::ProtectionMode::NoBlocking), mode) || !readUnsigned(value[3], 10U, phase) ||
        !decodeProtectionGeneration(value[4], snapshot.generation) || !isExactArray(value[5], 6U) ||
        !readUnsigned(value[6], 3U, observed) || !readUnsigned(value[7], 3600U, remaining) ||
        !readUnsigned(value[10], static_cast<std::uint64_t>(protection::ProtectionError::Overflow), error)) return false;
    for (const auto& flag : value[5]) if (!flag.is_boolean()) return false;
    snapshot.available = value[1].get<bool>(); snapshot.mode = static_cast<protection::ProtectionMode>(mode);
    snapshot.phase = static_cast<protection::ProtectionPhase>(phase);
    snapshot.capabilities = {.status = value[5][0].get<bool>(), .mode = value[5][1].get<bool>(),
        .normalPause = value[5][2].get<bool>(), .strictPause = value[5][3].get<bool>(),
        .ownerReattach = value[5][4].get<bool>(), .guardedEngineAvailable = value[5][5].get<bool>()};
    snapshot.observed = static_cast<ProtectionObservation>(observed);
    snapshot.remainingPauseSeconds = static_cast<std::uint32_t>(remaining);
    snapshot.profileExpired = value[8].get<bool>(); snapshot.lanRestoreRequired = value[9].get<bool>();
    snapshot.error = static_cast<protection::ProtectionError>(error);
    snapshot.normalRequestReleased = value.size() >= 12U && value[11].get<bool>();
    if (value.size() >= 13U && (value.size() == 13U || !value[12].is_null())) {
        protection::Generation epoch;
        if (!decodeProtectionGeneration(value[12], epoch)) return false;
        snapshot.reconnectEpoch = epoch;
    }
    if (value.size() >= 14U && (value.size() == 14U || !value[13].is_null())) {
        protection::Generation stop;
        if (!decodeProtectionGeneration(value[13], stop)) return false;
        snapshot.lastOwnerStop = stop;
    }
    if (value.size() >= 15U && (value.size() == 15U || !value[14].is_null())) {
        protection::Generation authority;
        if (!decodeProtectionGeneration(value[14], authority)) return false;
        snapshot.explicitStartAuthority = authority;
    }
    if (value.size() == 16U) {
        std::uint64_t cleanup{};
        if (!readUnsigned(value[15], static_cast<std::uint64_t>(OwnerStopCleanup::EmergencySweepFailed), cleanup) || cleanup == 0U)
            return false;
        snapshot.ownerStopCleanup = static_cast<OwnerStopCleanup>(cleanup);
    }
    return validProtectionSnapshot(snapshot);
}

} // namespace

LocalAgentWireBytes encodeClientHello(
    const LocalAgentNonce& nonce)
{
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageClientHello,
        Json::binary(std::vector<std::uint8_t>(
            nonce.begin(), nonce.end())),
    }));
}

LocalAgentDecodeResult<LocalAgentNonce> decodeClientHello(
    const LocalAgentWireBytes& frame)
{
    const Json value = parseFrame(frame);
    std::uint64_t protocolVersion = 0;
    std::uint64_t message = 0;
    LocalAgentNonce nonce{};
    if (!isExactArray(value, 3U) ||
        !readUnsigned(
            value[0],
            (std::numeric_limits<std::uint32_t>::max)(),
            protocolVersion) ||
        protocolVersion != LocalAgentProtocolVersion ||
        !readUnsigned(
            value[1],
            WireMessageResponseAcknowledgementReceipt,
            message) ||
        message != WireMessageClientHello ||
        !readBinary(value[2], LocalAgentNonceBytes, nonce)) {
        return {};
    }
    return {
        .value = nonce,
        .error = LocalAgentError::None,
    };
}

LocalAgentWireBytes encodeServerHello(
    const LocalAgentNonce& clientNonce,
    const LocalAgentNonce& serverNonce)
{
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageServerHello,
        Json::binary(std::vector<std::uint8_t>(
            clientNonce.begin(), clientNonce.end())),
        Json::binary(std::vector<std::uint8_t>(
            serverNonce.begin(), serverNonce.end())),
    }));
}

LocalAgentDecodeResult<LocalAgentServerHello> decodeServerHello(
    const LocalAgentWireBytes& frame)
{
    const Json value = parseFrame(frame);
    std::uint64_t protocolVersion = 0;
    std::uint64_t message = 0;
    LocalAgentServerHello hello;
    if (!isExactArray(value, 4U) ||
        !readUnsigned(
            value[0],
            (std::numeric_limits<std::uint32_t>::max)(),
            protocolVersion) ||
        protocolVersion != LocalAgentProtocolVersion ||
        !readUnsigned(
            value[1],
            WireMessageResponseAcknowledgementReceipt,
            message) ||
        message != WireMessageServerHello ||
        !readBinary(
            value[2],
            LocalAgentNonceBytes,
            hello.echoedClientNonce) ||
        !readBinary(
            value[3],
            LocalAgentNonceBytes,
            hello.serverNonce)) {
        return {};
    }
    return {
        .value = hello,
        .error = LocalAgentError::None,
    };
}

LocalAgentWireBytes encodeClientFinish(
    const LocalAgentNonce& serverNonce)
{
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageClientFinish,
        Json::binary(std::vector<std::uint8_t>(
            serverNonce.begin(), serverNonce.end())),
    }));
}

LocalAgentDecodeResult<LocalAgentNonce> decodeClientFinish(
    const LocalAgentWireBytes& frame)
{
    const Json value = parseFrame(frame);
    std::uint64_t protocolVersion = 0;
    std::uint64_t message = 0;
    LocalAgentNonce nonce{};
    if (!isExactArray(value, 3U) ||
        !readUnsigned(
            value[0],
            (std::numeric_limits<std::uint32_t>::max)(),
            protocolVersion) ||
        protocolVersion != LocalAgentProtocolVersion ||
        !readUnsigned(
            value[1],
            WireMessageResponseAcknowledgementReceipt,
            message) ||
        message != WireMessageClientFinish ||
        !readBinary(value[2], LocalAgentNonceBytes, nonce)) {
        return {};
    }
    return {
        .value = nonce,
        .error = LocalAgentError::None,
    };
}

LocalAgentWireBytes encodeCapabilitiesRequest(
    const LocalAgentRequestContext& context)
{
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageRequest,
        static_cast<std::uint64_t>(
            LocalAgentCommand::Capabilities),
        encodeContext(context),
        nullptr,
    }));
}

LocalAgentWireBytes encodeEncryptionIdentityRequest(
    const LocalAgentRequestContext& context)
{
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageRequest,
        static_cast<std::uint64_t>(
            LocalAgentCommand::EncryptionIdentity),
        encodeContext(context),
        nullptr,
    }));
}

LocalAgentWireBytes encodeStageProfileRequest(
    const LocalAgentRequestContext& context,
    const StageProfileRequest& request)
{
    if (request.localKeySource) throw std::invalid_argument("local source requires explicit admission");
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageRequest,
        static_cast<std::uint64_t>(
            LocalAgentCommand::StageProfile),
        encodeContext(context),
        encodeStagePayload(request),
    }));
}

LocalAgentWireBytes encodeStageLocalKeysRequest(
    const LocalAgentRequestContext& context, const StageProfileRequest& request)
{
    if (!isValidLocalKeyStage(request)) throw std::invalid_argument("invalid local key source");
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::StageLocalKeys), encodeContext(context), encodeStagePayload(request)}));
}

LocalAgentWireBytes encodeConnectSessionRequest(
    const LocalAgentRequestContext& context,
    const LocalAgentSessionSelection& selection)
{
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageRequest,
        static_cast<std::uint64_t>(
            LocalAgentCommand::ConnectSession),
        encodeContext(context),
        encodeSessionSelection(selection),
    }));
}

LocalAgentWireBytes encodeConnectSessionRequest(const LocalAgentRequestContext& context,
    const LocalAgentSessionSelection& selection, const SplitTunnelPolicy& policy,
    const std::optional<protection::Generation> connectAuthority)
{
    if (connectAuthority && (protection::isZeroSessionId(connectAuthority->machineSessionId) ||
        connectAuthority->value == 0U)) throw std::invalid_argument("invalid connect authority");
    auto payload = Json::array({"connect_policy_v1", encodeSessionSelection(selection), encodeConnectionSplitPolicy(policy)});
    if (connectAuthority) payload.push_back(encodeProtectionGeneration(*connectAuthority));
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::ConnectSession), encodeContext(context),
        std::move(payload)}));
}

LocalAgentWireBytes encodeLinuxProtectedConnectSessionRequest(const LocalAgentRequestContext& context,
    const LocalAgentSessionSelection& selection, const SplitTunnelPolicy& policy)
{
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::ConnectSession), encodeContext(context),
        Json::array({"linux_protected_connect_v1", encodeSessionSelection(selection),
            encodeConnectionSplitPolicy(policy)})}));
}

LocalAgentWireBytes encodeDisconnectSessionRequest(
    const LocalAgentRequestContext& context)
{
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageRequest,
        static_cast<std::uint64_t>(
            LocalAgentCommand::DisconnectSession),
        encodeContext(context),
        nullptr,
    }));
}

LocalAgentWireBytes encodeCancelConnectRequest(const LocalAgentRequestContext& context)
{
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::CancelConnect), encodeContext(context), nullptr}));
}

LocalAgentWireBytes encodeSessionStatusRequest(
    const LocalAgentRequestContext& context)
{
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageRequest,
        static_cast<std::uint64_t>(
            LocalAgentCommand::SessionStatus),
        encodeContext(context),
        nullptr,
    }));
}

LocalAgentWireBytes encodeReleaseProtectionRequest(
    const LocalAgentRequestContext& context)
{
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageRequest,
        static_cast<std::uint64_t>(
            LocalAgentCommand::ReleaseProtection),
        encodeContext(context),
        nullptr,
    }));
}

LocalAgentWireBytes encodeSplitTunnelCapabilitiesRequest(const LocalAgentRequestContext& context)
{
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::SplitTunnelCapabilities), encodeContext(context), nullptr}));
}

LocalAgentWireBytes encodeLiveRoutingRulesCapabilitiesRequest(const LocalAgentRequestContext& context)
{
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::LiveRoutingRulesCapabilities), encodeContext(context), nullptr}));
}

LocalAgentWireBytes encodeLiveApplicationPolicyCapabilitiesRequest(const LocalAgentRequestContext& context)
{
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::LiveApplicationPolicyCapabilities), encodeContext(context), nullptr}));
}

LocalAgentWireBytes encodeApplicationSplitTunnelCapabilitiesRequest(const LocalAgentRequestContext& context)
{
    return encodeApplicationSplitTunnelCapabilitiesRequest(context, false);
}

LocalAgentWireBytes encodeApplicationSplitTunnelCapabilitiesRequest(
    const LocalAgentRequestContext& context, const bool includeProtocols)
{
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::ApplicationSplitTunnelCapabilities), encodeContext(context),
        includeProtocols ? Json::array({"application_split_protocols_v1"}) : Json(nullptr)}));
}

LocalAgentWireBytes encodeTrafficJournalRequest(const LocalAgentRequestContext& context, const TrafficJournalQuery& query)
{
    if (!context.idempotencyKey.empty()) throw std::invalid_argument("traffic journal read is not idempotent");
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::TrafficJournal), encodeContext(context),
        Json::array({query.since, query.setEnabled ? Json(*query.setEnabled) : Json(nullptr)})}));
}

LocalAgentWireBytes encodeSetDiagnosticsLoggingRequest(const LocalAgentRequestContext& context, const bool enabled)
{
    if (!context.idempotencyKey.empty()) throw std::invalid_argument("diagnostics switch takes no operation key");
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::SetDiagnosticsLogging), encodeContext(context), enabled}));
}

LocalAgentWireBytes encodeEraseDiagnosticLogRequest(const LocalAgentRequestContext& context)
{
    if (!context.idempotencyKey.empty()) throw std::invalid_argument("diagnostics switch takes no operation key");
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::SetDiagnosticsLogging), encodeContext(context),
        Json::array({"erase_v1"})}));
}

LocalAgentWireBytes encodeGetTunnelRouteRequest(
    const LocalAgentRequestContext& context)
{
    return toCbor(Json::array({
        LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::GetTunnelRoute),
        encodeContext(context), nullptr,
    }));
}

LocalAgentWireBytes encodeSessionHealthRequest(
    const LocalAgentRequestContext& context)
{
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageRequest,
        static_cast<std::uint64_t>(
            LocalAgentCommand::SessionHealth),
        encodeContext(context),
        nullptr,
    }));
}

LocalAgentWireBytes encodeCounterHealthRequest(
    const LocalAgentRequestContext& context)
{
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageRequest,
        static_cast<std::uint64_t>(
            LocalAgentCommand::CounterHealth),
        encodeContext(context),
        nullptr,
    }));
}

LocalAgentWireBytes encodeEgressProofRequest(
    const LocalAgentRequestContext& context, const LocalAgentCommand command)
{
    if (command != LocalAgentCommand::EgressProofCapabilities && command != LocalAgentCommand::EgressHealth &&
        command != LocalAgentCommand::StandbyHealthProof) throw std::invalid_argument("invalid proof command");
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(command), encodeContext(context), nullptr}));
}

LocalAgentWireBytes encodeEgressHealthWithNameRulesDnsRequest(const LocalAgentRequestContext& context)
{
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::EgressHealth), encodeContext(context),
        Json::array({NameRulesDnsRequestTag})}));
}

LocalAgentWireBytes encodeStandbyProofRequest(
    const LocalAgentRequestContext& context, const LocalAgentTunnelIdentity* refreshIdentity,
    const LocalAgentStandbyProofDetails details)
{
    using Details = LocalAgentStandbyProofDetails;
    if (details == Details::None) return encodeEgressProofRequest(context, LocalAgentCommand::StandbyHealthProof);
    const auto tag = details == Details::Kind ? StandbyProofKindRequestTag :
        details == Details::Diagnostics ? StandbyProofErrorRequestTag : StandbyProofAgeRequestTag;
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::StandbyHealthProof), encodeContext(context),
        Json::array({tag, refreshIdentity ? encodeTunnelIdentity(*refreshIdentity) : Json(nullptr)})}));
}

LocalAgentWireBytes encodeConnectOpenVpnLanRequest(
    const LocalAgentRequestContext& context, const OpenVpnLanConnectRequest& request)
{
    Json message = Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::ConnectOpenVpnLan), encodeContext(context), nullptr});
    const LanProfileJsonWiper wipe{message};
    // Build in place: initializer-list JSON construction would copy the secret.
    message[4] = Json::array();
    message[4].push_back(Json::binary(std::vector<std::uint8_t>(
        request.profile.bytes().begin(), request.profile.bytes().end())));
    message[4].push_back(request.routesText);
    message[4].push_back(request.serverNameOverride);
    return toCbor(message);
}

LocalAgentWireBytes encodeDisconnectOpenVpnLanRequest(const LocalAgentRequestContext& context)
{
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::DisconnectOpenVpnLan), encodeContext(context), nullptr}));
}

LocalAgentWireBytes encodeOpenVpnLanStatusRequest(const LocalAgentRequestContext& context)
{
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::OpenVpnLanStatus), encodeContext(context), nullptr}));
}

LocalAgentWireBytes encodeReleaseOpenVpnLanProtectionRequest(const LocalAgentRequestContext& context)
{
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::ReleaseOpenVpnLanProtection), encodeContext(context), nullptr}));
}

// Setting a policy is idempotent state replacement without an idempotency key.
// Retain the legacy shape by default. The application wrapper distinguishes
// an explicit modern owner release from an older client's generic Off.
LocalAgentWireBytes encodeSetSplitTunnelPolicyRequest(
    const LocalAgentRequestContext& context, const SplitTunnelPolicy& policy, const bool applicationPolicyUpdate)
{
    Json payload = encodeConnectionSplitPolicy(policy);
    if (applicationPolicyUpdate) payload = Json::array({"application_policy_v1", std::move(payload)});
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::SetSplitTunnelPolicy), encodeContext(context),
        std::move(payload)}));
}

LocalAgentWireBytes encodeExtensionCapabilitiesRequest(
    const LocalAgentRequestContext& context)
{
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageRequest,
        static_cast<std::uint64_t>(
            LocalAgentCommand::ExtensionCapabilities),
        encodeContext(context),
        nullptr,
    }));
}

LocalAgentWireBytes encodePrepareStandbyRequest(
    const LocalAgentRequestContext& context,
    const LocalAgentSessionSelection& selection)
{
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageRequest,
        static_cast<std::uint64_t>(
            LocalAgentCommand::PrepareStandby),
        encodeContext(context),
        encodeSessionSelection(selection),
    }));
}

LocalAgentWireBytes encodePrepareStandbyRequest(const LocalAgentRequestContext& context,
    const LocalAgentSessionSelection& selection, const SplitTunnelPolicy& policy)
{
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::PrepareStandby), encodeContext(context),
        Json::array({"prepare_policy_v1", encodeSessionSelection(selection), encodeConnectionSplitPolicy(policy)})}));
}

LocalAgentWireBytes encodeStandbyHealthRequest(
    const LocalAgentRequestContext& context)
{
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageRequest,
        static_cast<std::uint64_t>(
            LocalAgentCommand::StandbyHealth),
        encodeContext(context),
        nullptr,
    }));
}

LocalAgentWireBytes encodePromoteStandbyRequest(
    const LocalAgentRequestContext& context,
    const LocalAgentTunnelIdentity& expectedActive,
    const LocalAgentTunnelIdentity& expectedReserve)
{
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageRequest,
        static_cast<std::uint64_t>(
            LocalAgentCommand::PromoteStandby),
        encodeContext(context),
        Json::array({
            encodeTunnelIdentity(expectedActive),
            encodeTunnelIdentity(expectedReserve),
        }),
    }));
}

LocalAgentWireBytes encodeDropStandbyRequest(
    const LocalAgentRequestContext& context,
    const LocalAgentTunnelIdentity& expectedReserve)
{
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageRequest,
        static_cast<std::uint64_t>(
            LocalAgentCommand::DropStandby),
        encodeContext(context),
        encodeTunnelIdentity(expectedReserve),
    }));
}

LocalAgentWireBytes encodeStageProfilePayload(
    const StageProfileRequest& request)
{
    return toCbor(encodeStagePayload(request));
}

LocalAgentDecodeResult<StageProfileRequest>
decodeStageProfilePayload(const LocalAgentWireBytes& frame)
{
    Json value = parseFrame(frame);
    if (value.is_discarded() || toCbor(value) != frame) {
        return {};
    }
    StageProfileRequest request;
    if (!decodeStagePayload(value, request)) {
        return {};
    }
    return {
        .value = std::move(request),
        .error = LocalAgentError::None,
    };
}

LocalAgentWireBytes encodeDiagnosticCapabilitiesRequest(const LocalAgentRequestContext& context)
{
    if (!context.idempotencyKey.empty()) throw std::invalid_argument("diagnostic context forbids idempotency key");
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::DiagnosticCapabilities), encodeContext(context), nullptr}));
}

LocalAgentWireBytes encodeProtectionStatusRequest(const LocalAgentRequestContext& context,
    const bool includeConnectAuthority)
{
    if (!context.idempotencyKey.empty()) throw std::invalid_argument("protection status forbids idempotency key");
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::ProtectionStatus), encodeContext(context),
        includeConnectAuthority ? Json::array({"connect_authority_v1"}) : Json(nullptr)}));
}

LocalAgentWireBytes encodeExplicitStartProtectionStatusRequest(const LocalAgentRequestContext& context)
{
    if (!context.idempotencyKey.empty()) throw std::invalid_argument("explicit Start status forbids idempotency key");
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::ProtectionStatus), encodeContext(context),
        Json::array({"explicit_start_authority_v1"})}));
}

LocalAgentWireBytes encodeProtectionMutationRequest(
    const LocalAgentRequestContext& context, const ProtectionOperation operation, const ProtectionMutation& mutation)
{
    if (context.idempotencyKey.empty() || !validProtectionMutation(operation, mutation))
        throw std::invalid_argument("invalid protection mutation");
    const auto command = operation == ProtectionOperation::DisconnectProtected
        ? static_cast<std::uint64_t>(LocalAgentCommand::DisconnectProtected)
        : static_cast<std::uint64_t>(LocalAgentCommand::SetProtectionMode) + static_cast<std::uint64_t>(operation) - 1U;
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest, command, encodeContext(context),
        Json::array({encodeProtectionGeneration(mutation.expected), static_cast<std::uint64_t>(mutation.mode), mutation.pauseSeconds})}));
}
LocalAgentWireBytes encodeProtectionReconnectStatusRequest(
    const LocalAgentRequestContext& context, const protection::Generation& epoch)
{
    if (!context.idempotencyKey.empty() || protection::isZeroSessionId(epoch.machineSessionId) || epoch.value == 0U)
        throw std::invalid_argument("invalid reconnect status epoch");
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::ReconnectProtectionStatus), encodeContext(context),
        encodeProtectionGeneration(epoch)}));
}
LocalAgentWireBytes encodeStartConnectionDiagnosticRequest(const LocalAgentRequestContext& context, const OpaqueOperationId& operation)
{
    if (!context.idempotencyKey.empty() || !isCanonicalDiagnosticId(operation)) throw std::invalid_argument("invalid diagnostic operation");
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::StartConnectionDiagnostic), encodeContext(context), Json::array({operation})}));
}
LocalAgentWireBytes encodePollConnectionDiagnosticRequest(const LocalAgentRequestContext& context, const OpaqueJobId& job)
{
    if (!context.idempotencyKey.empty() || !isCanonicalDiagnosticId(job)) throw std::invalid_argument("invalid diagnostic job");
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::PollConnectionDiagnostic), encodeContext(context), Json::array({job})}));
}
LocalAgentWireBytes encodeCancelConnectionDiagnosticRequest(const LocalAgentRequestContext& context, const OpaqueJobId& job)
{
    if (!context.idempotencyKey.empty() || !isCanonicalDiagnosticId(job)) throw std::invalid_argument("invalid diagnostic job");
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::CancelConnectionDiagnostic), encodeContext(context), Json::array({job})}));
}
LocalAgentWireBytes encodeDiagnosticTunnelRouteRequest(const LocalAgentRequestContext& context)
{
    if (!context.idempotencyKey.empty()) throw std::invalid_argument("diagnostic context forbids idempotency key");
    return toCbor(Json::array({LocalAgentProtocolVersion, WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::DiagnosticTunnelRoute), encodeContext(context), nullptr}));
}

LocalAgentDecodeResult<LocalAgentWireRequest>
decodeLocalAgentRequest(const LocalAgentWireBytes& frame, const bool allowLinuxProtectedConnect)
{
    Json value = parseFrame(frame);
    const LanProfileJsonWiper wipe{value};
    std::uint64_t protocolVersion = 0;
    std::uint64_t message = 0;
    std::uint64_t command = 0;
    if (!isExactArray(value, 5U) ||
        !readUnsigned(
            value[0],
            (std::numeric_limits<std::uint32_t>::max)(),
            protocolVersion)) {
        return {};
    }
    if (!readUnsigned(
            value[1],
            WireMessageResponseAcknowledgementReceipt,
            message) ||
        message != WireMessageRequest ||
        !readUnsigned(
            value[2],
            static_cast<std::uint64_t>(LastLocalAgentCommand),
            command)) {
        return {};
    }

    LocalAgentWireRequest request{
        .command = static_cast<LocalAgentCommand>(command),
    };
    if (!decodeContext(value[3], request.context)) {
        return {};
    }
    if (protocolVersion != LocalAgentProtocolVersion) {
        // Keep only the validated public envelope for an authenticated
        // ProtocolVersionMismatch response. The different-version payload
        // has no meaning here and must never be decoded or dispatched.
        return {.value = std::move(request), .error = LocalAgentError::ProtocolVersionMismatch};
    }
    if (request.command ==
            LocalAgentCommand::Capabilities ||
        request.command ==
            LocalAgentCommand::EncryptionIdentity ||
        request.command ==
            LocalAgentCommand::SessionStatus ||
        request.command ==
            LocalAgentCommand::SessionHealth ||
        request.command == LocalAgentCommand::CounterHealth ||
        request.command == LocalAgentCommand::EgressProofCapabilities ||
        request.command == LocalAgentCommand::SplitTunnelCapabilities ||
        request.command == LocalAgentCommand::LiveRoutingRulesCapabilities ||
        request.command == LocalAgentCommand::LiveApplicationPolicyCapabilities ||
        request.command == LocalAgentCommand::GetTunnelRoute ||
        request.command == LocalAgentCommand::OpenVpnLanStatus ||
        request.command ==
            LocalAgentCommand::ExtensionCapabilities ||
        request.command == LocalAgentCommand::StandbyHealth ||
        request.command == LocalAgentCommand::DiagnosticCapabilities ||
        request.command == LocalAgentCommand::DiagnosticTunnelRoute) {
        if (!value[4].is_null() ||
            !request.context.idempotencyKey.empty()) {
            return {};
        }
    } else if (request.command == LocalAgentCommand::EgressHealth) {
        if (!request.context.idempotencyKey.empty()) return {};
        if (!value[4].is_null()) {
            if (!isExactArray(value[4], 1U) || !value[4][0].is_string() ||
                value[4][0].get_ref<const std::string&>() != NameRulesDnsRequestTag) return {};
            request.includeNameRulesDnsState = true;
        }
    } else if (request.command == LocalAgentCommand::StandbyHealthProof) {
        if (!request.context.idempotencyKey.empty()) return {};
        if (!value[4].is_null()) {
            using Details = LocalAgentStandbyProofDetails;
            if (!isExactArray(value[4], 2U) || !value[4][0].is_string()) return {};
            const auto& tag = value[4][0].get_ref<const std::string&>();
            if (tag == StandbyProofKindRequestTag) request.standbyProofDetails = Details::Kind;
            else if (tag == StandbyProofErrorRequestTag) request.standbyProofDetails = Details::Diagnostics;
            else if (tag == StandbyProofAgeRequestTag) request.standbyProofDetails = Details::Age;
            else return {};
            if (!value[4][1].is_null()) {
                LocalAgentTunnelIdentity reserve;
                if (!decodeTunnelIdentity(value[4][1], reserve, true)) return {};
                request.reserveIdentity = std::move(reserve);
            }
        }
    } else if (request.command == LocalAgentCommand::ApplicationSplitTunnelCapabilities) {
        if (!request.context.idempotencyKey.empty()) return {};
        if (!value[4].is_null()) {
            if (!isExactArray(value[4], 1U) || value[4][0] != "application_split_protocols_v1") return {};
            request.includeApplicationSplitTunnelProtocols = true;
        }
    } else if (request.command == LocalAgentCommand::ProtectionStatus) {
        if (!request.context.idempotencyKey.empty()) return {};
        if (!value[4].is_null()) {
            if (!isExactArray(value[4], 1U) || !value[4][0].is_string() ||
                (value[4][0] != "connect_authority_v1" && value[4][0] != "explicit_start_authority_v1")) return {};
            request.includeConnectAuthority = true;
            request.explicitStartAuthorityRequest = value[4][0] == "explicit_start_authority_v1";
        }
    } else if (request.command == LocalAgentCommand::TrafficJournal) {
        TrafficJournalQuery query;
        if (!request.context.idempotencyKey.empty() || !isExactArray(value[4], 2U) ||
            !readUnsigned(value[4][0], (std::numeric_limits<std::uint64_t>::max)(), query.since)) return {};
        if (value[4][1].is_boolean()) query.setEnabled = value[4][1].get<bool>();
        else if (!value[4][1].is_null()) return {};
        request.trafficJournalQuery = query;
    } else if (request.command == LocalAgentCommand::SetDiagnosticsLogging) {
        if (!request.context.idempotencyKey.empty()) return {};
        if (value[4].is_boolean()) request.diagnosticsLogging = value[4].get<bool>();
        else if (isExactArray(value[4], 1U) && value[4][0] == "erase_v1") request.eraseDiagnosticLog = true;
        else return {};
    } else if (request.command == LocalAgentCommand::ReconnectProtectionStatus) {
        protection::Generation epoch;
        if (!request.context.idempotencyKey.empty() || !decodeProtectionGeneration(value[4], epoch) ||
            protection::isZeroSessionId(epoch.machineSessionId) || epoch.value == 0U) return {};
        request.reconnectEpoch = epoch;
    } else if (request.command == LocalAgentCommand::CancelConnect) {
        constexpr std::string_view Prefix = "connect-session:";
        const auto& key = request.context.idempotencyKey;
        if (!value[4].is_null() || !key.starts_with(Prefix) ||
            !isCanonicalRequestId(key.substr(Prefix.size()))) return {};
    } else if (request.command == LocalAgentCommand::UpdatePrepare) {
        UpdatePrepareRequest prepare;
        if (!isExactArray(value[4],3U) || !readString(value[4][0],36U,36U,prepare.operationId) ||
            !readString(value[4][1],1U,client::MaxUpdateReleaseManifestBytes,prepare.signedManifest) ||
            !readString(value[4][2],4U,client::MaxUpdateArtifactSourcePathBytes,prepare.artifactSourcePath) ||
            !isValidUpdatePrepareRequest(prepare) || request.context.idempotencyKey!=updatePrepareIdempotencyKey(prepare))return {};
        request.updatePrepare=std::move(prepare);
    } else if ((request.command >= LocalAgentCommand::SetProtectionMode && request.command <= LocalAgentCommand::ReattachProtectionOwner) ||
        request.command == LocalAgentCommand::DisconnectProtected) {
        ProtectionMutation mutation;
        std::uint64_t mode{}, duration{};
        const auto operation = request.command == LocalAgentCommand::DisconnectProtected ? ProtectionOperation::DisconnectProtected
            : static_cast<ProtectionOperation>(static_cast<unsigned>(request.command) - 24U);
        if (request.context.idempotencyKey.empty() || !isExactArray(value[4], 3U) ||
            !decodeProtectionGeneration(value[4][0], mutation.expected) ||
            !readUnsigned(value[4][1], static_cast<std::uint64_t>(protection::ProtectionMode::NoBlocking), mode) ||
            !readUnsigned(value[4][2], 3600U, duration)) return {};
        mutation.mode = static_cast<protection::ProtectionMode>(mode);
        mutation.pauseSeconds = static_cast<std::uint32_t>(duration);
        if (!validProtectionMutation(operation, mutation)) return {};
        request.protectionMutation = mutation;
    } else if (request.command == LocalAgentCommand::StartConnectionDiagnostic ||
        request.command == LocalAgentCommand::PollConnectionDiagnostic || request.command == LocalAgentCommand::CancelConnectionDiagnostic) {
        std::string id;
        if (!request.context.idempotencyKey.empty() || !isExactArray(value[4], 1U) ||
            !readString(value[4][0], 36U, 36U, id) || !isCanonicalDiagnosticId(id)) return {};
        if (request.command == LocalAgentCommand::StartConnectionDiagnostic) request.diagnosticOperationId = std::move(id);
        else request.diagnosticJobId = std::move(id);
    } else if (
        request.command == LocalAgentCommand::StageProfile || request.command == LocalAgentCommand::StageLocalKeys) {
        if (request.context.idempotencyKey.empty()) {
            return {};
        }
        StageProfileRequest stageRequest;
        if (!decodeStagePayload(value[4], stageRequest) ||
            (request.command == LocalAgentCommand::StageLocalKeys) != stageRequest.localKeySource.has_value()) {
            return {};
        }
        request.stageProfile.emplace(std::move(stageRequest));
    } else if (
        request.command ==
        LocalAgentCommand::ConnectSession) {
        if (request.context.idempotencyKey.empty()) {
            return {};
        }
        LocalAgentSessionSelection selection;
        SplitTunnelPolicy policy;
        const auto& payload = value[4];
        if (isExactArray(payload, 4U) && payload[0].is_string() && payload[0] == "connect_policy_v1") {
            protection::Generation authority;
            if (!decodeSessionSelection(payload[1], selection) || !decodeConnectionSplitPolicy(payload[2], policy) ||
                !decodeProtectionGeneration(payload[3], authority) ||
                protection::isZeroSessionId(authority.machineSessionId) || authority.value == 0U) return {};
            request.connectAuthority = authority;
        } else if (allowLinuxProtectedConnect && isExactArray(payload, 3U) &&
            payload[0] == "linux_protected_connect_v1") {
            if (!decodeConnectionPayload(payload, "linux_protected_connect_v1", selection, policy)) return {};
            request.linuxKillSwitchRequested = true;
        } else if (!decodeConnectionPayload(payload, "connect_policy_v1", selection, policy)) {
            return {};
        }
        request.splitTunnelPolicy = std::move(policy);
        request.sessionSelection.emplace(
            std::move(selection));
    } else if (request.command == LocalAgentCommand::ConnectOpenVpnLan) {
        if (!isValidOpenVpnLanIdempotencyKey(OpenVpnLanOperation::Connect, request.context.idempotencyKey) ||
            !isExactArray(value[4], 3U) || !value[4][0].is_binary()) return {};
        const auto& bytes = value[4][0].get_binary();
        OpenVpnLanConnectRequest lan;
        if (bytes.empty() || bytes.size() > MaximumOpenVpnLanProfileBytes ||
            !readString(value[4][1], 1U, MaximumOpenVpnLanRoutesTextBytes, lan.routesText) ||
            !readString(value[4][2], 0U, MaximumOpenVpnLanServerNameBytes, lan.serverNameOverride)) return {};
        lan.profile = profile::SecretBytes(std::vector<std::uint8_t>(bytes.begin(), bytes.end()));
        if (!isValidOpenVpnLanConnectRequest(lan)) return {};
        request.openVpnLanConnect.emplace(std::move(lan));
    } else if (request.command == LocalAgentCommand::DisconnectOpenVpnLan ||
        request.command == LocalAgentCommand::ReleaseOpenVpnLanProtection) {
        const auto operation = request.command == LocalAgentCommand::DisconnectOpenVpnLan
            ? OpenVpnLanOperation::Disconnect : OpenVpnLanOperation::ReleaseProtection;
        if (!value[4].is_null() || !isValidOpenVpnLanIdempotencyKey(operation, request.context.idempotencyKey)) return {};
    } else if (request.command == LocalAgentCommand::SetSplitTunnelPolicy) {
        SplitTunnelPolicy policy;
        const auto& payload = value[4];
        const bool applicationUpdate = isExactArray(payload, 2U) && payload[0] == "application_policy_v1";
        if (!request.context.idempotencyKey.empty() ||
            !decodeConnectionSplitPolicy(applicationUpdate ? payload[1] : payload, policy)) return {};
        request.applicationPolicyUpdate = applicationUpdate;
        request.splitTunnelPolicy.emplace(std::move(policy));
    } else if (request.command == LocalAgentCommand::PrepareStandby) {
        constexpr std::string_view Prefix = "prepare-standby:";
        const auto& key = request.context.idempotencyKey;
        if (!key.starts_with(Prefix) ||
            !isCanonicalRequestId(key.substr(Prefix.size()))) {
            return {};
        }
        LocalAgentSessionSelection selection;
        SplitTunnelPolicy policy;
        if (!decodeConnectionPayload(value[4], "prepare_policy_v1", selection, policy)) {
            return {};
        }
        request.splitTunnelPolicy = std::move(policy);
        request.sessionSelection.emplace(std::move(selection));
    } else if (request.command == LocalAgentCommand::PromoteStandby) {
        constexpr std::string_view Prefix = "promote-standby:";
        const auto& key = request.context.idempotencyKey;
        if (!key.starts_with(Prefix) ||
            !isCanonicalRequestId(key.substr(Prefix.size())) ||
            !isExactArray(value[4], 2U)) {
            return {};
        }
        LocalAgentTunnelIdentity active;
        LocalAgentTunnelIdentity reserve;
        if (!decodeTunnelIdentity(value[4][0], active, true) ||
            !decodeTunnelIdentity(value[4][1], reserve, true) ||
            !isCompatibleLocalAgentPromotionIdentityPair(
                active, reserve)) {
            return {};
        }
        request.activeIdentity.emplace(std::move(active));
        request.reserveIdentity.emplace(std::move(reserve));
    } else if (request.command == LocalAgentCommand::DropStandby) {
        constexpr std::string_view Prefix = "drop-standby:";
        const auto& key = request.context.idempotencyKey;
        if (!key.starts_with(Prefix) ||
            !isCanonicalRequestId(key.substr(Prefix.size()))) {
            return {};
        }
        LocalAgentTunnelIdentity reserve;
        if (!decodeTunnelIdentity(value[4], reserve, false)) {
            return {};
        }
        request.reserveIdentity.emplace(std::move(reserve));
    } else if (request.command == LocalAgentCommand::ReleaseProtection) {
        constexpr std::string_view Prefix = "release-protection:";
        const auto& key = request.context.idempotencyKey;
        if (!value[4].is_null() || !key.starts_with(Prefix) ||
            !isCanonicalRequestId(key.substr(Prefix.size()))) {
            return {};
        }
    } else {
        if (request.context.idempotencyKey.empty() ||
            !value[4].is_null()) {
            return {};
        }
    }
    return {
        .value = std::move(request),
        .error = LocalAgentError::None,
    };
}

LocalAgentWireBytes encodeUpdatePrepareRequest(const LocalAgentRequestContext& context,const UpdatePrepareRequest& prepare)
{
    if(!isValidUpdatePrepareRequest(prepare) || context.idempotencyKey!=updatePrepareIdempotencyKey(prepare))
        throw std::invalid_argument("invalid update prepare request");
    return toCbor(Json::array({LocalAgentProtocolVersion,WireMessageRequest,
        static_cast<std::uint64_t>(LocalAgentCommand::UpdatePrepare),encodeContext(context),
        Json::array({prepare.operationId,prepare.signedManifest,prepare.artifactSourcePath})}));
}

LocalAgentWireBytes encodeLocalAgentResponse(
    const LocalAgentWireResponse& response)
{
    Json payload = nullptr;
    if (response.diagnosticsLogging && response.error != LocalAgentError::None)
        throw std::invalid_argument("conflicting diagnostics switch response payload");
    if ((response.liveRoutingRulesCapabilities || response.liveApplicationPolicyCapabilities) &&
        (response.error != LocalAgentError::None || response.capabilities ||
        response.encryptionIdentity || response.session || response.health || response.counterHealth || response.tunnelRoute ||
        response.openVpnLanStatus || response.extensionCapabilities || response.standby || response.standbyHealth ||
        response.promotion || response.diagnosticCapabilities || response.diagnosticJob || response.protection ||
        response.updatePrepare || response.egressProofCapabilities || response.inverseSplitTunnelCapabilities ||
        response.applicationSplitTunnelCapabilities || response.applicationSplitTunnelProtocols ||
        response.trafficJournal || (response.liveRoutingRulesCapabilities && response.liveApplicationPolicyCapabilities)))
        throw std::invalid_argument("conflicting live policy capability response payload");
    if (response.trafficJournal && (response.error != LocalAgentError::None || response.capabilities ||
        response.encryptionIdentity || response.session || response.health || response.counterHealth || response.tunnelRoute ||
        response.openVpnLanStatus || response.extensionCapabilities || response.standby || response.standbyHealth ||
        response.promotion || response.diagnosticCapabilities || response.diagnosticJob || response.protection ||
        response.updatePrepare || response.egressProofCapabilities || response.inverseSplitTunnelCapabilities ||
        response.applicationSplitTunnelCapabilities))
        throw std::invalid_argument("conflicting traffic journal response payload");
    if (response.applicationSplitTunnelCapabilities && (response.error != LocalAgentError::None || response.capabilities ||
        response.encryptionIdentity || response.session || response.health || response.counterHealth || response.tunnelRoute ||
        response.openVpnLanStatus || response.extensionCapabilities || response.standby || response.standbyHealth ||
        response.promotion || response.diagnosticCapabilities || response.diagnosticJob || response.protection ||
        response.updatePrepare || response.egressProofCapabilities || response.inverseSplitTunnelCapabilities))
        throw std::invalid_argument("conflicting application capability response payload");
    if (response.inverseSplitTunnelCapabilities && (response.error != LocalAgentError::None || response.capabilities ||
        response.encryptionIdentity || response.session || response.health || response.counterHealth || response.tunnelRoute ||
        response.openVpnLanStatus || response.extensionCapabilities || response.standby || response.standbyHealth ||
        response.promotion || response.diagnosticCapabilities || response.diagnosticJob || response.protection ||
        response.updatePrepare || response.egressProofCapabilities))
        throw std::invalid_argument("conflicting inverse capability response payload");
    if(response.updatePrepare) {
        if(response.error!=LocalAgentError::None || !response.updatePrepare->prepared ||
            !client::isValidUpdateOperationId(response.updatePrepare->operationId) ||
            response.capabilities || response.encryptionIdentity || response.session || response.health || response.counterHealth ||
            response.tunnelRoute || response.openVpnLanStatus || response.extensionCapabilities || response.standby ||
            response.standbyHealth || response.promotion || response.diagnosticCapabilities || response.diagnosticJob || response.protection)
            throw std::invalid_argument("conflicting update response payload");
        payload=Json::array({"update_prepare_v1",true,response.updatePrepare->operationId});
    }
    if (response.health && response.counterHealth) {
        throw std::invalid_argument("conflicting health response payload");
    }
    if (response.protection && (response.error != LocalAgentError::None || response.capabilities || response.encryptionIdentity ||
        response.session || response.health || response.counterHealth || response.tunnelRoute || response.openVpnLanStatus || response.extensionCapabilities ||
        response.standby || response.standbyHealth || response.promotion || response.diagnosticCapabilities || response.diagnosticJob))
        throw std::invalid_argument("conflicting protection response payload");
    if (response.diagnosticCapabilities || response.diagnosticJob) {
        if (response.error != LocalAgentError::None || (response.diagnosticCapabilities && response.diagnosticJob) ||
            response.capabilities || response.encryptionIdentity || response.session || response.health || response.counterHealth || response.tunnelRoute ||
            response.openVpnLanStatus || response.extensionCapabilities || response.standby || response.standbyHealth || response.promotion || response.protection)
            throw std::invalid_argument("conflicting diagnostic response payload");
    }
    if (response.capabilities.has_value()) {
        payload = encodeCapabilities(*response.capabilities);
    } else if (response.encryptionIdentity.has_value()) {
        payload = encodeEncryptionIdentity(
            *response.encryptionIdentity);
    } else if (response.session.has_value()) {
        payload = encodeSessionResult(*response.session);
    } else if (response.health.has_value()) {
        payload = encodeHealthResult(*response.health);
    } else if (response.counterHealth.has_value()) {
        payload = encodeCounterHealthResult(*response.counterHealth, response.includeEgressProof,
            response.includeNameRulesDnsState);
    } else if (response.tunnelRoute.has_value()) {
        payload = encodeTunnelRoute(*response.tunnelRoute);
    } else if (response.openVpnLanStatus.has_value()) {
        const auto& status = *response.openVpnLanStatus;
        if (!isValidOpenVpnLanStatus(status)) throw std::invalid_argument("invalid LAN status");
        payload = Json::array({OpenVpnLanStatusTag, static_cast<std::uint64_t>(status.error), status.errorCode,
            status.available, status.connected, status.cleanupRequired, status.protectionRetained,
            status.interfaceLuid, status.nativeAuthenticated, status.routes});
    } else if (response.extensionCapabilities.has_value()) {
        payload =
            encodeStandbyCapabilities(*response.extensionCapabilities);
    } else if (response.standby.has_value()) {
        payload = encodeStandbyResult(*response.standby);
    } else if (response.standbyHealth.has_value()) {
        payload =
            encodeStandbyHealthResult(*response.standbyHealth, response.includeEgressProof,
                response.standbyProofDetails);
    } else if (response.promotion.has_value()) {
        payload = encodePromotionResult(*response.promotion);
    } else if (response.diagnosticCapabilities) {
        payload = encodeDiagnosticCapabilities(*response.diagnosticCapabilities);
    } else if (response.diagnosticJob) {
        payload = encodeDiagnosticJob(*response.diagnosticJob);
    } else if (response.protection) {
        payload = encodeProtectionSnapshot(*response.protection);
    } else if (response.trafficJournal) {
        payload = encodeTrafficJournalPayload(*response.trafficJournal);
    } else if (response.applicationSplitTunnelCapabilities) {
        payload = Json::array({"application_split_capabilities_v1", *response.applicationSplitTunnelCapabilities});
        if (response.applicationSplitTunnelProtocols) payload.push_back(*response.applicationSplitTunnelProtocols);
    } else if (response.inverseSplitTunnelCapabilities) {
        payload = Json::array({"inverse_split_capabilities_v1", *response.inverseSplitTunnelCapabilities});
    } else if (response.liveRoutingRulesCapabilities) {
        payload = Json::array({"live_routing_rules_capabilities_v1", *response.liveRoutingRulesCapabilities});
    } else if (response.liveApplicationPolicyCapabilities) {
        payload = Json::array({"live_application_policy_capabilities_v1", *response.liveApplicationPolicyCapabilities});
    } else if (response.egressProofCapabilities) {
        payload = Json::array({"egress_proof_capabilities_v1", *response.egressProofCapabilities});
    } else if (response.diagnosticsLogging) {
        payload = Json::array({"diagnostics_logging_v1", *response.diagnosticsLogging});
    }
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageResponse,
        response.requestId,
        static_cast<std::uint64_t>(response.error),
        std::move(payload),
    }));
}

LocalAgentDecodeResult<LocalAgentWireResponse>
decodeLocalAgentResponse(const LocalAgentWireBytes& frame)
{
    Json value = parseFrame(frame);
    std::uint64_t protocolVersion = 0;
    std::uint64_t message = 0;
    LocalAgentWireResponse response;
    if (!isExactArray(value, 5U) ||
        !readUnsigned(
            value[0],
            (std::numeric_limits<std::uint32_t>::max)(),
            protocolVersion)) {
        return {};
    }
    if (protocolVersion != LocalAgentProtocolVersion) {
        return {
            .error =
                LocalAgentError::ProtocolVersionMismatch,
        };
    }
    const auto error = decodeError(value[3]);
    if (!readUnsigned(
            value[1],
            WireMessageResponseAcknowledgementReceipt,
            message) ||
        message != WireMessageResponse ||
        !readString(
            value[2],
            MaximumRequestIdBytes,
            MaximumRequestIdBytes,
            response.requestId) ||
        !isCanonicalRequestId(response.requestId) ||
        !error.has_value()) {
        return {};
    }
    response.error = *error;
    if (value[4].is_null()) {
        if (response.error == LocalAgentError::None) {
            return {
                .value = std::move(response),
                .error = LocalAgentError::None,
            };
        }
    } else {
        if (response.error != LocalAgentError::None) {
            return {};
        }
        if (value[4].is_array() && !value[4].empty() && value[4][0].is_string() &&
            (value[4][0].get_ref<const std::string&>() == TrafficJournalV1Tag ||
             value[4][0].get_ref<const std::string&>() == TrafficJournalV2Tag)) {
            response.trafficJournal = decodeTrafficJournalPayload(value[4]);
            if (!response.trafficJournal) return {};
        } else if (isExactArray(value[4], 2U) && value[4][0] == "live_routing_rules_capabilities_v1") {
            if (!value[4][1].is_boolean()) return {};
            response.liveRoutingRulesCapabilities = value[4][1].get<bool>();
        } else if (isExactArray(value[4], 2U) && value[4][0] == "live_application_policy_capabilities_v1") {
            if (!value[4][1].is_boolean()) return {};
            response.liveApplicationPolicyCapabilities = value[4][1].get<bool>();
        } else if (isExactArray(value[4], 2U) && value[4][0] == "diagnostics_logging_v1") {
            if (!value[4][1].is_boolean()) return {};
            response.diagnosticsLogging = value[4][1].get<bool>();
        } else if (isExactArray(value[4], 2U) && value[4][0].is_string() && value[4][0] == "egress_proof_capabilities_v1") {
            if (!value[4][1].is_boolean()) return {};
            response.egressProofCapabilities = value[4][1].get<bool>();
        } else if ((isExactArray(value[4], 2U) || isExactArray(value[4], 3U)) &&
            value[4][0] == "application_split_capabilities_v1") {
            if (!value[4][1].is_boolean()) return {};
            response.applicationSplitTunnelCapabilities = value[4][1].get<bool>();
            if (value[4].size() == 3U) {
                if (!value[4][2].is_array() || value[4][2].size() > protocolDescriptors().size()) return {};
                auto& protocols = response.applicationSplitTunnelProtocols.emplace();
                for (const auto& protocolValue : value[4][2]) {
                    if (!protocolValue.is_string()) return {};
                    const auto& protocol = protocolValue.get_ref<const std::string&>();
                    if (!applicationSplitTunnelProtocolSupported(protocol, true) ||
                        std::ranges::find(protocols, protocol) != protocols.end()) return {};
                    protocols.push_back(protocol);
                }
            }
        } else if (isExactArray(value[4], 2U) && value[4][0].is_string() && value[4][0] == "inverse_split_capabilities_v1") {
            if (!value[4][1].is_boolean()) return {};
            response.inverseSplitTunnelCapabilities = value[4][1].get<bool>();
        } else if (value[4].is_array() && !value[4].empty() &&
            value[4][0].is_string() && value[4][0] == "protection_status_v2") {
            ProtectionSnapshot snapshot;
            if (!decodeProtectionSnapshot(value[4], snapshot)) return {};
            response.protection = std::move(snapshot);
        } else if (isExactArray(value[4], 9U) && value[4][0].is_string() && value[4][0].get_ref<const std::string&>() == DiagnosticCapabilitiesTag) {
            ConnectionDiagnosticCapabilities capabilities;
            if (!decodeDiagnosticCapabilities(value[4], capabilities)) return {};
            response.diagnosticCapabilities = capabilities;
        } else if (isExactArray(value[4], 3U) && value[4][0].is_string() && value[4][0].get_ref<const std::string&>() == DiagnosticJobTag) {
            ConnectionDiagnosticJobResult result;
            if (!decodeDiagnosticJob(value[4], result)) return {};
            response.diagnosticJob = std::move(result);
        } else if (isExactArray(value[4],3U) && value[4][0].is_string() && value[4][0]=="update_prepare_v1") {
            UpdatePrepareResult prepared;
            if(!value[4][1].is_boolean() || !value[4][1].get<bool>() ||
                !readString(value[4][2],36U,36U,prepared.operationId) ||
                !client::isValidUpdateOperationId(prepared.operationId))return {};
            prepared.error=LocalAgentError::None;prepared.prepared=true;response.updatePrepare=std::move(prepared);
        } else if (isExactArray(value[4], 10U) &&
            value[4][0].is_string() &&
            value[4][0].get_ref<const std::string&>() ==
                OpenVpnLanStatusTag) {
            const auto& payload = value[4];
            OpenVpnLanStatus status;
            const auto nestedError = decodeError(payload[1]);
            if (!payload[0].is_string() || payload[0].get_ref<const std::string&>() != OpenVpnLanStatusTag ||
                !nestedError || !readString(payload[2], 0U, 64U, status.errorCode) ||
                !payload[3].is_boolean() || !payload[4].is_boolean() || !payload[5].is_boolean() ||
                !payload[6].is_boolean() || !payload[8].is_boolean() ||
                !readUnsigned(payload[7], (std::numeric_limits<std::uint64_t>::max)(), status.interfaceLuid) ||
                !payload[9].is_array() || payload[9].size() > MaximumOpenVpnLanRoutes) return {};
            status.error = *nestedError;
            status.available = payload[3].get<bool>();
            status.connected = payload[4].get<bool>();
            status.cleanupRequired = payload[5].get<bool>();
            status.protectionRetained = payload[6].get<bool>();
            status.nativeAuthenticated = payload[8].get<bool>();
            for (const auto& entry : payload[9]) {
                std::string route;
                if (!readString(entry, 1U, MaximumOpenVpnLanRouteBytes, route)) return {};
                status.routes.push_back(std::move(route));
            }
            if (!isValidOpenVpnLanStatus(status)) return {};
            response.openVpnLanStatus.emplace(std::move(status));
        } else if ((isExactArray(value[4], 10U) || isExactArray(value[4], 11U)) &&
            value[4][0].is_string() &&
            value[4][0].get_ref<const std::string&>() ==
                StandbyCapabilitiesTag) {
            LocalAgentStandbyCapabilities capabilities;
            if (!decodeStandbyCapabilities(
                    value[4], capabilities)) {
                return {};
            }
            response.extensionCapabilities.emplace(
                std::move(capabilities));
        } else if (isExactArray(value[4], 4U) &&
            value[4][0].is_string() &&
            value[4][0].get_ref<const std::string&>() ==
                StandbyResultTag) {
            LocalAgentStandbyResult standby;
            if (!decodeStandbyResult(value[4], standby)) {
                return {};
            }
            response.standby.emplace(std::move(standby));
        } else if ((isExactArray(value[4], 5U) || isExactArray(value[4], 6U) ||
                    isExactArray(value[4], 7U) || isExactArray(value[4], 8U)) &&
            value[4][0].is_string() &&
            (value[4][0].get_ref<const std::string&>() == StandbyHealthTag ||
             value[4][0].get_ref<const std::string&>() == StandbyHealthProofTag ||
             value[4][0].get_ref<const std::string&>() == StandbyHealthAgeTag ||
             value[4][0].get_ref<const std::string&>() == StandbyHealthErrorTag ||
             value[4][0].get_ref<const std::string&>() == StandbyHealthKindTag)) {
            LocalAgentStandbyHealthResult health;
            if (!decodeStandbyHealthResult(value[4], health)) {
                return {};
            }
            response.standbyHealth.emplace(std::move(health));
        } else if (isExactArray(value[4], 9U) &&
            value[4][0].is_string() &&
            value[4][0].get_ref<const std::string&>() ==
                StandbyPromotionTag) {
            LocalAgentPromotionResult promotion;
            if (!decodePromotionResult(value[4], promotion)) {
                return {};
            }
            response.promotion.emplace(std::move(promotion));
        } else if (value[4].is_array() && value[4].size() >= 3U && value[4].size() <= 6U &&
            value[4][0].is_string() &&
            (value[4][0].get_ref<const std::string&>() == CounterHealthTag ||
             value[4][0].get_ref<const std::string&>() == CounterHealthLivenessTag ||
             value[4][0].get_ref<const std::string&>() == CounterHealthEgressTag ||
             value[4][0].get_ref<const std::string&>() == CounterHealthNameRulesDnsTag)) {
            LocalAgentHealthResult health;
            if (!decodeCounterHealthResult(value[4], health, true)) {
                return {};
            }
            response.counterHealth.emplace(std::move(health));
        } else if ((isExactArray(value[4], 8U) || isExactArray(value[4], 9U)) &&
            value[4][0].is_boolean()) {
            LocalAgentCapabilities capabilities;
            if (!decodeCapabilities(
                    value[4], capabilities)) {
                return {};
            }
            response.capabilities.emplace(
                std::move(capabilities));
        } else if (isExactArray(value[4], 2U)) {
            AgentEncryptionIdentity identity;
            if (!decodeEncryptionIdentity(
                    value[4], identity)) {
                return {};
            }
            response.encryptionIdentity.emplace(
                std::move(identity));
        } else if (isExactArray(value[4], 4U)) {
            LocalAgentTunnelRoute route;
            if (!decodeTunnelRoute(value[4], route)) {
                return {};
            }
            response.tunnelRoute.emplace(std::move(route));
        } else if (isExactArray(value[4], 5U)) {
            LocalAgentSessionResult session;
            if (!decodeSessionResult(
                    value[4], session)) {
                return {};
            }
            response.session.emplace(std::move(session));
        } else {
            LocalAgentHealthResult health;
            if (!decodeHealthResult(value[4], health)) {
                return {};
            }
            response.health.emplace(std::move(health));
        }
    }
    return {
        .value = std::move(response),
        .error = LocalAgentError::None,
    };
}

LocalAgentWireBytes encodeResponseAcknowledgement(
    const std::string& requestId)
{
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageResponseAcknowledgement,
        requestId,
    }));
}

LocalAgentDecodeResult<std::string>
decodeResponseAcknowledgement(
    const LocalAgentWireBytes& frame)
{
    const Json value = parseFrame(frame);
    std::uint64_t protocolVersion = 0;
    std::uint64_t message = 0;
    std::string requestId;
    if (!isExactArray(value, 3U) ||
        !readUnsigned(
            value[0],
            (std::numeric_limits<std::uint32_t>::max)(),
            protocolVersion) ||
        protocolVersion != LocalAgentProtocolVersion ||
        !readUnsigned(
            value[1],
            WireMessageResponseAcknowledgement,
            message) ||
        message != WireMessageResponseAcknowledgement ||
        !readString(
            value[2],
            MaximumRequestIdBytes,
            MaximumRequestIdBytes,
            requestId) ||
        !isCanonicalRequestId(requestId)) {
        return {};
    }
    return {
        .value = std::move(requestId),
        .error = LocalAgentError::None,
    };
}

LocalAgentWireBytes encodeResponseAcknowledgementReceipt(
    const std::string& requestId)
{
    return toCbor(Json::array({
        LocalAgentProtocolVersion,
        WireMessageResponseAcknowledgementReceipt,
        requestId,
    }));
}

LocalAgentDecodeResult<std::string>
decodeResponseAcknowledgementReceipt(
    const LocalAgentWireBytes& frame)
{
    const Json value = parseFrame(frame);
    std::uint64_t protocolVersion = 0;
    std::uint64_t message = 0;
    std::string requestId;
    if (!isExactArray(value, 3U) ||
        !readUnsigned(
            value[0],
            (std::numeric_limits<std::uint32_t>::max)(),
            protocolVersion) ||
        protocolVersion != LocalAgentProtocolVersion ||
        !readUnsigned(
            value[1],
            WireMessageResponseAcknowledgementReceipt,
            message) ||
        message !=
            WireMessageResponseAcknowledgementReceipt ||
        !readString(
            value[2],
            MaximumRequestIdBytes,
            MaximumRequestIdBytes,
            requestId) ||
        !isCanonicalRequestId(requestId)) {
        return {};
    }
    return {
        .value = std::move(requestId),
        .error = LocalAgentError::None,
    };
}

std::optional<LocalAgentPayloadDigest>
stageProfilePayloadDigest(const StageProfileRequest& request)
{
    try {
        const auto payload = encodeStageProfilePayload(request);
        using ContextPointer =
            std::unique_ptr<EVP_MD_CTX, decltype(&EVP_MD_CTX_free)>;
        ContextPointer context(EVP_MD_CTX_new(), EVP_MD_CTX_free);
        LocalAgentPayloadDigest digest{};
        unsigned int digestSize = 0;
        if (!context ||
            EVP_DigestInit_ex(
                context.get(), EVP_sha256(), nullptr) != 1 ||
            EVP_DigestUpdate(
                context.get(),
                payload.data(),
                payload.size()) != 1 ||
            EVP_DigestFinal_ex(
                context.get(),
                digest.data(),
                &digestSize) != 1 ||
            digestSize != digest.size()) {
            return std::nullopt;
        }
        return digest;
    } catch (...) {
        return std::nullopt;
    }
}

bool sameStageProfileAuthority(
    const StageProfileRequest& first, const StageProfileRequest& second)
{
    if (first.protocolVersion != second.protocolVersion) return false;
    auto firstPayload = encodeStagePayload(first);
    auto secondPayload = encodeStagePayload(second);
    // The optional hint is the eighth payload element. Keep all following
    // source metadata and every authoritative field in the canonical encoder.
    if (first.operatorEgressProbe) firstPayload.erase(firstPayload.begin() + 7);
    if (second.operatorEgressProbe) secondPayload.erase(secondPayload.begin() + 7);
    return firstPayload == secondPayload;
}

bool isCanonicalRequestId(
    const std::string& value) noexcept
{
    if (!isCanonicalUuid(value) || value[14] != '4') {
        return false;
    }
    return value[19] == '8' || value[19] == '9' ||
        value[19] == 'a' || value[19] == 'b';
}

} // namespace devour::agent
