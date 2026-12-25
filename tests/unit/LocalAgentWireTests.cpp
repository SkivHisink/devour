#include "agent/LocalAgentContract.h"
#include "agent/LocalAgentWire.h"
#include "agent/ProtocolDescriptor.h"
#include "agent/RoutingRulesCodec.h"
#include "agent/TrafficJournal.h"
#include "agent/XrayRealityClientConfig.h"
#include "profile/SecretBytes.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <functional>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using Json = nlohmann::json;
using devour::agent::AgentHealthProbePolicy;
using devour::agent::AgentProfileCandidate;
using devour::agent::AgentProfileValidity;
using devour::agent::LocalAgentCapabilities;
using devour::agent::LocalAgentCommand;
using devour::agent::LocalAgentError;
using devour::agent::LocalAgentHealthResult;
using devour::agent::LocalAgentHealthSnapshot;
using devour::agent::LocalAgentNonce;
using devour::agent::LocalAgentProtocolVersion;
using devour::agent::LocalAgentRequestContext;
using devour::agent::LocalAgentConnectionState;
using devour::agent::LocalAgentSessionError;
using devour::agent::LocalAgentSessionSelection;
using devour::agent::LocalAgentStandbyCapabilities;
using devour::agent::LocalAgentStandbyHealthResult;
using devour::agent::LocalAgentStandbyResult;
using devour::agent::LocalAgentStandbyState;
using devour::agent::LocalAgentStandbyStatus;
using devour::agent::LocalAgentPromotionResult;
using devour::agent::LocalAgentTunnelIdentity;
using devour::agent::LocalAgentWireResponse;
using devour::agent::StageProfileRequest;
using devour::profile::CandidateTransport;
using devour::profile::SecretBytes;
using devour::traffic::TrafficCounterIdentity;
using devour::traffic::TrafficCounterProvenance;

constexpr std::string_view RequestId =
    "11111111-1111-4111-8111-111111111111";

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

void cancelConnectTargetsExactlyOneCanonicalConnectOperation()
{
    const LocalAgentRequestContext request{.requestId = std::string(RequestId),
        .deadlineUnixMilliseconds = 1234567890000LL,
        .idempotencyKey = "connect-session:11111111-1111-4111-8111-111111111111"};
    const auto frame = devour::agent::encodeCancelConnectRequest(request);
    const auto decoded = devour::agent::decodeLocalAgentRequest(frame);
    expect(decoded.decoded() && decoded.value->command == LocalAgentCommand::CancelConnect &&
        decoded.value->context.idempotencyKey == request.idempotencyKey,
        "cancel did not preserve the exact in-flight operation identity");
    auto malformed = Json::from_cbor(frame);
    malformed[4] = Json::array({request.idempotencyKey});
    expect(!devour::agent::decodeLocalAgentRequest(Json::to_cbor(malformed)).decoded(),
        "cancel accepted extra caller-controlled selection/identity fields");
    for (const auto& key : {std::string{}, std::string("disconnect-session:11111111-1111-4111-8111-111111111111"),
            std::string("connect-session:11111111-1111-1111-8111-111111111111")}) {
        auto bad = request; bad.idempotencyKey = key;
        expect(!devour::agent::decodeLocalAgentRequest(devour::agent::encodeCancelConnectRequest(bad)).decoded(),
            "cancel accepted an empty, unrelated or noncanonical operation target");
    }
}

[[nodiscard]] AgentProfileCandidate candidate(
    std::string id,
    const std::uint8_t marker)
{
    return {
        .id = std::move(id),
        .entryCode = marker == 1U ? "enx_01" : "enx_02",
        .faultDomain =
            marker == 1U ? "enx/rack-a" : "enx/rack-b",
        .protocol = "wg_adaptive",
        .priority = marker == 1U ? 100U : 90U,
        .transport = CandidateTransport::Udp,
        .probePolicy = marker == 1U
            ? AgentHealthProbePolicy::TunnelNativeHttps204
            : AgentHealthProbePolicy::
                  TunnelNativeHttps204ConnectivityOnly,
        .envelopeVersion = 1U,
        .recipientKeyId = "device-key-1",
        .encryptedConfiguration = SecretBytes(
            std::vector<std::uint8_t>{
                marker, 0x02U, 0x03U, 0x04U}),
    };
}

[[nodiscard]] StageProfileRequest validStageRequest()
{
    StageProfileRequest request{
        .profileId =
            "22222222-2222-4222-8222-222222222222",
        .deviceId =
            "33333333-3333-4333-8333-333333333333",
        .manifestVersion = 42U,
        .expectedExitRegion = "de",
        .connectGraceSeconds = 30U,
    };
    request.candidates.push_back(candidate(
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", 1U));
    request.candidates.push_back(candidate(
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", 2U));
    return request;
}

[[nodiscard]] LocalAgentRequestContext context(
    std::string idempotencyKey)
{
    return {
        .requestId = std::string(RequestId),
        .deadlineUnixMilliseconds = 1785157200000LL,
        .idempotencyKey = std::move(idempotencyKey),
    };
}

[[nodiscard]] AgentProfileValidity validProfileValidity()
{
    return {
        .issuedAtUnixSeconds = 1789552800U,
        .refreshAfterUnixSeconds = 1789556400U,
        .notBeforeUnixSeconds = 1789552860U,
        .offlineUsableUntilUnixSeconds = 1789639200U,
        .continueExistingUntilUnixSeconds = 1789642800U,
        .notAfterUnixSeconds = 1789646400U,
        .epoch = 7U,
        .bootSessionId = std::string(64U, 'a'),
        .bootElapsedMilliseconds = 100000U,
    };
}

void localKeyStageIsExplicitAndIsolated()
{
    using namespace devour::agent;
    auto request = validStageRequest();
    request.localKeySource = LocalKeySource{request.profileId};
    request.expectedExitRegion = "local";
    request.candidates.resize(1U);
    for (auto& entry : request.candidates) {
        entry.protocol = "trojan";
        entry.transport = CandidateTransport::TcpTls;
        entry.entryCode = "local";
        entry.faultDomain = request.profileId;
        entry.probePolicy = AgentHealthProbePolicy::TunnelNativeHttps204ConnectivityOnly;
    }
    const auto frame = encodeStageLocalKeysRequest(context(stageProfileIdempotencyKey(request)), request);
    const auto decoded = decodeLocalAgentRequest(frame);
    expect(decoded.decoded() && decoded.value->command == LocalAgentCommand::StageLocalKeys &&
        decoded.value->stageProfile->localKeySource == request.localKeySource &&
        decoded.value->stageProfile->candidates.size() == 1U &&
        isValidLocalKeyStage(*decoded.value->stageProfile), "single local key did not round trip explicitly");
    const auto payload = encodeStageProfilePayload(request);
    const auto stored = decodeStageProfilePayload(payload);
    expect(stored.decoded() && stored.value->localKeySource == request.localKeySource,
        "durable payload lost local server source");
    bool managedRefused = false;
    try { static_cast<void>(encodeStageProfileRequest(context("stage-profile:test"), request)); }
    catch (const std::invalid_argument&) { managedRefused = true; }
    expect(managedRefused, "local source was sent through managed staging");
    auto confused = Json::from_cbor(frame);
    confused[2] = static_cast<unsigned>(LocalAgentCommand::StageProfile);
    expect(!decodeLocalAgentRequest(Json::to_cbor(confused)).decoded(), "managed command accepted local source");
    auto managed = validStageRequest();
    confused = Json::from_cbor(encodeStageProfileRequest(context(stageProfileIdempotencyKey(managed)), managed));
    confused[2] = static_cast<unsigned>(LocalAgentCommand::StageLocalKeys);
    expect(!decodeLocalAgentRequest(Json::to_cbor(confused)).decoded(), "local command accepted missing source");
    for (unsigned mutation = 0U; mutation < 10U; ++mutation) {
        auto bad = Json::from_cbor(frame);
        if (mutation == 0U) bad[4][8][1] = "44444444-4444-4444-8444-444444444444";
        if (mutation == 1U) bad[4][5][0][1] = "operator-entry";
        if (mutation == 2U) bad[4][5][0][2] = "different/server";
        if (mutation == 3U) bad[4][5][0][6] = 0U;
        if (mutation == 4U) bad[4][3] = "de";
        if (mutation == 5U) bad[4][6] = Json::array({1U, 2U, 1U, 4U, 5U, 6U, 1U, std::string(64U, 'a'), 1U});
        if (mutation == 6U) bad[4][7] = Json::array({"https://operator.example", "", ""});
        if (mutation == 7U) bad[4][8][0] = "unknown-source";
        if (mutation == 8U) bad[4][5].push_back(bad[4][5][0]);
        if (mutation == 9U) bad[4][5][0][3] = "wg_adaptive";
        expect(!decodeLocalAgentRequest(Json::to_cbor(bad)).decoded(), "mixed or malformed local source admitted");
    }
    for (const std::string_view protocol : {"wg_adaptive", "amneziawg"}) {
        request.candidates.front().protocol = protocol;
        request.candidates.front().transport = CandidateTransport::Udp;
        expect(isValidLocalKeyStage(request), "saved WG/AWG stage was not admitted explicitly");
        const auto nativeFrame = encodeStageLocalKeysRequest(context(stageProfileIdempotencyKey(request)), request);
        expect(decodeLocalAgentRequest(nativeFrame).decoded(), "saved WG/AWG stage did not round trip");
        for (unsigned mutation = 0U; mutation < 4U; ++mutation) {
            auto mixed = Json::from_cbor(nativeFrame);
            if (mutation == 0U) mixed[4][5][0][1] = "operator-entry";
            if (mutation == 1U) mixed[4][5][0][2] = "operator/server";
            if (mutation == 2U) mixed[4][5][0][6] = 0U;
            if (mutation == 3U) mixed[4][3] = "de";
            expect(!decodeLocalAgentRequest(Json::to_cbor(mixed)).decoded(),
                "saved WG/AWG stage acquired operator authority");
        }
        request.candidates.front().transport = CandidateTransport::TcpTls;
        expect(!isValidLocalKeyStage(request), "saved WG/AWG accepted a non-UDP transport");
    }
    for (const std::string_view unsupported : {"openvpn", "hy2_adaptive"}) {
        request.candidates.front().protocol = unsupported;
        expect(!isValidLocalKeyStage(request), "local source exposed an unimplemented configuration importer");
    }
    UnavailableLocalAgentClient oldAgent;
    expect(oldAgent.stageLocalKeys(std::move(request)).error == LocalAgentError::CapabilityUnavailable,
        "unsupported client silently accepted local source");
}

[[nodiscard]] LocalAgentSessionSelection selection()
{
    return {
        .profileId =
            "22222222-2222-4222-8222-222222222222",
        .deviceId =
            "33333333-3333-4333-8333-333333333333",
        .manifestVersion = 42U,
        .candidateId =
            "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
    };
}

[[nodiscard]] LocalAgentSessionSelection reserveSelection()
{
    auto value = selection();
    value.candidateId =
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    return value;
}

[[nodiscard]] LocalAgentTunnelIdentity activeIdentity()
{
    return {
        .selection = selection(),
        .generation = 11U,
        .interfaceId = 0x100000002ULL,
    };
}

[[nodiscard]] LocalAgentTunnelIdentity reserveIdentity(
    const std::uint64_t interfaceId = 0x100000003ULL)
{
    return {
        .selection = reserveSelection(),
        .generation = 12U,
        .interfaceId = interfaceId,
    };
}

[[nodiscard]] LocalAgentHealthSnapshot reserveHealthSnapshot()
{
    return {
        .selection = reserveSelection(),
        .engineHealthy = true,
        .nativeAuthenticated = true,
        .rxObserved = true,
        .dnsHealthy = false,
        .egressProbeHealthy = false,
        .hardFailure = false,
        .rxBytes = 8192U,
        .txBytes = 4096U,
    };
}

void challengeRoundTripIsExact()
{
    LocalAgentNonce clientNonce{};
    LocalAgentNonce serverNonce{};
    for (std::size_t index = 0;
         index < clientNonce.size();
         ++index) {
        clientNonce[index] =
            static_cast<std::uint8_t>(index);
        serverNonce[index] =
            static_cast<std::uint8_t>(index + 32U);
    }

    const auto decodedClient =
        devour::agent::decodeClientHello(
            devour::agent::encodeClientHello(clientNonce));
    expect(decodedClient.decoded(), "client hello was rejected");
    expect(
        *decodedClient.value == clientNonce,
        "client nonce changed");

    const auto decodedServer =
        devour::agent::decodeServerHello(
            devour::agent::encodeServerHello(
                clientNonce, serverNonce));
    expect(decodedServer.decoded(), "server hello was rejected");
    expect(
        decodedServer.value->echoedClientNonce == clientNonce &&
            decodedServer.value->serverNonce == serverNonce,
        "server hello nonce binding changed");

    const auto decodedFinish =
        devour::agent::decodeClientFinish(
            devour::agent::encodeClientFinish(serverNonce));
    expect(decodedFinish.decoded(), "client finish was rejected");
    expect(
        *decodedFinish.value == serverNonce,
        "server nonce echo changed");
}

void capabilitiesRoundTripIsStrict()
{
    const auto request =
        devour::agent::decodeLocalAgentRequest(
            devour::agent::encodeCapabilitiesRequest(
                context({})));
    expect(request.decoded(), "capabilities request rejected");
    expect(
        request.value->command ==
            LocalAgentCommand::Capabilities,
        "capabilities command changed");
    expect(
        request.value->context.requestId == RequestId,
        "capabilities request ID changed");
    expect(
        !request.value->stageProfile.has_value(),
        "capabilities request carried a profile");

    LocalAgentWireResponse response{
        .requestId = std::string(RequestId),
        .capabilities =
            LocalAgentCapabilities{
                .available = true,
                .protocolVersion =
                    LocalAgentProtocolVersion,
                .maximumRequestBytes = 4096U,
                .supportedProtocols = {"wg_adaptive"},
                .sessionCommandsAvailable = true,
                .healthCommandAvailable = true,
                .profileBootId = std::string(64U, 'a'),
                .profileBootElapsedMilliseconds = 100000U,
            },
    };
    const auto decoded =
        devour::agent::decodeLocalAgentResponse(
            devour::agent::encodeLocalAgentResponse(response));
    expect(decoded.decoded(), "capabilities response rejected");
    expect(
        decoded.value->capabilities.has_value(),
        "capabilities payload lost");
    expect(
        decoded.value->capabilities->supportedProtocols ==
            std::vector<std::string>{"wg_adaptive"},
        "protocol capabilities changed");
    expect(
        decoded.value->capabilities->
            sessionCommandsAvailable,
        "session capability changed");
    expect(
        decoded.value->capabilities->
            healthCommandAvailable,
        "health capability changed");
    expect(decoded.value->capabilities->profileBootId == std::optional<std::string>(std::string(64U, 'a')),
        "privileged boot identity was lost across capabilities wire");
    expect(decoded.value->capabilities->profileBootElapsedMilliseconds == std::optional<std::uint64_t>(100000U),
        "privileged elapsed evidence was lost across capabilities wire");
    auto missingBootField = Json::from_cbor(devour::agent::encodeLocalAgentResponse(response));
    missingBootField[4].erase(missingBootField[4].begin() + 6);
    expect(!devour::agent::decodeLocalAgentResponse(Json::to_cbor(missingBootField)).decoded(),
        "legacy capabilities shape silently dropped freshness evidence");
    for (const auto malformedBoot : {Json(""), Json(std::string(64U, 'A')),
        Json(std::string(63U, 'a')), Json(std::string(65U, 'a')), Json(7U)}) {
        auto malformed = Json::from_cbor(devour::agent::encodeLocalAgentResponse(response));
        malformed[4][6] = malformedBoot;
        expect(!devour::agent::decodeLocalAgentResponse(Json::to_cbor(malformed)).decoded(),
            "malformed privileged boot identity was accepted");
    }
    response.capabilities->profileBootId.reset();
    response.capabilities->profileBootElapsedMilliseconds.reset();
    const auto absent = devour::agent::decodeLocalAgentResponse(
        devour::agent::encodeLocalAgentResponse(response));
    expect(absent.decoded() && !absent.value->capabilities->profileBootId,
        "explicitly unavailable boot identity did not remain absent");
    for (const auto elapsed : {Json(1U), Json(-1), Json(1.5), Json("1")}) {
        auto malformed = Json::from_cbor(devour::agent::encodeLocalAgentResponse(response));
        malformed[4][7] = elapsed;
        expect(!devour::agent::decodeLocalAgentResponse(Json::to_cbor(malformed)).decoded(),
            "unpaired elapsed evidence was accepted");
    }
    response.capabilities->profileBootId = std::string(64U, 'a');
    expect(!devour::agent::decodeLocalAgentResponse(
        devour::agent::encodeLocalAgentResponse(response)).decoded(),
        "boot identity without elapsed evidence was accepted");
    for (const auto malformedElapsed : {Json(-1), Json(1.5), Json("1"), Json(true)}) {
        auto malformed = Json::from_cbor(devour::agent::encodeLocalAgentResponse(response));
        malformed[4][7] = malformedElapsed;
        expect(!devour::agent::decodeLocalAgentResponse(Json::to_cbor(malformed)).decoded(),
            "malformed elapsed evidence with a valid boot identity was accepted");
    }
    response.capabilities->profileBootElapsedMilliseconds = 0U;
    const auto atBoot = devour::agent::decodeLocalAgentResponse(
        devour::agent::encodeLocalAgentResponse(response));
    expect(atBoot.decoded() && atBoot.value->capabilities->profileBootElapsedMilliseconds == 0U,
        "initial zero elapsed sample was incorrectly treated as unavailable");
}

void unavailableProtocolReasonsAreBoundedAndBackwardCompatible()
{
    using namespace devour::agent;
    LocalAgentWireResponse response{.requestId = std::string(RequestId),
        .capabilities = LocalAgentCapabilities{.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = 4096U, .supportedProtocols = {"wg_adaptive"},
            .sessionCommandsAvailable = true, .healthCommandAvailable = true}};
    const auto oldFrame = encodeLocalAgentResponse(response);
    expect(Json::from_cbor(oldFrame)[4].size() == 8U && decodeLocalAgentResponse(oldFrame).decoded() &&
        decodeLocalAgentResponse(oldFrame).value->capabilities->unavailableProtocols.empty(),
        "empty optional reasons changed the old capability shape or rejected old service replies");
    response.capabilities->unavailableProtocols = {{"amneziawg", "component_missing"},
        {"hysteria2", "access_denied"}, {"openvpn", "driver_unavailable"}};
    const auto extended = Json::from_cbor(encodeLocalAgentResponse(response));
    const auto decoded = decodeLocalAgentResponse(Json::to_cbor(extended));
    expect(extended[4].size() == 9U && decoded.decoded() &&
        decoded.value->capabilities->unavailableProtocols == response.capabilities->unavailableProtocols &&
        decoded.value->capabilities->supportedProtocols == std::vector<std::string>{"wg_adaptive"},
        "optional engine failures lost their bounded reasons or disabled a supported sibling");
    for (const auto& bad : {Json::array({"unknown_engine", "component_missing"}),
            Json::array({"wg_adaptive", "component_missing"}),
            Json::array({"amneziawg", "C:\\private\\engine.exe"}),
            Json::array({"amneziawg", "unknown_reason"}),
            Json::array({"amneziawg", std::string(33U, 'a')}),
            Json::array({"amneziawg", "component_missing", "extra"})}) {
        auto malformed = extended;
        malformed[4][8][0] = bad;
        expect(!decodeLocalAgentResponse(Json::to_cbor(malformed)).decoded(),
            "unknown, contradictory or raw-detail unavailable descriptor was accepted");
    }
    auto duplicate = extended;
    duplicate[4][8].push_back(duplicate[4][8][0]);
    expect(!decodeLocalAgentResponse(Json::to_cbor(duplicate)).decoded(), "duplicate unavailable protocol was accepted");
    auto oversized = extended;
    while (oversized[4][8].size() <= protocolDescriptors().size())
        oversized[4][8].push_back(Json::array({"amneziawg", "component_unavailable"}));
    expect(!decodeLocalAgentResponse(Json::to_cbor(oversized)).decoded(), "unbounded unavailable descriptor array was accepted");
    auto wrongShape = extended;
    wrongShape[4].push_back(nullptr);
    expect(!decodeLocalAgentResponse(Json::to_cbor(wrongShape)).decoded(), "extra capability fields were accepted");
    for (const auto& [raw, expected] : std::vector<std::pair<std::string, std::string>>{
            {"component_missing", "component_missing"},
            {"RB_BOOT_PIN [OptionalEngine]: private path omitted", "integrity_rejected"},
            {"RB_OPENVPN_EXISTING_REQUIRED: diagnostic", "component_missing"},
            {"RB_OPENVPN_ADAPTER_REFUSED: diagnostic", "driver_unavailable"},
            {"RB_PROVISION_FAILED: Native IO refused (Win32 5). C:\\private\\engine.exe", "access_denied"},
            {"RB_PROVISION_FAILED: Native IO refused (Win32 2).", "component_missing"},
            {"rb_provision_failed: refused (win32=2; path=omitted)", "component_missing"},
            {"RB_PROVISION_FAILED: refused (WIN32 = 3;)", "component_missing"},
            {"rb_provision_failed: refused (wIn32=5;)", "access_denied"},
            {"RB_PROVISION_FAILED: refused (win32=25;)", "component_unavailable"},
            {"RB_PROVISION_FAILED: refused (win322;)", "component_unavailable"},
            {"Ошибка компонента (win32=2;)", "component_unavailable"},
            {"C:\\private\\untrusted reason.exe", "component_unavailable"},
            {std::string(601U, 'x'), "component_unavailable"}}) {
        expect(localAgentUnavailableReasonCode(raw) == expected,
            "registry diagnostic was not reduced to the fixed nonsecret unavailable reason");
    }
}

void unavailableProtocolLimitTracksTheExecutableRegistry()
{
    using namespace devour::agent;
    LocalAgentCapabilities capabilities{
        .available = true, .protocolVersion = LocalAgentProtocolVersion,
        .maximumRequestBytes = 4096U,
    };
    for (const auto& descriptor : protocolDescriptors()) {
        capabilities.unavailableProtocols.push_back({
            std::string(descriptor.code), "component_missing"});
    }
    expect(capabilities.unavailableProtocols.size() == protocolDescriptors().size() &&
        capabilities.unavailableProtocols.size() > 9U &&
        isValidLocalAgentUnavailableProtocols(capabilities),
        "complete unavailable protocol list exceeded a stale capability bound");
    const auto frame = encodeLocalAgentResponse({
        .requestId = std::string(RequestId), .capabilities = capabilities});
    const auto decoded = decodeLocalAgentResponse(frame);
    expect(decoded.decoded() && decoded.value->capabilities &&
        decoded.value->capabilities->unavailableProtocols == capabilities.unavailableProtocols &&
        decoded.value->capabilities->supportedProtocols.empty() &&
        !decoded.value->capabilities->sessionCommandsAvailable,
        "complete unavailable registry did not preserve the reachable agent without engines");
    const auto canonical = Json::from_cbor(frame);
    expect(canonical[4].size() == 9U,
        "unavailable registry bound update changed the existing optional capability shape");
    const auto reject = [&canonical](const LocalAgentCapabilities& invalid) {
        expect(!isValidLocalAgentUnavailableProtocols(invalid),
            "invalid unavailable registry passed the typed capability validator");
        bool encoderRejected = false;
        try {
            static_cast<void>(encodeLocalAgentResponse({
                .requestId = std::string(RequestId), .capabilities = invalid}));
        } catch (const std::invalid_argument&) {
            encoderRejected = true;
        }
        expect(encoderRejected, "invalid unavailable registry passed the capability encoder");
        auto malformed = canonical;
        malformed[4][8] = Json::array();
        for (const auto& item : invalid.unavailableProtocols) {
            malformed[4][8].push_back(Json::array({item.protocol, item.reasonCode}));
        }
        expect(!decodeLocalAgentResponse(Json::to_cbor(malformed)).decoded(),
            "invalid unavailable registry passed the capability decoder");
    };
    auto unknown = capabilities;
    unknown.unavailableProtocols.front().protocol = "unknown_engine";
    reject(unknown);
    auto duplicate = capabilities;
    duplicate.unavailableProtocols.back() = duplicate.unavailableProtocols.front();
    reject(duplicate);
    auto overcount = capabilities;
    overcount.unavailableProtocols.push_back(overcount.unavailableProtocols.front());
    reject(overcount);
}

void encryptionIdentityRoundTripIsStrict()
{
    const auto request =
        devour::agent::decodeLocalAgentRequest(
            devour::agent::encodeEncryptionIdentityRequest(
                context({})));
    expect(request.decoded(), "identity request rejected");
    expect(
        request.value->command ==
            LocalAgentCommand::EncryptionIdentity,
        "identity command changed");
    expect(
        request.value->context.idempotencyKey.empty(),
        "identity request carried idempotency key");

    auto generated =
        devour::agent::generateAgentEncryptionIdentity();
    expect(generated.loaded(), "identity generation failed");
    LocalAgentWireResponse response{
        .requestId = std::string(RequestId),
        .encryptionIdentity =
            generated.material->identity,
    };
    const auto encoded =
        devour::agent::encodeLocalAgentResponse(response);
    const auto decoded =
        devour::agent::decodeLocalAgentResponse(encoded);
    expect(decoded.decoded(), "identity response rejected");
    expect(
        decoded.value->encryptionIdentity.has_value() &&
            decoded.value->encryptionIdentity->keyId ==
                generated.material->identity.keyId &&
            decoded.value->encryptionIdentity->publicKey ==
                generated.material->identity.publicKey,
        "identity response changed");

    auto malformed = Json::from_cbor(encoded);
    malformed[4][0] = "X25519-invalid";
    expect(
        !devour::agent::decodeLocalAgentResponse(
             Json::to_cbor(malformed))
             .decoded(),
        "non-canonical identity was accepted");
}

void stageProfileRoundTripPreservesCiphertext()
{
    const auto frame =
        devour::agent::encodeStageProfileRequest(
            context("stage:profile:42"),
            validStageRequest());
    const auto decoded =
        devour::agent::decodeLocalAgentRequest(frame);

    expect(decoded.decoded(), "stage request rejected");
    expect(
        decoded.value->command ==
            LocalAgentCommand::StageProfile,
        "stage command changed");
    expect(
        decoded.value->stageProfile.has_value(),
        "stage payload lost");
    expect(
        decoded.value->stageProfile->candidates.size() == 2U,
        "candidate count changed");
    expect(
        decoded.value->stageProfile->expectedExitRegion == "de",
        "expected exit region changed across CBOR");
    expect(
        decoded.value->stageProfile->connectGraceSeconds == 30U,
        "connect grace changed across CBOR");
    expect(
        decoded.value->stageProfile->candidates.front()
                .probePolicy ==
            AgentHealthProbePolicy::TunnelNativeHttps204,
        "health probe policy changed across CBOR");
    expect(
        decoded.value->stageProfile->candidates.back()
                .probePolicy ==
            AgentHealthProbePolicy::
                TunnelNativeHttps204ConnectivityOnly,
        "connectivity-only probe policy changed across CBOR");
    const auto ciphertext =
        decoded.value->stageProfile->candidates.front()
            .encryptedConfiguration.bytes();
    expect(
        ciphertext.size() == 4U &&
            ciphertext.front() == 1U &&
            ciphertext.back() == 4U,
        "ciphertext changed across CBOR");
}

void stageProfileAcceptsFortyCandidatesAndRejectsFortyOne()
{
    StageProfileRequest request{
        .profileId = "22222222-2222-4222-8222-222222222222",
        .deviceId = "33333333-3333-4333-8333-333333333333",
        .manifestVersion = 42U,
        .expectedExitRegion = "de",
    };
    for (std::size_t index = 0U; index < 40U; ++index) {
        request.candidates.push_back(candidate(
            "aaaaaaaa-aaaa-4aaa-8aaa-" +
                std::to_string(100000000000ULL + index), 1U));
    }
    const auto decoded = devour::agent::decodeLocalAgentRequest(
        devour::agent::encodeStageProfileRequest(context("stage:40"), request));
    expect(decoded.decoded() &&
               decoded.value->stageProfile->candidates.size() == 40U,
           "local agent rejected the server's expanded candidate inventory");
    request.candidates.push_back(candidate(
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", 1U));
    expect(!devour::agent::decodeLocalAgentRequest(
               devour::agent::encodeStageProfileRequest(context("stage:41"), request)).decoded(),
           "local agent admitted a candidate beyond its bounded inventory");
}

void probePolicyAcceptsExactlyTheKnownSet()
{
    expect(
        devour::agent::isKnownAgentHealthProbePolicy(0U) &&
            devour::agent::isKnownAgentHealthProbePolicy(1U),
        "an assigned probe policy was reported unknown");
    expect(
        !devour::agent::isKnownAgentHealthProbePolicy(2U) &&
            !devour::agent::isKnownAgentHealthProbePolicy(
                0xffU),
        "an unassigned probe policy was reported known");
    expect(
        devour::agent::agentHealthProbePolicyAssertsExitRegion(
            AgentHealthProbePolicy::TunnelNativeHttps204),
        "the default policy stopped asserting the exit region");
    expect(
        !devour::agent::
            agentHealthProbePolicyAssertsExitRegion(
                AgentHealthProbePolicy::
                    TunnelNativeHttps204ConnectivityOnly),
        "the connectivity-only policy claimed exit-region "
        "evidence");

    const auto payload =
        devour::agent::encodeStageProfilePayload(
            validStageRequest());
    const auto decoded =
        devour::agent::decodeStageProfilePayload(payload);
    expect(
        decoded.decoded() &&
            decoded.value->candidates.front().probePolicy ==
                AgentHealthProbePolicy::
                    TunnelNativeHttps204 &&
            decoded.value->candidates.back().probePolicy ==
                AgentHealthProbePolicy::
                    TunnelNativeHttps204ConnectivityOnly,
        "both assigned probe policies did not survive the codec");

    // Field 6 of an encoded candidate is the probe policy. The
    // decoder must accept exactly the assigned codes, never any
    // integer that happens to satisfy the range check.
    for (const std::uint64_t assigned :
         {std::uint64_t{0U}, std::uint64_t{1U}}) {
        auto value = Json::from_cbor(payload);
        value[5][0][6] = assigned;
        value[5][1][6] = assigned;
        const auto accepted =
            devour::agent::decodeStageProfilePayload(
                Json::to_cbor(value));
        expect(
            accepted.decoded() &&
                static_cast<std::uint64_t>(
                    accepted.value->candidates.front()
                        .probePolicy) == assigned &&
                static_cast<std::uint64_t>(
                    accepted.value->candidates.back()
                        .probePolicy) == assigned,
            "assigned probe policy " +
                std::to_string(assigned) +
                " did not round trip on the wire");
    }

    for (const std::uint64_t unassigned :
         {std::uint64_t{2U},
          std::uint64_t{3U},
          std::uint64_t{0xffU},
          std::uint64_t{0x100U}}) {
        auto value = Json::from_cbor(payload);
        value[5][0][6] = unassigned;
        expect(
            !devour::agent::decodeStageProfilePayload(
                 Json::to_cbor(value))
                 .decoded(),
            "unassigned probe policy " +
                std::to_string(unassigned) +
                " was accepted on the wire");
    }

    auto negative = Json::from_cbor(payload);
    negative[5][0][6] = -1;
    expect(
        !devour::agent::decodeStageProfilePayload(
             Json::to_cbor(negative))
             .decoded(),
        "negative probe policy was accepted on the wire");

    auto textual = Json::from_cbor(payload);
    textual[5][0][6] = "tunnel-native+https204";
    expect(
        !devour::agent::decodeStageProfilePayload(
             Json::to_cbor(textual))
             .decoded(),
        "textual probe policy was accepted on the wire");

    auto missing = Json::from_cbor(payload);
    missing[5][0].erase(missing[5][0].begin() + 6);
    expect(
        !devour::agent::decodeStageProfilePayload(
             Json::to_cbor(missing))
             .decoded(),
        "candidate without a probe policy was accepted");
}

void signedValidityRoundTripIsStrict()
{
    auto request = validStageRequest();
    const auto legacyPayload = devour::agent::encodeStageProfilePayload(request);
    const auto legacy = Json::from_cbor(legacyPayload);
    expect(legacy.size() == 7U && legacy[6].is_null(),
        "schema1 must explicitly encode absent validity");
    const auto legacyDecoded = devour::agent::decodeStageProfilePayload(legacyPayload);
    expect(legacyDecoded.decoded() && !legacyDecoded.value->validity,
        "schema1 unexpectedly acquired validity");
    request.validity = validProfileValidity();
    const auto payload = devour::agent::encodeStageProfilePayload(request);
    const auto decoded = devour::agent::decodeStageProfilePayload(payload);
    expect(decoded.decoded() && decoded.value->validity == request.validity,
        "signed validity did not round trip");
    const auto value = Json::from_cbor(payload);
    expect(value.size() == 7U && value[5].size() == 2U && value[6] == Json::array({
        1789552800U, 1789556400U, 1789552860U, 1789639200U,
        1789642800U, 1789646400U, 7U, std::string(64U, 'a'), 100000U}),
        "signed validity fields changed order");
    expect(devour::agent::stageProfilePayloadDigest(request) !=
        devour::agent::stageProfilePayloadDigest(validStageRequest()),
        "validity is absent from the durable stage digest");

    auto reject = [&](Json altered) {
        expect(!devour::agent::decodeStageProfilePayload(Json::to_cbor(altered)).decoded(),
            "malformed validity was accepted");
    };
    auto missing = value;
    missing.erase(missing.begin() + 6);
    reject(missing);
    auto extra = value;
    extra.push_back(nullptr);
    reject(extra);
    for (const auto malformed : {Json::object(), Json::array(), Json(true), Json("valid")}) {
        auto altered = value;
        altered[6] = malformed;
        reject(altered);
    }
    for (std::size_t index = 0U; index < 7U; ++index) {
        auto negative = value;
        negative[6][index] = -1;
        reject(negative);
        auto floating = value;
        floating[6][index] = 1.0;
        reject(floating);
        auto truncated = value;
        truncated[6].erase(truncated[6].begin() + index);
        reject(truncated);
    }
    auto extraValidity = value;
    extraValidity[6].push_back(0U);
    reject(extraValidity);
    auto oldSevenFields = value;
    oldSevenFields[6].erase(oldSevenFields[6].begin() + 7);
    reject(oldSevenFields);
    auto missingElapsed = value;
    missingElapsed[6].erase(missingElapsed[6].begin() + 8);
    reject(missingElapsed);
    for (const auto malformedElapsed : {Json(nullptr), Json(-1), Json(1.5), Json("1")}) {
        auto altered = value;
        altered[6][8] = malformedElapsed;
        reject(altered);
    }
    for (const auto malformedBoot : {Json(nullptr), Json(7U), Json(std::string(64U, 'A')),
        Json(std::string(63U, 'a')), Json(std::string(65U, 'a')), Json(std::string(64U, 'g'))}) {
        auto altered = value;
        altered[6][7] = malformedBoot;
        reject(altered);
    }

    const std::vector<std::function<void(AgentProfileValidity&)>> invalidCases{
        [](auto& v) { v.issuedAtUnixSeconds = 0U; },
        [](auto& v) { v.epoch = 0U; },
        [](auto& v) { v.bootSessionId.clear(); },
        [](auto& v) { v.notBeforeUnixSeconds = v.issuedAtUnixSeconds - 1U; },
        [](auto& v) { v.refreshAfterUnixSeconds = v.notBeforeUnixSeconds - 1U; },
        [](auto& v) { v.refreshAfterUnixSeconds = v.offlineUsableUntilUnixSeconds; },
        [](auto& v) { v.continueExistingUntilUnixSeconds = v.offlineUsableUntilUnixSeconds - 1U; },
        [](auto& v) { v.notAfterUnixSeconds = v.continueExistingUntilUnixSeconds - 1U; },
        [](auto& v) { v.notAfterUnixSeconds = 4102444801ULL; },
        [](auto& v) {
            v.offlineUsableUntilUnixSeconds = v.issuedAtUnixSeconds + 48U * 3600U + 1U;
            v.continueExistingUntilUnixSeconds = v.offlineUsableUntilUnixSeconds;
            v.notAfterUnixSeconds = v.offlineUsableUntilUnixSeconds;
        },
        [](auto& v) {
            v.continueExistingUntilUnixSeconds = v.offlineUsableUntilUnixSeconds + 24U * 3600U + 1U;
            v.notAfterUnixSeconds = v.continueExistingUntilUnixSeconds;
        },
    };
    for (const auto& change : invalidCases) {
        auto invalid = validStageRequest();
        invalid.validity = validProfileValidity();
        change(*invalid.validity);
        expect(!devour::agent::isValidAgentProfileValidity(*invalid.validity),
            "invalid validity passed shared validation");
        expect(!devour::agent::decodeStageProfilePayload(
            devour::agent::encodeStageProfilePayload(invalid)).decoded(),
            "invalid validity passed wire validation");
    }
    auto boundary = validProfileValidity();
    boundary.notBeforeUnixSeconds = boundary.issuedAtUnixSeconds;
    boundary.refreshAfterUnixSeconds = boundary.issuedAtUnixSeconds;
    boundary.offlineUsableUntilUnixSeconds = boundary.issuedAtUnixSeconds + 48U * 3600U;
    boundary.continueExistingUntilUnixSeconds = boundary.offlineUsableUntilUnixSeconds + 24U * 3600U;
    boundary.notAfterUnixSeconds = boundary.continueExistingUntilUnixSeconds;
    expect(devour::agent::isValidAgentProfileValidity(boundary),
        "exact maximum policy windows were rejected");
}

void profileValidityErrorsRoundTrip()
{
    const std::vector<std::pair<LocalAgentSessionError, std::string_view>> errors{
        {LocalAgentSessionError::ProfileNotYetValid, "profile_not_yet_valid"},
        {LocalAgentSessionError::ProfileExpired, "profile_expired"},
        {LocalAgentSessionError::ClockUntrusted, "clock_untrusted"},
    };
    for (const auto& [error, code] : errors) {
        expect(devour::agent::localAgentSessionErrorCode(error) == code,
            "profile validity error code changed");
        LocalAgentWireResponse response{
            .requestId = std::string(RequestId),
            .session = devour::agent::LocalAgentSessionResult{.sessionError = error},
        };
        auto decoded = devour::agent::decodeLocalAgentResponse(
            devour::agent::encodeLocalAgentResponse(response));
        expect(decoded.decoded() && decoded.value->session->sessionError == error,
            "profile validity session error changed across wire");
        response.session.reset();
        response.health = LocalAgentHealthResult{.sessionError = error};
        decoded = devour::agent::decodeLocalAgentResponse(
            devour::agent::encodeLocalAgentResponse(response));
        expect(decoded.decoded() && decoded.value->health->sessionError == error,
            "profile validity health error changed across wire");
        auto unknown = Json::from_cbor(devour::agent::encodeLocalAgentResponse(response));
        unknown[4][1] = static_cast<std::uint64_t>(LocalAgentSessionError::ClockUntrusted) + 1U;
        expect(!devour::agent::decodeLocalAgentResponse(Json::to_cbor(unknown)).decoded(),
            "unassigned session error entered wire");
    }
}

void connectionSplitPolicyIsAtomicStrictAndLegacyOff()
{
    using namespace devour::agent;
    const SplitTunnelPolicy policy{.mode = SplitTunnelMode::Exclude, .prefixes = {{0x08080800U, 24U}}};
    for (const bool standby : {false, true}) {
        const auto requestContext = context(standby ? "prepare-standby:11111111-1111-4111-8111-111111111111"
            : "connect-session:11111111-1111-4111-8111-111111111111");
        const auto frame = standby ? encodePrepareStandbyRequest(requestContext, selection(), policy)
            : encodeConnectSessionRequest(requestContext, selection(), policy);
        const auto decoded = decodeLocalAgentRequest(frame);
        expect(decoded.decoded() && decoded.value->sessionSelection == selection() &&
            decoded.value->splitTunnelPolicy == policy, "connection policy did not round trip with selection");
        auto json = Json::from_cbor(frame);
        expect(json[4].size() == 3U && json[4][0] == (standby ? "prepare_policy_v1" : "connect_policy_v1"),
            "connection policy lost its fail-closed version tag");
        for (const unsigned fault : {0U, 1U, 2U, 3U, 4U, 5U}) {
            auto bad = json;
            switch (fault) {
            case 0U: bad[4][0] = standby ? "connect_policy_v1" : "prepare_policy_v1"; break;
            case 1U: bad[4][2][0] = 2U; break;
            case 2U: bad[4][2][0] = 0U; break; // Off cannot smuggle exclusions.
            case 3U: bad[4][2][1][0][0] = 0x08080801U; break; // Host bits.
            case 4U: bad[4][2][1].push_back(bad[4][2][1][0]); break;
            default: bad[4].push_back(nullptr); break;
            }
            expect(!decodeLocalAgentRequest(Json::to_cbor(bad)).decoded(), "malformed inline policy was accepted");
        }
        const auto legacy = decodeLocalAgentRequest(standby ? encodePrepareStandbyRequest(requestContext, selection())
            : encodeConnectSessionRequest(requestContext, selection()));
        expect(legacy.decoded() && legacy.value->splitTunnelPolicy == SplitTunnelPolicy{},
            "legacy selection request did not explicitly select Off");
    }
    class LegacyClient final : public ILocalAgentClient {
    public:
        LocalAgentCapabilities capabilities() override { return {}; }
        LocalAgentResult stageProfile(StageProfileRequest) override { return {}; }
        LocalAgentSessionResult connectSession(LocalAgentSessionSelection, std::string) override
        { ++connects; return {}; }
        LocalAgentStandbyResult prepareStandby(LocalAgentSessionSelection, std::string) override
        { ++prepares; return {}; }
        unsigned connects{0U}, prepares{0U};
    } legacyClient;
    ILocalAgentClient& base = legacyClient;
    expect(base.connectSession(selection(), "connect-policy", policy).error == LocalAgentError::CapabilityUnavailable &&
        base.prepareStandby(selection(), "prepare-policy", policy).error == LocalAgentError::CapabilityUnavailable &&
        legacyClient.connects == 0U && legacyClient.prepares == 0U,
        "legacy client implementation falsely acknowledged non-Off policy");
    expect(base.connectSession(selection(), "connect-off", {}).succeeded() &&
        base.prepareStandby(selection(), "prepare-off", {}).succeeded() &&
        legacyClient.connects == 1U && legacyClient.prepares == 1U,
        "explicit Off did not preserve legacy base forwarding");
}

void automaticConnectAuthorityIsStrictAndLegacyCompatible()
{
    using namespace devour::agent;
    const auto requestContext = context("connect-session:11111111-1111-4111-8111-111111111111");
    const SplitTunnelPolicy policy{.mode = SplitTunnelMode::Exclude, .prefixes = {{0x08080800U, 24U}}};
    protection::Generation authority; authority.machineSessionId.fill(7U); authority.value = 42U;
    const auto legacyRaw = encodeConnectSessionRequest(requestContext, selection());
    const auto legacyPolicy = encodeConnectSessionRequest(requestContext, selection(), policy);
    expect(encodeConnectSessionRequest(requestContext, selection(), policy, std::nullopt) == legacyPolicy,
        "absent authority changed the legacy policy encoding");
    for (const auto& bytes : {legacyRaw, legacyPolicy}) {
        const auto legacy = decodeLocalAgentRequest(bytes);
        expect(legacy.decoded() && !legacy.value->connectAuthority && legacy.value->sessionSelection == selection(),
            "legacy raw/policy Connect acquired or lost authority/selection");
    }
    const auto encoded = encodeConnectSessionRequest(requestContext, selection(), policy, authority);
    const auto decoded = decodeLocalAgentRequest(encoded);
    expect(decoded.decoded() && decoded.value->connectAuthority == authority &&
        decoded.value->sessionSelection == selection() && decoded.value->splitTunnelPolicy == policy,
        "automatic Connect did not retain exact original Start authority and policy");
    const auto json = Json::from_cbor(encoded);
    expect(json[4].size() == 4U && json[4][0] == "connect_policy_v1" &&
        json[4][3][0].is_binary() && json[4][3][0].get_binary().size() == 16U && json[4][3][1] == 42U,
        "automatic Connect authority is not a bounded typed generation");
    for (unsigned fault = 0U; fault != 9U; ++fault) {
        auto bad = json;
        switch (fault) {
        case 0U: bad[4][3] = nullptr; break;
        case 1U: bad[4][3][0] = Json::binary(std::vector<std::uint8_t>(16U, 0U)); break;
        case 2U: bad[4][3][0] = Json::binary(std::vector<std::uint8_t>(15U, 7U)); break;
        case 3U: bad[4][3][1] = 0U; break;
        case 4U: bad[4][3][1] = -1; break;
        case 5U: bad[4][3][1] = "42"; break;
        case 6U: bad[4][3].push_back(nullptr); break;
        case 7U: bad[4].push_back(nullptr); break;
        default: bad[4][0] = "prepare_policy_v1"; break;
        }
        expect(!decodeLocalAgentRequest(Json::to_cbor(bad)).decoded(),
            "malformed or ambiguous automatic Connect authority was accepted");
    }
    auto standby = Json::from_cbor(encodePrepareStandbyRequest(
        context("prepare-standby:11111111-1111-4111-8111-111111111111"), selection(), policy));
    standby[4].push_back(json[4][3]);
    expect(!decodeLocalAgentRequest(Json::to_cbor(standby)).decoded(),
        "Connect-only authority extension was admitted on standby");
    for (const bool zeroSession : {false, true}) {
        auto invalid = authority;
        if (zeroSession) invalid.machineSessionId.fill(0U); else invalid.value = 0U;
        bool refused = false;
        try { static_cast<void>(encodeConnectSessionRequest(requestContext, selection(), policy, invalid)); }
        catch (const std::invalid_argument&) { refused = true; }
        expect(refused, "encoder emitted a zero automatic Connect authority");
    }
    class CustomClient final : public ILocalAgentClient {
    public:
        LocalAgentCapabilities capabilities() override { return {}; }
        LocalAgentResult stageProfile(StageProfileRequest) override { return {}; }
        LocalAgentSessionResult connectSession(LocalAgentSessionSelection, std::string, SplitTunnelPolicy value) override
        { ++connects; seenPolicy = std::move(value); return {}; }
        unsigned connects{0U}; SplitTunnelPolicy seenPolicy;
    } custom;
    ILocalAgentClient& base = custom;
    expect(base.connectSession(selection(), requestContext.idempotencyKey, policy, authority).succeeded() &&
        custom.connects == 1U && custom.seenPolicy == policy,
        "authority overload bypassed an existing custom adapter's policy overload");
}

void ownerStopMarkerHasStrictOptionalStatusExtension()
{
    using namespace devour::agent;
    protection::Generation generation; generation.machineSessionId.fill(7U); generation.value = 42U;
    auto stop = generation; stop.value = 39U;
    auto reconnect = generation; reconnect.value = 41U;
    ProtectionSnapshot snapshot{.available = true, .generation = generation,
        .observed = ProtectionObservation::Open, .error = protection::ProtectionError::None};
    const auto encode = [&](const ProtectionSnapshot& value) {
        return encodeLocalAgentResponse({.requestId = std::string(RequestId), .protection = value});
    };
    const auto legacy = encode(snapshot);
    expect(Json::from_cbor(legacy)[4].size() == 11U && decodeLocalAgentResponse(legacy).decoded(),
        "ordinary status legacy shape changed");
    snapshot.normalRequestReleased = true;
    expect(Json::from_cbor(encode(snapshot))[4].size() == 12U,
        "terminal status legacy shape changed");
    snapshot.reconnectEpoch = reconnect;
    const auto oldReceipt = encode(snapshot);
    expect(Json::from_cbor(oldReceipt)[4].size() == 13U && decodeLocalAgentResponse(oldReceipt).decoded(),
        "reconnect receipt legacy shape changed");
    snapshot.normalRequestReleased = false;
    snapshot.reconnectEpoch.reset();
    snapshot.lastOwnerStop = stop;
    const auto stopOnly = Json::from_cbor(encode(snapshot));
    const auto decodedStop = decodeLocalAgentResponse(Json::to_cbor(stopOnly));
    expect(stopOnly[4].size() == 14U && stopOnly[4][11] == false && stopOnly[4][12].is_null() &&
        decodedStop.decoded() && decodedStop.value->protection->lastOwnerStop == stop &&
        !decodedStop.value->protection->reconnectEpoch && !decodedStop.value->protection->normalRequestReleased,
        "owner Stop marker lost its optional placeholder or became a terminal reconnect receipt");
    snapshot.reconnectEpoch = reconnect;
    const auto withReceipt = decodeLocalAgentResponse(encode(snapshot));
    expect(withReceipt.decoded() && withReceipt.value->protection->lastOwnerStop == stop &&
        withReceipt.value->protection->reconnectEpoch == reconnect,
        "owner Stop marker and independent reconnect receipt did not round trip together");
    snapshot.phase = protection::ProtectionPhase::OnlineProtected;
    expect(decodeLocalAgentResponse(encode(snapshot)).decoded(),
        "historical Stop marker disappeared when a later explicit Start became online");
    for (unsigned fault = 0U; fault != 8U; ++fault) {
        auto bad = stopOnly;
        switch (fault) {
        case 0U: bad[4][13] = nullptr; break;
        case 1U: bad[4][13][1] = 0U; break;
        case 2U: bad[4][13][1] = 43U; break;
        case 3U: bad[4][13][0] = Json::binary(std::vector<std::uint8_t>(16U, 8U)); break;
        case 4U: bad[4][13][0] = Json::binary(std::vector<std::uint8_t>(15U, 7U)); break;
        case 5U: bad[4][12] = false; break;
        case 6U: bad[4][11] = nullptr; break;
        default: bad[4].push_back(nullptr); break;
        }
        expect(!decodeLocalAgentResponse(Json::to_cbor(bad)).decoded(),
            "malformed or cross-epoch/future owner Stop marker was accepted");
    }
    auto malformedOldReceipt = Json::from_cbor(oldReceipt);
    malformedOldReceipt[4][12] = nullptr;
    expect(!decodeLocalAgentResponse(Json::to_cbor(malformedOldReceipt)).decoded(),
        "legacy reconnect receipt accepted a new-shape-only null placeholder");
}

void ownerStopCleanupOutcomeBelongsToTheCurrentOwnerStop()
{
    using namespace devour::agent;
    protection::Generation stop; stop.machineSessionId.fill(7U); stop.value = 42U;
    for (const auto outcome : {OwnerStopCleanup::Retrying, OwnerStopCleanup::EmergencySweepCompleted, OwnerStopCleanup::EmergencySweepFailed}) {
        const ProtectionSnapshot snapshot{.available = true, .generation = stop, .observed = ProtectionObservation::Open,
            .error = protection::ProtectionError::CleanupRequired, .lastOwnerStop = stop, .ownerStopCleanup = outcome};
        const auto bytes = encodeLocalAgentResponse({.requestId = std::string(RequestId), .protection = snapshot});
        const auto json = Json::from_cbor(bytes);
        const auto decoded = decodeLocalAgentResponse(bytes);
        expect(decoded.decoded() && decoded.value->protection->ownerStopCleanup == outcome &&
            json[4].size() == 16U && json[4][14].is_null(), "owner Stop cleanup outcome did not round-trip");
        for (unsigned fault = 0U; fault != 4U; ++fault) {
            auto bad = json;
            switch (fault) {
            case 0U: bad[4][15] = 4U; break;
            case 1U: bad[4][15] = 0U; break;
            case 2U: bad[4][13][1] = stop.value - 1U; break;
            default: bad[4][10] = static_cast<unsigned>(protection::ProtectionError::None); break;
            }
            expect(!decodeLocalAgentResponse(Json::to_cbor(bad)).decoded(), "invalid or mismatched Stop cleanup outcome was accepted");
        }
    }
}

void explicitStartGrantIsPrivateStrictAndSeparatelyNegotiated()
{
    using namespace devour::agent;
    protection::Generation authority; authority.machineSessionId.fill(7U); authority.value = 42U;
    const ProtectionSnapshot grant{.error = protection::ProtectionError::None, .explicitStartAuthority = authority};
    const auto bytes = encodeLocalAgentResponse({.requestId = std::string(RequestId), .protection = grant});
    const auto json = Json::from_cbor(bytes);
    const auto decoded = decodeLocalAgentResponse(bytes);
    expect(decoded.decoded() && decoded.value->protection &&
        decoded.value->protection->explicitStartAuthority == authority && !decoded.value->protection->available &&
        decoded.value->protection->generation == protection::Generation{} &&
        !decoded.value->protection->lastOwnerStop && !decoded.value->protection->reconnectEpoch &&
        json[4].size() == 15U && json[4][12].is_null() && json[4][13].is_null(),
        "explicit Start grant exposed previous owner status or lost its independent private authority");
    for (unsigned fault = 0U; fault != 25U; ++fault) {
        auto bad = json;
        switch (fault) {
        case 0U: bad[4][1] = true; break;
        case 1U: bad[4][2] = static_cast<unsigned>(protection::ProtectionMode::Normal); break;
        case 2U: bad[4][3] = static_cast<unsigned>(protection::ProtectionPhase::RecoveryProtected); break;
        case 3U: bad[4][4][1] = 1U; break;
        case 4U: bad[4][4][0] = Json::binary(std::vector<std::uint8_t>(16U, 7U)); break;
        case 5U: case 6U: case 7U: case 8U: case 9U: case 10U: bad[4][5][fault - 5U] = true; break;
        case 11U: bad[4][6] = static_cast<unsigned>(ProtectionObservation::Open); break;
        case 12U: bad[4][7] = 300U; break;
        case 13U: bad[4][8] = true; break;
        case 14U: bad[4][9] = true; break;
        case 15U: bad[4][10] = static_cast<unsigned>(protection::ProtectionError::MachineBusy); break;
        case 16U: bad[4][11] = true; break;
        case 17U: bad[4][12] = bad[4][14]; break;
        case 18U: bad[4][13] = bad[4][14]; break;
        case 19U: bad[4][14][1] = 0U; break;
        case 20U: bad[4][14][0] = Json::binary(std::vector<std::uint8_t>(16U, 0U)); break;
        case 21U: bad[4][14][0] = Json::binary(std::vector<std::uint8_t>(15U, 7U)); break;
        case 22U: bad[4][14] = nullptr; break;
        case 23U: bad[4][13] = false; break;
        default: bad[4].push_back(nullptr); break;
        }
        expect(!decodeLocalAgentResponse(Json::to_cbor(bad)).decoded(),
            "malformed explicit Start authority or previous owner status leaked across private grant boundary");
    }
    const auto explicitBytes = encodeExplicitStartProtectionStatusRequest(context({}));
    const auto explicitRequest = decodeLocalAgentRequest(explicitBytes);
    const auto ordinary = decodeLocalAgentRequest(encodeProtectionStatusRequest(context({}), true));
    const auto legacy = decodeLocalAgentRequest(encodeProtectionStatusRequest(context({})));
    expect(explicitRequest.decoded() && explicitRequest.value->command == LocalAgentCommand::ProtectionStatus &&
        explicitRequest.value->includeConnectAuthority && explicitRequest.value->explicitStartAuthorityRequest &&
        Json::from_cbor(explicitBytes)[4] == Json::array({"explicit_start_authority_v1"}) &&
        ordinary.decoded() && !ordinary.value->explicitStartAuthorityRequest &&
        legacy.decoded() && !legacy.value->explicitStartAuthorityRequest,
        "ordinary automatic status silently acquired explicit Start negotiation");
    for (unsigned fault = 0U; fault != 5U; ++fault) {
        auto bad = Json::from_cbor(explicitBytes);
        switch (fault) {
        case 0U: bad[4][0] = "explicit_start_authority_v2"; break;
        case 1U: bad[4].push_back("connect_authority_v1"); break;
        case 2U: bad[3][2] = "forbidden-status-key"; break;
        case 3U: bad[2] = static_cast<unsigned>(LocalAgentCommand::SessionStatus); break;
        default: bad[4][0] = true; break;
        }
        expect(!decodeLocalAgentRequest(Json::to_cbor(bad)).decoded(), "malformed explicit Start negotiation was admitted");
    }
}

void ownerStopStatusExtensionRequiresExplicitRequestNegotiation()
{
    using namespace devour::agent;
    const auto requestContext = context({});
    const auto legacy = encodeProtectionStatusRequest(requestContext);
    expect(legacy == encodeProtectionStatusRequest(requestContext, false) && Json::from_cbor(legacy)[4].is_null(),
        "legacy protection status changed its null payload or encoded bytes");
    const auto oldRequest = decodeLocalAgentRequest(legacy);
    expect(oldRequest.decoded() && !oldRequest.value->includeConnectAuthority,
        "legacy protection status silently opted in to a new reply shape");
    const auto modern = encodeProtectionStatusRequest(requestContext, true);
    const auto json = Json::from_cbor(modern);
    const auto request = decodeLocalAgentRequest(modern);
    expect(request.decoded() && request.value->command == LocalAgentCommand::ProtectionStatus &&
        request.value->includeConnectAuthority && json[4] == Json::array({"connect_authority_v1"}),
        "modern protection status did not explicitly negotiate the authority watermark");
    for (unsigned fault = 0U; fault != 7U; ++fault) {
        auto bad = json;
        switch (fault) {
        case 0U: bad[4][0] = "connect_authority_v2"; break;
        case 1U: bad[4][0] = true; break;
        case 2U: bad[4] = true; break;
        case 3U: bad[4].push_back(nullptr); break;
        case 4U: bad[4] = Json::array(); break;
        case 5U: bad[3][2] = "forbidden-status-mutation-key"; break;
        default: bad[2] = static_cast<std::uint64_t>(LocalAgentCommand::Capabilities); break;
        }
        expect(!decodeLocalAgentRequest(Json::to_cbor(bad)).decoded(),
            "malformed authority negotiation or cross-command payload was admitted");
    }
}

void ownerStopRevocationProofIsMinimalAcrossPrivateOwnerBoundary()
{
    using namespace devour::agent;
    protection::Generation stopped; stopped.machineSessionId.fill(7U); stopped.value = 39U;
    for (const auto error : {protection::ProtectionError::MachineBusy, protection::ProtectionError::StaleGeneration}) {
        // The old caller learns only the revocation watermark. The current
        // owner's generation, mode, readiness and native observations stay private.
        const ProtectionSnapshot minimal{.generation = stopped, .error = error, .lastOwnerStop = stopped};
        const auto encoded = encodeLocalAgentResponse({.requestId = std::string(RequestId), .protection = minimal});
        const auto json = Json::from_cbor(encoded);
        const auto decoded = decodeLocalAgentResponse(encoded);
        expect(decoded.decoded() && decoded.value->protection && !decoded.value->protection->available &&
            decoded.value->protection->generation == stopped && decoded.value->protection->lastOwnerStop == stopped &&
            decoded.value->protection->error == error &&
            decoded.value->protection->mode == protection::ProtectionMode::NoBlocking &&
            decoded.value->protection->phase == protection::ProtectionPhase::IdleOpen &&
            decoded.value->protection->observed == ProtectionObservation::Unknown &&
            !decoded.value->protection->reconnectEpoch && !decoded.value->protection->normalRequestReleased,
            "private-owner Stop revocation proof did not round trip independently of status availability");
        expect(json[4].size() == 14U && json[4][1] == false && json[4][4] == json[4][13] &&
            json[4][5] == Json::array({false, false, false, false, false, false}) &&
            json[4][7] == 0U && json[4][8] == false && json[4][9] == false &&
            json[4][11] == false && json[4][12].is_null(),
            "minimal revocation proof carried current-owner capability, readiness or receipt data");
        for (unsigned fault = 0U; fault != 19U; ++fault) {
            auto bad = json;
            switch (fault) {
            case 0U: bad[4][13][1] = 0U; break;
            case 1U: bad[4][13][0] = Json::binary(std::vector<std::uint8_t>(16U, 8U)); break;
            case 2U: bad[4][13][1] = 40U; break;
            case 3U: bad[4][13][1] = 38U; break;
            case 4U: bad[4][4][1] = 0U; break;
            case 5U: bad[4][4][0] = Json::binary(std::vector<std::uint8_t>(16U, 8U)); break;
            case 6U: bad[4][4][1] = 40U; break;
            case 7U: bad[4][10] = static_cast<std::uint64_t>(protection::ProtectionError::Unauthorized); break;
            case 8U: bad[4][10] = static_cast<std::uint64_t>(protection::ProtectionError::None); break;
            case 9U: bad[4][2] = static_cast<std::uint64_t>(protection::ProtectionMode::Normal); break;
            case 10U: bad[4][3] = static_cast<std::uint64_t>(protection::ProtectionPhase::OnlineProtected); break;
            case 11U: bad[4][6] = static_cast<std::uint64_t>(ProtectionObservation::Open); break;
            case 12U: bad[4][5][0] = true; break;
            case 13U: bad[4][7] = 10U; break;
            case 14U: bad[4][8] = true; break;
            case 15U: bad[4][9] = true; break;
            case 16U: bad[4][11] = true; break;
            case 17U: bad[4][12] = bad[4][13]; break;
            default:
                bad[4][4][0] = Json::binary(std::vector<std::uint8_t>(16U, 0U));
                bad[4][13][0] = bad[4][4][0];
                break;
            }
            expect(!decodeLocalAgentResponse(Json::to_cbor(bad)).decoded(),
                "minimal revocation proof admitted invalid epoch, status availability or private-owner metadata");
        }
        const auto legacyDenial = encodeLocalAgentResponse({.requestId = std::string(RequestId),
            .protection = ProtectionSnapshot{.error = error}});
        const auto noMarker = decodeLocalAgentResponse(legacyDenial);
        expect(Json::from_cbor(legacyDenial)[4].size() == 11U && noMarker.decoded() &&
            !noMarker.value->protection->available && !noMarker.value->protection->lastOwnerStop,
            "legacy unavailable denial acquired a watermark or changed its wire shape");
    }
}

void androidTrafficJournalCborMatchesEngineEncoder()
{
    using namespace devour::agent;
    // devourmobile.EncodeJournalSnapshot reference bytes (routing_test.go).
    const std::string hex = "8472747261666669635f6a6f75726e616c5f7631f5038287011b000001932e6214fb637463706f352e3235352e3235352e353a3434336979616e6465782e72756275316664697265637487021b000001932e62164863756470715b323030313a6462383a3a315d3a343433606566696e616c6570726f7879";
    std::vector<std::uint8_t> bytes;
    for (std::size_t index = 0U; index + 1U < hex.size(); index += 2U)
        bytes.push_back(static_cast<std::uint8_t>(std::stoul(hex.substr(index, 2U), nullptr, 16)));
    const auto decoded = decodeTrafficJournalCbor(bytes);
    expect(decoded && decoded->enabled && decoded->nextSequence == 3U && decoded->entries.size() == 2U &&
        decoded->state == TrafficJournalState::Recording && decoded->error.empty() && decoded->generation == 0U &&
        decoded->entries[0] == TrafficJournalEntry{1U, 1731650000123LL, "tcp", "5.255.255.5:443", "yandex.ru", "u1", "direct"} &&
        decoded->entries[1].destination == "[2001:db8::1]:443" && decoded->entries[1].domain.empty() &&
        decoded->entries[1].rule == "final" && decoded->entries[1].outbound == "proxy",
        "engine journal CBOR did not decode");
    auto legacy = Json::from_cbor(encodeLocalAgentResponse({.requestId = std::string(RequestId)}));
    legacy[4] = Json::from_cbor(bytes);
    const auto wireDecoded = decodeLocalAgentResponse(Json::to_cbor(legacy));
    expect(wireDecoded.decoded() && wireDecoded.value->trafficJournal == decoded,
        "legacy pipe response no longer matches the standalone v1 decoder");
    const auto mutated = [&](const std::function<void(nlohmann::json&)>& change) {
        auto value = nlohmann::json::from_cbor(bytes);
        change(value);
        return decodeTrafficJournalCbor(nlohmann::json::to_cbor(value));
    };
    expect(!mutated([](auto& v) { v[0] = "traffic_journal_v2"; }) &&
        !mutated([](auto& v) { v[2] = 2; }) &&
        !mutated([](auto& v) { v[3][1][0] = 1; }) &&
        !mutated([](auto& v) { v[3][0][6] = "devour-direct"; }) &&
        !mutated([](auto& v) { v[3][0][2] = "icmp"; }) &&
        !mutated([](auto& v) { v[3][0][3] = "has space"; }) &&
        !mutated([](auto& v) { v[3][0].erase(6); }) &&
        !mutated([](auto& v) { v.push_back(1); }) &&
        !decodeTrafficJournalCbor({}) && !decodeTrafficJournalCbor({0xffU}),
        "malformed engine journal accepted");
}

void trafficJournalV2CarriesObserverFieldsAndRejectsMalformedSnapshots()
{
    using namespace devour::agent;
    const std::string image = "App \xd0\x90.exe";
    TrafficJournal journal;
    const auto initial = journal.snapshot(0U, 1000);
    expect(!initial.enabled && initial.state == TrafficJournalState::Off && initial.generation != 0U,
        "new journal did not begin off with a process generation");
    journal.setEnabled(true);
    expect(journal.snapshot(0U, 1000).state == TrafficJournalState::NotConnected,
        "enabled journal acquired a source before platform selection");
    journal.setState(TrafficJournalState::Unavailable, "ETW start failed (5)");
    const auto unavailable = journal.snapshot(0U, 1000);
    expect(unavailable.state == TrafficJournalState::Unavailable && unavailable.error == "ETW start failed (5)" &&
        decodeTrafficJournalCbor(encodeTrafficJournalCbor(unavailable)) == unavailable,
        "unavailable source state did not round trip");
    journal.setState(TrafficJournalState::Recording);
    for (const auto* engine : {"wireguard", "amneziawg", "hysteria2", "openvpn"}) {
        journal.record({.sequence = 999U, .unixMilliseconds = 1000, .network = "udp",
            .destination = "[2001:db8::1]:443", .domain = "example.invalid", .rule = "tunnel",
            .outbound = "proxy", .app = image, .engine = engine});
    }
    journal.record({.unixMilliseconds = 1001, .network = "tcp", .destination = "192.0.2.1:443",
        .rule = "split", .outbound = "proxy", .engine = "wireguard"});
    const auto snapshot = journal.snapshot(0U, 1001);
    expect(snapshot.state == TrafficJournalState::Recording && snapshot.error.empty() &&
        snapshot.generation == initial.generation && snapshot.entries.size() == 4U && snapshot.nextSequence == 5U &&
        snapshot.entries.front().sequence == 1U && snapshot.entries.front().app == image &&
        snapshot.entries.front().engine == "wireguard" && snapshot.entries.back().engine == "openvpn",
        "journal did not assign contiguous sequences to valid observer entries");
    const auto bytes = encodeTrafficJournalCbor(snapshot);
    const auto frame = encodeLocalAgentResponse({.requestId = std::string(RequestId), .trafficJournal = snapshot});
    const auto decoded = decodeLocalAgentResponse(frame);
    expect(Json::from_cbor(bytes)[0] == "traffic_journal_v2" &&
        decodeTrafficJournalCbor(bytes) == snapshot && decoded.decoded() && decoded.value->trafficJournal == snapshot,
        "observer snapshot did not round trip through both v2 boundaries");

    const auto rejects = [&](const std::function<void(Json&)>& change) {
        auto standalone = Json::from_cbor(bytes);
        change(standalone);
        auto wire = Json::from_cbor(frame);
        wire[4] = standalone;
        return !decodeTrafficJournalCbor(Json::to_cbor(standalone)) &&
            !decodeLocalAgentResponse(Json::to_cbor(wire)).decoded();
    };
    expect(rejects([](auto& v) { v[1] = false; }) &&
        rejects([](auto& v) { v[2] = 3U; }) &&
        rejects([](auto& v) { v[3][0][0] = 0U; }) &&
        rejects([](auto& v) { v[3][0][1] = (std::numeric_limits<std::uint64_t>::max)(); }) &&
        rejects([](auto& v) { v[3][1][0] = 1U; }) &&
        rejects([](auto& v) { v[3][0][2] = "icmp"; }) &&
        rejects([](auto& v) { v[3][0][3] = "has space"; }) &&
        rejects([](auto& v) { v[3][0][4] = std::string(261U, 'a'); }) &&
        rejects([](auto& v) { v[3][0][5] = "default"; }) &&
        rejects([](auto& v) { v[3][0][6] = "direct"; }) &&
        rejects([](auto& v) { v[3][0][7] = "App\n.exe"; }) &&
        rejects([](auto& v) { v[3][0][7] = "C:\\App.exe"; }) &&
        rejects([](auto& v) { v[3][0][7] = std::string(261U, 'a'); }) &&
        rejects([](auto& v) { v[3][0][8] = "other"; }) &&
        rejects([](auto& v) { v[3][0].erase(8); }) &&
        rejects([](auto& v) { v[4] = "starting"; }) &&
        rejects([](auto& v) { v[4] = "unavailable"; }) &&
        rejects([](auto& v) { v[5] = "unexpected error"; }) &&
        rejects([](auto& v) { v[6] = 0U; }),
        "malformed v2 snapshot accepted");

    // A delayed buffer arrives with a timestamp older than the first row.
    journal.record({.unixMilliseconds = TrafficJournalRetentionMilliseconds + 2000, .network = "tcp",
        .destination = "192.0.2.1:443", .rule = "split", .outbound = "direct", .engine = "wireguard"});
    journal.record({.unixMilliseconds = 1001, .network = "tcp", .destination = "192.0.2.2:443",
        .rule = "split", .outbound = "direct", .engine = "wireguard"});
    const auto current = journal.snapshot(0U, TrafficJournalRetentionMilliseconds + 2000);
    expect(current.entries.size() == 1U && current.entries.front().destination == "192.0.2.1:443",
        "out-of-order expired traffic escaped retention");
    journal.setEnabled(false);
    expect(journal.snapshot(0U, 1000).entries.empty() && journal.snapshot(0U, 1000).state == TrafficJournalState::Off,
        "disabled journal preserved observer data or source state");
    TrafficJournal restarted;
    const auto fresh = restarted.snapshot(0U, 1000);
    expect(fresh.generation != initial.generation && fresh.nextSequence == 1U,
        "new journal could not be distinguished from the original sample stream");
}

void trafficJournalParsesXrayDispatcherLinesAndRoundTrips()
{
    using namespace devour::agent;
    const std::string sniffLine =
        "2026/11/15 05:00:00.123456 [Info] [3157834290] app/dispatcher: sniffed domain: Music.Yandex.ru";
    const std::string hitLine = "2026/11/15 05:00:00.123500 [Info] [3157834290] app/dispatcher: "
        "Hit route rule: [u1] so taking detour [devour-direct] for [tcp:5.255.255.5:443]";
    const auto sniff = parseXrayRouteLogLine(sniffLine);
    expect(sniff && sniff->kind == XrayRouteLogLine::Kind::SniffedDomain && sniff->session == 3157834290ULL &&
        sniff->domain == "music.yandex.ru", "sniffed domain line not parsed");
    const auto hit = parseXrayRouteLogLine(hitLine);
    const auto application = parseXrayRouteLogLine("x [Info] [9] app/dispatcher: Hit route rule: [split] "
        "so taking detour [devour-direct] for [tcp:203.0.113.8:443]");
    expect(application && application->rule == "split" && application->outbound == "direct",
        "application bypass was not attributed to the existing journal split label");
    expect(hit && hit->kind == XrayRouteLogLine::Kind::RouteHit && hit->rule == "u1" && hit->outbound == "direct" &&
        hit->network == "tcp" && hit->destination == "5.255.255.5:443", "route hit line not parsed");
    const auto v6 = parseXrayRouteLogLine("x [Info] [9] app/dispatcher: Hit route rule: [final] so taking detour "
        "[devour-reality] for [udp:[2001:db8::1]:443]");
    expect(v6 && v6->outbound == "proxy" && v6->network == "udp" && v6->destination == "[2001:db8::1]:443",
        "IPv6 destination not parsed");
    // Windows Xray 26.3.27 (d2758a0), with a local SOCKS inbound and blackhole outbound.
    constexpr std::string_view noRuleLine = "2026/11/24 00:46:26.193048 [Info] [3694357173] app/dispatcher: "
        "taking detour [devour-reality] for [tcp:203.0.113.9:443]";
    const auto noRule = parseXrayRouteLogLine(noRuleLine);
    expect(noRule && noRule->rule == "default" && noRule->outbound == "proxy" && noRule->destination == "203.0.113.9:443",
        "untagged Xray detour was not journaled");
    const auto fallback = parseXrayRouteLogLine("2026/11/24 00:46:26.193048 [Info] [2158240148] app/dispatcher: "
        "default route for tcp:[2001:db8::9]:8443");
    expect(fallback && fallback->rule == "default" && fallback->outbound == "proxy" &&
        fallback->network == "tcp" && fallback->destination == "[2001:db8::9]:8443",
        "Xray default handler was not journaled");
    const auto tagged = parseXrayRouteLogLine("2026/11/24 00:46:26.193048 [Info] [1634238970] app/dispatcher: "
        "Hit route rule: [u1] so taking detour [devour-reality] for [tcp:203.0.113.9:444]");
    expect(tagged && tagged->rule == "u1" && tagged->outbound == "proxy" && tagged->destination == "203.0.113.9:444",
        "tagged Xray decision was not journaled");
    const auto forced = parseXrayRouteLogLine("2026/11/15 05:00:00.123500 [Info] app/dispatcher: "
        "taking platform initialized detour [devour-direct] for [tcp:192.0.2.8:443]");
    expect(forced && forced->session == 0U && forced->rule == "default" && forced->outbound == "direct",
        "forced Xray detour without a session ID was not journaled");
    expect(!parseXrayRouteLogLine("x [Info] [9] app/dispatcher: taking detour [devour-reality] for [tcp:192.0.2.1:443] extra"),
        "malformed detour suffix parsed");
    expect(!parseXrayRouteLogLine("x [Info] [9] app/dispatcher: Hit route rule: [p] so taking detour "
        "[devour-reserve-probe] for [tcp:1.1.1.1:80]"), "private probe traffic was journaled");
    expect(!parseXrayRouteLogLine("Xray 26.3.27 started"), "unrelated line parsed");

    TrafficJournal journal;
    journal.observeXrayLine(hitLine, 1000);
    expect(journal.snapshot(0U, 1000).entries.empty(), "disabled journal recorded traffic");
    journal.setEnabled(true);
    journal.observeXrayLine(sniffLine, 1000);
    journal.observeXrayLine(hitLine, 1001);
    const auto snapshot = journal.snapshot(0U, 1002);
    expect(snapshot.enabled && snapshot.entries.size() == 1U && snapshot.entries[0].domain == "music.yandex.ru" &&
        snapshot.entries[0].rule == "u1" && snapshot.entries[0].outbound == "direct" &&
        snapshot.entries[0].engine == "xray" && snapshot.entries[0].app.empty() &&
        snapshot.entries[0].unixMilliseconds == 1001, "journal lost the routing decision or its sniffed name");
    expect(journal.snapshot(snapshot.entries[0].sequence, 1002).entries.empty(), "since cursor repeated an entry");

    LocalAgentWireResponse response{.requestId = std::string(RequestId), .trafficJournal = snapshot};
    const auto decoded = decodeLocalAgentResponse(encodeLocalAgentResponse(response));
    expect(decoded.decoded() && decoded.value->trafficJournal == snapshot, "journal response did not round trip");
    const TrafficJournalQuery query{.since = 7U, .setEnabled = true};
    const auto request = decodeLocalAgentRequest(encodeTrafficJournalRequest(context({}), query));
    expect(request.decoded() && request.value->command == LocalAgentCommand::TrafficJournal &&
        request.value->trafficJournalQuery == query, "journal request did not round trip");

    expect(journal.snapshot(0U, 1001 + TrafficJournalRetentionMilliseconds + 1).entries.empty(),
        "journal kept entries beyond retention");
    constexpr auto afterExpiry = 1001 + TrafficJournalRetentionMilliseconds + 2;
    journal.observeXrayLine(noRuleLine, afterExpiry);
    const auto defaultRows = journal.snapshot(0U, afterExpiry).entries;
    expect(defaultRows.size() == 1U && defaultRows.front().rule == "default" && defaultRows.front().engine == "xray",
        "the journal discarded Xray traffic with no route rule tag");
    journal.setEnabled(false);
    expect(journal.snapshot(0U, afterExpiry).entries.empty(), "disabling did not clear the journal");
}

void liveRoutingRulesNegotiationUsesAnOptionalCommand()
{
    using namespace devour::agent;
    const LocalAgentRequestContext context{"11111111-1111-4111-8111-111111111111", 1234, {}};
    const auto request = decodeLocalAgentRequest(encodeLiveRoutingRulesCapabilitiesRequest(context));
    expect(request.decoded() && request.value->command == LocalAgentCommand::LiveRoutingRulesCapabilities &&
        !request.value->splitTunnelPolicy, "live capability is a read-only extension");
    for (const bool supported : {false, true}) {
        const auto response = decodeLocalAgentResponse(encodeLocalAgentResponse({
            .requestId = context.requestId, .liveRoutingRulesCapabilities = supported}));
        expect(response.decoded() && response.value->liveRoutingRulesCapabilities == supported,
            "live capability did not round trip");
    }
    for (const auto error : {LocalAgentError::RoutingRulesApplyFailed, LocalAgentError::RoutingRulesRollbackFailed}) {
        const auto response = decodeLocalAgentResponse(encodeLocalAgentResponse({.requestId = context.requestId, .error = error}));
        expect(response.decoded() && response.value->error == error, "typed routing apply failure did not round trip");
    }
#ifdef _WIN32
    for (const auto mode : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        auto policy = SplitTunnelPolicy{.mode = mode, .applicationsMode = mode,
            .executables = {"C:\\Programs\\Browser\\browser.exe"}, .routingRulesEnabled = true};
        const auto mutation = decodeLocalAgentRequest(encodeSetSplitTunnelPolicyRequest(context, policy, true));
        expect(mutation.decoded() && mutation.value->applicationPolicyUpdate &&
            mutation.value->splitTunnelPolicy == policy, "application capture overlay lost selectors");
        policy.domains = {"example.test"};
        expect(!isValidSplitTunnelPolicy(policy), "site policy unexpectedly mixed with destination rules");
    }
#endif
}

void diagnosticsSwitchCarriesOneExplicitChoice()
{
    using namespace devour::agent;
    const LocalAgentRequestContext context{"11111111-1111-4111-8111-111111111111", 1234, {}};
    for (const bool enabled : {false, true}) {
        const auto request = decodeLocalAgentRequest(encodeSetDiagnosticsLoggingRequest(context, enabled));
        expect(request.decoded() && request.value->command == LocalAgentCommand::SetDiagnosticsLogging &&
            request.value->diagnosticsLogging == enabled, "log switch request did not round trip");
        const auto response = decodeLocalAgentResponse(encodeLocalAgentResponse({
            .requestId = context.requestId, .diagnosticsLogging = enabled}));
        expect(response.decoded() && response.value->diagnosticsLogging == enabled,
            "log switch response did not round trip");
    }
    const auto erase = decodeLocalAgentRequest(encodeEraseDiagnosticLogRequest(context));
    expect(erase.decoded() && erase.value->command == LocalAgentCommand::SetDiagnosticsLogging &&
        erase.value->eraseDiagnosticLog && !erase.value->diagnosticsLogging, "erase request did not round trip");
    const auto choice = decodeLocalAgentRequest(encodeSetDiagnosticsLoggingRequest(context, false));
    expect(choice.decoded() && !choice.value->eraseDiagnosticLog, "a switch request also ordered an erase");
    auto malformed = nlohmann::json::from_cbor(encodeEraseDiagnosticLogRequest(context));
    malformed[4][0] = "erase_v2";
    expect(!decodeLocalAgentRequest(nlohmann::json::to_cbor(malformed)).decoded(), "an unknown order was accepted");
    bool refused = false;
    try {
        (void)encodeLocalAgentResponse({.requestId = context.requestId, .error = LocalAgentError::Unavailable,
            .diagnosticsLogging = true});
    } catch (const std::invalid_argument&) { refused = true; }
    expect(refused, "a failed log switch claimed a stored choice");
}

void liveApplicationPolicyNegotiationKeepsLegacyCapabilitiesUnchanged()
{
    using namespace devour::agent;
    const LocalAgentRequestContext context{"11111111-1111-4111-8111-111111111111", 1234, {}};
    const auto request = decodeLocalAgentRequest(encodeLiveApplicationPolicyCapabilitiesRequest(context));
    expect(request.decoded() && request.value->command == LocalAgentCommand::LiveApplicationPolicyCapabilities &&
        !request.value->splitTunnelPolicy, "live application policy negotiation is read-only");
    auto invalidContext = context;
    invalidContext.idempotencyKey = "mutating-request";
    expect(!decodeLocalAgentRequest(encodeLiveApplicationPolicyCapabilitiesRequest(invalidContext)).decoded(),
        "read-only capability accepted a mutation key");
    for (const bool supported : {false, true}) {
        const auto response = decodeLocalAgentResponse(encodeLocalAgentResponse({
            .requestId = context.requestId, .liveApplicationPolicyCapabilities = supported}));
        expect(response.decoded() && response.value->liveApplicationPolicyCapabilities == supported &&
            !response.value->liveRoutingRulesCapabilities, "live application capability did not round trip");
    }
    LocalAgentWireResponse legacy{.requestId = context.requestId,
        .capabilities = LocalAgentCapabilities{.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes}};
    const auto legacyFrame = encodeLocalAgentResponse(legacy);
    legacy.capabilities->liveApplicationPolicyAvailable = true;
    expect(encodeLocalAgentResponse(legacy) == legacyFrame, "old GUI capability response changed");
}

void routingRulesImportExportAndPresetsStayXrayCompatible()
{
    using namespace devour::agent;
    const std::string xray = R"({"log":{"loglevel":"warning"},"routing":{"domainStrategy":"IPIfNonMatch","rules":[
        {"type":"field","outboundTag":"direct","domain":["geosite:category-ru","Yandex.RU","domain:vk.com","ext:x.dat:y"]},
        {"type":"field","outboundTag":"block","domain":["domain:creatives.afp.ai"],"network":"udp"},
        {"type":"field","outboundTag":"proxy","port":"443"},
        {"type":"field","outboundTag":"proxy","ip":["geoip:ru"],"network":"tcp,udp"},
        {"type":"field","outboundTag":"proxy","ip":["geoip:!ru"],"network":"tcp"}]}})";
    const auto imported = importRoutingRulesJson(xray);
    expect(imported.document.has_value() && imported.error.empty(), "Xray config import failed");
    expect(imported.skippedRules == 2U && imported.skippedValues == 1U, "unsupported selector was not reported as skipped");
    auto document = *imported.document;
    expect(document.rules.size() == 3U && document.rules[0].action == RoutingRuleAction::Direct &&
        document.rules[0].domains == std::vector<std::string>{"geosite:category-ru", "keyword:yandex.ru", "domain:vk.com"} &&
        document.rules[0].ips.empty() &&
        document.rules[0].network == RoutingRuleNetwork::Any &&
        document.rules[1].action == RoutingRuleAction::Block && document.rules[1].network == RoutingRuleNetwork::Udp &&
        document.rules[2].action == RoutingRuleAction::Proxy && document.rules[2].network == RoutingRuleNetwork::Tcp &&
        document.rules[2].ips == std::vector<std::string>{"geoip:!ru"},
        "imported rules lost order, action or Xray matcher meaning");
    const auto compound = importRoutingRulesJson(R"([
        {"type":"field","outboundTag":"direct","domain":["full:files.example"],"ip":["8.8.8.0/24"]},
        {"type":"field","outboundTag":"direct","domain":["domain:example"]}])");
    expect(!compound.document && compound.error == "compound" &&
        importRoutingRulesJson(R"([{"outboundTag":"proxy","domains":["full:files.example"],"ip":["8.8.8.0/24"]}])").error == "compound",
        "foreign compound rule did not refuse the entire import");
    document.rules[0].ips = {"geoip:ru", "10.0.0.0/8"};
    const auto exported = exportRoutingRulesJson(document);
    const auto reimported = importRoutingRulesJson(exported);
    expect(reimported.document == document && reimported.skippedRules == 0U, "export did not re-import exactly");
    const auto portable = Json::parse(exported);
    auto foreign = portable;
    foreign["outbounds"] = Json::array();
    expect(importRoutingRulesJson(foreign.dump()).error == "compound", "copied export marker enabled Devour OR semantics");
    foreign = portable;
    foreign["routing"]["rules"][0]["port"] = "443";
    expect(importRoutingRulesJson(foreign.dump()).error == "compound", "foreign selector passed the export-shape check");
    const auto copiedV1 = importRoutingRulesJson(R"({"devour":{"version":1,"final":"proxy"},
        "routing":{"domainStrategy":"AsIs","rules":[{"type":"field","outboundTag":"direct","network":"tcp",
        "domain":["full:pay.example.org"],"ip":["11.55.66.0/24"]}]}})");
    expect(!copiedV1.document && copiedV1.error == "compound", "version 1 granted OR semantics to a TCP rule");
    auto v1 = document;
    for (auto& rule : v1.rules) rule.network = RoutingRuleNetwork::Any;
    auto markedV1 = Json::parse(exportRoutingRulesJson(v1));
    markedV1["devour"]["version"] = 1.0;
    expect(importRoutingRulesJson(markedV1.dump()).document == v1, "version 1 mixed export failed semantic equality");
    for (const auto& tag : {std::string(" Files "), std::string("File  sharing"), std::string("File\tsharing"),
             std::string("File\xc2\xa0sharing"), std::string("File\x7fsharing"), std::string(63U, 'x') + "\xf0\x9f\x93\x81"}) {
        auto withTag = markedV1;
        withTag["routing"]["rules"][0]["ruleTag"] = tag;
        const auto invalid = importRoutingRulesJson(withTag.dump(), true);
        expect(!invalid.document && invalid.error == "compound", "non-exportable ruleTag granted OR semantics: " + Json(tag).dump());
    }
    markedV1["routing"]["rules"][0]["ruleTag"] = "Files";
    markedV1["routing"]["rules"][0]["enabled"] = false;
    auto cliRules = v1;
    cliRules.rules.erase(cliRules.rules.begin());
    const auto guiExportForCli = importRoutingRulesJson(markedV1.dump());
    expect(guiExportForCli.document == cliRules && guiExportForCli.skippedRules == 1U,
        "the CLI did not skip a disabled mixed rule in an exact GUI export");
    markedV1["routing"]["rules"][0]["domain"] = Json::array({"GEOSITE:category-ru"});
    expect(importRoutingRulesJson(markedV1.dump()).error == "compound",
        "a normalized but non-exportable compound rule was treated as Devour");
    const auto& portableRules = portable["routing"]["rules"];
    expect(portable["devour"]["version"] == 2U && !portableRules[0].contains("network") &&
        portableRules[1]["network"] == "udp" && portableRules[2]["network"] == "tcp",
        "transport selectors did not use a version that old consumers refuse");
    expect(importRoutingRulesJson("not json").error == "json" && importRoutingRulesJson("{}").error == "shape" &&
        importRoutingRulesJson(R"({"rules":[{"outboundTag":"proxy","port":"80"}]})").error == "empty",
        "import refusals lost their reason codes");
    for (const auto* id : {"russia-direct", "blocked-only", "all-vpn"}) {
        const auto preset = routingRulesPreset(id);
        expect(preset && isValidSplitTunnelPolicy(routingRulesPolicy(*preset)), std::string("invalid preset ") + id);
    }
    expect(!routingRulesPreset("shadowrocket"), "unknown preset admitted");
    const auto site = normalizeRoutingMatcher(" https://Music.Yandex.ru/album/1 ");
    expect(site && !site->ip && site->matcher == "domain:music.yandex.ru", "plain site was not normalized");
    const auto cidr = normalizeRoutingMatcher("10.0.0.0/8");
    expect(cidr && cidr->ip && cidr->matcher == "10.0.0.0/8", "CIDR was not normalized");
    const auto geo = normalizeRoutingMatcher("GEOIP:RU");
    expect(geo && geo->ip && geo->matcher == "geoip:ru", "geoip was not normalized");
    expect(!normalizeRoutingMatcher("") && !normalizeRoutingMatcher("10.0.0.1/8"), "bad matcher normalized");
}

void deviceRoutingRulesRoundTripAndRefuseAmbiguity()
{
    using namespace devour::agent;
    // Matcher grammar: Xray vocabulary, lowercase, bounded.
    for (const auto* good : {"domain:music.yandex.ru", "full:www.example.org", "keyword:yandex", "regexp:^a\\.b$",
            "geosite:category-ru", "geosite:geolocation-!cn", "geosite:ru-blocked@ads", "geosite:google@!cn"})
        expect(isValidRoutingDomainMatcher(good), std::string("valid domain matcher refused: ") + good);
    for (const auto* bad : {"music.yandex.ru", "domain:Yandex.ru", "domain:", "geosite:", "geosite:-x", "ext:a.dat:b",
            "keyword:A", "regexp:", "geosite:cn@", "geosite:no-such-list", "geosite:ru-blocked-all"})
        expect(!isValidRoutingDomainMatcher(bad), std::string("invalid domain matcher admitted: ") + bad);
    for (const auto* good : {"geoip:ru", "geoip:!ru", "geoip:private", "geoip:ru-blocked", "10.0.0.0/8", "1.2.3.4",
            "2001:db8::/32", "::1", "fe80::/10", "1.2.3.4/32"})
        expect(isValidRoutingIpMatcher(good), std::string("valid IP matcher refused: ") + good);
    for (const auto* bad : {"10.0.0.1/8", "1.2.3", "1.2.3.4/33", "01.2.3.4", "2001:db8::1/32", "1::2::3", "geoip:",
            "geoip:RU", "1.2.3.4/", "::ffff:1.2.3.4", "2001:DB8::/32", "geoip:zz-nowhere"})
        expect(!isValidRoutingIpMatcher(bad), std::string("invalid IP matcher admitted: ") + bad);

    SplitTunnelPolicy rules{.routingRulesEnabled = true, .routingFinal = RoutingRuleAction::Proxy,
        .routingRules = {
            {.action = RoutingRuleAction::Direct, .domains = {"geosite:category-ru", "domain:music.yandex.ru"},
             .ips = {"geoip:ru"}, .network = RoutingRuleNetwork::Tcp},
            {.action = RoutingRuleAction::Block, .domains = {"domain:creatives.afp.ai"}, .network = RoutingRuleNetwork::Udp},
            {.action = RoutingRuleAction::Proxy, .ips = {"2001:db8::/32"}}}};
    expect(isValidSplitTunnelPolicy(rules), "canonical device routing rules refused");
    const auto roundtrip = decodeLocalAgentRequest(encodeSetSplitTunnelPolicyRequest(context({}), rules));
    expect(roundtrip.decoded() && roundtrip.value->splitTunnelPolicy == rules, "device routing rules lost across the wire");
    // The rules extension rides on a legacy Off shape; the old two-element
    // decoder layout must not silently accept it as a plain full tunnel.
    const auto encoded = Json::from_cbor(encodeSetSplitTunnelPolicyRequest(context({}), rules));
    expect(encoded.dump().find("routing_rules_v1") != std::string::npos, "rules extension tag missing");
    const auto& ruleRows = encoded[4][2][2];
    expect(ruleRows[0][3] == 1U && ruleRows[1][3] == 2U && ruleRows[2].size() == 3U,
        "transport restrictions or legacy Any shape changed");
    auto legacy = encoded;
    legacy[4][2][2][0].erase(3U);
    legacy[4][2][2][1].erase(3U);
    auto expectedLegacy = rules;
    expectedLegacy.routingRules[0].network = RoutingRuleNetwork::Any;
    expectedLegacy.routingRules[1].network = RoutingRuleNetwork::Any;
    const auto oldClient = decodeLocalAgentRequest(Json::to_cbor(legacy));
    expect(oldClient.decoded() && oldClient.value->splitTunnelPolicy == expectedLegacy,
        "old rules without a network selector did not default to Any");
    legacy[4][2][2][0].push_back(0U);
    const auto explicitAny = decodeLocalAgentRequest(Json::to_cbor(legacy));
    expect(explicitAny.decoded() && explicitAny.value->splitTunnelPolicy == expectedLegacy,
        "explicit Any network refused");
    for (const auto& invalid : {Json(3U), Json(256U), Json(-1), Json(1.0), Json(false), Json("tcp"), Json(nullptr)}) {
        auto malformed = encoded;
        malformed[4][2][2][0][3] = invalid;
        expect(!decodeLocalAgentRequest(Json::to_cbor(malformed)).decoded(), "invalid network accepted");
    }
    auto invalidNetwork = rules;
    invalidNetwork.routingRules[0].network = static_cast<RoutingRuleNetwork>(3U);
    expect(!isValidSplitTunnelPolicy(invalidNetwork), "invalid in-process network accepted");
    for (const bool standby : {false, true}) {
        const auto requestContext = context(standby ? "prepare-standby:11111111-1111-4111-8111-111111111111"
            : "connect-session:11111111-1111-4111-8111-111111111111");
        const auto request = standby ? encodePrepareStandbyRequest(requestContext, selection(), rules)
            : encodeConnectSessionRequest(requestContext, selection(), rules);
        const auto decoded = decodeLocalAgentRequest(request);
        expect(decoded.decoded() && decoded.value->splitTunnelPolicy == rules,
            "Connect or Prepare lost the network selector");
    }

    auto mixed = rules;
    mixed.domains = {"example.org"};
    mixed.mode = SplitTunnelMode::Include;
    expect(!isValidSplitTunnelPolicy(mixed), "rules mode admitted legacy selectors");
    auto blockFinal = rules;
    blockFinal.routingFinal = RoutingRuleAction::Block;
    expect(!isValidSplitTunnelPolicy(blockFinal), "rules mode admitted a Block final action");
    auto empty = rules;
    empty.routingRules.push_back({.action = RoutingRuleAction::Direct});
    expect(!isValidSplitTunnelPolicy(empty), "rule without matchers admitted");
    auto duplicate = rules;
    duplicate.routingRules[0].domains.push_back("geosite:category-ru");
    expect(!isValidSplitTunnelPolicy(duplicate), "duplicate matcher admitted");
    auto disabled = SplitTunnelPolicy{};
    disabled.routingRules = rules.routingRules;
    expect(!isValidSplitTunnelPolicy(disabled), "rules carried while rules mode is off");
    SplitTunnelPolicy direct{.routingRulesEnabled = true, .routingFinal = RoutingRuleAction::Direct};
    expect(isValidSplitTunnelPolicy(direct), "empty rules with a direct final refused");
    SplitTunnelPolicy tooMany{.routingRulesEnabled = true};
    for (std::size_t index = 0U; index <= MaximumRoutingRules; ++index)
        tooMany.routingRules.push_back({.action = RoutingRuleAction::Proxy, .ips = {"geoip:us"}});
    expect(!isValidSplitTunnelPolicy(tooMany), "rule count bound not enforced");

    for (const auto* xray : {"xray_client", "vmess", "trojan", "shadowsocks", "vless_tls"})
        expect(routingRulesProtocolSupported(xray), std::string("rules mode refused for ") + xray);
    for (const auto* native : {"wg_adaptive", "amneziawg", "hysteria2", "hy2_client", "hy2_adaptive",
             "hy2_adaptive_lan", "hy2_xray", "hy2_xray_lan"}) {
#ifdef _WIN32
        expect(routingRulesProtocolSupported(native), std::string("Windows must support routing rules for ") + native);
#else
        expect(!routingRulesProtocolSupported(native), std::string("native rules admitted without a backend for ") + native);
#endif
    }
    // The agent accepts executable candidate codes. The catalog labels WireGuard as "wireguard".
    for (const auto* other : {"openvpn", "wireguard", "unknown"})
        expect(!routingRulesProtocolSupported(other), std::string("rules mode admitted for ") + other);
}

void routingRulesAcceptExactCountLimitsAndRefuseOneMore()
{
    using namespace devour::agent;
    constexpr auto action = RoutingRuleAction::Direct;
    SplitTunnelPolicy rules{.routingRulesEnabled = true};
    rules.routingRules.resize(MaximumRoutingRules);
    std::size_t extra = MaximumRoutingMatchersTotal - MaximumRoutingRules;
    for (auto& rule : rules.routingRules) {
        rule.action = action;
        const auto limit = std::min(extra, MaximumRoutingRuleMatchers - 1U) + 1U;
        extra -= limit - 1U;
        for (std::size_t i = 0; i < limit; ++i) {
            std::string matcher = "regexp:" + std::to_string(i);
            matcher.resize(MaximumRoutingMatcherBytes, '"');
            rule.domains.push_back(std::move(matcher));
        }
    }
    expect(extra == 0U && rules.routingRules.front().domains.size() == MaximumRoutingRuleMatchers,
        "test fixture did not reach all three count limits");
    const RoutingRulesDocument document{.rules = rules.routingRules};
    const auto json = exportRoutingRulesJson(document);
    expect(json.size() < MaximumRoutingRulesDocumentBytes && importRoutingRulesJson(json).document == document,
        "large JSON-escaped routing rules failed their exact round trip");
    expect(isValidSplitTunnelPolicy(rules), "routing policy at all three limits refused by the contract");

    auto packet = encodeSetSplitTunnelPolicyRequest(context({}), rules);
    const auto validMessage = Json::from_cbor(packet);
    const auto decoded = decodeLocalAgentRequest(packet);
    expect(packet.size() < MaximumAgentRequestBytes && decoded.decoded() &&
        decoded.value->splitTunnelPolicy == rules, "maximum SetSplitTunnelPolicy failed its exact wire round trip");
    for (const bool standby : {false, true}) {
        const auto requestContext = context(standby ? "prepare-standby:11111111-1111-4111-8111-111111111111"
            : "connect-session:11111111-1111-4111-8111-111111111111");
        packet = standby ? encodePrepareStandbyRequest(requestContext, selection(), rules)
            : encodeConnectSessionRequest(requestContext, selection(), rules);
        const auto parsed = decodeLocalAgentRequest(packet);
        expect(packet.size() < MaximumAgentRequestBytes && parsed.decoded() &&
            parsed.value->splitTunnelPolicy == rules, "maximum Connect or Prepare failed its exact wire round trip");
    }
#ifdef _WIN32
    const auto router = renderWindowsManagedXrayRoutingJson(rules, {});
    expect(router.size() > 1024U * 1024U && router.size() < MaximumRoutingRulesDocumentBytes - 12U &&
        Json::parse(router).at("devourBounded") == true, "maximum Xray rule frame exceeded the raised engine pipe cap");
    // Include a full set of long UTF-8 executable selectors in the same IPC
    // request. Give each path a different name, with valid component lengths.
    auto combined = rules;
    combined.mode = combined.applicationsMode = SplitTunnelMode::Include;
    std::string segment;
    for (std::size_t i = 0; i < 245U; ++i) segment += "\xE4\xB8\xAD";
    for (std::size_t i = 0; i < MaximumSplitTunnelExecutables; ++i) {
        const auto path = std::string("C:\\") + segment + "\\" + segment + "\\" + segment +
            "\\" + segment + "\\" + std::to_string(i) + ".exe";
        combined.executables.push_back(path);
    }
    expect(isValidSplitTunnelPolicy(combined), "combined maximum policy rejected by the contract");
    const auto combinedPacket = encodeSetSplitTunnelPolicyRequest(context({}), combined, true);
    const auto combinedDecoded = decodeLocalAgentRequest(combinedPacket);
    expect(combinedPacket.size() < MaximumAgentRequestBytes && combinedDecoded.decoded() &&
        combinedDecoded.value->splitTunnelPolicy == combined, "combined maximum policy exceeds the 5 MiB IPC frame");
#endif

    // Mutate raw CBOR to exercise the receiver after independent contract
    // rejection. Each case exceeds just the named limit where possible.
    auto over = rules;
    auto message = validMessage;
    over.routingRules.back().domains.push_back("full:overflow.test");
    message[4][2][2].back()[1].push_back("full:overflow.test");
    const auto refuse = [](const SplitTunnelPolicy& policy, const Json& rawFrame) {
        expect(!isValidSplitTunnelPolicy(policy) && !decodeLocalAgentRequest(Json::to_cbor(rawFrame)).decoded() &&
            importRoutingRulesJson(exportRoutingRulesJson({.rules = policy.routingRules})).error == "limits",
            "routing limit overflow was admitted by the contract, wire or JSON codec");
    };
    refuse(over, message);

    over = rules;
    message = validMessage;
    over.routingRules.resize(1U);
    over.routingRules[0].domains.push_back("full:overflow.test");
    message[4][2][2] = Json::array({validMessage[4][2][2][0]});
    message[4][2][2][0][1].push_back("full:overflow.test");
    refuse(over, message);

    over.routingRules.assign(MaximumRoutingRules + 1U, {.action = action, .ips = {"203.0.113.1"}});
    message[4][2][2] = Json::array();
    for (std::size_t i = 0; i < over.routingRules.size(); ++i)
        message[4][2][2].push_back(Json::array({static_cast<unsigned>(action), Json::array(), Json::array({"203.0.113.1"})}));
    refuse(over, message);
}

void inverseSplitPolicyPreservesSelectorsAndRejectsAmbiguity()
{
    using namespace devour::agent;
    SplitTunnelIpv6Prefix ipv6{.address = {0x20U, 0x01U, 0x48U, 0x60U}, .length = 32U};
    const SplitTunnelPolicy policy{.mode = SplitTunnelMode::Include, .prefixes = {{0x08080800U, 24U}},
        .ipv6Prefixes = {ipv6}, .domains = {"example.org", "xn--e1afmkfd.xn--p1ai", "intranet"}};
    expect(isValidSplitTunnelPolicy(policy), "canonical inverse selectors refused");
    expect(isValidSplitTunnelPolicy({.mode = SplitTunnelMode::Include}), "empty inverse policy did not preserve all-direct semantics");
    const SplitTunnelPolicy excludedDomain{.mode = SplitTunnelMode::Exclude, .domains = {"api.ipify.org"}};
    expect(isValidSplitTunnelPolicy(excludedDomain), "domain-only Exclude authority refused");
    const auto excludedRoundtrip = decodeLocalAgentRequest(encodeSetSplitTunnelPolicyRequest(context({}), excludedDomain));
    expect(excludedRoundtrip.decoded() && excludedRoundtrip.value->splitTunnelPolicy == excludedDomain,
        "Exclude suffix authority lost across existing split wire");
    for (const unsigned variant : {0U, 1U, 2U}) {
        auto selected = excludedDomain;
        if (variant != 0U) selected.prefixes = {{0x08080808U, 32U}};
        if (variant == 2U) {
            selected.applicationsMode = SplitTunnelMode::Exclude;
            selected.executables = {"C:\\Apps\\curl-split.exe"};
        }
        for (const bool standby : {false, true}) {
            const auto requestContext = context(standby ? "prepare-standby:11111111-1111-4111-8111-111111111111"
                : "connect-session:11111111-1111-4111-8111-111111111111");
            const auto bytes = standby ? encodePrepareStandbyRequest(requestContext, selection(), selected)
                : encodeConnectSessionRequest(requestContext, selection(), selected);
            const auto decoded = decodeLocalAgentRequest(bytes);
            expect(decoded.decoded() && decoded.value->splitTunnelPolicy == selected,
                "domain-only/range-plus-domain/app-plus-domain Exclude Connect lost suffix authority");
        }
        const auto encoded = Json::from_cbor(encodeSetSplitTunnelPolicyRequest(context({}), selected));
        expect(encoded[4].size() == (variant == 2U ? 5U : 4U) && encoded[4][2].empty() &&
            encoded[4][3] == Json::array({"api.ipify.org"}), "Exclude domain wire extension was not explicit");
        for (const unsigned fault : {0U, 1U, 2U, 3U, 4U, 5U, 6U}) {
            auto bad = encoded;
            switch (fault) {
            case 0U: bad[4][3] = Json::array(); break;
            case 1U: bad[4][2] = Json::array({Json::array({Json::binary(std::vector<std::uint8_t>(16U, 1U)), 128U})}); break;
            case 2U: bad[4][3].push_back("api.ipify.org"); break;
            case 3U: bad[4][3].push_back("sub.api.ipify.org"); break;
            case 4U: bad[4][3][0] = "API.ipify.org"; break;
            case 5U: bad[4][0] = 0U; break;
            default: bad[4][3] = "api.ipify.org"; break;
            }
            expect(!decodeLocalAgentRequest(Json::to_cbor(bad)).decoded(), "malformed Exclude domain extension accepted");
        }
    }
    const auto legacyExclude = Json::from_cbor(encodeSetSplitTunnelPolicyRequest(context({}),
        {.mode = SplitTunnelMode::Exclude, .prefixes = {{0x08080808U, 32U}}}));
    expect(legacyExclude[4].size() == 2U, "range-only Exclude changed its legacy byte shape");
    for (const bool standby : {false, true}) {
        const auto requestContext = context(standby ? "prepare-standby:11111111-1111-4111-8111-111111111111"
            : "connect-session:11111111-1111-4111-8111-111111111111");
        const auto bytes = standby ? encodePrepareStandbyRequest(requestContext, selection(), policy)
            : encodeConnectSessionRequest(requestContext, selection(), policy);
        const auto decoded = decodeLocalAgentRequest(bytes);
        expect(decoded.decoded() && decoded.value->splitTunnelPolicy == policy, "inverse selectors changed across connect wire");
        const auto json = Json::from_cbor(bytes);
        expect(json[4][2].size() == 4U && json[4][2][2][0][0].is_binary(), "inverse IPv6 was not canonical binary16");
        for (const unsigned fault : {0U, 1U, 2U, 3U, 4U, 5U, 6U, 7U, 8U, 9U}) {
            auto bad = json;
            switch (fault) {
            case 0U: bad[4][2][0] = 1U; break; // Exclusions cannot carry inverse selectors.
            case 1U: bad[4][2].erase(bad[4][2].end() - 1); break;
            case 2U: bad[4][2][2][0][0] = Json::binary(std::vector<std::uint8_t>(15U)); break;
            case 3U: bad[4][2][2][0][1] = 129U; break;
            case 4U: bad[4][2][3].push_back("sub.example.org"); break;
            case 5U: bad[4][2][3][0] = "Example.org"; break;
            case 6U: bad[4][2][3][0] = "example.org."; break;
            case 7U: bad[4][2][3][0] = "*.example.org"; break;
            case 8U: bad[4][2][2].push_back(bad[4][2][2][0]); break;
            default: bad[4][2][3][0] = "192.168.1.2"; break;
            }
            expect(!decodeLocalAgentRequest(Json::to_cbor(bad)).decoded(), "ambiguous inverse wire accepted");
        }
    }
    const auto set = decodeLocalAgentRequest(encodeSetSplitTunnelPolicyRequest(context({}), policy));
    expect(set.decoded() && set.value->splitTunnelPolicy == policy, "standalone inverse policy changed across wire");
    auto excessive = policy;
    excessive.domains.clear();
    for (std::size_t index = 0; index <= MaximumSplitTunnelDomains; ++index)
        excessive.domains.push_back("site" + std::to_string(index) + ".example");
    expect(!isValidSplitTunnelPolicy(excessive), "unbounded inverse domains accepted");
    auto hostBits = ipv6; hostBits.address[15] = 1U;
    expect(!isValidSplitTunnelIpv6Prefix(hostBits), "IPv6 host bits accepted");
    auto ula = SplitTunnelIpv6Prefix{.address = {0xfdU}, .length = 8U};
    expect(isValidSplitTunnelIpv6Prefix(ula) && !isPublicSplitTunnelIpv6Prefix(ula), "ULA explicit selector/public DNS distinction lost");
    expect(isPublicSplitTunnelIpv6Prefix(ipv6), "global IPv6 selector refused");
    for (const SplitTunnelPrefix prefix : {SplitTunnelPrefix{0U, 1U}, SplitTunnelPrefix{0x80000000U, 1U},
            SplitTunnelPrefix{0x7f000000U, 8U}, SplitTunnelPrefix{0xa9000000U, 8U}}) {
        const SplitTunnelPolicy unsafe{.mode = SplitTunnelMode::Include, .prefixes = {prefix}};
        expect(!isValidSplitTunnelPolicy(unsafe), "inverse CIDR captured reserved system traffic");
    }
    expect(!isValidSplitTunnelIpv6Prefix({.address = {}, .length = 1U}) &&
        !isValidSplitTunnelIpv6Prefix({.address = {0x80U}, .length = 1U}), "inverse IPv6 wide CIDR captured system traffic");
    expect(isValidSplitTunnelPolicy({.mode = SplitTunnelMode::Include, .prefixes = {{0x0a000000U, 8U}},
        .ipv6Prefixes = {ula}}), "explicit private inverse ranges were refused");
    for (const auto protocol : {"wg_adaptive", "amneziawg", "xray_client", "vmess", "trojan", "shadowsocks", "vless_tls",
            "hysteria2", "hy2_adaptive", "hy2_adaptive_lan", "hy2_xray", "hy2_xray_lan"})
        expect(inverseSplitTunnelProtocolSupported(protocol), "supported inverse engine descriptor refused");
    expect(!inverseSplitTunnelProtocolSupported("openvpn") && !inverseSplitTunnelProtocolSupported("unknown"),
        "engine without inverse native composition granted inverse policy");
}

void inverseSplitCapabilityIsOptionalStrictAndLegacyFalse()
{
    using namespace devour::agent;
    expect(!LocalAgentCapabilities{}.inverseSplitTunnelAvailable, "inverse capability default became permissive");
    const auto frame = encodeSplitTunnelCapabilitiesRequest(context({}));
    const auto decoded = decodeLocalAgentRequest(frame);
    expect(decoded.decoded() && decoded.value->command == LocalAgentCommand::SplitTunnelCapabilities,
        "inverse capability request changed");
    auto badRequest = Json::from_cbor(frame); badRequest[4] = Json::array();
    expect(!decodeLocalAgentRequest(Json::to_cbor(badRequest)).decoded(), "inverse capability accepted payload");
    for (const bool available : {false, true}) {
        const LocalAgentWireResponse response{.requestId = std::string(RequestId), .inverseSplitTunnelCapabilities = available};
        const auto responseBytes = encodeLocalAgentResponse(response);
        const auto roundTrip = decodeLocalAgentResponse(responseBytes);
        expect(roundTrip.decoded() && roundTrip.value->inverseSplitTunnelCapabilities == available,
            "inverse capability result changed");
        auto malformed = Json::from_cbor(responseBytes); malformed[4][1] = 1U;
        expect(!decodeLocalAgentResponse(Json::to_cbor(malformed)).decoded(), "nonboolean inverse capability accepted");
    }
    LocalAgentWireResponse legacy{.requestId = std::string(RequestId), .capabilities = LocalAgentCapabilities{.available = true,
        .protocolVersion = LocalAgentProtocolVersion, .maximumRequestBytes = 4096U, .supportedProtocols = {"wg_adaptive"}}};
    const auto legacyDecoded = decodeLocalAgentResponse(encodeLocalAgentResponse(legacy));
    expect(legacyDecoded.decoded() && !legacyDecoded.value->capabilities->inverseSplitTunnelAvailable,
        "legacy capability shape silently granted inverse support");
}

void applicationPolicyWireIsBoundedCanonicalAndFailsClosed()
{
    using namespace devour::agent;
    const std::string executable = R"(C:\Program Files\Browser\browser.exe)";
    for (const auto mode : {SplitTunnelMode::Exclude, SplitTunnelMode::Include}) {
        const SplitTunnelPolicy policy{.mode = mode, .applicationsMode = mode, .executables = {executable}};
        expect(isValidSplitTunnelPolicy(policy), "application-only policy refused");
        expect(isValidSplitTunnelPolicy({.mode = mode, .applicationsMode = mode}), "empty enabled application list refused");
        for (const bool standby : {false, true}) {
            const auto requestContext = context(standby ? "prepare-standby:11111111-1111-4111-8111-111111111111"
                : "connect-session:11111111-1111-4111-8111-111111111111");
            const auto frame = standby ? encodePrepareStandbyRequest(requestContext, selection(), policy)
                : encodeConnectSessionRequest(requestContext, selection(), policy);
            const auto decoded = decodeLocalAgentRequest(frame);
            expect(decoded.decoded() && decoded.value->splitTunnelPolicy == policy, "application policy lost across connect/prepare");
            const auto json = Json::from_cbor(frame);
            const auto extension = mode == SplitTunnelMode::Include ? 4U : 2U;
            expect(json[4][2].size() == extension + 1U && json[4][2][extension][0] == "applications_v1",
                "application extension did not fail closed for older decoders");
            for (unsigned fault = 0U; fault != 7U; ++fault) {
                auto bad = json;
                auto& apps = bad[4][2][extension];
                switch (fault) {
                case 0U: apps[0] = "applications_v2"; break;
                case 1U: apps[1] = 0U; break;
                case 2U: apps[1] = mode == SplitTunnelMode::Include ? 1U : 2U; break;
                case 3U: apps[2][0] = R"(C:\Browser\..\browser.exe)"; break;
                case 4U: apps[2].push_back(executable); break;
                case 5U: apps[2][0] = R"(c:\browser.exe)"; break;
                default: apps.push_back(nullptr); break;
                }
                expect(!decodeLocalAgentRequest(Json::to_cbor(bad)).decoded(), "ambiguous application wire admitted");
            }
        }
        const auto explicitPolicy = decodeLocalAgentRequest(encodeSetSplitTunnelPolicyRequest(context({}), policy, true));
        expect(explicitPolicy.decoded() && explicitPolicy.value->applicationPolicyUpdate &&
            explicitPolicy.value->splitTunnelPolicy == policy, "explicit application replacement lost its authority marker");
    }
    const auto release = decodeLocalAgentRequest(encodeSetSplitTunnelPolicyRequest(context({}), {}, true));
    const auto legacyRelease = decodeLocalAgentRequest(encodeSetSplitTunnelPolicyRequest(context({}), {}));
    expect(release.decoded() && release.value->applicationPolicyUpdate && legacyRelease.decoded() &&
        !legacyRelease.value->applicationPolicyUpdate, "old Off acquired explicit application release authority");
    for (const auto path : {R"(C:\app.exe)", R"(C:\Program Files\Product\App.EXE)", "C:\\Программы\\браузер.exe"})
        expect(isValidSplitTunnelExecutable(path), "canonical executable path rejected");
    for (const auto path : {R"(c:\app.exe)", R"(C:/app.exe)", R"(\\server\app.exe)", R"(\\?\C:\app.exe)",
            R"(C:app.exe)", R"(C:\a\..\app.exe)", R"(C:\a\\app.exe)", R"(C:\a.\app.exe)",
            R"(C:\a \app.exe)", R"(C:\CON.exe)", R"(C:\NUL\app.exe)", R"(C:\COM1.log\app.exe)",
            R"(C:\COM¹\app.exe)", R"(C:\app.exe:stream)", R"(C:\%TEMP%\app.exe)", R"(C:\app.cmd)",
            "C:\\a\xE2\x80\xAE.exe", "C:\\a\xC0\xAF.exe", "C:\\a\xED\xA0\x80.exe"})
        expect(!isValidSplitTunnelExecutable(path), "noncanonical executable path admitted");
    SplitTunnelPolicy repeated{.mode = SplitTunnelMode::Include, .applicationsMode = SplitTunnelMode::Include,
        .executables = {executable, R"(C:\PROGRAM FILES\BROWSER\BROWSER.EXE)"}};
    expect(!isValidSplitTunnelPolicy(repeated), "case-insensitive executable duplicates admitted");
    SplitTunnelPolicy maximum{.mode = SplitTunnelMode::Include, .applicationsMode = SplitTunnelMode::Include};
    const std::string directories = std::string(250U, 'a') + "\\" + std::string(250U, 'b') + "\\" +
        std::string(250U, 'c') + "\\" + std::string(20U, 'd') + "\\";
    for (std::size_t index = 0U; index < MaximumSplitTunnelExecutables; ++index) {
        const auto name = std::to_string(index);
        maximum.executables.push_back("C:\\" + directories + std::string(1017U - directories.size() - name.size(), 'e') + name + ".exe");
    }
    expect(maximum.executables.front().size() == MaximumSplitTunnelExecutableUtf16Units && isValidSplitTunnelPolicy(maximum),
        "bounded maximum executable selectors refused");
    const auto bounded = encodeSetSplitTunnelPolicyRequest(context({}), maximum, true);
    expect(bounded.size() < MaximumAgentRequestBytes && decodeLocalAgentRequest(bounded).decoded(), "bounded full policy exceeds wire frame");
    auto unicodeMaximum = maximum;
    for (auto& path : unicodeMaximum.executables) {
        std::string utf8;
        for (std::size_t index = 0U; index < path.size(); ++index) {
            if (index + 4U < path.size() && path[index] >= 'a' && path[index] <= 'e') utf8 += "\xE4\xB8\xAD";
            else utf8 += path[index];
        }
        path = std::move(utf8);
    }
    const auto unicodeBounded = encodeSetSplitTunnelPolicyRequest(context({}), unicodeMaximum, true);
    expect(unicodeBounded.size() > MaximumSplitTunnelExecutables * MaximumSplitTunnelExecutableUtf16Units &&
        unicodeBounded.size() < MaximumAgentRequestBytes && decodeLocalAgentRequest(unicodeBounded).decoded(),
        "maximum UTF-8 selectors did not fit the bounded policy frame");
    maximum.executables.push_back(R"(D:\overflow.exe)");
    expect(!isValidSplitTunnelPolicy(maximum), "101 executable selectors admitted");
    expect(!isValidSplitTunnelExecutable("C:\\" + directories + std::string(1018U - directories.size(), 'd') + ".exe"),
        "1025 UTF-16 units admitted");
    for (const auto protocol : {"xray_client", "vless_tls", "vmess", "trojan", "shadowsocks"})
        expect(applicationSplitTunnelProtocolSupported(protocol), "supported Xray application protocol refused");
    for (const auto protocol : {"wg_adaptive", "amneziawg", "hysteria2", "hy2_xray", "hy2_xray_lan", "openvpn", "unknown"})
        expect(!applicationSplitTunnelProtocolSupported(protocol), "unsupported engine acquired application routing");
}

void applicationCapabilityIsSeparateOptionalAndStrict()
{
    using namespace devour::agent;
    expect(!LocalAgentCapabilities{}.applicationSplitTunnelAvailable, "application capability became permissive");
    const auto request = encodeApplicationSplitTunnelCapabilitiesRequest(context({}));
    const auto decoded = decodeLocalAgentRequest(request);
    expect(decoded.decoded() && decoded.value->command == LocalAgentCommand::ApplicationSplitTunnelCapabilities,
        "application capability command lost identity");
    auto malformed = Json::from_cbor(request); malformed[4] = Json::array();
    expect(!decodeLocalAgentRequest(Json::to_cbor(malformed)).decoded(), "application capability accepted payload");
    const auto perProtocol = decodeLocalAgentRequest(encodeApplicationSplitTunnelCapabilitiesRequest(context({}), true));
    expect(perProtocol.decoded() && perProtocol.value->includeApplicationSplitTunnelProtocols,
        "per-protocol application capability was not negotiated");
    for (const bool available : {false, true}) {
        const LocalAgentWireResponse response{.requestId = std::string(RequestId), .applicationSplitTunnelCapabilities = available};
        const auto encoded = encodeLocalAgentResponse(response);
        const auto roundTrip = decodeLocalAgentResponse(encoded);
        expect(roundTrip.decoded() && roundTrip.value->applicationSplitTunnelCapabilities == available &&
            !roundTrip.value->inverseSplitTunnelCapabilities, "application capability confused with inverse capability");
        malformed = Json::from_cbor(encoded); malformed[4][1] = 1U;
        expect(!decodeLocalAgentResponse(Json::to_cbor(malformed)).decoded(), "application capability accepted nonboolean");
    }
    const LocalAgentWireResponse extended{.requestId = std::string(RequestId),
        .applicationSplitTunnelCapabilities = true,
        .applicationSplitTunnelProtocols = std::vector<std::string>{"wg_adaptive", "xray_client", "amneziawg", "hy2_xray"}};
    const auto extendedBytes = encodeLocalAgentResponse(extended);
    const auto roundTrip = decodeLocalAgentResponse(extendedBytes);
    expect(roundTrip.decoded() && roundTrip.value->applicationSplitTunnelProtocols == extended.applicationSplitTunnelProtocols,
        "per-protocol capability did not retain exact canonical codes");
    for (const auto& protocols : {Json::array({"wg_adaptive", "wg_adaptive"}), Json::array({"openvpn"}), Json::array({1})}) {
        malformed = Json::from_cbor(extendedBytes); malformed[4][2] = protocols;
        expect(!decodeLocalAgentResponse(Json::to_cbor(malformed)).decoded(), "invalid per-protocol capability decoded");
    }
    const auto refusal = decodeLocalAgentResponse(encodeLocalAgentResponse({.requestId = std::string(RequestId),
        .error = LocalAgentError::ApplicationSplitAmneziaWireGuardUnsupported}));
    expect(refusal.decoded() && refusal.value->error == LocalAgentError::ApplicationSplitAmneziaWireGuardUnsupported,
        "AWG-only application refusal lost its typed reason");
    const LocalAgentWireResponse legacy{.requestId = std::string(RequestId),
        .capabilities = LocalAgentCapabilities{.available = true, .protocolVersion = LocalAgentProtocolVersion,
            .maximumRequestBytes = MaximumAgentRequestBytes, .applicationSplitTunnelAvailable = true}};
    const auto legacyDecoded = decodeLocalAgentResponse(encodeLocalAgentResponse(legacy));
    expect(legacyDecoded.decoded() && !legacyDecoded.value->capabilities->applicationSplitTunnelAvailable,
        "legacy capability payload bypassed separate application negotiation");
}

void sessionCommandsRoundTripStrictly()
{
    const auto connectRequest =
        devour::agent::decodeLocalAgentRequest(
            devour::agent::encodeConnectSessionRequest(
                context(
                    "connect-session:"
                    "44444444-4444-4444-8444-444444444444"),
                selection()));
    expect(
        connectRequest.decoded() &&
            connectRequest.value->command ==
                LocalAgentCommand::ConnectSession &&
            connectRequest.value->sessionSelection ==
                std::optional<LocalAgentSessionSelection>{
                    selection()},
        "connect session request changed");

    const auto disconnectRequest =
        devour::agent::decodeLocalAgentRequest(
            devour::agent::
                encodeDisconnectSessionRequest(
                    context(
                        "disconnect-session:"
                        "55555555-5555-4555-8555-555555555555")));
    expect(
        disconnectRequest.decoded() &&
            disconnectRequest.value->command ==
                LocalAgentCommand::DisconnectSession &&
            !disconnectRequest.value->
                sessionSelection.has_value(),
        "disconnect session request changed");

    const auto statusRequest =
        devour::agent::decodeLocalAgentRequest(
            devour::agent::encodeSessionStatusRequest(
                context({})));
    expect(
        statusRequest.decoded() &&
            statusRequest.value->command ==
                LocalAgentCommand::SessionStatus,
        "session status request changed");

    LocalAgentWireResponse response{
        .requestId = std::string(RequestId),
        .session =
            devour::agent::LocalAgentSessionResult{
                .sessionError =
                    LocalAgentSessionError::None,
                .state =
                    LocalAgentConnectionState::Connected,
                .selection = selection(),
            },
    };
    const auto encoded =
        devour::agent::encodeLocalAgentResponse(response);
    const auto decoded =
        devour::agent::decodeLocalAgentResponse(encoded);
    expect(
        decoded.decoded() &&
            decoded.value->session.has_value() &&
            decoded.value->session->succeeded() &&
            decoded.value->session->state ==
                LocalAgentConnectionState::Connected &&
            decoded.value->session->selection ==
                std::optional<LocalAgentSessionSelection>{
                    selection()},
        "session response changed");

    auto invalidResponse = Json::from_cbor(encoded);
    invalidResponse[4][1] =
        static_cast<std::uint64_t>(
            LocalAgentConnectionState::Disconnected);
    expect(
        !devour::agent::decodeLocalAgentResponse(
             Json::to_cbor(invalidResponse))
             .decoded(),
        "disconnected status retained a selection");

    LocalAgentWireResponse expired{
        .requestId = std::string(RequestId),
        .session =
            devour::agent::LocalAgentSessionResult{
                .sessionError =
                    LocalAgentSessionError::
                        ConnectDeadlineExceeded,
                .state =
                    LocalAgentConnectionState::Disconnected,
            },
    };
    const auto expiredDecoded =
        devour::agent::decodeLocalAgentResponse(
            devour::agent::encodeLocalAgentResponse(expired));
    expect(
        expiredDecoded.decoded() &&
            expiredDecoded.value->session.has_value() &&
            expiredDecoded.value->session->sessionError ==
                LocalAgentSessionError::
                    ConnectDeadlineExceeded &&
            expiredDecoded.value->session->state ==
                LocalAgentConnectionState::Disconnected,
        "typed connect deadline outcome changed across CBOR");

    auto contradictoryExpiry = Json::from_cbor(
        devour::agent::encodeLocalAgentResponse(expired));
    contradictoryExpiry[4][1] =
        static_cast<std::uint64_t>(
            LocalAgentConnectionState::CleanupRequired);
    contradictoryExpiry[4][4] =
        Json::array({
            selection().profileId,
            selection().deviceId,
            selection().manifestVersion,
            selection().candidateId,
        });
    expect(
        !devour::agent::decodeLocalAgentResponse(
             Json::to_cbor(contradictoryExpiry))
             .decoded(),
        "deadline outcome retained cleanup-required state");
}

void healthCommandRoundTripIsStrict()
{
    const auto request =
        devour::agent::decodeLocalAgentRequest(
            devour::agent::encodeSessionHealthRequest(
                context({})));
    expect(
        request.decoded() &&
            request.value->command ==
                LocalAgentCommand::SessionHealth &&
            request.value->context.idempotencyKey.empty(),
        "health request changed");

    LocalAgentWireResponse response{
        .requestId = std::string(RequestId),
        .health =
            LocalAgentHealthResult{
                .snapshot =
                    LocalAgentHealthSnapshot{
                        .selection = selection(),
                        .engineHealthy = true,
                        .nativeAuthenticated = true,
                        .rxObserved = true,
                        .dnsHealthy = false,
                        .egressProbeHealthy = false,
                        .hardFailure = false,
                        .rxBytes = 4096U,
                        .txBytes = 2048U,
                    },
            },
    };
    const auto encoded =
        devour::agent::encodeLocalAgentResponse(response);
    const auto decoded =
        devour::agent::decodeLocalAgentResponse(encoded);
    expect(
        decoded.decoded() &&
            decoded.value->health.has_value() &&
            decoded.value->health->succeeded() &&
            decoded.value->health->snapshot ==
                response.health->snapshot,
        "health response changed");

    auto contradictory = Json::from_cbor(encoded);
    contradictory[4][6] = false;
    expect(
        !devour::agent::decodeLocalAgentResponse(
             Json::to_cbor(contradictory))
             .decoded(),
        "nonzero RX without RX evidence was accepted");

    LocalAgentWireResponse unavailable{
        .requestId = std::string(RequestId),
        .health =
            LocalAgentHealthResult{
                .sessionError =
                    LocalAgentSessionError::
                        HealthUnavailable,
            },
    };
    const auto unavailableDecoded =
        devour::agent::decodeLocalAgentResponse(
            devour::agent::encodeLocalAgentResponse(
                unavailable));
    expect(
        unavailableDecoded.decoded() &&
            unavailableDecoded.value->health.has_value() &&
            !unavailableDecoded.value->health->succeeded() &&
            unavailableDecoded.value->health->sessionError ==
                LocalAgentSessionError::
                    HealthUnavailable,
        "typed unavailable health changed");
}

void counterHealthCommandCarriesAuthenticatedCounterIdentity()
{
    const auto request =
        devour::agent::decodeLocalAgentRequest(
            devour::agent::encodeCounterHealthRequest(
                context({})));
    expect(
        request.decoded() &&
            request.value->command ==
                LocalAgentCommand::CounterHealth &&
            request.value->context.idempotencyKey.empty(),
        "counter health request changed");

    TrafficCounterIdentity identity{
        .provenance =
            TrafficCounterProvenance::WireGuardPeer,
    };
    identity.epoch[0] = 0x42U;
    identity.epoch[31] = 0x24U;

    LocalAgentWireResponse response{
        .requestId = std::string(RequestId),
        .counterHealth =
            LocalAgentHealthResult{
                .snapshot =
                    LocalAgentHealthSnapshot{
                        .selection = selection(),
                        .engineHealthy = true,
                        .nativeAuthenticated = true,
                        .rxObserved = true,
                        .hardFailure = false,
                        .rxBytes = 4096U,
                        .txBytes = 2048U,
                        .counterIdentity = identity,
                    },
            },
    };
    const auto encoded =
        devour::agent::encodeLocalAgentResponse(response);
    const auto payload = Json::from_cbor(encoded)[4];
    expect(
        payload.is_array() && payload.size() == 3U &&
            payload[0] == "counter_health_v1" &&
            payload[1].is_array() && payload[1].size() == 12U,
        "counter health did not preserve the legacy health payload shape");
    const auto decoded =
        devour::agent::decodeLocalAgentResponse(encoded);
    expect(
        decoded.decoded() &&
            decoded.value->counterHealth.has_value() &&
            decoded.value->counterHealth->succeeded() &&
            decoded.value->counterHealth->snapshot.has_value() &&
            decoded.value->counterHealth->snapshot->counterIdentity ==
                identity &&
            decoded.value->counterHealth->snapshot->
                counterIdentity.isPeer(),
        "counter health identity did not round trip");

    auto legacy = Json::from_cbor(encoded);
    legacy[4] = payload[1];
    const auto legacyDecoded =
        devour::agent::decodeLocalAgentResponse(
            Json::to_cbor(legacy));
    expect(
        legacyDecoded.decoded() &&
            legacyDecoded.value->health.has_value() &&
            legacyDecoded.value->health->snapshot.has_value() &&
            !legacyDecoded.value->health->snapshot->
                counterIdentity.isPeer(),
        "legacy command6 health acquired counter metadata");

    auto malformed = Json::from_cbor(encoded);
    malformed[4][2][0] = 255U;
    expect(
        !devour::agent::decodeLocalAgentResponse(
             Json::to_cbor(malformed))
             .decoded(),
        "unknown counter provenance was accepted");

    auto unavailableWithEpoch = Json::from_cbor(encoded);
    unavailableWithEpoch[4][2][0] =
        static_cast<std::uint64_t>(
            TrafficCounterProvenance::Unavailable);
    expect(
        !devour::agent::decodeLocalAgentResponse(
             Json::to_cbor(unavailableWithEpoch))
             .decoded(),
        "unavailable counter provenance carried an epoch");
}

void counterHealthLivenessMetadataIsAuthenticatedAndStrict()
{
    LocalAgentWireResponse response{
        .requestId = std::string(RequestId),
        .counterHealth = LocalAgentHealthResult{.snapshot = LocalAgentHealthSnapshot{
            .selection = selection(), .engineHealthy = true, .nativeAuthenticated = false,
            .rxObserved = true, .dnsHealthy = true, .egressProbeHealthy = true,
            .rxBytes = 4096U, .txBytes = 2048U,
            .peerStatisticsAvailable = false, .handshakeAgeBucket = 3U, .probeFresh = true}},
    };
    const auto decoded = devour::agent::decodeLocalAgentResponse(
        devour::agent::encodeLocalAgentResponse(response));
    expect(decoded.decoded() && decoded.value->counterHealth &&
        decoded.value->counterHealth->snapshot == response.counterHealth->snapshot,
        "authenticated WG liveness inputs were lost across CBOR");
    const auto encoded = Json::from_cbor(devour::agent::encodeLocalAgentResponse(response));
    for (const unsigned fault : {0U, 1U, 2U, 3U}) {
        auto bad = encoded;
        switch (fault) {
        case 0U: bad[4][3][1] = 5U; break;
        case 1U: bad[4][3][0] = 1U; break;
        case 2U: bad[4][3].push_back(false); break;
        default: bad[4][1][8] = false; break;
        }
        expect(!devour::agent::decodeLocalAgentResponse(Json::to_cbor(bad)).decoded(),
            "malformed or contradictory WG liveness metadata was accepted");
    }
    response.counterHealth->snapshot->engineHealthy = false;
    response.counterHealth->snapshot->hardFailure = true;
    const auto failed = devour::agent::decodeLocalAgentResponse(
        devour::agent::encodeLocalAgentResponse(response));
    expect(failed.decoded() && failed.value->counterHealth->snapshot->hardFailure &&
        failed.value->counterHealth->snapshot->probeFresh,
        "a native hard failure after a successful probe was lost on the wire");
}

void diagnosticFailureKeepsNativeSnapshotWithoutChangingWireShape()
{
    LocalAgentWireResponse response{.requestId = std::string(RequestId),
        .counterHealth = LocalAgentHealthResult{.adapterErrorCode = "egress_probe_failed",
            .snapshot = LocalAgentHealthSnapshot{.selection = selection(),
                .engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true,
                .rxBytes = 128U, .txBytes = 256U}}, .includeEgressProof = true};
    const auto bytes = devour::agent::encodeLocalAgentResponse(response);
    const auto decoded = devour::agent::decodeLocalAgentResponse(bytes);
    expect(decoded.decoded() && decoded.value->counterHealth->succeeded() &&
        decoded.value->counterHealth->adapterErrorCode == "egress_probe_failed" &&
        decoded.value->counterHealth->snapshot == response.counterHealth->snapshot,
        "diagnostic failure discarded native health");
    const auto encoded = Json::from_cbor(bytes);
    expect(encoded[4].size() == 5U && encoded[4][1].size() == 12U,
        "diagnostic health changed the frozen counter/health shapes");
    auto legacy = response;
    legacy.includeEgressProof = false;
    const auto legacyBytes = devour::agent::encodeLocalAgentResponse(legacy);
    const auto legacyShape = Json::from_cbor(legacyBytes);
    const auto legacyDecoded = devour::agent::decodeLocalAgentResponse(legacyBytes);
    expect(legacyShape[4].size() == 3U && legacyShape[4][1].size() == 12U &&
        legacyShape[4][1][2] == "" && legacyDecoded.decoded() &&
        legacyDecoded.value->counterHealth->succeeded() &&
        legacyDecoded.value->counterHealth->snapshot == response.counterHealth->snapshot,
        "unnegotiated health no longer satisfies the 0.4.3 success grammar");
    for (const unsigned fault : {0U, 1U, 2U, 3U}) {
        auto bad = encoded;
        auto& health = bad[4][1];
        switch (fault) {
        case 0U: health[2] = "engine_exited"; break;
        case 1U: health[2] = "arbitrary_driver_text"; break;
        case 2U: health[4] = false; break;
        default: health[7] = true; health[8] = true; break;
        }
        expect(!devour::agent::decodeLocalAgentResponse(Json::to_cbor(bad)).decoded(),
            "contradictory diagnostic or arbitrary native error was accepted");
    }
    response.counterHealth = LocalAgentHealthResult{
        .sessionError = LocalAgentSessionError::HealthUnavailable,
        .adapterErrorCode = "egress_probe_failed"};
    expect(devour::agent::decodeLocalAgentResponse(
        devour::agent::encodeLocalAgentResponse(response)).decoded(),
        "legacy 0.4.3 diagnostic reply no longer decodes");
}

void negotiatedEgressProofPreservesFreshStandbyAndCountry()
{
    for (const auto command : {LocalAgentCommand::EgressProofCapabilities, LocalAgentCommand::EgressHealth,
             LocalAgentCommand::StandbyHealthProof}) {
        const auto request = devour::agent::encodeEgressProofRequest(context({}), command);
        const auto decoded = devour::agent::decodeLocalAgentRequest(request);
        expect(decoded.decoded() && decoded.value->command == command, "proof request lost command");
        auto bad = Json::from_cbor(request);
        bad[4] = false;
        expect(!devour::agent::decodeLocalAgentRequest(Json::to_cbor(bad)).decoded(), "proof command accepted payload");
    }
    const auto capabilities = devour::agent::decodeLocalAgentResponse(devour::agent::encodeLocalAgentResponse({
        .requestId = std::string(RequestId), .egressProofCapabilities = true}));
    expect(capabilities.decoded() && capabilities.value->egressProofCapabilities.value_or(false), "proof capability lost");

    auto health = reserveHealthSnapshot();
    health.dnsHealthy = true; health.egressProbeHealthy = true; health.probeFresh = true;
    health.actualExitRegion = "dk"; health.handshakeAgeBucket = 2U;
    health.counterIdentity = {.provenance = devour::traffic::TrafficCounterProvenance::WireGuardPeer};
    health.counterIdentity.epoch.fill(7U);
    LocalAgentWireResponse response{.requestId = std::string(RequestId),
        .standbyHealth = LocalAgentStandbyHealthResult{.reserveHealth = health}, .includeEgressProof = true};
    const auto encoded = devour::agent::encodeLocalAgentResponse(response);
    const auto decoded = devour::agent::decodeLocalAgentResponse(encoded);
    expect(decoded.decoded() && decoded.value->standbyHealth->reserveHealth == health,
        "independent reserve DNS/HTTPS freshness/country/native identity was lost");
    for (const unsigned fault : {0U, 1U, 2U, 3U, 4U, 5U}) {
        auto bad = Json::from_cbor(encoded);
        auto& proof = bad[4][4];
        switch (fault) {
        case 0U: proof[4] = "DK"; break;
        case 1U: proof[4] = "123"; break;
        case 2U: proof[4] = "d1"; break;
        case 3U: proof[3][2] = false; break;
        case 4U: proof[1][7] = false; break;
        default: proof[1][8] = false; break;
        }
        expect(!devour::agent::decodeLocalAgentResponse(Json::to_cbor(bad)).decoded(),
            "invalid country or stale/contradictory reserve proof was accepted");
    }
    response.includeEgressProof = false;
    const auto legacy = Json::from_cbor(devour::agent::encodeLocalAgentResponse(response));
    expect(legacy[4][0] == "standby_health_v1" && legacy[4][4].size() == 12U,
        "legacy standby response shape changed without negotiation");
    response.standbyHealth.reset(); response.counterHealth = LocalAgentHealthResult{.snapshot = health};
    response.includeEgressProof = true;
    const auto active = devour::agent::decodeLocalAgentResponse(devour::agent::encodeLocalAgentResponse(response));
    expect(active.decoded() && active.value->counterHealth->snapshot == health, "active actual exit evidence lost");
}

void standbyProofAgeExtensionIsOptInAndBoundToReserve()
{
    using namespace devour::agent;
    const auto legacy = encodeEgressProofRequest(context({}), LocalAgentCommand::StandbyHealthProof);
    const auto legacyRequest = decodeLocalAgentRequest(legacy);
    expect(Json::from_cbor(legacy)[4].is_null() && legacyRequest.decoded() &&
        legacyRequest.value->standbyProofDetails == LocalAgentStandbyProofDetails::None &&
        !legacyRequest.value->reserveIdentity,
        "legacy standby proof request no longer uses its null payload");

    const auto ageQuery = encodeStandbyProofRequest(context({}));
    const auto query = decodeLocalAgentRequest(ageQuery);
    expect(Json::from_cbor(ageQuery)[4] == Json::array({"standby_proof_age_v1", nullptr}) &&
        query.decoded() && query.value->command == LocalAgentCommand::StandbyHealthProof &&
        query.value->standbyProofDetails == LocalAgentStandbyProofDetails::Age && !query.value->reserveIdentity,
        "age query did not negotiate the reply without requesting a refresh");

    const auto reserve = reserveIdentity();
    const auto refresh = Json::from_cbor(encodeStandbyProofRequest(context({}), &reserve));
    const auto decoded = decodeLocalAgentRequest(Json::to_cbor(refresh));
    expect(decoded.decoded() && decoded.value->standbyProofDetails == LocalAgentStandbyProofDetails::Age &&
        decoded.value->reserveIdentity == reserve,
        "refresh lost the exact selection, generation or full interface LUID");
    const std::vector<std::function<void(Json&)>> badRequests{
        [](Json& request) { request[4][0] = "standby_proof_age_v2"; },
        [](Json& request) { request[4].push_back(nullptr); },
        [](Json& request) { request[4][1] = true; },
        [](Json& request) { request[4][1][1] = 0U; },
        [](Json& request) { request[4][1][2] = nullptr; },
        [](Json& request) { request[3][2] = "refresh"; },
        [](Json& request) { request[2] = static_cast<unsigned>(LocalAgentCommand::EgressHealth); },
    };
    for (const auto& mutate : badRequests) {
        auto bad = refresh;
        mutate(bad);
        expect(!decodeLocalAgentRequest(Json::to_cbor(bad)).decoded(),
            "malformed or misplaced standby refresh payload accepted");
    }

    auto health = reserveHealthSnapshot();
    health.dnsHealthy = true;
    health.egressProbeHealthy = true;
    health.probeFresh = true;
    health.probeAgeMilliseconds = 35000U;
    LocalAgentWireResponse response{.requestId = std::string(RequestId),
        .standbyHealth = LocalAgentStandbyHealthResult{.reserveHealth = health},
        .includeEgressProof = true};
    const auto legacyReply = Json::from_cbor(encodeLocalAgentResponse(response));
    const auto decodedLegacy = decodeLocalAgentResponse(Json::to_cbor(legacyReply));
    expect(legacyReply[4].size() == 5U && legacyReply[4][0] == "standby_health_v2" &&
        decodedLegacy.decoded() && decodedLegacy.value->standbyHealth &&
        decodedLegacy.value->standbyHealth->reserveHealth &&
        !decodedLegacy.value->standbyHealth->reserveHealth->probeAgeMilliseconds,
        "age escaped into the legacy v2 response");

    response.standbyProofDetails = LocalAgentStandbyProofDetails::Age;
    const auto reply = Json::from_cbor(encodeLocalAgentResponse(response));
    const auto proof = decodeLocalAgentResponse(Json::to_cbor(reply));
    expect(reply[4].size() == 6U && reply[4][0] == "standby_health_v3" && reply[4][5] == 35000U &&
        proof.decoded() && proof.value->standbyHealth && proof.value->standbyHealth->reserveHealth == health,
        "v3 response lost reserve proof age or freshness");

    auto current = reply;
    current[4][5] = 0U;
    const auto justProved = decodeLocalAgentResponse(Json::to_cbor(current));
    expect(justProved.decoded() && justProved.value->standbyHealth &&
        justProved.value->standbyHealth->reserveHealth &&
        justProved.value->standbyHealth->reserveHealth->probeAgeMilliseconds == 0U,
        "zero age was treated as missing proof");

    const std::vector<std::function<void(Json&)>> badReplies{
        [](Json& value) { value[4][5] = -1; },
        [](Json& value) { value[4][5] = 35000.0; },
        [](Json& value) { value[4][5] = "35000"; },
        [](Json& value) { value[4][5] = std::uint64_t{1} << 32U; },
        [](Json& value) { value[4][4] = nullptr; },
        [](Json& value) { value[4].erase(5U); },
        [](Json& value) { value[4][0] = "standby_health_v2"; },
    };
    for (const auto& mutate : badReplies) {
        auto bad = reply;
        mutate(bad);
        expect(!decodeLocalAgentResponse(Json::to_cbor(bad)).decoded(),
            "malformed standby proof age accepted");
    }

    auto& snapshot = *response.standbyHealth->reserveHealth;
    snapshot.probeFresh = false;
    snapshot.egressProbeHealthy = false;
    const auto failed = decodeLocalAgentResponse(encodeLocalAgentResponse(response));
    expect(failed.decoded() && failed.value->standbyHealth && failed.value->standbyHealth->reserveHealth == snapshot,
        "latest failure erased the age of the last successful reserve proof");
    snapshot.probeAgeMilliseconds.reset();
    const auto absent = Json::from_cbor(encodeLocalAgentResponse(response));
    const auto noProof = decodeLocalAgentResponse(Json::to_cbor(absent));
    expect(absent[4][5].is_null() && noProof.decoded() && noProof.value->standbyHealth &&
        noProof.value->standbyHealth->reserveHealth == snapshot,
        "missing age failed the opt-in response round trip");

    const auto diagnosticsQuery = decodeLocalAgentRequest(
        encodeStandbyProofRequest(context({}), &reserve, LocalAgentStandbyProofDetails::Diagnostics));
    expect(diagnosticsQuery.decoded() &&
        diagnosticsQuery.value->standbyProofDetails == LocalAgentStandbyProofDetails::Diagnostics &&
        diagnosticsQuery.value->reserveIdentity == reserve,
        "proof diagnostics negotiation lost the exact reserve");
    response.standbyProofDetails = LocalAgentStandbyProofDetails::Diagnostics;
    snapshot.lastProofError = 0x80090331U;
    const auto failureReply = Json::from_cbor(encodeLocalAgentResponse(response));
    const auto failure = decodeLocalAgentResponse(Json::to_cbor(failureReply));
    expect(failureReply[4].size() == 7U && failureReply[4][0] == "standby_health_v4" &&
        failureReply[4][5].is_null() && failureReply[4][6] == 0x80090331U &&
        failure.decoded() && failure.value->standbyHealth &&
        failure.value->standbyHealth->reserveHealth == snapshot,
        "proof diagnostics lost the failed Schannel status with no successful proof");
    auto invalidReply = failureReply;
    invalidReply[4][6] = std::uint64_t{1} << 32U;
    expect(!decodeLocalAgentResponse(Json::to_cbor(invalidReply)).decoded(),
        "proof diagnostics accepted an overflowing native error");
    response.standbyHealth->reserveHealth.reset();
    const auto empty = Json::from_cbor(encodeLocalAgentResponse(response));
    expect(empty[4][5].is_null() && empty[4][6] == 0U &&
        decodeLocalAgentResponse(Json::to_cbor(empty)).decoded(),
        "proof diagnostics did not emit an empty age and error for an empty reserve");

    const auto kindRequest = encodeStandbyProofRequest(context({}), &reserve, LocalAgentStandbyProofDetails::Kind);
    const auto kindQuery = decodeLocalAgentRequest(kindRequest);
    expect(Json::from_cbor(kindRequest)[4][0] == "standby_proof_diagnostics_v2" &&
        kindQuery.decoded() && kindQuery.value->standbyProofDetails == LocalAgentStandbyProofDetails::Kind &&
        kindQuery.value->reserveIdentity == reserve,
        "proof-kind negotiation lost the exact reserve");
    response.standbyHealth->reserveHealth = health;
    response.standbyHealth->reserveHealth->proofKind = EgressProofKind::BoundUdpDns;
    const auto oldAgent = decodeLocalAgentResponse(encodeLocalAgentResponse(response));
    expect(oldAgent.decoded() && oldAgent.value->standbyHealth &&
        oldAgent.value->standbyHealth->reserveHealth == health,
        "v4 changed shape or exposed kind to a client that did not request it");

    response.standbyProofDetails = LocalAgentStandbyProofDetails::Kind;
    const auto kindReply = Json::from_cbor(encodeLocalAgentResponse(response));
    const auto proofKind = decodeLocalAgentResponse(Json::to_cbor(kindReply));
    expect(kindReply[4].size() == 8U && kindReply[4][0] == "standby_health_v5" &&
        kindReply[4][5] == 35000U && kindReply[4][7] == 2U &&
        proofKind.decoded() && proofKind.value->standbyHealth &&
        proofKind.value->standbyHealth->reserveHealth == response.standbyHealth->reserveHealth,
        "bound UDP DNS proof kind or age was lost");
    const std::vector<std::function<void(Json&)>> badKindReplies{
        [](Json& value) { value[4][7] = 3U; },
        [](Json& value) { value[4][7] = -1; },
        [](Json& value) { value[4][7] = "2"; },
        [](Json& value) { value[4][5] = nullptr; },
        [](Json& value) { value[4][4] = nullptr; value[4][5] = nullptr; },
        [](Json& value) { value[4].erase(7U); },
    };
    for (const auto& mutate : badKindReplies) {
        auto bad = kindReply;
        mutate(bad);
        expect(!decodeLocalAgentResponse(Json::to_cbor(bad)).decoded(), "malformed standby proof kind accepted");
    }
}

void nameRulesDnsStateExtendsActiveHealthOnlyWhenRequested()
{
    using namespace devour::agent;
    const auto requestBytes = encodeEgressHealthWithNameRulesDnsRequest(context({}));
    const auto request = decodeLocalAgentRequest(requestBytes);
    expect(request.decoded() && request.value->command == LocalAgentCommand::EgressHealth &&
        request.value->includeNameRulesDnsState, "active name-rules DNS observation was not requested");
    auto wrongCommand = Json::from_cbor(requestBytes);
    wrongCommand[2] = static_cast<unsigned>(LocalAgentCommand::CounterHealth);
    expect(!decodeLocalAgentRequest(Json::to_cbor(wrongCommand)).decoded(),
        "legacy CounterHealth accepted the active DNS extension payload");

    LocalAgentWireResponse response{.requestId = std::string(RequestId),
        .counterHealth = LocalAgentHealthResult{.snapshot = reserveHealthSnapshot()},
        .includeEgressProof = true};
    response.counterHealth->snapshot->nameRulesDnsState = LocalAgentNameRulesDnsState::PausedDnsUnavailable;
    const auto legacy = decodeLocalAgentResponse(encodeLocalAgentResponse(response));
    expect(legacy.decoded() && legacy.value->counterHealth->snapshot->nameRulesDnsState == LocalAgentNameRulesDnsState::Unavailable,
        "an unextended health request received the state");

    response.includeNameRulesDnsState = true;
    for (const auto state : {LocalAgentNameRulesDnsState::Unavailable, LocalAgentNameRulesDnsState::Active,
             LocalAgentNameRulesDnsState::PausedDnsUnavailable, LocalAgentNameRulesDnsState::ProtectedDnsUnavailable}) {
        response.counterHealth->snapshot->nameRulesDnsState = state;
        const auto decoded = decodeLocalAgentResponse(encodeLocalAgentResponse(response));
        expect(decoded.decoded() && decoded.value->counterHealth->snapshot == response.counterHealth->snapshot,
            "typed DNS status or active health evidence was lost");
    }
    auto invalid = Json::from_cbor(encodeLocalAgentResponse(response));
    invalid[4][5] = 4U;
    expect(!decodeLocalAgentResponse(Json::to_cbor(invalid)).decoded(), "unknown DNS status was accepted");
}

void operatorProbeOriginIsOptionalStrictAndDigestBound()
{
    auto request = validStageRequest();
    const auto legacyDigest = devour::agent::stageProfilePayloadDigest(request);
    request.operatorEgressProbe = devour::agent::OperatorEgressProbe{
        .origin = "https://203.0.113.10:8443", .leafSha256 = std::string(64U, 'a'), .spkiSha256 = std::string(64U, 'b')};
    const auto decoded = devour::agent::decodeStageProfilePayload(devour::agent::encodeStageProfilePayload(request));
    expect(decoded.decoded() && decoded.value->operatorEgressProbe == request.operatorEgressProbe,
        "authorized operator probe origin or pins lost");
    expect(devour::agent::stageProfilePayloadDigest(request) != legacyDigest, "optional endpoint escaped payload digest");
    for (const auto origin : {"http://api.example", "https://user@api.example", "https://api.example/", "https://api.example?x=1",
             "https://api.example:0", "https://api.example:65536", "https://api.example:0443", "https://api.example:",
             "https://api.example\\path", "https://api.example.", "https://-bad.example", "https://API.example"}) {
        auto invalid = *request.operatorEgressProbe; invalid.origin = origin;
        expect(!devour::agent::isValidOperatorEgressProbe(invalid), "unsafe or ambiguous operator origin accepted");
    }
    for (const auto origin : {"https://api.example", "https://203.0.113.10", "https://[2001:db8::1]:8443"}) {
        auto valid = *request.operatorEgressProbe; valid.origin = origin;
        expect(devour::agent::isValidOperatorEgressProbe(valid), "canonical authorized operator origin rejected");
    }
    auto bad = Json::from_cbor(devour::agent::encodeStageProfilePayload(request)); bad[7][1] = "not-a-pin";
    expect(!devour::agent::decodeStageProfilePayload(Json::to_cbor(bad)).decoded(), "invalid operator pin accepted");
}

void explicitProtectionReleaseRequiresMutationContext()
{
    const auto key = "release-protection:44444444-4444-4444-8444-444444444444";
    const auto encoded = devour::agent::encodeReleaseProtectionRequest(context(key));
    const auto decoded = devour::agent::decodeLocalAgentRequest(encoded);
    expect(decoded.decoded() && decoded.value->command == LocalAgentCommand::ReleaseProtection &&
        decoded.value->context.idempotencyKey == key &&
        !decoded.value->stageProfile.has_value() && !decoded.value->sessionSelection.has_value(),
        "explicit protection release lost authenticated mutation context");
    for (const auto invalid : {"", "disconnect-session:44444444-4444-4444-8444-444444444444",
        "release-protection:bad", "release-protection:44444444-4444-5444-8444-444444444444"}) {
        expect(!devour::agent::decodeLocalAgentRequest(
            devour::agent::encodeReleaseProtectionRequest(context(invalid))).decoded(),
            "release accepted missing or wrong logical operation ID");
    }
    auto nonNull = Json::from_cbor(encoded);
    nonNull[4] = Json::array();
    expect(!devour::agent::decodeLocalAgentRequest(Json::to_cbor(nonNull)).decoded(),
        "release accepted caller-supplied payload");
    auto unknown = Json::from_cbor(encoded);
    unknown[2] = static_cast<std::uint64_t>(LocalAgentCommand::ReleaseProtection) + 1U;
    expect(!devour::agent::decodeLocalAgentRequest(Json::to_cbor(unknown)).decoded(),
        "release range widened to unassigned commands");
}

void stageValidityErrorsRemainDistinctFromCryptographicRejection()
{
    const std::vector<std::pair<LocalAgentSessionError, LocalAgentError>> mappings{
        {LocalAgentSessionError::None, LocalAgentError::None},
        {LocalAgentSessionError::ProfileExpired, LocalAgentError::ProfileExpired},
        {LocalAgentSessionError::ClockUntrusted, LocalAgentError::ClockUntrusted},
        {LocalAgentSessionError::ProfileNotYetValid, LocalAgentError::ProfileNotYetValid},
        {LocalAgentSessionError::DecryptionFailure, LocalAgentError::Rejected},
    };
    for (const auto& [sessionError, stageError] : mappings) {
        expect(devour::agent::localAgentStageValidityError(sessionError) == stageError,
            "stage validity mapping changed error class");
        LocalAgentWireResponse response{.requestId = std::string(RequestId), .error = stageError};
        const auto encoded = devour::agent::encodeLocalAgentResponse(response);
        const auto decoded = devour::agent::decodeLocalAgentResponse(encoded);
        expect(decoded.decoded() && decoded.value->error == stageError,
            "typed stage validity error lost across wire");
        auto unknown = Json::from_cbor(encoded);
        unknown[3] = static_cast<std::uint64_t>(LocalAgentError::RoutingRulesRollbackFailed) + 1U;
        expect(!devour::agent::decodeLocalAgentResponse(Json::to_cbor(unknown)).decoded(),
            "unassigned stage error was accepted");
    }
    expect(devour::agent::localAgentErrorCode(LocalAgentError::ProfileExpired) == "profile_expired" &&
        devour::agent::localAgentErrorCode(LocalAgentError::ClockUntrusted) == "clock_untrusted" &&
        devour::agent::localAgentErrorCode(LocalAgentError::ProfileNotYetValid) == "profile_not_yet_valid",
        "stage validity diagnostic codes changed");
}

void splitPolicyRecoveryIsTypedAndBounded()
{
    static_assert(static_cast<unsigned>(LocalAgentError::ProfileNotYetValid) == 9U);
    static_assert(static_cast<unsigned>(LocalAgentError::SplitPolicyRecoveryRequired) == 10U);
    LocalAgentWireResponse response{.requestId = std::string(RequestId),
        .error = LocalAgentError::SplitPolicyRecoveryRequired};
    const auto encoded = devour::agent::encodeLocalAgentResponse(response);
    const auto decoded = devour::agent::decodeLocalAgentResponse(encoded);
    expect(decoded.decoded() && decoded.value->error == response.error &&
        devour::agent::localAgentErrorCode(response.error) == "split_policy_recovery_required",
        "retained policy recovery lost its exact typed identity");
    static_assert(static_cast<unsigned>(LocalAgentError::RoutingRuleNetworkUnsupported) == 11U);
    response.error = LocalAgentError::RoutingRuleNetworkUnsupported;
    const auto unsupported = devour::agent::decodeLocalAgentResponse(devour::agent::encodeLocalAgentResponse(response));
    expect(unsupported.decoded() && unsupported.value->error == response.error &&
        devour::agent::localAgentErrorCode(response.error) == "routing_rule_network_unsupported",
        "unsupported rule network lost its exact typed identity");
}

void wrongVersionAndExtraFieldsFailClosed()
{
    auto hello = Json::from_cbor(
        devour::agent::encodeClientHello(LocalAgentNonce{}));
    hello[0] = LocalAgentProtocolVersion - 1U;
    const auto wrongVersion =
        devour::agent::decodeClientHello(
            Json::to_cbor(hello));
    expect(
        !wrongVersion.decoded(),
        "protocol-v5 downgrade was accepted as v6");

    auto request = Json::from_cbor(
        devour::agent::encodeCapabilitiesRequest(context({})));
    request.push_back("unexpected");
    const auto extra =
        devour::agent::decodeLocalAgentRequest(
            Json::to_cbor(request));
    expect(
        !extra.decoded(),
        "extra request field was accepted");
}

void versionMismatchRetainsOnlyValidatedPublicRequestHeader()
{
    using namespace devour::agent;
    for (const auto version : {LocalAgentProtocolVersion - 1U, LocalAgentProtocolVersion + 1U}) {
        auto request = Json::from_cbor(encodeCapabilitiesRequest(context({})));
        request[0] = version;
        // A foreign-version payload is deliberately uninterpreted. Retain
        // only enough authenticated context to explain the required update.
        request[4] = Json::array({"unknown-version-payload"});
        const auto mismatch = decodeLocalAgentRequest(Json::to_cbor(request));
        expect(!mismatch.decoded() && mismatch.error == LocalAgentError::ProtocolVersionMismatch &&
            mismatch.value && mismatch.value->context.requestId == RequestId &&
            !mismatch.value->stageProfile && !mismatch.value->sessionSelection &&
            !mismatch.value->openVpnLanConnect && !mismatch.value->protectionMutation,
            "version mismatch lost its validated request ID or decoded a foreign payload");
        for (const auto badHeader : {0U, 1U, 2U, 3U}) {
            auto malformed = request;
            if (badHeader == 0U) malformed[1] = 0U;
            else if (badHeader == 1U) malformed[2] = 255U;
            else if (badHeader == 2U) malformed[3][0] = "invalid-request-id";
            else malformed.push_back(nullptr);
            const auto rejected = decodeLocalAgentRequest(Json::to_cbor(malformed));
            expect(!rejected.decoded() && !rejected.value && rejected.error == LocalAgentError::InvalidRequest,
                "malformed foreign-version envelope gained a usable request context");
        }
    }
}

void frameDepthIsBoundedBeforePayloadDecoding()
{
    using namespace devour::agent;
    const SplitTunnelPolicy policy{.routingRulesEnabled = true, .routingFinal = RoutingRuleAction::Proxy,
        .routingRules = {{.action = RoutingRuleAction::Direct, .domains = {"domain:example.org"}}}};
    const auto connect = decodeLocalAgentRequest(encodeConnectSessionRequest(
        context("connect-session:11111111-1111-4111-8111-111111111111"), selection(), policy));
    expect(connect.decoded() && connect.value->splitTunnelPolicy == policy,
        "the deepest valid connection-owned routing policy exceeded the frame depth budget");

    auto request = Json::from_cbor(encodeCapabilitiesRequest(context({})));
    request[0] = LocalAgentProtocolVersion + 1U;
    for (std::size_t index = 0; index < 6U; ++index) {
        request[4] = Json::array({std::move(request[4])});
    }
    expect(decodeLocalAgentRequest(Json::to_cbor(request)).error == LocalAgentError::ProtocolVersionMismatch,
        "a seven-level frame lost its bounded version negotiation");
    request[4] = Json::array({std::move(request[4])});
    const auto tooDeep = decodeLocalAgentRequest(Json::to_cbor(request));
    expect(!tooDeep.value && tooDeep.error == LocalAgentError::InvalidRequest,
        "an eight-level frame reached version negotiation");

    for (const auto arrayOrMap : {std::uint8_t{0x81}, std::uint8_t{0xa1}}) {
        const LocalAgentWireBytes frame(MaximumAgentRequestBytes, arrayOrMap);
        expect(!decodeLocalAgentRequest(frame).decoded() &&
            !decodeLocalAgentResponse(frame).decoded() &&
            !decodeClientHello(frame).decoded() && !decodeStageProfilePayload(frame).decoded(),
            "a 5 MiB sequence of container headers reached a frame decoder");
        const LocalAgentWireBytes mobileJournalFrame(1024U * 1024U, arrayOrMap);
        expect(!decodeTrafficJournalCbor(mobileJournalFrame),
            "a sequence of container headers reached the mobile journal decoder");
    }
}

void frameItemCountCoversFullJournalAndRejectsExcess()
{
    using namespace devour::agent;
    TrafficJournalSnapshot snapshot{.enabled = true, .nextSequence = MaximumTrafficJournalResponseEntries + 1U,
        .state = TrafficJournalState::Recording, .generation = 1U};
    for (std::size_t index = 1U; index <= MaximumTrafficJournalResponseEntries; ++index) {
        snapshot.entries.push_back({.sequence = index, .unixMilliseconds = 1, .network = "tcp",
            .destination = "192.0.2.1:443", .rule = "tunnel", .outbound = "proxy", .engine = "wireguard"});
    }
    const LocalAgentWireResponse response{.requestId = std::string(RequestId), .trafficJournal = snapshot};
    const auto decoded = decodeLocalAgentResponse(encodeLocalAgentResponse(response));
    expect(decoded.decoded() && decoded.value->trafficJournal == snapshot,
        "the largest valid journal response exceeded the frame item budget");
    expect(decodeTrafficJournalCbor(encodeTrafficJournalCbor(snapshot)) == snapshot,
        "the largest valid mobile journal payload exceeded its item budget");

    auto request = Json::from_cbor(encodeCapabilitiesRequest(context({})));
    request[0] = LocalAgentProtocolVersion + 1U;
    // Exceed the larger policy envelope as well as a full journal's item
    // budget, while staying far below the separate byte limit.
    request[4] = Json(std::vector<std::nullptr_t>(2U * MaximumRoutingMatchersTotal, nullptr));
    const auto frame = Json::to_cbor(request);
    expect(frame.size() < MaximumAgentRequestBytes, "item-budget fixture exceeded the byte budget");
    const auto oversized = decodeLocalAgentRequest(frame);
    expect(!oversized.value && oversized.error == LocalAgentError::InvalidRequest,
        "a wide frame reached version negotiation beyond the item budget");
}

void malformedContextAndProfileFailClosed()
{
    auto invalidContext = context("contains whitespace");
    const auto badContext =
        devour::agent::decodeLocalAgentRequest(
            devour::agent::encodeStageProfileRequest(
                invalidContext, validStageRequest()));
    expect(
        !badContext.decoded(),
        "invalid idempotency key was accepted");

    auto duplicate = validStageRequest();
    duplicate.candidates.back().id =
        duplicate.candidates.front().id;
    const auto badProfile =
        devour::agent::decodeLocalAgentRequest(
            devour::agent::encodeStageProfileRequest(
                context("stage:profile:42"),
                duplicate));
    expect(
        !badProfile.decoded(),
        "duplicate candidate was accepted");

    const auto stagePayload =
        devour::agent::encodeStageProfilePayload(
            validStageRequest());
    auto shortGrace = Json::from_cbor(stagePayload);
    shortGrace[4] = 4U;
    expect(
        !devour::agent::decodeStageProfilePayload(
             Json::to_cbor(shortGrace))
             .decoded(),
        "short connect grace was accepted");
    auto longGrace = Json::from_cbor(stagePayload);
    longGrace[4] = 121U;
    expect(
        !devour::agent::decodeStageProfilePayload(
             Json::to_cbor(longGrace))
             .decoded(),
        "long connect grace was accepted");
    auto legacyV4 = Json::from_cbor(stagePayload);
    legacyV4.erase(legacyV4.begin() + 4);
    expect(
        !devour::agent::decodeStageProfilePayload(
             Json::to_cbor(legacyV4))
             .decoded(),
        "five-field protocol-v4 stage payload was relabelled");
}

void responseRequestIdAndErrorAreTyped()
{
    LocalAgentWireResponse response{
        .requestId = std::string(RequestId),
        .error = LocalAgentError::AuthenticationRequired,
    };
    const auto decoded =
        devour::agent::decodeLocalAgentResponse(
            devour::agent::encodeLocalAgentResponse(response));
    expect(decoded.decoded(), "error response rejected");
    expect(
        decoded.value->requestId == RequestId &&
            decoded.value->error ==
                LocalAgentError::AuthenticationRequired,
        "typed response fields changed");
    expect(
        !decoded.value->capabilities.has_value(),
        "error response carried capabilities");

    const auto acknowledgement =
        devour::agent::decodeResponseAcknowledgement(
            devour::agent::encodeResponseAcknowledgement(
                std::string(RequestId)));
    expect(
        acknowledgement.decoded() &&
            *acknowledgement.value == RequestId,
        "response acknowledgement changed request ID");
    const auto receipt =
        devour::agent::
            decodeResponseAcknowledgementReceipt(
                devour::agent::
                    encodeResponseAcknowledgementReceipt(
                        std::string(RequestId)));
    expect(
        receipt.decoded() &&
            *receipt.value == RequestId,
        "acknowledgement receipt changed request ID");
}

void logicalPayloadDigestIsStable()
{
    const auto first = validStageRequest();
    const auto firstDigest =
        devour::agent::stageProfilePayloadDigest(first);
    const auto sameDigest =
        devour::agent::stageProfilePayloadDigest(first);
    expect(
        firstDigest.has_value() &&
            sameDigest.has_value() &&
            *firstDigest == *sameDigest,
        "same logical payload changed digest");

    auto changed = validStageRequest();
    changed.manifestVersion = 43U;
    const auto changedDigest =
        devour::agent::stageProfilePayloadDigest(changed);
    expect(
        changedDigest.has_value() &&
            *changedDigest != *firstDigest,
        "changed logical payload reused digest");

    changed = validStageRequest();
    changed.connectGraceSeconds = 31U;
    const auto changedGraceDigest =
        devour::agent::stageProfilePayloadDigest(changed);
    expect(
        changedGraceDigest.has_value() &&
            *changedGraceDigest != *firstDigest,
        "changed connect grace reused the stage digest");

    changed = validStageRequest();
    changed.candidates.front().probePolicy =
        AgentHealthProbePolicy::
            TunnelNativeHttps204ConnectivityOnly;
    const auto changedPolicyDigest =
        devour::agent::stageProfilePayloadDigest(changed);
    expect(
        changedPolicyDigest.has_value() &&
            *changedPolicyDigest != *firstDigest,
        "changed probe policy reused the stage digest");
}

void requestIdsRequireCanonicalUuidV4()
{
    expect(
        devour::agent::isCanonicalRequestId(
            std::string(RequestId)),
        "canonical UUIDv4 rejected");
    expect(
        !devour::agent::isCanonicalRequestId(
            "11111111-1111-5111-8111-111111111111"),
        "non-v4 UUID accepted");
    expect(
        !devour::agent::isCanonicalRequestId(
            "11111111-1111-4111-c111-111111111111"),
        "non-RFC variant accepted");
}

devour::agent::LocalAgentTunnelRoute validTunnelRoute()
{
    return {
        .selection = selection(),
        .interfaceId = 0x100000002ULL,
        .sourceAddresses = {"10.70.0.2", "fd00:70::2"},
        .dnsServers = {"10.70.0.1", "fd00:70::1"},
    };
}

void tunnelRouteReadOnlyRequestRoundTrips()
{
    const auto frame = devour::agent::encodeGetTunnelRouteRequest(context({}));
    const auto decoded = devour::agent::decodeLocalAgentRequest(frame);
    expect(decoded.decoded() && decoded.value->command == LocalAgentCommand::GetTunnelRoute &&
        decoded.value->context.idempotencyKey.empty() && !decoded.value->sessionSelection &&
        !decoded.value->stageProfile, "read-only route request did not round trip");
    expect(!devour::agent::decodeLocalAgentRequest(devour::agent::encodeGetTunnelRouteRequest(
        context("route:11111111-1111-4111-8111-111111111111"))).decoded(),
        "read-only route accepted mutation idempotency key");
    auto wrongPayload = Json::from_cbor(frame);
    wrongPayload[4] = Json::array();
    expect(!devour::agent::decodeLocalAgentRequest(Json::to_cbor(wrongPayload)).decoded(),
        "route request accepted non-null payload");
    auto unknown = Json::from_cbor(frame);
    unknown[2] = 13U;
    expect(!devour::agent::decodeLocalAgentRequest(Json::to_cbor(unknown)).decoded(),
        "unknown command above LAN commands was accepted");
    devour::agent::UnavailableLocalAgentClient unavailable;
    expect(!unavailable.tunnelRoute().succeeded() &&
        unavailable.tunnelRoute().error == LocalAgentError::Unavailable,
        "default route method claimed support");
}

void tunnelRouteResponsePreservesExactBinding()
{
    const auto route = validTunnelRoute();
    expect(devour::agent::isValidLocalAgentTunnelRoute(route), "valid route rejected");
    const auto encoded = devour::agent::encodeLocalAgentResponse({
        .requestId = std::string(RequestId), .tunnelRoute = route,
    });
    const auto json = Json::from_cbor(encoded);
    expect(json[4].is_array() && json[4].size() == 4U,
        "route payload is not exact four-field array");
    const auto decoded = devour::agent::decodeLocalAgentResponse(encoded);
    expect(decoded.decoded() && decoded.value->tunnelRoute == route &&
        !decoded.value->health && !decoded.value->session && !decoded.value->capabilities,
        "route response lost selection, full-width interface identity or DNS/source binding");
    auto maximum = route;
    maximum.interfaceId = (std::numeric_limits<std::uint64_t>::max)();
    expect(devour::agent::isValidLocalAgentTunnelRoute(maximum),
        "shared contract truncated platform-specific 64-bit interface identity");
    auto linkLocal = route;
    linkLocal.sourceAddresses = {"fe80::2"};
    linkLocal.dnsServers = {"fe80::1"};
    expect(devour::agent::isValidLocalAgentTunnelRoute(linkLocal),
        "numeric link-local route requiring native interface scope was rejected");
}

void tunnelRouteRejectsUnsafeAndAmbiguousAddressEvidence()
{
    const std::vector<std::string> invalid{
        "", "resolver.example", "0.0.0.0", "0.1.2.3", "127.0.0.1", "224.0.0.1",
        "255.255.255.255", "256.1.1.1", "1.2.3", "10.70.0.02", "0xa000001",
        " 10.70.0.1", "10.70.0.1\n", "10.70.0.1/32", "10.70.0.1:53",
        "::", "::1", "ff02::1", "fe80::1%7", "[fd00::1]", "::ffff:127.0.0.1",
        "::ffff:7f00:1", "1::2::3", "fd00::gg", std::string("10.70.0.1\0evil", 14U),
    };
    for (const auto& address : invalid) {
        for (const bool dns : {false, true}) {
            auto route = validTunnelRoute();
            (dns ? route.dnsServers : route.sourceAddresses) = {address};
            expect(!devour::agent::isValidLocalAgentTunnelRoute(route),
                "unsafe route IP accepted");
            expect(!devour::agent::decodeLocalAgentResponse(devour::agent::encodeLocalAgentResponse({
                .requestId = std::string(RequestId), .tunnelRoute = route,
            })).decoded(), "unsafe route IP crossed wire decoder");
        }
    }
    for (const bool dns : {false, true}) {
        auto route = validTunnelRoute();
        auto& addresses = dns ? route.dnsServers : route.sourceAddresses;
        addresses = {"fd00::1", "FD00:0:0:0:0:0:0:1"};
        expect(!devour::agent::isValidLocalAgentTunnelRoute(route),
            "same numeric IPv6 address bypassed duplicate detection using another spelling");
        addresses = {"10.70.0.1", "10.70.0.1"};
        expect(!devour::agent::isValidLocalAgentTunnelRoute(route), "duplicate IPv4 accepted");
        addresses.clear();
        expect(!devour::agent::isValidLocalAgentTunnelRoute(route), "missing IP evidence accepted");
        for (unsigned int index = 1U; index <= 8U; ++index) {
            addresses.push_back("10.70.0." + std::to_string(index));
        }
        expect(devour::agent::isValidLocalAgentTunnelRoute(route), "eight unique IPs rejected");
        addresses.push_back("10.70.0.9");
        expect(!devour::agent::isValidLocalAgentTunnelRoute(route), "oversized IP evidence accepted");
    }
}

void tunnelRouteRejectsContradictoryOrMalformedResponses()
{
    const auto valid = Json::from_cbor(devour::agent::encodeLocalAgentResponse({
        .requestId = std::string(RequestId), .tunnelRoute = validTunnelRoute(),
    }));
    const std::vector<std::function<void(Json&)>> mutations{
        [](Json& value) { value[4][1] = 0U; },
        [](Json& value) { value[4][1] = -1; },
        [](Json& value) { value[4][1] = 1.0; },
        [](Json& value) { value[4][0][2] = 0U; },
        [](Json& value) { value[4][0][0] = "not-a-profile"; },
        [](Json& value) { value[4][2] = "10.70.0.2"; },
        [](Json& value) { value[4][3] = Json::array({7U}); },
        [](Json& value) { value[4].push_back(nullptr); },
        [](Json& value) { value[4].erase(3U); },
        [](Json& value) { value[3] = static_cast<unsigned>(LocalAgentError::Rejected); },
    };
    for (const auto& mutate : mutations) {
        auto value = valid;
        mutate(value);
        expect(!devour::agent::decodeLocalAgentResponse(Json::to_cbor(value)).decoded(),
            "malformed or contradictory route response accepted");
    }
    const auto denied = devour::agent::decodeLocalAgentResponse(devour::agent::encodeLocalAgentResponse({
        .requestId = std::string(RequestId), .error = LocalAgentError::CapabilityUnavailable,
    }));
    expect(denied.decoded() && denied.value->error == LocalAgentError::CapabilityUnavailable &&
        !denied.value->tunnelRoute, "route unavailable failure lost exact outer error");
}

void standbyRequestsRoundTripStrictly()
{
    using namespace devour::agent;
    expect(LocalAgentProtocolVersion == 6U, "local agent protocol version drifted");

    const std::vector<std::pair<LocalAgentCommand, Json>> expectedPayloads{
        {LocalAgentCommand::ExtensionCapabilities, nullptr},
        {LocalAgentCommand::PrepareStandby, Json::array({
            reserveSelection().profileId, reserveSelection().deviceId,
            reserveSelection().manifestVersion, reserveSelection().candidateId})},
        {LocalAgentCommand::StandbyHealth, nullptr},
        {LocalAgentCommand::PromoteStandby, Json::array({
            Json::array({Json::array({selection().profileId, selection().deviceId,
                selection().manifestVersion, selection().candidateId}),
                activeIdentity().generation, activeIdentity().interfaceId}),
            Json::array({Json::array({reserveSelection().profileId,
                reserveSelection().deviceId, reserveSelection().manifestVersion,
                reserveSelection().candidateId}), reserveIdentity().generation,
                reserveIdentity().interfaceId})})},
        {LocalAgentCommand::DropStandby, Json::array({
            Json::array({reserveSelection().profileId, reserveSelection().deviceId,
                reserveSelection().manifestVersion, reserveSelection().candidateId}),
            reserveIdentity(0U).generation, nullptr})},
    };
    const std::vector<LocalAgentWireBytes> frames{
        encodeExtensionCapabilitiesRequest(context({})),
        encodePrepareStandbyRequest(context("prepare-standby:" + std::string(RequestId)), reserveSelection()),
        encodeStandbyHealthRequest(context({})),
        encodePromoteStandbyRequest(context("promote-standby:" + std::string(RequestId)),
            activeIdentity(), reserveIdentity()),
        encodeDropStandbyRequest(context("drop-standby:" + std::string(RequestId)),
            reserveIdentity(0U)),
    };

    for (std::size_t index = 0U; index < frames.size(); ++index) {
        const auto decoded = decodeLocalAgentRequest(frames[index]);
        expect(decoded.decoded(), "standby command was rejected");
        expect(decoded.value->command == expectedPayloads[index].first,
            "standby command number changed");
        const auto value = Json::from_cbor(frames[index]);
        expect(value.size() == 5U && value[0] == LocalAgentProtocolVersion &&
            value[1] == 3U &&
            value[2] == static_cast<std::uint64_t>(expectedPayloads[index].first) &&
            value[4] == expectedPayloads[index].second,
            "standby request payload shape changed");
    }

    const auto prepare = decodeLocalAgentRequest(frames[1]);
    expect(prepare.value->sessionSelection == reserveSelection(),
        "prepare standby lost reserve selection");
    const auto promote = decodeLocalAgentRequest(frames[3]);
    expect(promote.value->activeIdentity == activeIdentity() &&
        promote.value->reserveIdentity == reserveIdentity(),
        "promote standby lost expected tunnel identities");
    const auto drop = decodeLocalAgentRequest(frames[4]);
    expect(drop.value->reserveIdentity == reserveIdentity(0U),
        "drop standby must allow a pending reserve identity without LUID");

    const std::vector<std::function<void(Json&)>> invalidPrepare{
        [](Json& v) { v[3][2] = ""; },
        [](Json& v) { v[3][2] = "connect-session:" + std::string(RequestId); },
        [](Json& v) { v[3][2] = "prepare-standby:11111111-1111-1111-8111-111111111111"; },
        [](Json& v) { v[4].push_back(nullptr); },
        [](Json& v) { v[4][2] = 0U; },
    };
    const auto prepareJson = Json::from_cbor(frames[1]);
    for (const auto& mutate : invalidPrepare) {
        auto value = prepareJson;
        mutate(value);
        expect(!decodeLocalAgentRequest(Json::to_cbor(value)).decoded(),
            "malformed prepare standby request was accepted");
    }

    const std::vector<std::function<void(Json&)>> invalidPromote{
        [](Json& v) { v[3][2] = ""; },
        [](Json& v) { v[3][2] = "promote-standby:11111111-1111-5111-8111-111111111111"; },
        [](Json& v) { v[4].push_back(nullptr); },
        [](Json& v) { v[4][0][1] = 0U; },
        [](Json& v) { v[4][1][2] = nullptr; },
    };
    const auto promoteJson = Json::from_cbor(frames[3]);
    for (const auto& mutate : invalidPromote) {
        auto value = promoteJson;
        mutate(value);
        expect(!decodeLocalAgentRequest(Json::to_cbor(value)).decoded(),
            "malformed promote standby request was accepted");
    }

    const auto extensionJson = Json::from_cbor(frames[0]);
    expect(static_cast<std::uint64_t>(LocalAgentCommand::SetSplitTunnelPolicy) == 13U &&
        static_cast<std::uint64_t>(LocalAgentCommand::ExtensionCapabilities) == 14U &&
        static_cast<std::uint64_t>(LocalAgentCommand::DropStandby) == 18U,
        "standby command allocation drifted");
    expect(extensionJson[2].get<std::uint64_t>() > 13U,
        "extension capability query no longer exercises the legacy command ceiling");
    auto oldStrictCeiling = extensionJson;
    oldStrictCeiling[2] = 255U;
    expect(!decodeLocalAgentRequest(Json::to_cbor(oldStrictCeiling)).decoded(),
        "command decoder accepted an unassigned command");
}

void standbyResponsesRoundTripStrictly()
{
    using namespace devour::agent;
    const LocalAgentStandbyCapabilities capabilities{
        .available = true,
        .extensionVersion = 1U,
        .prepareCommandAvailable = true,
        .healthCommandAvailable = true,
        .promoteCommandAvailable = true,
        .dropCommandAvailable = true,
        .asynchronousPrepare = true,
        .wireGuardReserveAvailable = true,
        .activeAwgWireGuardReserveAvailable = false,
        .maximumReserveTunnels = 1U,
    };
    const auto capFrame = encodeLocalAgentResponse({
        .requestId = std::string(RequestId),
        .extensionCapabilities = capabilities,
    });
    const auto capJson = Json::from_cbor(capFrame);
    expect(capJson[4] == Json::array({"standby_capabilities_v1", 1U,
        true, true, true, true, true, true, false, 1U}),
        "standby capability response shape changed");
    const auto decodedCaps = decodeLocalAgentResponse(capFrame);
    expect(decodedCaps.decoded() && decodedCaps.value->extensionCapabilities &&
        decodedCaps.value->extensionCapabilities->available == capabilities.available &&
        decodedCaps.value->extensionCapabilities->extensionVersion == capabilities.extensionVersion &&
        decodedCaps.value->extensionCapabilities->prepareCommandAvailable ==
            capabilities.prepareCommandAvailable &&
        decodedCaps.value->extensionCapabilities->healthCommandAvailable ==
            capabilities.healthCommandAvailable &&
        decodedCaps.value->extensionCapabilities->promoteCommandAvailable ==
            capabilities.promoteCommandAvailable &&
        decodedCaps.value->extensionCapabilities->dropCommandAvailable ==
            capabilities.dropCommandAvailable &&
        decodedCaps.value->extensionCapabilities->asynchronousPrepare ==
            capabilities.asynchronousPrepare &&
        decodedCaps.value->extensionCapabilities->wireGuardReserveAvailable ==
            capabilities.wireGuardReserveAvailable &&
        decodedCaps.value->extensionCapabilities->activeAwgWireGuardReserveAvailable ==
            capabilities.activeAwgWireGuardReserveAvailable &&
        decodedCaps.value->extensionCapabilities->maximumReserveTunnels ==
            capabilities.maximumReserveTunnels,
        "standby capabilities did not round trip exactly");

    LocalAgentStandbyStatus ready{
        .state = LocalAgentStandbyState::Ready,
        .active = activeIdentity(),
        .reserve = reserveIdentity(),
        .detailCode = "reserve_ready",
    };
    const LocalAgentStandbyResult standby{
        .status = ready,
    };
    const auto standbyFrame = encodeLocalAgentResponse({
        .requestId = std::string(RequestId),
        .standby = standby,
    });
    const auto decodedStandby = decodeLocalAgentResponse(standbyFrame);
    expect(decodedStandby.decoded() && decodedStandby.value->standby &&
        decodedStandby.value->standby->status == ready,
        "standby status result did not round trip");

    const LocalAgentStandbyHealthResult health{
        .status = ready,
        .reserveHealth = reserveHealthSnapshot(),
    };
    const auto healthFrame = encodeLocalAgentResponse({
        .requestId = std::string(RequestId),
        .standbyHealth = health,
    });
    const auto decodedHealth = decodeLocalAgentResponse(healthFrame);
    expect(decodedHealth.decoded() && decodedHealth.value->standbyHealth &&
        decodedHealth.value->standbyHealth->reserveHealth == reserveHealthSnapshot(),
        "standby health result lost reserve health");

    const LocalAgentPromotionResult promotion{
        .status = LocalAgentStandbyStatus{
            .state = LocalAgentStandbyState::Empty,
            .active = reserveIdentity(),
        },
        .promoted = true,
    };
    const auto promotionFrame = encodeLocalAgentResponse({
        .requestId = std::string(RequestId),
        .promotion = promotion,
    });
    const auto decodedPromotion = decodeLocalAgentResponse(promotionFrame);
    expect(decodedPromotion.decoded() && decodedPromotion.value->promotion &&
        decodedPromotion.value->promotion->succeeded() &&
        decodedPromotion.value->promotion->promoted &&
        !decodedPromotion.value->promotion->rollbackAttempted &&
        !decodedPromotion.value->promotion->rollbackSucceeded,
        "standby promotion result did not preserve unambiguous success");

    const std::vector<std::function<void(Json&)>> invalidCaps{
        [](Json& v) { v[4][0] = "standby_capabilities_v2"; },
        [](Json& v) { v[4][1] = 2U; },
        [](Json& v) { v[4][9] = 3U; },
        [](Json& v) { v[4][7] = false; },
        [](Json& v) { v[4].push_back(nullptr); },
    };
    for (const auto& mutate : invalidCaps) {
        auto value = capJson;
        mutate(value);
        expect(!decodeLocalAgentResponse(Json::to_cbor(value)).decoded(),
            "malformed standby capabilities were accepted");
    }

    const auto readyJson = Json::from_cbor(standbyFrame);
    const std::vector<std::function<void(Json&)>> invalidStatus{
        [](Json& v) { v[4][3][0] = "standby_status_v2"; },
        [](Json& v) { v[4][3][1] = 7U; },
        [](Json& v) { v[4][3][3] = nullptr; },
        [](Json& v) { v[4][3][3][2] = nullptr; },
        [](Json& v) { v[4][3][4] = "ReserveReady"; },
        [](Json& v) { v[4][3].push_back(nullptr); },
    };
    for (const auto& mutate : invalidStatus) {
        auto value = readyJson;
        mutate(value);
        expect(!decodeLocalAgentResponse(Json::to_cbor(value)).decoded(),
            "malformed standby status was accepted");
    }

    const auto promotionJson = Json::from_cbor(promotionFrame);
    const std::vector<std::function<void(Json&)>> invalidPromotion{
        [](Json& v) { v[4][0] = "standby_promotion_v2"; },
        [](Json& v) { v[4][4] = false; },
        [](Json& v) { v[4][6] = true; },
        [](Json& v) { v[4][7] = true; },
        [](Json& v) { v[4][8] = true; },
        [](Json& v) { v[4].push_back(nullptr); },
    };
    for (const auto& mutate : invalidPromotion) {
        auto value = promotionJson;
        mutate(value);
        expect(!decodeLocalAgentResponse(Json::to_cbor(value)).decoded(),
            "ambiguous or malformed promotion result was accepted");
    }

    const LocalAgentPromotionResult protectedTerminal{
        .sessionError = LocalAgentSessionError::AdapterFailure,
        .adapterErrorCode = "promotion_failed",
        .status = LocalAgentStandbyStatus{
            .state = LocalAgentStandbyState::ProtectedTerminal,
            .active = activeIdentity(),
            .reserve = reserveIdentity(),
            .detailCode = "protected_terminal",
        },
        .oldActiveRetained = true,
        .protectedTerminal = true,
        .rollbackAttempted = true,
        .rollbackSucceeded = false,
    };
    const auto decodedTerminal = decodeLocalAgentResponse(encodeLocalAgentResponse({
        .requestId = std::string(RequestId),
        .promotion = protectedTerminal,
    }));
    expect(decodedTerminal.decoded() && decodedTerminal.value->promotion &&
        !decodedTerminal.value->promotion->succeeded() &&
        decodedTerminal.value->promotion->protectedTerminal,
        "protected terminal promotion failure did not round trip");
}

void standbyProtocolPairsRoundTripAndRefuseAmbiguity()
{
    using namespace devour::agent;
    LocalAgentStandbyCapabilities capabilities{
        .available = true, .extensionVersion = 2U,
        .prepareCommandAvailable = true, .healthCommandAvailable = true,
        .promoteCommandAvailable = true, .dropCommandAvailable = true,
        .maximumReserveTunnels = 1U,
        .protocolPairs = {{"wg_adaptive", "amneziawg"}, {"amneziawg", "wg_adaptive"},
                          {"amneziawg", "amneziawg"}},
    };
    const auto frame = encodeLocalAgentResponse({
        .requestId = std::string(RequestId), .extensionCapabilities = capabilities});
    const auto decoded = decodeLocalAgentResponse(frame);
    expect(decoded.decoded() && decoded.value->extensionCapabilities &&
        decoded.value->extensionCapabilities->protocolPairs == capabilities.protocolPairs,
        "standby v2 lost its explicit protocol pairs");
    expect(localAgentStandbyPairSupported(*decoded.value->extensionCapabilities, "wg_adaptive", "amneziawg") &&
        !localAgentStandbyPairSupported(*decoded.value->extensionCapabilities, "wg_adaptive", "openvpn"),
        "standby v2 inferred an unadvertised protocol pair");
    const auto canonical = Json::from_cbor(frame);
    auto duplicate = canonical;
    duplicate[4][10].push_back(duplicate[4][10][0]);
    expect(!decodeLocalAgentResponse(Json::to_cbor(duplicate)).decoded(),
        "duplicate protocol pair was accepted");
    auto unknown = canonical;
    unknown[4][10][0][1] = "unknown_engine";
    expect(!decodeLocalAgentResponse(Json::to_cbor(unknown)).decoded(),
        "unknown standby engine was accepted");
    auto incomplete = canonical;
    incomplete[4][4] = false;
    expect(!decodeLocalAgentResponse(Json::to_cbor(incomplete)).decoded(),
        "standby without promotion was advertised");
    auto empty = canonical;
    empty[4][10] = Json::array();
    expect(!decodeLocalAgentResponse(Json::to_cbor(empty)).decoded(),
        "available standby without a supported pair was accepted");
}

void standbyProtocolPairLimitTracksTheExecutableRegistry()
{
    using namespace devour::agent;
    LocalAgentStandbyCapabilities capabilities{
        .available = true, .extensionVersion = 2U,
        .prepareCommandAvailable = true, .healthCommandAvailable = true,
        .promoteCommandAvailable = true, .dropCommandAvailable = true,
        .wireGuardReserveAvailable = true,
        .activeAwgWireGuardReserveAvailable = true,
        .maximumReserveTunnels = 1U,
    };
    const auto descriptors = protocolDescriptors();
    for (const auto& active : descriptors) {
        for (const auto& reserve : descriptors) {
            capabilities.protocolPairs.push_back({
                std::string(active.code), std::string(reserve.code)});
        }
    }
    expect(capabilities.protocolPairs.size() == descriptors.size() * descriptors.size() &&
        capabilities.protocolPairs.size() > 81U,
        "standby registry cross-product did not exceed the legacy pair bound");
    const auto frame = encodeLocalAgentResponse({
        .requestId = std::string(RequestId), .extensionCapabilities = capabilities});
    const auto decoded = decodeLocalAgentResponse(frame);
    expect(decoded.decoded() && decoded.value->extensionCapabilities &&
        decoded.value->extensionCapabilities->protocolPairs == capabilities.protocolPairs,
        "complete executable protocol cross-product did not round trip");
    const auto& decodedCapabilities = *decoded.value->extensionCapabilities;
    for (const auto& pair : capabilities.protocolPairs) {
        expect(localAgentStandbyPairSupported(decodedCapabilities,
            pair.activeProtocol, pair.reserveProtocol),
            "full standby cross-product omitted a supported protocol pair");
    }
    expect(localAgentStandbyPairSupported(decodedCapabilities, "shadowsocks", "vless_tls") &&
        localAgentStandbyPairSupported(decodedCapabilities, "vless_tls", "shadowsocks") &&
        !localAgentStandbyPairSupported(decodedCapabilities, "unknown_engine", "shadowsocks"),
        "new Xray entry protocol pair capability was not exact");

    const auto canonical = Json::from_cbor(frame);
    expect(canonical[4].size() == 11U && canonical[4][0] == "standby_capabilities_v1" &&
        canonical[4][1] == 2U,
        "standby pair limit update changed the negotiated CBOR shape");
    auto duplicate = canonical;
    duplicate[4][10].back() = duplicate[4][10][0];
    expect(!decodeLocalAgentResponse(Json::to_cbor(duplicate)).decoded(),
        "duplicate pair at the registry cross-product limit was accepted");
    for (const auto field : {0U, 1U}) {
        auto unknown = canonical;
        unknown[4][10][0][field] = "unknown_engine";
        expect(!decodeLocalAgentResponse(Json::to_cbor(unknown)).decoded(),
            "unknown active or reserve protocol at the pair limit was accepted");
    }
    auto overcount = canonical;
    overcount[4][10].push_back(overcount[4][10][0]);
    expect(!decodeLocalAgentResponse(Json::to_cbor(overcount)).decoded(),
        "standby capability exceeded the executable protocol cross-product bound");
    capabilities.protocolPairs.push_back(capabilities.protocolPairs.front());
    expect(!localAgentStandbyPairSupported(capabilities, "shadowsocks", "vless_tls"),
        "local standby support query exceeded the executable protocol pair bound");
}

void standbyDefaultsRefuseUnsupportedExtension()
{
    devour::agent::UnavailableLocalAgentClient unavailable;
    expect(!unavailable.extensionCapabilities().available &&
        unavailable.extensionCapabilities().maximumReserveTunnels == 0U,
        "default extension capabilities claimed standby support");
    expect(unavailable.prepareStandby(reserveSelection(),
        "prepare-standby:" + std::string(RequestId)).error ==
            LocalAgentError::CapabilityUnavailable,
        "default prepare standby did not refuse the extension");
    expect(unavailable.standbyHealth().sessionError ==
            LocalAgentSessionError::HealthUnavailable,
        "default standby health did not report unavailable health");
    expect(unavailable.promoteStandby(activeIdentity(), reserveIdentity(),
        "promote-standby:" + std::string(RequestId)).error ==
            LocalAgentError::CapabilityUnavailable,
        "default promote standby did not refuse the extension");
    expect(unavailable.dropStandby(reserveIdentity(),
        "drop-standby:" + std::string(RequestId)).error ==
            LocalAgentError::CapabilityUnavailable,
        "default drop standby did not refuse the extension");
}

void legacyProtocolSixPayloadShapesRemainDecodable()
{
    using namespace devour::agent;
    const Json legacyCapabilities = Json::array({LocalAgentProtocolVersion,
        4U, std::string(RequestId), 0U, Json::array({true,
        LocalAgentProtocolVersion, 4096U, Json::array({"wg_adaptive"}),
        true, true, std::string(64U, 'a'), 100000U})});
    const auto decodedCaps =
        decodeLocalAgentResponse(Json::to_cbor(legacyCapabilities));
    expect(decodedCaps.decoded() && decodedCaps.value->capabilities &&
        decodedCaps.value->capabilities->supportedProtocols ==
            std::vector<std::string>{"wg_adaptive"},
        "legacy v6 capabilities response shape stopped decoding");

    const Json legacySession = Json::array({LocalAgentProtocolVersion,
        4U, std::string(RequestId), 0U, Json::array({"session",
        static_cast<std::uint64_t>(LocalAgentConnectionState::Connected),
        static_cast<std::uint64_t>(LocalAgentSessionError::None), "",
        Json::array({selection().profileId, selection().deviceId,
            selection().manifestVersion, selection().candidateId})})});
    const auto decodedSession =
        decodeLocalAgentResponse(Json::to_cbor(legacySession));
    expect(decodedSession.decoded() && decodedSession.value->session &&
        decodedSession.value->session->selection == selection(),
        "legacy v6 session response shape stopped decoding");

    const Json legacyHealth = Json::array({LocalAgentProtocolVersion,
        4U, std::string(RequestId), 0U, Json::array({"health",
        static_cast<std::uint64_t>(LocalAgentSessionError::None), "",
        Json::array({selection().profileId, selection().deviceId,
            selection().manifestVersion, selection().candidateId}),
        true, true, true, false, false, false, 1U, 2U})});
    const auto decodedHealth =
        decodeLocalAgentResponse(Json::to_cbor(legacyHealth));
    expect(decodedHealth.decoded() && decodedHealth.value->health &&
        decodedHealth.value->health->snapshot->rxBytes == 1U &&
        decodedHealth.value->health->snapshot->txBytes == 2U,
        "legacy v6 health response shape stopped decoding");
}

devour::agent::OpenVpnLanConnectRequest lanRequest()
{
    return {.profile = SecretBytes(std::vector<std::uint8_t>{'c', 'l', 'i', 'e', 'n', 't', '\n'}),
        .routesText = "10.20.0.0/16\n192.168.40.0/24", .serverNameOverride = "lan.example.test"};
}

devour::agent::OpenVpnLanStatus lanConnected()
{
    return {.error = LocalAgentError::None, .available = true, .connected = true,
        .protectionRetained = true, .interfaceLuid = 0x123456789U, .nativeAuthenticated = true,
        .routes = {"10.20.0.0/16", "192.168.40.0/24"}};
}

void openVpnLanCommandsHaveIsolatedStrictPayloads()
{
    using namespace devour::agent;
    const auto original = lanRequest();
    auto frame = encodeConnectOpenVpnLanRequest(context("openvpn-lan-connect:" + std::string(RequestId)), original);
    const auto decoded = decodeLocalAgentRequest(frame);
    expect(decoded.decoded() && decoded.value->command == LocalAgentCommand::ConnectOpenVpnLan &&
        decoded.value->openVpnLanConnect && !decoded.value->stageProfile && !decoded.value->sessionSelection,
        "LAN connect did not preserve independent command payload");
    expect(std::ranges::equal(decoded.value->openVpnLanConnect->profile.bytes(), original.profile.bytes()) &&
        decoded.value->openVpnLanConnect->routesText == original.routesText &&
        decoded.value->openVpnLanConnect->serverNameOverride == original.serverNameOverride,
        "LAN connect altered inline bytes or local routing input");
    const auto value = Json::from_cbor(frame);
    expect(value[2] == 9U && value[4].size() == 3U && value[4][0].is_binary(), "LAN connect wire shape changed");
    const std::vector<std::function<void(Json&)>> mutations{
        [](Json& v) { v[4].push_back(nullptr); }, [](Json& v) { v[4].erase(2U); },
        [](Json& v) { v[4][0] = "client"; }, [](Json& v) { v[4][0] = Json::binary(std::vector<std::uint8_t>{}); },
        [](Json& v) { v[4][0] = Json::binary(std::vector<std::uint8_t>(MaximumOpenVpnLanProfileBytes + 1U, 'x')); },
        [](Json& v) { v[4][1] = std::string(MaximumOpenVpnLanRoutesTextBytes + 1U, 'x'); },
        [](Json& v) { v[4][1] = "10.0.0.0/8\x01"; }, [](Json& v) { v[4][2] = "name\nscript"; },
        [](Json& v) { v[4][2] = std::string(254U, 'a'); }, [](Json& v) { v[3][2] = ""; },
        [](Json& v) { v[3][2] = "openvpn-lan-disconnect:" + std::string(RequestId); },
        [](Json& v) { v[3][2] = "openvpn-lan-connect:11111111-1111-1111-8111-111111111111"; },
        [](Json& v) { v[2] = 13U; },
    };
    for (const auto& mutate : mutations) { auto invalid = value; mutate(invalid);
        expect(!decodeLocalAgentRequest(Json::to_cbor(invalid)).decoded(), "malformed LAN request accepted"); }
    for (const auto& request : {
        encodeDisconnectOpenVpnLanRequest(context("openvpn-lan-disconnect:" + std::string(RequestId))),
        encodeReleaseOpenVpnLanProtectionRequest(context("openvpn-lan-release-protection:" + std::string(RequestId))),
        encodeOpenVpnLanStatusRequest(context({}))}) {
        expect(decodeLocalAgentRequest(request).decoded(), "LAN null-payload operation rejected");
        auto invalid = Json::from_cbor(request); invalid[4] = Json::array();
        expect(!decodeLocalAgentRequest(Json::to_cbor(invalid)).decoded(), "LAN null-payload operation accepted data");
    }
    expect(!decodeLocalAgentRequest(encodeOpenVpnLanStatusRequest(context("nonempty"))).decoded(),
        "read-only LAN status accepted idempotency mutation context");
}

void openVpnLanStatusCannotCarrySecretTextOrAmbiguousState()
{
    using namespace devour::agent;
    const auto original = lanConnected();
    const auto frame = encodeLocalAgentResponse({.requestId = std::string(RequestId), .openVpnLanStatus = original});
    const auto decoded = decodeLocalAgentResponse(frame);
    expect(decoded.decoded() && decoded.value->openVpnLanStatus == original, "LAN status exact roundtrip failed");
    const auto value = Json::from_cbor(frame);
    expect(value[4].size() == 10U && value[4][0] == "openvpn_lan_status_v1", "LAN discriminant changed");
    const std::vector<std::function<void(Json&)>> mutations{
        [](Json& v) { v[4][0] = "other"; }, [](Json& v) { v[4].push_back(nullptr); },
        [](Json& v) { v[4][1] = 999U; }, [](Json& v) { v[4][1] = -1; },
        [](Json& v) { v[4][2] = "-----BEGIN PRIVATE KEY-----"; },
        [](Json& v) { v[4][2] = "lan_invalid_profile"; },
        [](Json& v) { v[4][3] = false; }, [](Json& v) { v[4][4] = 1U; },
        [](Json& v) { v[4][5] = true; }, [](Json& v) { v[4][6] = false; },
        [](Json& v) { v[4][7] = 0U; }, [](Json& v) { v[4][7] = -1; },
        [](Json& v) { v[4][8] = false; }, [](Json& v) { v[4][9] = Json::array(); },
        [](Json& v) { v[4][9] = Json::array({"10.20.0.0/16", "10.20.0.0/16"}); },
        [](Json& v) { v[4][9] = Json::array({"0.0.0.0/0"}); },
        [](Json& v) { v[4][9] = Json::array({"203.0.113.0/24"}); },
        [](Json& v) { v[4][9] = Json::array({"fd00::/64"}); },
        [](Json& v) { v[4][9] = Json::array({"10.20.1.1/16"}); },
        [](Json& v) { v[4][9] = Json::array({"010.20.0.0/16"}); },
        [](Json& v) { v[4][9] = Json::array({"10.20.0.0/016"}); },
        [](Json& v) { v[4][9] = Json::array({"credential-value"}); },
        [](Json& v) { v[3] = static_cast<unsigned>(LocalAgentError::Rejected); },
    };
    for (const auto& mutate : mutations) { auto invalid = value; mutate(invalid);
        expect(!decodeLocalAgentResponse(Json::to_cbor(invalid)).decoded(), "unsafe LAN status accepted"); }
    auto rejected = original;
    rejected.error = LocalAgentError::InvalidRequest;
    rejected.errorCode = "unsupported_directive";
    expect(isValidOpenVpnLanStatus(rejected), "bounded parser error lost while existing LAN stays connected");
    rejected.connected = false; rejected.nativeAuthenticated = false; rejected.cleanupRequired = true;
    rejected.protectionRetained = false;
    expect(isValidOpenVpnLanStatus(rejected), "guard failure cannot truthfully report cleanup required");
    rejected.routes.assign(MaximumOpenVpnLanRoutes + 1U, "10.0.0.0/8");
    expect(!isValidOpenVpnLanStatus(rejected), "route count bound absent");
}

void openVpnLanPkcs12ErrorCodesAreExactAndBounded()
{
    using namespace devour::agent;
    constexpr std::array Codes{"too_many_remotes", "invalid_pkcs12", "pkcs12_password_or_integrity",
        "pkcs12_unsupported_encryption", "pkcs12_limits_exceeded"};
    for (const std::string_view code : Codes) {
        const OpenVpnLanStatus status{.error = LocalAgentError::InvalidRequest,
            .errorCode = std::string(code), .available = true};
        expect(isSafeOpenVpnLanErrorCode(code) && isValidOpenVpnLanStatus(status),
            "fixed PKCS12 parser category was rejected");
        const auto frame = encodeLocalAgentResponse({.requestId = std::string(RequestId), .openVpnLanStatus = status});
        const auto decoded = decodeLocalAgentResponse(frame);
        expect(decoded.decoded() && decoded.value->openVpnLanStatus == status,
            "fixed PKCS12 parser category did not roundtrip exactly");
        const auto value = Json::from_cbor(frame);
        for (const auto& invalidCode : {std::string(code) + ": sensitive detail", " " + std::string(code),
                 std::string(code) + "\n", std::string(code) + std::string("\0detail", 7U)}) {
            expect(!isSafeOpenVpnLanErrorCode(invalidCode), "prefix-matched PKCS12 error text was accepted");
            auto invalid = value;
            invalid[4][2] = invalidCode;
            expect(!decodeLocalAgentResponse(Json::to_cbor(invalid)).decoded(),
                "arbitrary PKCS12 detail crossed LAN error decoder");
        }
    }
    expect(!isSafeOpenVpnLanErrorCode("pkcs12_unknown_error") &&
        !isSafeOpenVpnLanErrorCode("INVALID_PKCS12") &&
        !isSafeOpenVpnLanErrorCode(std::string(1024U, 'x')),
        "unknown or unbounded PKCS12 error text was accepted");
}

void openVpnLanDiagnosticIdsAreStableAndNeverHashInput()
{
    using namespace devour::agent;
    const std::pair<std::string_view, std::uint16_t> expected[]{
        {"", 0U}, {"lan_unavailable", 1U}, {"lan_invalid_request", 2U}, {"lan_invalid_profile", 3U},
        {"lan_idempotency_conflict", 4U}, {"lan_busy", 5U}, {"lan_cleanup_required", 6U},
        {"lan_recovery_failed", 7U}, {"lan_start_failed", 8U}, {"lan_endpoint_unavailable", 9U},
        {"lan_protection_failed", 10U}, {"lan_native_unhealthy", 11U}, {"lan_routes_unavailable", 12U},
        {"lan_ack_failed", 13U}, {"lan_release_failed", 14U}, {"lan_ipc_failure", 15U},
        {"empty_profile", 100U}, {"profile_too_large", 101U}, {"invalid_text", 102U},
        {"malformed_directive", 103U}, {"duplicate_directive", 104U}, {"unsupported_directive", 105U},
        {"external_reference", 106U}, {"unsupported_inline_block", 107U}, {"malformed_inline_block", 108U},
        {"missing_inline_credentials", 109U}, {"invalid_credential", 110U}, {"invalid_tls_identity", 111U},
        {"invalid_endpoint", 112U}, {"invalid_transport", 113U}, {"invalid_policy", 114U},
        {"invalid_tls_control_key", 115U}, {"unsupported_crypto", 116U}, {"routes_required", 117U},
        {"routes_too_large", 118U}, {"too_many_routes", 119U}, {"invalid_route", 120U},
        {"non_private_route", 121U}, {"overlapping_routes", 122U}, {"import_failed", 123U},
        {"too_many_remotes", 124U}, {"invalid_pkcs12", 125U}, {"pkcs12_password_or_integrity", 126U},
        {"pkcs12_unsupported_encryption", 127U}, {"pkcs12_limits_exceeded", 128U},
    };
    std::vector<std::uint16_t> seen;
    for (const auto& [code, number] : expected) {
        expect(openVpnLanDiagnosticErrorCode(code) == number && isSafeOpenVpnLanErrorCode(code),
            "stable LAN diagnostic identifier was reassigned or lost");
        expect(std::ranges::find(seen, number) == seen.end(), "two LAN error categories share a diagnostic ID");
        seen.push_back(number);
    }
    for (const auto& unknown : {std::string("arbitrary-password-value"), std::string("another-secret-value"),
             std::string("pkcs12_password_or_integrity: detail"), std::string("INVALID_PKCS12"),
             std::string("invalid_pkcs12\0detail", 21U), std::string(8192U, 'x')}) {
        expect(openVpnLanDiagnosticErrorCode(unknown) == 65535U && !isSafeOpenVpnLanErrorCode(unknown),
            "unknown LAN error exposed a text-derived diagnostic ID");
    }
}

} // namespace

int main()
{
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{
            {"explicit isolated local key source", localKeyStageIsExplicitAndIsolated},
            {"device routing rules round trip and refusals", deviceRoutingRulesRoundTripAndRefuseAmbiguity},
            {"routing rule count, wire and JSON boundaries", routingRulesAcceptExactCountLimitsAndRefuseOneMore},
            {"routing rules import/export and presets", routingRulesImportExportAndPresetsStayXrayCompatible},
            {"live routing rules negotiation", liveRoutingRulesNegotiationUsesAnOptionalCommand},
            {"live application policy negotiation", liveApplicationPolicyNegotiationKeepsLegacyCapabilitiesUnchanged},
            {"traffic journal parse, retention and wire", trafficJournalParsesXrayDispatcherLinesAndRoundTrips},
            {"traffic journal v2 fields and validation", trafficJournalV2CarriesObserverFieldsAndRejectsMalformedSnapshots},
            {"android engine journal CBOR", androidTrafficJournalCborMatchesEngineEncoder},
            {"LAN strict independent requests", openVpnLanCommandsHaveIsolatedStrictPayloads},
            {"LAN bounded secret-free status", openVpnLanStatusCannotCarrySecretTextOrAmbiguousState},
            {"LAN exact PKCS12 parser categories", openVpnLanPkcs12ErrorCodesAreExactAndBounded},
            {"LAN stable numeric diagnostic categories", openVpnLanDiagnosticIdsAreStableAndNeverHashInput},
            {"challenge round trip", challengeRoundTripIsExact},
            {
                "capabilities round trip",
                capabilitiesRoundTripIsStrict,
            },
            {"bounded optional engine reasons and legacy capability shape", unavailableProtocolReasonsAreBoundedAndBackwardCompatible},
            {"complete unavailable registry bound", unavailableProtocolLimitTracksTheExecutableRegistry},
            {
                "encryption identity round trip",
                encryptionIdentityRoundTripIsStrict,
            },
            {
                "stage profile round trip",
                stageProfileRoundTripPreservesCiphertext,
            },
            {
                "probe policy known set",
                probePolicyAcceptsExactlyTheKnownSet,
            },
            {"multi-protocol stage capacity", stageProfileAcceptsFortyCandidatesAndRejectsFortyOne},
            {
                "strict signed validity",
                signedValidityRoundTripIsStrict,
            },
            {
                "profile validity error codes",
                profileValidityErrorsRoundTrip,
            },
            {
                "session commands round trip",
                sessionCommandsRoundTripStrictly,
            },
            {"atomic connection split policy and legacy Off", connectionSplitPolicyIsAtomicStrictAndLegacyOff},
            {"automatic Connect exact Start authority and legacy compatibility", automaticConnectAuthorityIsStrictAndLegacyCompatible},
            {"owner Stop status marker strict optional extension", ownerStopMarkerHasStrictOptionalStatusExtension},
            {"owner Stop cleanup outcome is scoped to the current Stop", ownerStopCleanupOutcomeBelongsToTheCurrentOwnerStop},
            {"private explicit Start handoff grant strict separate negotiation", explicitStartGrantIsPrivateStrictAndSeparatelyNegotiated},
            {"owner Stop status request explicitly negotiates extension", ownerStopStatusExtensionRequiresExplicitRequestNegotiation},
            {"private owner Stop proof minimal unavailable marker", ownerStopRevocationProofIsMinimalAcrossPrivateOwnerBoundary},
            {"inverse selectors strict wire", inverseSplitPolicyPreservesSelectorsAndRejectsAmbiguity},
            {"inverse optional capability negotiation", inverseSplitCapabilityIsOptionalStrictAndLegacyFalse},
            {"application selectors strict bounded wire", applicationPolicyWireIsBoundedCanonicalAndFailsClosed},
            {"application separate optional capability", applicationCapabilityIsSeparateOptionalAndStrict},
            {
                "health command round trip",
                healthCommandRoundTripIsStrict,
            },
            {
                "counter health command round trip",
                counterHealthCommandCarriesAuthenticatedCounterIdentity,
            },
            {"counter health liveness metadata", counterHealthLivenessMetadataIsAuthenticatedAndStrict},
            {"diagnostic failure preserves native health and legacy shape", diagnosticFailureKeepsNativeSnapshotWithoutChangingWireShape},
            {"negotiated active and standby egress proof", negotiatedEgressProofPreservesFreshStandbyAndCountry},
            {"opt-in standby proof age and identity-bound refresh", standbyProofAgeExtensionIsOptInAndBoundToReserve},
            {"opt-in active name-rules DNS state", nameRulesDnsStateExtendsActiveHealthOnlyWhenRequested},
            {"optional authorized operator probe origin", operatorProbeOriginIsOptionalStrictAndDigestBound},
            {"explicit protection release", explicitProtectionReleaseRequiresMutationContext},
            {"cancel exact connect operation", cancelConnectTargetsExactlyOneCanonicalConnectOperation},
            {"typed stage validity errors", stageValidityErrorsRemainDistinctFromCryptographicRejection},
            {"typed bounded retained split recovery", splitPolicyRecoveryIsTypedAndBounded},
            {"read-only tunnel route request", tunnelRouteReadOnlyRequestRoundTrips},
            {"exact tunnel route response", tunnelRouteResponsePreservesExactBinding},
            {"strict route addresses", tunnelRouteRejectsUnsafeAndAmbiguousAddressEvidence},
            {"strict route response shape", tunnelRouteRejectsContradictoryOrMalformedResponses},
            {"standby requests round trip", standbyRequestsRoundTripStrictly},
            {"standby responses round trip", standbyResponsesRoundTripStrictly},
            {"standby v2 protocol pairs", standbyProtocolPairsRoundTripAndRefuseAmbiguity},
            {"standby complete registry pair bound", standbyProtocolPairLimitTracksTheExecutableRegistry},
            {"standby defaults refuse extension", standbyDefaultsRefuseUnsupportedExtension},
            {"legacy v6 payload shapes", legacyProtocolSixPayloadShapesRemainDecodable},
            {
                "version and shape fail closed",
                wrongVersionAndExtraFieldsFailClosed,
            },
            {"version mismatch exposes only validated public header", versionMismatchRetainsOnlyValidatedPublicRequestHeader},
            {"frame depth bound and 5 MiB container regressions", frameDepthIsBoundedBeforePayloadDecoding},
            {"frame item bound and largest journal response", frameItemCountCoversFullJournalAndRejectsExcess},
            {
                "context and profile fail closed",
                malformedContextAndProfileFailClosed,
            },
            {
                "diagnostics switch carries one explicit choice",
                diagnosticsSwitchCarriesOneExplicitChoice,
            },
            {
                "typed error response",
                responseRequestIdAndErrorAreTyped,
            },
            {
                "logical payload digest",
                logicalPayloadDigestIsStable,
            },
            {
                "canonical request IDs",
                requestIdsRequireCanonicalUuidV4,
            },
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
    std::cout << passed << '/' << tests.size()
              << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
