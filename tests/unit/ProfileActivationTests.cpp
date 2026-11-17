#include "agent/LocalAgentContract.h"
#include "client/ProfileActivation.h"
#include "profile/ProfileManifest.h"
#include "profile/SecretBytes.h"

#include <chrono>
#include <cstdint>
#include <functional>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <type_traits>
#include <utility>
#include <vector>

namespace {

using devour::agent::AgentHealthProbePolicy;
using devour::agent::ILocalAgentClient;
using devour::agent::LocalAgentCapabilities;
using devour::agent::LocalAgentError;
using devour::agent::LocalAgentProtocolVersion;
using devour::agent::LocalAgentResult;
using devour::agent::MaximumAgentRequestBytes;
using devour::agent::StageProfileRequest;
using devour::client::ProfileActivationBridge;
using devour::client::ProfileActivationError;
using devour::profile::CandidateProbePolicy;
using devour::profile::CandidateTransport;
using devour::profile::ProfileCandidate;
using devour::profile::ProfileManifest;
using devour::profile::SecretBytes;

const std::string CurrentBootId(64U, 'a');

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] SecretBytes secret(
    std::initializer_list<std::uint8_t> bytes)
{
    return SecretBytes(std::vector<std::uint8_t>(bytes));
}

[[nodiscard]] ProfileCandidate candidate(
    std::string id,
    std::string entryCode,
    std::string faultDomain,
    std::string protocol,
    const std::uint32_t priority,
    const std::uint8_t marker,
    const CandidateProbePolicy probePolicy =
        CandidateProbePolicy::TunnelNativeHttps204)
{
    return {
        .id = std::move(id),
        .entryCode = std::move(entryCode),
        .faultDomain = std::move(faultDomain),
        .protocol = std::move(protocol),
        .priority = priority,
        .transport = CandidateTransport::Udp,
        .probePolicy = probePolicy,
        .configEnvelope =
            {
                .version = 1U,
                .recipientKeyId = "device-key-1",
                .ciphertext =
                    secret({marker, 0x02U, 0x03U, 0x04U}),
            },
    };
}

[[nodiscard]] ProfileManifest validManifest()
{
    using namespace std::chrono_literals;

    ProfileManifest manifest{
        .schema = 1U,
        .profileId =
            "11111111-1111-4111-8111-111111111111",
        .deviceId =
            "22222222-2222-4222-8222-222222222222",
        .version = 42U,
        .issuedAt =
            std::chrono::system_clock::time_point(1000s),
        .expiresAt =
            std::chrono::system_clock::time_point(2000s),
        .exitPolicy =
            {
                .region = "de",
                .serverManagedFailover = true,
            },
    };
    manifest.candidates.push_back(candidate(
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        "enx_01",
        "enx/rack-a",
        "wg_adaptive",
        100U,
        0x01U));
    manifest.candidates.push_back(candidate(
        "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        "enx_02",
        "enx/rack-b",
        "wg_adaptive",
        90U,
        0x11U,
        CandidateProbePolicy::
            TunnelNativeHttps204ConnectivityOnly));
    return manifest;
}

[[nodiscard]] ProfileManifest validSchema2Manifest()
{
    using namespace std::chrono_literals;
    auto manifest = validManifest();
    manifest.schema = 2U;
    manifest.expiresAt = {};
    manifest.validityV2 = devour::profile::ManifestValidityV2{
        .refreshAfter =
            std::chrono::system_clock::time_point(1200s),
        .notBefore =
            std::chrono::system_clock::time_point(1100s),
        .notAfter =
            std::chrono::system_clock::time_point(4000s),
        .offlineUsableUntil =
            std::chrono::system_clock::time_point(3000s),
        .continueExistingUntil =
            std::chrono::system_clock::time_point(3500s),
        .epoch = 7U,
        .bootSessionId = CurrentBootId,
        .bootElapsedMilliseconds = 5000U,
    };
    return manifest;
}

class RecordingAgent final : public ILocalAgentClient {
public:
    [[nodiscard]] LocalAgentCapabilities capabilities() override
    {
        ++capabilityCalls;
        if (throwOnCapabilities) {
            throw std::runtime_error("private agent detail");
        }
        return advertised;
    }

    [[nodiscard]] LocalAgentResult stageProfile(
        StageProfileRequest request) override
    {
        ++stageCalls;
        if (throwOnStage) {
            throw std::runtime_error("private agent detail");
        }
        const bool refuseExtension = rejectOperatorProbe && request.operatorEgressProbe.has_value();
        received.emplace(std::move(request));
        return {.error = refuseExtension ? LocalAgentError::InvalidRequest : stageError};
    }

    LocalAgentCapabilities advertised{
        .available = true,
        .protocolVersion = LocalAgentProtocolVersion,
        .maximumRequestBytes = MaximumAgentRequestBytes,
        .supportedProtocols = {"wg_adaptive"},
        .profileBootId = CurrentBootId,
        .profileBootElapsedMilliseconds = 6000U,
    };
    LocalAgentError stageError{LocalAgentError::None};
    bool throwOnCapabilities{false};
    bool throwOnStage{false};
    bool rejectOperatorProbe{false};
    std::size_t stageCalls{0};
    std::size_t capabilityCalls{0};
    std::optional<StageProfileRequest> received;
};

void operatorProbeMetadataIsNegotiatedAndLegacyUpgradeRemainsUsable()
{
    RecordingAgent agent;
    ProfileActivationBridge bridge(agent);
    const devour::agent::OperatorEgressProbe endpoint{
        .origin = "https://api.operator.example:8443", .leafSha256 = std::string(64U, 'a')};
    bridge.setOperatorEgressProbe(endpoint);
    expect(bridge.stage(validManifest()).activated() && !agent.received->operatorEgressProbe,
        "old service received unsupported metadata extension");
    agent.advertised.egressProofAvailable = true;
    expect(bridge.stage(validManifest()).activated() && agent.received->operatorEgressProbe == endpoint,
        "negotiated authorized origin/pin was not staged");
    const auto originalCalls = agent.stageCalls;
    agent.rejectOperatorProbe = true;
    expect(bridge.stage(validManifest()).activated() && agent.stageCalls == originalCalls + 2U &&
        !agent.received->operatorEgressProbe && agent.received->manifestVersion == 42U &&
        agent.received->candidates.size() == 2U && agent.received->candidates.front().encryptedConfiguration.bytes()[0] == 1U,
        "existing same-version legacy journal could no longer activate after upgrade");
    agent.stageError = LocalAgentError::Rejected;
    expect(!bridge.stage(validManifest()).activated(), "fallback bypassed original profile rejection");
    agent.stageError = LocalAgentError::None; agent.rejectOperatorProbe = false;
    bridge.setOperatorEgressProbe(devour::agent::OperatorEgressProbe{.origin = "http://invalid.example"});
    expect(bridge.stage(validManifest()).activated() && !agent.received->operatorEgressProbe,
        "invalid operator endpoint was retained");
}

void freshCapabilitySampleAvoidsAnotherAgentRequest()
{
    RecordingAgent agent;
    ProfileActivationBridge bridge(agent);
    const auto result = bridge.stage(validManifest(), agent.advertised, std::chrono::steady_clock::now());
    expect(result.activated() && agent.stageCalls == 1U && agent.capabilityCalls == 0U,
        "fresh composition capabilities caused redundant IPC");
}

void staleOrInapplicableCapabilitySamplesAreRefreshed()
{
    for (unsigned scenario = 0U; scenario < 3U; ++scenario) {
        RecordingAgent agent;
        ProfileActivationBridge bridge(agent);
        auto sample = agent.advertised;
        auto capturedAt = std::chrono::steady_clock::now();
        auto manifest = validManifest();
        if (scenario == 0U) capturedAt -= std::chrono::seconds(6);
        if (scenario == 1U) capturedAt += std::chrono::seconds(1);
        if (scenario == 2U) {
            manifest = validSchema2Manifest();
            sample.profileBootElapsedMilliseconds = 4000U;
        }
        const auto result = bridge.stage(std::move(manifest), sample, capturedAt);
        expect(result.activated() && agent.capabilityCalls == (scenario == 2U ? 0U : 1U) && agent.stageCalls == 1U,
            "stale capability was reused or accepted-cache elapsed was rejected locally");
    }
}

void reusedCapabilitySamplesPreserveAdmissionDenials()
{
    for (unsigned scenario = 0U; scenario < 4U; ++scenario) {
        RecordingAgent agent;
        ProfileActivationBridge bridge(agent);
        auto sample = agent.advertised;
        if (scenario == 0U) sample.available = false;
        if (scenario == 1U) sample.protocolVersion = 0U;
        if (scenario == 2U) sample.maximumRequestBytes = 0U;
        if (scenario == 3U) sample.supportedProtocols.clear();
        const auto result = bridge.stage(validManifest(), sample, std::chrono::steady_clock::now());
        expect(!result.activated() && agent.stageCalls == 0U && agent.capabilityCalls == 0U,
            "capability reuse bypassed an existing refusal");
    }
}

void acceptedManifestMovesOnlyEncryptedEnvelope()
{
    static_assert(!std::is_copy_constructible_v<SecretBytes>);
    static_assert(
        !std::is_copy_constructible_v<
            devour::agent::AgentProfileCandidate>);

    RecordingAgent agent;
    ProfileActivationBridge bridge(agent);
    const auto result = bridge.stage(validManifest());

    expect(result.activated(), "valid profile was not staged");
    expect(agent.stageCalls == 1U, "agent was not called once");
    expect(agent.received.has_value(), "agent request was lost");
    expect(
        agent.received->protocolVersion ==
            LocalAgentProtocolVersion,
        "protocol version was not fixed");
    expect(
        agent.received->profileId ==
            "11111111-1111-4111-8111-111111111111",
        "profile ID changed");
    expect(
        agent.received->deviceId ==
            "22222222-2222-4222-8222-222222222222",
        "device ID changed");
    expect(
        agent.received->manifestVersion == 42U,
        "manifest version changed");
    expect(!agent.received->validity.has_value(),
        "schema 1 gained synthesized signed deadlines");
    expect(
        agent.received->expectedExitRegion == "de",
        "expected exit region changed");
    expect(
        agent.received->connectGraceSeconds == 30U,
        "signed connect grace changed");
    expect(
        agent.received->candidates.size() == 2U,
        "candidate count changed");
    expect(
        agent.received->candidates.front().probePolicy ==
            AgentHealthProbePolicy::TunnelNativeHttps204,
        "health probe policy changed");
    expect(
        agent.received->candidates.back().probePolicy ==
            AgentHealthProbePolicy::
                TunnelNativeHttps204ConnectivityOnly,
        "connectivity-only probe policy was not mapped");
    expect(
        agent.received->candidates.front()
                .encryptedConfiguration.size() == 4U,
        "encrypted envelope was not moved");
    const auto ciphertext = agent.received->candidates.front()
                                .encryptedConfiguration.bytes();
    expect(
        ciphertext.front() == 0x01U &&
            ciphertext.back() == 0x04U,
        "encrypted envelope bytes changed");
}

void schema2ManifestPreservesSignedValidity()
{
    RecordingAgent agent;
    ProfileActivationBridge bridge(agent);
    const auto result = bridge.stage(validSchema2Manifest());

    expect(
        result.activated() && agent.stageCalls == 1U &&
            agent.received.has_value() && agent.received->validity.has_value(),
        "schema 2 was not staged through the deadline-aware agent contract");
    expect(*agent.received->validity == devour::agent::AgentProfileValidity{
        .issuedAtUnixSeconds = 1000U,
        .refreshAfterUnixSeconds = 1200U,
        .notBeforeUnixSeconds = 1100U,
        .offlineUsableUntilUnixSeconds = 3000U,
        .continueExistingUntilUnixSeconds = 3500U,
        .notAfterUnixSeconds = 4000U,
        .epoch = 7U,
        .bootSessionId = CurrentBootId,
        .bootElapsedMilliseconds = 5000U,
    }, "signed schema-2 validity changed at activation");
}

void xrayEntryProtocolsPreserveSharedExitAndEncryptedEnvelopes()
{
    for (const bool schema2 : {false, true}) {
        RecordingAgent agent;
        agent.advertised.supportedProtocols = {"vmess", "trojan"};
        ProfileActivationBridge bridge(agent);
        auto manifest = schema2 ? validSchema2Manifest() : validManifest();
        manifest.candidates[0].protocol = "vmess";
        manifest.candidates[0].transport = CandidateTransport::Tcp;
        manifest.candidates[1].protocol = "trojan";
        manifest.candidates[1].transport = CandidateTransport::TcpTls;

        const auto result = bridge.stage(std::move(manifest));
        expect(result.activated() && agent.stageCalls == 1U &&
                   agent.received.has_value(),
               "VMess/Trojan profile was not staged through the existing agent contract");
        const auto& request = *agent.received;
        expect(request.expectedExitRegion == "de" &&
                   request.candidates.size() == 2U &&
                   request.validity.has_value() == schema2,
               "entry protocols changed the shared exit, candidates or signed validity");
        expect(request.candidates[0].protocol == "vmess" &&
                   request.candidates[0].transport == CandidateTransport::Tcp &&
                   request.candidates[1].protocol == "trojan" &&
                   request.candidates[1].transport == CandidateTransport::TcpTls,
               "entry protocol or transport changed at activation");
        expect(request.candidates[0].encryptedConfiguration.size() == 4U &&
                   request.candidates[1].encryptedConfiguration.size() == 4U &&
                   request.candidates[0].encryptedConfiguration.bytes().front() == 0x01U &&
                   request.candidates[1].encryptedConfiguration.bytes().front() == 0x11U,
               "Xray entry activation replaced the opaque credential envelopes");
    }
}

void xrayEntryCapabilitiesAreRequiredIndividually()
{
    for (const auto& supported : std::vector<std::vector<std::string>>{
             {"xray_client"}, {"xray_client", "vmess"}, {"xray_client", "trojan"}}) {
        RecordingAgent agent;
        agent.advertised.supportedProtocols = supported;
        ProfileActivationBridge bridge(agent);
        auto manifest = validManifest();
        manifest.candidates[0].protocol = "vmess";
        manifest.candidates[0].transport = CandidateTransport::TcpTls;
        manifest.candidates[1].protocol = "trojan";
        manifest.candidates[1].transport = CandidateTransport::TcpTls;
        const auto result = bridge.stage(std::move(manifest));
        expect(result.error == ProfileActivationError::UnsupportedProtocol &&
                   result.agentError == LocalAgentError::CapabilityUnavailable &&
                   agent.stageCalls == 0U && !agent.received.has_value(),
               "a shared Xray engine capability authorized an unadvertised entry protocol");
    }

    RecordingAgent legacyAgent;
    legacyAgent.advertised.supportedProtocols = {"xray_client"};
    ProfileActivationBridge legacyBridge(legacyAgent);
    auto legacy = validManifest();
    for (auto& entry : legacy.candidates) {
        entry.protocol = "xray_client";
        entry.transport = CandidateTransport::TcpTls;
    }
    expect(legacyBridge.stage(std::move(legacy)).activated() &&
               legacyAgent.stageCalls == 1U &&
               legacyAgent.received->expectedExitRegion == "de",
           "legacy VLESS activation unexpectedly requires new protocol capabilities");
}

void malformedSchema2ValidityFailsBeforeHandoff()
{
    using namespace std::chrono_literals;
    const std::vector<std::function<void(ProfileManifest&)>> mutations{
        [](auto& manifest) { manifest.validityV2.reset(); },
        [](auto& manifest) { manifest.validityV2->epoch = 0U; },
        [](auto& manifest) { manifest.validityV2->bootSessionId.clear(); },
        [](auto& manifest) { manifest.validityV2->bootSessionId[0] = 'A'; },
        [](auto& manifest) { manifest.validityV2->offlineUsableUntil =
            manifest.validityV2->refreshAfter; },
        [](auto& manifest) { manifest.validityV2->continueExistingUntil =
            manifest.validityV2->notAfter + 1s; },
        [](auto& manifest) { manifest.validityV2->notBefore =
            manifest.issuedAt - 1s; },
        [](auto& manifest) { manifest.issuedAt =
            std::chrono::system_clock::time_point(-1s); },
        [](auto& manifest) { manifest.validityV2->refreshAfter += 1ms; },
        [](auto& manifest) { manifest.expiresAt =
            std::chrono::system_clock::time_point(4000s); },
    };
    for (const auto& mutate : mutations) {
        RecordingAgent agent;
        auto manifest = validSchema2Manifest();
        mutate(manifest);
        ProfileActivationBridge bridge(agent);
        const auto result = bridge.stage(std::move(manifest));
        expect(result.error == ProfileActivationError::InvalidManifest &&
            agent.stageCalls == 0U,
            "malformed schema-2 validity reached the agent");
    }
}

void signedBootProofAndAcceptedElapsedAreVerifiedByAgent()
{
    RecordingAgent agent;
    ProfileActivationBridge bridge(agent);
    agent.advertised.profileBootId = std::string(64U, 'b');
    expect(bridge.stage(validSchema2Manifest()).activated() && agent.stageCalls == 1U,
           "a newer capability proof rejected a valid earlier signed sample");
    auto stale = validSchema2Manifest();
    stale.validityV2->bootSessionId = std::string(64U, 'c');
    agent.stageError = LocalAgentError::ClockUntrusted;
    const auto rejected = bridge.stage(std::move(stale));
    expect(rejected.error == ProfileActivationError::AgentRejected &&
               rejected.agentError == LocalAgentError::ClockUntrusted &&
               agent.stageCalls == 2U,
           "privileged proof rejection lost the typed renewal error");
    agent.stageError = LocalAgentError::None;
    agent.advertised.profileBootId.reset();
    const auto incapable = bridge.stage(validSchema2Manifest());
    expect(incapable.error == ProfileActivationError::AgentProtocolMismatch &&
               agent.stageCalls == 2U,
           "schema 2 reached an agent without boot-binding capability");
    agent.advertised.profileBootId = CurrentBootId;
    agent.advertised.profileBootElapsedMilliseconds.reset();
    const auto incomplete = bridge.stage(validSchema2Manifest());
    expect(incomplete.error == ProfileActivationError::AgentProtocolMismatch &&
               agent.stageCalls == 2U,
           "schema 2 accepted an unpaired boot identity/time capability");
    agent.advertised.profileBootElapsedMilliseconds = 4999U;
    const auto acceptedCache = bridge.stage(validSchema2Manifest());
    expect(acceptedCache.activated() && agent.stageCalls == 3U &&
               agent.received->validity->bootElapsedMilliseconds == 5000U,
           "accepted previous-boot cache was rejected before privileged journal verification");
    agent.stageError = LocalAgentError::ClockUntrusted;
    const auto unseenFuture = bridge.stage(validSchema2Manifest());
    expect(unseenFuture.agentError == LocalAgentError::ClockUntrusted && agent.stageCalls == 4U,
           "privileged future-challenge rejection was weakened or hidden");
    agent.stageError = LocalAgentError::None;
    agent.advertised.profileBootElapsedMilliseconds = 5000U;
    expect(bridge.stage(validSchema2Manifest()).activated() && agent.stageCalls == 5U,
           "equal signed/current boot elapsed boundary did not stage");
}

void unavailableAgentFailsBeforeHandoff()
{
    RecordingAgent agent;
    agent.advertised.available = false;
    ProfileActivationBridge bridge(agent);
    const auto result = bridge.stage(validManifest());

    expect(
        result.error ==
            ProfileActivationError::AgentUnavailable,
        "unavailable agent was not reported");
    expect(agent.stageCalls == 0U, "unavailable agent received data");
}

void protocolVersionMismatchFailsBeforeHandoff()
{
    RecordingAgent agent;
    agent.advertised.protocolVersion =
        LocalAgentProtocolVersion + 1U;
    ProfileActivationBridge bridge(agent);
    const auto result = bridge.stage(validManifest());

    expect(
        result.error ==
            ProfileActivationError::AgentProtocolMismatch,
        "protocol mismatch was not reported");
    expect(agent.stageCalls == 0U, "mismatched agent received data");
}

void unsupportedProtocolFailsBeforeHandoff()
{
    RecordingAgent agent;
    agent.advertised.supportedProtocols = {"hysteria2"};
    ProfileActivationBridge bridge(agent);
    const auto result = bridge.stage(validManifest());

    expect(
        result.error ==
            ProfileActivationError::UnsupportedProtocol,
        "unsupported protocol was not rejected");
    expect(
        agent.stageCalls == 0U,
        "unsupported profile reached the agent");
}

void unmappedProbePolicyFailsBeforeHandoff()
{
    for (const std::uint8_t unassigned :
         {std::uint8_t{2U}, std::uint8_t{0xffU}}) {
        RecordingAgent agent;
        auto manifest = validManifest();
        manifest.candidates.front().probePolicy =
            static_cast<CandidateProbePolicy>(unassigned);
        ProfileActivationBridge bridge(agent);
        const auto result = bridge.stage(std::move(manifest));

        expect(
            result.error ==
                ProfileActivationError::InvalidManifest,
            "unmapped probe policy was not rejected");
        expect(
            result.agentError ==
                LocalAgentError::InvalidRequest,
            "unmapped probe policy lost its typed agent error");
        expect(
            agent.stageCalls == 0U,
            "unmapped probe policy reached the agent");
    }
}

void inconsistentRecipientFailsBeforeHandoff()
{
    RecordingAgent agent;
    auto manifest = validManifest();
    manifest.candidates.back().configEnvelope.recipientKeyId =
        "device-key-2";
    ProfileActivationBridge bridge(agent);
    const auto result = bridge.stage(std::move(manifest));

    expect(
        result.error ==
            ProfileActivationError::InvalidManifest,
        "recipient mismatch was not rejected");
    expect(
        agent.stageCalls == 0U,
        "invalid recipient profile reached the agent");
}

void invalidSignedGraceFailsBeforeHandoff()
{
    using namespace std::chrono_literals;
    for (const auto grace : {4s, 121s}) {
        RecordingAgent agent;
        auto manifest = validManifest();
        manifest.failover.connectGrace = grace;
        ProfileActivationBridge bridge(agent);
        const auto result = bridge.stage(std::move(manifest));
        expect(
            result.error ==
                    ProfileActivationError::InvalidManifest &&
                agent.stageCalls == 0U,
            "out-of-range signed connect grace reached the agent");
    }
}

void boundedRequestFailsBeforeHandoff()
{
    RecordingAgent agent;
    agent.advertised.maximumRequestBytes = 32U;
    ProfileActivationBridge bridge(agent);
    const auto result = bridge.stage(validManifest());

    expect(
        result.error ==
            ProfileActivationError::InvalidManifest,
        "oversized request was not rejected");
    expect(
        agent.stageCalls == 0U,
        "oversized request reached the agent");
}

void typedAgentFailureIsPreserved()
{
    RecordingAgent agent;
    agent.stageError = LocalAgentError::AuthenticationRequired;
    ProfileActivationBridge bridge(agent);
    const auto result = bridge.stage(validManifest());

    expect(
        result.error == ProfileActivationError::AgentRejected,
        "agent rejection was not mapped");
    expect(
        result.agentError ==
            LocalAgentError::AuthenticationRequired,
        "typed agent error was lost");
}

void agentExceptionsAreContained()
{
    RecordingAgent agent;
    agent.throwOnStage = true;
    ProfileActivationBridge bridge(agent);
    const auto result = bridge.stage(validManifest());

    expect(
        result.error ==
            ProfileActivationError::AgentUnavailable,
        "agent exception was not contained");
    expect(
        result.agentError == LocalAgentError::Unavailable,
        "agent exception leaked through typed boundary");
}

void validityRejectionRequiresSuccessfullyStagedNewVersion()
{
    devour::client::ProfileActivationRenewalState renewal;
    RecordingAgent agent;
    ProfileActivationBridge bridge(agent);
    auto manifest = validManifest();
    manifest.version = 42U;
    agent.stageError = LocalAgentError::ClockUntrusted;
    const auto rejected = bridge.stage(std::move(manifest));
    expect(rejected.agentError == LocalAgentError::ClockUntrusted,
           "clock continuity rejection lost its typed error");
    renewal.observe(42U, rejected);
    expect(renewal.requiredVersion() == 42U,
           "clock rejection did not require a fresh signed version");
    renewal.observe(41U, rejected);
    renewal.observe(43U, {.error = ProfileActivationError::AgentUnavailable,
                          .agentError = LocalAgentError::Unavailable});
    expect(renewal.requiredVersion() == 42U,
           "older rejection or transport failure erased renewal fence");
    renewal.observe(42U, {});
    expect(renewal.requiredVersion() == 42U,
           "same-version stage cleared the signed renewal fence");
    renewal.observe(43U, {.error = ProfileActivationError::AgentRejected,
                          .agentError = LocalAgentError::ProfileExpired});
    expect(renewal.requiredVersion() == 43U,
           "expired newly issued version did not advance renewal fence");
    renewal.observe(44U, {});
    expect(!renewal.requiredVersion().has_value(),
           "successful newer stage did not complete renewal recovery");
    renewal.observe(45U, {.error = ProfileActivationError::AgentRejected,
                          .agentError = LocalAgentError::Rejected});
    renewal.observe(45U, {.error = ProfileActivationError::AgentRejected,
                          .agentError = LocalAgentError::ProfileNotYetValid});
    expect(!renewal.requiredVersion().has_value(),
           "non-renewable rejection requested unnecessary key issuance");
}

} // namespace

int main()
{
    const std::vector<
        std::pair<std::string, std::function<void()>>>
        tests{
            {"operator country endpoint negotiation and legacy upgrade", operatorProbeMetadataIsNegotiatedAndLegacyUpgradeRemainsUsable},
            {"fresh capabilities avoid duplicate IPC", freshCapabilitySampleAvoidsAnotherAgentRequest},
            {"stale capability snapshots refresh", staleOrInapplicableCapabilitySamplesAreRefreshed},
            {"capability reuse preserves refusals", reusedCapabilitySamplesPreserveAdmissionDenials},
            {
                "accepted manifest moves encrypted envelope",
                acceptedManifestMovesOnlyEncryptedEnvelope,
            },
            {
                "schema-2 manifest preserves signed validity",
                schema2ManifestPreservesSignedValidity,
            },
            {
                "Xray entry protocols preserve exit and encrypted envelopes",
                xrayEntryProtocolsPreserveSharedExitAndEncryptedEnvelopes,
            },
            {
                "Xray entry capabilities are required individually",
                xrayEntryCapabilitiesAreRequiredIndividually,
            },
            {
                "malformed schema-2 validity fails before handoff",
                malformedSchema2ValidityFailsBeforeHandoff,
            },
            {
                "signed boot proof and accepted elapsed are agent-verified",
                signedBootProofAndAcceptedElapsedAreVerifiedByAgent,
            },
            {
                "unavailable agent fails before handoff",
                unavailableAgentFailsBeforeHandoff,
            },
            {
                "protocol mismatch fails before handoff",
                protocolVersionMismatchFailsBeforeHandoff,
            },
            {
                "unsupported protocol fails before handoff",
                unsupportedProtocolFailsBeforeHandoff,
            },
            {
                "unmapped probe policy fails before handoff",
                unmappedProbePolicyFailsBeforeHandoff,
            },
            {
                "recipient mismatch fails before handoff",
                inconsistentRecipientFailsBeforeHandoff,
            },
            {
                "connect grace bounds fail before handoff",
                invalidSignedGraceFailsBeforeHandoff,
            },
            {
                "request size is bounded",
                boundedRequestFailsBeforeHandoff,
            },
            {
                "typed agent failure is preserved",
                typedAgentFailureIsPreserved,
            },
            {
                "agent exceptions are contained",
                agentExceptionsAreContained,
            },
            {
                "validity rejection requires a newer staged profile",
                validityRejectionRequiresSuccessfullyStagedNewVersion,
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
