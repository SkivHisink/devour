#include "agent/XrayRealityAdapter.h"
#include "agent/XrayRealityClientConfig.h"
#include "agent/CredentialEnvelope.h"
#include "agent/LocalAgentWire.h"
#include "agent/ProtocolConfiguration.h"
#include "client/ProfileActivation.h"
#include "profile/ManifestTrust.h"
#include "XrayServerProfileFixture.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <iostream>
#include <memory>
#include <span>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using devour::agent::AgentProfileCandidate;
using devour::agent::InvalidVpnInstanceHandle;
using devour::agent::IXrayRealityRuntime;
using devour::agent::VpnAdapterError;
using devour::agent::VpnAdapterHealth;
using devour::agent::VpnAdapterResult;
using devour::agent::VpnInstanceDescriptor;
using devour::agent::VpnInstanceHandle;
using devour::agent::VpnInstanceResult;
using devour::agent::XrayRealityAdapter;
using devour::agent::XrayRealityConfiguration;
using devour::profile::CandidateTransport;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string_view message)
{
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

void appendHead(std::vector<std::uint8_t>& output,
                const std::uint8_t major,
                const std::uint64_t value)
{
    if (value < 24U) {
        output.push_back(static_cast<std::uint8_t>((major << 5U) | value));
    } else if (value <= 0xffU) {
        output.push_back(static_cast<std::uint8_t>((major << 5U) | 24U));
        output.push_back(static_cast<std::uint8_t>(value));
    } else {
        output.push_back(static_cast<std::uint8_t>((major << 5U) | 25U));
        output.push_back(static_cast<std::uint8_t>(value >> 8U));
        output.push_back(static_cast<std::uint8_t>(value));
    }
}

void appendUnsigned(std::vector<std::uint8_t>& output,
                    const std::uint64_t value)
{
    appendHead(output, 0U, value);
}

void appendText(std::vector<std::uint8_t>& output,
                const std::string_view value)
{
    appendHead(output, 3U, value.size());
    output.insert(output.end(), value.begin(), value.end());
}

void appendBytes(std::vector<std::uint8_t>& output,
                 const std::span<const std::uint8_t> value)
{
    appendHead(output, 2U, value.size());
    output.insert(output.end(), value.begin(), value.end());
}

SecretBytes configuration()
{
    std::vector<std::uint8_t> output;
    appendHead(output, 4U, 9U);
    appendUnsigned(output, 1U);
    appendHead(output, 4U, 3U);
    appendUnsigned(output, 4U);
    const std::array<std::uint8_t, 4U> endpoint{203U, 0U, 113U, 9U};
    appendBytes(output, endpoint);
    appendUnsigned(output, 443U);
    std::array<std::uint8_t, 16U> uuid{};
    uuid.fill(0x11U);
    uuid[6] = 0x41U;
    uuid[8] = 0x81U;
    appendBytes(output, uuid);
    std::array<std::uint8_t, 32U> publicKey{};
    publicKey.fill(0x22U);
    appendBytes(output, publicKey);
    appendText(output, "www.microsoft.com");
    const std::array<std::uint8_t, 4U> shortId{
        0x33U, 0x44U, 0x55U, 0x66U};
    appendBytes(output, shortId);
    appendUnsigned(output, 1U);
    appendUnsigned(output, 1U);
    appendUnsigned(output, 1500U);
    return SecretBytes(std::move(output));
}

AgentProfileCandidate candidate(std::string protocol = "xray_client")
{
    return {
        .id = "candidate-xray",
        .entryCode = "enx",
        .faultDomain = "enx-1",
        .protocol = std::move(protocol),
        .transport = CandidateTransport::TcpTls,
        .recipientKeyId = "recipient",
    };
}

SecretBytes entryConfiguration(const devour::agent::XrayEntryProtocol protocol,
                              const bool tls = true,
                              const bool websocket = false)
{
    auto parsed = devour::agent::parseXrayRealityConfiguration(configuration());
    expect(parsed.parsed(), "legacy endpoint fixture failed to parse");
    auto value = std::move(*parsed.configuration);
    value.entryProtocol = protocol;
    value.realityPublicKey.fill(0U);
    value.shortId.fill(0U);
    value.shortIdBytes = 0U;
    value.tls = tls;
    if (!tls) {
        value.serverName.clear();
    }
    if (websocket) {
        value.network = devour::agent::XrayStreamNetwork::WebSocket;
        value.websocketHost = "cdn.example";
        value.websocketPath = "/entry";
    }
    if (protocol == devour::agent::XrayEntryProtocol::Trojan) {
        value.userId.fill(0U);
        const std::string_view password = "test-only-trojan-password";
        value.password = SecretBytes(
            std::vector<std::uint8_t>(password.begin(), password.end()));
    }
    return devour::agent::encodeXrayEntryConfiguration(value);
}

class FakeRuntime final : public IXrayRealityRuntime {
public:
    std::size_t capacity() const noexcept override { return standbyEnabled ? 2U : 1U; }
    bool supportsStandby() const noexcept override { return standbyEnabled; }
    VpnInstanceResult startStandby(const std::string_view id, XrayRealityConfiguration value) override
    { ++standbyCalls; return start(id, std::move(value)); }
    VpnAdapterResult armStandbyReadiness(const VpnInstanceHandle handle,
        const devour::agent::VpnStandbyProbeContext& context) noexcept override
    { ++armCalls; return {.error = handle == 81U && context.selection.candidateId == receivedCandidate
        ? VpnAdapterError::None : VpnAdapterError::InvalidConfiguration}; }
    VpnAdapterResult promoteStandby(const VpnInstanceHandle handle) noexcept override
    { promoted = handle; return {}; }
    VpnAdapterResult suspendActive(const VpnInstanceHandle handle) noexcept override
    { suspended = handle; return {}; }
    VpnAdapterResult resumeActive(const VpnInstanceHandle handle) noexcept override
    { resumed = handle; return {}; }
    VpnInstanceResult start(
        const std::string_view candidateId,
        XrayRealityConfiguration configurationValue) override
    {
        ++startCalls;
        receivedCandidate = candidateId;
        received = std::move(configurationValue);
        active = true;
        return {.handle = 81U};
    }
    VpnAdapterResult stop(const VpnInstanceHandle handle) noexcept override
    {
        if (handle == 81U) {
            active = false;
        }
        return {};
    }
    VpnAdapterResult stopAll() noexcept override
    {
        ++stopAllCalls;
        active = false;
        return {};
    }
    VpnAdapterResult recover() noexcept override { return {}; }
    std::vector<VpnInstanceDescriptor> instances() const override
    {
        return active
            ? std::vector<VpnInstanceDescriptor>{{81U, receivedCandidate, 93U}}
            : std::vector<VpnInstanceDescriptor>{};
    }
    std::optional<std::string> candidateId(
        const VpnInstanceHandle handle) const noexcept override
    {
        return active && handle == 81U
            ? std::optional<std::string>{receivedCandidate}
            : std::nullopt;
    }
    std::optional<std::uint64_t> interfaceLuid(
        const VpnInstanceHandle handle) const noexcept override
    {
        return active && handle == 81U
            ? std::optional<std::uint64_t>{93U}
            : std::nullopt;
    }
    VpnAdapterHealth health(VpnInstanceHandle) noexcept override
    {
        return {.engineHealthy = active,
                .nativeAuthenticated = active,
                .rxObserved = active};
    }

    std::size_t startCalls{0U};
    std::size_t stopAllCalls{0U};
    bool standbyEnabled{false};
    std::size_t standbyCalls{0U};
    std::size_t armCalls{0U};
    VpnInstanceHandle promoted{0U}, suspended{0U}, resumed{0U};
    bool active{false};
    std::string receivedCandidate;
    std::optional<XrayRealityConfiguration> received;
};

void rendererIsStrictRealityTunOnly()
{
    auto parsed = devour::agent::parseXrayRealityConfiguration(
        configuration());
    expect(parsed.parsed(), "Xray fixture did not parse");
    const auto rendered = devour::agent::renderXrayRealityClientJson(
        *parsed.configuration, "Ethernet 2");
    const std::string json(rendered.bytes().begin(), rendered.bytes().end());
    expect(json.find("\"protocol\":\"tun\"") != std::string::npos &&
               json.find("\"name\":\"DevourXray\"") != std::string::npos &&
               json.find("\"protocol\":\"vless\"") != std::string::npos &&
               json.find("\"address\":\"203.0.113.9\"") != std::string::npos &&
               json.find("11111111-1111-4111-8111-111111111111") !=
                   std::string::npos &&
               json.find("IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI") !=
                   std::string::npos &&
               json.find("\"shortId\":\"33445566\"") !=
                   std::string::npos &&
               json.find("\"flow\":\"xtls-rprx-vision\"") !=
                   std::string::npos &&
               json.find("\"interface\":\"Ethernet 2\"") !=
                   std::string::npos,
           "Xray renderer lost VLESS/Reality identity or underlay binding");
    expect(json.find("\"api\"") == std::string::npos &&
               json.find("\"socks\"") == std::string::npos &&
               json.find("\"http\"") == std::string::npos &&
               json.find("\"show\":true") == std::string::npos,
           "Xray renderer exposed a forbidden listener or secret debug log");

    const auto linuxRendered =
        devour::agent::renderXrayRealityClientJsonForPlatform(
            *parsed.configuration, "rbxr0", "eth0", 5390337U);
    const std::string linuxJson(
        linuxRendered.bytes().begin(), linuxRendered.bytes().end());
    expect(
        linuxJson.find("\"name\":\"rbxr0\"") != std::string::npos &&
            linuxJson.find(
                "\"sockopt\":{\"interface\":\"eth0\",\"mark\":5390337}") !=
                std::string::npos,
        "Linux Xray renderer omitted the TUN name or policy-routing mark");
}

void adapterRoutesOnlyCanonicalServerCode()
{
    const auto runtime = std::make_shared<FakeRuntime>();
    XrayRealityAdapter adapter(runtime);
    const auto result = adapter.create(candidate(), configuration());
    expect(result.created() && runtime->startCalls == 1U &&
               runtime->receivedCandidate == "candidate-xray" &&
               runtime->received.has_value() &&
               runtime->received->endpoint.address.port == 443U,
           "canonical Xray server code did not reach its runtime");
    expect(adapter.create(candidate("xray"), configuration()).error ==
               VpnAdapterError::InvalidConfiguration &&
               runtime->startCalls == 1U,
           "Xray adapter accepted public catalog code as executable protocol");
}

void adapterRoutesNewEntriesAndRejectsMislabeledCredentials()
{
    using devour::agent::ProtocolEngineKind;
    using devour::agent::XrayEntryProtocol;
    using devour::agent::XrayStreamNetwork;
    const auto runtime = std::make_shared<FakeRuntime>();
    const auto adapter = std::make_shared<XrayRealityAdapter>(runtime);
    const devour::agent::VpnAdapterRegistry registry({
        {ProtocolEngineKind::XrayReality, adapter},
    });
    for (const auto protocol : {XrayEntryProtocol::Vmess, XrayEntryProtocol::Trojan}) {
        const std::string code = protocol == XrayEntryProtocol::Vmess ? "vmess" : "trojan";
        const auto next = candidate(code);
        expect(registry.adapterFor(code) == adapter &&
                   registry.adapterFor(code)->create(
                       next, entryConfiguration(protocol, true, true)).created() &&
                   runtime->received && runtime->received->entryProtocol == protocol &&
                   runtime->received->tls &&
                   runtime->received->network == XrayStreamNetwork::WebSocket &&
                   runtime->received->websocketHost == "cdn.example" &&
                   runtime->received->websocketPath == "/entry" &&
                   runtime->received->endpoint.address.port == 443U,
               "new typed entry did not reach the shared Xray runtime intact");
        const auto starts = runtime->startCalls;
        const std::string otherCode = protocol == XrayEntryProtocol::Vmess ? "trojan" : "vmess";
        expect(adapter->create(candidate(otherCode), entryConfiguration(protocol)).error ==
                   VpnAdapterError::InvalidConfiguration &&
                   adapter->create(candidate(), entryConfiguration(protocol)).error ==
                       VpnAdapterError::InvalidConfiguration &&
                   adapter->create(next, configuration()).error == VpnAdapterError::InvalidConfiguration &&
                   runtime->startCalls == starts,
               "mislabeled entry credentials reached the runtime");

        auto wrongTransport = candidate(code);
        wrongTransport.transport = CandidateTransport::Tcp;
        expect(adapter->create(wrongTransport, entryConfiguration(protocol)).error ==
                   VpnAdapterError::InvalidConfiguration && runtime->startCalls == starts,
               "TLS entry ran under a manifest declaring plain TCP");
    }

    auto plain = candidate("vmess");
    plain.transport = CandidateTransport::Tcp;
    expect(adapter->create(plain, entryConfiguration(XrayEntryProtocol::Vmess, false)).created() &&
               runtime->received && !runtime->received->tls && runtime->received->serverName.empty(),
           "VMess AEAD without outer TLS failed its explicit TCP binding");
    const auto starts = runtime->startCalls;
    expect(adapter->create(candidate("vmess"),
                           entryConfiguration(XrayEntryProtocol::Vmess, false)).error ==
               VpnAdapterError::InvalidConfiguration && runtime->startCalls == starts,
           "plain VMess ran under a manifest promising TLS");

    runtime->standbyEnabled = true;
    expect(adapter->createStandby(candidate("trojan"),
                                 entryConfiguration(XrayEntryProtocol::Trojan)).created() &&
               runtime->standbyCalls == 1U && runtime->received &&
               runtime->received->entryProtocol == XrayEntryProtocol::Trojan &&
               runtime->received->password.size() == 25U,
           "new entry did not reach the shared private reserve lifecycle");
    expect(adapter->createStandby(candidate("vmess"),
                                 entryConfiguration(XrayEntryProtocol::Trojan)).error ==
               VpnAdapterError::InvalidConfiguration && runtime->standbyCalls == 1U &&
               runtime->stopAllCalls == 0U,
           "mislabeled reserve entry started a child or cleaned unrelated runtime state");
}

void adapterForwardsValidatedReserveLifecycleWithoutGlobalPeerCleanup()
{
    auto runtime = std::make_shared<FakeRuntime>();
    XrayRealityAdapter adapter(runtime);
    expect(!adapter.supportsStandby() &&
               adapter.createStandby(candidate(), configuration()).error == VpnAdapterError::BackendUnavailable &&
               runtime->standbyCalls == 0U, "legacy runtime advertised an unsupported reserve");
    runtime->standbyEnabled = true;
    const auto created = adapter.createStandby(candidate(), configuration());
    const devour::agent::VpnStandbyProbeContext context{
        .selection = {"profile", "device", 1U, "candidate-xray"}, .expectedExitRegion = "de"};
    expect(created.created() && adapter.supportsStandby() && adapter.agentManagedProtectionAvailable() &&
               adapter.capacity() == 2U && runtime->standbyCalls == 1U &&
               adapter.armStandbyReadiness(created.handle, context).succeeded() && runtime->armCalls == 1U &&
               adapter.promoteStandby(created.handle).succeeded() && runtime->promoted == created.handle &&
               adapter.suspendActive(created.handle).succeeded() && runtime->suspended == created.handle &&
               adapter.resumeActive(created.handle).succeeded() && runtime->resumed == created.handle,
           "validated Xray reserve did not reach its instance-addressed lifecycle");
    expect(adapter.createStandby(candidate("xray"), configuration()).error ==
               VpnAdapterError::InvalidConfiguration && runtime->standbyCalls == 1U && runtime->stopAllCalls == 0U,
           "invalid reserve profile opened a runtime or cleaned a live peer");
}

class FixtureClock final : public devour::profile::IWallClock {
public:
    std::chrono::system_clock::time_point now() const override
    {
        using namespace std::chrono;
        return sys_days(year{2026} / July / day{25}) + 12h + 30min;
    }
};

class FixtureVersionStore final : public devour::profile::IManifestVersionStore {
public:
    devour::profile::VersionDecision checkAndAdvance(
        std::string_view, std::uint64_t,
        std::span<const std::uint8_t, 32U>) override
    {
        ++calls;
        return devour::profile::VersionDecision::Advanced;
    }
    std::size_t calls{0U};
};

devour::agent::AgentEncryptionIdentityMaterial fixtureRecipient()
{
    // Public test identity already used by CredentialEnvelopeTests; no
    // deployment identity or key store is read by this integration test.
    std::vector<std::uint8_t> privateKey(32U);
    for (std::size_t index = 0U; index < privateKey.size(); ++index) {
        privateKey[index] = static_cast<std::uint8_t>(index);
    }
    return {
        .identity = {
            .publicKey = {
                0x8fU, 0x40U, 0xc5U, 0xadU, 0xb6U, 0x8fU, 0x25U, 0x62U,
                0x4aU, 0xe5U, 0xb2U, 0x14U, 0xeaU, 0x76U, 0x7aU, 0x6eU,
                0xc9U, 0x4dU, 0x82U, 0x9dU, 0x3dU, 0x7bU, 0x5eU, 0x1aU,
                0xd1U, 0xbaU, 0x6fU, 0x3eU, 0x21U, 0x38U, 0x28U, 0x5fU,
            },
            .keyId = "x25519-eedd883da0a9451593dc0a38e583fb770fa27dbbed209c20404e075e",
        },
        .privateKey = SecretBytes(std::move(privateKey)),
    };
}

class FixtureAgent final : public devour::agent::ILocalAgentClient {
public:
    devour::agent::LocalAgentCapabilities capabilities() override
    {
        return {
            .available = true,
            .protocolVersion = devour::agent::LocalAgentProtocolVersion,
            .maximumRequestBytes = devour::agent::MaximumAgentRequestBytes,
            .supportedProtocols = {"wg_adaptive", "xray_client"},
        };
    }

    devour::agent::LocalAgentResult stageProfile(
        devour::agent::StageProfileRequest request) override
    {
        const devour::agent::LocalAgentRequestContext context{
            .requestId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
            .deadlineUnixMilliseconds = 1784986200000LL,
            .idempotencyKey = devour::agent::stageProfileIdempotencyKey(request),
        };
        auto decoded = devour::agent::decodeLocalAgentRequest(
            devour::agent::encodeStageProfileRequest(context, request));
        expect(decoded.decoded() && decoded.value->stageProfile.has_value(),
               "server profile did not survive app-to-agent IPC");
        staged = std::move(decoded.value->stageProfile);
        const auto recipient = fixtureRecipient();
        // The real agent admits all encrypted candidates before a session
        // starts. Check both server-produced WireGuard anchors and VLESS.
        for (const auto& entry : staged->candidates) {
            const auto opened = devour::agent::openCredentialEnvelope(
                recipient, devour::agent::credentialEnvelopeContext(*staged, entry),
                entry.encryptedConfiguration);
            expect(opened.opened() &&
                       devour::agent::validateProtocolConfiguration(
                           entry, *opened.plaintext).validated(),
                   "server envelope or typed configuration was refused by agent");
        }
        return {};
    }

    std::optional<devour::agent::StageProfileRequest> staged;
};

devour::profile::ManifestTrustService fixtureTrust(
    FixtureVersionStore& versions, const FixtureClock& clock,
    const std::uint32_t patch = 50U)
{
    devour::profile::ManifestTrustPolicy policy{
        .expectedDeviceId = "22222222-2222-4222-8222-222222222222",
        .expectedRecipientKeyId = fixtureRecipient().identity.keyId,
        .currentClientVersion = {0U, 3U, patch},
        .supportedProtocols = {"wg_adaptive", "xray_client"},
    };
    const devour::profile::Ed25519PublicKey signingPublicKey{
        0xd7U, 0x5aU, 0x98U, 0x01U, 0x82U, 0xb1U, 0x0aU, 0xb7U,
        0xd5U, 0x4bU, 0xfeU, 0xd3U, 0xc9U, 0x64U, 0x07U, 0x3aU,
        0x0eU, 0xe1U, 0x72U, 0xf3U, 0xdaU, 0xa6U, 0x23U, 0x25U,
        0xafU, 0x02U, 0x1aU, 0x68U, 0xf7U, 0x07U, 0x51U, 0x1aU,
    };
    return {std::move(policy), {{"manifest-test-2026", signingPublicKey}},
            versions, clock};
}

void serverIssuedProfileReachesRealityEngineWithChosenExit()
{
    FixtureVersionStore versions;
    const FixtureClock clock;
    auto trust = fixtureTrust(versions, clock);
    auto accepted = trust.accept(ServerIssuedXrayProfile);
    expect(accepted.accepted() && accepted.manifest->candidates.size() == 3U,
           "real server-issued signed Xray manifest was not accepted");
    FixtureAgent agent;
    devour::client::ProfileActivationBridge bridge(agent);
    expect(bridge.stage(std::move(*accepted.manifest)).activated() &&
               agent.staged.has_value() && agent.staged->expectedExitRegion == "de",
           "chosen device exit was lost between signed manifest and agent");
    const auto found = std::ranges::find(
        agent.staged->candidates, std::string("xray_client"),
        &AgentProfileCandidate::protocol);
    expect(found != agent.staged->candidates.end(),
           "real executable Xray protocol was lost during activation");
    const auto recipient = fixtureRecipient();
    auto opened = devour::agent::openCredentialEnvelope(
        recipient, devour::agent::credentialEnvelopeContext(*agent.staged, *found),
        found->encryptedConfiguration);
    expect(opened.opened(), "real server Xray envelope did not authenticate");

    const auto runtime = std::make_shared<FakeRuntime>();
    const auto adapter = std::make_shared<XrayRealityAdapter>(runtime);
    const devour::agent::VpnAdapterRegistry registry({
        {devour::agent::ProtocolEngineKind::XrayReality, adapter},
    });
    expect(registry.adapterFor(found->protocol) == adapter &&
               registry.adapterFor(found->protocol)->create(
                   *found, std::move(*opened.plaintext)).created(),
           "server profile was not dispatched to registered Xray engine");
    expect(runtime->received->endpoint.hostname == "entry-a.vpn.example" &&
               runtime->received->endpoint.address.port == 443U,
           "server ENTRY hostname was replaced with device exit metadata");
    // Windows/Linux runtimes resolve the ENTRY against the physical underlay
    // before rendering, so model that local seam without a DNS request.
    auto renderedConfiguration = std::move(*runtime->received);
    const auto resolvedFixture = devour::agent::parseXrayRealityConfiguration(configuration());
    renderedConfiguration.endpoint.address.address =
        resolvedFixture.configuration->endpoint.address.address;
    renderedConfiguration.endpoint.hostname.reset();
    const auto rendered = devour::agent::renderXrayRealityClientJson(
        renderedConfiguration, "Ethernet 2");
    const std::string json(rendered.bytes().begin(), rendered.bytes().end());
    expect(json.find("\"address\":\"203.0.113.9\"") != std::string::npos &&
               json.find("\"port\":443") != std::string::npos &&
               json.find("\"protocol\":\"vless\"") != std::string::npos &&
               json.find("\"security\":\"reality\"") != std::string::npos &&
               json.find("\"serverName\":\"www.example.com\"") != std::string::npos &&
               json.find("\"shortId\":\"0123456789abcdef\"") != std::string::npos &&
               json.find("66666666-6666-4666-8666-666666666666") != std::string::npos,
           "server profile lost ENTRY endpoint or native VLESS Reality identity");

    agent.staged->expectedExitRegion = "us";
    const auto wrongExit = devour::agent::openCredentialEnvelope(
        recipient, devour::agent::credentialEnvelopeContext(*agent.staged, *found),
        found->encryptedConfiguration);
    expect(!wrongExit.opened() && runtime->startCalls == 1U,
           "server credential could be relabelled to a different chosen exit");

    FixtureVersionStore oldVersions;
    auto oldTrust = fixtureTrust(oldVersions, clock, 49U);
    expect(oldTrust.accept(ServerIssuedXrayProfile).error ==
               devour::profile::ManifestError::ClientTooOld && oldVersions.calls == 0U,
           "Xray minimum 0.3.50 gate changed the old client's version floor");
}

} // namespace

int main()
{
    rendererIsStrictRealityTunOnly();
    adapterRoutesOnlyCanonicalServerCode();
    adapterRoutesNewEntriesAndRejectsMislabeledCredentials();
    adapterForwardsValidatedReserveLifecycleWithoutGlobalPeerCleanup();
    serverIssuedProfileReachesRealityEngineWithChosenExit();
    std::cout << "PASS: Xray/Reality typed renderer and adapter\n";
    return EXIT_SUCCESS;
}
