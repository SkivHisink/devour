#include "agent/OpenVpnAdapter.h"
#include "agent/OpenVpnClientConfig.h"
#include "agent/CredentialEnvelope.h"
#include "agent/LocalAgentWire.h"
#include "agent/ProtocolConfiguration.h"
#include "client/ProfileActivation.h"
#include "profile/ManifestTrust.h"
#include "OpenVpnServerProfileFixture.h"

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
using devour::agent::IOpenVpnRuntime;
using devour::agent::OpenVpnAdapter;
using devour::agent::OpenVpnConfiguration;
using devour::agent::VpnAdapterError;
using devour::agent::VpnAdapterHealth;
using devour::agent::VpnAdapterResult;
using devour::agent::VpnInstanceDescriptor;
using devour::agent::VpnInstanceHandle;
using devour::agent::VpnInstanceResult;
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

std::string controlKey()
{
    std::string result = "-----BEGIN OpenVPN Static key V1-----\n";
    for (std::size_t line = 0U; line < 8U; ++line) {
        for (std::size_t byte = 0U; byte < 32U; ++byte) result += "01";
        result += '\n';
    }
    return result + "-----END OpenVPN Static key V1-----\n";
}

SecretBytes configuration(const std::uint64_t transport = 1U,
                          const std::uint64_t version = 1U,
                          const std::uint8_t control = 0U,
                          const std::uint64_t direction = 1U,
                          const std::string_view serverName = "vpn.example.net")
{
    std::vector<std::uint8_t> output;
    appendHead(output, 4U, version == 1U ? 10U : 13U);
    appendUnsigned(output, version);
    appendHead(output, 4U, 3U);
    appendUnsigned(output, 4U);
    const std::array<std::uint8_t, 4U> endpoint{203U, 0U, 113U, 19U};
    appendBytes(output, endpoint);
    appendUnsigned(output, 1194U);
    appendUnsigned(output, transport);
    constexpr std::string_view certificate =
        "-----BEGIN CERTIFICATE-----\n"
        "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n"
        "-----END CERTIFICATE-----\n";
    constexpr std::string_view privateKey =
        "-----BEGIN PRIVATE KEY-----\n"
        "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n"
        "-----END PRIVATE KEY-----\n";
    appendBytes(output, std::span(
        reinterpret_cast<const std::uint8_t*>(certificate.data()),
        certificate.size()));
    appendBytes(output, std::span(
        reinterpret_cast<const std::uint8_t*>(certificate.data()),
        certificate.size()));
    appendBytes(output, std::span(
        reinterpret_cast<const std::uint8_t*>(privateKey.data()),
        privateKey.size()));
    appendText(output, "client-123");
    constexpr std::string_view password = "printable-secret";
    appendBytes(output, std::span(
        reinterpret_cast<const std::uint8_t*>(password.data()),
        password.size()));
    appendText(output, serverName);
    appendUnsigned(output, 1500U);
    if (version != 1U) {
        std::string key = controlKey();
        if (control == 4U) key[50U] = 'z';
        const auto bytes = std::span(reinterpret_cast<const std::uint8_t*>(key.data()), key.size());
        if (control == 1U || control == 3U || control == 4U || control == 5U) appendBytes(output, bytes);
        else output.push_back(0xf6U);
        if (control == 2U || control == 3U) appendBytes(output, bytes);
        else output.push_back(0xf6U);
        if (control == 1U || control == 3U || control == 4U) appendUnsigned(output, direction);
        else output.push_back(0xf6U);
    }
    return SecretBytes(std::move(output));
}

AgentProfileCandidate candidate(std::string protocol = "openvpn")
{
    return {
        .id = "candidate-openvpn",
        .entryCode = "enx",
        .faultDomain = "enx-1",
        .protocol = std::move(protocol),
        .transport = CandidateTransport::Udp,
        .recipientKeyId = "recipient",
    };
}

class FakeRuntime final : public IOpenVpnRuntime {
public:
    std::size_t capacity() const noexcept override { return 1U; }
    bool supportsActiveHandover() const noexcept override { return activeHandover; }
    VpnAdapterResult suspendActive(const VpnInstanceHandle handle) noexcept override
    {
        suspendedHandle = handle;
        return {.error = activeHandover ? VpnAdapterError::None : VpnAdapterError::BackendUnavailable};
    }
    VpnAdapterResult resumeActive(const VpnInstanceHandle handle) noexcept override
    {
        resumedHandle = handle;
        return {.error = activeHandover ? VpnAdapterError::None : VpnAdapterError::BackendUnavailable};
    }
    VpnInstanceResult start(
        const std::string_view candidateId,
        OpenVpnConfiguration configurationValue) override
    {
        ++startCalls;
        receivedCandidate = candidateId;
        received = std::move(configurationValue);
        active = true;
        return {.handle = 89U};
    }
    VpnAdapterResult stop(const VpnInstanceHandle handle) noexcept override
    {
        if (handle == 89U) {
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
            ? std::vector<VpnInstanceDescriptor>{{89U, receivedCandidate, 97U}}
            : std::vector<VpnInstanceDescriptor>{};
    }
    std::optional<std::string> candidateId(
        const VpnInstanceHandle handle) const noexcept override
    {
        return active && handle == 89U
            ? std::optional<std::string>{receivedCandidate}
            : std::nullopt;
    }
    std::optional<std::uint64_t> interfaceLuid(
        const VpnInstanceHandle handle) const noexcept override
    {
        return active && handle == 89U
            ? std::optional<std::uint64_t>{97U}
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
    bool active{false};
    bool activeHandover{false};
    VpnInstanceHandle suspendedHandle{0U};
    VpnInstanceHandle resumedHandle{0U};
    std::string receivedCandidate;
    std::optional<OpenVpnConfiguration> received;
};

void rendererIsStrictDcoFullTunnelPolicy()
{
    auto parsed = devour::agent::parseOpenVpnConfiguration(configuration());
    expect(parsed.parsed(), "OpenVPN fixture did not parse");
    const auto rendered = devour::agent::renderOpenVpnClientConfiguration(
        *parsed.configuration);
    const std::string config(rendered.bytes().begin(), rendered.bytes().end());
    expect(config.find("dev-node DevourOpenVPN\n") != std::string::npos &&
               config.find("proto udp4\n") != std::string::npos &&
               config.find("remote 203.0.113.19 1194\n") !=
                   std::string::npos &&
               config.find("route-nopull\n") != std::string::npos &&
               config.find("route 203.0.113.19 255.255.255.255 "
                           "net_gateway 1\n") != std::string::npos &&
               config.find("verify-x509-name vpn.example.net name\n") !=
                   std::string::npos &&
               config.find("allow-compression no\n") != std::string::npos &&
               config.find("<auth-user-pass>\nclient-123\n"
                           "printable-secret\n</auth-user-pass>\n") !=
                   std::string::npos,
           "OpenVPN renderer lost DCO, endpoint, TLS, or route policy");
    expect(config.find("script-security 2") == std::string::npos &&
               config.find("plugin ") == std::string::npos &&
               config.find("http-proxy") == std::string::npos &&
               config.find("socks-proxy") == std::string::npos &&
               config.find("management ") == std::string::npos,
           "OpenVPN renderer exposed a forbidden extension surface");
}

void adapterRoutesOnlyCanonicalCode()
{
    const auto runtime = std::make_shared<FakeRuntime>();
    OpenVpnAdapter adapter(runtime);
    const auto result = adapter.create(candidate(), configuration());
    expect(result.created() && runtime->startCalls == 1U &&
               runtime->receivedCandidate == "candidate-openvpn" &&
               runtime->received.has_value() &&
               runtime->received->endpoint.address.port == 1194U,
           "canonical OpenVPN code did not reach its runtime");
    expect(adapter.create(candidate("openvpn_client"), configuration()).error ==
               VpnAdapterError::InvalidConfiguration &&
               runtime->startCalls == 1U,
           "OpenVPN adapter accepted protocol confusion");
}

void activeOnlyHandoverForwardsExactHandleWithoutReserveCreation()
{
    const auto runtime = std::make_shared<FakeRuntime>();
    OpenVpnAdapter adapter(runtime);
    expect(!adapter.supportsActiveHandover() && !adapter.supportsStandby(),
        "unsupported runtime advertised OpenVPN handover");
    runtime->activeHandover = true;
    expect(adapter.capacity() == 1U && adapter.supportsActiveHandover() &&
            !adapter.supportsStandby(),
        "OpenVPN active-only capability advertised a second DCO slot");
    expect(adapter.createStandby(candidate(), configuration()).error ==
            VpnAdapterError::BackendUnavailable && runtime->startCalls == 0U,
        "OpenVPN was created as a reserve");
    expect(adapter.suspendActive(89U).succeeded() && runtime->suspendedHandle == 89U &&
            adapter.resumeActive(89U).succeeded() && runtime->resumedHandle == 89U &&
            runtime->startCalls == 0U && runtime->stopAllCalls == 0U,
        "active handover forwarding replaced the process or changed its handle");
}

void managedV2PreservesControlProtectionAndExactServerCn()
{
    for (const std::uint8_t control : std::array<std::uint8_t, 3U>{0U, 1U, 2U}) {
        auto parsed = devour::agent::parseOpenVpnConfiguration(configuration(1U, 2U, control, 1U, "server_entry"));
        expect(parsed.parsed() && !parsed.configuration->localImportPolicy,
               "managed v2 did not preserve its strict managed policy");
        const auto rendered = devour::agent::renderOpenVpnClientConfiguration(*parsed.configuration);
        const std::string text(rendered.bytes().begin(), rendered.bytes().end());
        expect(text.find("verify-x509-name server_entry name\n") != std::string::npos &&
                   text.find("remote-cert-tls server\n") != std::string::npos &&
                   (text.find("<tls-auth>\n") != std::string::npos) == (control == 1U) &&
                   (text.find("key-direction 1\n") != std::string::npos) == (control == 1U) &&
                   (text.find("<tls-crypt>\n") != std::string::npos) == (control == 2U),
               "managed v2 lost control authentication or exact certificate identity");
    }
    for (const std::uint8_t control : std::array<std::uint8_t, 3U>{3U, 4U, 5U}) {
        expect(!devour::agent::parseOpenVpnConfiguration(configuration(1U, 2U, control)).parsed(),
               "malformed or conflicting managed control protection was accepted");
    }
    expect(!devour::agent::parseOpenVpnConfiguration(configuration(1U, 2U, 1U, 0U)).parsed() &&
               !devour::agent::parseOpenVpnConfiguration(configuration(1U, 2U, 0U, 1U, "server\nup attacker")).parsed() &&
               !devour::agent::parseOpenVpnConfiguration(configuration(1U, 2U, 0U, 1U, "server@entry")).parsed() &&
               devour::agent::parseOpenVpnConfiguration(configuration(1U, 2U, 0U, 1U, "server")).parsed() &&
               devour::agent::parseOpenVpnConfiguration(configuration()).parsed(),
           "OpenVPN v2 identity/direction bounds or v1 compatibility failed");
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
            .supportedProtocols = {"wg_adaptive", "openvpn"},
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
        // starts. Check both server-produced WireGuard anchors and OpenVPN.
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
    const std::uint32_t patch = 52U)
{
    devour::profile::ManifestTrustPolicy policy{
        .expectedDeviceId = "22222222-2222-4222-8222-222222222222",
        .expectedRecipientKeyId = fixtureRecipient().identity.keyId,
        .currentClientVersion = {0U, 3U, patch},
        .supportedProtocols = {"wg_adaptive", "openvpn"},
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

void serverIssuedProfileReachesOpenVpnEngineWithChosenExit()
{
    FixtureVersionStore versions;
    const FixtureClock clock;
    auto trust = fixtureTrust(versions, clock);
    auto accepted = trust.accept(ServerIssuedOpenVpnProfile);
    expect(accepted.accepted() && accepted.manifest->candidates.size() == 3U,
           "real server-issued signed OpenVPN manifest was not accepted");
    FixtureAgent agent;
    devour::client::ProfileActivationBridge bridge(agent);
    expect(bridge.stage(std::move(*accepted.manifest)).activated() &&
               agent.staged.has_value() && agent.staged->expectedExitRegion == "de",
           "chosen device exit was lost between signed OpenVPN manifest and agent");
    const auto found = std::ranges::find(agent.staged->candidates, std::string("openvpn"),
                                       &AgentProfileCandidate::protocol);
    expect(found != agent.staged->candidates.end(),
           "real OpenVPN candidate was lost during activation");
    const auto recipient = fixtureRecipient();
    auto opened = devour::agent::openCredentialEnvelope(
        recipient, devour::agent::credentialEnvelopeContext(*agent.staged, *found),
        found->encryptedConfiguration);
    expect(opened.opened(), "real server OpenVPN envelope did not authenticate");
    const auto runtime = std::make_shared<FakeRuntime>();
    const auto adapter = std::make_shared<OpenVpnAdapter>(runtime);
    const devour::agent::VpnAdapterRegistry registry({
        {devour::agent::ProtocolEngineKind::OpenVpn, adapter},
    });
    expect(registry.adapterFor(found->protocol) == adapter &&
               registry.adapterFor(found->protocol)->create(*found, std::move(*opened.plaintext)).created(),
           "server profile was not dispatched to registered OpenVPN engine");
    expect(runtime->receivedCandidate == "77777777-7777-4777-8777-777777777777" &&
               runtime->received && !runtime->received->endpoint.hostname &&
               runtime->received->endpoint.address.address.family == devour::agent::WireGuardAddressFamily::Ipv4 &&
               runtime->received->endpoint.address.address.bytes[0] == 203U &&
               runtime->received->endpoint.address.address.bytes[3] == 7U &&
               runtime->received->endpoint.address.port == 1194U &&
               runtime->received->tlsAuthKey && runtime->received->tlsAuthDirection == 1U &&
               runtime->received->serverName == "server_entry" && !runtime->received->localImportPolicy,
           "OpenVPN ENTRY endpoint, control protection or exact server CN was lost");
    const auto rendered = devour::agent::renderOpenVpnClientConfiguration(*runtime->received);
    const std::string text(rendered.bytes().begin(), rendered.bytes().end());
    expect(text.find("remote 203.0.113.7 1194\n") != std::string::npos &&
               text.find("verify-x509-name server_entry name\n") != std::string::npos &&
               text.find("key-direction 1\n<tls-auth>\n") != std::string::npos &&
               text.find(controlKey()) != std::string::npos &&
               text.find("route-nopull\n") != std::string::npos &&
               text.find("<ca>\n-----BEGIN CERTIFICATE-----") != std::string::npos,
           "server protected export lost TLS authentication or strict local route policy");
    agent.staged->expectedExitRegion = "us";
    expect(!devour::agent::openCredentialEnvelope(
               recipient, devour::agent::credentialEnvelopeContext(*agent.staged, *found),
               found->encryptedConfiguration).opened() && runtime->startCalls == 1U,
           "server OpenVPN credential could be relabelled to another chosen exit");
    FixtureVersionStore oldVersions;
    auto oldTrust = fixtureTrust(oldVersions, clock, 51U);
    expect(oldTrust.accept(ServerIssuedOpenVpnProfile).error == devour::profile::ManifestError::ClientTooOld &&
               oldVersions.calls == 0U,
           "OpenVPN v2 minimum 0.3.52 gate admitted the previous client release");
}

} // namespace

int main()
{
    rendererIsStrictDcoFullTunnelPolicy();
    adapterRoutesOnlyCanonicalCode();
    activeOnlyHandoverForwardsExactHandleWithoutReserveCreation();
    managedV2PreservesControlProtectionAndExactServerCn();
    serverIssuedProfileReachesOpenVpnEngineWithChosenExit();
    std::cout << "PASS: OpenVPN typed renderer and adapter\n";
    return EXIT_SUCCESS;
}
