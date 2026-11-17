#include "agent/Hysteria2Adapter.h"
#ifdef _WIN32
#include "agent/windows/WindowsUserspaceRuntimeSupport.h"
#endif
#include "agent/Hysteria2ClientConfig.h"
#include "agent/CredentialEnvelope.h"
#include "agent/LocalAgentWire.h"
#include "agent/ProtocolConfiguration.h"
#include "client/ProfileActivation.h"
#include "profile/ManifestTrust.h"
#include "Hysteria2ServerProfileFixture.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <memory>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using devour::agent::AgentProfileCandidate;
using devour::agent::Hysteria2Adapter;
using devour::agent::IHysteria2Runtime;
using devour::agent::InvalidVpnInstanceHandle;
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

SecretBytes configuration(const bool excludeLan = false,
                          const bool invalidPassword = false,
                          const bool hostnameEndpoint = false)
{
    std::vector<std::uint8_t> output;
    appendHead(output, 4U, 9U);
    appendUnsigned(output, 1U);
    appendHead(output, 4U, hostnameEndpoint ? 2U : 3U);
    if (hostnameEndpoint) {
        appendText(output, "entry-a.vpn.example");
    } else {
        appendUnsigned(output, 4U);
        const std::array<std::uint8_t, 4U> endpoint{203U, 0U, 113U, 7U};
        appendBytes(output, endpoint);
    }
    appendUnsigned(output, 36712U);
    appendText(output, "client@hy2");
    const std::array<std::uint8_t, 12U> password{
        's', 'e', 'c', 'r', 'e', 't', '-', 't', 'o', 'k', 'e',
        invalidPassword ? static_cast<std::uint8_t>(0U)
                        : static_cast<std::uint8_t>('n')};
    appendBytes(output, password);
    appendText(output, "www.microsoft.com");
    appendUnsigned(output, 2U);
    std::array<std::uint8_t, 32U> pin{};
    pin.fill(0x44U);
    appendBytes(output, pin);
    appendUnsigned(output, 1500U);
    output.push_back(excludeLan ? 0xf5U : 0xf4U);
    return SecretBytes(std::move(output));
}

AgentProfileCandidate candidate(
    std::string protocol = "hy2_adaptive")
{
    return {
        .id = "candidate-hy2",
        .entryCode = "enx",
        .faultDomain = "enx-1",
        .protocol = std::move(protocol),
        .transport = CandidateTransport::UdpQuic,
        .recipientKeyId = "recipient",
    };
}

class FakeRuntime final : public IHysteria2Runtime {
public:
    VpnInstanceResult startConfigured(std::string_view id,
        devour::agent::Hysteria2Configuration config) override
    {
#ifdef _WIN32
        const auto& slot = devour::agent::windowsUserspaceSlotIdentity(
            devour::agent::ProtocolEngineKind::Hysteria2, devour::agent::WindowsUserspaceSlot::Primary);
        const std::string username(32U, 'a');
        const SecretBytes password(std::vector<std::uint8_t>(64U, 'b'));
        auto yaml = devour::agent::renderWindowsManagedHysteria2ClientYaml(
            config, slot, {49193U, username, password.bytes()});
        return start(id, config.endpoint.address, config.mtu, std::move(yaml));
#else
        return IHysteria2Runtime::startConfigured(id, std::move(config));
#endif
    }
    std::size_t capacity() const noexcept override { return standbyEnabled ? 2U : 1U; }
    bool agentManagedProtectionAvailable() const noexcept override { return standbyEnabled; }
    bool supportsStandby() const noexcept override { return standbyEnabled; }
    VpnInstanceResult startConfiguredStandby(std::string_view id,
        devour::agent::Hysteria2Configuration config) override
    {
        ++standbyCalls;
        if (failStandby) return {.error = VpnAdapterError::AdapterCreationFailure};
        return startConfigured(id, std::move(config));
    }
    VpnAdapterResult armStandbyReadiness(VpnInstanceHandle handle,
        const devour::agent::VpnStandbyProbeContext&) noexcept override
    { lastLifecycleHandle = handle; ++armCalls; return {}; }
    VpnAdapterResult promoteStandby(VpnInstanceHandle handle) noexcept override
    { lastLifecycleHandle = handle; ++promoteCalls; return {}; }
    VpnAdapterResult suspendActive(VpnInstanceHandle handle) noexcept override
    { lastLifecycleHandle = handle; ++suspendCalls; return {}; }
    VpnAdapterResult resumeActive(VpnInstanceHandle handle) noexcept override
    { lastLifecycleHandle = handle; ++resumeCalls; return {}; }

    VpnInstanceResult start(
        const std::string_view candidateId,
        const devour::agent::WireGuardEndpoint& endpoint,
        const std::uint16_t mtu,
        SecretBytes yaml) override
    {
        ++startCalls;
        receivedCandidate = candidateId;
        receivedEndpoint = endpoint;
        receivedMtu = mtu;
        receivedYaml.assign(yaml.bytes().begin(), yaml.bytes().end());
        active = true;
        return {.handle = 73U};
    }

    VpnAdapterResult stop(const VpnInstanceHandle handle) noexcept override
    {
        if (handle == 73U) {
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
            ? std::vector<VpnInstanceDescriptor>{{73U, receivedCandidate, 91U}}
            : std::vector<VpnInstanceDescriptor>{};
    }
    std::optional<std::string> candidateId(
        const VpnInstanceHandle handle) const noexcept override
    {
        return active && handle == 73U
            ? std::optional<std::string>{receivedCandidate}
            : std::nullopt;
    }
    std::optional<std::uint64_t> interfaceLuid(
        const VpnInstanceHandle handle) const noexcept override
    {
        return active && handle == 73U
            ? std::optional<std::uint64_t>{91U}
            : std::nullopt;
    }
    VpnAdapterHealth health(VpnInstanceHandle) noexcept override
    {
        return {.engineHealthy = active,
                .nativeAuthenticated = active,
                .rxObserved = active};
    }

    std::size_t startCalls{0U};
    bool standbyEnabled{false};
    bool failStandby{false};
    std::size_t standbyCalls{0U}, armCalls{0U}, promoteCalls{0U}, suspendCalls{0U}, resumeCalls{0U};
    VpnInstanceHandle lastLifecycleHandle{0U};
    std::size_t stopAllCalls{0U};
    bool active{false};
    std::string receivedCandidate;
    std::uint16_t receivedMtu{0U};
    devour::agent::WireGuardEndpoint receivedEndpoint;
    std::vector<std::uint8_t> receivedYaml;
};

#ifndef _WIN32
void rendersStrictPinnedFullTunnel()
{
    auto parsed = devour::agent::parseHysteria2Configuration(
        configuration());
    expect(parsed.parsed(), "Hysteria fixture did not parse");
    const auto rendered = devour::agent::renderHysteria2ClientYaml(
        *parsed.configuration);
    const std::string yaml(rendered.bytes().begin(), rendered.bytes().end());
    expect(yaml.find("server: 203.0.113.7:36712\n") != std::string::npos &&
               yaml.find("auth: \"client@hy2:secret-token\"\n") !=
                   std::string::npos &&
               yaml.find("insecure: true\n") != std::string::npos &&
               yaml.find("pinSHA256: 44444444444444444444444444444444"
                         "44444444444444444444444444444444\n") !=
                   std::string::npos &&
               yaml.find("name: \"DevourHy2\"\n") != std::string::npos &&
               yaml.find("skipWindowsFirewall: false\n") != std::string::npos &&
               yaml.find("strict: true\n") != std::string::npos &&
               yaml.find("ipv4: [\"0.0.0.0/0\"]\n") !=
                   std::string::npos &&
               yaml.find("ipv6: [\"::/0\"]\n") != std::string::npos &&
               yaml.find("203.0.113.7/32") != std::string::npos,
           "Hysteria renderer weakened endpoint, TLS, or full-tunnel policy");
    expect(yaml.find("password") == std::string::npos &&
               yaml.find("socks5") == std::string::npos &&
               yaml.find("http:") == std::string::npos,
           "Hysteria renderer exposed a forbidden configurable surface");
}

void lanModeAddsOnlyCanonicalBypasses()
{
    auto parsed = devour::agent::parseHysteria2Configuration(
        configuration(true));
    expect(parsed.parsed(), "LAN Hysteria fixture did not parse");
    const auto rendered = devour::agent::renderHysteria2ClientYaml(
        *parsed.configuration);
    const std::string yaml(rendered.bytes().begin(), rendered.bytes().end());
    expect(yaml.find("10.0.0.0/8") != std::string::npos &&
               yaml.find("192.168.0.0/16") != std::string::npos &&
               yaml.find("fc00::/7") != std::string::npos &&
               yaml.find("fe80::/10") != std::string::npos,
           "LAN mode omitted a canonical private/link-local bypass");
}

#endif

void adapterRoutesAllServerCodes()
{
    const std::array<std::string, 5U> protocols{
        "hysteria2", "hy2_adaptive", "hy2_adaptive_lan",
        "hy2_xray", "hy2_xray_lan"};
    for (const std::string& protocol : protocols) {
        const auto runtime = std::make_shared<FakeRuntime>();
        Hysteria2Adapter adapter(runtime);
        const bool lan = protocol.ends_with("_lan");
        const auto result = adapter.create(
            candidate(protocol), configuration(lan));
        expect(result.created() && runtime->startCalls == 1U &&
                   runtime->receivedCandidate == "candidate-hy2" &&
                   runtime->receivedEndpoint.port == 36712U &&
                   !runtime->receivedYaml.empty(),
               "a canonical Hysteria server code did not reach the runtime");
    }
}

void rejectsProtocolConfusionAndBinaryCredentials()
{
    const auto runtime = std::make_shared<FakeRuntime>();
    Hysteria2Adapter adapter(runtime);
    expect(adapter.create(candidate("xray_client"), configuration()).error ==
               VpnAdapterError::InvalidConfiguration &&
               adapter.create(candidate(), configuration(false, true)).error ==
                   VpnAdapterError::InvalidConfiguration &&
               runtime->startCalls == 0U,
           "Hysteria adapter accepted protocol confusion or binary auth");
}

SecretBytes renderAuthFixture(const devour::agent::Hysteria2Configuration& config)
{
#ifdef _WIN32
    const auto& slot = devour::agent::windowsUserspaceSlotIdentity(
        devour::agent::ProtocolEngineKind::Hysteria2, devour::agent::WindowsUserspaceSlot::Primary);
    const std::string username(32U, 'a');
    const std::vector<std::uint8_t> password(64U, 'b');
    return devour::agent::renderWindowsManagedHysteria2ClientYaml(
        config, slot, {49193U, username, password});
#else
    return devour::agent::renderHysteria2ClientYaml(config);
#endif
}

// Deferred SNI is only for our own pinned servers. A key-pool source (an
// imported link, staged with entry "local") keeps its exact SNI, whatever its
// user looks like.
void deferredSniOnlyForServicePinnedProfiles()
{
    using namespace devour::agent;
    const auto rendered = [](const AgentProfileCandidate& staged) {
        const auto runtime = std::make_shared<FakeRuntime>();
        Hysteria2Adapter adapter(runtime);
        expect(adapter.create(staged, configuration()).created() && runtime->startCalls == 1U,
               "pinned Hysteria seed did not reach the fake runtime");
        return std::string(runtime->receivedYaml.begin(), runtime->receivedYaml.end());
    };
    const std::string service = rendered(candidate());
    expect(service.find("auth: \"client@hy2:") != std::string::npos &&
               service.find("sni: \"www.microsoft.com\"\n") != std::string::npos &&
               service.find("devourDeferSni: true\n") != std::string::npos,
           "service pinned profile did not defer its decoy SNI");
    auto local = candidate();
    local.entryCode = "local";
    const std::string imported = rendered(local);
    expect(imported.find("sni: \"www.microsoft.com\"\n") != std::string::npos &&
               imported.find("devourDeferSni") == std::string::npos,
           "imported key-pool link lost its exact SNI behaviour");
}

void rawAuthReachesTheRuntimeWithoutManagedUsernameOrPrefix()
{
    using namespace devour::agent;
    for (const auto& [auth, expected] : std::array{
             std::pair{"generic-token", "auth: \"generic-token\"\n"},
             std::pair{"raw:part@user:token\"\\suffix",
                       "auth: \"raw:part@user:token\\\"\\\\suffix\"\n"}}) {
        auto parsed = parseHysteria2Configuration(configuration());
        expect(parsed.parsed(), "raw auth seed did not parse");
        parsed.configuration->rawAuth = true;
        parsed.configuration->user.clear();
        const std::string_view value(auth);
        parsed.configuration->password = SecretBytes(std::vector<std::uint8_t>(value.begin(), value.end()));
        const auto runtime = std::make_shared<FakeRuntime>();
        Hysteria2Adapter adapter(runtime);
        expect(adapter.create(candidate(), encodeHysteria2Configuration(*parsed.configuration)).created() &&
                   runtime->startCalls == 1U,
               "explicit typed raw auth did not reach the fake Hysteria runtime");
        const std::string yaml(runtime->receivedYaml.begin(), runtime->receivedYaml.end());
        expect(yaml.find(expected) != std::string::npos &&
                   yaml.find("auth: \":") == std::string::npos &&
                   yaml.find("auth: \"client@hy2:") == std::string::npos &&
                   yaml.find("sni: \"www.microsoft.com\"\n") != std::string::npos &&
                   yaml.find("devourDeferSni") == std::string::npos &&
                   yaml.find("pinSHA256: 4444444444444444") != std::string::npos,
               "generic Hysteria auth gained a managed username/colon or lost its verified TLS identity");
    }
    using Mutation = std::function<void(Hysteria2Configuration&)>;
    const std::vector<std::pair<std::string_view, Mutation>> invalid{
        {"ambiguous username", [](auto& c) { c.user = "ignored-user"; }},
        {"empty auth", [](auto& c) { c.password = SecretBytes{}; }},
        {"binary auth", [](auto& c) { c.password = SecretBytes(std::vector<std::uint8_t>{0U}); }},
        {"oversized auth", [](auto& c) { c.password = SecretBytes(std::vector<std::uint8_t>(257U, 'x')); }},
        {"zero MTU", [](auto& c) { c.mtu = 0U; }},
        {"missing pin", [](auto& c) { c.certificateSha256.reset(); }},
        {"unknown TLS mode", [](auto& c) { c.tlsMode = static_cast<Hysteria2TlsMode>(99U); }},
        {"dormant system-trust pin", [](auto& c) { c.tlsMode = Hysteria2TlsMode::SystemTrust; }},
    };
    for (const auto& [name, mutate] : invalid) {
        auto parsed = parseHysteria2Configuration(configuration());
        expect(parsed.parsed(), "raw auth rejection seed did not parse");
        parsed.configuration->rawAuth = true;
        parsed.configuration->user.clear();
        mutate(*parsed.configuration);
        expect(encodeHysteria2Configuration(*parsed.configuration).size() == 0U,
               "invalid raw Hysteria configuration was encoded");
        bool rejected = false;
        try { static_cast<void>(renderAuthFixture(*parsed.configuration)); }
        catch (const std::invalid_argument&) { rejected = true; }
        expect(rejected, name);
    }
}
#ifdef _WIN32
void windowsRejectsLegacyAutoRouteAndFirewallRenderer()
{
    auto parsed = devour::agent::parseHysteria2Configuration(configuration());
    expect(parsed.parsed(), "legacy renderer rejection fixture did not parse");
    bool rejected = false;
    try { static_cast<void>(devour::agent::renderHysteria2ClientYaml(*parsed.configuration)); }
    catch (const std::invalid_argument&) { rejected = true; }
    expect(rejected, "Windows legacy auto-route/firewall renderer remained reachable");
}
#endif

void refusesUnresolvedHostnameBeforeStartingAnEngine()
{
    const auto runtime = std::make_shared<FakeRuntime>();
    Hysteria2Adapter adapter(runtime);
    expect(adapter.create(candidate(), configuration(false, false, true)).error ==
               VpnAdapterError::EndpointResolutionFailure &&
               runtime->startCalls == 0U,
           "Hysteria adapter discarded its hostname and started on 0.0.0.0");
}

void standbyLifecycleIsCapabilityGatedAndKeepsAnActivePathOnFailure()
{
    const auto runtime = std::make_shared<FakeRuntime>();
    Hysteria2Adapter adapter(runtime);
    expect(!adapter.supportsStandby() &&
               adapter.createStandby(candidate(), configuration()).error == VpnAdapterError::BackendUnavailable,
           "legacy Hysteria runtime advertised a reserve");
    runtime->standbyEnabled = true;
    expect(adapter.agentManagedProtectionAvailable() && adapter.capacity() == 2U &&
               adapter.create(candidate(), configuration()).created(), "typed active start failed");
    runtime->failStandby = true;
    expect(!adapter.createStandby(candidate(), configuration()).created() &&
               runtime->active && runtime->stopAllCalls == 0U,
           "failed Hysteria reserve tore down the active runtime");
    runtime->failStandby = false;
    expect(adapter.createStandby(candidate(), configuration()).created() &&
               runtime->standbyCalls == 2U, "typed standby start did not reach runtime");
    const devour::agent::VpnStandbyProbeContext context;
    expect(adapter.armStandbyReadiness(73U, context).succeeded() &&
               adapter.promoteStandby(73U).succeeded() && adapter.suspendActive(73U).succeeded() &&
               adapter.resumeActive(73U).succeeded() && runtime->armCalls == 1U &&
               runtime->promoteCalls == 1U && runtime->suspendCalls == 1U && runtime->resumeCalls == 1U &&
               runtime->lastLifecycleHandle == 73U, "Hysteria lifecycle lost its exact handle");
}

#ifdef _WIN32
void managedRendererHasFixedReserveIdentityAndNoEngineRoutes()
{
    auto parsed = devour::agent::parseHysteria2Configuration(configuration(true));
    expect(parsed.parsed(), "managed renderer fixture did not parse");
    const auto& slot = devour::agent::windowsUserspaceSlotIdentity(
        devour::agent::ProtocolEngineKind::Hysteria2, devour::agent::WindowsUserspaceSlot::Reserve);
    const std::string username(32U, 'a');
    const SecretBytes password(std::vector<std::uint8_t>(64U, 'b'));
    const auto rendered = devour::agent::renderWindowsManagedHysteria2ClientYaml(
        *parsed.configuration, slot, {49193U, username, password.bytes()});
    const std::string yaml(rendered.bytes().begin(), rendered.bytes().end());
    expect(yaml.find("name: \"DevourHy2S1\"") != std::string::npos &&
               yaml.find("skipWindowsFirewall: true\n") != std::string::npos &&
               yaml.find("ipv4: 100.100.100.109/30") != std::string::npos &&
               yaml.find("http:\n  listen: \"127.0.0.1:49193\"") != std::string::npos &&
               yaml.find("username: \"" + username + "\"") != std::string::npos &&
               yaml.find("  password: \"") != std::string::npos &&
               yaml.find("pinSHA256: 44444444") != std::string::npos &&
               yaml.find("  route:") == std::string::npos && yaml.find("strict:") == std::string::npos &&
               yaml.find("bindInterface:") == std::string::npos && yaml.find("socks5:") == std::string::npos,
           "managed Hy2 renderer owns routes or lost its fixed authenticated private proxy");
}
#endif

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
            .supportedProtocols = {"wg_adaptive", "hy2_xray"},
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
        // starts. Check both server-produced WireGuard anchors and Hysteria2.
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
    const std::uint32_t patch = 51U)
{
    devour::profile::ManifestTrustPolicy policy{
        .expectedDeviceId = "22222222-2222-4222-8222-222222222222",
        .expectedRecipientKeyId = fixtureRecipient().identity.keyId,
        .currentClientVersion = {0U, 3U, patch},
        .supportedProtocols = {"wg_adaptive", "hy2_xray"},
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

void serverIssuedProfileReachesHysteriaEngineWithChosenExit()
{
    FixtureVersionStore versions;
    const FixtureClock clock;
    auto trust = fixtureTrust(versions, clock);
    auto accepted = trust.accept(ServerIssuedHysteria2Profile);
    expect(accepted.accepted() && accepted.manifest->candidates.size() == 3U,
           "real server-issued signed Hysteria manifest was not accepted");
    FixtureAgent agent;
    devour::client::ProfileActivationBridge bridge(agent);
    expect(bridge.stage(std::move(*accepted.manifest)).activated() &&
               agent.staged.has_value() && agent.staged->expectedExitRegion == "de",
           "chosen device exit was lost between signed manifest and agent");
    const auto found = std::ranges::find(
        agent.staged->candidates, std::string("hy2_xray"),
        &AgentProfileCandidate::protocol);
    expect(found != agent.staged->candidates.end(),
           "real executable Hysteria protocol was lost during activation");
    const auto recipient = fixtureRecipient();
    auto opened = devour::agent::openCredentialEnvelope(
        recipient, devour::agent::credentialEnvelopeContext(*agent.staged, *found),
        found->encryptedConfiguration);
    expect(opened.opened(), "real server Hysteria envelope did not authenticate");

    const auto runtime = std::make_shared<FakeRuntime>();
    const auto adapter = std::make_shared<Hysteria2Adapter>(runtime);
    const devour::agent::VpnAdapterRegistry registry({
        {devour::agent::ProtocolEngineKind::Hysteria2, adapter},
    });
    expect(registry.adapterFor(found->protocol) == adapter &&
               registry.adapterFor(found->protocol)->create(
                   *found, std::move(*opened.plaintext)).created(),
           "server profile was not dispatched to registered Hysteria engine");
    expect(runtime->receivedCandidate == "77777777-7777-4777-8777-777777777777" &&
               runtime->receivedEndpoint.address.family ==
                   devour::agent::WireGuardAddressFamily::Ipv4 &&
               runtime->receivedEndpoint.address.bytes[0] == 203U &&
               runtime->receivedEndpoint.address.bytes[3] == 7U &&
               runtime->receivedEndpoint.port == 36712U &&
               runtime->receivedMtu == 1500U,
           "Hysteria ENTRY listener was replaced with chosen exit metadata");
    const std::string yaml(runtime->receivedYaml.begin(), runtime->receivedYaml.end());
    expect(yaml.find("server: 203.0.113.7:36712\n") != std::string::npos &&
               yaml.find("auth: \"app_test_3@hy2:fixture-token\"\n") != std::string::npos &&
               yaml.find("sni: \"www.example.com\"\n") != std::string::npos &&
               // Our pinned server: the engine tries without the decoy name first.
               yaml.find("devourDeferSni: true\n") != std::string::npos &&
               yaml.find("pinSHA256: 44444444444444444444444444444444"
                         "44444444444444444444444444444444\n") != std::string::npos &&
               yaml.find("name: \"DevourHy2\"\n") != std::string::npos,
           "server profile lost ENTRY endpoint, userpass, TLS pin, or full tunnel");
#ifdef _WIN32
    expect(yaml.find("skipWindowsFirewall: true\n") != std::string::npos &&
        yaml.find("  route:") == std::string::npos && yaml.find("strict:") == std::string::npos,
        "Windows server profile escaped the managed route/firewall boundary");
#else
    expect(yaml.find("skipWindowsFirewall: false\n") != std::string::npos &&
        yaml.find("strict: true\n") != std::string::npos &&
        yaml.find("ipv4: [\"0.0.0.0/0\"]\n") != std::string::npos &&
        yaml.find("ipv6: [\"::/0\"]\n") != std::string::npos,
        "portable server profile lost its full-tunnel route contract");
#endif

    // The EXIT is authenticated by HPKE along with the candidate's ENTRY and
    // protocol. Neither the app nor the agent can relabel this credential.
    agent.staged->expectedExitRegion = "us";
    const auto wrongExit = devour::agent::openCredentialEnvelope(
        recipient, devour::agent::credentialEnvelopeContext(*agent.staged, *found),
        found->encryptedConfiguration);
    expect(!wrongExit.opened() && runtime->startCalls == 1U,
           "server credential could be relabelled to a different chosen exit");

    FixtureVersionStore oldVersions;
    auto oldTrust = fixtureTrust(oldVersions, clock, 50U);
    expect(oldTrust.accept(ServerIssuedHysteria2Profile).error ==
               devour::profile::ManifestError::ClientTooOld && oldVersions.calls == 0U,
           "Hysteria minimum 0.3.51 gate admitted the previous client release");
}


} // namespace

#ifdef _WIN32
// An IPv6 entry address only describes the transport to the listener. Neither
// the current manifest nor the typed payload attests IPv6 egress. Keep IPv6
// captured by the protected TUN, but refuse it before the local TCP accept.
void windowsDefaultsToIpv4OnlyBeforeLocalAccept()
{
    using namespace devour::agent;
    for (const bool serviceIssued : {false, true}) {
        for (const bool ipv6Entry : {false, true}) {
            auto parsed = parseHysteria2Configuration(configuration());
            expect(parsed.parsed(), "IPv4-only fixture did not parse");
            parsed.configuration->serviceIssued = serviceIssued;
            if (ipv6Entry) {
                auto& entry = parsed.configuration->endpoint.address.address;
                entry = {.family = WireGuardAddressFamily::Ipv6,
                    .bytes = {0x20U, 0x01U, 0x0dU, 0xb8U, 0U, 0U, 0U, 0U,
                              0U, 0U, 0U, 0U, 0U, 0U, 0U, 1U}};
            }
            const auto check = [](const SecretBytes& rendered) {
                const std::string yaml(rendered.bytes().begin(), rendered.bytes().end());
                constexpr std::string_view policy = "  devourIPv4Only: true\n";
                const auto offset = yaml.find(policy);
                expect(offset != std::string::npos &&
                    yaml.find(policy, offset + policy.size()) == std::string::npos,
                    "Hy2 offers local IPv6 acceptance without attested IPv6 exit egress");
                expect(yaml.find("    ipv6: ") != std::string::npos,
                    "IPv4-only refusal removed the protected IPv6 sink address");
            };
            const std::string username(32U, 'a');
            const std::vector<std::uint8_t> password(64U, 'b');
            for (const auto slot : {WindowsUserspaceSlot::Primary, WindowsUserspaceSlot::Reserve}) {
                check(renderWindowsManagedHysteria2ClientYaml(*parsed.configuration,
                    windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, slot),
                    {49193U, username, password}));
            }
        }
    }
}
#endif

int main()
{
#ifdef _WIN32
    windowsDefaultsToIpv4OnlyBeforeLocalAccept();
#endif
#ifndef _WIN32
    rendersStrictPinnedFullTunnel();
    lanModeAddsOnlyCanonicalBypasses();
#else
    windowsRejectsLegacyAutoRouteAndFirewallRenderer();
#endif
    adapterRoutesAllServerCodes();
    rejectsProtocolConfusionAndBinaryCredentials();
    rawAuthReachesTheRuntimeWithoutManagedUsernameOrPrefix();
    deferredSniOnlyForServicePinnedProfiles();
    refusesUnresolvedHostnameBeforeStartingAnEngine();
    standbyLifecycleIsCapabilityGatedAndKeepsAnActivePathOnFailure();
#ifdef _WIN32
    managedRendererHasFixedReserveIdentityAndNoEngineRoutes();
#endif
    serverIssuedProfileReachesHysteriaEngineWithChosenExit();
    std::cout << "PASS: Hysteria2 typed renderer and adapter\n";
    return EXIT_SUCCESS;
}
