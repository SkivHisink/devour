#include "agent/linux/LinuxXrayRealityRuntime.h"
#include "agent/XrayRealityClientConfig.h"
#include "agent/linux/LinuxConnectProtection.h"
#include "agent/linux/LinuxReadinessAdmission.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using namespace devour::agent;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

WireGuardIpAddress ipv4(const std::array<std::uint8_t, 4U>& bytes)
{
    WireGuardIpAddress result{.family = WireGuardAddressFamily::Ipv4};
    std::copy(bytes.begin(), bytes.end(), result.bytes.begin());
    return result;
}

XrayRealityConfiguration xrayConfiguration()
{
    XrayRealityConfiguration result{
        .endpoint = {
            .address = {.port = 443U},
            .hostname = "vpn.example.com",
        },
        .serverName = "cdn.example.com",
        .shortIdBytes = 4U,
        .fingerprint = XrayRealityFingerprint::Chrome,
        .flow = XrayRealityFlow::Vision,
        .mtu = 1500U,
    };
    result.userId = {
        0x11U, 0x11U, 0x11U, 0x11U, 0x11U, 0x11U, 0x41U, 0x11U,
        0x81U, 0x11U, 0x11U, 0x11U, 0x11U, 0x11U, 0x11U, 0x11U,
    };
    result.realityPublicKey.fill(0x22U);
    result.shortId = {0x33U, 0x44U, 0x55U, 0x66U};
    return result;
}

LinuxXrayRealityRuntimeConfiguration runtimeConfiguration()
{
    return {
        .executablePath = "/usr/libexec/devour/engines/xray/xray",
        .expectedSha256 = std::string(64U, 'a'),
    };
}

class FakeEndpointUnderlay final : public ILinuxXrayEndpointUnderlayApi {
public:
    std::optional<LinuxXrayEndpointUnderlay> resolve(
        const ProtocolEndpoint& endpoint) noexcept override
    {
        ++calls;
        received = endpoint;
        return result;
    }

    std::optional<LinuxXrayEndpointUnderlay> result{
        LinuxXrayEndpointUnderlay{
            .endpoint = {
                .address = ipv4({203U, 0U, 113U, 9U}),
                .port = 443U,
            },
            .interfaceName = "eth0",
            .interfaceIndex = 2U,
        }};
    std::optional<ProtocolEndpoint> received;
    int calls{0};
};

class FakeProcess final : public ILinuxUserspaceProcessApi {
public:
    std::optional<LinuxUserspaceProcessStart> start(
        const LinuxUserspaceProcessConfiguration& configuration,
        devour::profile::SecretBytes secretConfiguration) override
    {
        ++startCalls;
        sawPolicy = configuration.arguments == std::vector<std::string>{
                "run", "-config=/proc/self/fd/3", "-format=json"} &&
            configuration.readyLogMarkers ==
                std::vector<std::string>{"Xray 26.3.27 started"} &&
            !configuration.readyImpliesAuthenticated &&
            configuration.authenticatedLogMessage ==
                XrayEntryProbeAliveMessage;
        rendered.assign(
            secretConfiguration.bytes().begin(),
            secretConfiguration.bytes().end());
        alternateRoutedThroughEntry = rendered.find("\"listen\":\"/tmp/devour-xray-") != std::string::npos &&
            rendered.find("\"protocol\":\"http\",\"settings\":{\"allowTransparent\":false}") != std::string::npos &&
            rendered.find("\"inboundTag\":[\"devour-readiness\"],\"outboundTag\":\"devour-readiness-tls\"") != std::string::npos &&
            rendered.find("\"redirect\":\"cp.cloudflare.com:443\"") != std::string::npos &&
            rendered.find("\"proxySettings\":{\"tag\":\"devour-reality\"}") != std::string::npos &&
            rendered.find("\"security\":\"tls\",\"tlsSettings\":{\"serverName\":\"cp.cloudflare.com\"") != std::string::npos;
        active = true;
        return LinuxUserspaceProcessStart{.token = 91U};
    }

    bool stop(const std::uint64_t token) noexcept override
    {
        ++stopCalls;
        active = token != 91U;
        return token == 91U;
    }

    bool stopAll() noexcept override
    {
        ++stopAllCalls;
        active = false;
        return true;
    }

    LinuxUserspaceProcessHealth health(
        const std::uint64_t token) noexcept override
    {
        return {
            .alive = active && token == 91U,
            .ready = active && token == 91U,
            .authenticated = active && token == 91U && (probeAlive ||
                (alternateProbeAlive && alternateRoutedThroughEntry)),
            .recentProbeSuccess = probeAlive || alternateProbeAlive,
            .confirmedProbeFailure = confirmedProbeFailure,
        };
    }

    bool active{false};
    // The engine logged its own entry probe response.
    bool probeAlive{false};
    bool confirmedProbeFailure{false};
    bool alternateProbeAlive{false};
    bool alternateRoutedThroughEntry{false};
    bool sawPolicy{false};
    std::string rendered;
    int startCalls{0};
    int stopCalls{0};
    int stopAllCalls{0};
};

class FakeGuard final : public ILinuxUserspaceLeakGuardApi {
public:
    bool install(const LinuxUserspaceTunnelPlan& plan) override
    {
        ++installCalls;
        active = true;
        expected = plan;
        return true;
    }
    bool observe(const LinuxUserspaceTunnelPlan& plan) override
    {
        return active && expected == plan;
    }
    bool remove(const LinuxUserspaceTunnelPlan& plan) override
    {
        ++removeCalls;
        if (expected != plan) {
            return false;
        }
        active = false;
        return true;
    }

    LinuxUserspaceTunnelPlan expected;
    bool active{false};
    int installCalls{0};
    int removeCalls{0};
};

class FakeInterface final : public ILinuxTunnelInterfaceApi {
public:
    std::optional<LinuxTunnelInterfaceSnapshot> observe(
        const std::string& interfaceName) noexcept override
    {
        ++observeCalls;
        if (!present || interfaceName != "rbxr0") {
            return std::nullopt;
        }
        return LinuxTunnelInterfaceSnapshot{
            .interfaceName = interfaceName,
            .interfaceIndex = 42U,
            .mtu = 1500U,
            .up = true,
            .receiveBytes = rx,
            .transmitBytes = tx,
        };
    }
    bool remove(const std::string& interfaceName) noexcept override
    {
        ++removeCalls;
        if (interfaceName != "rbxr0") {
            return false;
        }
        present = false;
        return true;
    }

    bool present{true};
    std::uint64_t rx{0U};
    std::uint64_t tx{0U};
    int observeCalls{0};
    int removeCalls{0};
};

class FakeNetwork final : public ILinuxUserspaceNetworkApi {
public:
    bool apply(const LinuxUserspaceTunnelPlan& plan) override
    {
        ++applyCalls;
        active = true;
        expected = plan;
        return succeeds;
    }
    bool observe(const LinuxUserspaceTunnelPlan& plan) override
    {
        ++observeCalls;
        return succeeds && active && expected == plan;
    }
    bool remove(const LinuxUserspaceTunnelPlan& plan) override
    {
        ++removeCalls;
        if (!succeeds || expected != plan) {
            return false;
        }
        active = false;
        return true;
    }

    LinuxUserspaceTunnelPlan expected;
    bool succeeds{true};
    bool active{false};
    int applyCalls{0};
    int observeCalls{0};
    int removeCalls{0};
};

class FakeJournal final : public ILinuxUserspaceRuntimeJournal {
public:
    LinuxUserspaceRuntimeJournalLoad load() override
    {
        return {.error = LinuxUserspaceRuntimeJournalError::NotFound};
    }
    LinuxUserspaceRuntimeJournalError save(
        const LinuxUserspaceRuntimeJournalRecord& record) override
    {
        ++saveCalls;
        saved = record;
        return LinuxUserspaceRuntimeJournalError::None;
    }
    LinuxUserspaceRuntimeJournalError clear(
        const std::string& guardId) override
    {
        ++clearCalls;
        return guardId == "xray"
            ? LinuxUserspaceRuntimeJournalError::None
            : LinuxUserspaceRuntimeJournalError::InvalidRecord;
    }

    std::optional<LinuxUserspaceRuntimeJournalRecord> saved;
    int saveCalls{0};
    int clearCalls{0};
};

struct Fixture {
    Fixture()
        : endpoint(std::make_shared<FakeEndpointUnderlay>())
        , process(std::make_shared<FakeProcess>())
        , guard(std::make_shared<FakeGuard>())
        , interfaceApi(std::make_shared<FakeInterface>())
        , journal(std::make_shared<FakeJournal>())
        , network(std::make_shared<FakeNetwork>())
        , runtime(
              runtimeConfiguration(), endpoint, process, guard, interfaceApi,
              journal, network)
    {
    }

    std::shared_ptr<FakeEndpointUnderlay> endpoint;
    std::shared_ptr<FakeProcess> process;
    std::shared_ptr<FakeGuard> guard;
    std::shared_ptr<FakeInterface> interfaceApi;
    std::shared_ptr<FakeJournal> journal;
    std::shared_ptr<FakeNetwork> network;
    LinuxXrayRealityRuntime runtime;
};

void lifecycleUsesHostNetworkAndHonestAuthentication()
{
    Fixture fixture;
    expect(
        isValidWireGuardEndpointAddress(
            fixture.endpoint->result->endpoint.address),
        "test endpoint rejected");
    expect(
        isCanonicalWireGuardEndpointHostname("cdn.example.com"),
        "test SNI rejected");
    const auto started = fixture.runtime.start(
        "11111111-1111-4111-8111-111111111111", xrayConfiguration());
    expect(
        started.created(),
        "Linux Xray runtime did not start, error=" +
            std::to_string(static_cast<int>(started.error)));
    expect(
        fixture.process->sawPolicy &&
            fixture.process->rendered.find("\"name\":\"rbxr0\"") !=
                std::string::npos &&
            fixture.process->rendered.find("\"interface\":\"eth0\"") !=
                std::string::npos &&
            fixture.process->rendered.find(
                "\"mark\":" +
                std::to_string(LinuxXrayRealityFirewallMark)) !=
                std::string::npos,
        "Linux Xray process policy was not rendered exactly");
    expect(
        fixture.process->rendered.find(
            "\"observatory\":{\"subjectSelector\":[\"devour-reality\"],"
            "\"probeURL\":\"https://www.gstatic.com/generate_204\","
            "\"probeInterval\":\"30s\",\"enableConcurrency\":false}") !=
                std::string::npos,
        "Linux Xray did not render its entry-only probe");
    expect(
        fixture.guard->installCalls == 1 &&
            fixture.network->applyCalls == 1 &&
            fixture.journal->saveCalls == 5 &&
            fixture.journal->saved->phase ==
                LinuxUserspaceRuntimePhase::Verified && !fixture.process->alternateRoutedThroughEntry,
        "Linux Xray transaction omitted a protected phase");

    const auto startupHealth = fixture.runtime.health(started.handle);
    expect(
        startupHealth.engineHealthy && !startupHealth.nativeAuthenticated &&
            !startupHealth.rxObserved && !startupHealth.hardFailure,
        "Xray startup readiness was falsely treated as authentication");
    // An idle tunnel has no TUN traffic; the engine's own entry probe
    // response alone authenticates it.
    fixture.process->probeAlive = true;
    const auto probeHealth = fixture.runtime.health(started.handle);
    expect(
        probeHealth.engineHealthy && probeHealth.nativeAuthenticated &&
            !probeHealth.rxObserved && !probeHealth.hardFailure,
        "Xray entry probe response did not authenticate an idle tunnel");
    fixture.process->probeAlive = false;
    fixture.interfaceApi->rx = 12U;
    fixture.interfaceApi->tx = 34U;
    const auto trafficHealth = fixture.runtime.health(started.handle);
    expect(
        trafficHealth.engineHealthy && !trafficHealth.nativeAuthenticated &&
            trafficHealth.rxObserved && trafficHealth.rxBytes == 12U &&
            trafficHealth.txBytes == 34U,
        "Xray TUN counters masked the missing entry authentication evidence");

    expect(
        fixture.runtime.stop(started.handle).succeeded() &&
            fixture.network->removeCalls == 1 &&
            fixture.process->stopCalls == 1 &&
            fixture.interfaceApi->removeCalls == 1 &&
            fixture.guard->removeCalls == 0 &&
            fixture.journal->clearCalls == 0,
        "Linux Xray cleanup did not retain protection while reclaiming its engine");
    expect(fixture.runtime.releaseProtection().succeeded() &&
               fixture.guard->removeCalls == 1 && fixture.journal->clearCalls == 1,
           "Linux Xray explicit release did not reclaim retained protection");
}

void ownedOrMissingUnderlayFailsBeforeGuard()
{
    Fixture fixture;
    fixture.endpoint->result->interfaceName = "rbxr0";
    const auto rejected = fixture.runtime.start(
        "11111111-1111-4111-8111-111111111111", xrayConfiguration());
    expect(
        rejected.error == VpnAdapterError::EndpointResolutionFailure &&
            fixture.guard->installCalls == 0 &&
            fixture.process->startCalls == 0,
        "owned Xray TUN was accepted as an underlay");
}

void shadowsocksFailsBeforeResolutionOrNativeEffects()
{
    Fixture fixture;
    XrayRealityConfiguration configuration{
        .endpoint = {
            .address = {.port = 443U},
            .hostname = "vpn.example.com",
        },
        .mtu = 1500U,
        .entryProtocol = XrayEntryProtocol::Shadowsocks,
        .tls = false,
        .password = devour::profile::SecretBytes(
            std::vector<std::uint8_t>{'t', 'e', 's', 't'}),
    };
    expect(isValidXrayEntryConfiguration(configuration),
           "Shadowsocks rejection fixture is not valid");
    const auto rejected = fixture.runtime.start(
        "11111111-1111-4111-8111-111111111111", std::move(configuration));
    expect(rejected.error == VpnAdapterError::InvalidConfiguration &&
               fixture.endpoint->calls == 0 &&
               fixture.process->startCalls == 0 && fixture.process->stopCalls == 0 &&
               fixture.process->stopAllCalls == 0 &&
               fixture.guard->installCalls == 0 && fixture.guard->removeCalls == 0 &&
               fixture.interfaceApi->observeCalls == 0 && fixture.interfaceApi->removeCalls == 0 &&
               fixture.network->applyCalls == 0 && fixture.network->observeCalls == 0 &&
               fixture.network->removeCalls == 0 &&
               fixture.journal->saveCalls == 0 && fixture.journal->clearCalls == 0 &&
               fixture.runtime.instances().empty(),
           "Linux Shadowsocks rejection performed endpoint or native side effects");
}

void openXrayAcceptsIndependentResponseWhenObservatoryFails()
{
    Fixture fixture;
    const LinuxConnectProtection protection(false);
    const auto admission = std::make_shared<LinuxReadinessAdmission>();
    const LinuxReadinessAdmission::Scope bindReadiness(admission);
    const auto started = fixture.runtime.start(
        "11111111-1111-4111-8111-111111111111", xrayConfiguration());
    expect(started.created() && fixture.guard->installCalls == 0 && !admission->ready(),
        "open Xray readiness fixture failed to establish an unproven instance");
    const auto pending = fixture.runtime.health(started.handle);
    expect(pending.engineHealthy && !pending.nativeAuthenticated && !pending.hardFailure,
        "Xray startup was accepted without a working exit");

    fixture.interfaceApi->tx += 1200U;
    fixture.interfaceApi->rx += 1500U;
    expect(!fixture.runtime.health(started.handle).nativeAuthenticated && !admission->ready() &&
            fixture.network->applyCalls == 0,
        "unattributed traffic was accepted as Xray readiness");
    fixture.process->alternateProbeAlive = true;
    const auto working = fixture.runtime.health(started.handle);
    expect(working.engineHealthy && working.nativeAuthenticated && !working.hardFailure &&
            admission->ready() && !admission->expire() && fixture.network->applyCalls == 1,
        "open Xray kept waiting for its observatory URL after an independent authenticated response");
    fixture.process->probeAlive = true;
    fixture.process->alternateProbeAlive = false;
    fixture.process->confirmedProbeFailure = true;
    const auto outage = fixture.runtime.health(started.handle);
    expect(outage.engineHealthy && outage.nativeAuthenticated && !outage.hardFailure &&
            outage.confirmedEgressFailure && fixture.network->applyCalls == 1 &&
            fixture.network->removeCalls == 0,
        "confirmed remote outage was lost or changed native network ownership");

    Fixture timedOut;
    const auto expired = std::make_shared<LinuxReadinessAdmission>();
    const LinuxReadinessAdmission::Scope bindExpired(expired);
    const auto late = timedOut.runtime.start(
        "11111111-1111-4111-8111-111111111111", xrayConfiguration());
    expect(late.created() && expired->expire(), "Xray deadline did not claim the pending instance");
    timedOut.process->alternateProbeAlive = true;
    expect(timedOut.runtime.health(late.handle).hardFailure && !expired->ready() &&
            timedOut.network->applyCalls == 0,
        "an independent Xray response published routes after readiness expired");
}

} // namespace

int main()
{
    try {
        expect(
            isValidLinuxXrayRealityRuntimeConfiguration(
                runtimeConfiguration()),
            "valid Linux Xray runtime configuration rejected");
        lifecycleUsesHostNetworkAndHonestAuthentication();
        openXrayAcceptsIndependentResponseWhenObservatoryFails();
        ownedOrMissingUnderlayFailsBeforeGuard();
        shadowsocksFailsBeforeResolutionOrNativeEffects();
    } catch (const std::exception& error) {
        std::cerr << "Linux Xray/Reality runtime test failed: "
                  << error.what() << '\n';
        return 1;
    }
    std::cout << "Linux Xray/Reality runtime tests passed\n";
    return 0;
}
