#include "agent/linux/LinuxOpenVpnRuntime.h"
#include "agent/linux/LinuxOpenVpnLogReadiness.h"

#include <algorithm>
#include <array>
#include <cstdint>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace {

using namespace devour::agent;
using devour::profile::SecretBytes;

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

SecretBytes secret(const std::string_view value)
{
    return SecretBytes(std::vector<std::uint8_t>(value.begin(), value.end()));
}

OpenVpnConfiguration openVpnConfiguration(
    const OpenVpnTransport transport = OpenVpnTransport::Udp)
{
    constexpr std::string_view certificate =
        "-----BEGIN CERTIFICATE-----\n"
        "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n"
        "-----END CERTIFICATE-----\n";
    constexpr std::string_view key =
        "-----BEGIN PRIVATE KEY-----\n"
        "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n"
        "-----END PRIVATE KEY-----\n";
    OpenVpnConfiguration result;
    result.endpoint.address.port = 1194U;
    result.endpoint.hostname = "vpn.example.net";
    result.transport = transport;
    result.caCertificatePem = secret(certificate);
    result.clientCertificatePem = secret(certificate);
    result.clientPrivateKeyPem = secret(key);
    result.username = "client-123";
    result.password = secret("printable-secret");
    result.serverName = "vpn.example.net";
    result.mtu = 1400U;
    return result;
}

LinuxOpenVpnRuntimeConfiguration runtimeConfiguration()
{
    return {
        .executablePath = "/usr/libexec/devour/engines/openvpn/openvpn",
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
                .address = ipv4({203U, 0U, 113U, 19U}),
                .port = 1194U,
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
        SecretBytes secretConfiguration) override
    {
        ++startCalls;
        sawPolicy = configuration.arguments ==
                std::vector<std::string>{"--config", "/proc/self/fd/3"} &&
            configuration.readyLogMarkers.empty() &&
            configuration.readyLogFormat == LinuxUserspaceReadyLogFormat::OpenVpnMachineReadable &&
            configuration.readyImpliesAuthenticated;
        rendered.assign(
            secretConfiguration.bytes().begin(),
            secretConfiguration.bytes().end());
        active = true;
        return LinuxUserspaceProcessStart{.token = 73U};
    }

    bool stop(const std::uint64_t token) noexcept override
    {
        ++stopCalls;
        if (token != 73U) {
            return false;
        }
        active = false;
        return true;
    }

    bool stopAll() noexcept override
    {
        active = false;
        return true;
    }

    LinuxUserspaceProcessHealth health(
        const std::uint64_t token) noexcept override
    {
        const bool healthy = active && token == 73U;
        return {
            .alive = healthy,
            .ready = healthy,
            .authenticated = healthy,
        };
    }

    bool active{false};
    bool sawPolicy{false};
    std::string rendered;
    int startCalls{0};
    int stopCalls{0};
};

class FakeGuard final : public ILinuxUserspaceLeakGuardApi {
public:
    bool install(const LinuxUserspaceTunnelPlan& plan) override
    {
        ++installCalls;
        expected = plan;
        active = true;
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
        if (!present || interfaceName != LinuxOpenVpnTunnelInterfaceName) {
            return std::nullopt;
        }
        return LinuxTunnelInterfaceSnapshot{
            .interfaceName = interfaceName,
            .interfaceIndex = 51U,
            .mtu = 1400U,
            .up = true,
            .receiveBytes = 41U,
            .transmitBytes = 37U,
        };
    }
    bool remove(const std::string& interfaceName) noexcept override
    {
        ++removeCalls;
        if (interfaceName != LinuxOpenVpnTunnelInterfaceName) {
            return false;
        }
        present = false;
        return true;
    }

    bool present{true};
    int removeCalls{0};
};

class FakeNetwork final : public ILinuxUserspaceNetworkApi {
public:
    bool apply(const LinuxUserspaceTunnelPlan& plan) override
    {
        ++applyCalls;
        expected = plan;
        active = true;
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
    int applyCalls{0};
    int removeCalls{0};
};

class FakeJournal final : public ILinuxUserspaceRuntimeJournal {
public:
    LinuxUserspaceRuntimeJournalLoad load() override
    {
        return {
            .records = {},
            .error = LinuxUserspaceRuntimeJournalError::NotFound,
        };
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
        return guardId == "openvpn"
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
    LinuxOpenVpnRuntime runtime;
};

void lifecycleIsHostProtectedAndAuthenticated()
{
    Fixture fixture;
    const auto started = fixture.runtime.start(
        "11111111-1111-4111-8111-111111111111", openVpnConfiguration());
    expect(started.created(), "Linux OpenVPN runtime did not start");
    expect(
        fixture.process->sawPolicy &&
            fixture.process->rendered.find("dev rbov0\n") !=
                std::string::npos &&
            fixture.process->rendered.find("mark 51803\n") !=
                std::string::npos &&
            fixture.process->rendered.find("disable-dco\n") !=
                std::string::npos &&
            fixture.process->rendered.find("script-security 0\n") !=
                std::string::npos &&
            fixture.process->rendered.find("machine-readable-output\n") !=
                std::string::npos &&
            fixture.process->rendered.find("dev-node") ==
                std::string::npos &&
            fixture.process->rendered.find("route 203.0.113.19") ==
                std::string::npos,
        "Linux OpenVPN protected renderer was not exact");
    expect(
        fixture.guard->expected.guardId == "openvpn" &&
            fixture.guard->expected.interfaceName == "rbov0" &&
            fixture.guard->expected.transport ==
                LinuxUserspaceEndpointTransport::Udp &&
            fixture.network->applyCalls == 1 &&
            fixture.journal->saveCalls == 5,
        "Linux OpenVPN transaction omitted a protected phase");
    const auto health = fixture.runtime.health(started.handle);
    expect(
        health.engineHealthy && health.nativeAuthenticated &&
            health.rxObserved && !health.hardFailure &&
            health.rxBytes == 41U && health.txBytes == 37U,
        "Linux OpenVPN health lost native authentication or traffic");
    expect(
        fixture.runtime.stop(started.handle).succeeded() &&
            fixture.network->removeCalls == 1 &&
            fixture.process->stopCalls == 1 &&
            fixture.interfaceApi->removeCalls == 1 &&
            fixture.guard->removeCalls == 0 &&
            fixture.journal->clearCalls == 0,
        "Linux OpenVPN cleanup did not retain protection while reclaiming its engine");
    expect(fixture.runtime.releaseProtection().succeeded() &&
               fixture.guard->removeCalls == 1 && fixture.journal->clearCalls == 1,
           "Linux OpenVPN explicit release did not reclaim retained protection");
}

void readinessRequiresAnExactCompleteEngineRecord()
{
    LinuxOpenVpnLogReadiness readiness;
    constexpr std::string_view ready = "1786200000.000123 1 Initialization Sequence Completed";
    for (const auto line : {
             "1786200000.000123 1 VERIFY OK: depth=0, CN=Initialization Sequence Completed\n",
             "1786200000.000123 1 Initialization Sequence Completed With Errors\n",
             "1786200000.000123 1 Initialization Sequence Completed \n",
             "1786200000.000123 2 Initialization Sequence Completed\n",
             "1786200000.123 1 Initialization Sequence Completed\n",
             "Initialization Sequence Completed\n"}) {
        readiness.consumeChunk(line);
        expect(!readiness.ready(), "non-readiness log record satisfied OpenVPN readiness");
    }
    readiness.consumeChunk(std::string(4096U, 'x'));
    readiness.consumeChunk(ready);
    readiness.consumeChunk("\n");
    expect(!readiness.ready(), "overlong log record was reparsed as a valid suffix");

    readiness.consumeChunk(ready.substr(0U, 31U));
    readiness.consumeChunk(ready.substr(31U));
    expect(!readiness.ready(), "unterminated log record satisfied OpenVPN readiness");
    readiness.consumeChunk("\n");
    expect(readiness.ready(), "exact OpenVPN record split across reads was rejected");
}

void tcpAndOwnedUnderlayAreBound()
{
    Fixture tcpFixture;
    const auto tcp = tcpFixture.runtime.start(
        "22222222-2222-4222-8222-222222222222",
        openVpnConfiguration(OpenVpnTransport::TcpTls));
    expect(
        tcp.created() && tcpFixture.guard->expected.transport ==
            LinuxUserspaceEndpointTransport::Tcp,
        "OpenVPN TCP/TLS transport did not reach the TCP guard");

    Fixture rejectedFixture;
    rejectedFixture.endpoint->result->interfaceName = "rbov0";
    const auto rejected = rejectedFixture.runtime.start(
        "33333333-3333-4333-8333-333333333333",
        openVpnConfiguration());
    expect(
        rejected.error == VpnAdapterError::EndpointResolutionFailure &&
            rejectedFixture.guard->installCalls == 0 &&
            rejectedFixture.process->startCalls == 0,
        "managed OpenVPN TUN was accepted as an underlay");
}

} // namespace

int main()
{
    try {
        expect(
            isValidLinuxOpenVpnRuntimeConfiguration(runtimeConfiguration()),
            "valid Linux OpenVPN runtime configuration rejected");
        readinessRequiresAnExactCompleteEngineRecord();
        lifecycleIsHostProtectedAndAuthenticated();
        tcpAndOwnedUnderlayAreBound();
    } catch (const std::exception& error) {
        std::cerr << "Linux OpenVPN runtime test failed: "
                  << error.what() << '\n';
        return 1;
    }
    std::cout << "Linux OpenVPN runtime tests passed\n";
    return 0;
}
