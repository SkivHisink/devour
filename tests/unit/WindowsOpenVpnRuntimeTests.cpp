#include "agent/windows/WindowsOpenVpnRuntime.h"

#ifdef _WIN32

#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsUserspaceRuntimeSupport.h"
#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <chrono>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <memory>
#include <optional>
#include <ranges>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

namespace {

using namespace devour::agent;
using devour::profile::SecretBytes;

void expect(const bool condition, const std::string_view message)
{
    if (!condition) {
        std::cerr << "FAIL: " << message << '\n';
        std::exit(EXIT_FAILURE);
    }
}

struct TestEngineBundle {
    std::filesystem::path directory;
    WindowsOpenVpnRuntimeConfiguration configuration;

    TestEngineBundle()
    {
        const auto image = currentProcessImagePath();
        expect(image.has_value(), "test image path unavailable");
        directory = std::filesystem::temp_directory_path() /
            ("devour-openvpn-runtime-test-" +
             std::to_string(GetCurrentProcessId()));
        std::filesystem::create_directories(directory);
        const std::array<const wchar_t*, 5U> files{
            L"openvpn.exe", L"libcrypto-3-x64.dll",
            L"libssl-3-x64.dll", L"libpkcs11-helper-1.dll",
            L"vcruntime140.dll",
        };
        std::array<std::string, 5U> hashes;
        for (std::size_t index = 0U; index < files.size(); ++index) {
            const auto path = directory / files[index];
            std::filesystem::copy_file(
                *image, path,
                std::filesystem::copy_options::overwrite_existing);
            const auto hash = fileSha256(path);
            expect(hash.has_value(), "test engine hash unavailable");
            hashes[index] = *hash;
        }
        std::array<std::uint8_t, 16U> adapterGuid{};
        adapterGuid[0] = 0x71U;
        configuration.executablePath = directory / L"openvpn.exe";
        configuration.expectedSha256 = hashes[0];
        configuration.expectedLibCryptoSha256 = hashes[1];
        configuration.expectedLibSslSha256 = hashes[2];
        configuration.expectedPkcs11HelperSha256 = hashes[3];
        configuration.expectedVcRuntimeSha256 = hashes[4];
        configuration.adapterGuid = adapterGuid;
        configuration.excludedAdapterGuids.push_back(adapterGuid);
    }

    ~TestEngineBundle()
    {
        std::error_code ignored;
        std::filesystem::remove_all(directory, ignored);
    }
};

WireGuardIpAddress endpointAddress()
{
    WireGuardIpAddress value;
    value.family = WireGuardAddressFamily::Ipv4;
    value.bytes[0] = 203U;
    value.bytes[1] = 0U;
    value.bytes[2] = 113U;
    value.bytes[3] = 19U;
    return value;
}

WireGuardIpPrefix tunnelAddress()
{
    WireGuardIpPrefix value;
    value.address.family = WireGuardAddressFamily::Ipv4;
    value.address.bytes[0] = 10U;
    value.address.bytes[1] = 8U;
    value.address.bytes[2] = 0U;
    value.address.bytes[3] = 2U;
    value.prefixLength = 24U;
    return value;
}

OpenVpnConfiguration openVpnConfiguration()
{
    constexpr std::string_view certificate =
        "-----BEGIN CERTIFICATE-----\n"
        "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n"
        "-----END CERTIFICATE-----\n";
    constexpr std::string_view key =
        "-----BEGIN PRIVATE KEY-----\n"
        "QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVo=\n"
        "-----END PRIVATE KEY-----\n";
    const auto secret = [](const std::string_view value) {
        return SecretBytes(std::vector<std::uint8_t>(
            value.begin(), value.end()));
    };
    OpenVpnConfiguration value;
    value.endpoint.address.address = endpointAddress();
    value.endpoint.address.port = 1194U;
    value.transport = OpenVpnTransport::Udp;
    value.caCertificatePem = secret(certificate);
    value.clientCertificatePem = secret(certificate);
    value.clientPrivateKeyPem = secret(key);
    value.username = "client-123";
    value.password = secret("printable-secret");
    value.serverName = "vpn.example.net";
    value.mtu = 1400U;
    return value;
}

std::vector<WireGuardIpPrefix> lanNetworks()
{
    auto value = tunnelAddress();
    value.address.bytes[1] = 90U;
    value.address.bytes[3] = 0U;
    return {value};
}

OpenVpnConfiguration localOpenVpnConfiguration()
{
    auto result = openVpnConfiguration();
    result.localImportPolicy = OpenVpnLocalImportPolicy{.remoteEndpoints = {result.endpoint}};
    return result;
}

WindowsLanUnderlayRoute underlayRoute(const WireGuardEndpoint& endpoint)
{
    auto source = endpointAddress();
    source.bytes = {192U, 0U, 2U, 10U};
    auto gateway = source;
    gateway.bytes[3] = 1U;
    return {9U, endpoint.address, source, gateway, 0x5242U};
}

class FakeLeakGuard final : public IWindowsWireGuardLeakGuard {
public:
    explicit FakeLeakGuard(std::vector<std::string>& events)
        : events_(events) {}

    bool install(const std::uint64_t luid,
                 const WireGuardEndpoint&) override
    {
        events_.push_back(luid == WindowsOpenVpnBootstrapLuid
            ? "guard+bootstrap" : "guard+real");
        if (failInstall) {
            return false;
        }
        if (std::ranges::find(active, luid) == active.end()) {
            active.push_back(luid);
        }
        return true;
    }
    bool install(const std::uint64_t luid, const WireGuardEndpoint& endpoint, const bool endpointTcp) override
    {
        if (luid == WindowsOpenVpnBootstrapLuid) bootstrapTcp = endpointTcp;
        return install(luid, endpoint);
    }
    bool bootstrapTcp{false};
    bool remove(const std::uint64_t luid) noexcept override
    {
        events_.push_back(luid == WindowsOpenVpnBootstrapLuid
            ? "guard-bootstrap" : "guard-real");
        if (failRemove) {
            return false;
        }
        std::erase(active, luid);
        std::erase(lanActive, luid);
        return true;
    }
    bool observe(const std::uint64_t luid,
                 const WireGuardEndpoint&) override
    {
        return std::ranges::find(active, luid) != active.end();
    }
    std::size_t tunnelCount() const noexcept override
    {
        return active.size();
    }
    bool disableGlobalGuard() noexcept override
    {
        events_.push_back("guard-disable");
        ++disableCalls;
        return !failDisable;
    }
    bool installLan(const std::uint64_t luid, const WireGuardEndpoint&,
                    const std::vector<WireGuardIpPrefix>& routes, bool, bool, bool viaPrimary = false) override
    {
        events_.push_back(luid == WindowsOpenVpnLanBootstrapLuid ? "lan-bootstrap+" : "lan-guard+");
        if (failInstall || (!retained.empty() && retained != routes)) return false;
        retained = routes;
        active.push_back(luid);
        lanActive.push_back(luid);
        nestedInstalls.push_back(viaPrimary);
        return true;
    }
    std::optional<std::vector<WireGuardIpPrefix>> retainedLanRoutes() noexcept override
    {
        return retainedReadable ? std::optional{retained} : std::nullopt;
    }
    bool releaseLanPolicy() noexcept override
    {
        events_.push_back("lan-release");
        if (!lanActive.empty() || !retainedReadable) return false;
        retained.clear();
        return true;
    }

    bool failInstall{false};
    bool failRemove{false};
    bool failDisable{false};
    std::vector<std::uint64_t> active;
    std::size_t disableCalls{0U};
    bool retainedReadable{true};
    std::vector<std::uint64_t> lanActive;
    std::vector<WireGuardIpPrefix> retained;
    std::vector<bool> nestedInstalls;

private:
    std::vector<std::string>& events_;
};

class FakePolicy final : public IWindowsWireGuardNetworkPolicy {
public:
    FakePolicy(std::vector<std::string>& events,
               std::shared_ptr<FakeLeakGuard> guard)
        : events_(events), guard_(std::move(guard)) {}

    bool prepare(const std::uint64_t,
                 const WireGuardConfiguration&) override
    {
        events_.push_back("prepare-wrong-mode");
        return false;
    }
    bool prepareAdoptingAddresses(
        const std::uint64_t luid,
        const WireGuardConfiguration& configuration) override
    {
        events_.push_back("prepare-adopt");
        endpoint = configuration.peer.endpoint;
        addresses = configuration.interfaceConfiguration.addresses;
        dns = configuration.interfaceConfiguration.dnsServers;
        routes = configuration.peer.allowedNetworks;
        mtu = configuration.interfaceConfiguration.mtu;
        if (!prepareSucceeds || !guard_->install(luid, endpoint)) {
            return false;
        }
        pending = {luid};
        return true;
    }
    bool commit(const std::uint64_t,
                const WireGuardConfiguration&) override
    {
        events_.push_back("commit");
        return commitSucceeds;
    }
    bool prepareAdoptingAddresses(const std::uint64_t luid, const WireGuardConfiguration& configuration,
        const bool endpointTcp) override
    {
        preparedTcp = endpointTcp;
        return prepareAdoptingAddresses(luid, configuration);
    }
    bool commit(const std::uint64_t luid, const WireGuardConfiguration& configuration,
        const bool endpointTcp) override
    {
        committedTcp = endpointTcp;
        return commit(luid, configuration);
    }
    bool preparedTcp{false};
    bool committedTcp{false};
    bool suspendActive(const std::uint64_t luid) noexcept override
    {
        events_.push_back("suspend-active");
        suspendedLuids.push_back(luid);
        if (!suspendSucceeds || std::ranges::find(pending, luid) == pending.end()) return false;
        suspended = true;
        if (afterSuspend) afterSuspend();
        return true;
    }
    bool resumeActive(const std::uint64_t luid,
        const WireGuardConfiguration& configuration) override
    {
        events_.push_back("resume-active");
        resumedLuids.push_back(luid);
        const bool exact = configuration.peer.endpoint == endpoint &&
            configuration.interfaceConfiguration.addresses == addresses &&
            configuration.interfaceConfiguration.dnsServers == dns &&
            configuration.peer.allowedNetworks == routes &&
            configuration.interfaceConfiguration.mtu == mtu;
        if (!resumeSucceeds || !exact || std::ranges::find(pending, luid) == pending.end()) return false;
        suspended = false;
        return true;
    }
    std::optional<WindowsLanUnderlayRoute> prepareLanEndpoint(
        const std::uint64_t luid, const WireGuardEndpoint& endpointValue,
        const std::vector<WireGuardIpPrefix>& routeValues, const bool tcp,
        const std::vector<std::array<std::uint8_t, 16U>>& excluded) override
    {
        events_.push_back("underlay-prepare");
        if (!underlayAvailable || excluded.empty() ||
            !guard_->installLan(luid, endpointValue, routeValues, tcp, true)) return std::nullopt;
        pending.push_back(luid);
        endpointTcp = tcp;
        return underlayRoute(endpointValue);
    }
    bool prepareLanAdoptingAddresses(const std::uint64_t luid,
        const WireGuardConfiguration& configuration, const bool tcp,
        std::optional<WireGuardIpAddress> gatewayValue = {}, bool viaPrimary = false) override
    {
        events_.push_back("lan-prepare-adopt");
        endpoint = configuration.peer.endpoint;
        addresses = configuration.interfaceConfiguration.addresses;
        dns = configuration.interfaceConfiguration.dnsServers;
        routes = configuration.peer.allowedNetworks;
        mtu = configuration.interfaceConfiguration.mtu;
        gateway = gatewayValue;
        nested = viaPrimary;
        if (!prepareSucceeds || !guard_->installLan(luid, endpoint, routes, tcp, false, viaPrimary)) return false;
        pending.push_back(luid);
        return true;
    }
    bool commitLan(const std::uint64_t, const WireGuardConfiguration&, bool,
        std::optional<WireGuardIpAddress> = {}, bool = false) override
    {
        events_.push_back("lan-commit");
        return commitSucceeds;
    }
    bool prepareLanPrimaryEndpoint(const std::uint64_t luid, const WireGuardEndpoint& endpointValue,
        const std::vector<WireGuardIpPrefix>& routeValues, const bool tcp) override
    {
        events_.push_back("primary-bootstrap");
        if (!guard_->installLan(luid, endpointValue, routeValues, tcp, true, true)) return false;
        pending.push_back(luid);
        endpointTcp = tcp;
        return true;
    }
    bool observe(const std::uint64_t,
                 const WireGuardConfiguration&) override
    {
        return observeHealthy;
    }
    bool observeCurrent(const std::uint64_t luid) override
    {
        events_.push_back("observe-current");
        return (suspended ? suspendedHealthy : observeHealthy) &&
            (luid != WindowsOpenVpnLanBootstrapLuid || underlayHealthy);
    }
    bool rollback(const std::uint64_t luid) noexcept override
    {
        events_.push_back(luid == WindowsOpenVpnLanBootstrapLuid ? "underlay-rollback" : "rollback");
        return rollbackSucceeds;
    }
    bool release(const std::uint64_t luid) noexcept override
    {
        events_.push_back("release");
        if (!releaseSucceeds || !guard_->remove(luid)) {
            return false;
        }
        std::erase(pending, luid);
        recovered = false;
        return true;
    }
    bool releaseMissingInterface(const std::uint64_t) noexcept override
    {
        events_.push_back("release-missing");
        return false;
    }
    bool journalHealthy() const noexcept override { return healthyJournal; }
    bool recoveryRequired() const noexcept override { return recovered; }
    std::vector<std::uint64_t> pendingInterfaceLuids()
        const noexcept override { return pending; }

    bool healthyJournal{true};
    bool recovered{false};
    bool prepareSucceeds{true};
    bool commitSucceeds{true};
    bool observeHealthy{true};
    bool suspendedHealthy{true};
    bool suspendSucceeds{true};
    bool resumeSucceeds{true};
    bool suspended{false};
    std::function<void()> afterSuspend;
    std::vector<std::uint64_t> suspendedLuids;
    std::vector<std::uint64_t> resumedLuids;
    bool rollbackSucceeds{true};
    bool releaseSucceeds{true};
    bool underlayAvailable{true};
    bool underlayHealthy{true};
    bool endpointTcp{false};
    bool nested{false};
    std::optional<WireGuardIpAddress> gateway;
    std::vector<std::uint64_t> pending;
    WireGuardEndpoint endpoint;
    std::vector<WireGuardIpPrefix> addresses;
    std::vector<WireGuardIpAddress> dns;
    std::vector<WireGuardIpPrefix> routes;
    std::uint16_t mtu{0U};

private:
    std::vector<std::string>& events_;
    std::shared_ptr<FakeLeakGuard> guard_;
};

class FakeResolver final : public IWindowsWireGuardEndpointResolver {
public:
    explicit FakeResolver(std::vector<std::string>& events)
        : events_(events) {}
    std::optional<WireGuardIpAddress> resolve(
        const std::string_view hostname) noexcept override
    {
        events_.push_back("resolve");
        observedHostname = std::string(hostname);
        return result;
    }
    std::optional<WireGuardIpAddress> result{endpointAddress()};
    std::string observedHostname;
private:
    std::vector<std::string>& events_;
};

class FakeProcess final : public IWindowsOpenVpnProcessApi {
public:
    void resetConnectCancellation() noexcept override { cancelled = false; }
    void requestConnectCancellation() noexcept override { cancelled = true; }
    explicit FakeProcess(std::vector<std::string>& events)
        : events_(events) {}
    WindowsOpenVpnStartFailure lastStartFailure() const noexcept override { return startFailure; }
    std::optional<WindowsOpenVpnProcessStart> start(
        const WindowsOpenVpnRuntimeConfiguration& runtimeConfiguration,
        SecretBytes config) override
    {
        events_.push_back("process-start");
        received.assign(config.bytes().begin(), config.bytes().end());
        receivedAttempts.push_back(received);
        budgets.push_back(runtimeConfiguration.attemptTimeout);
        if (startHook) startHook();
        if (failStart || failedAttemptsRemaining > 0) {
            if (failedAttemptsRemaining > 0) --failedAttemptsRemaining;
            return std::nullopt;
        }
        active = true;
        if (runtimeConfiguration.driver == WindowsOpenVpnDriver::TapWindows6) {
            auto local = tunnelAddress();
            local.address.bytes[3] = 13U;
            local.prefixLength = 30U;
            auto peer = local.address;
            peer.bytes[3] = invalidGateway ? 15U : 14U;
            return WindowsOpenVpnProcessStart{77U, 91U, {local}, omitGateway ? std::nullopt : std::optional{peer}, 1420U};
        }
        return WindowsOpenVpnProcessStart{77U, 91U, {tunnelAddress()}};
    }
    bool stop(const std::uint64_t token) noexcept override
    {
        events_.push_back("process-stop");
        stoppedTokens.push_back(token);
        if (token != 77U || failStop) {
            return false;
        }
        active = false;
        return true;
    }
    bool stopAll() noexcept override
    {
        events_.push_back("process-stop-all");
        if (clearFailureOnStop) startFailure = {};
        if (failStop) {
            return false;
        }
        active = false;
        return true;
    }
    WindowsOpenVpnProcessHealth health(
        const std::uint64_t token,
        const std::uint64_t luid) noexcept override
    {
        return active && token == 77U && luid == 91U
            ? WindowsOpenVpnProcessHealth{true, ready, rxBytes, txBytes, healthError}
            : WindowsOpenVpnProcessHealth{};
    }

    bool failStart{false};
    WindowsOpenVpnStartFailure startFailure;
    bool clearFailureOnStop{false};
    bool cancelled{false};
    bool failStop{false};
    bool active{false};
    bool ready{true};
    VpnAdapterError healthError{VpnAdapterError::None};
    std::vector<std::uint64_t> stoppedTokens;
    std::uint64_t rxBytes{52U};
    std::uint64_t txBytes{31U};
    bool invalidGateway{false};
    bool omitGateway{false};
    int failedAttemptsRemaining{0};
    std::function<void()> startHook;
    std::vector<std::uint8_t> received;
    std::vector<std::vector<std::uint8_t>> receivedAttempts;
    std::vector<std::optional<std::chrono::milliseconds>> budgets;
private:
    std::vector<std::string>& events_;
};

class FakeLanEndpointApi final : public IWindowsWireGuardEndpointResolutionApi {
public:
    WindowsWireGuardInterfaceLookup interfaceForGuid(const std::array<std::uint8_t, 16U>&) noexcept override
    { return {}; }
    std::optional<std::vector<WireGuardIpAddress>> resolveFresh(
        std::string_view hostname, std::chrono::milliseconds) noexcept override
    {
        observedHostname = hostname;
        return std::vector<WireGuardIpAddress>{endpointAddress()};
    }
    std::optional<WindowsWireGuardEndpointRoute> bestRoute(const WireGuardIpAddress&) noexcept override
    { ++bestRouteCalls; return std::nullopt; }
    std::string observedHostname;
    std::size_t bestRouteCalls{0U};
};

struct Fixture {
    TestEngineBundle bundle;
    std::vector<std::string> events;
    std::shared_ptr<FakeLeakGuard> guard =
        std::make_shared<FakeLeakGuard>(events);
    std::shared_ptr<FakePolicy> policy =
        std::make_shared<FakePolicy>(events, guard);
    std::shared_ptr<FakeResolver> resolver =
        std::make_shared<FakeResolver>(events);
    std::shared_ptr<FakeProcess> process =
        std::make_shared<FakeProcess>(events);
    std::shared_ptr<FakeLanEndpointApi> lanEndpoint = std::make_shared<FakeLanEndpointApi>();
    std::optional<WindowsPrimaryVpnTransport> primary = WindowsPrimaryVpnTransport{
        .route = {.selection = {"22222222-2222-4222-8222-222222222222", "33333333-3333-4333-8333-333333333333",
            42U, "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"}, .interfaceId = 42U,
            .sourceAddresses = {"10.9.0.4"}, .dnsServers = {"1.1.1.1"}}, .instanceHandle = 77U, .generation = 1U};
    bool primaryBusy = false;

    std::unique_ptr<WindowsOpenVpnRuntime> runtime(const bool lan = false)
    {
        if (lan) {
            bundle.configuration.lanOnly = true;
            bundle.configuration.interfaceAlias = WindowsOpenVpnLanInterfaceAlias;
        }
        return std::make_unique<WindowsOpenVpnRuntime>(
            bundle.configuration, guard, policy, resolver, process, lanEndpoint,
            [this](bool& busy) { busy = primaryBusy; return primaryBusy ? std::nullopt : primary; });
    }
    std::unique_ptr<WindowsOpenVpnRuntime> nestedRuntime()
    {
        bundle.configuration.driver = WindowsOpenVpnDriver::TapWindows6;
        bundle.configuration.lanTransport = WindowsOpenVpnLanTransport::ViaPrimary;
        return runtime(true);
    }
};

void exactSideBySideBundleIsRequired()
{
    expect(WindowsOpenVpnRuntimeConfiguration{}.startupTimeout == std::chrono::seconds(10),
        "OpenVPN default start budget exceeds ten seconds");
    TestEngineBundle bundle;
    expect(isValidWindowsOpenVpnRuntimeConfiguration(bundle.configuration),
           "exact OpenVPN side-by-side bundle was rejected");
    auto slow = bundle.configuration;
    slow.startupTimeout = std::chrono::milliseconds(10001);
    expect(!isValidWindowsOpenVpnRuntimeConfiguration(slow), "OpenVPN accepted a start budget above ten seconds");
    bundle.configuration.expectedLibSslSha256.front() =
        bundle.configuration.expectedLibSslSha256.front() == '0' ? '1' : '0';
    expect(!isValidWindowsOpenVpnRuntimeConfiguration(bundle.configuration),
           "wrong OpenVPN library digest was accepted");
}

void startupAdoptsNegotiatedAddressAndJournalsNetwork()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    const auto result = runtime->start(
        "candidate-openvpn", openVpnConfiguration());
    expect(result.created() && fixture.process->active,
           "OpenVPN runtime did not start");
    const std::string config(
        fixture.process->received.begin(), fixture.process->received.end());
    expect(config.find("--config") == std::string::npos &&
               config.find("dev-node DevourOpenVPN\n") != std::string::npos &&
               config.find("route-nopull\n") != std::string::npos &&
               fixture.policy->addresses ==
                   std::vector<WireGuardIpPrefix>{tunnelAddress()} &&
               fixture.policy->dns.size() == 1U &&
               fixture.policy->routes.size() == 1U &&
               fixture.policy->routes[0].prefixLength == 0U &&
               fixture.policy->mtu == 1400U &&
               fixture.guard->active == std::vector<std::uint64_t>{91U},
           "OpenVPN protected config/network plan was incomplete");
    const auto bootstrap = std::ranges::find(
        fixture.events, "guard+bootstrap");
    const auto process = std::ranges::find(
        fixture.events, "process-start");
    const auto prepare = std::ranges::find(
        fixture.events, "prepare-adopt");
    const auto commit = std::ranges::find(fixture.events, "commit");
    expect(bootstrap < process && process < prepare && prepare < commit &&
               std::ranges::find(
                   fixture.events, "prepare-wrong-mode") ==
                   fixture.events.end(),
           "OpenVPN guard/process/adoption transaction order changed");
    const auto health = runtime->health(result.handle);
    expect(health.engineHealthy && health.nativeAuthenticated &&
               health.rxObserved && !health.hardFailure &&
               health.rxBytes == 52U && health.txBytes == 31U,
           "OpenVPN process and journaled network health were not combined");
    fixture.events.clear();
    expect(runtime->stop(result.handle).succeeded(), "OpenVPN stop failed");
    const auto rollback = std::ranges::find(fixture.events, "rollback");
    const auto release = std::ranges::find(fixture.events, "release");
    const auto processStop = std::ranges::find(
        fixture.events, "process-stop");
    expect(rollback < release && release < processStop &&
               fixture.guard->active.empty() && !fixture.process->active &&
               fixture.guard->disableCalls == 0U,
           "OpenVPN exited before routes/DNS/address/guard were restored");
}

void managedActiveMixedHandoverRollsBackExactPlanAndRefusesLan()
{
    Fixture fixture;
    fixture.guard->active = {42U}; // Independent LAN/shared protection leg.
    auto runtime = fixture.runtime();
    auto configuration = openVpnConfiguration();
    configuration.mtu = 1476U;
    const auto result = runtime->start("candidate-openvpn-handover", std::move(configuration));
    expect(result.created() && runtime->capacity() == 1U && runtime->supportsActiveHandover(),
        "managed DCO primary did not advertise active-only handover");
    const auto owned = runtime->instances();
    fixture.events.clear();
    expect(!runtime->suspendActive(result.handle + 1U).succeeded() &&
            fixture.policy->suspendedLuids.empty(),
        "wrong handover handle mutated an OpenVPN policy leg");
    expect(runtime->suspendActive(result.handle).succeeded() &&
            fixture.policy->suspendedLuids == std::vector<std::uint64_t>{91U} &&
            fixture.process->active && runtime->instances() == owned &&
            runtime->candidateId(result.handle) == std::optional<std::string>{"candidate-openvpn-handover"} &&
            runtime->interfaceLuid(result.handle) == std::optional<std::uint64_t>{91U},
        "suspension replaced the connected process, candidate, handle, or LUID");
    fixture.policy->observeHealthy = false; // Payload is intentionally absent.
    fixture.process->rxBytes = 0U;
    fixture.process->txBytes = 0U;
    const auto suspendedHealth = runtime->health(result.handle);
    expect(suspendedHealth.engineHealthy && suspendedHealth.nativeAuthenticated &&
            !suspendedHealth.hardFailure && !suspendedHealth.receiveRequired &&
            fixture.guard->active == std::vector<std::uint64_t>({42U, 91U}),
        "suspended native process health incorrectly required payload rows or RX");

    // A reserve promotion failure restores the original exact negotiated plan.
    fixture.policy->resumeSucceeds = false;
    expect(!runtime->resumeActive(result.handle).succeeded() && fixture.process->active &&
            runtime->instances() == owned && fixture.guard->disableCalls == 0U,
        "failed rollback discarded the old process or released shared protection");
    fixture.policy->resumeSucceeds = true;
    fixture.policy->observeHealthy = true;
    expect(runtime->resumeActive(result.handle).succeeded() &&
            fixture.policy->resumedLuids == std::vector<std::uint64_t>({91U, 91U}) &&
            fixture.policy->mtu == 1476U && fixture.policy->addresses == std::vector<WireGuardIpPrefix>{tunnelAddress()} &&
            fixture.policy->routes.size() == 1U && fixture.policy->routes.front().prefixLength == 0U &&
            fixture.policy->dns.size() == 1U && runtime->instances() == owned &&
            fixture.process->receivedAttempts.size() == 1U &&
            std::ranges::find(fixture.events, "process-stop") == fixture.events.end(),
        "rollback failed to restore exact negotiated plan without reconnect");
    expect(runtime->suspendActive(result.handle).succeeded() &&
            runtime->stop(result.handle).succeeded() &&
            fixture.guard->active == std::vector<std::uint64_t>{42U} &&
            !fixture.process->active && fixture.guard->disableCalls == 0U,
        "successful mixed handover teardown touched an independent policy leg");

    Fixture lanFixture;
    auto lan = lanFixture.runtime(true);
    const auto lanResult = lan->startLan("lan", openVpnConfiguration(), lanNetworks());
    expect(lanResult.created() && !lan->supportsActiveHandover() &&
            !lan->suspendActive(lanResult.handle).succeeded() &&
            !lan->resumeActive(lanResult.handle).succeeded() &&
            lanFixture.policy->suspendedLuids.empty() && lanFixture.policy->resumedLuids.empty() &&
            lanFixture.process->active && lan->lanRoutesCommitted(lanResult.handle),
        "LAN-only OpenVPN entered primary handover or lost its committed route");
}

void lostOldProcessCanYieldToReadyMixedReserveWithoutFalseRollback()
{
    enum class LostProcess { Unready, Dead, DuringWithdrawal };
    const auto exercise = [](const LostProcess loss) {
        Fixture fixture;
        fixture.guard->active = {42U}; // Independent reserve/shared guard leg.
        auto runtime = fixture.runtime();
        const auto active = runtime->start("candidate-openvpn-lost", openVpnConfiguration());
        expect(active.created(), "lost-old-process active fixture failed");
        const auto owned = runtime->instances();
        const VpnAdapterHealth readyMixedReserve{
            .engineHealthy = true, .nativeAuthenticated = true, .receiveRequired = false};
        expect(vpnAdapterReady(readyMixedReserve), "mixed reserve was not already ready");
        if (loss == LostProcess::Dead) fixture.process->active = false;
        else if (loss == LostProcess::Unready) fixture.process->ready = false;
        else fixture.policy->afterSuspend = [&fixture] { fixture.process->ready = false; };
        fixture.events.clear();
        expect(runtime->suspendActive(active.handle).succeeded() &&
                fixture.policy->suspended && fixture.process->stoppedTokens == std::vector<std::uint64_t>{77U} &&
                !fixture.process->active && runtime->instances() == owned &&
                fixture.guard->active == std::vector<std::uint64_t>({42U, 91U}) &&
                std::ranges::find(fixture.events, "process-stop-all") == fixture.events.end(),
            "lost old OpenVPN path blocked ready mixed reserve or released shared ownership");
        expect(runtime->health(active.handle).hardFailure &&
                !runtime->resumeActive(active.handle).succeeded() &&
                fixture.policy->resumedLuids.empty(),
            "retired old process was falsely reported restored after reserve promotion failure");
        expect(runtime->stop(active.handle).succeeded() &&
                fixture.guard->active == std::vector<std::uint64_t>{42U} && fixture.guard->disableCalls == 0U,
            "retired old process cleanup touched reserve protection");
    };
    exercise(LostProcess::Unready);
    exercise(LostProcess::Dead);
    exercise(LostProcess::DuringWithdrawal);

    Fixture failedStop;
    failedStop.guard->active = {42U};
    auto runtime = failedStop.runtime();
    const auto active = runtime->start("candidate-openvpn-stop-debt", openVpnConfiguration());
    expect(active.created(), "stop-debt active fixture failed");
    failedStop.process->ready = false;
    failedStop.process->failStop = true;
    expect(runtime->suspendActive(active.handle).error == VpnAdapterError::CleanupFailure &&
            !failedStop.policy->suspended && failedStop.policy->pending == std::vector<std::uint64_t>{91U} &&
            runtime->instances().size() == 1U &&
            failedStop.guard->active == std::vector<std::uint64_t>({42U, 91U}),
        "unconfirmed exact process stop allowed promotion or discarded cleanup debt");
    failedStop.process->ready = true;
    expect(!runtime->resumeActive(active.handle).succeeded() &&
            failedStop.policy->resumedLuids.empty() && runtime->health(active.handle).hardFailure,
        "uncertain termination was mistaken for a resumable connected process");
    failedStop.process->failStop = false;
    expect(runtime->suspendActive(active.handle).succeeded() &&
            runtime->stop(active.handle).succeeded() &&
            failedStop.guard->active == std::vector<std::uint64_t>{42U},
        "exact stop retry failed to reconcile old ownership");
}

void hostnameIsResolvedBeforeProtectedConfigRendering()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    auto configuration = openVpnConfiguration();
    configuration.endpoint.hostname = "edge.example.com";
    configuration.endpoint.address.address = {};
    const auto result = runtime->start(
        "candidate-openvpn-host", std::move(configuration));
    const std::string rendered(
        fixture.process->received.begin(), fixture.process->received.end());
    expect(result.created() &&
               fixture.resolver->observedHostname == "edge.example.com" &&
               rendered.find("remote 203.0.113.19 1194\n") !=
                   std::string::npos,
           "OpenVPN hostname was not resolved before rendering");
}

void ipv4PayloadPreservesItsExactIpv6TcpTransport()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    auto configuration = openVpnConfiguration();
    configuration.endpoint.address.address = {WireGuardAddressFamily::Ipv6, {0x20U, 0x01U, 0x0dU, 0xb8U, 1U}};
    configuration.transport = OpenVpnTransport::TcpTls;
    const auto connection = runtime->start("candidate-openvpn-ipv6-transport", std::move(configuration));
    expect(connection.created() && fixture.guard->bootstrapTcp && fixture.policy->preparedTcp &&
        fixture.policy->committedTcp && std::ranges::all_of(fixture.policy->routes,
            [](const auto& route) { return route.address.family == WireGuardAddressFamily::Ipv4; }),
        "OpenVPN lost the IPv6 TCP outer transport or treated it as an IPv6 payload route");
    expect(runtime->stop(connection.handle).succeeded(), "OpenVPN IPv6 transport fixture did not clean up");
}

void failedProcessCannotLeaveBootstrapPermit()
{
    Fixture fixture;
    fixture.process->failStart = true;
    auto runtime = fixture.runtime();
    const auto result = runtime->start(
        "candidate-openvpn", openVpnConfiguration());
    expect(result.error == VpnAdapterError::EngineStartFailure &&
               fixture.guard->active.empty() &&
               fixture.guard->disableCalls == 0U,
           "failed OpenVPN process left fail-open/bootstrap state");
}

void recoveryCleansPersistentDcoInterfacePolicy()
{
    Fixture fixture;
    fixture.policy->recovered = true;
    fixture.policy->pending = {91U};
    auto runtime = fixture.runtime();
    fixture.events.clear();
    const auto result = runtime->recover();
    expect(result.succeeded() && fixture.policy->pending.empty() &&
               fixture.guard->disableCalls == 0U &&
               std::ranges::find(fixture.events, "release-missing") !=
                   fixture.events.end() &&
               std::ranges::find(fixture.events, "rollback") !=
                   fixture.events.end() &&
               std::ranges::find(fixture.events, "release") !=
                   fixture.events.end(),
           "persistent OpenVPN DCO recovery skipped journaled cleanup");
}

void lanConnectionPreservesPrimaryAndDnsWithPhysicalEndpoint()
{
    Fixture fixture;
    fixture.guard->active = {42U}; // An independently managed primary WG leg.
    auto runtime = fixture.runtime(true);
    auto config = openVpnConfiguration();
    config.transport = OpenVpnTransport::TcpTls;
    config.endpoint.hostname = "lan.example.com";
    config.endpoint.address.address = {};
    fixture.resolver->result.reset(); // A WG global best route cannot reject this hostname.
    const auto result = runtime->startLan("lan", std::move(config), lanNetworks());
    expect(result.created() && runtime->lanOnly(), "LAN runtime did not start beside primary");
    const std::string rendered(fixture.process->received.begin(), fixture.process->received.end());
    expect(rendered.find("dev-node DevourOpenVPNLAN\n") != std::string::npos &&
        rendered.find("local 192.0.2.10\n") != std::string::npos &&
        rendered.find("\nlport 0\n") != std::string::npos &&
        rendered.find("nobind\n") == std::string::npos &&
        rendered.find("net_gateway") == std::string::npos &&
        fixture.lanEndpoint->observedHostname == "lan.example.com" &&
        fixture.resolver->observedHostname.empty() && fixture.lanEndpoint->bestRouteCalls == 0U &&
        fixture.policy->endpointTcp && fixture.policy->dns.empty() &&
        fixture.policy->routes == lanNetworks() && runtime->lanRoutesCommitted(result.handle),
        "LAN alias/source binding, protected hostname resolution or route/DNS isolation changed");
    expect(runtime->health(result.handle).nativeAuthenticated,
        "LAN-only native readiness incorrectly requires Internet egress");
    fixture.policy->underlayHealthy = false;
    expect(!runtime->lanRoutesCommitted(result.handle) && runtime->health(result.handle).hardFailure,
        "loss of physical endpoint route was reported healthy");
    fixture.policy->underlayHealthy = true;
    fixture.events.clear();
    expect(runtime->stop(result.handle).succeeded() && fixture.guard->active == std::vector<std::uint64_t>{42U} &&
        !fixture.process->active && fixture.policy->pending.empty() && runtime->lanProtectionRetained() &&
        runtime->lanRoutes() == lanNetworks() && fixture.guard->disableCalls == 0U,
        "LAN stop changed primary guard, lost retained CIDR protection or kept its process/routes");
    expect(std::ranges::find(fixture.events, "process-stop") <
        std::ranges::find(fixture.events, "underlay-rollback"), "endpoint host route removed before process stop");
    expect(runtime->releaseProtection().succeeded() && !runtime->lanProtectionRetained() &&
        runtime->lanRoutes().empty() && fixture.guard->active == std::vector<std::uint64_t>{42U},
        "explicit LAN release did not isolate retained protection from primary");
}

void lanFailedRollbackStillStopsOwnedProcess()
{
    Fixture fixture;
    fixture.guard->active = {42U};
    auto runtime = fixture.runtime(true);
    const auto result = runtime->startLan("lan", openVpnConfiguration(), lanNetworks());
    expect(result.created(), "rollback regression setup failed");
    fixture.policy->rollbackSucceeds = false;
    fixture.events.clear();
    expect(runtime->stop(result.handle).error == VpnAdapterError::CleanupFailure &&
        !fixture.process->active && std::ranges::find(fixture.events, "process-stop") != fixture.events.end() &&
        runtime->lanProtectionRetained() && !runtime->releaseProtection().succeeded() &&
        std::ranges::find(fixture.guard->active, 42U) != fixture.guard->active.end(),
        "failed LAN rollback skipped owned process stop or erased protection/primary");
    fixture.policy->rollbackSucceeds = true;
    expect(runtime->stop(result.handle).succeeded(), "LAN cleanup retry lost active handle");
}

void lanFailedProcessStopRetainsEndpointUntilRetry()
{
    Fixture fixture;
    auto runtime = fixture.runtime(true);
    const auto result = runtime->startLan("lan", openVpnConfiguration(), lanNetworks());
    expect(result.created(), "process-stop regression setup failed");
    fixture.process->failStop = true;
    fixture.events.clear();
    expect(runtime->stop(result.handle).error == VpnAdapterError::CleanupFailure &&
        fixture.process->active && runtime->lanProtectionRetained() &&
        std::ranges::find(fixture.events, "underlay-rollback") == fixture.events.end(),
        "uncertain process stop removed its endpoint host route");
    fixture.process->failStop = false;
    expect(runtime->stop(result.handle).succeeded(), "process stop could not retry its owned handle");
}

void lanRejectsFallbackAndUnsafeRoutesBeforeProcessStart()
{
    Fixture fixture;
    auto runtime = fixture.runtime(true);
    expect(runtime->start("legacy", openVpnConfiguration()).error == VpnAdapterError::InvalidConfiguration,
        "dedicated LAN runtime accepted full-tunnel start");
    auto routes = lanNetworks();
    routes[0].prefixLength = 0U;
    routes[0].address.bytes = {};
    expect(runtime->startLan("lan", openVpnConfiguration(), routes).error == VpnAdapterError::InvalidConfiguration &&
        fixture.events.empty(), "LAN default route reached native mutation");
    fixture.policy->underlayAvailable = false;
    expect(runtime->startLan("lan", openVpnConfiguration(), lanNetworks()).error == VpnAdapterError::NetworkGuardFailure &&
        fixture.process->received.empty(), "missing safe physical underlay fell back to primary or started process");
}

void lanRecoveryTouchesOnlyDedicatedJournal()
{
    Fixture fixture;
    fixture.guard->active = {42U, WindowsOpenVpnLanBootstrapLuid, 91U};
    fixture.guard->lanActive = {WindowsOpenVpnLanBootstrapLuid, 91U};
    fixture.guard->retained = lanNetworks();
    fixture.policy->pending = {WindowsOpenVpnLanBootstrapLuid, 91U};
    fixture.policy->recovered = true;
    auto runtime = fixture.runtime(true);
    expect(runtime->recover().succeeded() && fixture.policy->pending.empty() &&
        fixture.guard->active == std::vector<std::uint64_t>{42U} && runtime->lanProtectionRetained(),
        "LAN recovery erased primary permit or retained LAN CIDR protection");
    fixture.guard->retainedReadable = false;
    expect(runtime->recover().error == VpnAdapterError::CleanupFailure && runtime->lanProtectionRetained(),
        "unreadable native LAN policy was treated as protection disabled");
    fixture.guard->retainedReadable = true;
}

void nestedTapUsesCurrentPrimaryAndNegotiatedGateway()
{
    Fixture fixture;
    fixture.guard->active = {42U};
    auto runtime = fixture.nestedRuntime();
    auto config = localOpenVpnConfiguration();
    config.transport = OpenVpnTransport::TcpTls;
    const auto result = runtime->startLan("lan", std::move(config), lanNetworks());
    expect(result.created(), "nested TAP failed to create: " + std::to_string(static_cast<unsigned>(result.error)));
    const std::string rendered(fixture.process->received.begin(), fixture.process->received.end());
    expect(rendered.find("windows-driver tap-windows6\n") != std::string::npos &&
        rendered.find("disable-dco\n") != std::string::npos && rendered.find("local 10.9.0.4\n") != std::string::npos &&
        rendered.find("net_gateway") == std::string::npos && rendered.find("nobind\n") == std::string::npos &&
        fixture.policy->nested && fixture.policy->gateway && fixture.policy->gateway->bytes[3] == 14U &&
        fixture.policy->addresses[0].prefixLength == 30U && fixture.policy->mtu == 1420U && fixture.policy->dns.empty() &&
        fixture.guard->nestedInstalls == std::vector<bool>{true, true} &&
        std::ranges::find(fixture.events, "underlay-prepare") == fixture.events.end(),
        "nested TAP used physical endpoint permission, guessed MTU/gateway or changed DNS");
    expect(runtime->health(result.handle).engineHealthy && runtime->lanRoutesCommitted(result.handle),
        "nested native/network health did not accept current exact binding");
    expect(runtime->stop(result.handle).succeeded() && runtime->lanProtectionRetained() &&
        fixture.guard->active == std::vector<std::uint64_t>{42U}, "nested TAP stop affected primary/protection");
}

void nestedTapRefusesMissingPrimaryAndUnboundDns()
{
    Fixture fixture;
    auto runtime = fixture.nestedRuntime();
    const auto binding = fixture.primary;
    fixture.primary.reset();
    expect(!runtime->startLan("lan", localOpenVpnConfiguration(), lanNetworks()).created() && fixture.events.empty(),
        "missing primary reached network/process mutation");
    fixture.primary = binding;
    fixture.primary->route.sourceAddresses = {"fd00::4"};
    expect(!runtime->startLan("lan", localOpenVpnConfiguration(), lanNetworks()).created() && fixture.events.empty(),
        "IPv6-only primary fell back to physical IPv4");
    fixture.primary = binding;
    auto config = localOpenVpnConfiguration();
    config.endpoint.hostname = "lan.example.com";
    config.endpoint.address.address = {};
    config.localImportPolicy->remoteEndpoints = {config.endpoint};
    expect(runtime->startLan("lan", std::move(config), lanNetworks()).error == VpnAdapterError::EndpointResolutionFailure &&
        fixture.events.empty() && fixture.lanEndpoint->observedHostname.empty(),
        "nested hostname used unbound global DNS");
}

void nestedTapRejectsPrimaryReplacementDuringStartAndAfterReady()
{
    {
        Fixture fixture;
        auto runtime = fixture.nestedRuntime();
        fixture.process->startHook = [&] { ++fixture.primary->generation; };
        const auto result = runtime->startLan("lan", localOpenVpnConfiguration(), lanNetworks());
        expect(!result.created() && !fixture.process->active && fixture.policy->pending.empty() &&
            runtime->lanProtectionRetained(), "primary replacement during start was accepted or lost protection");
    }
    for (unsigned mutation = 0U; mutation < 5U; ++mutation) {
        Fixture fixture;
        auto runtime = fixture.nestedRuntime();
        const auto result = runtime->startLan("lan", localOpenVpnConfiguration(), lanNetworks());
        expect(result.created(), "replacement fixture failed");
        if (mutation == 0U) ++fixture.primary->generation;
        if (mutation == 1U) ++fixture.primary->instanceHandle;
        if (mutation == 2U) ++fixture.primary->route.interfaceId;
        if (mutation == 3U) fixture.primary->route.sourceAddresses = {"10.9.0.5"};
        if (mutation == 4U) fixture.primary.reset();
        expect(runtime->health(result.handle).hardFailure && !runtime->lanRoutesCommitted(result.handle),
            "replaced/lost primary was accepted by stale LAN binding");
        expect(runtime->stop(result.handle).succeeded() && !fixture.process->active && runtime->lanProtectionRetained(),
            "lost-primary LAN cleanup was not isolated/fail closed");
    }
}

void nestedTapSurvivesABusyPrimary()
{
    {
        Fixture fixture;
        fixture.primaryBusy = true;
        auto runtime = fixture.nestedRuntime();
        expect(!runtime->startLan("lan", localOpenVpnConfiguration(), lanNetworks()).created() && fixture.events.empty(),
            "a busy primary admitted a new LAN session");
    }
    Fixture fixture;
    auto runtime = fixture.nestedRuntime();
    const auto result = runtime->startLan("lan", localOpenVpnConfiguration(), lanNetworks());
    expect(result.created() && runtime->health(result.handle).engineHealthy, "busy primary fixture failed");
    fixture.primaryBusy = true;
    expect(runtime->health(result.handle).engineHealthy && runtime->lanRoutesCommitted(result.handle),
        "a poll that met a busy primary tore down a healthy LAN session");
    fixture.primaryBusy = false;
    ++fixture.primary->generation;
    expect(runtime->health(result.handle).hardFailure, "replaced primary was accepted");
    fixture.primaryBusy = true;
    expect(runtime->health(result.handle).hardFailure, "a busy primary revived a refused binding");
}

void nestedTapRejectsUnverifiedNet30Gateway()
{
    for (const bool absent : {false, true}) {
        Fixture fixture;
        fixture.process->invalidGateway = !absent;
        fixture.process->omitGateway = absent;
        auto runtime = fixture.nestedRuntime();
        expect(runtime->startLan("lan", localOpenVpnConfiguration(), lanNetworks()).error == VpnAdapterError::InvalidConfiguration &&
            !fixture.process->active && fixture.policy->pending.empty() && runtime->lanProtectionRetained() &&
            fixture.policy->addresses.empty(), "missing/invalid TAP peer used guessed zero/default route gateway");
    }
}

void nestedRemoteFallbackIsOrderedBoundedAndRequiresCleanup()
{
    Fixture fixture;
    auto runtime = fixture.nestedRuntime();
    auto config = openVpnConfiguration();
    auto second = config.endpoint;
    second.address.address.bytes[3] = 20U;
    config.localImportPolicy = OpenVpnLocalImportPolicy{.remoteEndpoints = {config.endpoint, second}};
    fixture.process->failedAttemptsRemaining = 1;
    const auto result = runtime->startLan("lan", std::move(config), lanNetworks());
    expect(result.created() && fixture.process->receivedAttempts.size() == 2U,
        "ordered remote fallback did not try second after clean first failure");
    const std::string first(fixture.process->receivedAttempts[0].begin(), fixture.process->receivedAttempts[0].end());
    const std::string next(fixture.process->receivedAttempts[1].begin(), fixture.process->receivedAttempts[1].end());
    expect(first.find("remote 203.0.113.19 1194\n") != std::string::npos &&
        next.find("remote 203.0.113.20 1194\n") != std::string::npos &&
        fixture.process->budgets[0] && *fixture.process->budgets[0] <= std::chrono::seconds(15) &&
        fixture.process->budgets[1] && *fixture.process->budgets[1] <= std::chrono::seconds(30),
        "fallback changed order or discarded the shared deadline");
    expect(runtime->stop(result.handle).succeeded(), "fallback fixture cleanup failed");

    auto failure = openVpnConfiguration();
    failure.localImportPolicy = OpenVpnLocalImportPolicy{.remoteEndpoints = {failure.endpoint, second}};
    fixture.process->receivedAttempts.clear();
    fixture.process->failStart = true;
    fixture.process->failStop = true;
    expect(runtime->startLan("lan", std::move(failure), lanNetworks()).error == VpnAdapterError::CleanupFailure &&
        fixture.process->receivedAttempts.size() == 1U && runtime->lanProtectionRetained(),
        "remote fallback proceeded after uncertain child cleanup");
    fixture.process->failStop = false;
    expect(runtime->recover().succeeded(), "uncertain fallback cleanup could not recover");
}

void cancellationReachesNativeBoundaryAndCannotPublishOrRetryAStartedChild()
{
    Fixture fixture;
    const auto runtime = std::shared_ptr<WindowsOpenVpnRuntime>(fixture.runtime().release());
    OpenVpnAdapter adapter(runtime);
    fixture.events.clear();
    adapter.requestConnectCancellation();
    expect(fixture.process->cancelled && runtime->start("cancelled", openVpnConfiguration()).error ==
        VpnAdapterError::EngineStartFailure && fixture.events.empty(),
        "OpenVPN cancellation did not reach the native boundary before network mutation");
    adapter.resetConnectCancellation();
    expect(!fixture.process->cancelled, "OpenVPN new-connect gate did not reset native cancellation");
    fixture.process->startHook = [&] { adapter.requestConnectCancellation(); };
    const auto result = runtime->start("cancel-after-child", openVpnConfiguration());
    expect(!result.created() && !fixture.process->active && fixture.guard->active.empty() &&
        std::ranges::find(fixture.events, "prepare-adopt") == fixture.events.end(),
        "OpenVPN committed a cancelled newly started child");
    WindowsSystemOpenVpnProcessApi native;
    native.requestConnectCancellation();
    expect(!native.start({}, {}).has_value(), "cancelled native OpenVPN start reached process creation");
}

void parentWatcherSignalsOnlyAfterTheHeldParentDies()
{
    const HANDLE parent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    const HANDLE child = CreateEventW(nullptr, TRUE, TRUE, nullptr);
    const HANDLE exitEvent = CreateEventW(nullptr, TRUE, FALSE, nullptr);
    expect(parent && child && exitEvent, "watcher wait capability fixtures unavailable");
    expect(detail::waitForWindowsOpenVpnParentOrChild(parent, child, exitEvent) == 0 &&
        WaitForSingleObject(exitEvent, 0U) == WAIT_TIMEOUT,
        "normal owned child exit signalled a still-live parent's exit event");
    ResetEvent(child);
    SetEvent(parent);
    expect(detail::waitForWindowsOpenVpnParentOrChild(parent, child, exitEvent) == 0 &&
        WaitForSingleObject(exitEvent, 0U) == WAIT_OBJECT_0,
        "held parent death did not request cooperative OpenVPN shutdown");
    CloseHandle(parent); CloseHandle(child); CloseHandle(exitEvent);
    expect(runWindowsOpenVpnParentWatcher(0U, 0U, 0U) != 0,
        "watcher command accepted empty or unprivileged kernel capabilities");
}

void stalledConfigurationWriteHasADeadlineAndObservesCancellation()
{
    for (const bool cancel : {false, true}) {
        HANDLE input = nullptr, output = nullptr;
        expect(CreatePipe(&input, &output, nullptr, 4096U) != FALSE, "stalled OpenVPN config pipe unavailable");
        std::atomic<bool> cancelled{false};
        std::jthread cancellation;
        if (cancel) cancellation = std::jthread([&] {
            std::this_thread::sleep_for(std::chrono::milliseconds(40)); cancelled.store(true);
        });
        const std::vector<std::uint8_t> payload(128U * 1024U, 'x');
        const auto began = std::chrono::steady_clock::now();
        const auto deadline = began + (cancel ? std::chrono::seconds(5) : std::chrono::milliseconds(100));
        const bool written = detail::writeWindowsOpenVpnConfigurationBounded(output, payload, deadline, &cancelled);
        const auto elapsed = std::chrono::steady_clock::now() - began;
        CloseHandle(input); CloseHandle(output);
        expect(!written && elapsed < std::chrono::seconds(1),
            "stalled OpenVPN stdin escaped its deadline/cancellation wait");
    }
}

int runCooperativeCloseChild(const char* const eventName)
{
    const std::string narrow(eventName);
    const std::wstring name(narrow.begin(), narrow.end());
    const auto event = OpenEventW(SYNCHRONIZE, FALSE, name.c_str());
    if (!event) return 71;
    const auto wait = WaitForSingleObject(event, 5000U);
    CloseHandle(event);
    if (wait != WAIT_OBJECT_0) return 72;
    Sleep(250U); // Simulated native DCO/TAP close after cooperative stop.
    return 0;
}

bool hasOnlyEnginePrivileges(const HANDLE process, const bool permitDriverLoad)
{
    HANDLE token = nullptr;
    if (!OpenProcessToken(process, TOKEN_QUERY, &token)) return false;
    struct CloseToken { HANDLE token; ~CloseToken() { CloseHandle(token); } } close{token};
    LUID traverse{}, loadDriver{};
    DWORD size = 0;
    if (!LookupPrivilegeValueW(nullptr, L"SeChangeNotifyPrivilege", &traverse) ||
        !LookupPrivilegeValueW(nullptr, L"SeLoadDriverPrivilege", &loadDriver)) return false;
    GetTokenInformation(token, TokenPrivileges, nullptr, 0U, &size);
    if (size < sizeof(DWORD)) return false;
    std::vector<std::uint8_t> bytes(size);
    if (!GetTokenInformation(token, TokenPrivileges, bytes.data(), size, &size)) return false;
    const auto& privileges = *reinterpret_cast<const TOKEN_PRIVILEGES*>(bytes.data());
    bool hasTraverse = false;
    for (DWORD index = 0; index < privileges.PrivilegeCount; ++index) {
        const auto& candidate = privileges.Privileges[index].Luid;
        if (candidate.LowPart == traverse.LowPart && candidate.HighPart == traverse.HighPart) hasTraverse = true;
        else if (!permitDriverLoad || candidate.LowPart != loadDriver.LowPart || candidate.HighPart != loadDriver.HighPart)
            return false;
    }
    return hasTraverse;
}

void pendingNativeCloseSurvivesBoundedStopAndJobClosure()
{
    const auto image = currentProcessImagePath();
    expect(image.has_value(), "cooperative OpenVPN close test image unavailable");
    const auto eventName = L"Local\\DevourOpenVpnCloseTest-" + std::to_wstring(GetCurrentProcessId());
    const HANDLE event = CreateEventW(nullptr, TRUE, FALSE, eventName.c_str());
    const HANDLE job = CreateJobObjectW(nullptr, nullptr);
    expect(event && job, "cooperative OpenVPN close test capabilities unavailable");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    limits.BasicLimitInformation.ActiveProcessLimit = 1U;
    expect(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) != FALSE,
        "cooperative close test job unavailable");
    auto command = L"\"" + image->native() + L"\" --cooperative-openvpn-close \"" + eventName + L"\"";
    STARTUPINFOW startup{}; startup.cb = sizeof(startup);
    PROCESS_INFORMATION created{};
    const auto digest = fileSha256(*image);
    auto hold = digest ? holdWindowsVerifiedImage(*image, *digest) : nullptr;
    expect(hold != nullptr, "the launch fixture's image could not be verified and held");
    const auto launch = detail::createWindowsOpenVpnProcess(*image, command.data(),
        CREATE_NO_WINDOW | CREATE_SUSPENDED, &startup, &created);
    expect(launch.created,
        "cooperative OpenVPN close child unavailable");
    hold.reset();
    const bool filtered = hasOnlyEnginePrivileges(created.hProcess, false);
    expect(AssignProcessToJobObject(job, created.hProcess) != FALSE &&
        detail::allowWindowsOpenVpnManagedChildToFinish(job) &&
        QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits), nullptr) != FALSE &&
        (limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) == 0U &&
        limits.BasicLimitInformation.ActiveProcessLimit == 1U &&
        ResumeThread(created.hThread) != static_cast<DWORD>(-1),
        "OpenVPN resumed with kill-on-close or lost its one-child containment");
    JOBOBJECT_BASIC_UI_RESTRICTIONS ui{};
    constexpr DWORD RequiredUiRestrictions = JOB_OBJECT_UILIMIT_HANDLES | JOB_OBJECT_UILIMIT_READCLIPBOARD |
        JOB_OBJECT_UILIMIT_WRITECLIPBOARD | JOB_OBJECT_UILIMIT_SYSTEMPARAMETERS | JOB_OBJECT_UILIMIT_DISPLAYSETTINGS |
        JOB_OBJECT_UILIMIT_GLOBALATOMS | JOB_OBJECT_UILIMIT_DESKTOP | JOB_OBJECT_UILIMIT_EXITWINDOWS;
    const bool containedUi = QueryInformationJobObject(job, JobObjectBasicUIRestrictions, &ui, sizeof(ui), nullptr) &&
        ui.UIRestrictionsClass == RequiredUiRestrictions;
    const bool noBreakaway = !(limits.BasicLimitInformation.LimitFlags &
        (JOB_OBJECT_LIMIT_BREAKAWAY_OK | JOB_OBJECT_LIMIT_SILENT_BREAKAWAY_OK));
    expect(!detail::stopWindowsOpenVpnProcessGracefully(created.hProcess, event, std::chrono::milliseconds(20)),
        "simulated slow native close did not return bounded Pending");
    CloseHandle(job);
    DWORD code = STILL_ACTIVE;
    expect(WaitForSingleObject(created.hProcess, 3000U) == WAIT_OBJECT_0 &&
        GetExitCodeProcess(created.hProcess, &code) != FALSE && code == 0U,
        "bounded stop or job closure killed the resumed child during native close");
    CloseHandle(created.hThread); CloseHandle(created.hProcess); CloseHandle(event);
    expect(containedUi && noBreakaway && filtered, "running OpenVPN lacks the expected token or job containment");
}

void wintunLaunchOnlyRetainsDeviceInstallationPrivileges(const std::filesystem::path& launchStub)
{
    auto command = L"\"" + launchStub.native() + L"\"";
    STARTUPINFOW startup{};
    startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    const auto status = createRestrictedWindowsEngineProcess(WindowsEnginePrivileges::WintunDeviceInstallation,
        launchStub, command.data(), CREATE_NO_WINDOW | CREATE_SUSPENDED, &startup, &process);
    expect(status == ERROR_SUCCESS, "restricted Wintun engine launch could not create the inert fixture");
    const bool filtered = hasOnlyEnginePrivileges(process.hProcess, true);
    // The test observes the kernel token of this suspended, non-engine fixture.
    TerminateProcess(process.hProcess, ERROR_CANCELLED);
    WaitForSingleObject(process.hProcess, 1000U);
    CloseHandle(process.hThread);
    CloseHandle(process.hProcess);
    expect(filtered, "the Wintun engine token retained an unrelated privilege");
}

void nativeCreateProcessErrorSurvivesCleanup(const std::filesystem::path& launchStub)
{
    TestEngineBundle bundle;
    expect(launchStub.filename() == L"devour_windows_openvpn_launch_stub.exe",
        "controlled launch refusal requires the dedicated compiled Windows stub");
    // A build-produced valid image only. Check its native image framing before
    // copying or presenting it to CreateProcess; never synthesize executable bytes.
    {
        std::ifstream image(launchStub, std::ios::binary);
        std::array<unsigned char, 64U> header{};
        image.read(reinterpret_cast<char*>(header.data()), static_cast<std::streamsize>(header.size()));
        expect(image.good() && header[0] == 'M' && header[1] == 'Z', "launch stub is not a built Windows image");
        const auto peOffset = static_cast<std::uint32_t>(header[60U]) |
            (static_cast<std::uint32_t>(header[61U]) << 8U) |
            (static_cast<std::uint32_t>(header[62U]) << 16U) |
            (static_cast<std::uint32_t>(header[63U]) << 24U);
        expect(peOffset >= header.size() && peOffset <= 4U * 1024U * 1024U, "launch stub PE offset is invalid");
        image.seekg(static_cast<std::streamoff>(peOffset));
        std::array<char, 4U> signature{};
        image.read(signature.data(), static_cast<std::streamsize>(signature.size()));
        expect(image.good() && signature == std::array<char, 4U>{'P', 'E', '\0', '\0'},
            "launch stub PE signature is invalid");
    }
    std::filesystem::copy_file(launchStub, bundle.configuration.executablePath,
        std::filesystem::copy_options::overwrite_existing);
    const auto hash = fileSha256(bundle.configuration.executablePath);
    expect(hash.has_value(), "launch stub fixture pin unavailable");
    bundle.configuration.expectedSha256 = *hash;
    expect(isValidWindowsOpenVpnRuntimeConfiguration(bundle.configuration), "launch stub fixture did not reach native admission");
    const HANDLE heldImage = CreateFileW(bundle.configuration.executablePath.c_str(), GENERIC_READ,
        0U, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
    expect(heldImage != INVALID_HANDLE_VALUE, "controlled launch refusal could not hold the valid stub without sharing");
    // Exercise the same native launcher used by the runtime without creating
    // its privileged SYSTEM/BA stop event or querying any installed adapter.
    auto command = L"\"" + bundle.configuration.executablePath.native() + L"\" --config stdin";
    STARTUPINFOW startup{}; startup.cb = sizeof(startup);
    PROCESS_INFORMATION process{};
    constexpr DWORD NativeErrorSentinel = 0xe0f11901U;
    SetLastError(NativeErrorSentinel);
    const auto creation = detail::createWindowsOpenVpnProcess(bundle.configuration.executablePath,
        command.data(), CREATE_NO_WINDOW | CREATE_SUSPENDED, &startup, &process);
    CloseHandle(heldImage);
    if (creation.created) {
        // Defensive cleanup of this exact never-resumed, inert fixture only.
        static_cast<void>(TerminateProcess(process.hProcess, ERROR_CANCELLED));
        static_cast<void>(WaitForSingleObject(process.hProcess, 1000U));
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
    }
    std::cerr << "INFO: share-locked valid stub CreateProcess created=" << static_cast<unsigned>(creation.created)
        << " system_error=" << creation.systemError << '\n';
    // Sharing and endpoint-policy rejection can produce different native codes.
    // Require the real failing API's fresh nonzero error, never
    // a guessed code or the sentinel that preceded the call. PROCESS_INFORMATION
    // output is unspecified on failure, so it is not evidence of a child.
    expect(!creation.created && creation.systemError != ERROR_SUCCESS && creation.systemError != NativeErrorSentinel,
        "CreateProcess did not return a fresh native failure code");
    const auto capturedNativeError = creation.systemError;
    const WindowsOpenVpnStartFailure failure{.stage = WindowsOpenVpnStartStage::CreateProcess,
        .systemError = capturedNativeError};
    const DWORD laterNativeError = capturedNativeError == ERROR_ACCESS_DENIED ? ERROR_INVALID_DATA : ERROR_ACCESS_DENIED;
    SetLastError(laterNativeError);
    expect(failure.systemError == capturedNativeError && failure.systemError != GetLastError() && !failure.exitCode &&
        windowsOpenVpnFailureAdapterError(failure) == VpnAdapterError::EngineStartFailure,
        "later native calls replaced the original CreateProcess cause");
}

void brokenConfigurationPipeKeepsWorkerNativeError()
{
    HANDLE input = nullptr, output = nullptr;
    expect(CreatePipe(&input, &output, nullptr, 4096U) != FALSE, "broken configuration pipe fixture unavailable");
    CloseHandle(input);
    const std::array<std::uint8_t, 1U> bytes{'x'};
    constexpr DWORD NativeErrorSentinel = 0xe0f11902U;
    SetLastError(NativeErrorSentinel);
    DWORD baselineWritten = 0U;
    const bool baselineSucceeded = WriteFile(output, bytes.data(), static_cast<DWORD>(bytes.size()),
        &baselineWritten, nullptr) != FALSE;
    const DWORD baselineError = baselineSucceeded ? ERROR_SUCCESS : GetLastError();
    std::uint32_t error = ERROR_SUCCESS;
    const bool written = detail::writeWindowsOpenVpnConfigurationBounded(output, bytes,
        std::chrono::steady_clock::now() + std::chrono::seconds(5), nullptr, &error);
    CloseHandle(output);
    std::cerr << "INFO: closed-reader pipe direct_written=" << static_cast<unsigned>(baselineSucceeded)
        << " direct_system_error=" << baselineError << " worker_written=" << static_cast<unsigned>(written)
        << " worker_system_error=" << error << '\n';
    expect(!baselineSucceeded && baselineError != ERROR_SUCCESS && baselineError != NativeErrorSentinel &&
        !written && error == baselineError,
        "configuration worker lost its own WriteFile error across thread/cleanup boundaries");
}

void machineReadableFailuresAreBoundedAndDoNotClassifyPeerText()
{
    using Category = WindowsOpenVpnFailureCategory;
    const auto classify = [](const std::string_view line) {
        WindowsOpenVpnFailureLog parser;
        parser.consumeChunk(line);
        parser.finish();
        return parser.category();
    };
    expect(classify("1780000000.123456 1 AUTH: Received control message: AUTH_FAILED,credentials rejected") == Category::Authentication,
        "real receive_auth_failed output was not classified");
    expect(classify("1780000000.123456 20000022 TLS Error: TLS handshake failed") == Category::TlsHandshake,
        "real TLS-error flags/body were not classified");
    expect(classify("1780000000.123456 40000022 VERIFY ERROR: depth=0, error=certificate has expired: CN=fixture") == Category::Certificate,
        "certificate validation cause was not classified");
    expect(classify("1780000000.123456 110 Cannot open TUN/TAP dev") == Category::Fatal &&
        classify("1780000000.123456 b000 Options error: fixture") == Category::Fatal,
        "native fatal/usage flags were discarded");
    for (const auto line : {"AUTH_FAILED", "TLS Error: TLS handshake failed", "1780000000.12345 22 TLS Error: fixture",
             "1780000000.123456 zz AUTH: Received control message: AUTH_FAILED", "1780000000.123456 1 PUSH: Received control message: 'AUTH_FAILED'",
             "1780000000.123456 1 NOTE: TLS Error: peer supplied", "1780000000.123456 1 AUTH: Received control message: AUTH_FAILED_FAKE",
             "1780000000.123456 40 WARNING: fatal error text", "1780000000.123456 1 username=AUTH_FAILED password=TLS Error:",
             "1780000000.123456 10 "}) {
        expect(classify(line) == Category::None, "unframed/malformed/peer text manufactured a local failure");
    }
    WindowsOpenVpnFailureLog stream;
    stream.consumeChunk(std::string(2048U, 'x') + "AUTH: Received control message: AUTH_FAILED\n");
    expect(stream.category() == Category::None, "oversized output manufactured a failure");
    stream.consumeChunk("1780000000.123456 20000022 TLS Error: TLS hand");
    stream.consumeChunk("shake failed\r\n1780000000.123456 1 AUTH: Received control message: AUTH_");
    stream.consumeChunk("FAILED,server text is discarded\n1780000000.123456 10 Exiting due to fatal error\n");
    stream.finish();
    expect(stream.category() == Category::Authentication, "fragmentation/cleanup overwrote the primary AUTH cause");
    const std::string embeddedNul("1780000000.123456 10 fatal\0AUTH_FAILED", 35U);
    expect(classify(embeddedNul) == Category::None, "binary output manufactured a failure");
}

void startCauseIsCapturedBeforeSuccessfulOrFailedCleanup()
{
    for (const auto category : {WindowsOpenVpnFailureCategory::Authentication, WindowsOpenVpnFailureCategory::Certificate,
             WindowsOpenVpnFailureCategory::TlsHandshake, WindowsOpenVpnFailureCategory::Fatal}) {
        Fixture fixture;
        auto runtime = fixture.runtime();
        fixture.process->failStart = true;
        fixture.process->clearFailureOnStop = true;
        fixture.process->startFailure = {.stage = WindowsOpenVpnStartStage::ProcessExit, .category = category, .exitCode = 1U};
        const auto expected = windowsOpenVpnFailureAdapterError(fixture.process->startFailure);
        expect(runtime->start("failure", openVpnConfiguration()).error == expected && fixture.guard->active.empty(),
            "successful cleanup replaced the primary startup cause");
        fixture.process->startFailure = {.stage = WindowsOpenVpnStartStage::ProcessExit, .category = category, .exitCode = 1U};
        fixture.process->failStop = true;
        expect(runtime->start("cleanup-failure", openVpnConfiguration()).error == VpnAdapterError::CleanupFailure &&
            !fixture.guard->active.empty(), "uncertain cleanup lost protection or was reported as clean");
        fixture.process->failStop = false;
        expect(runtime->recover().succeeded(), "failure fixture recovery failed");
    }
    expect(windowsOpenVpnFailureAdapterError({.stage = WindowsOpenVpnStartStage::ProcessExit, .exitCode = 0U}) ==
        VpnAdapterError::EngineExited, "unexpected zero-code exit was mistaken for a live engine");
    Fixture fixture;
    auto runtime = fixture.runtime();
    const auto result = runtime->start("active-exit", openVpnConfiguration());
    expect(result.created(), "active-exit fixture did not start");
    fixture.process->healthError = VpnAdapterError::EngineExited;
    const auto health = runtime->health(result.handle);
    expect(health.error == VpnAdapterError::EngineExited && health.hardFailure && !health.engineHealthy,
        "active process cause was discarded before the shared adapter boundary");
    expect(runtime->stop(result.handle).succeeded(), "active-exit fixture cleanup failed");
}

} // namespace

int main(const int argc, char** argv)
{
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    if (argc == 3 && std::string_view(argv[1]) == "--cooperative-openvpn-close")
        return runCooperativeCloseChild(argv[2]);
    expect(argc == 3 && std::string_view(argv[1]) == "--launch-refusal-stub",
        "runtime tests require --launch-refusal-stub <dedicated compiled stub>");
    nativeCreateProcessErrorSurvivesCleanup(std::filesystem::path(argv[2]));
    brokenConfigurationPipeKeepsWorkerNativeError();
    machineReadableFailuresAreBoundedAndDoNotClassifyPeerText();
    startCauseIsCapturedBeforeSuccessfulOrFailedCleanup();
    cancellationReachesNativeBoundaryAndCannotPublishOrRetryAStartedChild();
    parentWatcherSignalsOnlyAfterTheHeldParentDies();
    stalledConfigurationWriteHasADeadlineAndObservesCancellation();
    pendingNativeCloseSurvivesBoundedStopAndJobClosure();
    wintunLaunchOnlyRetainsDeviceInstallationPrivileges(std::filesystem::path(argv[2]));
    exactSideBySideBundleIsRequired();
    startupAdoptsNegotiatedAddressAndJournalsNetwork();
    managedActiveMixedHandoverRollsBackExactPlanAndRefusesLan();
    lostOldProcessCanYieldToReadyMixedReserveWithoutFalseRollback();
    hostnameIsResolvedBeforeProtectedConfigRendering();
    ipv4PayloadPreservesItsExactIpv6TcpTransport();
    failedProcessCannotLeaveBootstrapPermit();
    recoveryCleansPersistentDcoInterfacePolicy();
    lanConnectionPreservesPrimaryAndDnsWithPhysicalEndpoint();
    lanFailedRollbackStillStopsOwnedProcess();
    lanFailedProcessStopRetainsEndpointUntilRetry();
    lanRejectsFallbackAndUnsafeRoutesBeforeProcessStart();
    lanRecoveryTouchesOnlyDedicatedJournal();
    nestedTapUsesCurrentPrimaryAndNegotiatedGateway();
    nestedTapRefusesMissingPrimaryAndUnboundDns();
    nestedTapRejectsPrimaryReplacementDuringStartAndAfterReady();
    nestedTapSurvivesABusyPrimary();
    nestedTapRejectsUnverifiedNet30Gateway();
    nestedRemoteFallbackIsOrderedBoundedAndRequiresCleanup();
    std::cout << "PASS: Windows OpenVPN runtime\n";
    return EXIT_SUCCESS;
}

#endif
