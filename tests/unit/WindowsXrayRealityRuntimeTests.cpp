#include "agent/windows/WindowsXrayRealityRuntime.h"
#include "agent/windows/WindowsUserspaceAdapterRetirement.h"
#include "agent/windows/WindowsNamedPipeBudget.h"
#include "agent/windows/WindowsXrayRealityRuntimePool.h"
#include "agent/common/FakeMultiTunnelAgent.h"
#include "failover/FailoverController.h"

#ifdef _WIN32

#include "agent/XrayRealityClientConfig.h"
#include "agent/ProtectionState.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsUserspaceEngineExit.h"
#include "agent/windows/WindowsUserspaceLogLines.h"
#include "agent/windows/WindowsUserspaceRuntimeSupport.h"
#include "agent/windows/WindowsUserspaceAdapterCleanup.h"
#include <cfgmgr32.h>
#include <cfg.h>
#include <setupapi.h>
#include <objbase.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <iostream>
#include <memory>
#include <map>
#include <optional>
#include <ranges>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>
#include <condition_variable>
#include <mutex>
#include <thread>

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
    WindowsXrayRealityRuntimeConfiguration configuration;

    TestEngineBundle()
    {
        const auto image = currentProcessImagePath();
        expect(image.has_value(), "test image path unavailable");
        directory = std::filesystem::temp_directory_path() /
            ("devour-xray-runtime-test-" +
             std::to_string(GetCurrentProcessId()));
        std::filesystem::create_directories(directory);
        const auto executable = directory / "xray.exe";
        const auto wintun = directory / "wintun.dll";
        std::filesystem::copy_file(
            *image, executable,
            std::filesystem::copy_options::overwrite_existing);
        std::filesystem::copy_file(
            *image, wintun,
            std::filesystem::copy_options::overwrite_existing);
        const auto executableHash = fileSha256(executable);
        const auto wintunHash = fileSha256(wintun);
        const auto ownGuid = windowsXrayRealityAdapterGuid(
            XrayRealityTunnelInterfaceName);
        expect(executableHash.has_value() && wintunHash.has_value() &&
                   ownGuid.has_value(),
               "test engine hashes unavailable");
        configuration.executablePath = executable;
        configuration.expectedSha256 = *executableHash;
        configuration.wintunPath = wintun;
        configuration.expectedWintunSha256 = *wintunHash;
        configuration.excludedAdapterGuids.push_back(*ownGuid);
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
    value.bytes[3] = 9U;
    return value;
}

XrayRealityConfiguration xrayConfiguration()
{
    XrayRealityConfiguration value;
    value.endpoint.address.address = endpointAddress();
    value.endpoint.address.port = 443U;
    value.userId = {
        0x55U, 0x0eU, 0x84U, 0U, 0xe2U, 0x9bU, 0x41U, 0xd4U,
        0xa7U, 0x16U, 0x44U, 0x66U, 0x55U, 0x44U, 0U, 0U,
    };
    value.realityPublicKey.fill(0x42U);
    value.serverName = "www.example.com";
    value.shortId = {0x01U, 0x23U, 0x45U, 0x67U};
    value.shortIdBytes = 4U;
    value.mtu = 1400U;
    return value;
}

XrayRealityConfiguration shadowsocksConfiguration()
{
    auto value = xrayConfiguration();
    value.entryProtocol = XrayEntryProtocol::Shadowsocks;
    value.userId.fill(0U);
    value.realityPublicKey.fill(0U);
    value.serverName.clear();
    value.shortId.fill(0U);
    value.shortIdBytes = 0U;
    value.tls = false;
    const std::string_view password = "synthetic-ss-password";
    value.password = SecretBytes(std::vector<std::uint8_t>(password.begin(), password.end()));
    expect(isValidXrayEntryConfiguration(value), "synthetic SS runtime fixture is not canonical");
    return value;
}

class FakeLeakGuard final : public IWindowsWireGuardLeakGuard {
public:
    explicit FakeLeakGuard(std::vector<std::string>& events)
        : events_(events) {}

    bool blockingProtectionRequested() const noexcept override
    { return mode != protection::ProtectionMode::NoBlocking; }

    bool install(const std::uint64_t luid,
                 const WireGuardEndpoint&) override
    {
        events_.push_back(luid == WindowsXrayBootstrapLuid
            ? "guard+bootstrap" : "guard+real");
        if (failInstall) {
            return false;
        }
        if (std::ranges::find(active, luid) == active.end()) {
            active.push_back(luid);
        }
        return true;
    }
    bool remove(const std::uint64_t luid) noexcept override
    {
        events_.push_back(luid == WindowsXrayBootstrapLuid
            ? "guard-bootstrap" : "guard-real");
        if (failRemove) {
            return false;
        }
        std::erase(active, luid);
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

    bool failInstall{false};
    bool failRemove{false};
    bool failDisable{false};
    std::vector<std::uint64_t> active;
    std::size_t disableCalls{0U};
    protection::ProtectionMode mode{protection::ProtectionMode::Normal};

private:
    std::vector<std::string>& events_;
};

class FakePolicy final : public IWindowsWireGuardNetworkPolicy {
public:
    FakePolicy(std::vector<std::string>& events,
               std::shared_ptr<FakeLeakGuard> guard)
        : events_(events), guard_(std::move(guard)) {}

    bool prepareUserspaceEndpointLease(
        const std::uint64_t key, const WireGuardEndpoint& value, const bool tcp,
        const std::vector<std::array<std::uint8_t, 16U>>& excluded) override
    {
        events_.push_back("lease+");
        endpoint = value;
        endpointTcp = tcp;
        if (!prepareSucceeds || excluded.empty() || !guard_->install(key, endpoint)) return false;
        endpointLeases[key] = value;
        pending.push_back(key);
        return true;
    }
    std::optional<std::uint64_t> userspaceEndpointLeaseUnderlayLuid(std::uint64_t) const noexcept override
    { return underlayLuid; }
    bool prepareUserspaceStandby(const std::uint64_t luid,
        const WireGuardConfiguration& configuration, const std::uint64_t key) override
    {
        events_.push_back("standby+");
        if (std::ranges::find(pending, key) == pending.end() || !prepareSucceeds) return false;
        endpoint = configuration.peer.endpoint;
        addresses = configuration.interfaceConfiguration.addresses;
        dns = configuration.interfaceConfiguration.dnsServers;
        routes = configuration.peer.allowedNetworks;
        mtu = configuration.interfaceConfiguration.mtu;
        references[luid] = key;
        pending.push_back(luid);
        states[luid] = 0U;
        return guard_->install(luid, endpoint);
    }
    std::vector<std::uint64_t> userspaceEndpointLeaseInterfaceLuids(
        const std::uint64_t key) const noexcept override
    {
        std::vector<std::uint64_t> result;
        for (const auto& [luid, lease] : references) if (lease == key) result.push_back(luid);
        return result;
    }
    bool promoteStandby(const std::uint64_t luid, const WireGuardConfiguration& configuration) override
    {
        events_.push_back("promote");
        if (!commitSucceeds || !states.contains(luid) || states[luid] != 0U) return false;
        if (payloadPreferenceProof && !payloadPreferenceProof(configuration)) return false;
        states[luid] = 1U;
        ++payloadCommits;
        if (afterPromote) afterPromote();
        return true;
    }
    bool suspendActive(const std::uint64_t luid) noexcept override
    {
        events_.push_back("suspend");
        if (!states.contains(luid) || states[luid] != 1U) return false;
        if (suspendSucceeds || partialSuspension) states[luid] = 2U;
        return suspendSucceeds;
    }
    bool resumeActive(const std::uint64_t luid, const WireGuardConfiguration& configuration) override
    {
        events_.push_back("resume");
        if (!commitSucceeds || !states.contains(luid) || states[luid] != 2U) return false;
        if (payloadPreferenceProof && !payloadPreferenceProof(configuration)) return false;
        states[luid] = 1U;
        return true;
    }
    VpnAdapterResult updateUserspaceCaptureRoutes(const std::uint64_t luid,
        const std::vector<WireGuardIpPrefix>& selected) noexcept override
    {
        if (!states.contains(luid) || states[luid] != 1U) return {.error = VpnAdapterError::ObservationFailure};
        captureRoutes[luid] = selected;
        return {};
    }
    std::map<std::uint64_t, std::vector<WireGuardIpPrefix>> captureRoutes;

    bool prepare(const std::uint64_t luid,
                 const WireGuardConfiguration& configuration) override
    {
        events_.push_back("prepare");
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
    bool observe(const std::uint64_t luid,
                 const WireGuardConfiguration&) override
    {
        return observeHealthy && states.contains(luid) && states[luid] == 1U;
    }
    bool observeCurrent(const std::uint64_t luid) override
    {
        events_.push_back("observe-current");
        return observeHealthy && std::ranges::find(pending, luid) != pending.end();
    }
    std::function<void()> afterPromote;
    bool partialSuspension{false};
    bool rollback(const std::uint64_t luid) noexcept override
    {
        events_.push_back("rollback");
        if (states.contains(luid)) states[luid] = 2U;
        return rollbackSucceeds;
    }
    bool release(const std::uint64_t luid) noexcept override
    {
        events_.push_back("release");
        if (!userspaceEndpointLeaseInterfaceLuids(luid).empty() ||
            !releaseSucceeds || !guard_->remove(luid)) {
            return false;
        }
        std::erase(pending, luid);
        endpointLeases.erase(luid);
        references.erase(luid);
        states.erase(luid);
        recovered = false;
        return true;
    }
    bool releaseMissingInterface(const std::uint64_t luid) noexcept override
    {
        events_.push_back("release-missing");
        if (!missingReleaseSucceeds) {
            return false;
        }
        std::erase(pending, luid);
        references.erase(luid);
        states.erase(luid);
        recovered = false;
        return true;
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
    bool rollbackSucceeds{true};
    bool releaseSucceeds{true};
    bool missingReleaseSucceeds{false};
    bool suspendSucceeds{true};
    std::map<std::uint64_t, std::uint64_t> references;
    std::map<std::uint64_t, WireGuardEndpoint> endpointLeases;
    std::map<std::uint64_t, unsigned> states;
    std::function<bool(const WireGuardConfiguration&)> payloadPreferenceProof;
    std::size_t payloadCommits{0U};
    std::vector<std::uint64_t> pending;
    std::optional<std::uint64_t> underlayLuid{17U};
    bool endpointTcp{true};
    WireGuardEndpoint endpoint;
    std::vector<WireGuardIpPrefix> addresses;
    std::vector<WireGuardIpAddress> dns;
    std::vector<WireGuardIpPrefix> routes;
    std::uint16_t mtu{0U};

private:
    std::vector<std::string>& events_;
    std::shared_ptr<FakeLeakGuard> guard_;
};

class FakeWitness final : public IWindowsUserspaceProcessWitness {
public:
    WindowsUserspaceProcessIdentity identity() const noexcept override { return value; }
    bool aliveInOwnedJob() const noexcept override { return alive; }
    WindowsUserspaceListenerState listenerState(std::uint16_t) const noexcept override
    { return alive ? listener : WindowsUserspaceListenerState::Missing; }
    WindowsUserspaceListenerState listener{WindowsUserspaceListenerState::Owned};
    WindowsUserspaceProcessIdentity value{77U, 1001U, 100000U};
    bool alive{true};
};

class FakeProbe final : public IWindowsUserspaceReserveProbe {
public:
    bool arm(const WindowsUserspaceReserveProbeRequest& request) override
    { held = request; ++armCalls; return armSucceeds; }
    WindowsUserspaceReserveProbeSnapshot sample(const WindowsUserspaceReserveProbeRequest& request) noexcept override
    {
        if (!held || request.slotEpoch != held->slotEpoch || request.context != held->context) return {};
        if (suppliedSnapshot) return *suppliedSnapshot;
        const bool proven = realHttpReply ? realHttpReply->healthy : healthy;
        return {.ready = true, .egressHealthy = proven, .domainPathHealthy = proven,
                .hardFailure = hardFailure || (realHttpReply && realHttpReply->hardFailure), .observedAt = observedAt.value_or(std::chrono::steady_clock::now()),
                .processIdentity = request.process->identity(), .slotEpoch = request.slotEpoch,
                .lastStage = lastStage, .sequence = sequence,
                .consecutiveFailures = consecutiveFailures, .actualExitRegion = actualExitRegion,
                .sustainedFailure = consecutiveFailures >= 2U};
    }
    void stop() noexcept override { held.reset(); }
    std::optional<std::chrono::steady_clock::time_point> observedAt;
    std::optional<WindowsUserspaceReserveProbeSnapshot> suppliedSnapshot;
    std::string actualExitRegion;
    bool armSucceeds{true};
    bool healthy{false};
    bool hardFailure{false};
    std::uint64_t sequence{1U};
    std::size_t consecutiveFailures{0U};
    std::optional<WindowsTunnelProbeHttpsVerdict> realHttpReply;
    std::uint8_t lastStage{0U};
    std::size_t armCalls{0U};
    std::optional<WindowsUserspaceReserveProbeRequest> held;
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

class FakeUnderlay final : public IWindowsXrayUnderlayApi {
public:
    explicit FakeUnderlay(std::vector<std::string>& events)
        : events_(events) {}
    std::optional<WindowsXrayUnderlay> resolve(
        const WireGuardIpAddress& endpoint,
        const std::span<const std::array<std::uint8_t, 16U>> excluded)
        noexcept override
    {
        events_.push_back("underlay");
        observedEndpoint = endpoint;
        excludedCount = excluded.size();
        return result;
    }
    std::optional<WindowsXrayUnderlay> result{
        WindowsXrayUnderlay{17U, "Ethernet 2"}};
    WireGuardIpAddress observedEndpoint;
    std::size_t excludedCount{0U};
    std::vector<WireGuardIpPrefix> localPrefixes;
    std::vector<WireGuardIpPrefix> lanPrefixes(std::uint64_t,
        std::span<const std::array<std::uint8_t, 16U>>) noexcept override { return localPrefixes; }
private:
    std::vector<std::string>& events_;
};

class FakeEndpointPermit final : public IWindowsXrayEndpointPermit {
public:
    explicit FakeEndpointPermit(std::vector<std::string>& events) : events_(events) {}
    bool arm(const std::filesystem::path& path, const std::string_view hash,
        const WireGuardEndpoint& peer, const std::uint64_t luid,
        const SplitTunnelMode mode = SplitTunnelMode::Off) noexcept override
    {
        events_.push_back("permit+");
        executable = path;
        expectedHash = hash;
        endpoint = peer;
        underlayLuid = luid;
        directMode = mode;
        held = true; // failure may have published an obligation
        return armSucceeds;
    }
    bool armUdp(const std::filesystem::path& path, const std::string_view hash,
        const WireGuardEndpoint& peer, const std::uint64_t luid,
        const SplitTunnelMode mode) noexcept override
    {
        events_.push_back(mode == SplitTunnelMode::Off ? "wg-endpoint-only" : "wg-direct");
        if (failDirectArm && mode != SplitTunnelMode::Off) return false;
        return arm(path, hash, peer, luid, mode);
    }
    bool observe() noexcept override { return held && observeSucceeds; }
    bool setLanRoutingBlocks(std::uint64_t, const std::span<const WindowsRoutingRuleBlock> blocks,
        const bool applicationBypass = false) noexcept override
    {
        lanBlocks.assign(blocks.begin(), blocks.end());
        lanApplicationBypass = applicationBypass && !blocks.empty();
        return true;
    }
    bool remove() noexcept override
    {
        events_.push_back("permit-");
        if (!removeSucceeds) return false;
        held = false;
        return true;
    }
    bool armSucceeds{true}, observeSucceeds{true}, removeSucceeds{true}, held{false}, failDirectArm{false};
    std::filesystem::path executable;
    std::string expectedHash;
    WireGuardEndpoint endpoint;
    std::uint64_t underlayLuid{0U};
    SplitTunnelMode directMode{SplitTunnelMode::Off};
    std::vector<WindowsRoutingRuleBlock> lanBlocks;
    bool lanApplicationBypass{false};
private:
    std::vector<std::string>& events_;
};

class FakeProcess final : public IWindowsXrayProcessApi {
public:
    bool supportsLiveRoutingRules() const noexcept override { return liveRouting; }
    WindowsXrayRoutingUpdate replaceRoutingRules(const std::uint64_t token,
        const std::span<const std::uint8_t> json) noexcept override
    {
        if (!active || token != 77U) return WindowsXrayRoutingUpdate::Rejected;
        const auto result = std::exchange(nextRoutingResult, WindowsXrayRoutingUpdate::Applied);
        if (result != WindowsXrayRoutingUpdate::Rejected) appliedRouting.assign(json.begin(), json.end());
        return result;
    }
    WindowsXrayRoutingUpdate applicationPolicyControl(const std::uint64_t token,
        const WindowsXrayApplicationPolicyOperation operation, const std::uint64_t revision,
        const std::span<const std::uint8_t> json) noexcept override
    {
        using Operation = WindowsXrayApplicationPolicyOperation;
        using Update = WindowsXrayRoutingUpdate;
        if (!active || token != 77U || !liveApplications) return Update::Rejected;
        if (operation == Operation::Probe) return Update::Applied;
        applicationOperations.push_back(operation);
        if (operation == failApplicationOperation) return Update::Rejected;
        if (operation == Operation::Prepare) {
            applicationRevision = revision;
            stagedApplications.assign(json.begin(), json.end());
            previousApplications = appliedRouting;
        } else if (revision != applicationRevision) {
            return Update::Rejected;
        } else if (operation == Operation::Publish) {
            appliedRouting = stagedApplications;
        } else if (operation == Operation::Hold || operation == Operation::Rollback) {
            appliedRouting = previousApplications;
        }
        return Update::Applied;
    }
    bool asynchronousRetirement() const noexcept override { return retireAsynchronously; }
    bool stopCleanupPending() const noexcept override { return static_cast<bool>(deferredCleanup); }
    VpnAdapterError stopCleanupError() const noexcept override
    { return cleanupTerminal ? VpnAdapterError::RetirementDebt : VpnAdapterError::CleanupFailure; }
    bool stopAndCleanup(std::uint64_t token, std::function<bool()> cleanup) noexcept override
    {
        if (!retireAsynchronously) return IWindowsXrayProcessApi::stopAndCleanup(token, std::move(cleanup));
        if (!deferredCleanup) deferredCleanup = std::move(cleanup);
        return true;
    }
    bool waitForStopCleanup(std::chrono::steady_clock::time_point deadline) noexcept override
    {
        if (cleanupTerminal) return false;
        if (!deferredCleanup) return true;
        observedWaitBudget = deadline - std::chrono::steady_clock::now();
        ++waitCalls;
        if (failStop || !stopAll() || !deferredCleanup()) return false;
        deferredCleanup = {};
        return true;
    }
    std::function<bool()> deferredCleanup;
    std::chrono::steady_clock::duration observedWaitBudget{};
    unsigned waitCalls{0U};
    void resetConnectCancellation() noexcept override { connectCancelled = false; }
    void requestConnectCancellation() noexcept override { connectCancelled = true; }
    VpnAdapterError preflightAdapterCreation() noexcept override { return preflightError; }
    VpnAdapterError lastStartError() const noexcept override { return startError; }
    std::optional<std::uint32_t> lastUnexpectedExitCode() const noexcept override
    { return startupExitCode; }
    explicit FakeProcess(std::vector<std::string>& events)
        : events_(events) {}
    std::optional<WindowsXrayProcessStart> start(
        const WindowsXrayRealityRuntimeConfiguration&,
        SecretBytes json) override
    {
        events_.push_back("process-start");
        received.assign(json.bytes().begin(), json.bytes().end());
        if (failStart) {
            return std::nullopt;
        }
        active = true;
        witness->alive = true;
        entryLiveness = EntryLiveness::Unknown;
        nativeEntryAuthenticated = false;
        return WindowsXrayProcessStart{77U, luid, omitWitness ? nullptr : witness};
    }
    bool stop(const std::uint64_t token) noexcept override
    {
        events_.push_back("process-stop");
        if (token != 77U || failStop) {
            return false;
        }
        active = false;
        witness->alive = false;
        return true;
    }
    bool stopAll() noexcept override
    {
        events_.push_back("process-stop-all");
        if (failStop) {
            return false;
        }
        active = false;
        witness->alive = false;
        return true;
    }
    WindowsXrayProcessHealth health(
        const std::uint64_t token,
        const std::uint64_t observedLuid) noexcept override
    {
        if (healthExitCode) return {.unexpectedExitCode=healthExitCode};
        return active && token == 77U && observedLuid == luid
            ? WindowsXrayProcessHealth{.alive = true, .ready = true, .rxBytes = rxBytes,
                .txBytes = txBytes, .entryLiveness = entryLiveness,
                .nativeEntryAuthenticated = nativeEntryAuthenticated}
            : WindowsXrayProcessHealth{};
    }

    bool failStart{false};
    bool liveRouting{false};
    bool liveApplications{false};
    std::uint64_t applicationRevision{0U};
    std::vector<WindowsXrayApplicationPolicyOperation> applicationOperations;
    std::optional<WindowsXrayApplicationPolicyOperation> failApplicationOperation;
    std::string stagedApplications, previousApplications;
    WindowsXrayRoutingUpdate nextRoutingResult{WindowsXrayRoutingUpdate::Applied};
    std::string appliedRouting;
    bool connectCancelled{false};
    VpnAdapterError preflightError{VpnAdapterError::None};
    VpnAdapterError startError{VpnAdapterError::EngineStartFailure};
    std::optional<std::uint32_t> startupExitCode;
    std::optional<std::uint32_t> healthExitCode;
    std::atomic<bool> failStop{false};
    bool retireAsynchronously{false};
    bool cleanupTerminal{false};
    bool active{false};
    bool omitWitness{false};
    std::uint64_t luid{91U};
    std::uint64_t rxBytes{44U}, txBytes{23U};
    EntryLiveness entryLiveness{EntryLiveness::Unknown};
    bool nativeEntryAuthenticated{false};
    std::shared_ptr<FakeWitness> witness = std::make_shared<FakeWitness>();
    std::vector<std::uint8_t> received;
private:
    std::vector<std::string>& events_;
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
    std::shared_ptr<FakeUnderlay> underlay =
        std::make_shared<FakeUnderlay>(events);
    std::shared_ptr<FakeProcess> process =
        std::make_shared<FakeProcess>(events);
    std::shared_ptr<FakeProbe> probe = std::make_shared<FakeProbe>();
    std::shared_ptr<FakeEndpointPermit> permit = std::make_shared<FakeEndpointPermit>(events);

    std::unique_ptr<WindowsXrayRealityRuntime> runtime()
    {
        return std::make_unique<WindowsXrayRealityRuntime>(
            bundle.configuration, guard, policy, resolver, underlay, process, probe, permit);
    }
};

void boundedRetirementRetriesBackOffAndReportOnlyTransitions()
{
    using Progress = detail::WindowsUserspaceRetirementProgress;
    using Result = detail::WindowsUserspaceRetirementResult;
    auto now = std::chrono::steady_clock::time_point{};
    std::vector<std::chrono::milliseconds> nativePauses, cleanupPauses;
    std::vector<Progress> transitions;
    unsigned attempts = 0U;
    bool terminal = false;
    bool sawTerminal = false;
    auto last = Progress::NativePending;
    const auto recovered = detail::runWindowsUserspaceRetirement([&] {
        ++attempts;
        if (now.time_since_epoch() >= std::chrono::seconds(36)) return Progress::Complete;
        last = now.time_since_epoch() < std::chrono::seconds(8)
            ? Progress::NativePending : Progress::EndpointPending;
        return last;
    }, [&] { return now; }, [&](const auto delay) {
        (last == Progress::NativePending ? nativePauses : cleanupPauses).push_back(delay);
        now += delay;
    }, [] { return false; }, [&](const auto progress) {
        transitions.push_back(progress);
        if (progress == Progress::TerminalDebt) terminal = sawTerminal = true;
        if (progress == Progress::Complete) terminal = false;
    });
    expect(recovered == Result::Complete && sawTerminal && !terminal && attempts > 32U &&
        now.time_since_epoch() >= std::chrono::seconds(36) && now.time_since_epoch() < std::chrono::seconds(41),
        "terminal retirement stopped rechecking exact ownership or could not recover later");
    expect(nativePauses.size() == 32U && std::ranges::all_of(nativePauses, [](const auto delay) {
        return delay == detail::WindowsUserspaceProcessExitPollInterval && delay <= std::chrono::milliseconds(250);
    }), "slow child exit inherited cleanup backoff instead of a fixed process poll");
    expect(std::ranges::any_of(cleanupPauses, [](const auto delay) { return delay == std::chrono::seconds(5); }) &&
        std::ranges::all_of(cleanupPauses, [](const auto delay) { return delay <= std::chrono::seconds(5); }) &&
        transitions == std::vector<Progress>{Progress::NativePending, Progress::EndpointPending,
            Progress::TerminalDebt, Progress::Complete},
        "endpoint retries spun, duplicated terminal diagnostics, or missed the recovered transition");

    now = {};
    transitions.clear();
    std::vector<std::chrono::milliseconds> postTerminalPolls;
    const auto lateExit = detail::runWindowsUserspaceRetirement([&] {
        return now.time_since_epoch() >= std::chrono::milliseconds(32100)
            ? Progress::Complete : Progress::NativePending;
    }, [&] { return now; }, [&](const auto delay) {
        if (now.time_since_epoch() >= std::chrono::seconds(30)) postTerminalPolls.push_back(delay);
        now += delay;
    }, [] { return false; }, [&](const auto progress) { transitions.push_back(progress); });
    expect(lateExit == Result::Complete && !postTerminalPolls.empty() &&
        std::ranges::all_of(postTerminalPolls, [](const auto delay) {
            return delay <= std::chrono::milliseconds(250);
        }) && now.time_since_epoch() >= std::chrono::milliseconds(32100) &&
        now.time_since_epoch() <= std::chrono::milliseconds(32350) &&
        transitions == std::vector<Progress>{Progress::NativePending, Progress::TerminalDebt, Progress::Complete},
        "terminal quarantine delayed natural child exit or duplicated state diagnostics");

    now = {};
    attempts = 0U;
    transitions.clear();
    const auto cancelled = detail::runWindowsUserspaceRetirement([&] {
        ++attempts;
        return Progress::PayloadPending;
    }, [&] { return now; }, [&](const auto delay) { now += delay; },
    [&] { return now.time_since_epoch() >= std::chrono::seconds(40); },
    [&](const auto progress) { transitions.push_back(progress); });
    expect(cancelled == Result::Cancelled && attempts < 15U &&
        transitions == std::vector<Progress>{Progress::PayloadPending, Progress::TerminalDebt},
        "terminal payload debt was retried rapidly, repeatedly logged, or falsely completed");

    attempts = 0U;
    transitions.clear();
    const auto notStarted = detail::runWindowsUserspaceRetirement([&] {
        ++attempts;
        return Progress::NativePending;
    }, [&] { return now; }, [](const auto) {}, [] { return true; },
    [&](const auto progress) { transitions.push_back(progress); });
    expect(notStarted == Result::Cancelled && attempts == 0U && transitions.empty(),
        "a cancelled retirement began another native operation or invented proof of cleanup");
}

void slowChildExitLeavesRoomForNativeRetirementAndServiceResponse()
{
    using Progress = detail::WindowsUserspaceRetirementProgress;
    auto now = std::chrono::steady_clock::time_point{};
    auto observedExit = now;
    const auto result = detail::runWindowsUserspaceRetirement([&] {
        if (now.time_since_epoch() < std::chrono::milliseconds(5100)) return Progress::NativePending;
        observedExit = now;
        now += WindowsUserspaceAdapterRetirementBudget;
        return Progress::Complete;
    }, [&] { return now; }, [&](const auto delay) { now += delay; }, [] { return false; }, [](const auto) {});
    expect(result == detail::WindowsUserspaceRetirementResult::Complete &&
        observedExit.time_since_epoch() >= std::chrono::milliseconds(5100) &&
        observedExit.time_since_epoch() <= std::chrono::milliseconds(5350) &&
        now.time_since_epoch() < LocalAgentUserspaceRetirementWaitBudget &&
        LocalAgentDirectDisconnectBudget >= LocalAgentUserspaceRetirementWaitBudget + std::chrono::seconds(10),
        "slow natural child exit consumed the adapter/helper or client disconnect margin");
}

void retirementCleanupCannotHoldTheReconnectStateMutex()
{
    std::mutex stateMutex, gateMutex;
    std::condition_variable gate;
    bool entered = false, release = false, published = false, completed = false;
    std::function<bool()> cleanup = [&] {
        std::unique_lock lock(gateMutex);
        entered = true;
        gate.notify_all();
        return gate.wait_for(lock, std::chrono::seconds(3), [&] { return release; });
    };
    std::jthread worker([&] {
        completed = detail::finishWindowsUserspaceRetirementCleanup(stateMutex, cleanup,
            [&] { published = true; });
    });
    bool observed = false;
    {
        std::unique_lock lock(gateMutex);
        observed = gate.wait_for(lock, std::chrono::seconds(2), [&] { return entered; });
    }
    const bool reconnectCanEnterItsDeadlineWait = stateMutex.try_lock();
    bool earlyPublish = false;
    if (reconnectCanEnterItsDeadlineWait) {
        earlyPublish = published;
        stateMutex.unlock();
    }
    { std::scoped_lock lock(gateMutex); release = true; }
    gate.notify_all();
    worker.join();
    expect(observed && reconnectCanEnterItsDeadlineWait && !earlyPublish && completed && published && !cleanup,
        "native cleanup held the reconnect state mutex or published before callback completion");

    published = false;
    cleanup = []() -> bool { throw std::runtime_error("isolated cleanup refusal"); };
    expect(!detail::finishWindowsUserspaceRetirementCleanup(stateMutex, cleanup, [&] { published = true; }) &&
        !published && static_cast<bool>(cleanup), "callback exception erased debt or published completion");
    cleanup = [] { return false; };
    expect(!detail::finishWindowsUserspaceRetirementCleanup(stateMutex, cleanup, [&] { published = true; }) &&
        !published && static_cast<bool>(cleanup), "failed cleanup erased callback ownership");
    cleanup = {};
    expect(detail::finishWindowsUserspaceRetirementCleanup(stateMutex, cleanup, [&] { published = true; }) && published,
        "empty cleanup did not publish atomically");
}

void guidAndBundleContractArePinned()
{
    TestEngineBundle bundle;
    const auto guid = windowsXrayRealityAdapterGuid("DevourXray");
    constexpr std::array<std::uint8_t, 16U> expected{
        0xe8U, 0x2fU, 0xebU, 0x60U, 0x19U, 0x6eU, 0xa4U, 0x60U,
        0x49U, 0xb3U, 0x0aU, 0xcdU, 0x79U, 0x3aU, 0xf8U, 0xadU,
    };
    expect(guid == expected &&
               windowsXrayRealityAdapterGuid("DevourXrayS1") ==
                   windowsUserspaceSlotIdentity(ProtocolEngineKind::XrayReality,
                       WindowsUserspaceSlot::Reserve).adapterGuid &&
               !windowsXrayRealityAdapterGuid("xray").has_value() &&
               isValidWindowsXrayRealityRuntimeConfiguration(
                   bundle.configuration),
           "Xray Wintun identity or exact bundle validation drifted");
    bundle.configuration.expectedWintunSha256.front() =
        bundle.configuration.expectedWintunSha256.front() == '0' ? '1' : '0';
    expect(!isValidWindowsXrayRealityRuntimeConfiguration(
               bundle.configuration),
           "wrong side-by-side Wintun digest was accepted");
}

void connectCancellationCrossesAdapterRuntimeAndNativeBoundaries()
{
    Fixture fixture;
    const auto runtime = std::shared_ptr<WindowsXrayRealityRuntime>(fixture.runtime().release());
    XrayRealityAdapter adapter(runtime);
    adapter.requestConnectCancellation();
    expect(fixture.process->connectCancelled, "Xray cancellation stopped before the native boundary");
    adapter.resetConnectCancellation();
    expect(!fixture.process->connectCancelled, "Xray new-connect reset did not reach the native boundary");
    WindowsSystemXrayProcessApi native;
    native.requestConnectCancellation();
    expect(!native.start({}, {}).has_value(),
        "already-cancelled native Xray start reached validation or process creation");
}

void xrayManagedJobCannotKillAResumedChildOnParentClose()
{
    const auto job = CreateJobObjectW(nullptr, nullptr);
    expect(job != nullptr, "Xray managed job fixture unavailable");
    struct JobOwner { HANDLE value; ~JobOwner() { CloseHandle(value); } } owner{job};
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    limits.BasicLimitInformation.ActiveProcessLimit = 1U;
    expect(SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) != FALSE &&
        detail::allowWindowsXrayManagedChildToFinish(job) &&
        QueryInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits), nullptr) != FALSE &&
        (limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) == 0U &&
        (limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS) != 0U &&
        limits.BasicLimitInformation.ActiveProcessLimit == 1U,
        "Xray resumed child retained kill-on-parent-close or lost its one-child containment");
}

void foreignOlderWintunRefusalPrecedesEveryNetworkMutation()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    fixture.events.clear();
    fixture.process->preflightError = VpnAdapterError::SharedDriverUpgradeRequired;
    expect(runtime->start("xray-driver-refusal", xrayConfiguration()).error ==
        VpnAdapterError::SharedDriverUpgradeRequired && fixture.events.empty(),
        "foreign old/unknown Wintun refusal happened after process or network mutation");
    fixture.process->preflightError = VpnAdapterError::None;
    fixture.process->failStart = true;
    fixture.process->startError = VpnAdapterError::SharedDriverUpgradeRequired;
    expect(runtime->start("xray-driver-race", xrayConfiguration()).error ==
        VpnAdapterError::SharedDriverUpgradeRequired && fixture.guard->active.empty(),
        "native launch-time driver refusal lost its precise reason or endpoint cleanup");
}

void startupIsBoundToPhysicalUnderlayAndJournaled()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    const auto result = runtime->start("candidate-xray", xrayConfiguration());
    expect(result.created() && fixture.process->active,
           "Xray runtime did not start");
    const std::string json(
        fixture.process->received.begin(), fixture.process->received.end());
    expect(json.find("\"interface\":\"Ethernet 2\"") != std::string::npos &&
               json.find("\"loglevel\":\"info\"") != std::string::npos &&
               json.find("\"access\":\"none\"") != std::string::npos &&
               json.find("203.0.113.9") != std::string::npos &&
               fixture.policy->addresses.size() == 2U &&
               fixture.policy->dns.size() == 2U &&
               fixture.policy->routes.size() == 4U &&
               fixture.policy->mtu == 1400U &&
               fixture.guard->active == std::vector<std::uint64_t>{WindowsXrayBootstrapLuid, 91U},
           "Xray protected config/network plan was incomplete");
    const auto underlay = std::ranges::find(fixture.events, "underlay");
    const auto bootstrap = std::ranges::find(fixture.events, "lease+");
    const auto process = std::ranges::find(fixture.events, "process-start");
    const auto prepare = std::ranges::find(fixture.events, "standby+");
    const auto commit = std::ranges::find(fixture.events, "promote");
    expect(bootstrap < underlay && underlay < process && process < prepare &&
               prepare < commit,
           "Xray underlay/guard/process/network transaction order changed");
    const auto health = runtime->health(result.handle);
    expect(health.engineHealthy && !health.nativeAuthenticated &&
               health.rxObserved && !health.hardFailure &&
               health.rxBytes == 44U && health.txBytes == 23U,
           "Xray process/network state was not observed or local counters authenticated Reality");
    fixture.events.clear();
    expect(runtime->stop(result.handle).succeeded(), "Xray stop failed");
    const auto rollback = std::ranges::find(fixture.events, "rollback");
    const auto release = std::ranges::find(fixture.events, "release");
    const auto processStop = std::ranges::find(fixture.events, "process-stop");
    expect(rollback < release && release < processStop &&
               fixture.guard->active.empty() && !fixture.process->active &&
               fixture.guard->disableCalls == 0U,
           "Xray process exited before routes/DNS/guard were restored");
}

void admittedInversePolicyReachesTheOwnedEngineAndReserve()
{
    Fixture fixture;
    auto store = std::make_shared<SplitTunnelPolicyStore>();
    SplitTunnelPolicy policy;
    policy.mode = SplitTunnelMode::Include;
    policy.domains = {"example.com"};
    policy.prefixes = {{0x08080808U, 32U}};
    store->set(policy);
    fixture.bundle.configuration.splitTunnel = store;
    auto runtime = fixture.runtime();
    const auto started = runtime->start("inverse-primary", xrayConfiguration());
    const std::string json(fixture.process->received.begin(), fixture.process->received.end());
    expect(started.created() &&
               json.find("\"domain\":[\"domain:example.com\"]") != std::string::npos &&
               json.find("\"ip\":[\"8.8.8.8/32\"]") != std::string::npos &&
               json.find("\"routeOnly\":true") != std::string::npos &&
               json.find("\"protocol\":\"freedom\"") == std::string::npos,
           "active inverse policy was omitted or captured selected traffic gained a direct fallback");
    expect(runtime->stop(started.handle).succeeded(), "inverse primary failed to stop safely");

    fixture.bundle.configuration.slot = WindowsUserspaceSlot::Reserve;
    fixture.bundle.configuration.interfaceAlias = L"DevourXrayS1";
    fixture.bundle.configuration.excludedAdapterGuids.push_back(
        windowsUserspaceSlotIdentity(ProtocolEngineKind::XrayReality,
                                    WindowsUserspaceSlot::Reserve).adapterGuid);
    auto reserve = fixture.runtime();
    const auto standby = reserve->startStandby("inverse-reserve", xrayConfiguration());
    const std::string reserveJson(fixture.process->received.begin(), fixture.process->received.end());
    expect(standby.created() &&
               reserveJson.find("\"name\":\"DevourXrayS1\"") != std::string::npos &&
               reserveJson.find("\"domain\":[\"domain:example.com\"]") != std::string::npos &&
               reserveJson.find("\"inboundTag\":[\"devour-tun\",\"devour-reserve-probe\"],\"outboundTag\":\"devour-reality\"") != std::string::npos,
           "reserve engine lost the inverse policy or private entry proof routing");
    expect(reserve->stop(standby.handle).succeeded(), "inverse reserve failed to stop safely");
}

void applicationRoutingRequiresPhysicalPermitBeforeEveryEntryLaunch()
{
    for (const auto mode : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        for (const auto protocol : {XrayEntryProtocol::VlessReality, XrayEntryProtocol::VlessTls,
                                   XrayEntryProtocol::Vmess, XrayEntryProtocol::Trojan,
                                   XrayEntryProtocol::Shadowsocks}) {
            Fixture fixture;
            auto store = std::make_shared<SplitTunnelPolicyStore>();
            SplitTunnelPolicy policy;
            policy.mode = policy.applicationsMode = mode;
            policy.executables = {"C:\\Programs\\Selected.exe"};
            expect(isValidSplitTunnelPolicy(policy), "application runtime policy fixture is invalid");
            store->set(policy);
            fixture.bundle.configuration.splitTunnel = store;
            fixture.bundle.configuration.routingSnapshotPath = fixture.bundle.directory /
                "inverse-sites" / "xray-routing-v1.json";
            auto runtime = fixture.runtime();
            auto configuration = protocol == XrayEntryProtocol::Shadowsocks
                ? shadowsocksConfiguration() : xrayConfiguration();
            configuration.entryProtocol = protocol;
            if (protocol == XrayEntryProtocol::VlessTls || protocol == XrayEntryProtocol::Vmess ||
                protocol == XrayEntryProtocol::Trojan) {
                configuration.realityPublicKey.fill(0U);
                configuration.shortId.fill(0U);
                configuration.shortIdBytes = 0U;
                if (protocol == XrayEntryProtocol::VlessTls) configuration.flow = XrayRealityFlow::None;
            }
            if (protocol == XrayEntryProtocol::Trojan) {
                configuration.userId.fill(0U);
                const std::string password = "synthetic-trojan-password";
                configuration.password = SecretBytes(std::vector<std::uint8_t>(password.begin(), password.end()));
            }
            const auto started = runtime->start("application-entry", std::move(configuration));
            const std::string json(fixture.process->received.begin(), fixture.process->received.end());
            const auto position = [&](const std::string_view event) { return std::ranges::find(fixture.events, event); };
            expect(started.created() && fixture.permit->held && fixture.permit->directMode == mode &&
                       fixture.permit->underlayLuid == 17U && position("underlay") < position("permit+") &&
                       position("permit+") < position("process-start") &&
                       json.find("\"protocol\":\"freedom\"") != std::string::npos &&
                       json.find("\"sockopt\":{\"interface\":\"devour-luid/17/Ethernet 2\"}") != std::string::npos,
                   "application entry launched without its exact physical egress protection or direct binding");
            if (mode == SplitTunnelMode::Include)
                expect(json.find("devour-policy/") != std::string::npos,
                       "inverse application entry lost its live selected-destination snapshot");
            fixture.events.clear();
            expect(runtime->stop(started.handle).succeeded() && !fixture.permit->held &&
                       position("process-stop") < position("permit-"),
                   "application direct permit outlived cleanup or disappeared before the exact child stopped");
        }
    }
}

void applicationRoutingRefusesMissingSnapshotAndUnprovenUnderlay()
{
    for (const unsigned failure : {0U, 1U, 2U, 3U}) {
        Fixture fixture;
        auto store = std::make_shared<SplitTunnelPolicyStore>();
        SplitTunnelPolicy policy;
        policy.mode = policy.applicationsMode = SplitTunnelMode::Include;
        policy.executables = {"C:\\Programs\\Selected.exe"};
        expect(isValidSplitTunnelPolicy(policy), "application failure fixture is invalid");
        store->set(policy);
        fixture.bundle.configuration.splitTunnel = store;
        fixture.bundle.configuration.routingSnapshotPath = fixture.bundle.directory /
            "inverse-sites" / "xray-routing-v1.json";
        if (failure == 0U) fixture.bundle.configuration.routingSnapshotPath.clear();
        if (failure == 1U) fixture.policy->underlayLuid = 18U;
        if (failure == 2U) fixture.permit->armSucceeds = false;
        if (failure == 3U) fixture.permit->observeSucceeds = false;
        auto runtime = fixture.runtime();
        expect(!runtime->start("unsafe-application-entry", xrayConfiguration()).created() &&
                   std::ranges::find(fixture.events, "process-start") == fixture.events.end() &&
                   !fixture.permit->held && fixture.policy->pending.empty(),
               "application routing launched without the snapshot, exact underlay or observed permit");
    }
}

void hostnameIsResolvedBeforeUnderlaySelection()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    auto configuration = xrayConfiguration();
    configuration.endpoint.hostname = "edge.example.com";
    configuration.endpoint.address.address = {};
    const auto result = runtime->start(
        "candidate-xray-host", std::move(configuration));
    expect(result.created() &&
               fixture.resolver->observedHostname == "edge.example.com" &&
               fixture.underlay->observedEndpoint == endpointAddress(),
           "hostname was not resolved before physical route selection");
}

void signedXrayLanKeepsPrivateNetworksOutsideEveryRuntimePayload()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    auto configuration = xrayConfiguration(); configuration.excludeLan = true;
    const auto started = runtime->start("xray-lan",std::move(configuration));
    expect(started.created() && wireGuardAllowedNetworksExcludeLan(fixture.policy->routes),
        "Xray signed LAN flag did not reach the managed native route plan");
    expect(runtime->suspendActive(started.handle).succeeded() && runtime->resumeActive(started.handle).succeeded() &&
        wireGuardAllowedNetworksExcludeLan(fixture.policy->routes),"Xray resume lost LAN route complement");
    expect(runtime->stop(started.handle).succeeded(),"Xray LAN cleanup failed");
    const auto normal = runtime->start("xray-normal",xrayConfiguration());
    expect(normal.created() && fixture.policy->routes.size() == 4U &&
        !wireGuardAllowedNetworksExcludeLan(fixture.policy->routes),"normal Xray inherited previous LAN flag");
    expect(runtime->stop(normal.handle).succeeded(),"normal Xray cleanup after LAN failed");
}

void newEntryProtocolsKeepHostnameProtectionAndCleanupBoundaries()
{
    for (const auto protocol : {XrayEntryProtocol::Vmess, XrayEntryProtocol::Trojan}) {
        Fixture fixture;
        auto runtime = fixture.runtime();
        fixture.events.clear();
        auto configuration = xrayConfiguration();
        configuration.entryProtocol = protocol;
        configuration.endpoint.hostname = "edge.example.com";
        configuration.endpoint.address.address = {};
        configuration.realityPublicKey.fill(0U);
        configuration.shortId.fill(0U);
        configuration.shortIdBytes = 0U;
        configuration.network = XrayStreamNetwork::WebSocket;
        configuration.websocketHost = "cdn.example.com";
        configuration.websocketPath = "/vpn";
        if (protocol == XrayEntryProtocol::Trojan) {
            configuration.userId.fill(0U);
            const std::string_view password = "test-only-trojan";
            configuration.password = SecretBytes(
                std::vector<std::uint8_t>(password.begin(), password.end()));
        } else {
            configuration.vmessSecurity = XrayVmessSecurity::Chacha20Poly1305;
        }
        const auto result = runtime->start("candidate-new-entry", std::move(configuration));
        expect(result.created() && fixture.process->active &&
                   fixture.policy->endpointTcp && !fixture.permit->held &&
                   runtime->candidateId(result.handle) == "candidate-new-entry" &&
                   runtime->interfaceLuid(result.handle) == 91U &&
                   fixture.resolver->observedHostname == "edge.example.com" &&
                   fixture.underlay->observedEndpoint == endpointAddress() &&
                   fixture.underlay->excludedCount == fixture.bundle.configuration.excludedAdapterGuids.size() &&
                   fixture.policy->endpoint.address == endpointAddress() &&
                   fixture.policy->endpoint.port == 443U && fixture.policy->mtu == 1400U &&
                   fixture.policy->routes.size() == 4U && fixture.policy->payloadCommits == 1U &&
                   fixture.guard->active == std::vector<std::uint64_t>{WindowsXrayBootstrapLuid, 91U},
               "new Xray entry bypassed hostname resolution, fixed slot or physical endpoint protection");
        const auto resolved = std::ranges::find(fixture.events, "resolve");
        const auto lease = std::ranges::find(fixture.events, "lease+");
        const auto underlay = std::ranges::find(fixture.events, "underlay");
        const auto started = std::ranges::find(fixture.events, "process-start");
        const auto prepared = std::ranges::find(fixture.events, "standby+");
        const auto promoted = std::ranges::find(fixture.events, "promote");
        expect(resolved < lease && lease < underlay && underlay < started &&
                   started < prepared && prepared < promoted && promoted != fixture.events.end(),
               "new entry started before its resolved endpoint and payload were protected");
        const std::string json(fixture.process->received.begin(), fixture.process->received.end());
        const auto contains = [&](const std::string_view text) { return json.find(text) != std::string::npos; };
        expect(contains(protocol == XrayEntryProtocol::Vmess ? "\"protocol\":\"vmess\"" : "\"protocol\":\"trojan\"") &&
                   contains(protocol == XrayEntryProtocol::Vmess ? "\"security\":\"chacha20-poly1305\"" : "\"password\":\"test-only-trojan\"") &&
                   contains("\"address\":\"203.0.113.9\"") && !contains("edge.example.com") &&
                   contains("\"network\":\"ws\"") && contains("\"security\":\"tls\"") &&
                   contains("\"serverName\":\"www.example.com\"") && contains("\"allowInsecure\":false") &&
                   contains("\"wsSettings\":{\"path\":\"/vpn\",\"host\":\"cdn.example.com\"}") &&
                   contains("\"sockopt\":{\"interface\":\"Ethernet 2\"}") &&
                   contains("\"name\":\"DevourXray\"") && contains("\"listen\":\"127.0.0.1\"") &&
                   contains("\"outboundTag\":\"devour-reality\"") && !contains("\"protocol\":\"vless\"") &&
                   !contains("realitySettings") && !contains("publicKey") && !contains("shortId") && !contains("\"flow\""),
               "new runtime entry lost protocol/TLS/WS identity or retained VLESS/Reality credentials");
        fixture.events.clear();
        expect(runtime->stop(result.handle).succeeded() && runtime->instances().empty() &&
                   !fixture.process->active && fixture.policy->pending.empty() &&
                   fixture.policy->references.empty() && fixture.guard->active.empty() &&
                   fixture.guard->disableCalls == 0U,
               "new entry cleanup left a child, route lease or guard obligation");
        const auto rollback = std::ranges::find(fixture.events, "rollback");
        const auto release = std::ranges::find(fixture.events, "release");
        const auto stopped = std::ranges::find(fixture.events, "process-stop");
        expect(rollback < release && release < stopped && stopped != fixture.events.end(),
               "new entry stopped its fake process before withdrawing the payload policy");
    }
}

void shadowsocksBindsBothTransportsBeforeLaunchAndRetainsTheirLifetime()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    auto configuration = shadowsocksConfiguration();
    configuration.endpoint.hostname = "ss.example.com";
    configuration.endpoint.address.address = {};
    const auto result = runtime->start("candidate-ss", std::move(configuration));
    expect(result.created() && !fixture.policy->endpointTcp && fixture.permit->held &&
        fixture.permit->executable == fixture.bundle.configuration.executablePath &&
        fixture.permit->expectedHash == fixture.bundle.configuration.expectedSha256 &&
        fixture.permit->endpoint == fixture.policy->endpoint && fixture.permit->endpoint.address == endpointAddress() &&
        fixture.permit->underlayLuid == 17U, "SS lost its pinned application or exact resolved physical endpoint");
    const auto position = [&](const std::string_view event) { return std::ranges::find(fixture.events, event); };
    expect(position("resolve") < position("lease+") && position("lease+") < position("underlay") &&
        position("underlay") < position("permit+") && position("permit+") < position("process-start") &&
        position("process-start") < position("standby+") && position("standby+") < position("promote"),
        "SS executed before both scoped transports and its durable lease were protected");
    const std::string json(fixture.process->received.begin(), fixture.process->received.end());
    expect(json.find("\"protocol\":\"shadowsocks\"") != std::string::npos &&
        json.find("\"sockopt\":{\"interface\":\"Ethernet 2\"}") != std::string::npos,
        "SS did not use Xray's protected physical interface binding");
    fixture.events.clear();
    expect(runtime->suspendActive(result.handle).succeeded() && runtime->resumeActive(result.handle).succeeded() &&
        fixture.permit->held && std::ranges::find(fixture.events, "permit-") == fixture.events.end(),
        "suspend/resume replaced or withdrew the SS transport protection");
    fixture.permit->observeSucceeds = false;
    expect(runtime->health(result.handle).hardFailure && runtime->suspendActive(result.handle).succeeded(),
        "SS lost scoped permits without a hard health failure");
    fixture.events.clear();
    expect(!runtime->resumeActive(result.handle).succeeded() &&
        std::ranges::find(fixture.events, "resume") == fixture.events.end(),
        "SS resumed payload routing without observing both protected transports");
    fixture.permit->observeSucceeds = true;
    fixture.events.clear();
    expect(runtime->stop(result.handle).succeeded() && !fixture.permit->held && fixture.policy->pending.empty() &&
        fixture.guard->disableCalls == 0U, "SS teardown left a transport hole or disabled the global block");
    const auto stopped = position("process-stop"), removed = position("permit-");
    expect(stopped < removed && removed != fixture.events.end() &&
        std::find(removed, fixture.events.end(), "rollback") != fixture.events.end(),
        "SS lease or application permit was released before the exact child stopped");
}

void shadowsocksFailuresNeverLaunchWithoutScopedProtectionOrForgetCleanup()
{
    for (const unsigned failure : {0U, 1U, 2U, 3U}) {
        Fixture fixture;
        auto runtime = fixture.runtime();
        if (failure == 0U) fixture.policy->underlayLuid = 18U;
        if (failure == 1U) fixture.permit->armSucceeds = false;
        if (failure == 2U) fixture.permit->observeSucceeds = false;
        if (failure == 3U) fixture.process->failStart = true;
        const auto result = runtime->start("candidate-ss", shadowsocksConfiguration());
        expect(!result.created() && !fixture.process->active && !fixture.permit->held &&
            fixture.policy->pending.empty() && fixture.guard->disableCalls == 0U,
            "SS startup failure left a live child, transport permit or lease");
        if (failure != 3U) expect(std::ranges::find(fixture.events, "process-start") == fixture.events.end(),
            "SS launched before exact interface, publication and readback were proven");
    }
    Fixture fixture;
    auto runtime = fixture.runtime();
    const auto started = runtime->start("candidate-ss", shadowsocksConfiguration());
    expect(started.created(), "SS cleanup fixture did not start");
    fixture.permit->removeSucceeds = false;
    expect(!runtime->stop(started.handle).succeeded() && runtime->cleanupDebt() && fixture.permit->held &&
        !runtime->retirementPayloadDetached() && !fixture.policy->pending.empty() && !fixture.process->active,
        "SS failed permit removal erased its durable cleanup obligation");
    expect(!runtime->start("replacement", shadowsocksConfiguration()).created(),
        "SS slot was reused while old transport protection cleanup was outstanding");
    fixture.permit->removeSucceeds = true;
    expect(runtime->recover().succeeded() && !runtime->cleanupDebt() && !fixture.permit->held,
        "SS permit cleanup could not safely retry");
}

void shadowsocksDeferredRetirementRetainsPermitUntilTheChildStops()
{
    Fixture fixture;
    fixture.process->retireAsynchronously = true;
    auto runtime = fixture.runtime();
    const auto started = runtime->start("candidate-ss", shadowsocksConfiguration());
    expect(started.created() && runtime->stop(started.handle).succeeded() && fixture.permit->held &&
        fixture.process->active && fixture.process->stopCleanupPending() && runtime->cleanupDebt(),
        "SS asynchronous Stop released its transport permit before native child retirement");
    fixture.events.clear();
    expect(fixture.process->waitForStopCleanup(std::chrono::steady_clock::now() + std::chrono::seconds(10)) &&
        !fixture.permit->held && !fixture.process->active && fixture.policy->pending.empty() &&
        !runtime->cleanupDebt(), "SS deferred callback did not release its exact protected lease");
    expect(std::ranges::find(fixture.events, "process-stop-all") < std::ranges::find(fixture.events, "permit-"),
        "SS deferred callback revoked protection before stopping its child");
}

void failedProcessCannotLeaveBootstrapPermit()
{
    Fixture fixture;
    fixture.process->failStart = true;
    auto runtime = fixture.runtime();
    const auto result = runtime->start("candidate-xray", xrayConfiguration());
    expect(result.error == VpnAdapterError::EngineStartFailure &&
               fixture.guard->active.empty() &&
               fixture.guard->disableCalls == 0U,
           "failed Xray process left fail-open/bootstrap state");
}

void childExitReasonSurvivesStartupAndHealthFailure()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    fixture.process->failStart = true;
    fixture.process->startupExitCode = 23U;
    expect(runtime->start("candidate-xray", xrayConfiguration()).error == VpnAdapterError::EngineExited &&
        fixture.guard->active.empty(), "Xray child exit was hidden behind generic adapter creation failure");
    fixture.process->failStart = false;
    fixture.process->startupExitCode.reset();
    const auto started = runtime->start("candidate-xray", xrayConfiguration());
    expect(started.created(), "failed Xray attempt poisoned retry");
    fixture.process->healthExitCode = 31U;
    const auto health = runtime->health(started.handle);
    expect(health.hardFailure && health.error == VpnAdapterError::EngineExited,
        "an unexpected active Xray exit did not carry its fixed failure category");
}

void quietEngineLogsBackOffAndResetWhenDataArrives()
{
    using namespace std::chrono_literals;
    WindowsUserspaceLogBackoff backoff;
    const std::array expected{25ms, 50ms, 100ms, 200ms, 200ms};
    for (const auto delay : expected)
        expect(backoff.idle() == delay, "quiet engine log delay did not back off within bounds");
    backoff.received();
    expect(backoff.idle() == 25ms, "engine log activity did not restore the fast read cadence");
}

void fatalEngineMessagesAreBoundedAndRedacted()
{
    using Category = WindowsXrayFatalCategory;
    expect(classifyWindowsXrayFatalLogLine("Failed to start: main: failed to load config files: [stdin:] > private text") ==
               Category::ConfigurationLoad &&
        classifyWindowsXrayFatalLogLine("Failed to start: app/proxyman/inbound: proxy/tun: private device text") ==
               Category::TunInitialization &&
        classifyWindowsXrayFatalLogLine("Failed to start: private arbitrary startup text") == Category::Startup &&
        classifyWindowsXrayFatalLogLine("private non-fatal line with Failed to start: text") == Category::None,
        "Xray fatal output was discarded or arbitrary log text was treated as a fatal prefix");
    WindowsUserspaceLogLines lines;
    std::vector<Category> seen;
    const auto observe = [&](const std::string_view line) { seen.push_back(classifyWindowsXrayFatalLogLine(line)); };
    lines.feed(std::string(4097U, 'x'), observe);
    lines.feed("Failed to start: private tail\nFailed to sta", observe);
    lines.feed("rt: failed to listen private local address\n", observe);
    expect(seen == std::vector<Category>{Category::LocalListener},
        "an oversized Xray log tail became a fatal line or fragmented fatal line was lost");
    expect(devour::agent::detail::windowsUserspaceDiagnosticProtocol(ProtocolEngineKind::XrayReality) == 3U,
        "Xray child-exit diagnostics used a different protocol ordinal than the session");
}

void failedCleanupDoesNotEraseThePrimaryEngineReason()
{
    Fixture fixture;
    const auto directory = fixture.bundle.directory / "diagnostics";
    expect(devour::diagnostics::start({.directory = directory, .role = devour::diagnostics::Role::Agent}),
        "Xray diagnostic test sink did not start");
    auto runtime = fixture.runtime();
    fixture.process->failStart = true;
    fixture.process->failStop = true;
    fixture.process->startupExitCode = 23U;
    expect(runtime->start("candidate-with-secret-name", xrayConfiguration()).error == VpnAdapterError::CleanupFailure,
        "Xray cleanup debt was hidden behind its primary engine error");
    fixture.process->failStop = false;
    expect(runtime->stopAll().succeeded(), "Xray cleanup retry failed");
    runtime.reset();
    devour::diagnostics::stop();
    std::ifstream stream(directory / "diagnostic-current.jsonl", std::ios::binary);
    const std::string contents((std::istreambuf_iterator<char>(stream)), std::istreambuf_iterator<char>());
    expect(contents.find("\"operation\":111") != std::string::npos &&
        contents.find("\"adapter_error\":13") != std::string::npos &&
        contents.find("\"protocol\":3") != std::string::npos &&
        contents.find("candidate-with-secret-name") == std::string::npos &&
        contents.find("203.0.113.9") == std::string::npos,
        "Xray cleanup failure erased the primary numeric reason or leaked private input");
}

void recoveryCanReleaseAVanishedUserspaceTun()
{
    Fixture fixture;
    fixture.policy->recovered = true;
    fixture.policy->pending = {88U, 91U, WindowsXrayBootstrapLuid};
    fixture.policy->references[91U] = WindowsXrayBootstrapLuid;
    fixture.policy->missingReleaseSucceeds = true;
    auto runtime = fixture.runtime();
    fixture.events.clear();
    const auto result = runtime->recover();
    expect(result.succeeded() && fixture.policy->pending == std::vector<std::uint64_t>{88U} &&
               std::ranges::find(fixture.events, "release-missing") !=
                   fixture.events.end() &&
               !fixture.policy->references.contains(91U),
           "vanished Xray TUN recovery touched another shared-policy leg");
}

struct PoolFixture : Fixture {
    std::shared_ptr<FakeProcess> reserveProcess = std::make_shared<FakeProcess>(events);
    std::shared_ptr<FakeProbe> reserveProbe = std::make_shared<FakeProbe>();
    std::shared_ptr<FakeEndpointPermit> reservePermit = std::make_shared<FakeEndpointPermit>(events);
    std::shared_ptr<WindowsXrayRealityRuntime> primary;
    std::shared_ptr<WindowsXrayRealityRuntime> reserve;
    std::unique_ptr<WindowsXrayRealityRuntimePool> pool;

    explicit PoolFixture(const SplitTunnelMode applicationsMode = SplitTunnelMode::Off)
    {
        if (applicationsMode != SplitTunnelMode::Off) {
            bundle.configuration.splitTunnel = std::make_shared<SplitTunnelPolicyStore>();
            bundle.configuration.splitTunnel->set({.mode = applicationsMode,
                .applicationsMode = applicationsMode, .executables = {"C:\\Programs\\Selected.exe"}});
            bundle.configuration.routingSnapshotPath = bundle.directory / "inverse-sites" / "xray-routing-v1.json";
        }
        const auto& slot = windowsUserspaceSlotIdentity(
            ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Reserve);
        bundle.configuration.excludedAdapterGuids.push_back(slot.adapterGuid);
        auto reserveConfiguration = bundle.configuration;
        reserveConfiguration.slot = WindowsUserspaceSlot::Reserve;
        reserveConfiguration.interfaceAlias.assign(slot.tunName.begin(), slot.tunName.end());
        reserveProcess->luid = 92U;
        reserveProcess->rxBytes = 0U;
        reserveProcess->txBytes = 0U;
        reserveProcess->witness->value.processId = 1002U;
        primary = runtime();
        reserve = std::make_shared<WindowsXrayRealityRuntime>(
            std::move(reserveConfiguration), guard, policy, resolver, underlay, reserveProcess, reserveProbe, reservePermit);
        pool = std::make_unique<WindowsXrayRealityRuntimePool>(primary, reserve);
    }
};

VpnStandbyProbeContext probeContext(const std::string_view candidateId)
{
    return {.selection = {"22222222-2222-4222-8222-222222222222",
                "33333333-3333-4333-8333-333333333333", 1U, std::string(candidateId)},
            .expectedExitRegion = "de"};
}

XrayRealityConfiguration plainVmessConfiguration()
{
    auto value = xrayConfiguration();
    value.entryProtocol = XrayEntryProtocol::Vmess;
    value.realityPublicKey.fill(0U);
    value.shortId.fill(0U);
    value.shortIdBytes = 0U;
    value.tls = false;
    value.serverName.clear();
    expect(isValidXrayEntryConfiguration(value), "plain VMess fixture is not canonical");
    return value;
}

XrayRealityConfiguration tlsEntryConfiguration(const XrayEntryProtocol protocol)
{
    auto value = xrayConfiguration();
    value.entryProtocol = protocol;
    value.realityPublicKey.fill(0U);
    value.shortId.fill(0U);
    value.shortIdBytes = 0U;
    if (protocol == XrayEntryProtocol::VlessTls) value.flow = XrayRealityFlow::None;
    if (protocol == XrayEntryProtocol::Trojan) {
        value.userId.fill(0U);
        const std::string_view wrongPassword = "synthetic-wrong-trojan-password";
        value.password = SecretBytes(std::vector<std::uint8_t>(wrongPassword.begin(), wrongPassword.end()));
    }
    expect(isValidXrayEntryConfiguration(value), "TLS entry fixture is not canonical");
    return value;
}

void outerTlsWithRejectedCredentialsCannotReachInitialOnline()
{
    using namespace devour::failover;
    for (const auto protocol : {XrayEntryProtocol::Trojan, XrayEntryProtocol::VlessTls, XrayEntryProtocol::Vmess}) {
        Fixture fixture;
        auto runtime = fixture.runtime();
        const auto active = runtime->start("rejected-tls-entry", tlsEntryConfiguration(protocol));
        expect(active.created() && runtime->armStandbyReadiness(active.handle,
            probeContext("rejected-tls-entry")).succeeded(), "rejected TLS fixture did not arm");
        // Model an old child emitting Alive after outer TLS with invalid proxy
        // credentials. Owned HTTPS requests fail, as they do for a wrong Trojan
        // password, and ordinary stream close later becomes Unknown.
        fixture.process->entryLiveness = EntryLiveness::Alive;
        fixture.process->nativeEntryAuthenticated = true;
        FakeMultiTunnelAgent agent;
        agent.setMaximumConcurrentTunnels(1U);
        const SteadyClock clock;
        FailoverController controller({Candidate{.id = "rejected-tls-entry", .entryCode = "entry",
            .protocol = protocol == XrayEntryProtocol::Trojan ? "trojan" :
                protocol == XrayEntryProtocol::VlessTls ? "vless_tls" : "vmess"}}, {}, agent, clock);
        const auto publish = [&](const VpnAdapterHealth& health) {
            agent.scriptHealth("rejected-tls-entry", {.engineHealthy = health.engineHealthy,
                .nativeAuthenticated = health.nativeAuthenticated, .rxObserved = health.rxObserved,
                .dnsHealthy = health.dnsHealthy, .egressProbeHealthy = health.egressProbeHealthy,
                .hardFailure = health.hardFailure, .receiveRequired = health.receiveRequired,
                .peerStatisticsAvailable = health.peerStatisticsAvailable, .probeFresh = health.probeFresh,
                .egressCheckFailed = health.confirmedEgressFailure});
        };
        publish(runtime->health(active.handle));
        controller.connect();
        for (std::uint64_t cycle = 1U; cycle <= 4U; ++cycle) {
            fixture.probe->sequence = cycle;
            fixture.probe->consecutiveFailures = static_cast<std::size_t>(cycle);
            if (cycle > 1U) fixture.process->entryLiveness = EntryLiveness::Unknown;
            const auto rejected = runtime->health(active.handle);
            expect(!vpnAdapterReady(rejected) && !rejected.nativeAuthenticated &&
                rejected.entryLiveness == EntryLiveness::Unknown && !rejected.hardFailure,
                "outer TLS or failed credential proof manufactured initial entry authentication");
            publish(rejected);
            controller.pollHealth();
            expect(controller.state() == ConnectionState::Connecting,
                "wrong-password Trojan/TLS or invalid VLESS/VMess credentials reached initial Online");
        }
        fixture.probe->healthy = true;
        ++fixture.probe->sequence;
        const auto proved = runtime->health(active.handle);
        publish(proved);
        controller.pollHealth();
        expect(vpnAdapterReady(proved) && proved.entryLiveness == EntryLiveness::Alive &&
            controller.state() == ConnectionState::Online,
            "successful fresh owned TLS proxy proof did not establish initial Online");
        fixture.probe->healthy = false;
        ++fixture.probe->sequence;
        const auto failed = runtime->health(active.handle);
        publish(failed);
        controller.pollHealth();
        expect(vpnAdapterReady(failed) && failed.entryLiveness == EntryLiveness::Unknown &&
            controller.state() == ConnectionState::Online,
            "later failed proof discarded established TLS entry or invented fresh Alive");
        fixture.process->entryLiveness = EntryLiveness::Dead;
        fixture.probe->healthy = true;
        ++fixture.probe->sequence;
        const auto dead = runtime->health(active.handle);
        expect(dead.entryLiveness == EntryLiveness::Dead && dead.hardFailure && !dead.nativeAuthenticated,
            "owned TLS success overrode authoritative native Dead");
        fixture.process->entryLiveness = EntryLiveness::Unknown;
        fixture.process->healthExitCode = 23U;
        const auto exited = runtime->health(active.handle);
        expect(exited.entryLiveness == EntryLiveness::Dead && exited.hardFailure &&
            !exited.nativeAuthenticated && exited.error == VpnAdapterError::EngineExited,
            "owned TLS success overrode actual child exit");
    }
    std::cout << "PASS: rejected Trojan/VLESS/VMess TLS never initial Online; owned proof, Unknown hold, Dead controls\n";
}

void authenticatedRealityCanReachInitialOnlineWithoutPublicProof()
{
    using namespace devour::failover;
    Fixture fixture;
    auto runtime = fixture.runtime();
    const auto active = runtime->start("authenticated-reality", xrayConfiguration());
    expect(active.created() && runtime->armStandbyReadiness(active.handle,
        probeContext("authenticated-reality")).succeeded(), "authenticated REALITY fixture did not arm");
    fixture.process->entryLiveness = EntryLiveness::Alive;
    fixture.process->nativeEntryAuthenticated = true;
    const auto health = runtime->health(active.handle);
    expect(vpnAdapterReady(health) && health.entryLiveness == EntryLiveness::Alive && !health.probeFresh,
        "authenticated REALITY handshake incorrectly required public proof");
    FakeMultiTunnelAgent agent;
    agent.setMaximumConcurrentTunnels(1U);
    agent.scriptHealth("authenticated-reality", {.engineHealthy = health.engineHealthy,
        .nativeAuthenticated = health.nativeAuthenticated, .rxObserved = health.rxObserved,
        .dnsHealthy = health.dnsHealthy, .egressProbeHealthy = health.egressProbeHealthy,
        .hardFailure = health.hardFailure, .receiveRequired = health.receiveRequired,
        .peerStatisticsAvailable = health.peerStatisticsAvailable, .probeFresh = health.probeFresh});
    const SteadyClock clock;
    FailoverController controller({Candidate{.id = "authenticated-reality", .entryCode = "entry",
        .protocol = "xray_client"}}, {}, agent, clock);
    controller.connect();
    controller.pollHealth();
    expect(controller.state() == ConnectionState::Online,
        "authenticated REALITY handshake failed to reach initial Online");
    std::cout << "PASS: authenticated REALITY handshake reaches initial Online without public proof\n";
}

void ownedProofBringsPlainEntriesOnlineAndFailuresRetainThePath()
{
    using namespace devour::failover;
    for (const bool shadowsocks : {true, false}) {
        Fixture fixture;
        auto runtime = fixture.runtime();
        const auto active = runtime->start("owned-entry", shadowsocks
            ? shadowsocksConfiguration() : plainVmessConfiguration());
        expect(active.created() && runtime->armStandbyReadiness(active.handle,
            probeContext("owned-entry")).succeeded(), "plain-entry proof fixture did not arm");
        FakeMultiTunnelAgent agent;
        agent.setMaximumConcurrentTunnels(1U);
        const SteadyClock clock;
        FailoverController controller({Candidate{.id = "owned-entry", .entryCode = "entry",
            .protocol = shadowsocks ? "shadowsocks" : "vmess"}}, {}, agent, clock);
        const auto publish = [&](const VpnAdapterHealth& health) {
            agent.scriptHealth("owned-entry", {.engineHealthy = health.engineHealthy,
                .nativeAuthenticated = health.nativeAuthenticated, .rxObserved = health.rxObserved,
                .dnsHealthy = health.dnsHealthy, .egressProbeHealthy = health.egressProbeHealthy,
                .hardFailure = health.hardFailure, .receiveRequired = health.receiveRequired,
                .peerStatisticsAvailable = health.peerStatisticsAvailable, .probeFresh = health.probeFresh,
                .egressCheckFailed = health.confirmedEgressFailure});
        };
        publish(runtime->health(active.handle));
        controller.connect();
        controller.pollHealth();
        expect(controller.state() == ConnectionState::Connecting,
            "plain-entry process/counters or failed proof manufactured initial Online");
        fixture.probe->healthy = true;
        const auto proved = runtime->health(active.handle);
        expect(vpnAdapterReady(proved) && proved.entryLiveness == EntryLiveness::Alive &&
            !fixture.process->nativeEntryAuthenticated, "first owned proof did not establish plain entry Alive");
        publish(proved);
        controller.pollHealth();
        expect(controller.state() == ConnectionState::Online,
            "first owned Shadowsocks/plain proof did not reach initial Online");
        const auto events = agent.events().size();
        fixture.probe->healthy = false;
        for (std::uint64_t cycle = 2U; cycle <= 8U; ++cycle) {
            fixture.probe->sequence = cycle;
            fixture.probe->consecutiveFailures = static_cast<std::size_t>(cycle - 1U);
            const auto failed = runtime->health(active.handle);
            expect(vpnAdapterReady(failed) && failed.entryLiveness == EntryLiveness::Unknown &&
                !failed.probeFresh, "failed proof killed established plain entry or invented Alive");
            publish(failed);
            controller.pollHealth();
            expect(controller.state() == ConnectionState::Online && agent.events().size() == events,
                "later plain-entry proof failures left Online or changed the owned path");
        }
        fixture.probe->healthy = true;
        ++fixture.probe->sequence;
        expect(runtime->health(active.handle).entryLiveness == EntryLiveness::Alive,
            "fresh owned success did not refresh plain entry Alive");
        fixture.process->healthExitCode = 23U;
        const auto exited = runtime->health(active.handle);
        expect(exited.entryLiveness == EntryLiveness::Dead && exited.hardFailure &&
            !exited.nativeAuthenticated && exited.error == VpnAdapterError::EngineExited,
            "simultaneous owned proof overrode actual plain-entry process exit");
    }
    std::cout << "PASS: owned proof -> initial Online, failure hold, refresh and process Dead (SS/plain VMess)\n";
}

void unboundOrStaleSuccessCannotEstablishPlainEntry()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    const auto active = runtime->start("unproven-entry", shadowsocksConfiguration());
    fixture.probe->healthy = true;
    expect(active.created() && !runtime->health(active.handle).nativeAuthenticated &&
        runtime->armStandbyReadiness(active.handle, probeContext("unproven-entry")).succeeded(),
        "unarmed proof authenticated or negative fixture failed to arm");
    const auto good = fixture.probe->sample(*fixture.probe->held);
    for (unsigned control = 0U; control < 10U; ++control) {
        auto invalid = good;
        switch (control) {
        case 0U: invalid.observedAt -= std::chrono::seconds(46); break;
        case 1U: invalid.observedAt += std::chrono::seconds(60); break;
        case 2U: invalid.observedAt = {}; break;
        case 3U: invalid.sequence = 0U; break;
        case 4U: ++invalid.processIdentity.processId; break;
        case 5U: ++invalid.processIdentity.creationTime100ns; break;
        case 6U: ++invalid.slotEpoch; break;
        case 7U: fixture.process->witness->listener = WindowsUserspaceListenerState::ForeignOrAmbiguous; break;
        case 8U: fixture.process->witness->alive = false; break;
        case 9U: fixture.probe->held->context.selection.manifestVersion += 1U; break;
        }
        fixture.probe->suppliedSnapshot = invalid;
        expect(!runtime->health(active.handle).nativeAuthenticated,
            "unbound/stale success authenticated plain entry: control " + std::to_string(control));
        fixture.process->witness->listener = WindowsUserspaceListenerState::Owned;
        fixture.process->witness->alive = true;
        fixture.probe->held->context = probeContext("unproven-entry");
    }
    fixture.probe->suppliedSnapshot.reset();
    expect(vpnAdapterReady(runtime->health(active.handle)), "valid positive control failed after invalid proofs");
    auto changed = probeContext("unproven-entry");
    ++changed.selection.manifestVersion;
    expect(runtime->armStandbyReadiness(active.handle, changed).succeeded(), "changed request failed to arm");
    fixture.probe->healthy = false;
    expect(!runtime->health(active.handle).nativeAuthenticated, "old request authentication leaked into new selection");
    fixture.probe->healthy = true;
    expect(vpnAdapterReady(runtime->health(active.handle)), "new request could not establish its own proof");
    expect(runtime->stop(active.handle).succeeded(), "plain-entry reset fixture failed to stop");
    const auto replacement = runtime->start("replacement-entry", shadowsocksConfiguration());
    expect(replacement.created() && runtime->armStandbyReadiness(replacement.handle,
        probeContext("replacement-entry")).succeeded(), "replacement plain-entry failed to arm");
    fixture.probe->suppliedSnapshot = good;
    expect(!runtime->health(replacement.handle).nativeAuthenticated,
        "old child/slot epoch proof authenticated replacement entry");
    std::cout << "PASS: unarmed/stale/future/zero-sequence/process/epoch/listener/request controls (10 mutations)\n";
}

void directSuccessCannotAuthenticateAndOwnedProofCanPromotePlainReserve()
{
    class NativeResponse final : public IWindowsUserspaceReserveProbeNativeApi {
    public:
        bool exactPeer{false};
        WindowsUserspaceProxyHttpsObservation requestHttps204(
            const WindowsUserspaceReserveProbeRequest&, const WindowsTunnelProbeEndpoint&,
            std::chrono::steady_clock::time_point, std::stop_token) noexcept override
        { return {.completed = true, .strictTls = true, .exactProxyPeer = exactPeer, .httpStatus = 204U}; }
    } native;
    Fixture fixture;
    auto runtime = fixture.runtime();
    constexpr std::string_view candidate = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
    const auto reserve = runtime->startStandby(candidate, shadowsocksConfiguration());
    expect(reserve.created() && runtime->armStandbyReadiness(reserve.handle,
        probeContext(candidate)).succeeded(), "plain reserve failed to arm");
    // The service raises the version of a reserve that a profile refresh kept.
    auto refreshed = probeContext(candidate);
    refreshed.refreshStandbyProof = true;
    ++refreshed.selection.manifestVersion;
    expect(runtime->armStandbyReadiness(reserve.handle, refreshed).succeeded(),
        "a kept plain reserve refused to renew its proof");
    refreshed.expectedExitRegion += "x";
    expect(!runtime->armStandbyReadiness(reserve.handle, refreshed).succeeded(),
        "a changed request renewed the plain reserve proof");
    const WindowsTunnelHealthProbeConfiguration configuration{.endpoints = {
        WindowsTunnelProbeEndpoint{"primary.example.com", "/health", "provider-a"},
        WindowsTunnelProbeEndpoint{"secondary.example.com", "/health", "provider-b"}}};
    for (const bool exactPeer : {false, true}) {
        native.exactPeer = exactPeer;
        auto observed = observeWindowsUserspaceReserveProbeCycle(*fixture.probe->held, configuration, native);
        observed.sequence = 1U;
        fixture.probe->suppliedSnapshot = observed;
        expect(observed.healthy() == exactPeer &&
            runtime->health(reserve.handle).nativeAuthenticated == exactPeer,
            "direct/non-exact-peer success authenticated entry or owned positive control failed");
    }
    fixture.probe->suppliedSnapshot.reset();
    fixture.probe->healthy = false;
    expect(runtime->promoteStandby(reserve.handle).succeeded() &&
        vpnAdapterReady(runtime->health(reserve.handle)),
        "plain reserve lost owned entry establishment when later public diagnostics failed");
    std::cout << "PASS: direct response rejected, strict owned response accepted, plain reserve promotion retained\n";
}

void activeRealityUsesNativeEntryEvidenceIndependentlyOfPublicProof()
{
    PoolFixture fixture;
    auto& pool = *fixture.pool;
    const auto active = pool.start("active-xray", xrayConfiguration());
    expect(active.created() && fixture.process->rxBytes > 0U && fixture.process->txBytes > 0U,
        "regression fixture must contain locally generated TUN traffic");
    expect(!pool.health(active.handle).nativeAuthenticated,
        "local TUN counters falsely authenticated a dead Reality server");
    expect(pool.armStandbyReadiness(active.handle, probeContext("active-xray")).succeeded() &&
        !pool.health(active.handle).nativeAuthenticated,
        "cold active Xray did not arm the exact process probe or accepted failed HTTPS");
    fixture.probe->healthy = true;
    expect(vpnAdapterReady(pool.health(active.handle)) &&
        pool.health(active.handle).entryLiveness == EntryLiveness::Alive,
        "owned private-proxy success did not establish entry authentication");
    fixture.process->entryLiveness = EntryLiveness::Alive;
    fixture.process->nativeEntryAuthenticated = true;
    expect(vpnAdapterReady(pool.health(active.handle)),
        "classified native Reality establishment was not accepted");
    fixture.probe->healthy = false;
    fixture.probe->sequence = 2U;
    fixture.probe->consecutiveFailures = 1U;
    for (int read = 0; read < 4; ++read)
        expect(vpnAdapterReady(pool.health(active.handle)), "one cached failed cycle dropped active Reality");
    fixture.probe->sequence = 4U;
    expect(vpnAdapterReady(pool.health(active.handle)), "unobserved successful cycle did not reset Reality failures");
    fixture.probe->sequence = 5U;
    fixture.probe->consecutiveFailures = 2U;
    const auto failedEgress = pool.health(active.handle);
    expect(failedEgress.nativeAuthenticated && failedEgress.confirmedEgressFailure &&
        failedEgress.engineHealthy && !failedEgress.hardFailure,
        "two public failures invalidated native Reality establishment");
    fixture.probe->hardFailure = true;
    expect(vpnAdapterReady(pool.health(active.handle)),
        "probe-local machinery failure became native entry death");
    fixture.probe->hardFailure = false;
    fixture.process->entryLiveness = EntryLiveness::Unknown;
    const auto idle = pool.health(active.handle);
    expect(vpnAdapterReady(idle) && !idle.peerStatisticsAvailable && idle.entryLiveness == EntryLiveness::Unknown,
        "idle Unknown lost actual historical entry establishment or invented fresh telemetry");
    fixture.probe->healthy = true;
    fixture.probe->sequence = 6U;
    fixture.probe->consecutiveFailures = 0U;
    expect(vpnAdapterReady(pool.health(active.handle)) && !pool.health(active.handle).confirmedEgressFailure,
        "fresh TCP success did not clear the separate diagnostic failure");
    fixture.process->entryLiveness = EntryLiveness::Dead;
    fixture.process->nativeEntryAuthenticated = false;
    expect(pool.health(active.handle).hardFailure && !pool.health(active.handle).nativeAuthenticated,
        "public success overrode classified native entry death");
    fixture.process->entryLiveness = EntryLiveness::Alive;
    fixture.process->nativeEntryAuthenticated = true;
    fixture.process->witness->alive = false;
    expect(pool.health(active.handle).hardFailure, "cached Reality proof survived loss of owned process");
}

void realityUsesReal204ShapeAndCarriesTheLastProbeStage()
{
    Fixture fixture;
    std::chrono::steady_clock::time_point now{};
    fixture.bundle.configuration.monotonicNow = [&] { return now; };
    auto runtime = fixture.runtime();
    const auto active = runtime->start("xray-real-204", xrayConfiguration());
    expect(active.created() && runtime->armStandbyReadiness(active.handle, probeContext("xray-real-204")).succeeded(),
        "Reality real-response proof fixture did not arm");
    expect(fixture.probe->held && fixture.probe->held->engine == ProtocolEngineKind::XrayReality &&
        fixture.probe->held->slot == WindowsUserspaceSlot::Primary && fixture.probe->held->slotEpoch != 0U,
        "Xray private probe diagnostics lost their exact engine, slot or epoch attribution");
    fixture.probe->lastStage = static_cast<std::uint8_t>(WindowsUserspaceProxyProbeStage::Receive);
    now += WindowsUserspaceProbeCycleTimeout;
    const auto noResponse = runtime->health(active.handle);
    expect(!noResponse.hardFailure && !noResponse.nativeAuthenticated &&
        noResponse.error == VpnAdapterError::None,
        "diagnostic timeout manufactured native death or authentication");
    fixture.probe->realHttpReply = classifyWindowsTunnelProbeHttpResponse(204U, WindowsTunnelProbeBinding::Bound,
        classifyWindowsTunnelProbeExitRegion("de", std::nullopt));
    expect(runtime->health(active.handle).nativeAuthenticated &&
        runtime->health(active.handle).egressProbeHealthy,
        "owned private-proxy 204 lost entry authentication or diagnostic success");
    fixture.process->entryLiveness = EntryLiveness::Alive;
    fixture.process->nativeEntryAuthenticated = true;
    fixture.probe->realHttpReply = classifyWindowsTunnelProbeHttpResponse(204U, WindowsTunnelProbeBinding::Bound,
        classifyWindowsTunnelProbeExitRegion("de", std::string_view("pl")));
    fixture.probe->sequence = 3U;
    fixture.probe->consecutiveFailures = 2U;
    expect(vpnAdapterReady(runtime->health(active.handle)), "healthy temporary exit was mistaken for dead Reality");
    expect(windowsXrayProbeFailureCode(static_cast<std::uint8_t>(WindowsUserspaceProxyProbeStage::Send)) ==
        VpnAdapterError::XrayProbeSendFailure && windowsXrayProbeFailureCode(
            static_cast<std::uint8_t>(WindowsUserspaceProxyProbeStage::ProxyPeer)) == VpnAdapterError::XrayProbeProxyFailure,
        "fixed op120 stage categories collapsed");
}

void realityRetainsNativeEntryAfterItsDiagnosticProducerStalls()
{
    Fixture fixture;
    std::chrono::steady_clock::time_point now{};
    fixture.bundle.configuration.monotonicNow = [&] { return now; };
    auto runtime = fixture.runtime();
    const auto active = runtime->start("xray-cycle-deadline", xrayConfiguration());
    fixture.probe->healthy = true;
    fixture.process->entryLiveness = EntryLiveness::Alive;
    fixture.process->nativeEntryAuthenticated = true;
    expect(active.created() && runtime->armStandbyReadiness(active.handle, probeContext("xray-cycle-deadline")).succeeded() &&
        vpnAdapterReady(runtime->health(active.handle)), "Reality cycle-deadline fixture did not authenticate");
    now += std::chrono::milliseconds(14999);
    expect(vpnAdapterReady(runtime->health(active.handle)), "Reality expired before the bounded no-cycle grace");
    now += std::chrono::milliseconds(1);
    expect(vpnAdapterReady(runtime->health(active.handle)),
        "Reality lost native readiness after fifteen seconds without a diagnostic cycle");
    now += std::chrono::seconds(60);
    fixture.probe->sequence = 0U;
    fixture.probe->hardFailure = true;
    expect(vpnAdapterReady(runtime->health(active.handle)),
        "diagnostic expiry, sequence regression or local probe error invalidated native entry");
    fixture.probe->hardFailure = false;
    ++fixture.probe->sequence;
    expect(vpnAdapterReady(runtime->health(active.handle)), "fresh sequence failed to recover Reality after a producer stall");
}

void connectLogRingRetainsOnlyTheLastRedactedCategories()
{
    WindowsXrayConnectLogRing ring;
    for (std::size_t index = 0U; index < 100U; ++index)
        ring.observe("[Info] transport/internet/tcp: dialing TCP to tcp:private.example:443 user=secret");
    ring.observe("[Warning] REALITY: handshake timeout peer=private.example key=secret");
    const auto lines = ring.snapshot();
    expect(lines.size() == WindowsXrayConnectLogRing::Capacity &&
        lines.front() == WindowsXrayConnectLogEntry::Dial && lines.back() == WindowsXrayConnectLogEntry::HandshakeTimeout,
        "connect info ring grew without bound, lost order, or retained variable sensitive text");
}

void connectLogNoiseCannotEvictFailureOrExactNativeEntryEvidence()
{
    using Entry = WindowsXrayConnectLogEntry;
    static_assert(static_cast<std::uint8_t>(Entry::Dial) == 3U);
    static_assert(static_cast<std::uint8_t>(Entry::Fatal) == 11U);
    WindowsXrayConnectLogRing ring;
    ring.observe("[Info] transport/internet/tcp: dialing TCP to tcp:private.example:443 user=secret");
    ring.observe("[Warning] REALITY: handshake timeout peer=private.example key=secret");
    for (std::size_t index = 0U; index < 100U; ++index) {
        ring.observe("[Info] unclassified engine detail user=secret target=private.example");
        ring.observe("[Warning] DEVOUR_XRAY_ENTRY_TRANSPORT_ALIVE");
        ring.observe("DEVOUR_XRAY_ENTRY_TRANSPORT_DEAD target=private");
    }
    ring.observe(std::string(WindowsUserspaceLogLines::MaximumLineBytes + 1U, 'x'));
    ring.observe("DEVOUR_XRAY_ENTRY_TRANSPORT_ALIVE");
    ring.observe("DEVOUR_XRAY_ENTRY_TRANSPORT_UNKNOWN");
    ring.observe("DEVOUR_XRAY_ENTRY_TRANSPORT_DEAD");
    expect(ring.snapshot() == std::vector<Entry>{Entry::Dial, Entry::HandshakeTimeout,
               Entry::EntryTransportAlive, Entry::EntryTransportUnknown, Entry::EntryTransportDead},
        "unclassified chatter evicted bounded failure evidence or imitated an exact native entry record");
    WindowsXrayEntryObservation entry;
    entry.observe("[Info] accepted tcp:private.example:443");
    entry.observe("[Info] transport/internet/tcp: dialing TCP to tcp:private.example:443");
    expect(!entry.authenticated() && entry.liveness() == EntryLiveness::Unknown,
        "retaining a diagnostic category manufactured authenticated entry readiness");
}

void nativeEntryRecordsAreExactAndSurviveIdlePollingCoalescence()
{
    WindowsXrayEntryObservation entry;
    for (const auto text : {"process started", "accepted tcp:private.example:443",
            "REALITY handshake timeout", "[Warning] DEVOUR_XRAY_ENTRY_TRANSPORT_ALIVE",
            "DEVOUR_XRAY_ENTRY_TRANSPORT_ALIVE target=private", "DEVOUR_XRAY_ENTRY_TRANSPORT_ALIVE\r"}) {
        entry.observe(text);
    }
    expect(entry.liveness() == EntryLiveness::Unknown && !entry.authenticated(),
        "unclassified engine/public transport text manufactured entry authentication");
    entry.observe("DEVOUR_XRAY_ENTRY_TRANSPORT_ALIVE");
    entry.observe("DEVOUR_XRAY_ENTRY_TRANSPORT_UNKNOWN");
    expect(entry.liveness() == EntryLiveness::Unknown && entry.authenticated(),
        "normal stream close before a health poll lost actual native establishment");
    entry.observe("DEVOUR_XRAY_ENTRY_TRANSPORT_DEAD");
    entry.observe("DEVOUR_XRAY_ENTRY_TRANSPORT_UNKNOWN");
    expect(!entry.authenticated() && entry.liveness() == EntryLiveness::Dead,
        "Unknown resurrected a positively dead native entry");
    entry.observe("DEVOUR_XRAY_ENTRY_TRANSPORT_ALIVE");
    expect(entry.authenticated() && entry.liveness() == EntryLiveness::Alive,
        "new actual native establishment could not restore entry evidence");
}

void asynchronousTunRetirementIsRetriedAndBounded()
{
    using Clock = std::chrono::steady_clock;
    Clock::time_point now{};
    std::size_t observations = 0U;
    const auto nowFn = [&] { return now; };
    const auto pause = [&](const auto delay) { now += delay; };
    expect(devour::agent::detail::waitForWindowsUserspaceAdapterRetirement(
        [&]() -> std::optional<bool> { return ++observations < 4U; }, nowFn, pause,
        std::chrono::seconds(10)) && observations == 4U,
        "asynchronous owned TUN removal was treated as permanent cleanup failure");
    observations = 0U;
    const auto began = now;
    expect(!devour::agent::detail::waitForWindowsUserspaceAdapterRetirement(
        [&]() -> std::optional<bool> { ++observations; return true; }, nowFn, pause,
        std::chrono::seconds(10)) && now - began == std::chrono::seconds(10),
        "a persistent adapter allowed cleanup or escaped the retirement deadline");
    expect(!devour::agent::detail::waitForWindowsUserspaceAdapterRetirement(
        []() -> std::optional<bool> { return std::nullopt; }, nowFn, pause,
        std::chrono::milliseconds(100)),
        "an unavailable native observation was accepted as adapter removal");
}

class CleanupBatchApi final : public detail::IWindowsUserspaceCleanupBatchNativeApi {
public:
    using Property = detail::WindowsUserspaceCleanupProperty;
    using Node = detail::WindowsUserspaceCleanupDevnodeStatus;
    using Row = detail::WindowsUserspaceCleanupInterfaceRow;
    struct Entry { std::wstring name; std::map<Property, std::wstring> values; std::map<Property, std::uint32_t> errors; };
    std::array<std::optional<bool>, 4U> busy{false, false, false, false};
    std::array<Node, 4U> firstNodes{}, lastNodes{};
    std::array<detail::WindowsUserspaceCleanupDeviceOpen, 4U> opens{};
    std::array<bool, 4U> processesFree{true, true, true, true};
    std::array<std::uint32_t, 4U> childResults{CR_NO_SUCH_DEVNODE, CR_NO_SUCH_DEVNODE, CR_NO_SUCH_DEVNODE, CR_NO_SUCH_DEVNODE};
    std::array<std::map<Property, std::wstring>, 4U> deviceValues;
    std::array<std::array<WindowsInterfaceGuidConversion, 4U>, 2U> conversions{};
    std::array<std::optional<std::vector<WindowsInterfaceIdentity>>, 2U> tables{
        std::vector<WindowsInterfaceIdentity>{}, std::vector<WindowsInterfaceIdentity>{}};
    std::array<std::map<std::uint64_t, WindowsInterfaceIdentity>, 2U> identities;
    std::array<std::map<std::uint64_t, Row>, 2U> rows;
    std::vector<Entry> entries;
    std::vector<std::string> calls;
    std::uint32_t setError{0U}, classError{0U}, enumError{0U}, instanceError{0U}, deviceDriverError{0U};
    std::uint32_t enumErrorIndex{0U};
    unsigned setCalls{0U}, classCalls{0U}, tableCalls{0U}, conversionCalls{0U}, enumCalls{0U};
    std::array<unsigned, 4U> nodeCalls{};
    bool scanClosed{false}, throwOnEnumeration{false};
    std::function<void(unsigned)> onFirstDevnode;
    std::size_t currentEntry{0U};
    CleanupBatchApi() {
        for (unsigned i = 0U; i < 4U; ++i) {
            firstNodes[i].returned = lastNodes[i].returned = CR_NO_SUCH_DEVNODE;
            opens[i].error = ERROR_NO_SUCH_DEVINST;
            conversions[0][i].status = conversions[1][i].status = ERROR_INVALID_PARAMETER;
            deviceValues[i] = ownedValues(i);
        }
    }
    static std::wstring guid(const unsigned i) {
        GUID native{};
        const auto& bytes = windowsUserspaceAdapterCleanupSlot(i + 1U)->adapterGuid;
        std::memcpy(&native, bytes.data(), sizeof(native));
        std::array<wchar_t, 39U> text{};
        expect(StringFromGUID2(native, text.data(), static_cast<int>(text.size())) == 39, "batch test GUID conversion failed");
        return text.data();
    }
    static std::map<Property, std::wstring> ownedValues(const unsigned i) {
        return {{Property::NetCfgInstanceId, guid(i)}, {Property::ComponentId, L"Wintun"},
            {Property::MatchingDeviceId, L"Wintun"}, {Property::DeviceInstanceId, std::wstring(L"SWD\\WINTUN\\") + guid(i)}};
    }
    void binding(const unsigned i) {
        entries.push_back({.name = std::to_wstring(1000U + entries.size()), .values = ownedValues(i), .errors = {}});
    }
    void addInterface(const unsigned i, const std::uint32_t operStatus, const bool direct = false) {
        const WindowsInterfaceIdentity identity{.guid = windowsUserspaceAdapterCleanupSlot(i + 1U)->adapterGuid,
            .luid = 100U + i, .ifIndex = 20U + i};
        for (unsigned phase = 0U; phase < 2U; ++phase) {
            tables[phase]->push_back(identity);
            identities[phase][identity.luid] = identity;
            rows[phase][identity.luid] = {.identity = identity, .type = 53U, .operStatus = operStatus};
            if (direct) conversions[phase][i] = {.status = ERROR_SUCCESS, .luid = identity.luid};
        }
    }
    void resetCalls() {
        calls.clear(); setCalls = classCalls = tableCalls = conversionCalls = enumCalls = 0U;
        nodeCalls = {}; scanClosed = false;
    }
    unsigned phase() const { return scanClosed ? 1U : 0U; }
    WindowsInterfaceGuidConversion guidToLuid(const std::array<std::uint8_t, 16U>& value) noexcept override {
        ++conversionCalls;
        for (unsigned i = 0U; i < 4U; ++i) if (value == windowsUserspaceAdapterCleanupSlot(i + 1U)->adapterGuid)
            return conversions[phase()][i];
        return {.status = ERROR_INVALID_PARAMETER};
    }
    std::optional<std::vector<WindowsInterfaceIdentity>> interfaces() noexcept override {
        ++tableCalls; calls.push_back(scanClosed ? "table-final" : "table-initial"); return tables[phase()];
    }
    std::optional<WindowsInterfaceIdentity> interfaceForLuid(const std::uint64_t luid) noexcept override {
        const auto found = identities[phase()].find(luid);
        return found == identities[phase()].end() ? std::nullopt : std::optional{found->second};
    }
    std::optional<bool> retirementInProgress(const unsigned ordinal) override { return busy[ordinal - 1U]; }
    std::uint32_t createDeviceSet() override { ++setCalls; return setError; }
    std::optional<Row> interfaceRow(const std::uint64_t luid, std::uint32_t& error) override {
        error = ERROR_GEN_FAILURE;
        const auto found = rows[phase()].find(luid);
        if (found == rows[phase()].end()) return std::nullopt;
        error = ERROR_SUCCESS; return found->second;
    }
    detail::WindowsUserspaceCleanupDeviceOpen openDevice(const unsigned ordinal) override { return opens[ordinal - 1U]; }
    Node devnodeStatus(const unsigned ordinal, const bool) override {
        const bool first = nodeCalls[ordinal - 1U]++ == 0U;
        calls.push_back(std::string(first ? "node-initial-" : "node-final-") + std::to_string(ordinal));
        if (first && onFirstDevnode) onFirstDevnode(ordinal);
        return first ? firstNodes[ordinal - 1U] : lastNodes[ordinal - 1U];
    }
    std::optional<std::wstring> deviceInstance(const unsigned ordinal, std::uint32_t& error) override {
        return value(deviceValues[ordinal - 1U], Property::DeviceInstanceId, error);
    }
    std::uint32_t openDeviceDriver(const unsigned ordinal) override {
        calls.push_back("driver-held-" + std::to_string(ordinal)); return deviceDriverError;
    }
    std::optional<std::wstring> deviceProperty(const unsigned ordinal, const Property property, std::uint32_t& error) override {
        return value(deviceValues[ordinal - 1U], property, error);
    }
    void closeDeviceDriver(const unsigned ordinal) override { calls.push_back("driver-closed-" + std::to_string(ordinal)); }
    std::uint32_t children(const unsigned ordinal) override { return childResults[ordinal - 1U]; }
    std::uint32_t openDriverClass() override { ++classCalls; calls.push_back("scan-begin"); return classError; }
    std::uint32_t driverClassEntry(const std::uint32_t index, std::wstring& name) override {
        ++enumCalls;
        if (throwOnEnumeration) throw std::runtime_error("fake native enumeration failure");
        if (enumError && index == enumErrorIndex) return enumError;
        if (index >= entries.size()) return ERROR_NO_MORE_ITEMS;
        currentEntry = index; name = entries[index].name; return ERROR_SUCCESS;
    }
    std::uint32_t openDriverInstance(const std::wstring& name) override {
        expect(name == entries[currentEntry].name, "batch read a different registry instance than enumerated"); return instanceError;
    }
    std::optional<std::wstring> driverProperty(const Property property, std::uint32_t& error) override {
        const auto failure = entries[currentEntry].errors.find(property);
        if (failure != entries[currentEntry].errors.end()) { error = failure->second; return std::nullopt; }
        return value(entries[currentEntry].values, property, error);
    }
    void closeDriverScan() override { calls.push_back("scan-end"); scanClosed = true; }
    bool processFree(const unsigned ordinal) override { calls.push_back("process-" + std::to_string(ordinal)); return processesFree[ordinal - 1U]; }
private:
    static std::optional<std::wstring> value(const std::map<Property, std::wstring>& values, const Property property, std::uint32_t& error) {
        const auto found = values.find(property);
        error = found == values.end() ? ERROR_FILE_NOT_FOUND : ERROR_SUCCESS;
        return found == values.end() ? std::nullopt : std::optional{found->second};
    }
};

void fixedCleanupBatchSharesOnlyCompleteRequestLocalObservations()
{
    using State = WindowsUserspaceAdapterCleanupState;
    using Property = CleanupBatchApi::Property;
    const auto inspect = [](auto& api) { return detail::inspectFixedWindowsUserspaceAdapterCleanup(api); };
    const auto all = [](const auto& results, const State state, const std::uint32_t stage) {
        return std::all_of(results.begin(), results.end(), [&](const auto& result) { return result.state == state && result.stage == stage; });
    };
    CleanupBatchApi absent;
    auto result = inspect(absent);
    expect(all(result, State::Absent, 4U) && absent.setCalls == 1U && absent.classCalls == 1U && absent.enumCalls == 1U &&
        absent.tableCalls == 2U && absent.conversionCalls == 8U, "four absent slots did not share exactly one set/scan and two IP epochs");
    const auto scanEnd = std::find(absent.calls.begin(), absent.calls.end(), "scan-end");
    const auto finalTable = std::find(absent.calls.begin(), absent.calls.end(), "table-final");
    for (unsigned ordinal = 1U; ordinal <= 4U; ++ordinal) {
        const auto node = std::find(absent.calls.begin(), absent.calls.end(), "node-final-" + std::to_string(ordinal));
        expect(scanEnd < node && node < finalTable && absent.nodeCalls[ordinal - 1U] == 2U,
            "final IP table preceded complete registry proof or a final exact devnode read");
    }
    absent.binding(3U); absent.resetCalls();
    result = inspect(absent);
    expect(result[3].state == State::PendingRemoval && result[3].stage == 27U && result[0].absent() &&
        absent.setCalls == 1U && absent.classCalls == 1U && absent.tableCalls == 2U,
        "a second request reused old absence, or fixed ordinal mapping changed");
    for (unsigned which = 0U; which < 2U; ++which) {
        CleanupBatchApi failed; failed.tables[which] = std::nullopt;
        result = inspect(failed);
        expect(all(result, State::NativeFailure, which == 0U ? 2U : 23U) && failed.tableCalls == which + 1U,
            "failed initial/final IP snapshot became absence or was retried inside the epoch");
    }
    for (unsigned which = 0U; which < 4U; ++which) {
        CleanupBatchApi failed;
        if (which == 0U) failed.classError = ERROR_ACCESS_DENIED;
        if (which == 1U) { failed.entries.push_back({.name=L"0000", .values={}, .errors={}}); failed.instanceError = ERROR_ACCESS_DENIED; }
        if (which == 2U) { failed.binding(0U); failed.enumError = ERROR_ACCESS_DENIED; failed.enumErrorIndex = 1U; }
        if (which == 3U) { failed.binding(0U); failed.entries[0].errors[Property::NetCfgInstanceId] = ERROR_INVALID_DATA; }
        result = inspect(failed);
        expect(all(result, State::NativeFailure, 21U) && failed.tableCalls == 1U,
            "partial/inaccessible/malformed complete registry inventory granted absence");
    }
    CleanupBatchApi duplicate;
    duplicate.binding(0U); duplicate.binding(0U);
    result = inspect(duplicate);
    expect(result[0].state == State::NativeFailure && result[0].win32Error == ERROR_DUP_NAME && result[1].absent() && duplicate.enumCalls == 3U,
        "registry scan stopped after a match or a duplicate target poisoned independent slots");
    CleanupBatchApi missing;
    missing.binding(0U); missing.entries[0].values.erase(Property::ComponentId);
    result = inspect(missing);
    expect(result[0].state == State::NativeFailure && result[0].stage == 21U && result[1].absent(),
        "missing own driver metadata became absence/debt or changed another slot");
    CleanupBatchApi overflow;
    overflow.entries.resize(4096U, {.name=L"not-a-driver", .values={}, .errors={}});
    result = inspect(overflow);
    expect(all(result, State::NativeFailure, 21U) && result[0].win32Error == ERROR_BUFFER_OVERFLOW && overflow.enumCalls == 4096U,
        "bounded registry scan exhaustion was accepted as a complete inventory");
    CleanupBatchApi throwing; throwing.throwOnEnumeration = true;
    expect(all(inspect(throwing), State::NativeFailure, 18U), "native exception left a successful partial batch");
    CleanupBatchApi synchronization; synchronization.busy[0] = true; synchronization.busy[1] = std::nullopt;
    result = inspect(synchronization);
    expect(result[0].state == State::PendingRemoval && result[0].stage == 33U && result[1].state == State::NativeFailure &&
        result[1].stage == 32U && result[2].absent() && result[3].absent(), "busy/unknown helper state became fixed-slot absence");
    CleanupBatchApi noSet; noSet.setError = ERROR_ACCESS_DENIED;
    expect(all(inspect(noSet), State::NativeFailure, 9U) && noSet.tableCalls == 0U, "failed device set reached native inventory");
    // The fourth helper can begin while the first slot is inspected, remove
    // its adapter, then retain its private lease during post-PnP completion.
    // Its later physical absence must not override that live/unknown lease.
    for (unsigned shape = 0U; shape < 3U; ++shape) {
        for (const bool unknown : {false, true}) {
            CleanupBatchApi started;
            if (shape == 1U) started.addInterface(3U, 2U);
            if (shape == 2U) started.binding(3U);
            started.onFirstDevnode = [&](const unsigned ordinal) {
                if (ordinal == 1U) started.busy[3] = unknown ? std::optional<bool>{} : std::optional<bool>{true};
            };
            result = inspect(started);
            expect(result[3].state == (unknown ? State::NativeFailure : State::PendingRemoval) &&
                result[3].stage == (unknown ? 32U : 33U) && !result[3].retired() &&
                !windowsUserspaceAdapterOwnedRetirementDebt(result[3]) && result[0].absent(),
                "a helper starting during another slot's inventory gained retired/owned-debt acceptance");
            started.busy[3] = false; started.onFirstDevnode = {}; started.resetCalls();
            result = inspect(started);
            expect((shape == 2U ? windowsUserspaceAdapterOwnedRetirementDebt(result[3]) : result[3].retired()) &&
                started.classCalls == 1U && started.tableCalls == 2U,
                "a fresh request did not reprove native state after the late helper released its lease");
        }
    }
    for (unsigned which = 0U; which < 3U; ++which) {
        CleanupBatchApi changed;
        changed.lastNodes[0] = {.returned = static_cast<std::uint32_t>(which == 0U ? CR_FAILURE : CR_SUCCESS),
            .status = which == 2U ? DN_WILL_BE_REMOVED : 0U};
        result = inspect(changed);
        expect(result[0].state == (which == 0U ? State::NativeFailure : State::PendingRemoval) && result[0].stage == 22U &&
            result[1].absent(), "changed/unknown/pending final devnode became retirement proof");
    }
}

void fixedCleanupBatchPreservesIpRowsOwnershipAndHeldRegistration()
{
    using State = WindowsUserspaceAdapterCleanupState;
    using Property = CleanupBatchApi::Property;
    const auto inspect = [](auto& api) { return detail::inspectFixedWindowsUserspaceAdapterCleanup(api); };
    CleanupBatchApi mixed;
    mixed.addInterface(0U, 2U); mixed.addInterface(1U, 6U); mixed.addInterface(2U, 6U); mixed.addInterface(3U, 1U);
    mixed.binding(2U); mixed.opens[2] = {.opened=true, .netDeviceClass=true};
    auto result = inspect(mixed);
    expect(result[0].state == State::RetiredMibTombstone && result[1].state == State::RetiredMibTombstone &&
        windowsUserspaceAdapterOwnedRetirementDebt(result[2]) && (result[2].evidenceFlags & (1U << 15U)) &&
        (result[2].evidenceFlags & (1U << 16U)) && (result[2].evidenceFlags & (1U << 17U)) && result[3].state == State::Refused,
        "mixed Down/NotPresent/registered phantom/Up observations lost exact native classifications");
    const auto heldClosed = std::find(mixed.calls.begin(), mixed.calls.end(), "driver-closed-3");
    expect(heldClosed < std::find(mixed.calls.begin(), mixed.calls.end(), "node-final-3"),
        "held phantom driver registration key survived into the final devnode proof");
    for (unsigned which = 0U; which < 6U; ++which) {
        CleanupBatchApi denied; denied.binding(0U); denied.addInterface(0U, 2U);
        if (which == 0U) denied.processesFree[0] = false;
        if (which == 1U) denied.entries[0].values[Property::ComponentId] = L"foreign";
        if (which == 2U) denied.entries[0].values[Property::DeviceInstanceId] = L"SWD\\WINTUN\\foreign";
        if (which == 3U) denied.rows[1][100U].mediaConnectState = 1U;
        if (which == 4U) denied.rows[1][100U].hardwareInterface = true;
        if (which == 5U) denied.rows[1][100U].filterInterface = true;
        result = inspect(denied);
        expect(result[0].state == State::Refused && result[0].stage == 27U && !windowsUserspaceAdapterOwnedRetirementDebt(result[0]),
            "foreign/live/connected/hardware/filter/process observation gained owned phantom debt authority");
    }
    for (unsigned which = 0U; which < 6U; ++which) {
        CleanupBatchApi malformed; malformed.addInterface(0U, 2U);
        if (which == 0U) malformed.tables[0]->front().luid = 0U;
        if (which == 1U) malformed.tables[0]->push_back(malformed.tables[0]->front());
        if (which == 2U) { auto other = malformed.tables[0]->front(); other.guid[0] ^= 1U; other.ifIndex += 1U; malformed.tables[0]->push_back(other); }
        if (which == 3U) { auto other = malformed.tables[0]->front(); other.guid[0] ^= 1U; other.luid += 1U; malformed.tables[0]->push_back(other); }
        if (which == 4U) malformed.identities[0][100U].guid[0] ^= 1U;
        if (which == 5U) malformed.identities[0][100U].ifIndex += 1U;
        result = inspect(malformed);
        expect(result[0].state == State::NativeFailure && result[0].stage == 2U, "malformed/duplicate table or reused LUID/index was accepted");
    }
    CleanupBatchApi missingRow; missingRow.addInterface(0U, 2U); missingRow.identities[1].clear();
    result = inspect(missingRow);
    expect(result[0].state == State::NativeFailure && result[0].stage == 23U, "final table match without independent row validation was accepted");
    CleanupBatchApi missingDetail; missingDetail.addInterface(0U, 2U); missingDetail.rows[0].clear();
    result = inspect(missingDetail);
    expect(result[0].state == State::NativeFailure && result[0].stage == 3U, "failed native detailed row became absence");
    CleanupBatchApi conversion;
    conversion.conversions[0][0].status = ERROR_ACCESS_DENIED;
    conversion.conversions[0][1] = {.status=ERROR_SUCCESS, .luid=0U};
    result = inspect(conversion);
    expect(result[0].state == State::NativeFailure && result[1].state == State::NativeFailure && result[2].absent(),
        "unknown conversion or successful zero LUID became absence");
    CleanupBatchApi direct;
    for (unsigned i = 0U; i < 4U; ++i) direct.addInterface(i, 2U, true);
    result = inspect(direct);
    expect(std::all_of(result.begin(), result.end(), [](const auto& item) { return item.retired(); }) && direct.tableCalls == 0U,
        "successful conversion forced fallback snapshots or lost independently checked tombstones");
    CleanupBatchApi present;
    present.addInterface(0U, 2U); present.opens[0] = {.opened=true, .netDeviceClass=true};
    present.firstNodes[0].returned = present.lastNodes[0].returned = CR_SUCCESS;
    result = inspect(present);
    expect(result[0].state == State::Eligible && result[0].stage == 8U && !result[0].retired(),
        "a present exact inactive devnode skipped its held-key/child proof or pretended retirement");
}

void orphanRemovalAuthorityRequiresExactInactiveOwnedWintun()
{
    expect(!windowsUserspaceAdapterCleanupSlot(0U) && !windowsUserspaceAdapterCleanupSlot(5U),
        "an arbitrary cleanup slot was accepted");
    const auto& slot = *windowsUserspaceAdapterCleanupSlot(1U);
    WindowsUserspaceAdapterCleanupEvidence exact{
        .deviceInstanceId = L"SWD\\WINTUN\\{D571FE8D-EA99-4807-D79B-E7043FA6C7B9}",
        .netCfgInstanceId = L"{d571fe8d-ea99-4807-d79b-e7043fa6c7b9}",
        .componentId = L"Wintun", .matchingDeviceId = L"wintun",
        .netDeviceClass = true, .childObservationReliable = true, .noChildren = true,
        .interfaceObservationReliable = true, .interfacePresent = true,
        .interfaceGuid = slot.adapterGuid, .interfaceLuid = 14918723555033088ULL,
        .interfaceIndex = 86U, .interfaceType = 53U, .operStatus = 2U, .mediaConnectState = 0U,
        .devnodeStatusReliable = true,
    };
    expect(windowsUserspaceAdapterCleanupEvidenceEligible(slot, exact),
        "the exact inactive Hy2 Wintun ghost was refused despite native identity proofs");
    const auto refused = [&](auto change) {
        auto other = exact;
        change(other);
        expect(!windowsUserspaceAdapterCleanupEvidenceEligible(slot, other),
            "foreign, active, ambiguous or unavailable adapter evidence gained removal authority");
    };
    refused([](auto& item) { item.interfaceGuid[0] ^= 1U; });
    refused([](auto& item) { item.netCfgInstanceId = L"{D46FCAAB-0000-0000-0000-000000000000}"; });
    refused([](auto& item) { item.deviceInstanceId = L"SWD\\WINTUN\\foreign"; });
    refused([](auto& item) { item.componentId = L"tap0901"; });
    refused([](auto& item) { item.matchingDeviceId = L"WireGuard"; });
    refused([](auto& item) { item.netDeviceClass = false; });
    refused([](auto& item) { item.operStatus = 1U; });
    refused([](auto& item) { item.mediaConnectState = 1U; });
    refused([](auto& item) { item.hardwareInterface = true; });
    refused([](auto& item) { item.filterInterface = true; });
    refused([](auto& item) { item.childObservationReliable = false; });
    refused([](auto& item) { item.noChildren = false; });
    refused([](auto& item) { item.interfaceObservationReliable = false; });
    refused([](auto& item) { item.interfaceLuid = 0U; });
    refused([](auto& item) { item.devnodeStatusReliable = false; });
    refused([](auto& item) { item.devnodeAbsent = true; });
    refused([](auto& item) { item.devnodeStatus = DN_WILL_BE_REMOVED; });
    refused([](auto& item) { item.devnodeProblem = CM_PROB_WILL_BE_REMOVED; });
    refused([](auto& item) { item.devnodeProblem = CM_PROB_NEED_RESTART; });
    auto absentInterface = exact;
    absentInterface.interfacePresent = false;
    expect(windowsUserspaceAdapterCleanupEvidenceEligible(slot, absentInterface),
        "an exact orphan devnode with positively absent MIB row was not recoverable");
    auto forged = slot;
    forged.adapterGuid[0] ^= 1U;
    expect(!windowsUserspaceAdapterCleanupEvidenceEligible(forged, exact) &&
        !windowsUserspaceAdapterCleanupEvidenceEligible(*windowsUserspaceAdapterCleanupSlot(2U), exact),
        "a caller-defined or other fixed slot could remove this adapter");
}

void setupApiPhantomAndPendingDevnodesCannotGainRemovalAuthority()
{
    using Presence = WindowsUserspaceDevnodePresence;
    expect(windowsUserspaceDevnodePresence(CR_SUCCESS, 0U, 0U) == Presence::Present,
        "a successful Configuration Manager presence observation was refused");
    expect(windowsUserspaceDevnodePresence(CR_SUCCESS, DN_WILL_BE_REMOVED, 0U) == Presence::PendingRemoval &&
        windowsUserspaceDevnodePresence(CR_SUCCESS, DN_HAS_PROBLEM, CM_PROB_WILL_BE_REMOVED) == Presence::PendingRemoval &&
        windowsUserspaceDevnodePresence(CR_SUCCESS, DN_HAS_PROBLEM, CM_PROB_NEED_RESTART) == Presence::PendingRemoval,
        "an already removing/restart-pending devnode could be removed again");
    expect(windowsUserspaceDevnodePresence(CR_NO_SUCH_DEVNODE, DN_STARTED, 0U) == Presence::Phantom &&
        windowsUserspaceDevnodePresence(CR_ACCESS_DENIED, 0U, 0U) == Presence::Unavailable &&
        windowsUserspaceDevnodePresence(CR_INVALID_DEVNODE, 0U, 0U) == Presence::Unavailable,
        "SetupAPI-openable phantom or failed CM observation was treated as physically present");
    const auto& slot = *windowsUserspaceAdapterCleanupSlot(1U);
    WindowsUserspaceAdapterCleanupEvidence phantom{
        .deviceInstanceId = L"SWD\\WINTUN\\{D571FE8D-EA99-4807-D79B-E7043FA6C7B9}",
        .netCfgInstanceId = L"{D571FE8D-EA99-4807-D79B-E7043FA6C7B9}",
        .componentId = L"Wintun", .matchingDeviceId = L"Wintun",
        .netDeviceClass = true, .childObservationReliable = true, .noChildren = true,
        .interfaceObservationReliable = true, .interfacePresent = true,
        .interfaceGuid = slot.adapterGuid, .interfaceLuid = 55U, .interfaceIndex = 86U,
        .interfaceType = 53U, .operStatus = 2U,
        .devnodeAbsenceReliable = true, .devnodeAbsent = true,
        .driverBindingAbsenceReliable = true, .driverBindingAbsent = false,
    };
    expect(!windowsUserspaceAdapterCleanupEvidenceEligible(slot, phantom) &&
        !windowsUserspaceAdapterRetiredMibTombstoneEvidence(slot, phantom),
        "a physically absent SetupAPI registry devnode was removed again or its retained binding was ignored");
    phantom.driverBindingAbsent = true;
    expect(windowsUserspaceAdapterRetiredMibTombstoneEvidence(slot, phantom),
        "positive CM absence, absent binding and exact inactive MIB tombstone did not complete retirement");
    auto invalidSlot = slot;
    invalidSlot.adapterGuid[0] ^= 1U;
    expect(!windowsUserspaceAdapterRetirementInProgress(invalidSlot).has_value(),
        "caller-defined slot gained access to retirement synchronization");
}

void creationReadinessWaitsOnlyForTheRequestedSlotWithinTenSeconds()
{
    for (const auto engine : {ProtocolEngineKind::XrayReality, ProtocolEngineKind::Hysteria2}) {
        const auto& target = windowsUserspaceSlotIdentity(engine, WindowsUserspaceSlot::Primary);
        auto now = std::chrono::steady_clock::time_point{};
        const auto start = now;
        unsigned observations = 0U;
        const auto busy = [&](const WindowsUserspaceSlotIdentity& observed) -> std::optional<bool> {
            expect(&observed == &target, "connect readiness inspected the other engine's slot");
            ++observations;
            return now - start < std::chrono::seconds(9);
        };
        expect(detail::waitForWindowsUserspaceCreationReadiness(target, busy,
            []() -> std::optional<bool> { return true; }, [&] { return now; },
            [&](const auto delay) { now += delay; }, std::chrono::seconds(10)) &&
            now - start == std::chrono::seconds(9) && observations > 1U,
            "same-slot release was refused instead of awaited outside the engine deadline");
        now = start;
        expect(!detail::waitForWindowsUserspaceCreationReadiness(target,
            [](const auto&) -> std::optional<bool> { return true; },
            []() -> std::optional<bool> { return true; }, [&] { return now; },
            [&](const auto delay) { now += delay; }, std::chrono::seconds(10)) &&
            now - start == std::chrono::seconds(10), "slot release wait exceeded ten seconds");
    }
}

void slotRetirementNeedsPhysicalProofAndPnPQuiescence()
{
    for (const auto state : {WindowsUserspaceAdapterCleanupState::Absent,
                            WindowsUserspaceAdapterCleanupState::RetiredMibTombstone}) {
        const WindowsUserspaceAdapterCleanupResult retired{.state = state};
        expect(windowsUserspaceSlotRetirementProven(retired, false, WAIT_OBJECT_0),
            "exact physical retirement with an idle private lease and PnP was refused");
        expect(!windowsUserspaceSlotRetirementProven(retired, true, WAIT_OBJECT_0) &&
            !windowsUserspaceSlotRetirementProven(retired, std::nullopt, WAIT_OBJECT_0),
            "MIB absence bypassed a busy or untrusted retirement helper lease");
        expect(!windowsUserspaceSlotRetirementProven(retired, false, WAIT_TIMEOUT) &&
            !windowsUserspaceSlotRetirementProven(retired, false, WAIT_FAILED),
            "MIB absence bypassed pending or unavailable native PnP completion");
    }
    for (const auto state : {WindowsUserspaceAdapterCleanupState::Eligible,
                            WindowsUserspaceAdapterCleanupState::PendingRemoval,
                            WindowsUserspaceAdapterCleanupState::Refused,
                            WindowsUserspaceAdapterCleanupState::NativeFailure}) {
        expect(!windowsUserspaceSlotRetirementProven({.state = state}, false, WAIT_OBJECT_0),
            "a live, pending or unavailable exact devnode was retired merely because global PnP was idle");
    }
}

void transientPnPReadinessWaitIsBoundedAndNeverAcceptsUnknown()
{
    using Clock = std::chrono::steady_clock;
    auto now = Clock::time_point{};
    unsigned observations = 0U;
    const auto pause = [&](const auto delay) { now += delay; };
    expect(detail::waitForWindowsNetworkAdapterReadiness([&]() -> std::optional<bool> {
        return ++observations >= 4U;
    }, [&] { return now; }, pause, std::chrono::seconds(2)) &&
        observations == 4U && now == Clock::time_point{} + std::chrono::milliseconds(150),
        "transient foreign PnP activity was refused before its bounded retry");
    now = {};
    expect(!detail::waitForWindowsNetworkAdapterReadiness([] { return std::optional<bool>{false}; },
        [&] { return now; }, pause, std::chrono::seconds(2)) &&
        now == Clock::time_point{} + std::chrono::seconds(2),
        "busy PnP readiness escaped its two-second logical deadline");
    now = {};
    expect(!detail::waitForWindowsNetworkAdapterReadiness([] { return std::optional<bool>{}; },
        [&] { return now; }, pause, std::chrono::seconds(2)) && now == Clock::time_point{},
        "unavailable native readiness gained creation/removal permission");
}

void foreignEngineBasenamesDoNotBlockOwnedAdapterRetirement()
{
    constexpr auto hysteria = L"C:\\ProgramData\\DevourAgent\\engines\\hysteria2\\hysteria.exe";
    constexpr auto xray = L"C:\\ProgramData\\DevourAgent\\engines\\xray\\xray.exe";
    expect(windowsUserspaceEngineImageMatches(hysteria, hysteria, xray) &&
        windowsUserspaceEngineImageMatches(L"c:\\programdata\\devouragent\\engines\\XRAY\\XRAY.EXE", hysteria, xray),
        "exact installed engine image lost its native case-insensitive ownership match");
    expect(!windowsUserspaceEngineImageMatches(L"C:\\Apps\\v2rayN\\xray.exe", hysteria, xray) &&
        !windowsUserspaceEngineImageMatches(L"C:\\OtherVpn\\hysteria.exe", hysteria, xray) &&
        !windowsUserspaceEngineImageMatches(L"xray.exe", hysteria, xray) &&
        !windowsUserspaceEngineImageMatches(L"C:\\ProgramData\\DevourAgent\\engines\\xray-other\\xray.exe", hysteria, xray),
        "foreign engine basename or prefix gained Devour process ownership");
}

void retirementHelperMayFinishAfterItsParentsBoundedWait()
{
    struct NativeHandle {
        HANDLE value{nullptr};
        ~NativeHandle() { if (value) CloseHandle(value); }
    } job, process, thread, finished;
    job.value = CreateJobObjectW(nullptr, nullptr);
    expect(job.value != nullptr, "retirement lifetime test job unavailable");
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits{};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE |
        JOB_OBJECT_LIMIT_ACTIVE_PROCESS | JOB_OBJECT_LIMIT_DIE_ON_UNHANDLED_EXCEPTION;
    limits.BasicLimitInformation.ActiveProcessLimit = 1U;
    expect(SetInformationJobObject(job.value, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) != FALSE,
        "retirement lifetime test initial job policy refused");
    const auto image = currentProcessImagePath();
    expect(image.has_value(), "retirement lifetime test image unavailable");
    const auto eventName = L"Local\\DevourRetirementLifetimeTest-" + std::to_wstring(GetCurrentProcessId()) +
        L"-" + std::to_wstring(GetTickCount64());
    finished.value = CreateEventW(nullptr, TRUE, FALSE, eventName.c_str());
    expect(finished.value != nullptr && GetLastError() != ERROR_ALREADY_EXISTS,
        "retirement lifetime test completion event unavailable");
    auto command = L"\"" + image->native() + L"\" --retirement-lifetime-child \"" + eventName + L"\"";
    STARTUPINFOW startup{}; startup.cb = sizeof(startup);
    PROCESS_INFORMATION created{};
    expect(CreateProcessW(image->c_str(), command.data(), nullptr, nullptr, FALSE,
        CREATE_NO_WINDOW | CREATE_SUSPENDED, nullptr, image->parent_path().c_str(), &startup, &created) != FALSE,
        "retirement lifetime test child launch refused");
    process.value = created.hProcess; thread.value = created.hThread;
    expect(AssignProcessToJobObject(job.value, process.value) != FALSE &&
        detail::allowWindowsUserspaceRetirementHelperToFinish(job.value),
        "retirement helper could not leave kill-on-parent-close policy while suspended");
    expect(QueryInformationJobObject(job.value, JobObjectExtendedLimitInformation, &limits, sizeof(limits), nullptr) != FALSE &&
        (limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE) == 0U &&
        (limits.BasicLimitInformation.LimitFlags & JOB_OBJECT_LIMIT_ACTIVE_PROCESS) != 0U &&
        limits.BasicLimitInformation.ActiveProcessLimit == 1U,
        "resumed retirement helper kept kill-on-close or escaped its one-child job");
    expect(ResumeThread(thread.value) != static_cast<DWORD>(-1), "retirement lifetime test child did not resume");
    expect(WaitForSingleObject(process.value, 1U) == WAIT_TIMEOUT,
        "retirement lifetime test did not reach the bounded-wait timeout");
    CloseHandle(job.value); job.value = nullptr;
    expect(SetEvent(finished.value) != FALSE, "retirement lifetime test completion signal refused");
    DWORD code = STILL_ACTIVE;
    expect(WaitForSingleObject(process.value, 5000U) == WAIT_OBJECT_0 &&
        GetExitCodeProcess(process.value, &code) != FALSE && code == 0U,
        "closing the timed-out parent's job killed the still-working retirement helper");
}

void removedDevnodeAndDriverBindingDistinguishAnInertMibTombstone()
{
    const auto& slot = *windowsUserspaceAdapterCleanupSlot(1U);
    WindowsUserspaceAdapterCleanupEvidence tombstone{
        .interfaceObservationReliable = true, .interfacePresent = true,
        .interfaceGuid = slot.adapterGuid, .interfaceLuid = 14918723555033088ULL,
        .interfaceIndex = 86U, .interfaceType = 53U, .operStatus = 2U, .mediaConnectState = 0U,
        .devnodeAbsenceReliable = true, .devnodeAbsent = true,
        .driverBindingAbsenceReliable = true, .driverBindingAbsent = true,
    };
    expect(windowsUserspaceAdapterRetiredMibTombstoneEvidence(slot, tombstone) &&
        WindowsUserspaceAdapterCleanupResult{WindowsUserspaceAdapterCleanupState::RetiredMibTombstone}.retired() &&
        !WindowsUserspaceAdapterCleanupResult{WindowsUserspaceAdapterCleanupState::RetiredMibTombstone}.absent(),
        "positive removal left an inert exact MIB tombstone as permanent cleanup debt");
    auto notPresent = tombstone;
    notPresent.operStatus = 6U; // real Windows TrialStation: IfOperStatusNotPresent
    expect(windowsUserspaceAdapterRetiredMibTombstoneEvidence(slot, notPresent),
        "physically removed own adapter with a NotPresent MIB history row was refused");
    notPresent.driverBindingAbsent = false;
    expect(!windowsUserspaceAdapterRetiredMibTombstoneEvidence(slot, notPresent),
        "NotPresent alone pretended physical removal before the own driver binding was gone");
    const auto refused = [&](auto change) {
        auto item = tombstone;
        change(item);
        expect(!windowsUserspaceAdapterRetiredMibTombstoneEvidence(slot, item),
            "Down alone or unavailable/active/foreign evidence was accepted as a removed adapter");
    };
    refused([](auto& item) { item.devnodeAbsent = false; });
    refused([](auto& item) { item.devnodeAbsenceReliable = false; });
    refused([](auto& item) { item.driverBindingAbsent = false; });
    refused([](auto& item) { item.driverBindingAbsenceReliable = false; });
    refused([](auto& item) { item.operStatus = 1U; });
    refused([](auto& item) { item.operStatus = 3U; });
    refused([](auto& item) { item.operStatus = 4U; });
    refused([](auto& item) { item.operStatus = 5U; });
    refused([](auto& item) { item.operStatus = 7U; });
    refused([](auto& item) { item.mediaConnectState = 1U; });
    refused([](auto& item) { item.interfaceGuid[0] ^= 1U; });
    refused([](auto& item) { item.interfaceObservationReliable = false; });
    expect(!windowsUserspaceAdapterLiveEvidenceReady(slot, tombstone, tombstone.interfaceLuid),
        "a removed-adapter MIB tombstone was treated as a live TUN during startup");
    auto live = tombstone;
    live.deviceInstanceId = L"SWD\\WINTUN\\{D571FE8D-EA99-4807-D79B-E7043FA6C7B9}";
    live.netCfgInstanceId = L"{D571FE8D-EA99-4807-D79B-E7043FA6C7B9}";
    live.componentId = L"Wintun";
    live.matchingDeviceId = L"Wintun";
    live.netDeviceClass = true;
    live.childObservationReliable = true;
    live.noChildren = true;
    live.operStatus = 1U;
    live.devnodeAbsent = false;
    live.driverBindingAbsent = false;
    live.devnodeStatusReliable = true;
    expect(windowsUserspaceAdapterLiveEvidenceReady(slot, live, live.interfaceLuid) &&
        !windowsUserspaceAdapterLiveEvidenceReady(slot, live, live.interfaceLuid + 1U),
        "startup did not require the exact live PnP/driver binding and current UP LUID");
    live.driverBindingAbsent = true;
    expect(!windowsUserspaceAdapterLiveEvidenceReady(slot, live, live.interfaceLuid),
        "an unbound UP MIB row falsely completed startup");
}

void phantomOwnWintunBindingNeedsFreshRegistrationProofBeforeScopedRemoval()
{
    const auto& slot = *windowsUserspaceAdapterCleanupSlot(3U);
    WindowsUserspaceAdapterCleanupEvidence phantom{
        .deviceInstanceId = L"SWD\\WINTUN\\{60EB2FE8-6E19-60A4-49B3-0ACD793AF8AD}",
        .netCfgInstanceId = L"{60eb2fe8-6e19-60a4-49b3-0acd793af8ad}",
        .componentId = L"Wintun", .matchingDeviceId = L"wintun", .netDeviceClass = true,
        .interfaceObservationReliable = true, .interfacePresent = false,
        .devnodeAbsenceReliable = true, .devnodeAbsent = true,
        .driverBindingAbsenceReliable = true, .driverBindingAbsent = false,
    };
    expect(windowsUserspaceAdapterPhantomBindingDebtEvidence(slot, phantom) &&
        !windowsUserspaceAdapterCleanupEvidenceEligible(slot, phantom) &&
        !windowsUserspaceAdapterRetiredMibTombstoneEvidence(slot, phantom) &&
        !windowsUserspaceAdapterRegisteredPhantomRemovalEvidence(slot, phantom),
        "exact own phantom binding was refused as optional debt or gained removal/retired authority");
    // Registry coincidence alone cannot remove anything. Supported exact
    // DIF_REMOVE needs SetupAPI's reopened registered phantom, its held own
    // driver key, no child and absent or positively inert MIB before every call.
    phantom.registeredPhantomDevice = true;
    phantom.childObservationReliable = true;
    phantom.noChildren = true;
    expect(windowsUserspaceAdapterRegisteredPhantomRemovalEvidence(slot, phantom),
        "the exact registered own phantom with no interface could not use supported scoped DIF_REMOVE");
    const auto removalRefused = [&](auto change) {
        auto other = phantom; change(other);
        expect(!windowsUserspaceAdapterRegisteredPhantomRemovalEvidence(slot, other),
            "unknown, foreign, live or orphan class-key evidence gained phantom DIF_REMOVE authority");
    };
    removalRefused([](auto& item) { item.registeredPhantomDevice = false; });
    removalRefused([](auto& item) { item.childObservationReliable = false; });
    removalRefused([](auto& item) { item.noChildren = false; });
    removalRefused([](auto& item) { item.interfacePresent = true; });
    removalRefused([](auto& item) { item.deviceInstanceId = L"SWD\\WINTUN\\foreign"; });
    removalRefused([](auto& item) { item.componentId = L"tap0901"; });
    removalRefused([](auto& item) { item.matchingDeviceId = L"WireGuard"; });
    removalRefused([](auto& item) { item.devnodeAbsent = false; });
    removalRefused([](auto& item) { item.driverBindingAbsenceReliable = false; });
    removalRefused([](auto& item) { item.interfaceObservationReliable = false; });
    phantom.interfacePresent = true;
    phantom.interfaceGuid = slot.adapterGuid;
    phantom.interfaceLuid = 14918723555033088ULL;
    phantom.interfaceIndex = 86U;
    phantom.interfaceType = 53U;
    // Real SYSTEM capture: all own registration/binding/child/process proofs
    // true, type53, oper6, media0, MIB present. Get-NetAdapter omits this row.
    phantom.operStatus = 6U;
    phantom.mediaConnectState = 0U;
    expect(windowsUserspaceAdapterPhantomBindingDebtEvidence(slot, phantom) &&
        windowsUserspaceAdapterRegisteredPhantomRemovalEvidence(slot, phantom) &&
        !windowsUserspaceAdapterRetiredMibTombstoneEvidence(slot, phantom),
        "real NotPresent Wintun row was refused, or driver binding debt was falsely called physically removed");
    phantom.operStatus = 2U;
    expect(windowsUserspaceAdapterPhantomBindingDebtEvidence(slot, phantom) &&
        windowsUserspaceAdapterRegisteredPhantomRemovalEvidence(slot, phantom),
        "exact Down historical MIB row denied supported own phantom removal");
    phantom.operStatus = 6U;
    const auto refused = [&](auto change) {
        auto other = phantom; change(other);
        expect(!windowsUserspaceAdapterPhantomBindingDebtEvidence(slot, other),
            "foreign/live/unknown Wintun evidence gained isolated-debt authority");
    };
    refused([](auto& item) { item.deviceInstanceId = L"ROOT\\WINTUN\\0000"; });
    refused([](auto& item) { item.netCfgInstanceId = L"{D46FCAAB-0000-0000-0000-000000000000}"; });
    refused([](auto& item) { item.componentId = L"tap0901"; });
    refused([](auto& item) { item.matchingDeviceId = L"WireGuard"; });
    refused([](auto& item) { item.netDeviceClass = false; });
    refused([](auto& item) { item.devnodeAbsent = false; });
    refused([](auto& item) { item.devnodeAbsenceReliable = false; });
    refused([](auto& item) { item.driverBindingAbsenceReliable = false; });
    refused([](auto& item) { item.interfaceObservationReliable = false; });
    refused([](auto& item) { item.operStatus = 1U; });
    refused([](auto& item) { item.operStatus = 0U; });
    refused([](auto& item) { item.operStatus = 3U; });
    refused([](auto& item) { item.operStatus = 4U; });
    refused([](auto& item) { item.operStatus = 5U; });
    refused([](auto& item) { item.operStatus = 7U; });
    refused([](auto& item) { item.mediaConnectState = 1U; });
    refused([](auto& item) { item.interfaceGuid[0] ^= 1U; });
    refused([](auto& item) { item.hardwareInterface = true; });
    refused([](auto& item) { item.filterInterface = true; });
}

void poolKeepsNativeAndIndependentReserveEvidenceSeparate()
{
    PoolFixture fixture;
    auto& pool = *fixture.pool;
    const auto active = pool.start("active-xray", xrayConfiguration());
    auto reserveConfiguration = xrayConfiguration();
    reserveConfiguration.endpoint.address.address.bytes[3] = 10U;
    const auto reserve = pool.startStandby("reserve-xray", std::move(reserveConfiguration));
    expect(active.created() && reserve.created() && active.handle != reserve.handle &&
               pool.capacity() == 2U && fixture.process->active && fixture.reserveProcess->active &&
               pool.interfaceLuid(active.handle) == 91U && pool.interfaceLuid(reserve.handle) == 92U &&
               fixture.policy->payloadCommits == 1U && fixture.policy->states[92U] == 0U,
           "two Xray slots collided or reserve acquired payload before promotion");
    const std::string json(fixture.reserveProcess->received.begin(), fixture.reserveProcess->received.end());
    expect(json.find("\"name\":\"DevourXrayS1\"") != std::string::npos &&
               json.find("\"listen\":\"127.0.0.1\"") != std::string::npos &&
               json.find("\"accounts\":[{\"user\":\"") != std::string::npos &&
               json.find("\"allowTransparent\":false") != std::string::npos &&
               json.find("\"access\":\"none\"") != std::string::npos &&
               json.find("\"domainStrategy\":\"AsIs\"") != std::string::npos &&
               json.find("\"inboundTag\":[\"devour-tun\",\"devour-reserve-probe\"]") != std::string::npos,
           "managed Xray omitted fixed private authenticated CONNECT path");
    expect(!pool.health(reserve.handle).nativeAuthenticated &&
               pool.armStandbyReadiness(reserve.handle, probeContext("reserve-xray")).succeeded() &&
               !pool.health(reserve.handle).nativeAuthenticated,
           "TUN counters or process startup falsely proved the reserve path");
    fixture.reserveProbe->healthy = true;
    expect(vpnAdapterReady(pool.health(reserve.handle)),
        "fresh owned private-proxy reserve proof did not authenticate entry");
    fixture.reserveProcess->entryLiveness = EntryLiveness::Alive;
    fixture.reserveProcess->nativeEntryAuthenticated = true;
    expect(vpnAdapterReady(pool.health(reserve.handle)), "native reserve establishment was not used");
    fixture.reserveProbe->actualExitRegion = "dk";
    const auto independent = pool.health(reserve.handle);
    expect(independent.probeFresh && independent.dnsHealthy && independent.egressProbeHealthy &&
        independent.actualExitRegion == "dk", "Reality dropped native independent reserve evidence");
    for (const auto offset : {std::chrono::seconds(-46), std::chrono::seconds(1)}) {
        fixture.reserveProbe->observedAt = std::chrono::steady_clock::now() + offset;
        const auto invalidTime = pool.health(reserve.handle);
        expect(!invalidTime.probeFresh && !invalidTime.egressProbeHealthy &&
            invalidTime.actualExitRegion.empty() && invalidTime.nativeAuthenticated,
            "Reality reused stale/future diagnostic proof or discarded native evidence");
    }
    fixture.reserveProbe->observedAt.reset();
    expect(pool.suspendActive(active.handle).succeeded() && pool.promoteStandby(reserve.handle).succeeded() &&
               fixture.process->active && fixture.reserveProcess->active &&
               fixture.policy->states[91U] == 2U && fixture.policy->states[92U] == 1U &&
               fixture.policy->payloadCommits == 2U && pool.interfaceLuid(reserve.handle) == 92U,
           "promotion replaced the child/TUN or failed to transfer payload ownership");
    const auto published = pool.health(reserve.handle);
    expect(vpnAdapterReady(published) && !published.rxObserved && published.rxBytes == 0U &&
               !published.receiveRequired,
           "promotion discarded native proxy proof or invented TUN receive counters");
    expect(pool.stop(active.handle).succeeded() && !fixture.process->active && fixture.reserveProcess->active &&
               pool.instances().size() == 1U, "old slot cleanup stopped promoted reserve");
    const auto replacement = pool.startStandby("replacement-xray", xrayConfiguration());
    expect(replacement.created() && !pool.health(replacement.handle).nativeAuthenticated,
           "freed fixed slot could not host replacement or reused old readiness proof");
}

WireGuardConfiguration wireGuardXrayConfiguration(const std::uint8_t endpointLastOctet)
{
    WireGuardConfiguration result;
    result.interfaceConfiguration.privateKey = SecretBytes(std::vector<std::uint8_t>(32U, 11U));
    result.interfaceConfiguration.addresses = {{.address = {.bytes = {10U, 23U, 0U, 3U}}, .prefixLength = 32U}};
    result.interfaceConfiguration.dnsServers = {{.bytes = {9U, 9U, 9U, 9U}}};
    result.interfaceConfiguration.mtu = 1420U;
    result.peer.publicKey.fill(22U);
    result.peer.endpoint = {.address = {.bytes = {198U, 51U, 100U, endpointLastOctet}}, .port = 51820U};
    result.peer.allowedNetworks = {{.prefixLength = 0U}};
    result.peer.persistentKeepaliveSeconds = 25U;
    return result;
}

void liveRulesKeepEachExactXrayChildAndUpdateItsReserve()
{
    for (unsigned transport = 0U; transport < 6U; ++transport) {
        PoolFixture fixture(transport == 4U ? SplitTunnelMode::Include : SplitTunnelMode::Off);
        fixture.process->liveRouting = true;
        fixture.reserveProcess->liveRouting = true;
        fixture.process->liveApplications = fixture.reserveProcess->liveApplications = true;
        fixture.underlay->localPrefixes = {{.address = {.bytes = {198U, 18U, 0U, 0U}}, .prefixLength = 24U}};
        auto& pool = *fixture.pool;
        const auto start = [&](const bool standby) {
            const std::string_view id = standby ? "reserve" : "active";
            const std::uint8_t octet = standby ? 20U : 10U;
            if (transport == 4U) return standby ? pool.startWireGuardStandby(id, wireGuardXrayConfiguration(octet))
                                                : pool.startWireGuard(id, wireGuardXrayConfiguration(octet));
            if (transport == 5U) return pool.startHysteria2(id,
                {.endpoint = {.address = {.address = {.bytes = {198U, 51U, 100U, octet}}, .port = 443U}},
                 .user = "fixture", .password = SecretBytes(std::vector<std::uint8_t>{'a'}),
                 .serverName = "example.test", .mtu = 1500U, .excludeLan = true}, standby);
            auto entry = transport == 0U ? xrayConfiguration()
                : transport == 1U ? plainVmessConfiguration()
                : transport == 2U ? tlsEntryConfiguration(XrayEntryProtocol::Trojan) : shadowsocksConfiguration();
            entry.endpoint.address.address.bytes[3] = octet;
            entry.excludeLan = true;
            return standby ? pool.startStandby(id, std::move(entry)) : pool.start(id, std::move(entry));
        };
        const auto active = start(false), reserve = start(true);
        expect(active.created() && reserve.created(), "live-rules fixture could not establish both children");
        const auto off = fixture.bundle.configuration.splitTunnel
            ? fixture.bundle.configuration.splitTunnel->snapshot() : SplitTunnelPolicy{};
        auto next = off;
        next.routingRulesEnabled = true;
        const RoutingRule lanBlock{.action = RoutingRuleAction::Block, .ips = {"192.168.77.66"},
            .network = RoutingRuleNetwork::Tcp};
        const RoutingRule lanDirect{.action = RoutingRuleAction::Direct, .ips = {"192.168.77.0/24"}};
        next.routingRules = {lanBlock, lanDirect};
        const std::vector<WindowsRoutingRuleBlock> expectedBlock{
            {{.address = {.bytes = {192U, 168U, 77U, 66U}}, .prefixLength = 32U}, RoutingRuleNetwork::Tcp}};
        const auto enabled = pool.applyRoutingRules(next);
        expect(enabled.succeeded() && fixture.process->appliedRouting == fixture.reserveProcess->appliedRouting &&
            fixture.permit->lanBlocks == expectedBlock && fixture.reservePermit->lanBlocks.empty() &&
            fixture.permit->lanApplicationBypass == (transport == 4U),
            "LAN block was not installed for the exact active underlay after reserve projection");
        if (transport == 4U)
            expect(fixture.policy->captureRoutes[91U] == std::vector{expectedBlock.front().prefix},
                "combined LAN Block was not captured for first-match app bypass");
        const auto enabledJson = fixture.process->appliedRouting;
        expect(enabledJson.find("\"network\":\"tcp\"") != std::string::npos &&
            enabledJson.find("\"ruleTag\":\"u1\"") < enabledJson.find("\"ruleTag\":\"u2\"") &&
            (transport == 4U || (enabledJson.find("\"ruleTag\":\"lan\"") < enabledJson.find("\"ruleTag\":\"final\"") &&
                enabledJson.find("198.18.0.0/24") != std::string::npos &&
                enabledJson.find("169.254.0.0/16") != std::string::npos)),
            "router lost the ordered IP and transport rules, or the LAN fallback");

        std::ranges::reverse(next.routingRules);
        fixture.process->nextRoutingResult = WindowsXrayRoutingUpdate::Uncertain;
        expect(!pool.applyRoutingRules(next).succeeded() && fixture.process->appliedRouting == enabledJson &&
            fixture.reserveProcess->appliedRouting == enabledJson && fixture.permit->lanBlocks == expectedBlock,
            "uncertain engine reply failed to restore the exact two-child rule state");
        expect(!pool.applyRoutingRules(next, [] { return false; }).succeeded() &&
            fixture.process->appliedRouting == enabledJson && fixture.reserveProcess->appliedRouting == enabledJson &&
            fixture.permit->lanBlocks == expectedBlock, "failed policy publication did not restore the prior LAN block");
        expect(pool.applyRoutingRules(next).succeeded() && fixture.permit->lanBlocks.empty(),
            "earlier explicit Direct did not override the reordered LAN Block");
        next.routingRules.erase(next.routingRules.begin() + 1);
        expect(pool.applyRoutingRules(next).succeeded() &&
            fixture.process->appliedRouting.find("192.168.77.66") == std::string::npos,
            "deleting a rule did not remove it from the running router");
        next.routingRules.insert(next.routingRules.begin(),
            {.action = RoutingRuleAction::Proxy, .ips = {"192.168.77.77"}});
        const std::vector<WireGuardIpPrefix> expectedCapture{
            {.address = {.bytes = {192U, 168U, 77U, 77U}}, .prefixLength = 32U}};
        expect(pool.applyRoutingRules(next).succeeded() &&
            fixture.policy->captureRoutes[91U] == expectedCapture &&
            !fixture.policy->captureRoutes.contains(92U),
            "explicit LAN Proxy failed to outrank the physical subnet on the active capture only");
        expect(pool.applyRoutingRules(off).succeeded() &&
            fixture.policy->captureRoutes[91U].empty() &&
            fixture.process->appliedRouting.find("\"ruleTag\":\"final\"") == std::string::npos &&
            (transport != 4U || fixture.process->appliedRouting.find("Selected.exe") != std::string::npos),
            "disable did not restore the original full tunnel or application router");
        next.routingRules = {lanBlock};
        expect(pool.applyRoutingRules(next).succeeded() && fixture.permit->lanBlocks == expectedBlock &&
            pool.interfaceLuid(active.handle) == 91U && pool.interfaceLuid(reserve.handle) == 92U &&
            std::ranges::find(fixture.guard->active, 91U) != fixture.guard->active.end() &&
            fixture.process->active && fixture.reserveProcess->active &&
            fixture.policy->payloadCommits == 1U && std::ranges::count(fixture.events, "process-start") == 2,
            "on/off/on touched the exact Xray children or payload routes");
        expect(pool.armStandbyReadiness(reserve.handle, probeContext("reserve")).succeeded(),
            "live rules invalidated the reserve's owned private probe");
        fixture.reserveProbe->healthy = true;
        expect(pool.suspendActive(active.handle).succeeded() && pool.promoteStandby(reserve.handle).succeeded() &&
            fixture.reservePermit->lanBlocks == expectedBlock && fixture.permit->lanBlocks.empty() &&
            fixture.reserveProcess->appliedRouting == fixture.process->appliedRouting,
            "promotion failed to transfer already-installed routing rules and exact LAN policy");
    }
}

void liveApplicationPolicyKeepsBothOwnedXrayChildren()
{
    using Error = LocalAgentError;
    using Operation = WindowsXrayApplicationPolicyOperation;
    for (const auto mode : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        PoolFixture fixture(mode);
        fixture.process->liveRouting = fixture.reserveProcess->liveRouting = true;
        auto& pool = *fixture.pool;
        const auto active = pool.startWireGuard("active-apps", wireGuardXrayConfiguration(10U));
        const auto reserve = pool.startWireGuardStandby("reserve-apps", wireGuardXrayConfiguration(20U));
        expect(active.created() && reserve.created(), "live application fixture could not start both children");
        const auto old = fixture.bundle.configuration.splitTunnel->snapshot();
        auto next = old;
        next.executables.push_back("C:\\Programs\\Added.exe");
        int publications = 0;
        const auto transition = [&](const auto& publish, const auto& hold, const auto& rollback) {
            ++publications;
            expect(fixture.process->applicationOperations.back() == Operation::Prepare &&
                fixture.reserveProcess->applicationOperations.back() == Operation::Prepare,
                "publication began before both children held affected routes");
            if (publish()) return Error::None;
            return hold() && rollback() ? Error::RoutingRulesApplyFailed : Error::RoutingRulesRollbackFailed;
        };
        expect(!pool.liveApplicationPolicyAvailable() &&
            pool.applyApplicationPolicy(next, transition) == Error::CapabilityUnavailable && publications == 0,
            "historical child gained live application authority");
        fixture.process->liveApplications = fixture.reserveProcess->liveApplications = true;
        expect(pool.liveApplicationPolicyAvailable(), "both child capability proofs were not honored");
        fixture.process->failApplicationOperation = Operation::Prepare;
        expect(pool.applyApplicationPolicy(next, transition) == Error::RoutingRulesApplyFailed &&
            fixture.reserveProcess->applicationOperations.back() == Operation::Rollback && publications == 0,
            "active prepare failure did not restore the already-prepared reserve");
        fixture.process->failApplicationOperation = Operation::Publish;
        expect(pool.applyApplicationPolicy(next, transition) == Error::RoutingRulesApplyFailed &&
            fixture.reserveProcess->appliedRouting.find("Added.exe") == std::string::npos && publications == 1,
            "active publication failure did not roll back the published reserve");
        fixture.process->failApplicationOperation.reset();
        expect(pool.applyApplicationPolicy(next, transition) == Error::None &&
            fixture.process->appliedRouting.find("Added.exe") != std::string::npos &&
            fixture.process->appliedRouting == fixture.reserveProcess->appliedRouting && publications == 2,
            "a live application add lost the exact active/reserve routing image");
        next.executables.clear();
        expect(pool.applyApplicationPolicy(next, transition) == Error::None &&
            fixture.process->appliedRouting.find("Selected.exe") == std::string::npos &&
            fixture.process->appliedRouting.find("Added.exe") == std::string::npos &&
            fixture.process->appliedRouting == fixture.reserveProcess->appliedRouting && publications == 3 &&
            pool.interfaceLuid(active.handle) == 91U && pool.interfaceLuid(reserve.handle) == 92U &&
            std::ranges::count(fixture.events, "process-start") == 2,
            "removing the final selectors replaced a child or left a stale process matcher");
    }
}

void liveApplicationsWithRulesRequireManagedProofAndKeepOrderedRoutes()
{
    using Error = LocalAgentError;
    for (const auto mode : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        PoolFixture fixture(mode);
        fixture.process->liveRouting = true;
        auto& store = *fixture.bundle.configuration.splitTunnel;
        auto combined = store.snapshot();
        combined.routingRulesEnabled = true;
        combined.routingRules = {{.action = RoutingRuleAction::Block, .ips = {"203.0.113.8"}}};
        store.set(combined);
        expect(store.snapshot() == combined, "combined policy fixture was refused");
        auto& pool = *fixture.pool;
        expect(!pool.startWireGuard("old-child", wireGuardXrayConfiguration(10U)).created() &&
            !pool.liveApplicationPolicyAvailable(), "old child accepted combined routing without proof");
        fixture.process->liveApplications = true;
        expect(pool.startWireGuard("combined", wireGuardXrayConfiguration(10U)).created() &&
            pool.liveApplicationPolicyAvailable(), "proved combined policy capability was withheld");
        combined.executables.push_back("C:\\Programs\\Added.exe");
        expect(pool.applyApplicationPolicy(combined, [](const auto& publish, const auto&, const auto&) {
            return publish() ? Error::None : Error::RoutingRulesApplyFailed;
        }) == Error::None &&
            fixture.process->appliedRouting.find("Added.exe") != std::string::npos &&
            fixture.process->appliedRouting.find("\"split\"") < fixture.process->appliedRouting.find("\"u1\"") &&
            fixture.process->appliedRouting.find("\"u1\"") < fixture.process->appliedRouting.find("\"final\""),
            "combined update failed to publish the executable ahead of ordered rules");
    }
}

void wireGuardAppSplitReserveKeepsItsUdpLeaseAndPromotesTheSameChild()
{
    for (const auto mode : {SplitTunnelMode::Exclude, SplitTunnelMode::Include}) {
        PoolFixture fixture(mode);
        auto& pool = *fixture.pool;
        const auto primary = pool.startWireGuard("active-wg", wireGuardXrayConfiguration(10U));
        expect(primary.created() && !fixture.policy->endpointTcp && fixture.permit->directMode == mode &&
            fixture.policy->dns == wireGuardXrayConfiguration(10U).interfaceConfiguration.dnsServers,
            "Xray WireGuard did not bind UDP and the signed DNS configuration to its owned path");
        fixture.events.clear();
        auto collision = wireGuardXrayConfiguration(30U);
        collision.peer.endpointHostname = "same-endpoint.example";
        fixture.resolver->result = wireGuardXrayConfiguration(10U).peer.endpoint.address;
        expect(!pool.startWireGuardStandby("alias-wg", std::move(collision)).created() &&
            std::ranges::find(fixture.events, "lease+") == fixture.events.end() && !fixture.reserveProcess->active,
            "resolved WireGuard endpoint collision allocated a reserve lease");
        const auto standby = pool.startWireGuardStandby("reserve-wg", wireGuardXrayConfiguration(20U));
        expect(standby.created() && fixture.policy->states[92U] == 0U && fixture.policy->payloadCommits == 1U &&
            fixture.reservePermit->directMode == SplitTunnelMode::Off && !fixture.policy->endpointTcp &&
            pool.interfaceLuid(standby.handle) == 92U && fixture.reserveProcess->active,
            "standing Xray WireGuard reserve acquired payload ownership or a broad direct grant");
        const std::string json(fixture.reserveProcess->received.begin(), fixture.reserveProcess->received.end());
        const bool privateProbeEntersWireGuard =
            json.find("\"inboundTag\":[\"devour-reserve-probe\"],\"outboundTag\":\"devour-reality\"") != std::string::npos ||
            json.find("\"inboundTag\":[\"devour-tun\",\"devour-reserve-probe\"],\"outboundTag\":\"devour-reality\"") != std::string::npos;
        expect(json.find("\"protocol\":\"wireguard\"") != std::string::npos &&
            json.find("\"protocol\":\"freedom\"") != std::string::npos && privateProbeEntersWireGuard,
            "private reserve proof can route through Freedom or lost the WireGuard peer");
        fixture.reserveProcess->entryLiveness = EntryLiveness::Alive;
        fixture.reserveProcess->nativeEntryAuthenticated = true;
        expect(pool.armStandbyReadiness(standby.handle, probeContext("reserve-wg")).succeeded() &&
            !vpnAdapterReady(pool.health(standby.handle)), "proxy log authenticated a WireGuard reserve");
        fixture.reserveProbe->healthy = true;
        expect(vpnAdapterReady(pool.health(standby.handle)), "owned WireGuard egress proof did not arm the reserve");
        fixture.reserveProbe->observedAt = std::chrono::steady_clock::now() - std::chrono::seconds(46);
        expect(!vpnAdapterReady(pool.health(standby.handle)), "stale private proof left the WireGuard reserve ready");
        fixture.reserveProbe->observedAt.reset();
        fixture.events.clear();
        expect(pool.suspendActive(primary.handle).succeeded() && pool.promoteStandby(standby.handle).succeeded() &&
            fixture.policy->states[91U] == 2U && fixture.policy->states[92U] == 1U &&
            fixture.permit->directMode == SplitTunnelMode::Off && fixture.reservePermit->directMode == mode &&
            pool.interfaceLuid(standby.handle) == 92U && vpnAdapterReady(pool.health(standby.handle)),
            "WireGuard promotion replaced its authenticated process or failed to move payload/DNS authority");
        expect(std::ranges::find(fixture.events, "wg-endpoint-only") < std::ranges::find(fixture.events, "suspend") &&
            std::ranges::find(fixture.events, "promote") < std::ranges::find(fixture.events, "wg-direct"),
            "WireGuard Freedom permit transition was out of order with native payload ownership");
        expect(pool.stop(primary.handle).succeeded() && !fixture.process->active && fixture.reserveProcess->active,
            "retiring the old WireGuard child stopped the promoted instance");
    }
}

void wireGuardAppSplitRollbackRequiresExactOwnershipBeforeRestoringFreedom()
{
    constexpr auto mode = SplitTunnelMode::Exclude;
    for (const bool partial : {false, true}) {
        PoolFixture fixture(mode);
        auto& pool = *fixture.pool;
        const auto primary = pool.startWireGuard("active-wg", wireGuardXrayConfiguration(10U));
        expect(primary.created(), "old owner rollback fixture failed to start");
        fixture.policy->suspendSucceeds = false;
        fixture.policy->partialSuspension = partial;
        expect(!pool.suspendActive(primary.handle).succeeded() &&
            fixture.permit->directMode == (partial ? SplitTunnelMode::Off : mode),
            "failed retirement did not distinguish retained ownership from partial removal");
        expect(pool.resumeActive(primary.handle).succeeded() && fixture.policy->states[91U] == 1U &&
            fixture.permit->directMode == mode && fixture.process->active && pool.interfaceLuid(primary.handle) == 91U,
            "old owner could not resume after its failed suspension");
    }
    PoolFixture fixture(mode);
    auto& pool = *fixture.pool;
    const auto primary = pool.startWireGuard("active-wg", wireGuardXrayConfiguration(10U));
    const auto reserve = pool.startWireGuardStandby("reserve-wg", wireGuardXrayConfiguration(20U));
    fixture.reserveProbe->healthy = true;
    expect(primary.created() && reserve.created() &&
        pool.armStandbyReadiness(reserve.handle, probeContext("reserve-wg")).succeeded() &&
        pool.suspendActive(primary.handle).succeeded(), "direct grant rollback fixture was not armed");
    fixture.reservePermit->failDirectArm = true;
    expect(!pool.promoteStandby(reserve.handle).succeeded() &&
        fixture.policy->states[92U] == 2U && fixture.reservePermit->directMode == SplitTunnelMode::Off &&
        pool.health(reserve.handle).hardFailure && !pool.promoteStandby(reserve.handle).succeeded(),
        "failed post-route Freedom grant left a ready or routable reserve");
    expect(pool.stop(reserve.handle).succeeded() && pool.resumeActive(primary.handle).succeeded() &&
        fixture.policy->states[91U] == 1U && fixture.permit->directMode == mode &&
        fixture.process->active && !fixture.reserveProcess->active && pool.interfaceLuid(primary.handle) == 91U,
        "failure after route promotion could not restore the old exact path");
}

void hysteriaAndAmneziaReserveTransferTheOwnedCapturePath()
{
    const auto start = [](WindowsXrayRealityRuntimePool& pool, const bool hysteria, const bool standby,
        const std::string_view id, const std::uint8_t octet) {
        if (hysteria) return pool.startHysteria2(id,
            {.endpoint = {.address = {.address = {.bytes = {198U, 51U, 100U, octet}}, .port = 443U}},
             .user = "fixture", .password = SecretBytes(std::vector<std::uint8_t>{'a'}),
             .serverName = "example.test", .mtu = 1500U}, standby);
        return pool.startAmneziaWireGuard(id, {.wireGuard = wireGuardXrayConfiguration(octet),
            .obfuscation = {.junkPacketCount = 4U, .junkPacketMinimumSize = 64U, .junkPacketMaximumSize = 108U,
                .initiationPadding = 16U, .responsePadding = 24U, .messageHeaders = {101U, 102U, 103U, 104U}}}, standby);
    };
    for (const auto mode : {SplitTunnelMode::Exclude, SplitTunnelMode::Include}) {
        for (const bool hysteria : {false, true}) {
            PoolFixture fixture(mode);
            auto& pool = *fixture.pool;
            const auto primary = start(pool, hysteria, false, "active", 10U);
            expect(primary.created() && fixture.permit->directMode == mode,
                "capture primary did not acquire the application policy");
            expect(!start(pool, !hysteria, true, "same-address", 10U).created() && !fixture.reserveProcess->active,
                "mixed capture reserve reused the primary endpoint");
            const auto reserve = start(pool, !hysteria, true, "reserve", 20U);
            const std::string config(fixture.reserveProcess->received.begin(), fixture.reserveProcess->received.end());
            expect(reserve.created() && !fixture.policy->endpointTcp && fixture.policy->states[92U] == 0U &&
                fixture.reservePermit->directMode == SplitTunnelMode::Off && fixture.policy->payloadCommits == 1U &&
                config.find(hysteria ? "\"amneziaObfuscation\"" : "\"protocol\":\"hysteria\"") != std::string::npos,
                "capture reserve lost the selected transport or acquired payload ownership before promotion");
            expect(pool.armStandbyReadiness(reserve.handle, probeContext("reserve")).succeeded() &&
                !vpnAdapterReady(pool.health(reserve.handle)), "capture reserve became ready without proof");
            fixture.reserveProbe->healthy = true;
            expect(vpnAdapterReady(pool.health(reserve.handle)) && pool.suspendActive(primary.handle).succeeded() &&
                pool.promoteStandby(reserve.handle).succeeded() && pool.interfaceLuid(reserve.handle) == 92U &&
                fixture.policy->states[92U] == 1U && fixture.reservePermit->directMode == mode &&
                pool.stop(primary.handle).succeeded() && fixture.reserveProcess->active,
                "capture promotion did not transfer payload and direct egress to the authenticated reserve");
        }
    }
}

void fullTunnelColdStartAndReserveOutrankLowerAndEqualPhysicalDefaults()
{
    using protection::ProtectionMode;
    const auto& primarySlot = windowsUserspaceSlotIdentity(
        ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Primary);
    const auto& reserveSlot = windowsUserspaceSlotIdentity(
        ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Reserve);
    std::size_t completed = 0U;
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        // These are route + interface metrics, including the review's lower
        // physical metric and the equal-metric case that must also be safe.
        for (const std::uint32_t physicalInterfaceMetric : {5U, 25U}) {
            for (const auto endpointFamily : {WireGuardAddressFamily::Ipv4, WireGuardAddressFamily::Ipv6}) {
                PoolFixture fixture;
                fixture.guard->mode = mode;
                const auto preferred = [physicalInterfaceMetric](const WireGuardConfiguration& configuration) {
                    constexpr std::uint32_t routeMetric = 0U;
                    constexpr std::uint32_t tunnelInterfaceMetric = 25U;
                    for (const auto family : {WireGuardAddressFamily::Ipv4, WireGuardAddressFamily::Ipv6}) {
                        // Both edges of each half cover the /1 boundaries for
                        // both families. Ties never prove tunnel preference.
                        for (const auto first : {0U, 127U, 128U, 255U}) {
                            WireGuardIpAddress destination{.family = family};
                            destination.bytes.fill(0x5aU);
                            destination.bytes[0] = static_cast<std::uint8_t>(first);
                            unsigned winningPrefix = 0U; // physical /0
                            std::uint32_t winningMetric = routeMetric + physicalInterfaceMetric;
                            bool tunnelWins = false;
                            for (const auto& route : configuration.peer.allowedNetworks) {
                                if (route.address.family != family) continue;
                                bool matches = true;
                                for (std::size_t bit = 0U; bit < route.prefixLength; ++bit) {
                                    if (((route.address.bytes[bit / 8U] ^ destination.bytes[bit / 8U]) &
                                            (0x80U >> (bit % 8U))) != 0U) {
                                        matches = false;
                                        break;
                                    }
                                }
                                if (!matches) continue;
                                constexpr auto tunnelMetric = routeMetric + tunnelInterfaceMetric;
                                if (route.prefixLength > winningPrefix ||
                                    (route.prefixLength == winningPrefix && tunnelMetric < winningMetric)) {
                                    winningPrefix = route.prefixLength;
                                    winningMetric = tunnelMetric;
                                    tunnelWins = true;
                                }
                            }
                            if (!tunnelWins) return false;
                        }
                    }
                    return true;
                };
                // Prove this regression detects the previous two-default plan
                // instead of merely accepting any successful fake promotion.
                WireGuardConfiguration oldNetwork;
                oldNetwork.peer.allowedNetworks = {
                    {{WireGuardAddressFamily::Ipv4, {}}, 0U},
                    {{WireGuardAddressFamily::Ipv6, {}}, 0U},
                };
                expect(!preferred(oldNetwork), "metric regression control accepted the previous Xray /0 plan");
                std::size_t proofs = 0U;
                fixture.policy->payloadPreferenceProof = [&](const WireGuardConfiguration& configuration) {
                    ++proofs;
                    return configuration.peer.allowedNetworks.size() == 4U &&
                        std::ranges::all_of(configuration.peer.allowedNetworks,
                            [](const auto& route) { return route.prefixLength == 1U; }) && preferred(configuration);
                };
                auto primaryConfiguration = xrayConfiguration();
                if (endpointFamily == WireGuardAddressFamily::Ipv6) {
                    primaryConfiguration.endpoint.address.address = {.family = WireGuardAddressFamily::Ipv6,
                        .bytes = {0x20U, 0x01U, 0x0dU, 0xb8U, 0U, 0U, 0U, 0U,
                                  0U, 0U, 0U, 0U, 0U, 0U, 0U, 9U}};
                }
                auto reserveConfiguration = xrayConfiguration();
                auto reserveEndpoint = primaryConfiguration.endpoint.address;
                reserveEndpoint.address.bytes[endpointFamily == WireGuardAddressFamily::Ipv4 ? 3U : 15U] = 10U;
                reserveConfiguration.endpoint.address = reserveEndpoint;
                const auto primaryEndpoint = primaryConfiguration.endpoint.address;
                auto& pool = *fixture.pool;
                const auto active = pool.start("full-primary", std::move(primaryConfiguration));
                expect(active.created() && proofs == 1U && fixture.policy->payloadCommits == 1U &&
                    fixture.policy->endpointLeases.at(primarySlot.endpointLeaseKey) == primaryEndpoint,
                    "cold full-tunnel Xray lost preference or its physical endpoint host lease");
                const auto standby = pool.startStandby("full-reserve", std::move(reserveConfiguration));
                expect(standby.created() && proofs == 1U && fixture.policy->payloadCommits == 1U &&
                    fixture.policy->states[92U] == 0U && fixture.policy->endpointLeases.size() == 2U &&
                    fixture.policy->endpointLeases.at(reserveSlot.endpointLeaseKey) == reserveEndpoint,
                    "reserve acquired payload before promotion or lost its separate endpoint lease");
                expect(pool.suspendActive(active.handle).succeeded() && pool.resumeActive(active.handle).succeeded() &&
                    proofs == 2U, "Xray resume lost the full plan's preference against physical defaults");
                fixture.reserveProcess->entryLiveness = EntryLiveness::Alive;
                fixture.reserveProcess->nativeEntryAuthenticated = true;
                expect(pool.suspendActive(active.handle).succeeded() && pool.promoteStandby(standby.handle).succeeded() &&
                    proofs == 3U && fixture.policy->payloadCommits == 2U &&
                    fixture.policy->states[91U] == 2U && fixture.policy->states[92U] == 1U,
                    "reserve promotion lost full-tunnel preference with lower/equal physical metric");
                expect(pool.stop(active.handle).succeeded() && fixture.reserveProcess->active &&
                    fixture.policy->endpointLeases.size() == 1U &&
                    fixture.policy->endpointLeases.at(reserveSlot.endpointLeaseKey) == reserveEndpoint,
                    "old Xray cleanup removed the promoted reserve's endpoint lease");
                expect(pool.stop(standby.handle).succeeded() && fixture.policy->pending.empty() &&
                    fixture.policy->references.empty() && fixture.policy->endpointLeases.empty() &&
                    fixture.policy->states.empty() && fixture.guard->active.empty() &&
                    !fixture.process->active && !fixture.reserveProcess->active &&
                    fixture.guard->mode == mode && fixture.guard->disableCalls == 0U,
                    "full Xray Stop left owned state or changed the selected protection mode");
                ++completed;
            }
        }
    }
    expect(completed == 12U, "full Xray metric/protection/endpoint matrix was incomplete");
    std::cout << "PASS: Xray full /1 cold, resume, reserve; lower/equal physical metrics, dual family, 3 modes, cleanup (12 cases)\n";
}

void failedPromotionCanResumeOldPathWithoutRestartingEitherChild()
{
    PoolFixture fixture;
    auto& pool = *fixture.pool;
    const auto active = pool.start("active-xray", xrayConfiguration());
    auto reserveConfiguration = xrayConfiguration();
    reserveConfiguration.endpoint.address.address.bytes[3] = 10U;
    const auto reserve = pool.startStandby("reserve-xray", std::move(reserveConfiguration));
    expect(active.created() && reserve.created(), "rollback fixture failed to start");
    fixture.reserveProbe->healthy = true;
    fixture.reserveProcess->entryLiveness = EntryLiveness::Alive;
    fixture.reserveProcess->nativeEntryAuthenticated = true;
    expect(pool.armStandbyReadiness(reserve.handle, probeContext("reserve-xray")).succeeded() &&
               pool.suspendActive(active.handle).succeeded(), "rollback fixture failed to arm/suspend");
    fixture.policy->commitSucceeds = false;
    expect(!pool.promoteStandby(reserve.handle).succeeded(), "failed promotion reported success");
    fixture.policy->commitSucceeds = true;
    expect(pool.stop(reserve.handle).succeeded() && pool.resumeActive(active.handle).succeeded() &&
               fixture.process->active && !fixture.reserveProcess->active &&
               pool.interfaceLuid(active.handle) == 91U && fixture.policy->states[91U] == 1U,
           "rollback did not restore the exact retained old child/path");
}

void nativeReadyReservePromotionDoesNotRequireOrRecheckPublicProof()
{
    PoolFixture fixture;
    auto& pool = *fixture.pool;
    const auto active = pool.start("active-native", xrayConfiguration());
    const auto reserve = pool.startStandby("reserve-native", xrayConfiguration());
    expect(active.created() && reserve.created(), "native-only promotion fixture did not start");
    fixture.reserveProcess->entryLiveness = EntryLiveness::Alive;
    fixture.reserveProcess->nativeEntryAuthenticated = true;
    expect(pool.armStandbyReadiness(reserve.handle, probeContext("reserve-native")).succeeded(),
        "native-only reserve diagnostics did not arm");
    fixture.reserveProbe->hardFailure = true;
    fixture.reserveProbe->consecutiveFailures = 2U;
    fixture.policy->afterPromote = [&] {
        fixture.reserveProbe->healthy = false;
        fixture.reserveProbe->sequence += 2U;
        fixture.reserveProcess->entryLiveness = EntryLiveness::Unknown;
    };
    expect(pool.suspendActive(active.handle).succeeded() && pool.promoteStandby(reserve.handle).succeeded() &&
        fixture.policy->states[92U] == 1U && vpnAdapterReady(pool.health(reserve.handle)),
        "native reserve was rejected or committed path bounced for missing/failed public proof");
    fixture.policy->observeHealthy = false;
    expect(pool.health(reserve.handle).hardFailure,
        "retaining a diagnostic failure suppressed genuine route/guard ownership loss");
    fixture.policy->observeHealthy = true;
    fixture.reserveProcess->active = false;
    expect(pool.health(reserve.handle).hardFailure,
        "retaining a diagnostic failure suppressed genuine child death");
}

void nativeDeathDuringPromotionStillWithdrawsTheCommittedPayload()
{
    PoolFixture fixture;
    auto& pool = *fixture.pool;
    const auto active = pool.start("active-native-death", xrayConfiguration());
    const auto reserve = pool.startStandby("reserve-native-death", xrayConfiguration());
    fixture.reserveProcess->entryLiveness = EntryLiveness::Alive;
    fixture.reserveProcess->nativeEntryAuthenticated = true;
    fixture.policy->afterPromote = [&] {
        fixture.reserveProcess->entryLiveness = EntryLiveness::Dead;
        fixture.reserveProcess->nativeEntryAuthenticated = false;
    };
    expect(active.created() && reserve.created() && pool.suspendActive(active.handle).succeeded() &&
        !pool.promoteStandby(reserve.handle).succeeded() && fixture.policy->states[92U] == 2U,
        "positively classified native death after commit kept unsafe promoted payload");
}

void missingWitnessAndCleanupDebtCannotBePublishedOrReused()
{
    Fixture fixture;
    fixture.process->omitWitness = true;
    auto runtime = fixture.runtime();
    expect(runtime->startStandby("no-witness", xrayConfiguration()).error ==
               VpnAdapterError::ObservationFailure && !fixture.process->active &&
               fixture.policy->pending.empty(), "managed Xray accepted a bare PID/token without held witness");
    fixture.process->omitWitness = false;
    const auto started = runtime->startStandby("debt", xrayConfiguration());
    expect(started.created(), "cleanup debt fixture failed to start");
    fixture.process->failStop = true;
    expect(!runtime->stop(started.handle).succeeded() && runtime->cleanupDebt() &&
               std::ranges::find(fixture.policy->pending, WindowsXrayBootstrapLuid) != fixture.policy->pending.end() &&
               !runtime->releaseProtection().succeeded() &&
               runtime->startStandby("replacement", xrayConfiguration()).error == VpnAdapterError::AlreadyActive,
           "failed child stop dropped endpoint protection or allowed slot reuse");
    fixture.process->failStop = false;
    expect(runtime->stop(started.handle).succeeded(), "debt retry failed");
}

void disconnectCompletesRealityRetirementAndClosesTheExactPoolBinding()
{
    PoolFixture fixture;
    fixture.process->retireAsynchronously = true;
    const auto active = fixture.pool->start("xray-retire-background", xrayConfiguration());
    expect(active.created(), "Reality background retirement fixture did not start");
    fixture.process->failStop = true;
    expect(fixture.pool->stop(active.handle).succeeded() && fixture.primary->instances().empty() &&
        fixture.pool->instances().empty() && fixture.process->deferredCleanup && fixture.process->active,
        "first Reality Stop failed or lost the exact owned release worker");
    expect(fixture.primary->ownedRetirementPending() && fixture.pool->ownedRetirementPending(),
        "Reality lost the positive owned-retirement handoff while the endpoint was still retained");
    fixture.process->cleanupTerminal = true;
    expect(fixture.primary->start("xray-terminal-debt", xrayConfiguration()).error == VpnAdapterError::RetirementDebt &&
        !fixture.primary->ownedRetirementPending() && !fixture.pool->ownedRetirementPending() &&
        fixture.process->deferredCleanup && fixture.process->active,
        "terminal Reality retirement was hidden by CleanupFailure or allowed slot reuse");
    fixture.process->cleanupTerminal = false;
    fixture.process->failStop = false;
    expect(fixture.pool->start("xray-after-retirement", xrayConfiguration()).created(),
        "Reality could not reuse the positively retired slot");
    expect(fixture.process->waitCalls == 1U && !fixture.process->deferredCleanup &&
        fixture.process->observedWaitBudget > std::chrono::seconds(9) &&
        fixture.process->observedWaitBudget <= std::chrono::seconds(10),
        "Reality skipped the owned release or charged it to the engine start budget");
}

void terminalRetirementDebtSurvivesTheRealityPool()
{
    PoolFixture fixture;
    fixture.process->retireAsynchronously = true;
    const auto active = fixture.pool->start("xray-terminal-pool", xrayConfiguration());
    expect(active.created() && fixture.pool->stop(active.handle).succeeded(),
        "Reality terminal pool fixture did not hand off its owned retirement");
    fixture.process->cleanupTerminal = true;
    expect(fixture.primary->retirementQuarantined() && fixture.primary->retirementPayloadDetached() &&
        fixture.pool->retirementPayloadsDetached() &&
        fixture.pool->ownedRetirementLeaseKeys() == std::vector<std::uint64_t>{
            fixture.primary->slotIdentity().endpointLeaseKey},
        "terminal Reality slot lost exact quarantine ownership or detached payload proof");
    const auto heldRows = fixture.policy->pending;
    expect(fixture.pool->recover().succeeded() && fixture.policy->pending == heldRows &&
        fixture.process->active && fixture.process->deferredCleanup && fixture.primary->cleanupDebt(),
        "quarantined Reality recovery vetoed peers or discarded the native worker's endpoint lease");
    const auto replacement = fixture.pool->start("xray-terminal-replacement", xrayConfiguration());
    expect(replacement.created() && fixture.process->active && fixture.process->deferredCleanup &&
        fixture.reserveProcess->active && !fixture.pool->retirementPayloadsDetached(),
        "one quarantined Reality slot blocked its independent peer or was unsafely reused");
    expect(fixture.pool->stop(replacement.handle).succeeded(), "independent Reality slot failed to disconnect");
    fixture.process->cleanupTerminal = false;
    fixture.process->failStop = false;
    const auto recovered = fixture.pool->start("xray-recovered-primary", xrayConfiguration());
    expect(recovered.created() && !fixture.process->deferredCleanup &&
        !fixture.primary->retirementQuarantined() && !fixture.primary->ownedRetirementLeaseKey(),
        "later exact process/adapter/lease proof did not release the quarantined fixed slot");
}

void disabledRecoveryOnlyPairNeverAdvertisesAnEngine()
{
    Fixture fixture;
    auto config = fixture.bundle.configuration;
    config.recoveryOnly = true;
    config.executablePath.clear(); config.wintunPath.clear();
    config.expectedSha256.clear(); config.expectedWintunSha256.clear();
    WindowsXrayRealityRuntime runtime(config, fixture.guard, fixture.policy, fixture.resolver,
                                      fixture.underlay, fixture.process);
    expect(runtime.capacity() == 0U && !runtime.supportsStandby() &&
               runtime.start("disabled", xrayConfiguration()).error == VpnAdapterError::BackendUnavailable &&
               runtime.recover().succeeded(), "disabled recovery admitted an unpinned engine start");
}

void privateRendererRefusesEmptyCredentialsAndArbitrarySlotIdentity()
{
    const auto& slot = windowsUserspaceSlotIdentity(
        ProtocolEngineKind::XrayReality, WindowsUserspaceSlot::Reserve);
    std::string user(32U, 'a');
    std::vector<std::uint8_t> password(64U, static_cast<std::uint8_t>('b'));
    bool rejected = false;
    try {
        static_cast<void>(renderWindowsManagedXrayRealityClientJson(
            xrayConfiguration(), slot, "Ethernet 2", {12345U, user, {}}));
    } catch (const std::invalid_argument&) { rejected = true; }
    expect(rejected, "managed renderer emitted a listener with an empty password");
    auto injected = slot;
    injected.tunName = "arbitrary-tun";
    rejected = false;
    try {
        static_cast<void>(renderWindowsManagedXrayRealityClientJson(
            xrayConfiguration(), injected, "Ethernet 2", {12345U, user, password}));
    } catch (const std::invalid_argument&) { rejected = true; }
    expect(rejected, "managed renderer accepted a caller-defined TUN namespace");
}

} // namespace

int main(const int argc, char** argv)
{
    if (argc == 2 && std::string_view(argv[1]) == "--combined-application-rules") {
        liveRulesKeepEachExactXrayChildAndUpdateItsReserve();
        liveApplicationsWithRulesRequireManagedProofAndKeepOrderedRoutes();
        std::cout << "PASS: combined application and destination routing\n";
        return EXIT_SUCCESS;
    }
    if (argc == 3 && std::string_view(argv[1]) == "--retirement-lifetime-child") {
        const std::string narrow(argv[2]);
        const std::wstring eventName(narrow.begin(), narrow.end());
        const HANDLE finished = OpenEventW(SYNCHRONIZE, FALSE, eventName.c_str());
        if (!finished) return EXIT_FAILURE;
        const auto wait = WaitForSingleObject(finished, 5000U);
        CloseHandle(finished);
        return wait == WAIT_OBJECT_0 ? EXIT_SUCCESS : EXIT_FAILURE;
    }
    quietEngineLogsBackOffAndResetWhenDataArrives();
    fatalEngineMessagesAreBoundedAndRedacted();
    connectCancellationCrossesAdapterRuntimeAndNativeBoundaries();
    xrayManagedJobCannotKillAResumedChildOnParentClose();
    foreignOlderWintunRefusalPrecedesEveryNetworkMutation();
    failedCleanupDoesNotEraseThePrimaryEngineReason();
    childExitReasonSurvivesStartupAndHealthFailure();
    outerTlsWithRejectedCredentialsCannotReachInitialOnline();
    authenticatedRealityCanReachInitialOnlineWithoutPublicProof();
    ownedProofBringsPlainEntriesOnlineAndFailuresRetainThePath();
    unboundOrStaleSuccessCannotEstablishPlainEntry();
    directSuccessCannotAuthenticateAndOwnedProofCanPromotePlainReserve();
    activeRealityUsesNativeEntryEvidenceIndependentlyOfPublicProof();
    realityUsesReal204ShapeAndCarriesTheLastProbeStage();
    realityRetainsNativeEntryAfterItsDiagnosticProducerStalls();
    connectLogRingRetainsOnlyTheLastRedactedCategories();
    connectLogNoiseCannotEvictFailureOrExactNativeEntryEvidence();
    nativeEntryRecordsAreExactAndSurviveIdlePollingCoalescence();
    asynchronousTunRetirementIsRetriedAndBounded();
    fixedCleanupBatchSharesOnlyCompleteRequestLocalObservations();
    fixedCleanupBatchPreservesIpRowsOwnershipAndHeldRegistration();
    orphanRemovalAuthorityRequiresExactInactiveOwnedWintun();
    removedDevnodeAndDriverBindingDistinguishAnInertMibTombstone();
    phantomOwnWintunBindingNeedsFreshRegistrationProofBeforeScopedRemoval();
    setupApiPhantomAndPendingDevnodesCannotGainRemovalAuthority();
    slotRetirementNeedsPhysicalProofAndPnPQuiescence();
    creationReadinessWaitsOnlyForTheRequestedSlotWithinTenSeconds();
    transientPnPReadinessWaitIsBoundedAndNeverAcceptsUnknown();
    foreignEngineBasenamesDoNotBlockOwnedAdapterRetirement();
    retirementHelperMayFinishAfterItsParentsBoundedWait();
    retirementCleanupCannotHoldTheReconnectStateMutex();
    boundedRetirementRetriesBackOffAndReportOnlyTransitions();
    slowChildExitLeavesRoomForNativeRetirementAndServiceResponse();
    guidAndBundleContractArePinned();
    startupIsBoundToPhysicalUnderlayAndJournaled();
    admittedInversePolicyReachesTheOwnedEngineAndReserve();
    applicationRoutingRequiresPhysicalPermitBeforeEveryEntryLaunch();
    applicationRoutingRefusesMissingSnapshotAndUnprovenUnderlay();
    signedXrayLanKeepsPrivateNetworksOutsideEveryRuntimePayload();
    hostnameIsResolvedBeforeUnderlaySelection();
    newEntryProtocolsKeepHostnameProtectionAndCleanupBoundaries();
    shadowsocksBindsBothTransportsBeforeLaunchAndRetainsTheirLifetime();
    shadowsocksFailuresNeverLaunchWithoutScopedProtectionOrForgetCleanup();
    shadowsocksDeferredRetirementRetainsPermitUntilTheChildStops();
    failedProcessCannotLeaveBootstrapPermit();
    recoveryCanReleaseAVanishedUserspaceTun();
    poolKeepsNativeAndIndependentReserveEvidenceSeparate();
    liveRulesKeepEachExactXrayChildAndUpdateItsReserve();
    liveApplicationPolicyKeepsBothOwnedXrayChildren();
    liveApplicationsWithRulesRequireManagedProofAndKeepOrderedRoutes();
    wireGuardAppSplitReserveKeepsItsUdpLeaseAndPromotesTheSameChild();
    wireGuardAppSplitRollbackRequiresExactOwnershipBeforeRestoringFreedom();
    hysteriaAndAmneziaReserveTransferTheOwnedCapturePath();
    fullTunnelColdStartAndReserveOutrankLowerAndEqualPhysicalDefaults();
    nativeReadyReservePromotionDoesNotRequireOrRecheckPublicProof();
    nativeDeathDuringPromotionStillWithdrawsTheCommittedPayload();
    failedPromotionCanResumeOldPathWithoutRestartingEitherChild();
    missingWitnessAndCleanupDebtCannotBePublishedOrReused();
    disconnectCompletesRealityRetirementAndClosesTheExactPoolBinding();
    terminalRetirementDebtSurvivesTheRealityPool();
    disabledRecoveryOnlyPairNeverAdvertisesAnEngine();
    privateRendererRefusesEmptyCredentialsAndArbitrarySlotIdentity();
    std::cout << "PASS: Windows Xray/Reality runtime\n";
    return EXIT_SUCCESS;
}

#endif
