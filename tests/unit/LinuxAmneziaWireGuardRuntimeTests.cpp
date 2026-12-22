#include "agent/linux/LinuxAmneziaWireGuardRuntime.h"
#include "agent/linux/LinuxConnectProtection.h"

#include <algorithm>
#include <array>
#include <chrono>
#include <functional>
#include <future>
#include <iostream>
#include <memory>
#include <optional>
#include <stdexcept>
#include <string>
#include <thread>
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

[[nodiscard]] WireGuardIpAddress ipv4(
    const std::array<std::uint8_t, 4U> bytes)
{
    WireGuardIpAddress address;
    address.family = WireGuardAddressFamily::Ipv4;
    std::copy(bytes.begin(), bytes.end(), address.bytes.begin());
    return address;
}

[[nodiscard]] AmneziaWireGuardConfiguration configuration()
{
    AmneziaWireGuardConfiguration value;
    value.wireGuard.interfaceConfiguration.privateKey =
        SecretBytes(std::vector<std::uint8_t>(32U, 1U));
    value.wireGuard.interfaceConfiguration.listenPort = 18443U;
    value.wireGuard.interfaceConfiguration.addresses = {
        WireGuardIpPrefix{ipv4({10U, 8U, 0U, 2U}), 32U},
    };
    value.wireGuard.interfaceConfiguration.dnsServers = {
        ipv4({1U, 1U, 1U, 1U}),
    };
    value.wireGuard.interfaceConfiguration.mtu = 1380U;
    value.wireGuard.peer.publicKey.fill(2U);
    value.wireGuard.peer.endpoint = {
        .address = ipv4({198U, 51U, 100U, 7U}),
        .port = 51820U,
    };
    value.wireGuard.peer.allowedNetworks = {
        WireGuardIpPrefix{ipv4({0U, 0U, 0U, 0U}), 0U},
    };
    value.wireGuard.peer.persistentKeepaliveSeconds = 25U;
    value.obfuscation = {
        .version = AmneziaWireGuardConfigurationVersionV2,
        .junkPacketCount = 5U,
        .junkPacketMinimumSize = 40U,
        .junkPacketMaximumSize = 1000U,
        .initiationPadding = 128U,
        .responsePadding = 128U,
        .cookiePadding = 64U,
        .dataPadding = 32U,
        .messageHeaders = {11U, 22U, 33U, 44U},
    };
    return value;
}

class FakeDevice final : public ILinuxAmneziaWireGuardDeviceApi {
public:
    bool createInterface(const std::string& interfaceName) override
    {
        calls.push_back("create");
        created = interfaceName == LinuxAmneziaWireGuardInterfaceName;
        return created && !failCreate;
    }

    bool applyConfiguration(
        const std::string& interfaceName,
        const std::uint32_t firewallMark,
        const WireGuardEndpoint& endpoint,
        const AmneziaWireGuardConfiguration& value) override
    {
        calls.push_back("apply-device");
        if (!created || failApply) {
            return false;
        }
        snapshot = LinuxWireGuardDeviceSnapshot{
            .interfaceName = interfaceName,
            .firewallMark = firewallMark,
            .listenPort =
                value.wireGuard.interfaceConfiguration.listenPort == 0U
                    ? selectedListenPort : value.wireGuard.interfaceConfiguration.listenPort,
            .peerPublicKey = value.wireGuard.peer.publicKey,
            .endpoint = endpoint,
            .allowedNetworks = value.wireGuard.peer.allowedNetworks,
            .latestHandshakeUnixSeconds = 990,
            .receiveBytes = 50U,
            .transmitBytes = 70U,
        };
        if (alterAppliedSnapshot) {
            alterAppliedSnapshot(*snapshot);
        }
        return true;
    }

    bool setPeerKeepalive(const std::string&, const std::array<std::uint8_t, WireGuardKeyBytes>& key,
        const std::uint16_t interval) override
    {
        if (!snapshot || snapshot->peerPublicKey != key) return false;
        keepaliveUpdates.push_back(interval);
        return true;
    }

    std::vector<std::uint16_t> keepaliveUpdates;

    std::optional<LinuxWireGuardDeviceSnapshot> observe(
        const std::string& interfaceName) override
    {
        calls.push_back("observe-device");
        return snapshot && snapshot->interfaceName == interfaceName
            ? snapshot
            : std::nullopt;
    }

    bool clearConfiguration(const std::string&) override
    {
        calls.push_back("clear-device");
        snapshot.reset();
        return !failClear;
    }

    bool removeInterface(const std::string&) override
    {
        calls.push_back("remove-device");
        created = false;
        return !failRemove;
    }

    bool created{false};
    bool failCreate{false};
    bool failApply{false};
    bool failClear{false};
    bool failRemove{false};
    std::optional<LinuxWireGuardDeviceSnapshot> snapshot;
    std::vector<std::string> calls;
    std::uint16_t selectedListenPort{0U};
    std::function<void(LinuxWireGuardDeviceSnapshot&)> alterAppliedSnapshot;
};

class FakeGuard final : public ILinuxNftablesLeakGuardApi {
public:
    bool install(const LinuxWireGuardNetworkPlan& value) override
    {
        calls.push_back("install-guard");
        plan = value;
        return !failInstall;
    }
    bool observe(const LinuxWireGuardNetworkPlan& value) override
    {
        calls.push_back("observe-guard");
        return plan == value;
    }
    bool remove(const LinuxWireGuardNetworkPlan&) override
    {
        calls.push_back("remove-guard");
        plan.reset();
        return !failRemove;
    }
    bool failInstall{false};
    bool failRemove{false};
    std::optional<LinuxWireGuardNetworkPlan> plan;
    std::vector<std::string> calls;
};

class FakeNetwork final : public ILinuxNetworkConfigurationApi {
public:
    bool prepareLink(const LinuxWireGuardNetworkPlan&) override { return true; }

    bool apply(const LinuxWireGuardNetworkPlan& value) override
    {
        calls.push_back("apply-network");
        if (failApply) {
            return false;
        }
        plan = value;
        return true;
    }
    bool observe(const LinuxWireGuardNetworkPlan& value) override
    {
        calls.push_back("observe-network");
        const bool exact = plan == value;
        if (afterObserve) {
            afterObserve();
        }
        return exact;
    }
    bool remove(const LinuxWireGuardNetworkPlan&) override
    {
        calls.push_back("remove-network");
        plan.reset();
        return !failRemove;
    }
    bool failApply{false};
    bool failRemove{false};
    std::optional<LinuxWireGuardNetworkPlan> plan;
    std::vector<std::string> calls;
    std::function<void()> afterObserve;
};

class FakeJournal final : public ILinuxWireGuardRuntimeJournal {
public:
    LinuxWireGuardRuntimeJournalLoad load() override
    {
        ++loadCount;
        if (loadFailuresRemaining > 0U) {
            --loadFailuresRemaining;
            return {.error = LinuxWireGuardRuntimeJournalError::StorageFailure};
        }
        return {.records = records};
    }
    LinuxWireGuardRuntimeJournalError save(
        const LinuxWireGuardRuntimeJournalRecord& value) override
    {
        phases.push_back(value.phase);
        records = {value};
        return failSave
            ? LinuxWireGuardRuntimeJournalError::StorageFailure
            : LinuxWireGuardRuntimeJournalError::None;
    }
    LinuxWireGuardRuntimeJournalError clear(
        const std::string&) override
    {
        ++clearCalls;
        if (failClear) {
            return LinuxWireGuardRuntimeJournalError::StorageFailure;
        }
        records.clear();
        return LinuxWireGuardRuntimeJournalError::None;
    }
    bool failSave{false};
    bool failClear{false};
    unsigned loadFailuresRemaining{0U};
    unsigned loadCount{0U};
    std::size_t clearCalls{0U};
    std::vector<LinuxWireGuardRuntimePhase> phases;
    std::vector<LinuxWireGuardRuntimeJournalRecord> records;
};

struct Fixture {
    Fixture()
        : device(std::make_shared<FakeDevice>())
        , guard(std::make_shared<FakeGuard>())
        , network(std::make_shared<FakeNetwork>())
        , journal(std::make_shared<FakeJournal>())
    {
    }

    [[nodiscard]] std::unique_ptr<LinuxAmneziaWireGuardRuntime> runtime()
    {
        return std::make_unique<LinuxAmneziaWireGuardRuntime>(
            device, guard, network, journal);
    }

    std::shared_ptr<FakeDevice> device;
    std::shared_ptr<FakeGuard> guard;
    std::shared_ptr<FakeNetwork> network;
    std::shared_ptr<FakeJournal> journal;
};

void transactionCommitsAndReportsNativeHealth()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    auto value = configuration();
    expect(runtime->journalHealthy() &&
               runtime->prepare(
                   "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", value,
                   std::string(LinuxAmneziaWireGuardInterfaceName),
                   LinuxAmneziaWireGuardFirewallMark,
                   LinuxAmneziaWireGuardRoutingTable) &&
               runtime->commit(
                   std::string(LinuxAmneziaWireGuardInterfaceName)),
           "AmneziaWG transaction did not commit");
    const auto health = runtime->health(
        std::string(LinuxAmneziaWireGuardInterfaceName), 1000,
        std::chrono::seconds(60));
    expect(health.ready && health.deviceExact && health.networkExact &&
               health.leakGuardExact && health.handshakeFresh &&
               health.receiveBytes == 50U && health.transmitBytes == 70U,
           "AmneziaWG native health is not authenticated/exact");
    expect(fixture.journal->phases ==
               std::vector<LinuxWireGuardRuntimePhase>{
                   LinuxWireGuardRuntimePhase::Prepared,
                   LinuxWireGuardRuntimePhase::GuardInstalled,
                   LinuxWireGuardRuntimePhase::InterfaceCreated,
                   LinuxWireGuardRuntimePhase::DeviceConfigured,
                   LinuxWireGuardRuntimePhase::NetworkConfigured,
                   LinuxWireGuardRuntimePhase::Verified,
                   LinuxWireGuardRuntimePhase::Committed,
               },
           "AmneziaWG durable phase order drifted");
    expect(runtime->disconnect(
               std::string(LinuxAmneziaWireGuardInterfaceName)) &&
               fixture.journal->clearCalls == 0U && fixture.guard->plan &&
               fixture.journal->records.front().phase == LinuxWireGuardRuntimePhase::ProtectedIdle,
           "AmneziaWG disconnect did not retain durable protection");
    expect(runtime->releaseProtection() && !fixture.guard->plan &&
               fixture.journal->clearCalls == 1U,
           "AmneziaWG explicit release failed");
}

void openRoutesRequireNativeHandshake()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    const auto name = std::string(LinuxAmneziaWireGuardInterfaceName);
    const LinuxConnectProtection protection(false);
    auto peer = configuration();
    peer.wireGuard.peer.persistentKeepaliveSeconds = 0U;
    expect(runtime->prepare("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", peer, name,
               LinuxAmneziaWireGuardFirewallMark, LinuxAmneziaWireGuardRoutingTable) &&
               runtime->commit(name), "open AmneziaWG creation failed");
    fixture.device->snapshot->latestHandshakeUnixSeconds = 0;
    expect(!fixture.network->plan, "open AmneziaWG captured host routes before a handshake");
    expect(fixture.device->keepaliveUpdates == std::vector<std::uint16_t>{5U},
        "AmneziaWG did not initiate a handshake with a disabled profile keepalive");
    const auto pending = runtime->health(name, 1000, std::chrono::seconds(60));
    expect(!pending.ready && !pending.hardFailure && !fixture.network->plan,
        "AmneziaWG did not leave the physical path open while waiting");
    fixture.device->snapshot->latestHandshakeUnixSeconds = 999;
    expect(runtime->health(name, 1000, std::chrono::seconds(60)).ready && fixture.network->plan &&
        fixture.device->keepaliveUpdates == std::vector<std::uint16_t>{5U, 0U},
        "fresh AmneziaWG handshake did not admit routing");
}

void failedNetworkRollsBackInSafeOrder()
{
    Fixture fixture;
    fixture.network->failApply = true;
    auto runtime = fixture.runtime();
    auto value = configuration();
    expect(!runtime->prepare(
               "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb", value,
               std::string(LinuxAmneziaWireGuardInterfaceName),
               LinuxAmneziaWireGuardFirewallMark,
               LinuxAmneziaWireGuardRoutingTable),
           "failed AmneziaWG network transaction was accepted");
    expect(fixture.network->calls.back() == "remove-network" &&
               fixture.device->calls.end() != std::ranges::find(
                   fixture.device->calls, "clear-device") &&
               fixture.device->calls.end() != std::ranges::find(
                   fixture.device->calls, "remove-device") &&
               fixture.guard->plan && fixture.guard->calls.back() == "observe-guard" &&
               fixture.journal->clearCalls == 0U &&
               runtime->pendingInterfaces().empty(),
           "failed AmneziaWG transaction did not retain its protection");
}

void uuidV5IdentitySurvivesCommittedJournalRecovery()
{
    constexpr char SemanticId[] = "e2fd2a23-5409-5b2b-9b1e-0fa3cb04fbb3";
    Fixture fixture;
    auto runtime = fixture.runtime();
    const auto value = configuration();
    const auto name = std::string(LinuxAmneziaWireGuardInterfaceName);
    expect(runtime->prepare(SemanticId, value, name, LinuxAmneziaWireGuardFirewallMark,
               LinuxAmneziaWireGuardRoutingTable) && runtime->commit(name),
           "UUIDv5 AmneziaWG transaction failed");
    expect(fixture.journal->records.size() == 1U &&
               fixture.journal->records.front().sessionId == SemanticId &&
               fixture.journal->records.front().phase == LinuxWireGuardRuntimePhase::Committed &&
               isValidLinuxWireGuardRuntimeJournalRecord(fixture.journal->records.front()) &&
               !runtime->releaseProtection(),
           "UUIDv5 AmneziaWG changed exact identity or active protection guard");
    runtime.reset();
    auto recovered = fixture.runtime();
    expect(recovered->journalHealthy() && recovered->recoveryRequired() &&
               recovered->pendingInterfaces() == std::vector<std::string>{name} &&
               !recovered->prepare("f2fd2a23-5409-5b2b-9b1e-0fa3cb04fbb3", value, name,
                   LinuxAmneziaWireGuardFirewallMark, LinuxAmneziaWireGuardRoutingTable) &&
               !recovered->releaseProtection(),
           "UUIDv5 AmneziaWG reconstruction lost its recovery gate");
    expect(recovered->disconnect(name) && !recovered->recoveryRequired() &&
               fixture.journal->records.size() == 1U &&
               fixture.journal->records.front().sessionId == SemanticId &&
               fixture.journal->records.front().phase == LinuxWireGuardRuntimePhase::ProtectedIdle &&
               fixture.guard->plan.has_value() && !fixture.device->created,
           "UUIDv5 AmneziaWG recovered stop lost identity or retained protection");
    expect(recovered->releaseProtection() && fixture.journal->records.empty() &&
               !fixture.guard->plan && fixture.journal->clearCalls == 1U,
           "UUIDv5 AmneziaWG recovered protection release failed");
}

void malformedSemanticIdentitiesStillRefuseBeforeMutation()
{
    const auto value = configuration();
    const auto name = std::string(LinuxAmneziaWireGuardInterfaceName);
    for (const std::string invalid : {
             "e2fd2a23-5409-0b2b-9b1e-0fa3cb04fbb3",
             "e2fd2a23-5409-9b2b-9b1e-0fa3cb04fbb3",
             "e2fd2a23-5409-5b2b-cb1e-0fa3cb04fbb3",
             "e2fd2a23-5409-5b2b-9b1e-0fa3cb04fbB3",
             "e2fd2a23-5409-5b2b_9b1e-0fa3cb04fbb3",
             "e2fd2a23-5409-5b2b-9b1e-0fa3cb04fbb"}) {
        Fixture fixture;
        auto runtime = fixture.runtime();
        expect(!runtime->prepare(invalid, value, name, LinuxAmneziaWireGuardFirewallMark,
                   LinuxAmneziaWireGuardRoutingTable) && fixture.journal->records.empty() &&
                   fixture.journal->phases.empty() && fixture.device->calls.empty() &&
                   fixture.guard->calls.empty() && fixture.network->calls.empty(),
               "malformed semantic session reached AmneziaWG mutation");
    }
}

void recoveredJournalMustBeExplicitlyCleaned()
{
    Fixture fixture;
    auto value = configuration();
    auto plan = makeLinuxWireGuardNetworkPlan(
        value.wireGuard,
        std::string(LinuxAmneziaWireGuardInterfaceName),
        LinuxAmneziaWireGuardFirewallMark,
        LinuxAmneziaWireGuardRoutingTable);
    expect(plan.has_value(), "unable to build recovery plan");
    fixture.journal->records = {{
        .sessionId = "cccccccc-cccc-4ccc-8ccc-cccccccccccc",
        .phase = LinuxWireGuardRuntimePhase::Committed,
        .plan = *plan,
    }};
    auto runtime = fixture.runtime();
    expect(runtime->recoveryRequired() &&
               !runtime->prepare(
                   "dddddddd-dddd-4ddd-8ddd-dddddddddddd", value,
                   std::string(LinuxAmneziaWireGuardInterfaceName),
                   LinuxAmneziaWireGuardFirewallMark,
                   LinuxAmneziaWireGuardRoutingTable) &&
               runtime->disconnect(
                   std::string(LinuxAmneziaWireGuardInterfaceName)) &&
               !runtime->recoveryRequired(),
           "recovered AmneziaWG state did not fail closed and clean up");
}

void replacementRetriesJournalReadsBeforeNativeAndGuardCleanup()
{
    Fixture fixture;
    const auto name = std::string(LinuxAmneziaWireGuardInterfaceName);
    auto predecessor = fixture.runtime();
    expect(predecessor->prepare("aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa", configuration(), name,
        LinuxAmneziaWireGuardFirewallMark, LinuxAmneziaWireGuardRoutingTable) && predecessor->commit(name),
        "transient AmneziaWG journal fixture setup failed");
    predecessor.reset();
    fixture.journal->loadFailuresRemaining = 2U;
    fixture.device->calls.clear();
    auto replacement = fixture.runtime();
    expect(!replacement->journalHealthy() && !replacement->reloadRecoveryJournal() &&
        fixture.journal->loadCount == 3U && fixture.device->calls.empty() && fixture.device->created,
        "failed AmneziaWG journal reads allowed native recovery or skipped the reread");
    expect(replacement->reloadRecoveryJournal() && fixture.journal->loadCount == 4U &&
        replacement->pendingInterfaces() == std::vector<std::string>{name} &&
        replacement->disconnect(name) && !fixture.device->created && fixture.guard->plan,
        "readable AmneziaWG journal did not enable native recovery");
    fixture.journal->loadFailuresRemaining = 1U;
    expect(!replacement->releaseProtection() && fixture.guard->plan,
        "failed AmneziaWG guard journal reread removed protection");
    expect(replacement->releaseProtection() && fixture.journal->loadCount == 6U &&
        fixture.journal->records.empty() && !fixture.guard->plan,
        "AmneziaWG guard recovery did not retry its journal read");
}

void guardRepairFailureRevokesKeysAndRetainsInterface()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    auto value = configuration();
    const auto name = std::string(LinuxAmneziaWireGuardInterfaceName);
    expect(runtime->prepare("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", value, name,
               LinuxAmneziaWireGuardFirewallMark, LinuxAmneziaWireGuardRoutingTable) &&
               runtime->commit(name), "emergency AmneziaWG setup failed");
    fixture.guard->plan.reset();
    fixture.guard->failInstall = true;
    fixture.device->calls.clear();
    fixture.network->calls.clear();
    expect(!runtime->disconnect(name) && runtime->recoveryRequired() &&
               fixture.device->calls == std::vector<std::string>{"clear-device"} &&
               fixture.network->calls.empty() && fixture.device->created &&
               !runtime->releaseProtection(),
           "AmneziaWG barrier repair failure kept transport keys or removed underlay barrier");
    fixture.guard->failInstall = false;
    expect(runtime->disconnect(name), "AmneziaWG emergency cleanup did not recover");
}

void dynamicListenPortIsBoundToOneLiveGeneration()
{
    Fixture fixture;
    fixture.device->selectedListenPort = 47000U;
    auto runtime = fixture.runtime();
    auto value = configuration();
    value.wireGuard.interfaceConfiguration.listenPort = 0U;
    const auto name = std::string(LinuxAmneziaWireGuardInterfaceName);
    const auto prepare = [&] {
        return runtime->prepare("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", value, name,
            LinuxAmneziaWireGuardFirewallMark, LinuxAmneziaWireGuardRoutingTable);
    };
    expect(prepare() && runtime->commit(name), "AWG selected port did not bind");
    expect(value.wireGuard.interfaceConfiguration.listenPort == 0U &&
               fixture.journal->records.front().plan.listenPort == 0U &&
               fixture.guard->plan->listenPort == 0U && fixture.network->plan->listenPort == 0U &&
               runtime->health(name, 1000, std::chrono::seconds(30)).ready,
           "AWG dynamic binding changed requested plan or lost exact health");
    fixture.device->snapshot->listenPort = 47001U;
    expect(!runtime->commit(name) &&
               runtime->health(name, 1000, std::chrono::seconds(30)).hardFailure,
           "AWG selected port silently rebound during commit or health");
    expect(runtime->disconnect(name), "AWG dynamic cleanup failed");
    fixture.device->selectedListenPort = 47002U;
    expect(prepare() && runtime->commit(name) &&
               runtime->health(name, 1000, std::chrono::seconds(30)).ready,
           "AWG fresh generation retained old port binding");
    runtime.reset();
    auto recovered = fixture.runtime();
    expect(recovered->journalHealthy() && recovered->recoveryRequired() &&
               !recovered->commit(name) &&
               recovered->health(name, 1000, std::chrono::seconds(30)).hardFailure &&
               !recovered->prepare("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", value, name,
                   LinuxAmneziaWireGuardFirewallMark, LinuxAmneziaWireGuardRoutingTable),
           "AWG zero-port journal rebound across restart");
    expect(recovered->disconnect(name) && recovered->releaseProtection() &&
               !recovered->recoveryRequired() && fixture.journal->records.empty(),
           "AWG recovered zero-port cleanup failed");
}

void dynamicListenPortRefusesInvalidFirstObservation()
{
    const std::vector<std::function<void(LinuxWireGuardDeviceSnapshot&)>> mutations{
        [](auto& observed) { observed.listenPort = 0U; },
        [](auto& observed) { observed.interfaceName = "rbwg0"; },
        [](auto& observed) { observed.firewallMark ^= 1U; },
        [](auto& observed) { observed.peerPublicKey[0] ^= 1U; },
        [](auto& observed) { observed.endpoint.port ^= 1U; },
        [](auto& observed) { observed.allowedNetworks.clear(); },
    };
    for (const auto& mutation : mutations) {
        Fixture fixture;
        fixture.device->selectedListenPort = 47000U;
        fixture.device->alterAppliedSnapshot = mutation;
        auto runtime = fixture.runtime();
        auto value = configuration();
        value.wireGuard.interfaceConfiguration.listenPort = 0U;
        expect(!runtime->prepare("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", value,
                   std::string(LinuxAmneziaWireGuardInterfaceName),
                   LinuxAmneziaWireGuardFirewallMark, LinuxAmneziaWireGuardRoutingTable) &&
                   runtime->pendingInterfaces().empty() &&
                   fixture.journal->records.front().plan.listenPort == 0U,
               "AWG invalid first observation gained a port binding");
    }
}

void listenPortChangeBeforeCommitIsRefused()
{
    for (const bool dynamic : {false, true}) {
        Fixture fixture;
        fixture.device->selectedListenPort = 47000U;
        auto runtime = fixture.runtime();
        auto value = configuration();
        if (dynamic) {
            value.wireGuard.interfaceConfiguration.listenPort = 0U;
        }
        const auto name = std::string(LinuxAmneziaWireGuardInterfaceName);
        expect(runtime->prepare("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", value, name,
                   LinuxAmneziaWireGuardFirewallMark, LinuxAmneziaWireGuardRoutingTable),
               "AWG changed-port setup failed");
        ++fixture.device->snapshot->listenPort;
        expect(!runtime->commit(name) &&
                   runtime->health(name, 1000, std::chrono::seconds(30)).hardFailure,
               "AWG changed dynamic or explicit port committed");
        --fixture.device->snapshot->listenPort;
        expect(runtime->commit(name), "AWG original exact port did not commit");
        ++fixture.device->snapshot->listenPort;
        expect(runtime->health(name, 1000, std::chrono::seconds(30)).hardFailure,
               "AWG changed dynamic or explicit active port was accepted");
        expect(runtime->disconnect(name), "AWG changed-port cleanup failed");
    }
}

void blockedHealthDoesNotHoldCleanupLock()
{
    using namespace std::chrono_literals;
    Fixture fixture;
    auto runtime = fixture.runtime();
    const auto value = configuration();
    const auto name = std::string(LinuxAmneziaWireGuardInterfaceName);
    const auto prepare = [&] {
        return runtime->prepare("eeeeeeee-eeee-4eee-8eee-eeeeeeeeeeee", value, name,
            LinuxAmneziaWireGuardFirewallMark, LinuxAmneziaWireGuardRoutingTable) && runtime->commit(name);
    };
    expect(prepare(), "blocked AWG health setup failed");
    std::promise<void> entered;
    std::promise<void> release;
    auto enteredFuture = entered.get_future();
    auto releaseFuture = release.get_future().share();
    fixture.network->afterObserve = [&] { entered.set_value(); releaseFuture.wait(); };
    LinuxWireGuardNativeHealth health;
    std::thread reader([&] { health = runtime->health(name, 1000, 120s); });
    const bool didEnter = enteredFuture.wait_for(2s) == std::future_status::ready;
    auto cleanup = std::async(std::launch::async, [&] { return runtime->disconnect(name); });
    const bool completedWhileBlocked = cleanup.wait_for(1s) == std::future_status::ready;
    release.set_value();
    reader.join();
    const bool cleaned = cleanup.get();
    expect(didEnter && completedWhileBlocked && cleaned && health.hardFailure,
           "AWG native DNS health held cleanup lock or returned stale health");
    fixture.network->afterObserve = {};
    expect(prepare(), "AWG generation setup failed");
    bool once = false;
    bool replaced = false;
    fixture.network->afterObserve = [&] {
        if (!once) {
            once = true;
            replaced = runtime->disconnect(name) && prepare();
        }
    };
    expect(runtime->health(name, 1000, 120s).hardFailure && replaced,
           "same-record AWG replacement escaped health generation check");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"commit and health", transactionCommitsAndReportsNativeHealth},
        {"open routes require AmneziaWG handshake", openRoutesRequireNativeHandshake},
        {"rollback", failedNetworkRollsBackInSafeOrder},
        {"UUIDv5 exact committed journal recovery", uuidV5IdentitySurvivesCommittedJournalRecovery},
        {"malformed semantic identities before mutation", malformedSemanticIdentitiesStillRefuseBeforeMutation},
        {"recovery", recoveredJournalMustBeExplicitlyCleaned},
        {"transient recovery journal reads", replacementRetriesJournalReadsBeforeNativeAndGuardCleanup},
        {"guard failure revokes keys", guardRepairFailureRevokesKeysAndRetainsInterface},
        {"dynamic listen port exact generation binding", dynamicListenPortIsBoundToOneLiveGeneration},
        {"dynamic listen port invalid observation", dynamicListenPortRefusesInvalidFirstObservation},
        {"listen port changed before commit", listenPortChangeBeforeCommitIsRefused},
        {"blocked health cleanup and generation", blockedHealthDoesNotHoldCleanupLock},
    };
    std::size_t failures = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            std::cout << "PASS " << name << '\n';
        } catch (const std::exception& error) {
            ++failures;
            std::cerr << "FAIL " << name << ": " << error.what() << '\n';
        }
    }
    return failures == 0U ? 0 : 1;
}
