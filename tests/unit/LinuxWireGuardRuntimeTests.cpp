#include "agent/linux/LinuxWireGuardRuntime.h"
#include "agent/linux/LinuxConnectProtection.h"

#include <algorithm>
#include <chrono>
#include <cstdint>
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

using namespace std::chrono_literals;
using namespace devour::agent;
using devour::profile::SecretBytes;

constexpr char SessionId[] =
    "11111111-1111-4111-8111-111111111111";

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] WireGuardIpAddress ipv4(
    const std::uint8_t a,
    const std::uint8_t b,
    const std::uint8_t c,
    const std::uint8_t d)
{
    WireGuardIpAddress value;
    value.bytes[0] = a;
    value.bytes[1] = b;
    value.bytes[2] = c;
    value.bytes[3] = d;
    return value;
}

[[nodiscard]] WireGuardConfiguration configuration()
{
    WireGuardConfiguration value;
    value.version = WireGuardConfigurationVersionV1;
    value.interfaceConfiguration.privateKey = SecretBytes(
        std::vector<std::uint8_t>(WireGuardKeyBytes, 0x11U));
    value.interfaceConfiguration.listenPort = 51821U;
    value.interfaceConfiguration.addresses = {
        {.address = ipv4(10U, 66U, 0U, 2U), .prefixLength = 32U},
    };
    value.interfaceConfiguration.dnsServers = {
        ipv4(1U, 1U, 1U, 1U),
    };
    value.interfaceConfiguration.mtu = 1280U;
    value.peer.publicKey.fill(0x22U);
    value.peer.presharedKey = SecretBytes(
        std::vector<std::uint8_t>(WireGuardKeyBytes, 0x33U));
    value.peer.endpoint = {
        .address = ipv4(198U, 51U, 100U, 9U),
        .port = 51820U,
    };
    value.peer.allowedNetworks = {
        {.address = ipv4(0U, 0U, 0U, 0U), .prefixLength = 0U},
    };
    value.peer.persistentKeepaliveSeconds = 25U;
    return value;
}

struct FailureState {
    std::optional<std::string> once;
    std::optional<std::string> always;

    [[nodiscard]] bool permit(const std::string& operation)
    {
        if (always == operation) {
            return false;
        }
        if (once == operation) {
            once.reset();
            return false;
        }
        return true;
    }
};

class FakeNetlink final : public ILinuxWireGuardNetlinkApi {
public:
    FakeNetlink(
        std::vector<std::string>& events,
        FailureState& failures)
        : events(events), failures(failures)
    {
    }

    bool createInterface(const std::string& name) override
    {
        events.push_back("interface+");
        if (!failures.permit("interface+")) {
            return false;
        }
        snapshot = LinuxWireGuardDeviceSnapshot{.interfaceName = name};
        return true;
    }

    bool applyConfiguration(
        const std::string& name,
        const std::uint32_t firewallMark,
        const WireGuardConfiguration& value) override
    {
        events.push_back("device+");
        secretObserved =
            value.interfaceConfiguration.privateKey.size() ==
                WireGuardKeyBytes &&
            value.peer.presharedKey.has_value() &&
            value.peer.presharedKey->size() == WireGuardKeyBytes;
        if (!failures.permit("device+")) {
            return false;
        }
        snapshot = LinuxWireGuardDeviceSnapshot{
            .interfaceName = name,
            .firewallMark = firewallMark,
            .listenPort = value.interfaceConfiguration.listenPort == 0U
                ? selectedListenPort : value.interfaceConfiguration.listenPort,
            .peerPublicKey = value.peer.publicKey,
            .endpoint = value.peer.endpoint,
            .allowedNetworks = value.peer.allowedNetworks,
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
        const std::string&) override
    {
        events.push_back("device?");
        if (!failures.permit("device?")) {
            return std::nullopt;
        }
        return snapshot;
    }

    bool clearConfiguration(const std::string&) override
    {
        events.push_back("device-");
        return failures.permit("device-");
    }

    bool removeInterface(const std::string&) override
    {
        events.push_back("interface-");
        const bool allowed = failures.permit("interface-");
        if (allowed) {
            snapshot.reset();
        }
        return allowed;
    }

    std::vector<std::string>& events;
    FailureState& failures;
    std::optional<LinuxWireGuardDeviceSnapshot> snapshot;
    bool secretObserved{false};
    std::uint16_t selectedListenPort{0U};
    std::function<void(LinuxWireGuardDeviceSnapshot&)> alterAppliedSnapshot;
};

class FakeGuard final : public ILinuxNftablesLeakGuardApi {
public:
    FakeGuard(
        std::vector<std::string>& events,
        FailureState& failures)
        : events(events), failures(failures)
    {
    }

    bool install(const LinuxWireGuardNetworkPlan& value) override
    {
        events.push_back("guard+");
        if (!failures.permit("guard+")) {
            return false;
        }
        plan = value;
        active = true;
        return true;
    }

    bool observe(const LinuxWireGuardNetworkPlan& value) override
    {
        events.push_back("guard?");
        return failures.permit("guard?") && active && plan == value;
    }

    bool remove(const LinuxWireGuardNetworkPlan&) override
    {
        events.push_back("guard-");
        const bool allowed = failures.permit("guard-");
        if (allowed) {
            active = false;
        }
        return allowed;
    }

    std::vector<std::string>& events;
    FailureState& failures;
    LinuxWireGuardNetworkPlan plan;
    bool active{false};
};

class FakeNetwork final : public ILinuxNetworkConfigurationApi {
public:
    FakeNetwork(
        std::vector<std::string>& events,
        FailureState& failures)
        : events(events), failures(failures)
    {
    }

    bool prepareLink(const LinuxWireGuardNetworkPlan&) override { return true; }

    bool apply(const LinuxWireGuardNetworkPlan& value) override
    {
        events.push_back("network+");
        if (!failures.permit("network+")) {
            return false;
        }
        plan = value;
        active = true;
        return true;
    }

    bool observe(const LinuxWireGuardNetworkPlan& value) override
    {
        events.push_back("network?");
        const bool exact = failures.permit("network?") && active && plan == value;
        if (afterObserve) {
            afterObserve();
        }
        return exact;
    }

    bool remove(const LinuxWireGuardNetworkPlan&) override
    {
        events.push_back("network-");
        const bool allowed = failures.permit("network-");
        if (allowed) {
            active = false;
        }
        return allowed;
    }

    std::vector<std::string>& events;
    FailureState& failures;
    LinuxWireGuardNetworkPlan plan;
    bool active{false};
    std::function<void()> afterObserve;
};

class FakeJournal final : public ILinuxWireGuardRuntimeJournal {
public:
    explicit FakeJournal(std::vector<std::string>& events)
        : events(events)
    {
    }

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
        events.push_back(
            "journal:" + std::to_string(
                static_cast<unsigned int>(value.phase)));
        if (failPhase == value.phase) {
            failPhase.reset();
            return LinuxWireGuardRuntimeJournalError::StorageFailure;
        }
        const auto existing = std::ranges::find_if(
            records, [&](const auto& record) {
                return record.plan.interfaceName == value.plan.interfaceName;
            });
        if (existing == records.end()) {
            records.push_back(value);
        } else {
            *existing = value;
        }
        return LinuxWireGuardRuntimeJournalError::None;
    }

    LinuxWireGuardRuntimeJournalError clear(
        const std::string& interfaceName) override
    {
        events.push_back("journal-");
        if (failClear) {
            return LinuxWireGuardRuntimeJournalError::StorageFailure;
        }
        std::erase_if(records, [&](const auto& record) {
            return record.plan.interfaceName == interfaceName;
        });
        return LinuxWireGuardRuntimeJournalError::None;
    }

    std::vector<std::string>& events;
    std::vector<LinuxWireGuardRuntimeJournalRecord> records;
    std::optional<LinuxWireGuardRuntimePhase> failPhase;
    bool failClear{false};
    unsigned loadFailuresRemaining{0U};
    unsigned loadCount{0U};
};

struct Fixture {
    Fixture()
        : netlink(std::make_shared<FakeNetlink>(events, failures))
        , guard(std::make_shared<FakeGuard>(events, failures))
        , network(std::make_shared<FakeNetwork>(events, failures))
        , journal(std::make_shared<FakeJournal>(events))
    {
    }

    [[nodiscard]] std::unique_ptr<LinuxWireGuardRuntime> runtime()
    {
        return std::make_unique<LinuxWireGuardRuntime>(
            netlink, guard, network, journal);
    }

    std::vector<std::string> events;
    FailureState failures;
    std::shared_ptr<FakeNetlink> netlink;
    std::shared_ptr<FakeGuard> guard;
    std::shared_ptr<FakeNetwork> network;
    std::shared_ptr<FakeJournal> journal;
};

[[nodiscard]] std::size_t eventIndex(
    const std::vector<std::string>& events,
    const std::string& event)
{
    const auto found = std::ranges::find(events, event);
    expect(found != events.end(), "missing event " + event);
    return static_cast<std::size_t>(found - events.begin());
}

void planIsBoundedAndSecretFree()
{
    const auto value = configuration();
    const auto plan = makeLinuxWireGuardNetworkPlan(
        value, "rbwg0", 0x525U, 51820U);
    expect(plan.has_value(), "valid Linux plan was rejected");
    expect(plan->peerPublicKey == value.peer.publicKey, "public key lost");
    expect(
        !makeLinuxWireGuardNetworkPlan(
            value, "wg0", 0x525U, 51820U).has_value(),
        "foreign interface name was accepted");
    expect(
        !makeLinuxWireGuardNetworkPlan(
            value, "rbwg00", 0x525U, 51820U).has_value() &&
            !makeLinuxWireGuardNetworkPlan(
                value, "rbwg100", 0x525U, 51820U).has_value(),
        "non-canonical interface ordinal was accepted");
    expect(
        !makeLinuxWireGuardNetworkPlan(
            value, "rbwg0", 0U, 51820U).has_value(),
        "zero firewall mark was accepted");
    expect(
        !makeLinuxWireGuardNetworkPlan(
            value, "rbwg0", 0x525U, 254U).has_value(),
        "main routing table was accepted");
}

void prepareCommitAndDisconnectOrdering()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    const auto value = configuration();
    expect(
        runtime->prepare(SessionId, value, "rbwg0", 0x525U, 51820U),
        "runtime prepare failed");
    expect(fixture.netlink->secretObserved, "kernel boundary missed keys");
    expect(
        eventIndex(fixture.events, "journal:1") <
            eventIndex(fixture.events, "guard+"),
        "journal intent was not first");
    expect(
        eventIndex(fixture.events, "guard+") <
            eventIndex(fixture.events, "interface+"),
        "leak guard was not installed before the interface");
    expect(
        eventIndex(fixture.events, "interface+") <
            eventIndex(fixture.events, "device+") &&
        eventIndex(fixture.events, "device+") <
            eventIndex(fixture.events, "network+"),
        "kernel activation order changed");
    expect(runtime->commit("rbwg0"), "runtime commit failed");
    expect(!runtime->releaseProtection(), "active runtime released protection");
    expect(
        fixture.journal->records.front().phase ==
            LinuxWireGuardRuntimePhase::Committed,
        "committed phase was not durable");
    fixture.events.clear();
    expect(runtime->disconnect("rbwg0"), "disconnect failed");
    expect(
        fixture.events == std::vector<std::string>{
            "guard?", "device-", "network-", "interface-", "journal:8"} &&
            fixture.guard->active && fixture.journal->records.size() == 1U,
        "disconnect did not retain durable protection");
    expect(runtime->releaseProtection() && !fixture.guard->active &&
               fixture.journal->records.empty(),
           "explicit protection release did not clean retained guard");
}

void uuidV5IdentitySurvivesCommittedJournalRecovery()
{
    constexpr char SemanticId[] = "e2fd2a23-5409-5b2b-9b1e-0fa3cb04fbb3";
    Fixture fixture;
    auto runtime = fixture.runtime();
    const auto value = configuration();
    expect(runtime->prepare(SemanticId, value, "rbwg0", 0x525U, 51820U) &&
               runtime->commit("rbwg0"), "UUIDv5 WireGuard transaction failed");
    expect(fixture.journal->records.size() == 1U &&
               fixture.journal->records.front().sessionId == SemanticId &&
               fixture.journal->records.front().phase == LinuxWireGuardRuntimePhase::Committed &&
               isValidLinuxWireGuardRuntimeJournalRecord(fixture.journal->records.front()),
           "UUIDv5 session identity or committed phase changed in journal");
    expect(!runtime->prepare(SemanticId, value, "rbwg1", 0x526U, 51821U) &&
               fixture.journal->records.size() == 1U && !runtime->releaseProtection(),
           "UUIDv5 bypassed duplicate identity or active protection guard");
    runtime.reset();
    auto recovered = fixture.runtime();
    expect(recovered->journalHealthy() && recovered->recoveryRequired() &&
               recovered->pendingInterfaces() == std::vector<std::string>{"rbwg0"} &&
               !recovered->prepare("f2fd2a23-5409-5b2b-9b1e-0fa3cb04fbb3", value,
                   "rbwg1", 0x526U, 51821U) && !recovered->releaseProtection(),
           "UUIDv5 reconstruction lost its recovery gate");
    expect(recovered->disconnect("rbwg0") && !recovered->recoveryRequired() &&
               fixture.journal->records.size() == 1U &&
               fixture.journal->records.front().sessionId == SemanticId &&
               fixture.journal->records.front().phase == LinuxWireGuardRuntimePhase::ProtectedIdle &&
               fixture.guard->active,
           "UUIDv5 recovered stop lost exact identity or retained protection");
    expect(recovered->releaseProtection() && fixture.journal->records.empty() &&
               !fixture.guard->active, "UUIDv5 recovered protection release failed");
}

void noBlockingConnectAndRecoveryNeverInstallGuard()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    auto peer = configuration();
    peer.peer.persistentKeepaliveSeconds = 0U;
    {
        const LinuxConnectProtection protection(false);
        expect(runtime->prepare(SessionId, peer, "rbwg0", 0x525U, 51820U) &&
            runtime->commit("rbwg0"), "unprotected WireGuard activation still required a guard");
    }
    expect(!fixture.guard->active && !fixture.network->active,
        "unprotected WireGuard captured host routes before a handshake");
    expect(fixture.netlink->keepaliveUpdates == std::vector<std::uint16_t>{5U},
        "WireGuard did not initiate a handshake with a disabled profile keepalive");
    const auto pending = runtime->health("rbwg0", 1000, std::chrono::seconds(60));
    expect(!pending.ready && !pending.hardFailure && !fixture.network->active,
        "WireGuard did not leave the physical path open while waiting");
    fixture.netlink->snapshot->latestHandshakeUnixSeconds = 999;
    expect(runtime->health("rbwg0", 1000, std::chrono::seconds(60)).ready && fixture.network->active &&
        fixture.netlink->keepaliveUpdates == std::vector<std::uint16_t>{5U, 0U},
        "fresh WireGuard handshake did not admit routing");
    // Start a replacement runtime from the same sealed record, as after a
    // daemon crash. It must not synthesize the guard during cleanup.
    runtime = fixture.runtime();
    expect(runtime->disconnect("rbwg0") && !fixture.guard->active &&
        !fixture.network->active && fixture.journal->records.empty() &&
        std::ranges::find(fixture.events, "guard+") == fixture.events.end(),
        "unprotected WireGuard recovery installed or retained a blocking table");

    Fixture timedOut;
    auto expired = timedOut.runtime();
    const auto admission = std::make_shared<LinuxReadinessAdmission>();
    const LinuxReadinessAdmission::Scope bindReadiness(admission);
    const LinuxConnectProtection protection(false);
    expect(expired->prepare(SessionId, peer, "rbwg0", 0x525U, 51820U) &&
        expired->commit("rbwg0") && admission->expire(), "pending WireGuard timeout fixture failed");
    timedOut.netlink->snapshot->latestHandshakeUnixSeconds = 999;
    expect(expired->health("rbwg0", 1000, std::chrono::seconds(60)).hardFailure && !timedOut.network->active,
        "a handshake observed after timeout admitted host routes");
}

void startupDoesNotRearmPreviouslyGuardedWireGuardPlan()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    expect(runtime->prepare(SessionId, configuration(), "rbwg0", 0x525U, 51820U) &&
        runtime->commit("rbwg0"), "guarded predecessor did not connect");
    fixture.guard->active = false; // The kernel guard did not survive reboot.
    fixture.events.clear();
    runtime = fixture.runtime();
    const LinuxConnectProtection startupGuardPolicy(false);
    expect(runtime->disconnect("rbwg0") && !fixture.network->active && !fixture.guard->active &&
        std::ranges::find(fixture.events, "guard+") == fixture.events.end(),
        "startup reinstalled the predecessor's WireGuard guard");
}

void malformedSemanticIdentitiesStillRefuseBeforeMutation()
{
    const auto value = configuration();
    const auto plan = makeLinuxWireGuardNetworkPlan(value, "rbwg0", 0x525U, 51820U);
    expect(plan.has_value(), "semantic identifier validation plan failed");
    for (const std::string invalid : {
             "e2fd2a23-5409-0b2b-9b1e-0fa3cb04fbb3",
             "e2fd2a23-5409-9b2b-9b1e-0fa3cb04fbb3",
             "e2fd2a23-5409-5b2b-7b1e-0fa3cb04fbb3",
             "E2fd2a23-5409-5b2b-9b1e-0fa3cb04fbb3",
             "e2fd2a23_5409-5b2b-9b1e-0fa3cb04fbb3",
             "e2fd2a23-5409-5b2b-9b1e-0fa3cb04fbb"}) {
        Fixture fixture;
        auto runtime = fixture.runtime();
        expect(!runtime->prepare(invalid, value, "rbwg0", 0x525U, 51820U) &&
                   fixture.events.empty() && fixture.journal->records.empty(),
               "malformed semantic session reached WireGuard mutation");
        expect(!isValidLinuxWireGuardRuntimeJournalRecord({
                   .sessionId = invalid, .phase = LinuxWireGuardRuntimePhase::Committed, .plan = *plan}),
               "malformed semantic session accepted in WireGuard journal");
    }
    LinuxWireGuardRuntimeJournalRecord record{
        .sessionId = "e2fd2a23-5409-5b2b-9b1e-0fa3cb04fbb3",
        .phase = static_cast<LinuxWireGuardRuntimePhase>(99U), .plan = *plan};
    expect(!isValidLinuxWireGuardRuntimeJournalRecord(record), "UUIDv5 bypassed journal phase guard");
    record.phase = LinuxWireGuardRuntimePhase::Committed;
    record.plan.interfaceName = "wg0";
    expect(!isValidLinuxWireGuardRuntimeJournalRecord(record), "UUIDv5 bypassed managed interface guard");
}

void activationFailureRollsBack()
{
    Fixture fixture;
    fixture.failures.once = "network+";
    auto runtime = fixture.runtime();
    const auto value = configuration();
    expect(
        !runtime->prepare(SessionId, value, "rbwg0", 0x525U, 51820U),
        "failed network activation was accepted");
    expect(runtime->pendingInterfaces().empty(), "clean rollback stayed pending");
    expect(fixture.journal->records.size() == 1U &&
               fixture.journal->records.front().phase == LinuxWireGuardRuntimePhase::ProtectedIdle,
           "clean rollback lost its guard recovery record");
    expect(
        fixture.guard->active &&
            std::ranges::find(fixture.events, "guard-") == fixture.events.end(),
        "rollback removed protection without user disable");
}

void cleanupFailureStaysRecoverable()
{
    Fixture fixture;
    fixture.failures.once = "network+";
    fixture.failures.always = "interface-";
    auto runtime = fixture.runtime();
    const auto value = configuration();
    expect(
        !runtime->prepare(SessionId, value, "rbwg0", 0x525U, 51820U),
        "failed cleanup was accepted");
    expect(
        runtime->pendingInterfaces() == std::vector<std::string>{"rbwg0"},
        "failed cleanup obligation was discarded");
    expect(runtime->recoveryRequired(), "cleanup failure did not gate recovery");
    expect(!fixture.journal->records.empty(), "recovery journal was cleared");
    fixture.failures.always.reset();
    expect(runtime->disconnect("rbwg0"), "cleanup retry failed");
}

void recoveredJournalBlocksNewMutation()
{
    Fixture fixture;
    const auto value = configuration();
    const auto plan = makeLinuxWireGuardNetworkPlan(
        value, "rbwg0", 0x525U, 51820U);
    fixture.journal->records.push_back({
        .sessionId = SessionId,
        .phase = LinuxWireGuardRuntimePhase::NetworkConfigured,
        .plan = *plan,
    });
    auto runtime = fixture.runtime();
    expect(runtime->recoveryRequired(), "recovered leg was not gated");
    const auto second = configuration();
    expect(
        !runtime->prepare(
            "22222222-2222-4222-8222-222222222222",
            second, "rbwg1", 0x526U, 51821U),
        "new mutation bypassed recovery gate");
    expect(runtime->disconnect("rbwg0"), "recovered cleanup failed");
    expect(!runtime->recoveryRequired(), "recovery gate remained set");
}

void replacementRetriesJournalReadsBeforeNativeAndGuardCleanup()
{
    Fixture fixture;
    auto predecessor = fixture.runtime();
    expect(predecessor->prepare(SessionId, configuration(), "rbwg0", 0x525U, 51820U) &&
        predecessor->commit("rbwg0"), "transient WireGuard journal fixture setup failed");
    predecessor.reset();
    fixture.journal->loadFailuresRemaining = 2U;
    fixture.events.clear();
    auto replacement = fixture.runtime();
    expect(!replacement->journalHealthy() && !replacement->reloadRecoveryJournal() &&
        fixture.journal->loadCount == 3U && fixture.events.empty() && fixture.guard->active,
        "failed WireGuard journal reads allowed native recovery or skipped the reread");
    expect(replacement->reloadRecoveryJournal() && fixture.journal->loadCount == 4U &&
        replacement->pendingInterfaces() == std::vector<std::string>{"rbwg0"} &&
        replacement->disconnect("rbwg0") && fixture.guard->active &&
        std::ranges::find(fixture.events, "interface-") != fixture.events.end(),
        "readable WireGuard journal did not enable native recovery");
    fixture.events.clear();
    fixture.journal->loadFailuresRemaining = 1U;
    expect(!replacement->releaseProtection() && fixture.guard->active && fixture.events.empty(),
        "failed WireGuard guard journal reread removed protection");
    expect(replacement->releaseProtection() && fixture.journal->loadCount == 6U &&
        fixture.journal->records.empty() && !fixture.guard->active,
        "WireGuard guard recovery did not retry its journal read");
}

void nativeHealthIsExactAndFresh()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    const auto value = configuration();
    expect(
        runtime->prepare(SessionId, value, "rbwg0", 0x525U, 51820U) &&
            runtime->commit("rbwg0"),
        "runtime activation failed");
    fixture.netlink->snapshot->latestHandshakeUnixSeconds = 990;
    fixture.netlink->snapshot->receiveBytes = 12U;
    fixture.netlink->snapshot->transmitBytes = 34U;
    const auto ready = runtime->health("rbwg0", 1000, 30s);
    expect(
        ready.ready && !ready.hardFailure && ready.receiveBytes == 12U &&
            ready.transmitBytes == 34U,
        "fresh exact native health was rejected");
    fixture.netlink->snapshot->latestHandshakeUnixSeconds = 900;
    const auto stale = runtime->health("rbwg0", 1000, 30s);
    expect(
        !stale.ready && !stale.hardFailure && !stale.handshakeFresh,
        "stale handshake was misclassified");
    fixture.netlink->snapshot->firewallMark ^= 1U;
    expect(
        runtime->health("rbwg0", 1000, 30s).hardFailure,
        "kernel topology mismatch was accepted");
}

void dynamicListenPortIsBoundToOneLiveGeneration()
{
    Fixture fixture;
    fixture.netlink->selectedListenPort = 47000U;
    auto runtime = fixture.runtime();
    auto value = configuration();
    value.interfaceConfiguration.listenPort = 0U;
    expect(runtime->prepare(SessionId, value, "rbwg0", 0x525U, 51820U) &&
               runtime->commit("rbwg0"),
           "kernel-selected listen port was not bound");
    expect(value.interfaceConfiguration.listenPort == 0U &&
               fixture.journal->records.front().plan.listenPort == 0U &&
               fixture.guard->plan.listenPort == 0U && fixture.network->plan.listenPort == 0U,
           "dynamic binding changed the immutable requested plan");
    fixture.netlink->snapshot->latestHandshakeUnixSeconds = 990;
    expect(runtime->health("rbwg0", 1000, 30s).ready,
           "bound dynamic listen port was not exact native health");
    fixture.netlink->snapshot->listenPort = 47001U;
    expect(!runtime->commit("rbwg0") &&
               runtime->health("rbwg0", 1000, 30s).hardFailure,
           "dynamic listen port silently rebound during commit or health");
    expect(runtime->disconnect("rbwg0"), "dynamic-port cleanup failed");
    fixture.netlink->selectedListenPort = 47002U;
    expect(runtime->prepare(SessionId, value, "rbwg0", 0x525U, 51820U) &&
               runtime->commit("rbwg0"),
           "fresh generation could not select a different port");
    fixture.netlink->snapshot->latestHandshakeUnixSeconds = 990;
    expect(runtime->health("rbwg0", 1000, 30s).ready,
           "new generation retained the previous port binding");
    runtime.reset();
    auto recovered = fixture.runtime();
    expect(recovered->journalHealthy() && recovered->recoveryRequired() &&
               !recovered->commit("rbwg0") &&
               recovered->health("rbwg0", 1000, 30s).hardFailure &&
               !recovered->prepare(SessionId, value, "rbwg0", 0x525U, 51820U),
           "journal zero port was rebound across agent restart");
    expect(recovered->disconnect("rbwg0") && recovered->releaseProtection() &&
               !recovered->recoveryRequired() && fixture.journal->records.empty(),
           "recovered zero-port journal could not be safely cleaned");
}

void dynamicListenPortRefusesInvalidFirstObservation()
{
    const std::vector<std::function<void(LinuxWireGuardDeviceSnapshot&)>> mutations{
        [](auto& observed) { observed.listenPort = 0U; },
        [](auto& observed) { observed.interfaceName = "rbwg1"; },
        [](auto& observed) { observed.firewallMark ^= 1U; },
        [](auto& observed) { observed.peerPublicKey[0] ^= 1U; },
        [](auto& observed) { observed.endpoint.port ^= 1U; },
        [](auto& observed) { observed.allowedNetworks.clear(); },
    };
    for (const auto& mutation : mutations) {
        Fixture fixture;
        fixture.netlink->selectedListenPort = 47000U;
        fixture.netlink->alterAppliedSnapshot = mutation;
        auto runtime = fixture.runtime();
        auto value = configuration();
        value.interfaceConfiguration.listenPort = 0U;
        expect(!runtime->prepare(SessionId, value, "rbwg0", 0x525U, 51820U) &&
                   runtime->pendingInterfaces().empty() &&
                   fixture.journal->records.front().plan.listenPort == 0U,
               "invalid first observation gained a dynamic port binding");
    }
    Fixture missing;
    missing.netlink->selectedListenPort = 47000U;
    missing.failures.once = "device?";
    auto absentRuntime = missing.runtime();
    auto value = configuration();
    value.interfaceConfiguration.listenPort = 0U;
    expect(!absentRuntime->prepare(SessionId, value, "rbwg0", 0x525U, 51820U),
           "missing native observation gained a dynamic port binding");
}

void listenPortChangeBeforeCommitIsRefused()
{
    for (const bool dynamic : {false, true}) {
        Fixture fixture;
        fixture.netlink->selectedListenPort = 47000U;
        auto runtime = fixture.runtime();
        auto value = configuration();
        if (dynamic) {
            value.interfaceConfiguration.listenPort = 0U;
        }
        expect(runtime->prepare(SessionId, value, "rbwg0", 0x525U, 51820U),
               "listen-port change setup failed");
        ++fixture.netlink->snapshot->listenPort;
        expect(!runtime->commit("rbwg0") &&
                   runtime->health("rbwg0", 1000, 30s).hardFailure,
               "changed dynamic or explicit listen port committed");
        --fixture.netlink->snapshot->listenPort;
        expect(runtime->commit("rbwg0"), "original exact port did not commit");
        ++fixture.netlink->snapshot->listenPort;
        expect(runtime->health("rbwg0", 1000, 30s).hardFailure,
               "changed dynamic or explicit active listen port was accepted");
        expect(runtime->disconnect("rbwg0"), "changed-port cleanup failed");
    }
}

void journalFailureDoesNotPublish()
{
    Fixture fixture;
    fixture.journal->failPhase =
        LinuxWireGuardRuntimePhase::DeviceConfigured;
    auto runtime = fixture.runtime();
    const auto value = configuration();
    expect(
        !runtime->prepare(SessionId, value, "rbwg0", 0x525U, 51820U),
        "journal failure published activation");
    expect(runtime->pendingInterfaces().empty(), "journal failure stayed active");
    expect(fixture.guard->active && fixture.journal->records.size() == 1U &&
               fixture.journal->records.front().phase == LinuxWireGuardRuntimePhase::ProtectedIdle,
           "journal failure lost retained protection");
}

void retainedGuardSurvivesRestartAndReleaseFailure()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    const auto value = configuration();
    expect(runtime->prepare(SessionId, value, "rbwg0", 0x525U, 51820U) &&
               runtime->commit("rbwg0") && runtime->disconnect("rbwg0"),
           "retained guard setup failed");
    runtime.reset();
    fixture.guard->active = false; // A reboot removes kernel tables, not the sealed journal.
    auto recovered = fixture.runtime();
    expect(recovered->recoveryRequired() && !recovered->releaseProtection() &&
               recovered->disconnect("rbwg0") && fixture.guard->active,
           "recovery did not restore guard before publishing disconnected");
    fixture.failures.always = "guard-";
    expect(!recovered->releaseProtection() && fixture.guard->active &&
               !fixture.journal->records.empty(),
           "failed release discarded its durable cleanup obligation");
    fixture.failures.always.reset();
    expect(recovered->releaseProtection() && fixture.journal->records.empty(),
           "retained release retry failed");
}

void guardRepairFailureRevokesKeysWithoutWithdrawingRoutes()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    const auto value = configuration();
    expect(runtime->prepare(SessionId, value, "rbwg0", 0x525U, 51820U) &&
               runtime->commit("rbwg0"), "emergency WireGuard setup failed");
    fixture.events.clear();
    fixture.guard->active = false;
    fixture.failures.always = "guard+";
    expect(!runtime->disconnect("rbwg0") && runtime->recoveryRequired() &&
               std::ranges::find(fixture.events, "device-") != fixture.events.end() &&
               std::ranges::find(fixture.events, "network-") == fixture.events.end() &&
               std::ranges::find(fixture.events, "interface-") == fixture.events.end() &&
               !runtime->releaseProtection(),
           "guard repair failure retained credentials or withdrew blackholed routes");
    fixture.failures.always.reset();
    expect(runtime->disconnect("rbwg0") && fixture.guard->active,
           "emergency WireGuard cleanup did not recover after barrier repair");
}

void replacementRemovesNativeStateEvenWhenGuardRepairFails()
{
    Fixture fixture;
    auto predecessor = fixture.runtime();
    expect(predecessor->prepare(SessionId, configuration(), "rbwg0", 0x525U, 51820U) &&
        predecessor->commit("rbwg0"), "recovered WireGuard setup failed");
    predecessor.reset();
    fixture.guard->active = false;
    fixture.failures.always = "guard+";
    fixture.events.clear();
    auto replacement = fixture.runtime();
    expect(replacement->recoveryRequired() && replacement->disconnect("rbwg0") &&
        std::ranges::find(fixture.events, "device-") != fixture.events.end() &&
        std::ranges::find(fixture.events, "network-") != fixture.events.end() &&
        std::ranges::find(fixture.events, "interface-") != fixture.events.end(),
        "replacement left recovered native WireGuard state behind when the guard could not be repaired");
    expect(replacement->releaseProtection() && fixture.journal->records.empty(),
        "replacement did not prove guard and recovery record absence");
}

void blockedHealthDoesNotHoldCleanupLock()
{
    Fixture fixture;
    auto runtime = fixture.runtime();
    const auto value = configuration();
    expect(runtime->prepare(SessionId, value, "rbwg0", 0x525U, 51820U) && runtime->commit("rbwg0"),
           "blocked health setup failed");
    std::promise<void> entered;
    std::promise<void> release;
    auto enteredFuture = entered.get_future();
    auto releaseFuture = release.get_future().share();
    fixture.network->afterObserve = [&] { entered.set_value(); releaseFuture.wait(); };
    LinuxWireGuardNativeHealth health;
    std::thread reader([&] { health = runtime->health("rbwg0", 1000, 120s); });
    const bool didEnter = enteredFuture.wait_for(2s) == std::future_status::ready;
    auto cleanup = std::async(std::launch::async, [&] { return runtime->disconnect("rbwg0"); });
    const bool completedWhileBlocked = cleanup.wait_for(1s) == std::future_status::ready;
    release.set_value();
    reader.join();
    const bool cleaned = cleanup.get();
    expect(didEnter && completedWhileBlocked && cleaned && health.hardFailure,
           "native DNS health held deadline cleanup lock or returned stale health");
    fixture.network->afterObserve = {};
    expect(runtime->prepare(SessionId, value, "rbwg0", 0x525U, 51820U) && runtime->commit("rbwg0"),
           "health generation setup failed");
    bool once = false;
    bool replaced = false;
    fixture.network->afterObserve = [&] {
        if (!once) {
            once = true;
            replaced = runtime->disconnect("rbwg0") &&
                runtime->prepare(SessionId, value, "rbwg0", 0x525U, 51820U) && runtime->commit("rbwg0");
        }
    };
    expect(runtime->health("rbwg0", 1000, 120s).hardFailure && replaced,
           "same-record replacement escaped health generation check");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"plan bounded secret free", planIsBoundedAndSecretFree},
        {"prepare commit disconnect ordering", prepareCommitAndDisconnectOrdering},
        {"no-blocking WireGuard connection and recovery", noBlockingConnectAndRecoveryNeverInstallGuard},
        {"startup does not rearm the predecessor WireGuard guard", startupDoesNotRearmPreviouslyGuardedWireGuardPlan},
        {"UUIDv5 exact committed journal recovery", uuidV5IdentitySurvivesCommittedJournalRecovery},
        {"malformed semantic identities before mutation", malformedSemanticIdentitiesStillRefuseBeforeMutation},
        {"activation failure rollback", activationFailureRollsBack},
        {"cleanup failure recoverable", cleanupFailureStaysRecoverable},
        {"recovered journal gate", recoveredJournalBlocksNewMutation},
        {"transient recovery journal reads", replacementRetriesJournalReadsBeforeNativeAndGuardCleanup},
        {"native health exact fresh", nativeHealthIsExactAndFresh},
        {"dynamic listen port exact generation binding", dynamicListenPortIsBoundToOneLiveGeneration},
        {"dynamic listen port invalid observation", dynamicListenPortRefusesInvalidFirstObservation},
        {"listen port changed before commit", listenPortChangeBeforeCommitIsRefused},
        {"journal failure no publish", journalFailureDoesNotPublish},
        {"retained guard recovery and explicit release", retainedGuardSurvivesRestartAndReleaseFailure},
        {"guard failure revokes keys and retains routes", guardRepairFailureRevokesKeysWithoutWithdrawingRoutes},
        {"replacement guard repair failure still retires native state", replacementRemovesNativeStateEvenWhenGuardRepairFails},
        {"blocked health cleanup and generation", blockedHealthDoesNotHoldCleanupLock},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
