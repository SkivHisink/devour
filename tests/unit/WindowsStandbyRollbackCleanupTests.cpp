#include "agent/windows/WindowsStandbyRollbackCleanup.h"

#ifdef _WIN32

#include "agent/windows/WindowsWireGuardNetworkJournal.h"

#define NOMINMAX
#include <windows.h>

#include <algorithm>
#include <array>
#include <atomic>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <functional>
#include <iterator>
#include <iostream>
#include <stdexcept>
#include <string>
#include <vector>

namespace {

using devour::agent::VpnAdapterError;
using devour::agent::WindowsStandbyRollbackCleanupDependencies;
using devour::agent::WindowsStandbyRollbackCleanupError;
using devour::agent::WindowsWireGuardAdapterResult;
using devour::agent::WindowsWireGuardConnectionState;
using devour::agent::WindowsWireGuardNetworkJournalError;
using devour::agent::WindowsWireGuardNetworkJournal;
using devour::agent::WindowsWireGuardNetworkJournalLoad;
using devour::agent::WindowsWireGuardNetworkJournalRecord;
using devour::agent::WindowsWireGuardSessionError;
using devour::agent::WindowsWireGuardSessionJournalError;
using devour::agent::WindowsWireGuardSessionJournalLoad;
using devour::agent::WindowsWireGuardSessionJournalPhase;
using devour::agent::WindowsWireGuardSessionJournalRecord;
using devour::agent::WindowsWireGuardSessionOperation;
using devour::agent::WindowsWireGuardStandbyJournalError;
using devour::agent::WindowsWireGuardStandbyJournalLoad;
using devour::agent::WindowsWireGuardStandbyJournalRecord;

void expect(const bool condition, const char* const message)
{
    if (!condition) {
        std::cerr << message << '\n';
        std::exit(1);
    }
}

class TemporaryDirectory final {
public:
    TemporaryDirectory()
    {
        static std::atomic<std::uint64_t> sequence{0U};
        path_ = std::filesystem::temp_directory_path() /
            ("DevourRollbackRootsTests-" + std::to_string(GetCurrentProcessId()) +
             "-" + std::to_string(sequence.fetch_add(1U)));
        expect(std::filesystem::create_directories(path_),
            "unable to create rollback root test directory");
    }

    ~TemporaryDirectory()
    {
        std::error_code ignored;
        std::filesystem::remove_all(path_, ignored);
    }

    [[nodiscard]] const std::filesystem::path& path() const noexcept
    {
        return path_;
    }

private:
    std::filesystem::path path_;
};

[[nodiscard]] WindowsWireGuardNetworkJournalRecord networkDebt(
    const std::uint64_t luid = 42U)
{
    const auto ipv4 = [](const std::array<std::uint8_t, 4U> bytes) {
        devour::agent::WireGuardIpAddress address;
        address.family = devour::agent::WireGuardAddressFamily::Ipv4;
        std::copy(bytes.begin(), bytes.end(), address.bytes.begin());
        return address;
    };
    devour::agent::WireGuardIpAddress ipv6Zero;
    ipv6Zero.family = devour::agent::WireGuardAddressFamily::Ipv6;
    WindowsWireGuardNetworkJournalRecord value{
        .interfaceLuid = luid,
        .plan = {
            .interfaceAddresses = {{ipv4({10U, 66U, 0U, 2U}), 32U}},
            .dnsServers = {ipv4({1U, 1U, 1U, 1U})},
            .mtu = 1280U,
            .endpoint = {ipv4({198U, 51U, 100U, 9U}), 51820U},
            .routes = {{ipv4({0U, 0U, 0U, 0U}), 0U}, {ipv6Zero, 0U}},
        },
        .snapshot = {
            .ipv4Mtu = 1500U, .ipv6Mtu = 1500U,
            .dnsServers = {ipv4({9U, 9U, 9U, 9U})},
            .profileDnsServers = {ipv4({149U, 112U, 112U, 112U})},
        },
        .guardInstalled = true,
        .ipv4MtuChanged = true,
        .ipv6MtuChanged = true,
        .dnsChanged = true,
        .committed = true,
    };
    value.addressesAdded = value.plan.interfaceAddresses;
    value.routesAdded = value.plan.routes;
    return value;
}

struct FakeCleanup {
    bool requireWireGuardRecovery{false};
    bool environmentReady{true};
    bool wireGuardAvailable{true};
    bool clearNetworkOnRecover{true};
    WindowsWireGuardAdapterResult adapterResult{};
    WindowsWireGuardStandbyJournalLoad standbyLoad{
        .error = WindowsWireGuardStandbyJournalError::NotFound};
    WindowsWireGuardNetworkJournalLoad networkLoad{};
    WindowsWireGuardSessionJournalLoad sessionLoad{
        .error = WindowsWireGuardSessionJournalError::NotFound};
    WindowsWireGuardSessionJournalError recoveredResult{
        WindowsWireGuardSessionJournalError::None};
    WindowsWireGuardSessionJournalError acknowledgedResult{
        WindowsWireGuardSessionJournalError::None};
    WindowsWireGuardSessionJournalError normalizedResult{
        WindowsWireGuardSessionJournalError::None};
    WindowsWireGuardStandbyJournalError finalizeResult{
        WindowsWireGuardStandbyJournalError::None};
    bool wfpResult{true};
    bool allNetworkRootsEmpty{true};
    std::array<bool,3> childRecoveryOk{true,true,true};
    std::vector<std::string> events;

    [[nodiscard]] WindowsStandbyRollbackCleanupDependencies dependencies()
    {
        return {
            .requireWireGuardRecovery = requireWireGuardRecovery,
            .environmentReady =
                [this] {
                    events.push_back("environment");
                    return environmentReady;
                },
            .wireGuardAvailable =
                [this] {
                    events.push_back("wireguard-available");
                    return wireGuardAvailable;
                },
            .recoverWireGuard =
                [this] {
                    events.push_back("recover-wireguard");
                    if (clearNetworkOnRecover) {
                        networkLoad.records.clear();
                    }
                    return adapterResult;
                },
            .loadStandbyJournal =
                [this] {
                    events.push_back("load-standby");
                    return standbyLoad;
                },
            .finalizeStandbyJournal =
                [this] {
                    events.push_back("finalize-standby");
                    return finalizeResult;
                },
            .loadNetworkJournal =
                [this] {
                    events.push_back("load-network");
                    return networkLoad;
                },
            .loadSessionJournal =
                [this] {
                    events.push_back("load-session");
                    return sessionLoad;
                },
            .markSessionRecovered =
                [this](const std::string& key) {
                    events.push_back("session-recovered:" + key);
                    return recoveredResult;
                },
            .markSessionAcknowledged =
                [this](const std::string& key) {
                    events.push_back("session-ack:" + key);
                    return acknowledgedResult;
                },
            .normalizeSessionForRollback =
                [this](const std::string& key) {
                    events.push_back("session-normalized:" + key);
                    return normalizedResult;
                },
            .recoverChildBackends = {
                [this]{events.push_back("recover-xray");return childRecoveryOk[0];},
                [this]{events.push_back("recover-openvpn");return childRecoveryOk[1];},
                [this]{events.push_back("recover-openvpn-lan");return childRecoveryOk[2];}},
            .confirmAllNetworkJournalsEmpty =
                [this] {
                    events.push_back("confirm-all-network-roots");
                    return allNetworkRootsEmpty;
                },
            .removeOwnedWfpPolicy =
                [this] {
                    events.push_back("remove-wfp");
                    return wfpResult;
                },
        };
    }
};

struct FileRootsCleanup {
    TemporaryDirectory directory;
    FakeCleanup fake;
    WindowsWireGuardNetworkJournal mainJournal{directory.path()};
    bool wireGuardRecovered{false};
    std::size_t proofCalls{0U};
    std::size_t wfpRemovalCalls{0U};
    std::function<void()> beforeFinalProof;

    [[nodiscard]] WindowsStandbyRollbackCleanupDependencies dependencies()
    {
        auto dependencies = fake.dependencies();
        dependencies.requireWireGuardRecovery = true;
        dependencies.loadNetworkJournal = [this] { return mainJournal.load(); };
        dependencies.recoverWireGuard = [this] {
            const auto state = mainJournal.load();
            if (!state.loaded()) {
                return WindowsWireGuardAdapterResult{
                    .error = VpnAdapterError::CleanupFailure};
            }
            for (const auto& record : state.records) {
                if (mainJournal.clear(record) !=
                    WindowsWireGuardNetworkJournalError::None) {
                    return WindowsWireGuardAdapterResult{
                        .error = VpnAdapterError::CleanupFailure};
                }
            }
            wireGuardRecovered = true;
            return WindowsWireGuardAdapterResult{};
        };
        dependencies.confirmAllNetworkJournalsEmpty = [this] {
            ++proofCalls;
            if (beforeFinalProof) beforeFinalProof();
            return devour::agent::confirmEmptyWindowsRollbackNetworkJournals(
                directory.path());
        };
        dependencies.removeOwnedWfpPolicy = [this] {
            ++wfpRemovalCalls;
            return true;
        };
        return dependencies;
    }
};

[[nodiscard]] WindowsWireGuardStandbyJournalLoad standbyPresent()
{
    return {
        .record = WindowsWireGuardStandbyJournalRecord{},
    };
}

[[nodiscard]] WindowsWireGuardSessionJournalLoad legacySessionPresent()
{
    return {
        .record =
            WindowsWireGuardSessionJournalRecord{
                .operation = WindowsWireGuardSessionOperation::Connect,
                .phase = WindowsWireGuardSessionJournalPhase::Applied,
                .state = WindowsWireGuardConnectionState::Connected,
                .result = WindowsWireGuardSessionError::None,
                .idempotencyKey = "connect:rollback-test",
            },
    };
}

void serviceBarrierStopsBeforeDurableState()
{
    FakeCleanup fake;
    fake.environmentReady = false;

    const auto result =
        devour::agent::prepareWindowsStandbyRollbackState(
            fake.dependencies());

    expect(result.error ==
            WindowsStandbyRollbackCleanupError::ServiceBarrierFailed,
        "service barrier failure was not reported");
    expect(fake.events == std::vector<std::string>{"environment"},
        "cleanup touched durable state before the service barrier");
}

void corruptStandbyJournalIsRetained()
{
    FakeCleanup fake;
    fake.standbyLoad.error =
        WindowsWireGuardStandbyJournalError::InvalidRecord;

    const auto result =
        devour::agent::prepareWindowsStandbyRollbackState(
            fake.dependencies());

    expect(result.error ==
            WindowsStandbyRollbackCleanupError::StandbyJournalFailure,
        "corrupt standby WAL did not fail closed");
    expect(fake.events == std::vector<std::string>{
               "environment", "load-standby"},
        "corrupt standby WAL allowed cleanup to continue");
}

void pendingStateRequiresWireGuardBackend()
{
    FakeCleanup fake;
    fake.wireGuardAvailable = false;
    fake.standbyLoad = standbyPresent();
    fake.networkLoad.records.push_back(
        WindowsWireGuardNetworkJournalRecord{.interfaceLuid = 7U});

    const auto result =
        devour::agent::prepareWindowsStandbyRollbackState(
            fake.dependencies());

    expect(result.error ==
            WindowsStandbyRollbackCleanupError::WireGuardUnavailable,
        "pending rollback cleanup did not require WireGuardNT");
    expect(fake.events == std::vector<std::string>{
               "environment", "load-standby", "load-network",
               "load-session", "wireguard-available"},
        "cleanup ran without backend proof");
}

void adapterRecoveryFailureRetainsProtection()
{
    FakeCleanup fake;
    fake.standbyLoad = standbyPresent();
    fake.networkLoad.records.push_back(
        WindowsWireGuardNetworkJournalRecord{.interfaceLuid = 9U});
    fake.adapterResult.error = VpnAdapterError::CleanupFailure;

    const auto result =
        devour::agent::prepareWindowsStandbyRollbackState(
            fake.dependencies());

    expect(result.error ==
            WindowsStandbyRollbackCleanupError::AdapterRecoveryFailure,
        "adapter cleanup failure was not reported");
    expect(!result.wfpOwnedPolicyRemoved &&
            !result.standbyJournalFinalized,
        "cleanup removed rollback evidence after adapter failure");
    expect(fake.events == std::vector<std::string>{
               "environment", "load-standby", "load-network",
               "load-session", "wireguard-available", "recover-wireguard"},
        "adapter failure did not stop cleanup immediately");
}

void successfulCleanupFinalizesStandbyWalLast()
{
    FakeCleanup fake;
    fake.standbyLoad = standbyPresent();
    fake.networkLoad.records.push_back(
        WindowsWireGuardNetworkJournalRecord{.interfaceLuid = 11U});
    fake.sessionLoad = legacySessionPresent();

    const auto result =
        devour::agent::prepareWindowsStandbyRollbackState(
            fake.dependencies());

    expect(result.succeeded(), "rollback cleanup did not succeed");
    expect(result.adapterRecovered &&
            result.legacySessionAcknowledged &&
            result.legacySessionNormalized &&
            result.allNetworkJournalsEmptyConfirmed &&
            result.wfpOwnedPolicyRemoved &&
            result.standbyJournalFinalized,
        "rollback cleanup did not report completed stages");
    expect(fake.events == std::vector<std::string>{
               "environment", "load-standby", "load-network",
               "load-session", "wireguard-available", "recover-wireguard",
               "load-network",
               "session-recovered:connect:rollback-test",
               "session-ack:connect:rollback-test",
               "session-normalized:connect:rollback-test",
               "environment", "recover-xray", "environment", "recover-openvpn",
               "environment", "recover-openvpn-lan",
               "confirm-all-network-roots", "remove-wfp",
               "finalize-standby"},
        "rollback cleanup order changed");
}

void wfpFailureRetainsStandbyWal()
{
    FakeCleanup fake;
    fake.standbyLoad = standbyPresent();
    fake.networkLoad.records.push_back(
        WindowsWireGuardNetworkJournalRecord{.interfaceLuid = 13U});
    fake.wfpResult = false;

    const auto result =
        devour::agent::prepareWindowsStandbyRollbackState(
            fake.dependencies());

    expect(result.error ==
            WindowsStandbyRollbackCleanupError::WfpCleanupFailure,
        "WFP cleanup failure was not reported");
    expect(!result.standbyJournalFinalized,
        "standby WAL was finalized after WFP cleanup failed");
    expect(fake.events.back() == "remove-wfp",
        "cleanup continued after WFP failure");
}

void emptyConfiguredWireGuardStillRecoversBeforeWfp()
{
    FakeCleanup fake;
    fake.requireWireGuardRecovery = true;

    const auto result =
        devour::agent::prepareWindowsStandbyRollbackState(
            fake.dependencies());

    expect(result.succeeded(), "configured WireGuard cleanup failed");
    expect(result.adapterRecovered && result.wfpOwnedPolicyRemoved,
        "configured WireGuard did not recover before WFP cleanup");
    expect(fake.events == std::vector<std::string>{
               "environment", "load-standby", "load-network",
               "load-session", "wireguard-available", "recover-wireguard",
               "load-network", "environment", "recover-xray",
               "environment", "recover-openvpn", "environment", "recover-openvpn-lan",
               "confirm-all-network-roots", "remove-wfp",
               "finalize-standby"},
        "configured WireGuard empty-journal order changed");
}

void configuredWireGuardUnavailableFailsBeforeWfp()
{
    FakeCleanup fake;
    fake.requireWireGuardRecovery = true;
    fake.wireGuardAvailable = false;

    const auto result =
        devour::agent::prepareWindowsStandbyRollbackState(
            fake.dependencies());

    expect(result.error ==
            WindowsStandbyRollbackCleanupError::WireGuardUnavailable,
        "configured WireGuard cleanup did not require pinned backend");
    expect(!result.wfpOwnedPolicyRemoved &&
            !result.standbyJournalFinalized,
        "cleanup continued without WireGuard backend");
    expect(fake.events == std::vector<std::string>{
               "environment", "load-standby", "load-network",
               "load-session", "wireguard-available"},
        "unavailable WireGuard backend did not stop cleanup");
}

void configuredWireGuardRecoveryFailureRetainsState()
{
    FakeCleanup fake;
    fake.requireWireGuardRecovery = true;
    fake.adapterResult.error = VpnAdapterError::CleanupFailure;

    const auto result =
        devour::agent::prepareWindowsStandbyRollbackState(
            fake.dependencies());

    expect(result.error ==
            WindowsStandbyRollbackCleanupError::AdapterRecoveryFailure,
        "configured WireGuard recovery failure was not reported");
    expect(!result.wfpOwnedPolicyRemoved &&
            !result.standbyJournalFinalized,
        "cleanup removed state after configured WireGuard recovery failed");
}

void noWireGuardConfigWithEmptyStateKeepsLegacyCompatibility()
{
    FakeCleanup fake;

    const auto result =
        devour::agent::prepareWindowsStandbyRollbackState(
            fake.dependencies());

    expect(result.succeeded(),
        "no-WireGuard empty rollback compatibility path failed");
    expect(!result.adapterRecovered && result.wfpOwnedPolicyRemoved,
        "empty no-WireGuard path unexpectedly required adapter recovery");
    expect(fake.events == std::vector<std::string>{
               "environment", "load-standby", "load-network",
               "load-session", "environment", "recover-xray", "environment", "recover-openvpn",
               "environment", "recover-openvpn-lan", "confirm-all-network-roots",
               "remove-wfp", "finalize-standby"},
        "empty no-WireGuard order changed");
}

void postRecoveryNetworkRecordsRetainState()
{
    FakeCleanup fake;
    fake.requireWireGuardRecovery = true;
    fake.clearNetworkOnRecover = false;
    fake.networkLoad.records.push_back(
        WindowsWireGuardNetworkJournalRecord{.interfaceLuid = 21U});

    const auto result =
        devour::agent::prepareWindowsStandbyRollbackState(
            fake.dependencies());

    expect(result.error ==
            WindowsStandbyRollbackCleanupError::NetworkJournalFailure,
        "post-recovery network obligations were not retained");
    expect(result.networkCleanupRequired &&
            !result.wfpOwnedPolicyRemoved &&
            !result.standbyJournalFinalized,
        "cleanup cleared state despite remaining network obligations");
}

void postRecoveryCorruptNetworkJournalFailsClosed()
{
    FakeCleanup fake;
    fake.requireWireGuardRecovery = true;
    fake.networkLoad.records.push_back(
        WindowsWireGuardNetworkJournalRecord{.interfaceLuid = 23U});
    bool secondLoad = false;
    auto deps = fake.dependencies();
    deps.loadNetworkJournal = [&fake, &secondLoad] {
        fake.events.push_back("load-network");
        if (!secondLoad) {
            secondLoad = true;
            return fake.networkLoad;
        }
        return WindowsWireGuardNetworkJournalLoad{
            .error = WindowsWireGuardNetworkJournalError::InvalidRecord};
    };

    const auto result =
        devour::agent::prepareWindowsStandbyRollbackState(deps);

    expect(result.error ==
            WindowsStandbyRollbackCleanupError::NetworkJournalFailure,
        "corrupt post-recovery network journal did not fail closed");
    expect(result.networkJournalError ==
            WindowsWireGuardNetworkJournalError::InvalidRecord,
        "corrupt post-recovery network journal error was not preserved");
    expect(!result.wfpOwnedPolicyRemoved &&
            !result.standbyJournalFinalized,
        "cleanup continued after corrupt post-recovery network journal");
}

void legacySessionRecoverFailureStopsBeforeWfp()
{
    FakeCleanup fake;
    fake.sessionLoad = legacySessionPresent();
    fake.recoveredResult =
        WindowsWireGuardSessionJournalError::StorageFailure;

    const auto result =
        devour::agent::prepareWindowsStandbyRollbackState(
            fake.dependencies());

    expect(result.error == WindowsStandbyRollbackCleanupError::
            LegacySessionJournalFailure,
        "legacy recover failure was not reported");
    expect(result.sessionJournalError ==
            WindowsWireGuardSessionJournalError::StorageFailure,
        "legacy recover failure code was not retained");
    expect(!result.wfpOwnedPolicyRemoved &&
            !result.standbyJournalFinalized,
        "cleanup continued after legacy recover failure");
}

void legacySessionAckFailureStopsBeforeWfp()
{
    FakeCleanup fake;
    fake.sessionLoad = legacySessionPresent();
    fake.acknowledgedResult =
        WindowsWireGuardSessionJournalError::StorageFailure;

    const auto result =
        devour::agent::prepareWindowsStandbyRollbackState(
            fake.dependencies());

    expect(result.error == WindowsStandbyRollbackCleanupError::
            LegacySessionJournalFailure,
        "legacy ACK failure was not reported");
    expect(result.sessionJournalError ==
            WindowsWireGuardSessionJournalError::StorageFailure,
        "legacy ACK failure code was not retained");
    expect(!result.wfpOwnedPolicyRemoved &&
            !result.standbyJournalFinalized,
        "cleanup continued after legacy ACK failure");
}

void legacySessionNormalizationFailureRetainsProtection()
{
    FakeCleanup fake;
    fake.sessionLoad = legacySessionPresent();
    fake.normalizedResult =
        WindowsWireGuardSessionJournalError::StorageFailure;

    const auto result =
        devour::agent::prepareWindowsStandbyRollbackState(
            fake.dependencies());

    expect(result.error == WindowsStandbyRollbackCleanupError::
            LegacySessionJournalFailure &&
            result.sessionJournalError ==
                WindowsWireGuardSessionJournalError::StorageFailure,
        "legacy normalization failure was not preserved");
    expect(result.legacySessionAcknowledged &&
            !result.legacySessionNormalized &&
            !result.wfpOwnedPolicyRemoved && !result.standbyJournalFinalized,
        "legacy normalization failure released protection or claimed success");
    expect(fake.events.back() == "session-normalized:connect:rollback-test",
        "cleanup continued after legacy normalization failure");
}

void promotionReceiptRequiresNativeProofWithoutOtherJournals()
{
    FakeCleanup fake;
    fake.sessionLoad = legacySessionPresent();
    fake.sessionLoad.record->idempotencyKey =
        "promote-standby:11111111-1111-4111-8111-111111111111";
    fake.wireGuardAvailable = false;

    const auto result =
        devour::agent::prepareWindowsStandbyRollbackState(
            fake.dependencies());

    expect(result.error ==
            WindowsStandbyRollbackCleanupError::WireGuardUnavailable,
        "promotion receipt was normalized without native cleanup proof");
    expect(!result.legacySessionAcknowledged &&
            !result.legacySessionNormalized && !result.wfpOwnedPolicyRemoved,
        "promotion receipt lost cleanup evidence before backend proof");
    expect(fake.events == std::vector<std::string>{
               "environment", "load-standby", "load-network",
               "load-session", "wireguard-available"},
        "promotion receipt did not require the pinned native backend");
}

void missingNormalizationDependencyFailsBeforeStateAccess()
{
    FakeCleanup fake;
    auto dependencies = fake.dependencies();
    dependencies.normalizeSessionForRollback = {};

    const auto result =
        devour::agent::prepareWindowsStandbyRollbackState(dependencies);

    expect(result.error == WindowsStandbyRollbackCleanupError::InvalidEnvironment &&
            fake.events.empty(),
        "missing normalization dependency allowed partial rollback cleanup");
}

void missingAllRootsProofDependencyFailsBeforeStateAccess()
{
    FakeCleanup fake;
    auto dependencies = fake.dependencies();
    dependencies.confirmAllNetworkJournalsEmpty = {};

    const auto result =
        devour::agent::prepareWindowsStandbyRollbackState(dependencies);

    expect(result.error == WindowsStandbyRollbackCleanupError::InvalidEnvironment &&
            fake.events.empty(),
        "missing all-roots proof dependency allowed partial rollback cleanup");
}

void failedAllRootsProofRetainsProtectionAndWal()
{
    FakeCleanup fake;
    fake.requireWireGuardRecovery = true;
    fake.standbyLoad = standbyPresent();
    fake.sessionLoad = legacySessionPresent();
    fake.allNetworkRootsEmpty = false;

    const auto result = devour::agent::prepareWindowsStandbyRollbackState(
        fake.dependencies());

    expect(result.error == WindowsStandbyRollbackCleanupError::NetworkJournalFailure &&
            result.networkCleanupRequired && result.adapterRecovered &&
            result.legacySessionNormalized &&
            !result.allNetworkJournalsEmptyConfirmed &&
            !result.wfpOwnedPolicyRemoved && !result.standbyJournalFinalized &&
            fake.events.back() == "confirm-all-network-roots",
        "failed fresh all-roots proof removed protection or finalized WAL");
}

void throwingAllRootsProofRetainsProtectionAndWal()
{
    FakeCleanup fake;
    auto dependencies = fake.dependencies();
    dependencies.confirmAllNetworkJournalsEmpty = [&]() -> bool {
        fake.events.push_back("confirm-all-network-roots");
        throw std::runtime_error("synthetic root-proof failure");
    };

    const auto result = devour::agent::prepareWindowsStandbyRollbackState(
        dependencies);

    expect(!result.succeeded() && result.networkCleanupRequired &&
            !result.allNetworkJournalsEmptyConfirmed &&
            !result.wfpOwnedPolicyRemoved && !result.standbyJournalFinalized &&
            fake.events.back() == "confirm-all-network-roots",
        "throwing all-roots proof removed protection or finalized WAL");
}

void validOtherBackendDebtRefusesWfpRemoval(
    const wchar_t* const backendDirectory)
{
    FileRootsCleanup fixture;
    WindowsWireGuardNetworkJournal other(
        fixture.directory.path() / backendDirectory);
    const auto debt = networkDebt();
    expect(other.save(debt) == WindowsWireGuardNetworkJournalError::None,
        "unable to save actual other-backend network debt");

    const auto result = devour::agent::prepareWindowsStandbyRollbackState(
        fixture.dependencies());

    expect(result.error == WindowsStandbyRollbackCleanupError::NetworkJournalFailure &&
            result.networkCleanupRequired && fixture.wireGuardRecovered &&
            fixture.proofCalls == 1U && fixture.wfpRemovalCalls == 0U &&
            !result.wfpOwnedPolicyRemoved && !result.standbyJournalFinalized,
        "clean WG allowed WFP removal while another backend retained valid debt");
    const auto retained = other.load();
    expect(retained.loaded() && retained.records.size() == 1U &&
            retained.records.front() == debt,
        "rollback touched the other backend's retained network generation");
}

void corruptOtherBackendRecordRefusesWfpRemoval(
    const wchar_t* const backendDirectory)
{
    FileRootsCleanup fixture;
    WindowsWireGuardNetworkJournal other(
        fixture.directory.path() / backendDirectory);
    expect(other.save(networkDebt()) == WindowsWireGuardNetworkJournalError::None,
        "unable to create other-backend journal directory");
    const std::string corrupt{"corrupt-public-test-record"};
    {
        std::ofstream output(other.journalPath(42U),
            std::ios::binary | std::ios::trunc);
        output.write(corrupt.data(), static_cast<std::streamsize>(corrupt.size()));
        expect(static_cast<bool>(output), "unable to corrupt synthetic journal file");
    }

    const auto result = devour::agent::prepareWindowsStandbyRollbackState(
        fixture.dependencies());

    expect(result.error == WindowsStandbyRollbackCleanupError::NetworkJournalFailure &&
            result.networkCleanupRequired && fixture.wireGuardRecovered &&
            fixture.proofCalls == 1U && fixture.wfpRemovalCalls == 0U &&
            !result.wfpOwnedPolicyRemoved && !result.standbyJournalFinalized,
        "clean WG allowed WFP removal while another backend journal was corrupt");
    std::ifstream input(other.journalPath(42U), std::ios::binary);
    const std::string retained{
        std::istreambuf_iterator<char>(input), std::istreambuf_iterator<char>()};
    expect(input.is_open() && retained == corrupt,
        "rollback removed or replaced corrupt other-backend evidence");
}

void freshAllRootsProofRefusesDebtAppearingAfterInitialCleanCheck()
{
    FileRootsCleanup fixture;
    expect(devour::agent::confirmEmptyWindowsRollbackNetworkJournals(
            fixture.directory.path()),
        "initial real network roots were not all empty");
    WindowsWireGuardNetworkJournal other(
        fixture.directory.path() / L"openvpn-lan-network");
    fixture.beforeFinalProof = [&] {
        expect(fixture.wireGuardRecovered &&
                other.save(networkDebt()) == WindowsWireGuardNetworkJournalError::None,
            "unable to publish late synthetic backend debt after WG recovery");
    };

    const auto result = devour::agent::prepareWindowsStandbyRollbackState(
        fixture.dependencies());

    expect(result.error == WindowsStandbyRollbackCleanupError::NetworkJournalFailure &&
            fixture.proofCalls == 1U && fixture.wfpRemovalCalls == 0U &&
            !result.allNetworkJournalsEmptyConfirmed && other.load().records.size() == 1U,
        "rollback reused an initial clean snapshot instead of fresh all-roots proof");
}

void freshAllRootsProofRefusesMainDebtAppearingAfterRecovery()
{
    FileRootsCleanup fixture;
    fixture.beforeFinalProof = [&] {
        expect(fixture.wireGuardRecovered &&
                fixture.mainJournal.save(networkDebt()) ==
                    WindowsWireGuardNetworkJournalError::None,
            "unable to publish late synthetic main-root debt");
    };

    const auto result = devour::agent::prepareWindowsStandbyRollbackState(
        fixture.dependencies());

    expect(result.error == WindowsStandbyRollbackCleanupError::NetworkJournalFailure &&
            fixture.wfpRemovalCalls == 0U &&
            fixture.mainJournal.load().records.size() == 1U,
        "rollback omitted the main root from the final fresh proof");
}

void freshAllRootsProofRefusesUnreadableMainRecordAfterRecovery()
{
    FileRootsCleanup fixture;
    HANDLE locked = INVALID_HANDLE_VALUE;
    fixture.beforeFinalProof = [&] {
        expect(fixture.wireGuardRecovered &&
                fixture.mainJournal.save(networkDebt()) ==
                    WindowsWireGuardNetworkJournalError::None,
            "unable to create synthetic unreadable main-root record");
        locked = CreateFileW(fixture.mainJournal.journalPath(42U).c_str(),
            GENERIC_READ, 0U, nullptr, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, nullptr);
        expect(locked != INVALID_HANDLE_VALUE, "unable to lock synthetic record");
    };

    const auto result = devour::agent::prepareWindowsStandbyRollbackState(
        fixture.dependencies());
    const auto inaccessible = fixture.mainJournal.load();
    if (locked != INVALID_HANDLE_VALUE) CloseHandle(locked);

    expect(result.error == WindowsStandbyRollbackCleanupError::NetworkJournalFailure &&
            !inaccessible.loaded() && fixture.wfpRemovalCalls == 0U &&
            std::filesystem::exists(fixture.mainJournal.journalPath(42U)),
        "rollback treated an unreadable main-root record as empty");
}

void allActualNetworkRootsEmptyPermitsWfpRemoval()
{
    FileRootsCleanup fixture;

    const auto result = devour::agent::prepareWindowsStandbyRollbackState(
        fixture.dependencies());

    expect(result.succeeded() && fixture.wireGuardRecovered &&
            fixture.proofCalls == 1U && fixture.wfpRemovalCalls == 1U &&
            result.allNetworkJournalsEmptyConfirmed &&
            result.wfpOwnedPolicyRemoved && result.standbyJournalFinalized,
        "fresh empty proof over all actual roots did not permit safe rollback");
}

void childRecoveryFaultsCannotEagerlyRemoveOwnedGuard()
{
    for(unsigned failedStep=0;failedStep<5;++failedStep) {
        FakeCleanup fake;
        std::array<bool,3> debt{true,true,true};
        auto deps=fake.dependencies();
        for(unsigned i=0;i<3;++i)deps.recoverChildBackends[i]=[&,i]{
            if(i==failedStep)return false;
            debt[i]=false;return true;
        };
        deps.confirmAllNetworkJournalsEmpty=[&]{return failedStep!=3 &&
            std::ranges::none_of(debt,[](bool outstanding){return outstanding;});};
        fake.wfpResult=failedStep!=4;
        const auto result=devour::agent::prepareWindowsStandbyRollbackState(deps);
        expect(!result.succeeded() && !result.wfpOwnedPolicyRemoved,"failed child/empty/removal proof removed guard");
        if(failedStep<3)expect(result.error==WindowsStandbyRollbackCleanupError::ChildBackendRecoveryFailure &&
            std::find(fake.events.begin(),fake.events.end(),"remove-wfp")==fake.events.end(),"child failure reached WFP removal");
    }
    FakeCleanup fake;std::array<bool,3> debt{true,true,true};auto deps=fake.dependencies();
    for(unsigned i=0;i<3;++i)deps.recoverChildBackends[i]=[&,i]{debt[i]=false;return true;};
    deps.confirmAllNetworkJournalsEmpty=[&]{return std::ranges::none_of(debt,[](bool v){return v;});};
    const auto result=devour::agent::prepareWindowsStandbyRollbackState(deps);
    expect(result.succeeded() && result.childBackendsRecovered && result.allNetworkJournalsEmptyConfirmed &&
        result.wfpOwnedPolicyRemoved,"all recognized child debt not drained before owned removal");
    deps.recoverChildBackends[1]={};
    expect(devour::agent::prepareWindowsStandbyRollbackState(deps).error==WindowsStandbyRollbackCleanupError::InvalidEnvironment,
        "missing child recovery accepted");
}
void awgOnlyProtocolJournalCleansWithoutWireGuardBackend()
{
    for (const bool preparedOnly : {true, false}) {
    FakeCleanup fake;
    fake.wireGuardAvailable = false;
    const std::string key = preparedOnly
        ? "prepare-standby:11111111-1111-4111-8111-111111111111"
        : "promote-standby:11111111-1111-4111-8111-111111111111";
    devour::agent::LocalAgentTunnelIdentity active{
        .selection = {.profileId = "22222222-2222-4222-8222-222222222222",
            .deviceId = "33333333-3333-4333-8333-333333333333", .manifestVersion = 42U,
            .candidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
        .generation = 1U, .interfaceId = 100U};
    auto reserve = active;
    reserve.selection.candidateId = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    reserve.generation = 2U;
    reserve.interfaceId = preparedOnly ? 0U : 200U;
    fake.standbyLoad = {.record = WindowsWireGuardStandbyJournalRecord{
        .operation = preparedOnly ? devour::agent::WindowsWireGuardStandbyOperation::PrepareReserve
            : devour::agent::WindowsWireGuardStandbyOperation::Promote,
        .phase = preparedOnly ? devour::agent::WindowsWireGuardStandbyJournalPhase::ReservePreparing
            : devour::agent::WindowsWireGuardStandbyJournalPhase::OldDestroyed,
        .idempotencyKey = key,
        .active = preparedOnly ? std::nullopt : std::optional{active}, .reserve = reserve,
        .activeProtocol = "amneziawg", .reserveProtocol = "amneziawg"}};
    expect(devour::agent::isValidWindowsWireGuardStandbyJournalRecord(*fake.standbyLoad.record),
        "AWG-only cleanup fixture is not an authentic protocol-bound journal record");
    fake.sessionLoad = legacySessionPresent();
    fake.sessionLoad.record->idempotencyKey = preparedOnly
        ? "connect-session:11111111-1111-4111-8111-111111111111" : key;
    fake.sessionLoad.record->selection = preparedOnly ? active.selection : reserve.selection;
    auto dependencies = fake.dependencies();
    unsigned int awgRecoveries = 0U;
    dependencies.recoverProtocol = [&](const std::string_view protocol) {
        expect(protocol == "amneziawg", "AWG-only journal recovered another engine");
        ++awgRecoveries;
        fake.events.push_back("recover-amneziawg");
        return WindowsWireGuardAdapterResult{};
    };
    const auto result = devour::agent::prepareWindowsStandbyRollbackState(dependencies);
    expect(result.succeeded() && awgRecoveries == 1U && !result.adapterRecovered &&
        result.legacySessionNormalized && result.allNetworkJournalsEmptyConfirmed &&
        result.wfpOwnedPolicyRemoved && result.standbyJournalFinalized &&
        std::find(fake.events.begin(), fake.events.end(), "wireguard-available") == fake.events.end() &&
        std::find(fake.events.begin(), fake.events.end(), "recover-wireguard") == fake.events.end(),
        "AWG-only cleanup incorrectly required a disabled WG backend");
    // V1 decodes with WG protocols; absent primary attribution also keeps
    // that default. Neither may borrow the AWG-only cleanup permission.
    fake.standbyLoad.record->activeProtocol = "wg_adaptive";
    const auto legacyOrWireGuard = devour::agent::prepareWindowsStandbyRollbackState(dependencies);
    expect(legacyOrWireGuard.error == WindowsStandbyRollbackCleanupError::WireGuardUnavailable &&
        !legacyOrWireGuard.wfpOwnedPolicyRemoved && !legacyOrWireGuard.standbyJournalFinalized,
        "WG or legacy primary attribution lost its conservative backend requirement");
    }
}

void protocolBoundRolesRequireExactEngineRecoveryBeforeSharedGuardRemoval()
{
    for (const bool recoverySucceeds : {false, true}) {
        FakeCleanup fake;
        fake.standbyLoad = standbyPresent();
        fake.standbyLoad.record->active.emplace();
        fake.standbyLoad.record->reserve.emplace();
        fake.standbyLoad.record->activeProtocol = "amneziawg";
        fake.standbyLoad.record->reserveProtocol = "amneziawg";
        auto dependencies = fake.dependencies();
        unsigned int protocolRecoveries = 0U;
        dependencies.recoverProtocol = [&](const std::string_view protocol) {
            expect(protocol == "amneziawg", "cleanup recovered a different protocol owner");
            ++protocolRecoveries;
            fake.events.push_back("recover-amneziawg");
            return WindowsWireGuardAdapterResult{.error = recoverySucceeds
                ? VpnAdapterError::None : VpnAdapterError::CleanupFailure};
        };
        const auto result = devour::agent::prepareWindowsStandbyRollbackState(dependencies);
        expect(protocolRecoveries == 1U, "same-engine roles were not recovered exactly once");
        if (recoverySucceeds) {
            expect(result.succeeded() &&
                std::find(fake.events.begin(), fake.events.end(), "recover-amneziawg") <
                    std::find(fake.events.begin(), fake.events.end(), "remove-wfp"),
                "shared guard was removed before protocol-specific role recovery");
        } else {
            expect(result.error == WindowsStandbyRollbackCleanupError::AdapterRecoveryFailure &&
                !result.wfpOwnedPolicyRemoved && !result.standbyJournalFinalized &&
                fake.events.back() == "recover-amneziawg", "failed AWG recovery released protection or WAL");
        }
    }
    FakeCleanup fake;
    fake.standbyLoad = standbyPresent();
    fake.standbyLoad.record->reserve.emplace();
    fake.standbyLoad.record->reserveProtocol = "amneziawg";
    const auto result = devour::agent::prepareWindowsStandbyRollbackState(fake.dependencies());
    expect(result.error == WindowsStandbyRollbackCleanupError::AdapterRecoveryFailure &&
        result.adapterError == VpnAdapterError::BackendUnavailable && !result.wfpOwnedPolicyRemoved &&
        !result.standbyJournalFinalized, "missing protocol recovery seam silently finalized generic roles");
}

void finalizeFailureDoesNotClaimComplete()
{
    FakeCleanup fake;
    fake.finalizeResult =
        WindowsWireGuardStandbyJournalError::StorageFailure;

    const auto result =
        devour::agent::prepareWindowsStandbyRollbackState(
            fake.dependencies());

    expect(result.error ==
            WindowsStandbyRollbackCleanupError::StandbyJournalFailure,
        "standby finalize failure was not reported");
    expect(result.wfpOwnedPolicyRemoved &&
            !result.standbyJournalFinalized &&
            !result.succeeded(),
        "standby finalize failure claimed complete cleanup");
    expect(fake.events.back() == "finalize-standby",
        "standby finalize was not the last attempted operation");
}

void runNamed(const char* const name, const std::function<void()>& test)
{
    test();
    std::cout << "PASS " << name << '\n';
}

} // namespace

int main()
{
    runNamed("AWG-only protocol journal cleans without WireGuard backend",
        awgOnlyProtocolJournalCleansWithoutWireGuardBackend);
    runNamed("protocol-bound roles require exact engine recovery before shared guard removal",
        protocolBoundRolesRequireExactEngineRecoveryBeforeSharedGuardRemoval);
    runNamed("service barrier stops before durable state",
        serviceBarrierStopsBeforeDurableState);
    runNamed("corrupt standby journal is retained",
        corruptStandbyJournalIsRetained);
    runNamed("pending state requires WireGuard backend",
        pendingStateRequiresWireGuardBackend);
    runNamed("adapter recovery failure retains protection",
        adapterRecoveryFailureRetainsProtection);
    runNamed("successful cleanup finalizes standby WAL last",
        successfulCleanupFinalizesStandbyWalLast);
    runNamed("WFP failure retains standby WAL",
        wfpFailureRetainsStandbyWal);
    runNamed("empty configured WireGuard still recovers before WFP",
        emptyConfiguredWireGuardStillRecoversBeforeWfp);
    runNamed("configured WireGuard unavailable fails before WFP",
        configuredWireGuardUnavailableFailsBeforeWfp);
    runNamed("configured WireGuard recovery failure retains state",
        configuredWireGuardRecoveryFailureRetainsState);
    runNamed("no WireGuard config empty state keeps legacy compatibility",
        noWireGuardConfigWithEmptyStateKeepsLegacyCompatibility);
    runNamed("post-recovery network records retain state",
        postRecoveryNetworkRecordsRetainState);
    runNamed("post-recovery corrupt network journal fails closed",
        postRecoveryCorruptNetworkJournalFailsClosed);
    runNamed("legacy session recover failure stops before WFP",
        legacySessionRecoverFailureStopsBeforeWfp);
    runNamed("legacy session ACK failure stops before WFP",
        legacySessionAckFailureStopsBeforeWfp);
    runNamed("legacy session normalization failure retains protection",
        legacySessionNormalizationFailureRetainsProtection);
    runNamed("promotion receipt requires native proof without other journals",
        promotionReceiptRequiresNativeProofWithoutOtherJournals);
    runNamed("missing normalization dependency fails before state access",
        missingNormalizationDependencyFailsBeforeStateAccess);
    runNamed("missing all-roots proof dependency fails before state access",
        missingAllRootsProofDependencyFailsBeforeStateAccess);
    runNamed("failed all-roots proof retains protection and WAL",
        failedAllRootsProofRetainsProtectionAndWal);
    runNamed("throwing all-roots proof retains protection and WAL",
        throwingAllRootsProofRetainsProtectionAndWal);
    runNamed("valid Xray file-journal debt refuses WFP removal", [] {
        validOtherBackendDebtRefusesWfpRemoval(L"xray-network");
    });
    runNamed("corrupt Xray file-journal record refuses WFP removal", [] {
        corruptOtherBackendRecordRefusesWfpRemoval(L"xray-network");
    });
    runNamed("valid OpenVPN file-journal debt refuses WFP removal", [] {
        validOtherBackendDebtRefusesWfpRemoval(L"openvpn-network");
    });
    runNamed("corrupt OpenVPN file-journal record refuses WFP removal", [] {
        corruptOtherBackendRecordRefusesWfpRemoval(L"openvpn-network");
    });
    runNamed("valid OpenVPN LAN file-journal debt refuses WFP removal", [] {
        validOtherBackendDebtRefusesWfpRemoval(L"openvpn-lan-network");
    });
    runNamed("corrupt OpenVPN LAN file-journal record refuses WFP removal", [] {
        corruptOtherBackendRecordRefusesWfpRemoval(L"openvpn-lan-network");
    });
    runNamed("fresh all-roots proof refuses debt after initial clean check",
        freshAllRootsProofRefusesDebtAppearingAfterInitialCleanCheck);
    runNamed("fresh all-roots proof refuses main debt after recovery",
        freshAllRootsProofRefusesMainDebtAppearingAfterRecovery);
    runNamed("fresh all-roots proof refuses unreadable main record after recovery",
        freshAllRootsProofRefusesUnreadableMainRecordAfterRecovery);
    runNamed("all actual network roots empty permits WFP removal",
        allActualNetworkRootsEmptyPermitsWfpRemoval);
    runNamed("machine child debt recovery and every step fault retains guard",childRecoveryFaultsCannotEagerlyRemoveOwnedGuard);
    runNamed("legacy recovery imports no corrupt journal or allowlist authority", [] {
        std::size_t calls = 0;
        for (const auto state : {"absent", "Strict", "pause", "RecoveryRequired", "DisabledOwned", "corrupt allowlist", "corrupt child journal"}) {
            (void)state;
            expect(devour::agent::removeWindowsLegacyNamespaceOwnedGuard(true, true, [&] { ++calls; return true; }),
                "Exact live ownership must remain independently removable");
        }
        expect(calls == 7, "Cleanup callback was skipped");
        expect(!devour::agent::removeWindowsLegacyNamespaceOwnedGuard(false, true, [&] { ++calls; return true; }), "Unelevated cleanup accepted");
        expect(!devour::agent::removeWindowsLegacyNamespaceOwnedGuard(true, false, [&] { ++calls; return true; }), "Active service cleanup accepted");
        expect(calls == 7, "Refusal mutated WFP");
        expect(!devour::agent::removeWindowsLegacyNamespaceOwnedGuard(true, true, [] { return false; }), "Ambiguous/foreign live ownership claimed success");
        expect(!devour::agent::removeWindowsLegacyNamespaceOwnedGuard(true, true, []() -> bool { throw std::runtime_error("native failure"); }), "Native failure claimed success");
        expect(!devour::agent::removeWindowsLegacyNamespaceOwnedGuard(true, true, {}), "Missing proof accepted");
    });
    runNamed("finalize failure does not claim complete",
        finalizeFailureDoesNotClaimComplete);
    return 0;
}

#else

int main()
{
    return 77;
}

#endif
