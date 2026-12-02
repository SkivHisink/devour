#include "failover/NetworkScope.h"

#ifdef _WIN32
#include "agent/WireGuardConfiguration.h"
#include "failover/windows/WindowsNetworkScope.h"
#include <ipifcons.h>
#endif

#include <algorithm>
#include <cstring>
#include <functional>
#include <iostream>
#include <memory>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using devour::failover::INetworkSnapshotSource;
using devour::failover::NetworkGuid;
using devour::failover::NetworkScopeProvider;
using devour::failover::NetworkScopeStatus;
using devour::failover::NetworkSnapshot;
using devour::failover::NetworkSnapshotStatus;
using devour::failover::ObservedNetwork;
using devour::failover::parseCanonicalNetworkGuid;

class FakeNetworkSnapshotSource final
    : public INetworkSnapshotSource {
public:
    explicit FakeNetworkSnapshotSource(NetworkSnapshot snapshot)
        : snapshot_(std::move(snapshot))
    {
    }

    [[nodiscard]] NetworkSnapshot snapshot() override
    {
        return snapshot_;
    }

private:
    NetworkSnapshot snapshot_;
};

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

[[nodiscard]] NetworkGuid guid(const std::string& value)
{
    const auto parsed = parseCanonicalNetworkGuid(value);
    if (!parsed.has_value()) {
        throw std::runtime_error("invalid GUID fixture");
    }
    return *parsed;
}

[[nodiscard]] ObservedNetwork network(
    const NetworkGuid& networkId,
    std::vector<NetworkGuid> adapters,
    const bool ipv4Internet = true,
    const bool ipv6Internet = false,
    const bool connected = true)
{
    return {
        .networkId = networkId,
        .adapterIds = std::move(adapters),
        .connected = connected,
        .ipv4Internet = ipv4Internet,
        .ipv6Internet = ipv6Internet,
    };
}

[[nodiscard]] NetworkScopeProvider provider(
    NetworkSnapshot snapshot,
    std::vector<NetworkGuid> excludedAdapters)
{
    return NetworkScopeProvider(
        std::make_unique<FakeNetworkSnapshotSource>(
            std::move(snapshot)),
        std::move(excludedAdapters));
}

[[nodiscard]] NetworkScopeProvider provider(
    NetworkSnapshot snapshot,
    const NetworkGuid& excludedAdapter)
{
    return provider(
        std::move(snapshot),
        std::vector<NetworkGuid>{excludedAdapter});
}

void canonicalGuidParsingIsStrict()
{
    const auto parsed = parseCanonicalNetworkGuid(
        "00112233-4455-6677-8899-aabbccddeeff");
    expect(parsed.has_value(), "canonical GUID was rejected");
    expect(
        *parsed == NetworkGuid{
            0x00U, 0x11U, 0x22U, 0x33U,
            0x44U, 0x55U, 0x66U, 0x77U,
            0x88U, 0x99U, 0xaaU, 0xbbU,
            0xccU, 0xddU, 0xeeU, 0xffU,
        },
        "canonical GUID byte order changed");

    expect(
        !parseCanonicalNetworkGuid(
             "{00112233-4455-6677-8899-aabbccddeeff}")
             .has_value(),
        "braced GUID was accepted");
    expect(
        !parseCanonicalNetworkGuid(
             "00112233-4455-6677-8899-aabbccddeezz")
             .has_value(),
        "non-hex GUID was accepted");
    expect(
        !parseCanonicalNetworkGuid(
             "00000000-0000-0000-0000-000000000000")
             .has_value(),
        "zero GUID was accepted");
}

void orderingProducesOneGoldenScope()
{
    const auto excluded = guid(
        "99999999-9999-4999-8999-999999999999");
    const auto firstNetwork = guid(
        "11111111-2222-3333-4444-555555555555");
    const auto secondNetwork = guid(
        "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee");
    const auto firstAdapter = guid(
        "12345678-1234-4234-8234-123456789abc");
    const auto secondAdapter = guid(
        "abcdefab-cdef-4def-8def-abcdefabcdef");

    auto forward = provider(
        {
            .status = NetworkSnapshotStatus::Available,
            .networks = {
                network(
                    firstNetwork, {firstAdapter}, true, false),
                network(
                    secondNetwork, {secondAdapter}, false, true),
            },
        },
        excluded);
    auto reversed = provider(
        {
            .status = NetworkSnapshotStatus::Available,
            .networks = {
                network(
                    secondNetwork, {secondAdapter}, false, true),
                network(
                    firstNetwork, {firstAdapter}, true, false),
            },
        },
        excluded);

    const auto first = forward.currentScope();
    const auto second = reversed.currentScope();
    expect(
        first.status == NetworkScopeStatus::Available &&
            first.scopeId == second.scopeId,
        "network enumeration order changed the scope");
    expect(
        first.scopeId ==
            "1566602c02ceeea10d38f17328383d19"
            "643d4621bee977cabc8b4762c9c88a87",
        "network-scope canonical encoding changed");
}

void ownedTunnelIsExcludedWithoutChangingUnderlay()
{
    const auto excluded = guid(
        "99999999-9999-4999-8999-999999999999");
    const auto physical = guid(
        "12345678-1234-4234-8234-123456789abc");
    const auto networkId = guid(
        "11111111-2222-3333-4444-555555555555");

    auto physicalOnly = provider(
        {
            .status = NetworkSnapshotStatus::Available,
            .networks = {
                network(networkId, {physical}),
            },
        },
        excluded);
    auto tunnelAdded = provider(
        {
            .status = NetworkSnapshotStatus::Available,
            .networks = {
                network(networkId, {excluded, physical}),
            },
        },
        excluded);

    const auto before = physicalOnly.currentScope();
    const auto after = tunnelAdded.currentScope();
    expect(
        before.status == NetworkScopeStatus::Available &&
            before.scopeId == after.scopeId,
        "owned tunnel recursively changed underlay scope");

    auto tunnelOnly = provider(
        {
            .status = NetworkSnapshotStatus::Available,
            .networks = {
                network(networkId, {excluded}),
            },
        },
        excluded);
    expect(
        tunnelOnly.currentScope().status ==
            NetworkScopeStatus::Unavailable,
        "owned tunnel was accepted as underlay");
}

void connectedUnderlayDoesNotDependOnInternetFlags()
{
    const auto excluded = guid(
        "99999999-9999-4999-8999-999999999999");
    const auto physical = guid(
        "12345678-1234-4234-8234-123456789abc");
    const auto networkId = guid(
        "11111111-2222-3333-4444-555555555555");

    auto internetReachable = provider(
        {
            .status = NetworkSnapshotStatus::Available,
            .networks = {
                network(networkId, {physical}, true, false),
            },
        },
        excluded);
    auto ncsiBlocked = provider(
        {
            .status = NetworkSnapshotStatus::Available,
            .networks = {
                network(
                    networkId, {physical}, false, false),
            },
        },
        excluded);
    const auto before = internetReachable.currentScope();
    const auto after = ncsiBlocked.currentScope();
    expect(
        before.status == NetworkScopeStatus::Available &&
            after.status == NetworkScopeStatus::Available &&
            before.scopeId == after.scopeId,
        "NCSI Internet flags changed the physical underlay scope");

    auto disconnected = provider(
        {
            .status = NetworkSnapshotStatus::Available,
            .networks = {
                network(
                    networkId, {physical}, true, true, false),
            },
        },
        excluded);
    expect(
        disconnected.currentScope().status ==
            NetworkScopeStatus::Unavailable,
        "disconnected network was accepted as underlay");

    auto unavailable = provider(
        {.status = NetworkSnapshotStatus::Unavailable},
        excluded);
    expect(
        unavailable.currentScope().status ==
            NetworkScopeStatus::Unavailable,
        "unavailable source became failure or scope");
}

void malformedSnapshotsFailClosed()
{
    const auto excluded = guid(
        "99999999-9999-4999-8999-999999999999");
    const auto physical = guid(
        "12345678-1234-4234-8234-123456789abc");
    const auto networkId = guid(
        "11111111-2222-3333-4444-555555555555");

    auto failedSource = provider(
        {.status = NetworkSnapshotStatus::Failure},
        excluded);
    expect(
        failedSource.currentScope().status ==
            NetworkScopeStatus::Failure,
        "source failure did not fail closed");

    auto duplicate = provider(
        {
            .status = NetworkSnapshotStatus::Available,
            .networks = {
                network(networkId, {physical}),
                network(networkId, {physical}),
            },
        },
        excluded);
    expect(
        duplicate.currentScope().status ==
            NetworkScopeStatus::Failure,
        "duplicate NLM network was accepted");

    auto zeroAdapter = provider(
        {
            .status = NetworkSnapshotStatus::Available,
            .networks = {
                network(networkId, {NetworkGuid{}}),
            },
        },
        excluded);
    expect(
        zeroAdapter.currentScope().status ==
            NetworkScopeStatus::Failure,
        "zero adapter GUID was accepted");
}

#ifdef _WIN32
struct WindowsRegistrationObservation {
    devour::failover::WindowsNetworkChangeCallback callback{
        nullptr};
    void* context{nullptr};
    std::size_t startCount{0U};
    std::size_t stopCount{0U};
    bool startResult{true};

    void emit(
        const devour::failover::WindowsNetworkChangeSource
            source) const noexcept
    {
        if (callback != nullptr) {
            callback(context, source);
        }
    }
};

class FakeWindowsNetworkChangeRegistration final
    : public devour::failover::
          IWindowsNetworkChangeRegistration {
public:
    explicit FakeWindowsNetworkChangeRegistration(
        std::shared_ptr<WindowsRegistrationObservation>
            observation)
        : observation_(std::move(observation))
    {
    }

    [[nodiscard]] bool start(
        const devour::failover::
            WindowsNetworkChangeCallback callback,
        void* context) noexcept override
    {
        ++observation_->startCount;
        if (!observation_->startResult) {
            return false;
        }
        observation_->callback = callback;
        observation_->context = context;
        return true;
    }

    void stop() noexcept override
    {
        ++observation_->stopCount;
        observation_->callback = nullptr;
        observation_->context = nullptr;
    }

private:
    std::shared_ptr<WindowsRegistrationObservation>
        observation_;
};

void windowsChangeFanInIsBoundedAndCancelable()
{
    using devour::failover::WindowsNetworkChangeMonitor;
    using devour::failover::WindowsNetworkChangeSource;

    const auto observation =
        std::make_shared<WindowsRegistrationObservation>();
    {
        WindowsNetworkChangeMonitor monitor(
            std::make_unique<
                FakeWindowsNetworkChangeRegistration>(
                observation));
        expect(
            monitor.healthy() &&
                observation->startCount == 1U &&
                !monitor.consumeEvents().any(),
            "injected Windows monitor did not start cleanly");

        const std::vector<WindowsNetworkChangeSource>
            sources{
                WindowsNetworkChangeSource::IpInterface,
                WindowsNetworkChangeSource::UnicastAddress,
                WindowsNetworkChangeSource::Route,
                WindowsNetworkChangeSource::NlmConnectivity,
                WindowsNetworkChangeSource::Suspend,
                WindowsNetworkChangeSource::Resume,
            };
        for (const auto source : sources) {
            observation->emit(source);
            const auto events = monitor.consumeEvents();
            const bool expectedNetwork =
                source != WindowsNetworkChangeSource::Suspend &&
                source != WindowsNetworkChangeSource::Resume;
            expect(
                events.networkChanged == expectedNetwork &&
                    events.suspended ==
                        (source ==
                         WindowsNetworkChangeSource::Suspend) &&
                    events.resumed ==
                        (source ==
                         WindowsNetworkChangeSource::Resume) &&
                    !monitor.consumeEvents().any(),
                "Windows event source lost its typed signal");
        }

        for (const auto source : sources) {
            observation->emit(source);
        }
        const auto burst = monitor.consumeEvents();
        expect(
            burst.networkChanged &&
                burst.suspended &&
                burst.resumed &&
                !monitor.consumeEvents().any(),
            "Windows event burst was not coalesced by type");
    }
    expect(
        observation->stopCount == 1U &&
            observation->callback == nullptr &&
            observation->context == nullptr,
        "Windows registration was not canceled exactly once");
}

void windowsNativeEventsWakeWithoutPollingAndUnsubscribe()
{
    using namespace devour::failover;
    const auto observation = std::make_shared<WindowsRegistrationObservation>();
    WindowsNetworkChangeMonitor monitor(
        std::make_unique<FakeWindowsNetworkChangeRegistration>(observation));
    unsigned wakeups = 0U;
    monitor.setEventCallback([&] { ++wakeups; });
    observation->emit(WindowsNetworkChangeSource::Route);
    observation->emit(WindowsNetworkChangeSource::UnicastAddress);
    observation->emit(WindowsNetworkChangeSource::Resume);
    expect(wakeups == 1U, "native network event burst did not queue one immediate dormant wakeup");
    const auto first = monitor.consumeEvents();
    expect(first.networkChanged && first.resumed, "notification wakeup lost scope/resume observations");
    observation->emit(WindowsNetworkChangeSource::Suspend);
    expect(wakeups == 2U && monitor.consumeEvents().suspended,
        "network monitor did not re-arm immediate wakeup after consuming events");
    monitor.setEventCallback({});
    observation->emit(WindowsNetworkChangeSource::Route);
    expect(wakeups == 2U && monitor.consumeEvents().networkChanged,
        "removing the callback lost fallback events or kept invoking a destroyed owner");
    observation->emit(WindowsNetworkChangeSource::Resume);
    monitor.setEventCallback([&] { ++wakeups; });
    expect(wakeups == 3U && monitor.consumeEvents().resumed,
        "callback registration did not wake for an already pending network event");
    monitor.setEventCallback({});
}

void windowsNativeGuidBytesAreCanonicalized()
{
    const std::array<std::uint8_t, 16> native{
        0x33U, 0x22U, 0x11U, 0x00U,
        0x55U, 0x44U, 0x77U, 0x66U,
        0x88U, 0x99U, 0xaaU, 0xbbU,
        0xccU, 0xddU, 0xeeU, 0xffU,
    };
    expect(
        devour::failover::
            canonicalNetworkGuidFromWindowsNativeBytes(native) ==
            guid("00112233-4455-6677-8899-aabbccddeeff"),
        "Windows native GUID byte order changed");
}

void windowsWireGuardOwnedAdapterUsesNlmGuidIdentity()
{
    const auto pinnedNative = guid(
        "e436b30d-28e0-5c4e-8420-d0383a726bf1");
    const auto ownedAdapter =
        devour::failover::canonicalNetworkGuidFromWindowsNativeBytes(
            devour::agent::wireGuardTunnelSlotGuid(
                pinnedNative, 0U));
    expect(
        ownedAdapter ==
            guid("0db336e4-e028-4e5c-8420-d0383a726bf1"),
        "incident WireGuard adapter GUID was not converted to NLM identity");

    const auto physical = guid(
        "12345678-1234-4234-8234-123456789abc");
    const auto physicalNetwork = guid(
        "11111111-2222-3333-4444-555555555555");
    const auto ownedTunnelNetwork = guid(
        "aaaaaaaa-bbbb-4ccc-8ddd-eeeeeeeeeeee");

    auto physicalOnly = provider(
        {
            .status = NetworkSnapshotStatus::Available,
            .networks = {
                network(physicalNetwork, {physical}),
            },
        },
        ownedAdapter);
    auto ownedTunnelAdded = provider(
        {
            .status = NetworkSnapshotStatus::Available,
            .networks = {
                network(physicalNetwork, {physical}),
                network(ownedTunnelNetwork, {ownedAdapter}),
            },
        },
        ownedAdapter);

    const auto before = physicalOnly.currentScope();
    const auto after = ownedTunnelAdded.currentScope();
    expect(
        before.status == NetworkScopeStatus::Available &&
            after.status == NetworkScopeStatus::Available &&
            before.scopeId == after.scopeId,
        "own WireGuard NLM network changed the underlay scope");
}

void windowsChangeRegistrationFailureFailsClosed()
{
    const auto observation =
        std::make_shared<WindowsRegistrationObservation>();
    observation->startResult = false;
    {
        devour::failover::WindowsNetworkChangeMonitor monitor(
            std::make_unique<
                FakeWindowsNetworkChangeRegistration>(
                observation));
        expect(
            !monitor.healthy() &&
                !monitor.consumeEvents().any() &&
                observation->startCount == 1U,
            "failed Windows registration did not fail closed");
    }
    expect(
        observation->stopCount == 1U,
        "failed Windows registration was not stopped");
}

class FakeWindowsSubscriptions final : public devour::failover::IWindowsNetworkChangeSubscriptions {
public:
    using Result = devour::failover::WindowsNetworkSubscriptionResult;
    Result ipHelper{.available = true};
    Result nlm{.available = true};
    Result power{.available = true};
    std::size_t ipStarts{0U}, nlmStarts{0U}, powerStarts{0U}, stops{0U};
    devour::failover::WindowsNetworkChangeCallback callback{nullptr};
    void* context{nullptr};
    Result startIpHelper(const devour::failover::WindowsNetworkChangeCallback value,
        void* argument) noexcept override
    { ++ipStarts; callback = value; context = argument; return ipHelper; }
    Result startNlm() noexcept override { ++nlmStarts; return nlm; }
    Result startPower() noexcept override { ++powerStarts; return power; }
    void stop() noexcept override { ++stops; callback = nullptr; context = nullptr; }
    void routeChanged() const noexcept
    { if (callback) callback(context, devour::failover::WindowsNetworkChangeSource::Route); }
};

void windowsOptionalSubscriptionFailureFallsBackAndRecovers()
{
    using namespace std::chrono_literals;
    using namespace devour::failover;
    for (const auto stage : {WindowsNetworkRegistrationStage::ComApartment,
            WindowsNetworkRegistrationStage::NlmCreate, WindowsNetworkRegistrationStage::NlmConnectionPoint,
            WindowsNetworkRegistrationStage::NlmSink, WindowsNetworkRegistrationStage::NlmAdvise,
            WindowsNetworkRegistrationStage::Power}) {
        auto subscriptions = std::make_unique<FakeWindowsSubscriptions>();
        auto* observed = subscriptions.get();
        if (stage == WindowsNetworkRegistrationStage::Power)
            observed->power = {.failureStage = stage, .errorCode = ERROR_ACCESS_DENIED};
        else observed->nlm = {.failureStage = stage, .errorCode = static_cast<std::uint32_t>(E_ACCESSDENIED)};
        auto now = std::chrono::steady_clock::time_point{};
        WindowsNetworkChangeMonitor monitor(makeWindowsNetworkChangeRegistration(std::move(subscriptions)),
            [&] { return now; });
        expect(monitor.healthy() && observed->ipStarts == 1U && observed->nlmStarts == 1U &&
            observed->powerStarts == 1U && observed->stops == 0U,
            "optional subscription failure canceled mandatory IP Helper callbacks");
        const auto diagnostic = monitor.diagnostics();
        const auto failed = stage == WindowsNetworkRegistrationStage::Power ? diagnostic.power : diagnostic.nlm;
        expect(diagnostic.ipHelper.available && failed.failureStage == stage && failed.errorCode != 0U,
            "optional subscription lost the original failure stage/error code");
        observed->routeChanged();
        expect(monitor.consumeEvents().networkChanged, "IP Helper events stopped after optional failure");
        for (unsigned poll = 0U; poll < 20U; ++poll) (void)monitor.healthy();
        expect(observed->ipStarts == 1U && observed->nlmStarts == 1U && observed->powerStarts == 1U,
            "optional registration retried on every poll without a backoff");
        now += 1s;
        expect(monitor.healthy() && observed->ipStarts == 1U &&
            (stage == WindowsNetworkRegistrationStage::Power ? observed->powerStarts : observed->nlmStarts) == 2U,
            "optional retry replaced authoritative IP Helper callbacks or did not run");
        now += 4s;
        expect(monitor.consumeEvents().networkChanged && !monitor.consumeEvents().any(),
            "missing optional subscription did not produce a bounded fallback scope check");
        observed->nlm = {.available = true};
        observed->power = {.available = true};
        now += 4s;
        expect(monitor.healthy() && monitor.diagnostics().nlm.available && monitor.diagnostics().power.available &&
            observed->ipStarts == 1U,
            "optional subscription did not recover without restarting the mandatory monitor");
        (void)monitor.consumeEvents();
        now += 60s;
        expect(!monitor.consumeEvents().any(), "fallback polling continued after optional subscriptions recovered");
    }
}

void windowsMandatorySubscriptionFailureRetriesWithBoundedBackoff()
{
    using namespace std::chrono_literals;
    using namespace devour::failover;
    auto subscriptions = std::make_unique<FakeWindowsSubscriptions>();
    auto* observed = subscriptions.get();
    observed->ipHelper = {.failureStage = WindowsNetworkRegistrationStage::Route, .errorCode = ERROR_ACCESS_DENIED};
    auto now = std::chrono::steady_clock::time_point{};
    WindowsNetworkChangeMonitor monitor(makeWindowsNetworkChangeRegistration(std::move(subscriptions)),
        [&] { return now; });
    expect(!monitor.healthy() && !monitor.consumeEvents().any() && observed->ipStarts == 1U &&
        observed->nlmStarts == 0U && observed->powerStarts == 0U &&
        monitor.diagnostics().ipHelper.failureStage == WindowsNetworkRegistrationStage::Route &&
        monitor.diagnostics().ipHelper.errorCode == ERROR_ACCESS_DENIED,
        "mandatory route callback failure was silently accepted or lost diagnostics");
    for (const auto delay : {1s, 2s, 4s, 8s, 16s, 30s, 30s}) {
        const auto attempts = observed->ipStarts;
        now += delay - 1ms;
        expect(!monitor.healthy() && observed->ipStarts == attempts, "mandatory retry ignored its backoff deadline");
        now += 1ms;
        expect(!monitor.healthy() && observed->ipStarts == attempts + 1U,
            "mandatory retry exceeded its maximum thirty-second recovery interval");
    }
    observed->ipHelper = {.available = true};
    now += 30s;
    expect(monitor.healthy() && monitor.consumeEvents().networkChanged && observed->nlmStarts == 1U &&
        observed->powerStarts == 1U && monitor.diagnostics().ipHelper.available,
        "mandatory monitor did not recover automatically and request a fresh scope");
}

void windowsFirstProofDrainsMandatoryEventsWithoutOptionalMaintenance()
{
    using namespace std::chrono_literals;
    using namespace devour::failover;
    auto subscriptions = std::make_unique<FakeWindowsSubscriptions>();
    auto* observed = subscriptions.get();
    observed->nlm = {.failureStage = WindowsNetworkRegistrationStage::NlmCreate,
        .errorCode = static_cast<std::uint32_t>(E_ACCESSDENIED)};
    auto now = std::chrono::steady_clock::time_point{};
    WindowsNetworkChangeMonitor monitor(makeWindowsNetworkChangeRegistration(std::move(subscriptions)), [&] { return now; });
    const auto initialNlm = observed->nlmStarts;
    now += 10s; // Both optional retry and fallback-scope maintenance are due.
    expect(monitor.registeredHealthy() && monitor.consumePendingEvents().networkChanged &&
        !monitor.consumePendingEvents().any() && observed->nlmStarts == initialNlm && observed->ipStarts == 1U,
        "first-proof path retried optional COM work or discarded the due mandatory fallback scope check");
    observed->routeChanged();
    expect(monitor.consumePendingEvents().networkChanged,
        "first-proof pending drain discarded a subsequent mandatory route event");
    expect(!monitor.consumeEvents().any() && observed->nlmStarts == initialNlm + 1U,
        "ordinary maintenance lost optional retry or repeated an already consumed fallback check");
    now += 5s;
    expect(monitor.consumeEvents().networkChanged,
        "proof priority disabled the ordinary five-second fallback cadence");
}

void windowsUnderlayReadsEachInterfaceOncePerRequest()
{
    using namespace devour::failover;
    std::vector<MIB_IPFORWARD_ROW2> routes(120U);
    for (std::size_t i = 0U; i < routes.size(); ++i) {
        routes[i].InterfaceLuid.Value = i < 80U ? 10U : 20U;
        routes[i].DestinationPrefix.Prefix.si_family = i % 2U ? AF_INET : AF_INET6;
        routes[i].NextHop.si_family = routes[i].DestinationPrefix.Prefix.si_family;
        routes[i].Metric = static_cast<ULONG>(i);
    }
    unsigned adapterReads = 0U, ipReads = 0U;
    std::uint32_t metric = 50U;
    const auto adapter = [&](const NET_LUID luid) -> std::optional<MIB_IF_ROW2> {
        ++adapterReads;
        MIB_IF_ROW2 row{};
        row.InterfaceLuid = luid;
        row.OperStatus = IfOperStatusUp;
        row.Type = IF_TYPE_ETHERNET_CSMACD;
        row.InterfaceAndOperStatusFlags.HardwareInterface = TRUE;
        return row;
    };
    const auto ip = [&](const NET_LUID luid, const ADDRESS_FAMILY family) -> std::optional<MIB_IPINTERFACE_ROW> {
        ++ipReads;
        MIB_IPINTERFACE_ROW row{};
        row.InterfaceLuid = luid;
        row.Family = family;
        row.Connected = TRUE;
        row.Metric = metric;
        return row;
    };
    const auto first = collectWindowsUnderlayRouteCandidates(routes, adapter, ip);
    expect(first && first->size() == routes.size() && adapterReads == 2U && ipReads == 4U,
        "route fanout repeated native interface reads within one observation");
    for (std::size_t i = 0U; i < first->size(); ++i) {
        expect((*first)[i].route.Metric == routes[i].Metric && (*first)[i].interfaceMetric == 50U,
            "request-local deduplication changed route order or effective metrics");
    }
    metric = 5U;
    const auto second = collectWindowsUnderlayRouteCandidates(routes, adapter, ip);
    expect(second && second->size() == routes.size() && adapterReads == 4U && ipReads == 8U &&
        std::ranges::all_of(*second, [](const auto& row) { return row.interfaceMetric == 5U; }),
        "a subsequent scope proof reused stale interface state");
}

void windowsUnderlayFailedReadsAreLocalAndRetriedOnNextRequest()
{
    using namespace devour::failover;
    std::vector<MIB_IPFORWARD_ROW2> routes(20U);
    for (auto& row : routes) {
        row.InterfaceLuid.Value = 10U;
        row.DestinationPrefix.Prefix.si_family = AF_INET;
    }
    unsigned adapterReads = 0U, ipReads = 0U;
    bool adapterAvailable = false, ipAvailable = false;
    const auto adapter = [&](const NET_LUID luid) -> std::optional<MIB_IF_ROW2> {
        ++adapterReads;
        if (!adapterAvailable) return std::nullopt;
        MIB_IF_ROW2 row{};
        row.InterfaceLuid = luid;
        row.OperStatus = IfOperStatusUp;
        row.Type = IF_TYPE_ETHERNET_CSMACD;
        row.InterfaceAndOperStatusFlags.HardwareInterface = TRUE;
        return row;
    };
    const auto ip = [&](const NET_LUID luid, const ADDRESS_FAMILY family) -> std::optional<MIB_IPINTERFACE_ROW> {
        ++ipReads;
        if (!ipAvailable) return std::nullopt;
        MIB_IPINTERFACE_ROW row{};
        row.InterfaceLuid = luid;
        row.Family = family;
        row.Connected = TRUE;
        return row;
    };
    auto observed = collectWindowsUnderlayRouteCandidates(routes, adapter, ip);
    expect(observed && observed->empty() && adapterReads == 1U && ipReads == 0U,
        "failed adapter read was retried per route or accepted");
    adapterAvailable = true;
    observed = collectWindowsUnderlayRouteCandidates(routes, adapter, ip);
    expect(observed && observed->empty() && adapterReads == 2U && ipReads == 1U,
        "failed IP-interface read was retried per route or stale adapter failure survived");
    ipAvailable = true;
    observed = collectWindowsUnderlayRouteCandidates(routes, adapter, ip);
    expect(observed && observed->size() == routes.size() && adapterReads == 3U && ipReads == 2U,
        "a new proof reused failed observations after native recovery");
    adapterAvailable = false;
    observed = collectWindowsUnderlayRouteCandidates(routes, adapter, ip);
    expect(observed && observed->empty() && adapterReads == 4U && ipReads == 2U,
        "a previously eligible interface survived a fresh native failure");
}

void windowsUnderlayRejectsChangedIdentityFamilyAndDisconnectedRows()
{
    using namespace devour::failover;
    MIB_IPFORWARD_ROW2 route{};
    route.InterfaceLuid.Value = 10U;
    route.DestinationPrefix.Prefix.si_family = AF_INET;
    const std::array routes{route};
    MIB_IF_ROW2 adapter{};
    adapter.InterfaceLuid.Value = 10U;
    adapter.OperStatus = IfOperStatusUp;
    adapter.Type = IF_TYPE_ETHERNET_CSMACD;
    adapter.InterfaceAndOperStatusFlags.HardwareInterface = TRUE;
    MIB_IPINTERFACE_ROW ip{};
    ip.InterfaceLuid.Value = 10U;
    ip.Family = AF_INET;
    ip.Connected = TRUE;
    const auto observe = [&] {
        return collectWindowsUnderlayRouteCandidates(routes,
            [&](NET_LUID) { return std::optional{adapter}; },
            [&](NET_LUID, ADDRESS_FAMILY) { return std::optional{ip}; });
    };
    expect(observe()->size() == 1U, "valid fresh native fixture was refused");
    adapter.InterfaceLuid.Value = 11U;
    expect(observe()->empty(), "changed adapter LUID accepted");
    adapter.InterfaceLuid.Value = 10U;
    ip.InterfaceLuid.Value = 11U;
    expect(observe()->empty(), "changed IP-interface LUID accepted");
    ip.InterfaceLuid.Value = 10U;
    ip.Family = AF_INET6;
    expect(observe()->empty(), "wrong IP-interface family accepted");
    ip.Family = AF_INET;
    ip.Connected = FALSE;
    expect(observe()->empty(), "disconnected IP interface accepted");
    ip.Connected = TRUE;
    adapter.OperStatus = IfOperStatusDown;
    expect(observe()->empty(), "down adapter accepted");
    expect(!collectWindowsUnderlayRouteCandidates(routes, {}, {}), "missing native readers accepted");
}

void windowsEndpointScopeIgnoresOwnedPinAndTracksPreferredUplink()
{
    using devour::failover::WindowsUnderlayRouteCandidate;
    using devour::failover::selectWindowsUnderlayRoute;
    const auto candidate = [](const std::uint64_t luid, const std::uint32_t metric) {
        WindowsUnderlayRouteCandidate value;
        value.route.InterfaceLuid.Value = luid;
        value.route.DestinationPrefix.Prefix.si_family = AF_INET;
        value.route.NextHop.si_family = AF_INET;
        value.route.NextHop.Ipv4.sin_addr.S_un.S_addr = htonl(0xc0000201U);
        value.adapter.InterfaceLuid.Value = luid;
        value.adapter.InterfaceGuid.Data1 = static_cast<ULONG>(luid);
        value.adapter.OperStatus = IfOperStatusUp;
        value.adapter.Type = IF_TYPE_ETHERNET_CSMACD;
        value.adapter.InterfaceAndOperStatusFlags.HardwareInterface = TRUE;
        value.interfaceMetric = metric;
        return value;
    };
    SOCKADDR_INET endpoint{};
    endpoint.si_family = AF_INET;
    endpoint.Ipv4.sin_addr.S_un.S_addr = htonl(0xc6336409U);
    std::vector<WindowsUnderlayRouteCandidate> routes{candidate(10U, 20U), candidate(20U, 100U)};
    auto pin = routes.front();
    pin.route.DestinationPrefix.Prefix = endpoint;
    pin.route.DestinationPrefix.PrefixLength = 32U;
    pin.route.Metric = 0x5242U;
    pin.route.Protocol = MIB_IPPROTO_NETMGMT;
    routes.push_back(pin);
    expect(selectWindowsUnderlayRoute(routes, &endpoint, {}) == 0U,
        "owned host pin displaced its real underlay default");
    routes[1].interfaceMetric = 5U;
    expect(selectWindowsUnderlayRoute(routes, &endpoint, {}) == 1U,
        "old owned host pin hid the newly preferred physical uplink");
    std::array<std::uint8_t, 16U> nativeGuid{};
    std::memcpy(nativeGuid.data(), &routes[1].adapter.InterfaceGuid, nativeGuid.size());
    const std::vector<NetworkGuid> excluded{
        devour::failover::canonicalNetworkGuidFromWindowsNativeBytes(nativeGuid)};
    expect(selectWindowsUnderlayRoute(routes, &endpoint, excluded) == 0U,
        "authenticated owned GUID exclusion was ignored during route-table selection");
    auto foreign = candidate(30U, 1U);
    foreign.adapter.InterfaceAndOperStatusFlags.HardwareInterface = FALSE;
    const std::wstring description = L"WireGuard Tunnel";
    std::copy(description.begin(), description.end(), foreign.adapter.Description);
    foreign.route.DestinationPrefix.PrefixLength = 1U;
    foreign.route.DestinationPrefix.Prefix.Ipv4.sin_addr.S_un.S_addr = htonl(0x80000000U);
    routes.push_back(foreign);
    expect(selectWindowsUnderlayRoute(routes, &endpoint, {}) == 1U,
        "foreign VPN became the effective outer underlay");
    routes[1].adapter.OperStatus = IfOperStatusDown;
    expect(selectWindowsUnderlayRoute(routes, &endpoint, {}) == 0U,
        "loss of the new uplink did not return scope to the available underlay");
    routes[0].adapter.OperStatus = IfOperStatusDown;
    routes[2].adapter.OperStatus = IfOperStatusDown;
    expect(!selectWindowsUnderlayRoute(routes, &endpoint, {}),
        "foreign VPN or stale endpoint pin concealed physical underlay loss");
}
#endif

void effectiveUnderlayIgnoresUnrelatedNetworksAndBindsEndpoint()
{
    class Source final : public INetworkSnapshotSource {
    public:
        NetworkSnapshot physical;
        NetworkSnapshot endpoint;
        NetworkSnapshot unrelated;
        std::string target;
        std::vector<NetworkGuid> exclusions;
        [[nodiscard]] NetworkSnapshot snapshot() override { return unrelated; }
        [[nodiscard]] NetworkSnapshot underlaySnapshot(std::span<const NetworkGuid> excluded) override
        { exclusions.assign(excluded.begin(), excluded.end()); return physical; }
        [[nodiscard]] NetworkSnapshot snapshotForEndpoint(std::string_view value,
            std::span<const NetworkGuid> excluded) override
        { target = value; exclusions.assign(excluded.begin(), excluded.end()); return endpoint; }
    };
    const auto owned = guid("99999999-9999-4999-8999-999999999999");
    const auto adapter = guid("12345678-1234-4234-8234-123456789abc");
    auto source = std::make_unique<Source>();
    auto* observed = source.get();
    source->physical = {.status = NetworkSnapshotStatus::Available, .networks = {
        network(guid("11111111-2222-3333-4444-555555555555"), {adapter})}};
    source->endpoint = source->physical;
    NetworkScopeProvider provider(std::move(source), std::vector<NetworkGuid>{owned});
    const auto initial = provider.currentScope();
    observed->unrelated = {.status = NetworkSnapshotStatus::Available, .networks = {
        network(guid("aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee"), {adapter})}};
    const auto changed = provider.currentScope();
    expect(initial.status == NetworkScopeStatus::Available && changed.scopeId == initial.scopeId,
        "unrelated network composition changed the effective underlay");
    expect(provider.currentScopeForEndpoint("192.0.2.10").scopeId == initial.scopeId &&
        observed->target == "192.0.2.10" && observed->exclusions == std::vector<NetworkGuid>{owned},
        "endpoint lookup lost exact destination or authenticated owned exclusions");
    observed->endpoint.networks.front().networkId = guid("bbbbbbbb-cccc-4ddd-8eee-ffffffffffff");
    expect(provider.currentScopeForEndpoint("192.0.2.10").scopeId != initial.scopeId,
        "actual endpoint underlay change was ignored");
}

} // namespace

int main()
{
    const std::vector<std::pair<
        std::string,
        std::function<void()>>>
        tests{
            {"effective underlay excludes unrelated composition and binds endpoint",
                effectiveUnderlayIgnoresUnrelatedNetworksAndBindsEndpoint},
            {
                "canonical GUID parsing is strict",
                canonicalGuidParsingIsStrict,
            },
            {
                "ordering produces golden scope",
                orderingProducesOneGoldenScope,
            },
            {
                "owned tunnel is excluded",
                ownedTunnelIsExcludedWithoutChangingUnderlay,
            },
            {
            "connected underlay ignores NCSI Internet flags",
            connectedUnderlayDoesNotDependOnInternetFlags,
            },
        {
            "malformed snapshots fail closed",
            malformedSnapshotsFailClosed,
        },
#ifdef _WIN32
        {"Windows underlay reads each interface once per fresh request",
            windowsUnderlayReadsEachInterfaceOncePerRequest},
        {"Windows underlay failed reads are local and retried on next request",
            windowsUnderlayFailedReadsAreLocalAndRetriedOnNextRequest},
        {"Windows underlay rejects changed identity family and disconnected rows",
            windowsUnderlayRejectsChangedIdentityFamilyAndDisconnectedRows},
        {"Windows endpoint scope ignores own pin and tracks preferred uplink",
            windowsEndpointScopeIgnoresOwnedPinAndTracksPreferredUplink},
        {
            "Windows event fan-in is bounded and cancelable",
            windowsChangeFanInIsBoundedAndCancelable,
        },
        {"Windows native callbacks wake dormant polling and unsubscribe",
            windowsNativeEventsWakeWithoutPollingAndUnsubscribe},
        {
            "Windows native GUID canonicalization",
            windowsNativeGuidBytesAreCanonicalized,
        },
        {
            "Windows WireGuard owned adapter uses NLM identity",
            windowsWireGuardOwnedAdapterUsesNlmGuidIdentity,
        },
        {
            "Windows registration failure fails closed",
            windowsChangeRegistrationFailureFailsClosed,
        },
        {
            "Windows optional subscription fallback and recovery",
            windowsOptionalSubscriptionFailureFallsBackAndRecovers,
        },
        {
            "Windows mandatory subscription bounded recovery",
            windowsMandatorySubscriptionFailureRetriesWithBoundedBackoff,
        },
        {"Windows first proof drains mandatory events without optional maintenance",
            windowsFirstProofDrainsMandatoryEventsWithoutOptionalMaintenance},
#endif
    };

    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": "
                      << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size()
              << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
