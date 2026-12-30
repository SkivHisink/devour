#include "agent/ProtocolConfiguration.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsWireGuardNtAdapter.h"
#include "agent/windows/WindowsWireGuardNetworkPolicy.h"
#include "agent/windows/WindowsBoundedNativeOperation.h"
#include "agent/windows/WindowsUserspaceAdapterCleanup.h"

#include <nlohmann/json.hpp>

#define NOMINMAX
#include <windows.h>
#include <ipifcons.h>

#include <algorithm>
#include <array>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <cstring>
#include <filesystem>
#include <fstream>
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

using devour::agent::AgentProfileCandidate;
using devour::agent::IWindowsWireGuardEndpointResolver;
using devour::agent::IWindowsWireGuardNetworkPolicy;
using devour::agent::IWindowsWireGuardNtApi;
using devour::agent::SplitTunnelMode;
using devour::agent::WindowsWireGuardAdapterError;
using devour::agent::WindowsWireGuardAdapterOpenResult;
using devour::agent::WindowsWireGuardAdapterOpenStatus;
using devour::agent::WindowsWireGuardInstanceResult;
using devour::agent::WindowsWireGuardNtAdapter;
using devour::agent::WindowsWireGuardNtAdapterConfiguration;
using devour::agent::WireGuardAddressFamily;
using devour::agent::WireGuardConfiguration;
using devour::agent::WireGuardIpAddress;
using devour::agent::WireGuardNtAdapterHandle;
using devour::agent::WireGuardNtPeerStatistics;
using devour::profile::CandidateTransport;
using devour::profile::SecretBytes;

void expect(
    const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class TemporaryDirectory final {
public:
    TemporaryDirectory()
    {
        wchar_t base[MAX_PATH]{};
        if (GetTempPathW(MAX_PATH, base) == 0U) {
            throw std::runtime_error("unable to resolve temp path");
        }
        for (std::uint32_t attempt = 0U; attempt < 100U; ++attempt) {
            path_ = std::filesystem::path(base) /
                    (L"DevourWireGuardNt-" +
                     std::to_wstring(GetCurrentProcessId()) + L"-" +
                     std::to_wstring(GetTickCount64()) + L"-" +
                     std::to_wstring(attempt));
            std::error_code error;
            if (std::filesystem::create_directory(path_, error)) {
                return;
            }
        }
        throw std::runtime_error("unable to create temp directory");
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

[[nodiscard]] SecretBytes wireGuardPlaintext(
    const std::uint8_t marker = 0x11U,
    const bool includeIpv6Default = true,
    const std::optional<std::string>& endpointHostname = std::nullopt)
{
    using Json = nlohmann::json;
    const auto binary = [](std::vector<std::uint8_t> bytes) {
        return Json::binary(std::move(bytes));
    };
    Json allowed = Json::array({
        Json::array({
            4U,
            binary(std::vector<std::uint8_t>(4U, 0U)),
            0U,
        }),
    });
    if (includeIpv6Default) {
        allowed.push_back(Json::array({
            6U,
            binary(std::vector<std::uint8_t>(16U, 0U)),
            0U,
        }));
    }
    Json value = Json::array({
        endpointHostname.has_value() ? 2U : 1U,
        Json::array({
            binary(std::vector<std::uint8_t>(32U, marker)),
            0U,
            Json::array({
                Json::array({
                    4U,
                    binary(std::vector<std::uint8_t>{10U, 66U, 0U, 2U}),
                    32U,
                }),
            }),
            Json::array({
                Json::array({
                    4U,
                    binary(std::vector<std::uint8_t>{1U, 1U, 1U, 1U}),
                }),
            }),
            1280U,
        }),
        Json::array({
            binary(std::vector<std::uint8_t>(32U, 0x22U)),
            binary(std::vector<std::uint8_t>(32U, 0x33U)),
            endpointHostname.has_value()
                ? Json::array({
                      *endpointHostname,
                      51820U,
                  })
                : Json::array({
                      4U,
                      binary(std::vector<std::uint8_t>{198U, 51U, 100U, 9U}),
                      51820U,
                  }),
            std::move(allowed),
            25U,
        }),
    });
    return SecretBytes(Json::to_cbor(value));
}

[[nodiscard]] AgentProfileCandidate candidate()
{
    return {
        .id = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
        .entryCode = "enx_01",
        .faultDomain = "enx/rack-a",
        .protocol = "wg_adaptive",
        .priority = 100U,
        .transport = CandidateTransport::Udp,
        .envelopeVersion = 1U,
        .recipientKeyId = "x25519-test",
    };
}

[[nodiscard]] WindowsWireGuardNtAdapterConfiguration adapterConfiguration()
{
    WindowsWireGuardNtAdapterConfiguration configuration;
    configuration.requestedGuid = {
        0x10U,
        0x32U,
        0x54U,
        0x76U,
        0x98U,
        0xbaU,
        0xdcU,
        0xfeU,
        0x01U,
        0x23U,
        0x45U,
        0x67U,
        0x89U,
        0xabU,
        0xcdU,
        0xefU,
    };
    return configuration;
}

class FakeApi final : public IWindowsWireGuardNtApi {
public:
    explicit FakeApi(
        std::vector<std::string>& events)
        : events_(events)
    {
    }

    [[nodiscard]] bool available() const noexcept override
    {
        return isAvailable;
    }

    [[nodiscard]] std::optional<bool> adapterExists(std::wstring_view) override
    { return adapterPresent; }

    [[nodiscard]] WindowsWireGuardAdapterError creationPreflight() override
    {
        if (nativePending) return WindowsWireGuardAdapterError::AdapterOperationTimedOut;
        // A fake driver can remain loaded while its foreign adapter is down.
        // A known old shared driver cannot reach a mutating create operation.
        if (runningDriverVersion && *runningDriverVersion != 0U &&
            *runningDriverVersion < ((1U << 16U) | 1U)) {
            return WindowsWireGuardAdapterError::SharedDriverUpgradeRequired;
        }
        return preflightError;
    }
    [[nodiscard]] WindowsWireGuardAdapterError lastCreationError() override
    { return creationError == WindowsWireGuardAdapterError::None ? creationPreflight() : creationError; }
    [[nodiscard]] bool adapterOperationsPending() const noexcept override { return nativePending; }
    [[nodiscard]] bool adapterStateOperationPending(const WireGuardNtAdapterHandle adapter) const noexcept override
    { return nativePending && pendingDownHandle == adapter; }

    // Every adapter gets its own storage, name and LUID: a fake that hands the
    // same handle to two slots could not tell a pool that keeps them apart
    // from one that quietly overwrites the first.
    [[nodiscard]] WireGuardNtAdapterHandle createAdapter(
        const std::wstring_view name,
        const std::wstring_view,
        const std::array<std::uint8_t, 16>& guid) override
    {
        if (beforeCreate) beforeCreate();
        events_.emplace_back("create");
        if (!createSucceeds) {
            return nullptr;
        }
        createdNames.emplace_back(name);
        createdGuids.push_back(guid);
        return open(std::wstring(name));
    }

    [[nodiscard]] WindowsWireGuardAdapterOpenResult openAdapter(
        const std::wstring_view name) override
    {
        events_.emplace_back("open");
        if (openStatus != WindowsWireGuardAdapterOpenStatus::Opened) {
            return {
                .status = openStatus,
            };
        }
        return {
            .adapter = open(std::wstring(name)),
            .status = WindowsWireGuardAdapterOpenStatus::Opened,
        };
    }

    void closeAdapter(
        const WireGuardNtAdapterHandle adapter) noexcept override
    {
        events_.emplace_back("close");
        closed = true;
        if (closeLeavesNativePending) nativePending = true;
        std::erase_if(adapters_, [adapter](const auto& value) {
            return value.get() == adapter;
        });
    }

    [[nodiscard]] std::optional<std::uint64_t> adapterLuid(
        const WireGuardNtAdapterHandle adapter) override
    {
        events_.emplace_back("luid");
        if (!luidSucceeds) {
            return std::nullopt;
        }
        for (const auto& value : adapters_) {
            if (value.get() == adapter) {
                return value->luid;
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] bool setConfiguration(
        const WireGuardNtAdapterHandle adapter,
        const std::span<const std::uint8_t> configuration) override
    {
        events_.emplace_back("configure");
        configuredBytes.assign(configuration.begin(), configuration.end());
        configuredAdapters.push_back(adapter);
        configurationHistory.emplace_back(configuration.begin(), configuration.end());
        return configureSucceeds;
    }

    [[nodiscard]] bool setState(
        const WireGuardNtAdapterHandle adapter, const bool up) override
    {
        events_.emplace_back(up ? "up" : "down");
        if (!up && downLeavesNativePending) {
            nativePending = true;
            pendingDownHandle = adapter;
            return false;
        }
        if (up ? upSucceeds : downSucceeds) {
            for (const auto& value : adapters_) {
                if (value.get() == adapter) {
                    value->up = up;
                    return true;
                }
            }
        }
        return false;
    }

    [[nodiscard]] std::optional<bool> state(
        const WireGuardNtAdapterHandle adapter) override
    {
        events_.emplace_back("state");
        if (stateReadable) {
            for (const auto& value : adapters_) {
                if (value.get() == adapter) return value->up;
            }
        }
        return std::nullopt;
    }

    [[nodiscard]] std::optional<WireGuardNtPeerStatistics> peerStatistics(
        const WireGuardNtAdapterHandle adapter) override
    {
        events_.emplace_back("statistics");
        if (statisticsForAdapter) return statisticsForAdapter(adapter);
        return statisticsReadable
                   ? std::optional<WireGuardNtPeerStatistics>{statistics}
                   : std::nullopt;
    }

    bool isAvailable{true};
    std::optional<std::uint32_t> runningDriverVersion;
    bool foreignAdapterUp{false};
    std::optional<bool> adapterPresent{true};
    WindowsWireGuardAdapterError preflightError{WindowsWireGuardAdapterError::None};
    WindowsWireGuardAdapterError creationError{WindowsWireGuardAdapterError::None};
    bool nativePending{false};
    bool closeLeavesNativePending{false};
    bool downLeavesNativePending{false};
    WireGuardNtAdapterHandle pendingDownHandle{nullptr};
    bool createSucceeds{true};
    bool luidSucceeds{true};
    bool configureSucceeds{true};
    bool upSucceeds{true};
    bool downSucceeds{true};
    bool stateReadable{true};
    bool statisticsReadable{true};
    bool closed{false};
    WindowsWireGuardAdapterOpenStatus openStatus{
        WindowsWireGuardAdapterOpenStatus::NotFound};
    std::vector<std::uint8_t> configuredBytes;
    std::vector<WireGuardNtAdapterHandle> configuredAdapters;
    std::vector<std::vector<std::uint8_t>> configurationHistory;
    WireGuardNtPeerStatistics statistics;
    std::function<std::optional<WireGuardNtPeerStatistics>(WireGuardNtAdapterHandle)> statisticsForAdapter;
    std::vector<std::wstring> createdNames;
    std::vector<std::array<std::uint8_t, 16>> createdGuids;
    std::function<void()> beforeCreate;

private:
    struct Adapter {
        std::wstring name;
        std::uint64_t luid{0U};
        bool up{false};
    };

    [[nodiscard]] WireGuardNtAdapterHandle open(std::wstring name)
    {
        for (const auto& value : adapters_) {
            if (value->name == name) {
                return value.get();
            }
        }
        adapters_.push_back(std::make_unique<Adapter>(
            Adapter{.name = std::move(name), .luid = nextLuid_++}));
        return adapters_.back().get();
    }

    std::vector<std::string>& events_;
    std::vector<std::unique_ptr<Adapter>> adapters_;
    std::uint64_t nextLuid_{42U};
};

class FakePolicy final : public IWindowsWireGuardNetworkPolicy {
public:
    explicit FakePolicy(
        std::vector<std::string>& events)
        : events_(events)
    {
    }

    SplitTunnelMode applicationsMode{SplitTunnelMode::Off};
    bool nativePayloadPolicySupported() const noexcept override
    {
        return applicationsMode == SplitTunnelMode::Off;
    }

    [[nodiscard]] bool prepare(
        const std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration) override
    {
        events_.emplace_back("prepare");
        preparedEndpoint = configuration.peer.endpoint.address;
        unresolvedHostnameObserved =
            configuration.peer.endpointHostname.has_value();
        if (prepareSucceeds &&
            std::ranges::find(pendingLuids, interfaceLuid) ==
                pendingLuids.end()) {
            pendingLuids.push_back(interfaceLuid);
        }
        return prepareSucceeds;
    }

    [[nodiscard]] bool commit(
        const std::uint64_t, const WireGuardConfiguration&) override
    {
        events_.emplace_back("commit");
        return commitSucceeds;
    }

    [[nodiscard]] bool prepareStandby(
        const std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration,
        const std::vector<std::array<std::uint8_t, 16U>>& excludedAdapterGuids) override
    {
        events_.emplace_back("prepare-standby");
        standbyKeepalive = configuration.peer.persistentKeepaliveSeconds;
        standbyExcludedGuids = excludedAdapterGuids.size();
        if (prepareStandbySucceeds &&
            std::ranges::find(pendingLuids, interfaceLuid) ==
                pendingLuids.end()) {
            pendingLuids.push_back(interfaceLuid);
        }
        if (afterPrepareStandby) afterPrepareStandby();
        return prepareStandbySucceeds;
    }

    [[nodiscard]] bool promoteStandby(
        const std::uint64_t, const WireGuardConfiguration&) override
    {
        events_.emplace_back("promote-standby");
        return promoteStandbySucceeds;
    }

    [[nodiscard]] bool prepareProbeStandby(const std::uint64_t luid,
        const WireGuardConfiguration& configuration,
        const std::vector<std::array<std::uint8_t, 16U>>& excluded) override
    { return prepareStandby(luid, configuration, excluded); }

    [[nodiscard]] bool suspendActive(
        const std::uint64_t) noexcept override
    {
        events_.emplace_back("suspend-active");
        if (afterSuspendActive) afterSuspendActive();
        return suspendActiveSucceeds;
    }

    [[nodiscard]] bool resumeActive(
        const std::uint64_t interfaceLuid,
        const WireGuardConfiguration& configuration) override
    {
        events_.emplace_back("resume-active");
        resumedLuid = interfaceLuid;
        resumedEndpoint = configuration.peer.endpoint.address;
        if (resumeActiveSucceeds && afterResumeActive) afterResumeActive();
        return resumeActiveSucceeds;
    }

    [[nodiscard]] bool observeStandby(
        const std::uint64_t, const WireGuardConfiguration&) override
    {
        events_.emplace_back("observe-standby");
        return observeStandbySucceeds;
    }

    [[nodiscard]] bool observe(
        const std::uint64_t, const WireGuardConfiguration&) override
    {
        events_.emplace_back("observe");
        return observeSucceeds;
    }

    [[nodiscard]] bool observeCurrent(
        const std::uint64_t) override
    {
        events_.emplace_back("observe-current");
        return observeCurrentSucceeds;
    }

    [[nodiscard]] bool rollback(
        const std::uint64_t) noexcept override
    {
        events_.emplace_back("rollback");
        if (afterRollback) afterRollback();
        return rollbackSucceeds;
    }

    [[nodiscard]] bool release(
        const std::uint64_t interfaceLuid) noexcept override
    {
        events_.emplace_back("release");
        if (releaseSucceeds) {
            std::erase(pendingLuids, interfaceLuid);
            recoveryNeeded = recoveryNeeded && !pendingLuids.empty();
        }
        return releaseSucceeds;
    }

    [[nodiscard]] bool releaseMissingInterface(
        const std::uint64_t interfaceLuid) noexcept override
    {
        events_.emplace_back("release-missing");
        if (releaseMissingSucceeds) {
            std::erase(pendingLuids, interfaceLuid);
            recoveryNeeded = recoveryNeeded && !pendingLuids.empty();
        }
        return releaseMissingSucceeds;
    }

    [[nodiscard]] bool journalHealthy() const noexcept override
    {
        return journalIsHealthy;
    }

    [[nodiscard]] bool recoveryRequired() const noexcept override
    {
        return recoveryNeeded;
    }

    [[nodiscard]] bool hasReplacementDebt() const noexcept override
    {
        return replacementDebt || !replacementLuids.empty();
    }

    [[nodiscard]] bool hasReplacementDebt(const std::uint64_t luid) const noexcept override
    {
        return replacementDebt || std::ranges::find(replacementLuids, luid) != replacementLuids.end();
    }

    [[nodiscard]] std::vector<std::uint64_t> pendingInterfaceLuids()
        const noexcept override
    {
        return pendingLuids;
    }

    bool prepareSucceeds{true};
    bool commitSucceeds{true};
    bool prepareStandbySucceeds{true};
    bool promoteStandbySucceeds{true};
    bool suspendActiveSucceeds{true};
    bool resumeActiveSucceeds{true};
    bool observeStandbySucceeds{true};
    bool observeSucceeds{true};
    bool observeCurrentSucceeds{true};
    bool rollbackSucceeds{true};
    bool releaseSucceeds{true};
    bool releaseMissingSucceeds{true};
    bool journalIsHealthy{true};
    bool recoveryNeeded{false};
    bool replacementDebt{false};
    std::vector<std::uint64_t> replacementLuids;
    std::vector<std::uint64_t> pendingLuids;
    std::optional<WireGuardIpAddress> preparedEndpoint;
    std::uint16_t standbyKeepalive{0U};
    std::size_t standbyExcludedGuids{0U};
    bool unresolvedHostnameObserved{false};
    std::function<void()> afterPrepareStandby;
    std::function<void()> afterSuspendActive;
    std::function<void()> afterResumeActive;
    std::function<void()> afterRollback;
    std::optional<std::uint64_t> resumedLuid;
    std::optional<WireGuardIpAddress> resumedEndpoint;

private:
    std::vector<std::string>& events_;
};

// OS calls and durable IO only are replaced. The shared policy's admission,
// journal reconciliation and native WG adapter loop remain production code.
class IsolationNetworkApi final : public devour::agent::IWindowsWireGuardNetworkApi {
public:
    using Guid = devour::agent::WindowsRouteInterfaceGuid;
    using Route = devour::agent::WindowsLanUnderlayRoute;
    std::optional<Guid> routeInterfaceGuid(std::uint64_t) noexcept override
    { Guid result{}; result.fill(7U); return result; }
    std::optional<bool> ownedRouteInterfaceExists(const std::uint64_t luid, const Guid& guid) noexcept override
    { return routeInterfaceGuid(luid) == std::optional<Guid>{guid}; }
    std::optional<bool> interfaceExists(std::uint64_t) noexcept override { return true; }
    bool installLeakGuard(std::uint64_t, const devour::agent::WireGuardEndpoint&) override { return true; }
    bool removeLeakGuard(std::uint64_t) noexcept override { return true; }
    bool installUserspaceLeakGuard(std::uint64_t, const devour::agent::WireGuardEndpoint&, bool) override { return true; }
    bool observeUserspaceLeakGuard(std::uint64_t, const devour::agent::WireGuardEndpoint&, bool) override { return true; }
    bool installEndpointOnlyLeakGuard(std::uint64_t, const devour::agent::WireGuardEndpoint&, bool) override { return true; }
    bool observeEndpointOnlyLeakGuard(std::uint64_t, const devour::agent::WireGuardEndpoint&, bool) override { return true; }
    std::optional<Route> selectPhysicalEndpointUnderlay(const devour::agent::WireGuardEndpoint& endpoint,
        const std::vector<std::array<std::uint8_t, 16U>>&) override
    {
        WireGuardIpAddress source; source.bytes = {192U, 0U, 2U, 8U};
        WireGuardIpAddress gateway; gateway.bytes = {192U, 0U, 2U, 1U};
        return Route{.interfaceLuid = 500U, .destination = endpoint.address, .source = source,
            .nextHop = gateway, .metric = 17U};
    }
    devour::agent::WindowsLanUnderlayCreateResult addPhysicalEndpointRoute(const Route&) override
    { return devour::agent::WindowsLanUnderlayCreateResult::Created; }
    devour::agent::WindowsLanUnderlayCreateResult createOwnedPhysicalEndpointRoute(const Route&, const Guid&) override
    { return devour::agent::WindowsLanUnderlayCreateResult::Created; }
    bool finalizeOwnedPhysicalEndpointRoute(const Route&, const Guid&) override { return true; }
    bool canBorrowPermanentPhysicalEndpointRoute(const Route& route, const Guid& guid) override
    {
        const auto expected = selectPhysicalEndpointUnderlay({.address = route.destination, .port = 1U}, {});
        return expected && *expected == route && routeInterfaceGuid(route.interfaceLuid) == std::optional<Guid>{guid};
    }
    bool observePhysicalEndpointRoute(const Route&) override { return true; }
    bool removePhysicalEndpointRoute(const Route&) noexcept override { return true; }
    bool removeOwnedPhysicalEndpointRoute(const Route&, const Guid&) noexcept override { return true; }
    std::optional<devour::agent::WindowsWireGuardNetworkSnapshot> capture(std::uint64_t) override
    { return devour::agent::WindowsWireGuardNetworkSnapshot{.ipv4Mtu = 1500U, .ipv6Mtu = 1500U}; }
    bool addAddress(std::uint64_t, const devour::agent::WireGuardIpPrefix&) override { return true; }
    bool addStandbyProbeAddress(std::uint64_t, const devour::agent::WireGuardIpPrefix&) override { return true; }
    bool standbyProbeRouteSafe(std::uint64_t, WireGuardAddressFamily) override { return true; }
    devour::agent::WindowsOwnedRouteCreateResult createOwnedStandbyProbeRoute(
        std::uint64_t, const devour::agent::WireGuardIpPrefix&, const Guid&) override
    { return devour::agent::WindowsOwnedRouteCreateResult::Created; }
    bool finalizeOwnedStandbyProbeRoute(std::uint64_t, const devour::agent::WireGuardIpPrefix&, const Guid&) override { return true; }
    bool removeOwnedStandbyProbeRoute(std::uint64_t, const devour::agent::WireGuardIpPrefix&, const Guid&) noexcept override { return true; }
    bool claimUserspaceAddress(std::uint64_t, const devour::agent::WireGuardIpPrefix&) override { return true; }
    bool removeAddress(std::uint64_t, const devour::agent::WireGuardIpPrefix&) noexcept override { return true; }
    bool setMtu(std::uint64_t, WireGuardAddressFamily, std::uint32_t) override { return true; }
    bool restoreMtu(std::uint64_t, WireGuardAddressFamily, std::optional<std::uint32_t>) noexcept override { return true; }
    bool addRoute(std::uint64_t, const devour::agent::WireGuardIpPrefix&) override { return true; }
    bool removeRoute(std::uint64_t, const devour::agent::WireGuardIpPrefix&) noexcept override { return true; }
    bool setDns(std::uint64_t, std::span<const WireGuardIpAddress>) override { return true; }
    bool restoreDns(std::uint64_t, const devour::agent::WindowsWireGuardNetworkSnapshot&) noexcept override { return true; }
    bool observe(std::uint64_t, const devour::agent::WindowsWireGuardNetworkPlan&) override { return true; }
};

class IsolationJournal final : public devour::agent::IWindowsWireGuardNetworkJournal {
public:
    devour::agent::WindowsWireGuardNetworkJournalLoad load() override
    {
        return unreadable ? devour::agent::WindowsWireGuardNetworkJournalLoad{
            .error = devour::agent::WindowsWireGuardNetworkJournalError::StorageFailure} :
            devour::agent::WindowsWireGuardNetworkJournalLoad{.records = records};
    }
    devour::agent::WindowsWireGuardNetworkJournalError save(
        const devour::agent::WindowsWireGuardNetworkJournalRecord& record) override
    {
        const auto found = std::ranges::find(records, record.interfaceLuid,
            &devour::agent::WindowsWireGuardNetworkJournalRecord::interfaceLuid);
        if (found == records.end()) records.push_back(record); else *found = record;
        return devour::agent::WindowsWireGuardNetworkJournalError::None;
    }
    devour::agent::WindowsWireGuardNetworkJournalError clear(
        const devour::agent::WindowsWireGuardNetworkJournalRecord& record) override
    {
        const auto found = std::ranges::find(records, record.interfaceLuid,
            &devour::agent::WindowsWireGuardNetworkJournalRecord::interfaceLuid);
        if (found != records.end() && *found != record) return devour::agent::WindowsWireGuardNetworkJournalError::Conflict;
        if (found != records.end()) records.erase(found);
        return devour::agent::WindowsWireGuardNetworkJournalError::None;
    }
    std::vector<devour::agent::WindowsWireGuardNetworkJournalRecord> records;
    bool unreadable{false};
};

class FakeEndpointResolver final : public IWindowsWireGuardEndpointResolver {
public:
    explicit FakeEndpointResolver(
        std::vector<std::string>& events)
        : events_(events)
    {
    }

    [[nodiscard]] std::optional<WireGuardIpAddress> resolve(
        const std::string_view hostname) noexcept override
    {
        events_.emplace_back("resolve");
        hostnames.emplace_back(hostname);
        if (nextResult >= results.size()) {
            return std::nullopt;
        }
        return results[nextResult++];
    }

    std::vector<std::optional<WireGuardIpAddress>> results;
    std::vector<std::string> hostnames;
    std::size_t nextResult{0U};

private:
    std::vector<std::string>& events_;
};

[[nodiscard]] WireGuardIpAddress ipv4(
    const std::uint8_t last)
{
    WireGuardIpAddress address{
        .family = WireGuardAddressFamily::Ipv4,
    };
    address.bytes[0] = 203U;
    address.bytes[1] = 0U;
    address.bytes[2] = 113U;
    address.bytes[3] = last;
    return address;
}

[[nodiscard]] bool containsRun(
    const std::span<const std::uint8_t> bytes,
    const std::uint8_t marker,
    const std::size_t length)
{
    return std::ranges::search(bytes, std::vector<std::uint8_t>(length, marker))
               .begin() != bytes.end();
}

void nativePackingContainsExactSecrets()
{
    auto validated = devour::agent::validateProtocolConfiguration(
        candidate(), wireGuardPlaintext());
    expect(validated.validated(), "test configuration invalid");
    auto packed =
        devour::agent::packWireGuardNtConfiguration(*validated.wireGuard);
    expect(packed.has_value() && !packed->empty(), "native packing failed");
    expect(packed->bytes().size() == 264U,
           "native packing does not match the pinned x64 WireGuardNT ABI");
    expect(containsRun(packed->bytes(), 0x11U, 32U),
           "private key missing from native configuration");
    expect(containsRun(packed->bytes(), 0x22U, 32U),
           "peer public key missing from native configuration");
    expect(containsRun(packed->bytes(), 0x33U, 32U),
           "preshared key missing from native configuration");
}

void statisticsParserEnforcesPinnedAbi()
{
    std::vector<std::uint8_t> bytes(240U, 0U);
    const std::uint32_t peers = 1U;
    const std::uint32_t allowedIps = 1U;
    const std::uint64_t tx = 1234U;
    const std::uint64_t rx = 5678U;
    const std::uint64_t handshake = 9876U;
    std::memcpy(bytes.data() + 72U, &peers, sizeof(peers));
    std::memcpy(bytes.data() + 80U + 104U, &tx, sizeof(tx));
    std::memcpy(bytes.data() + 80U + 112U, &rx, sizeof(rx));
    std::memcpy(bytes.data() + 80U + 120U, &handshake, sizeof(handshake));
    std::memcpy(bytes.data() + 80U + 128U, &allowedIps, sizeof(allowedIps));
    expect(
        devour::agent::parseWireGuardNtPeerStatistics(bytes) ==
            std::optional<WireGuardNtPeerStatistics>{WireGuardNtPeerStatistics{
                .txBytes = tx,
                .rxBytes = rx,
                .lastHandshakeWindowsFileTime = handshake,
            }},
        "valid WireGuardNT statistics changed");

    bytes.push_back(0U);
    expect(!devour::agent::parseWireGuardNtPeerStatistics(bytes).has_value(),
           "trailing native bytes were accepted");
    bytes.pop_back();
    const std::uint32_t twoPeers = 2U;
    std::memcpy(bytes.data() + 72U, &twoPeers, sizeof(twoPeers));
    expect(!devour::agent::parseWireGuardNtPeerStatistics(bytes).has_value(),
           "unexpected peer count was accepted");
}

void nativeHealthIsFreshBoundedAndFailClosed()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    const auto created = adapter.create(candidate(), wireGuardPlaintext());
    expect(created.created(), "activation failed");
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    const std::uint64_t nowValue =
        (static_cast<std::uint64_t>(now.dwHighDateTime) << 32U) |
        now.dwLowDateTime;
    api->statistics = {
        .txBytes = 1024U,
        .rxBytes = 2048U,
        .lastHandshakeWindowsFileTime = nowValue,
    };
    const auto healthy = adapter.health(created.handle);
    expect(healthy.engineHealthy && healthy.nativeAuthenticated &&
               healthy.rxObserved && !healthy.hardFailure &&
               healthy.rxBytes == 2048U && healthy.txBytes == 1024U &&
               healthy.counterIdentity.provenance ==
                   devour::traffic::TrafficCounterProvenance::
                       WireGuardPeer &&
               healthy.counterIdentity.isPeer() && healthy.peerStatisticsAvailable &&
               healthy.handshakeAgeBucket == 2U,
           "fresh native evidence or counter identity was not classified");
    const std::array<std::string, 3U> expectedHealthEvents{
        "state",
        "observe",
        "statistics",
    };
    expect(std::equal(events.end() - 3,
                      events.end(),
                      expectedHealthEvents.begin(),
                      expectedHealthEvents.end()),
           "health observation ordering changed");

    api->statisticsReadable = false;
    const auto unavailable = adapter.health(created.handle);
    expect(unavailable.engineHealthy && !unavailable.nativeAuthenticated &&
               unavailable.rxObserved && !unavailable.hardFailure &&
               unavailable.counterIdentity == healthy.counterIdentity &&
               unavailable.rxBytes == healthy.rxBytes && unavailable.txBytes == healthy.txBytes &&
               !unavailable.peerStatisticsAvailable && unavailable.handshakeAgeBucket == 0U,
           "unavailable statistics lost counters or became fresh authentication evidence");

    api->statisticsReadable = true;
    api->statistics.lastHandshakeWindowsFileTime =
        nowValue - 181U * 10'000'000U;
    const auto stale = adapter.health(created.handle);
    expect(stale.engineHealthy && !stale.nativeAuthenticated &&
               stale.rxObserved && !stale.hardFailure && stale.peerStatisticsAvailable &&
               stale.handshakeAgeBucket == 3U,
           "stale handshake was accepted as authenticated");

    api->statistics.lastHandshakeWindowsFileTime = 0U;
    const auto missing = adapter.health(created.handle);
    expect(!missing.nativeAuthenticated && missing.peerStatisticsAvailable && missing.handshakeAgeBucket == 1U,
        "missing handshake was not distinct from missing statistics");
    api->statistics.lastHandshakeWindowsFileTime = nowValue + 60U * 10'000'000U;
    const auto future = adapter.health(created.handle);
    expect(!future.nativeAuthenticated && future.peerStatisticsAvailable && future.handshakeAgeBucket == 4U,
        "future handshake timestamp was trusted or not classified");

    policy->observeSucceeds = false;
    const auto lostPolicy = adapter.health(created.handle);
    expect(!lostPolicy.engineHealthy && lostPolicy.hardFailure,
           "lost network policy did not fail hard");
}

void unavailablePeerStatisticsRetainOnlySameInstanceCounters()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    const auto created = adapter.create(candidate(), wireGuardPlaintext());
    expect(created.created(), "statistics continuity fixture failed");
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    api->statistics = {.txBytes = 1024U, .rxBytes = 2048U,
        .lastHandshakeWindowsFileTime =
            (static_cast<std::uint64_t>(now.dwHighDateTime) << 32U) | now.dwLowDateTime};
    const auto observed = adapter.health(created.handle);
    expect(observed.nativeAuthenticated && observed.counterIdentity.isPeer(),
        "statistics continuity fixture never authenticated");
    api->statisticsReadable = false;
    const auto unavailable = adapter.health(created.handle);
    expect(unavailable.engineHealthy && !unavailable.nativeAuthenticated && !unavailable.hardFailure &&
            unavailable.rxObserved && unavailable.rxBytes == observed.rxBytes &&
            unavailable.txBytes == observed.txBytes && unavailable.counterIdentity == observed.counterIdentity &&
            !unavailable.peerStatisticsAvailable && unavailable.handshakeAgeBucket == 0U,
        "missing peer statistics erased same-instance counters and manufactured an RX reset");
    api->statisticsForAdapter = [](WireGuardNtAdapterHandle)
        -> std::optional<WireGuardNtPeerStatistics> { throw std::runtime_error("statistics unavailable"); };
    const auto exceptional = adapter.health(created.handle);
    expect(exceptional.engineHealthy && !exceptional.hardFailure && !exceptional.nativeAuthenticated &&
            !exceptional.peerStatisticsAvailable && exceptional.counterIdentity == observed.counterIdentity &&
            exceptional.rxBytes == observed.rxBytes && exceptional.txBytes == observed.txBytes,
        "a failed statistics observation was interpreted as a dead native path");
    api->statisticsForAdapter = {};
    expect(adapter.destroy(created.handle).succeeded(), "statistics continuity fixture cleanup failed");
    const auto replacement = adapter.create(candidate(), wireGuardPlaintext());
    expect(replacement.created(), "replacement statistics fixture failed");
    const auto unknown = adapter.health(replacement.handle);
    expect(!unknown.nativeAuthenticated && !unknown.rxObserved && unknown.rxBytes == 0U &&
            unknown.txBytes == 0U && !unknown.counterIdentity.isPeer() && !unknown.peerStatisticsAvailable,
        "a new generation inherited an old instance's counter evidence");
}

void activeHealthRejectsEndpointOnlyOrSuspendedPolicyProjection()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    const auto active = adapter.create(candidate(), wireGuardPlaintext());
    expect(active.created(), "active role mismatch fixture failed");
    // A generic current-leg observation can succeed for a perfectly healthy
    // standby/suspended endpoint lease even when no payload defaults exist.
    // The active slot must demand its retained active configuration instead.
    policy->observeCurrentSucceeds = true;
    policy->observeSucceeds = false;
    events.clear();
    const auto health = adapter.health(active.handle);
    expect(health.hardFailure && !health.engineHealthy &&
        std::ranges::find(events, "observe") != events.end() &&
        std::ranges::find(events, "observe-current") == events.end(),
        "active health accepted a non-payload current-policy projection");
}

void promotedStatisticsKeepTheirExactNativeSlotAndKeepalive()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    auto configuration = adapterConfiguration();
    configuration.instances = 2U;
    WindowsWireGuardNtAdapter adapter(configuration, api, policy);
    const auto active = adapter.create(candidate(), wireGuardPlaintext());
    auto reserveCandidate = candidate();
    reserveCandidate.id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
    const auto reserve = adapter.createStandby(reserveCandidate, wireGuardPlaintext(0x12U));
    expect(active.created() && reserve.created() && api->configuredAdapters.size() == 2U,
        "slot statistics fixture failed");
    const auto activeNative = api->configuredAdapters[0];
    const auto reserveNative = api->configuredAdapters[1];
    expect(activeNative != reserveNative, "slot fixture reused a native handle");
    for (const auto& native : api->configurationHistory) {
        std::uint32_t flags = 0U;
        std::uint16_t keepalive = 0U;
        std::memcpy(&flags, native.data() + 80U, sizeof(flags));
        std::memcpy(&keepalive, native.data() + 80U + 72U, sizeof(keepalive));
        expect((flags & (1U << 2U)) != 0U && keepalive == 25U,
            "active or standby omitted the WireGuardNT keepalive flag/seconds field");
    }
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    const auto fileTime = (static_cast<std::uint64_t>(now.dwHighDateTime) << 32U) | now.dwLowDateTime;
    api->statisticsForAdapter = [=](const WireGuardNtAdapterHandle handle)
        -> std::optional<WireGuardNtPeerStatistics> {
        if (handle == activeNative)
            return WireGuardNtPeerStatistics{.txBytes = 100U, .rxBytes = 200U,
                .lastHandshakeWindowsFileTime = fileTime};
        if (handle == reserveNative)
            return WireGuardNtPeerStatistics{.txBytes = 300U, .rxBytes = 400U,
                .lastHandshakeWindowsFileTime = fileTime - 90U * 10'000'000U};
        return std::nullopt;
    };
    const auto oldActive = adapter.health(active.handle);
    const auto readyReserve = adapter.health(reserve.handle);
    expect(oldActive.rxBytes == 200U && readyReserve.rxBytes == 400U &&
            oldActive.counterIdentity != readyReserve.counterIdentity,
        "statistics were read from the wrong slot before promotion");
    expect(adapter.suspendActive(active.handle).succeeded() && adapter.promoteStandby(reserve.handle).succeeded(),
        "slot statistics fixture promotion failed");
    const auto promoted = adapter.health(reserve.handle);
    expect(promoted.nativeAuthenticated && promoted.rxBytes == 400U && promoted.txBytes == 300U &&
            promoted.counterIdentity == readyReserve.counterIdentity && api->configurationHistory.size() == 2U,
        "promotion changed the native peer, counter epoch, or applied keepalive configuration");
    expect(adapter.destroy(active.handle).succeeded(), "old active cleanup failed");
    const auto afterRetirement = adapter.health(reserve.handle);
    expect(afterRetirement.rxBytes == 400U && afterRetirement.counterIdentity == promoted.counterIdentity,
        "retiring old active redirected promoted statistics to the retired slot");
}

void standbyLifecycleUsesEndpointOnlyPolicyAndFreshHandshake()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    auto configuration = adapterConfiguration();
    configuration.instances = 2U;
    std::array<std::uint8_t, 16U> otherEngineGuid{};
    otherEngineGuid[0] = 0x99U;
    configuration.excludedAdapterGuids.push_back(otherEngineGuid);
    WindowsWireGuardNtAdapter adapter(configuration, api, policy);
    expect(adapter.supportsStandby(), "two-slot adapter did not advertise standby");
    const auto standby = adapter.createStandby(candidate(), wireGuardPlaintext());
    expect(standby.created(), "standby activation failed");
    expect(policy->standbyKeepalive == 25U &&
            policy->standbyExcludedGuids == 3U,
        "standby policy did not receive forced keepalive or all slot exclusions");
    expect(std::ranges::find(events, "commit") == events.end(),
        "standby preparation installed payload routes or DNS");

    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    const std::uint64_t nowValue =
        (static_cast<std::uint64_t>(now.dwHighDateTime) << 32U) |
        now.dwLowDateTime;
    api->statistics = {
        .txBytes = 512U,
        .rxBytes = 0U,
        // Leave margin for the real FILETIME clock and scheduler between this
        // sample and the adapter's freshness check.
        .lastHandshakeWindowsFileTime = nowValue - 145U * 10'000'000U,
    };
    const auto boundary = adapter.health(standby.handle);
    expect(boundary.engineHealthy && boundary.nativeAuthenticated &&
            !boundary.rxObserved && !boundary.receiveRequired &&
            !boundary.hardFailure,
        "standby did not accept a fresh handshake without rx payload");
    api->statistics.lastHandshakeWindowsFileTime =
        nowValue - 155U * 10'000'000U;
    expect(!adapter.health(standby.handle).nativeAuthenticated,
        "standby accepted a handshake older than 150 seconds");

    api->statistics.lastHandshakeWindowsFileTime = nowValue;
    expect(adapter.promoteStandby(standby.handle).succeeded(),
        "fresh standby was not promoted");
    expect(events.end() != std::ranges::find(events, "promote-standby") &&
            events.end() != std::ranges::find(events, "observe"),
        "promotion did not commit and read back the standby leg");
    expect(adapter.suspendActive(standby.handle).succeeded() &&
            adapter.resumeActive(standby.handle).succeeded(),
        "active suspend/resume rollback path failed");
}

void standbyReadinessRunsAfterUpAndFailureNeverPublishesHandle()
{
    for (const bool readable : {false, true}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeApi>(events);
        auto policy = std::make_shared<FakePolicy>(events);
        policy->observeStandbySucceeds = readable;
        auto configuration = adapterConfiguration(); configuration.instances = 2U;
        WindowsWireGuardNtAdapter adapter(configuration, api, policy);
        const auto standby = adapter.createStandby(candidate(), wireGuardPlaintext());
        const auto prepared = std::ranges::find(events, "prepare-standby");
        const auto up = std::ranges::find(events, "up");
        const auto state = std::ranges::find(events, "state");
        const auto observed = std::ranges::find(events, "observe-standby");
        expect(prepared != events.end() && up != events.end() && state != events.end() &&
            observed != events.end() && prepared < up && up < state && state < observed,
            "standby address readiness was not ordered strictly after guarded preparation and Up");
        if (readable) {
            expect(standby.created() && adapter.instances().size() == 1U,
                "post-Up ready reserve was not published");
            expect(adapter.destroy(standby.handle).succeeded(), "ready reserve cleanup failed");
        } else expect(standby.error == WindowsWireGuardAdapterError::ObservationFailure &&
            adapter.instances().empty() && api->closed &&
            std::ranges::find(events, "down") != events.end(),
            "failed post-Up readiness leaked a reserve handle or skipped teardown");
    }
}

void durableRoleTransitionSurvivesObservationFailure()
{
    FILETIME now{};
    GetSystemTimeAsFileTime(&now);

    {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeApi>(events);
        auto policy = std::make_shared<FakePolicy>(events);
        auto configuration = adapterConfiguration();
        configuration.instances = 2U;
        WindowsWireGuardNtAdapter adapter(configuration, api, policy);
        const auto standby = adapter.createStandby(candidate(), wireGuardPlaintext());
        expect(standby.created(), "standby fixture failed");
        api->statistics = {
            .txBytes = 10U,
            .rxBytes = 0U,
            .lastHandshakeWindowsFileTime =
                (static_cast<std::uint64_t>(now.dwHighDateTime) << 32U) |
                now.dwLowDateTime,
        };
        policy->observeSucceeds = false;
        expect(adapter.promoteStandby(standby.handle).error ==
                WindowsWireGuardAdapterError::ObservationFailure,
            "promotion readback failure was not surfaced as observation failure");
        policy->observeSucceeds = true;
        expect(adapter.suspendActive(standby.handle).succeeded(),
            "durably promoted leg stayed in the standby role after readback failed");
    }

    {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeApi>(events);
        auto policy = std::make_shared<FakePolicy>(events);
        WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
        const auto active = adapter.create(candidate(), wireGuardPlaintext());
        expect(active.created(), "active fixture failed");
        expect(adapter.suspendActive(active.handle).succeeded(),
            "active suspend fixture failed");
        policy->observeSucceeds = false;
        expect(adapter.resumeActive(active.handle).error ==
                WindowsWireGuardAdapterError::ObservationFailure,
            "resume readback failure was not surfaced as observation failure");
        policy->observeSucceeds = true;
        expect(adapter.suspendActive(active.handle).succeeded(),
            "durably resumed leg stayed in the suspended role after readback failed");
    }
}

void failedPartialSuspendCanReconcileTheSameActiveIdentity()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    const auto active = adapter.create(candidate(), wireGuardPlaintext());
    expect(active.created(), "active fixture failed");
    const auto originalLuid = adapter.interfaceLuid(active.handle);
    const auto originalEndpoint = policy->preparedEndpoint;
    policy->suspendActiveSucceeds = false;
    policy->afterSuspendActive = [&] {
        policy->observeSucceeds = false;
        policy->observeCurrentSucceeds = false;
    };
    expect(adapter.suspendActive(active.handle).error ==
               WindowsWireGuardAdapterError::CleanupFailure &&
               adapter.health(active.handle).hardFailure,
           "a partially suspended active was reported healthy");

    const auto beforeResume = events.size();
    expect(!adapter.resumeActive(active.handle + 1U).succeeded() &&
               events.size() == beforeResume,
           "resume accepted a different active identity");
    policy->resumeActiveSucceeds = false;
    expect(adapter.resumeActive(active.handle).error ==
               WindowsWireGuardAdapterError::NetworkCommitFailure &&
               events.back() == "resume-active",
           "failed partial-suspend reconciliation was reported successful");

    policy->resumeActiveSucceeds = true;
    policy->afterResumeActive = [&] {
        policy->observeSucceeds = true;
        policy->observeCurrentSucceeds = true;
    };
    expect(adapter.resumeActive(active.handle).succeeded() &&
               policy->resumedLuid == originalLuid &&
               policy->resumedEndpoint == originalEndpoint &&
               events.back() == "observe" &&
               !adapter.health(active.handle).hardFailure,
           "same-identity restoration was not proved after partial suspend");
    expect(adapter.destroy(active.handle).succeeded(),
           "reconciled active did not clean up");

    auto twoSlots = adapterConfiguration();
    twoSlots.instances = 2U;
    WindowsWireGuardNtAdapter reserveAdapter(twoSlots, api, policy);
    const auto reserve = reserveAdapter.createStandby(candidate(), wireGuardPlaintext());
    expect(reserve.created(), "standby role fixture failed");
    const auto beforeRejectedReserve = events.size();
    expect(!reserveAdapter.resumeActive(reserve.handle).succeeded() &&
               events.size() == beforeRejectedReserve,
           "resume accepted an unpromoted standby identity");
}
void standbyCreationDoesNotBlockActiveHealthOrStop()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    auto configuration = adapterConfiguration();
    configuration.instances = 2U;
    std::array<std::uint8_t, 16U> otherEngineGuid{};
    otherEngineGuid[0] = 0x99U;
    configuration.excludedAdapterGuids.push_back(otherEngineGuid);
    WindowsWireGuardNtAdapter adapter(configuration, api, policy);
    const auto active = adapter.create(candidate(), wireGuardPlaintext());
    expect(active.created(), "active fixture failed");

    std::mutex gateMutex;
    std::condition_variable gate;
    bool createEntered = false;
    bool releaseCreate = false;
    api->beforeCreate = [&] {
        std::unique_lock lock(gateMutex);
        createEntered = true;
        gate.notify_all();
        gate.wait(lock, [&] { return releaseCreate; });
    };

    std::optional<WindowsWireGuardInstanceResult> standby;
    std::thread worker([&] {
        standby = adapter.createStandby(candidate(), wireGuardPlaintext());
    });
    {
        std::unique_lock lock(gateMutex);
        expect(gate.wait_for(lock, std::chrono::seconds(2), [&] { return createEntered; }),
            "standby create did not reach the fake native gate");
    }

    FILETIME now{};
    GetSystemTimeAsFileTime(&now);
    api->statistics = {
        .txBytes = 10U,
        .rxBytes = 10U,
        .lastHandshakeWindowsFileTime =
            (static_cast<std::uint64_t>(now.dwHighDateTime) << 32U) |
            now.dwLowDateTime,
    };
    auto health = std::async(std::launch::async, [&] {
        return adapter.health(active.handle);
    });
    expect(health.wait_for(std::chrono::milliseconds(250)) == std::future_status::ready &&
            health.get().engineHealthy,
        "active health waited behind slow standby creation");

    auto stopped = std::async(std::launch::async, [&] {
        return adapter.destroyAll();
    });
    expect(stopped.wait_for(std::chrono::milliseconds(250)) == std::future_status::ready,
        "Stop waited behind slow standby creation");
    expect(stopped.get().error == WindowsWireGuardAdapterError::CleanupFailure,
        "Stop did not report the in-flight standby cleanup boundary");
    {
        std::scoped_lock lock(gateMutex);
        releaseCreate = true;
    }
    gate.notify_all();
    worker.join();
    expect(standby.has_value() &&
            standby->error == WindowsWireGuardAdapterError::CleanupFailure,
        "canceled standby create did not fail closed");
    expect(adapter.instances().empty() && policy->pendingLuids.empty(),
        "canceled standby worker published or retained a live instance");
}
void canceledStandbyCreateRetainsCleanupDebt()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    auto configuration = adapterConfiguration();
    configuration.instances = 2U;
    WindowsWireGuardNtAdapter adapter(configuration, api, policy);

    std::mutex gateMutex;
    std::condition_variable gate;
    bool prepareEntered = false;
    bool releasePrepare = false;
    policy->afterPrepareStandby = [&] {
        std::unique_lock lock(gateMutex);
        prepareEntered = true;
        gate.notify_all();
        gate.wait(lock, [&] { return releasePrepare; });
    };

    std::optional<WindowsWireGuardInstanceResult> standby;
    std::thread worker([&] {
        standby = adapter.createStandby(candidate(), wireGuardPlaintext());
    });
    {
        std::unique_lock lock(gateMutex);
        expect(gate.wait_for(lock, std::chrono::seconds(2), [&] { return prepareEntered; }),
            "standby create did not reach the fake policy gate");
    }

    expect(adapter.destroyAll().error == WindowsWireGuardAdapterError::CleanupFailure,
        "Stop did not mark the in-flight create canceled");
    api->downSucceeds = false;
    {
        std::scoped_lock lock(gateMutex);
        releasePrepare = true;
    }
    gate.notify_all();
    worker.join();
    policy->afterPrepareStandby = {};

    expect(standby.has_value() &&
            standby->error == WindowsWireGuardAdapterError::CleanupFailure &&
            standby->handle != devour::agent::InvalidWindowsWireGuardInstanceHandle,
        "canceled standby cleanup debt did not return an addressable handle");
    expect(adapter.instances().empty() &&
            policy->pendingLuids == std::vector<std::uint64_t>{42U},
        "failed canceled cleanup did not keep a protected pending leg");
    expect(adapter.createStandby(candidate(), wireGuardPlaintext()).error ==
            WindowsWireGuardAdapterError::CleanupFailure,
        "a quarantined canceled worker slot was reused");

    api->downSucceeds = true;
    expect(adapter.destroyAll().succeeded() && policy->pendingLuids.empty(),
        "destroyAll did not retry the quarantined worker cleanup");
    expect(adapter.createStandby(candidate(), wireGuardPlaintext()).created(),
        "finished worker cleanup did not return the slot");
}
void recoveryCancelsButDoesNotClearInFlightCreate()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);

    std::mutex gateMutex;
    std::condition_variable gate;
    bool createEntered = false;
    bool releaseCreate = false;
    api->beforeCreate = [&] {
        std::unique_lock lock(gateMutex);
        createEntered = true;
        gate.notify_all();
        gate.wait(lock, [&] { return releaseCreate; });
    };

    std::optional<WindowsWireGuardInstanceResult> active;
    std::thread worker([&] {
        active = adapter.create(candidate(), wireGuardPlaintext());
    });
    {
        std::unique_lock lock(gateMutex);
        expect(gate.wait_for(lock, std::chrono::seconds(2), [&] { return createEntered; }),
            "active create did not reach the fake native gate");
    }

    expect(adapter.recover().error == WindowsWireGuardAdapterError::CleanupFailure,
        "recovery claimed success while a create worker owned a reserved slot");
    expect(adapter.create(candidate(), wireGuardPlaintext()).error ==
            WindowsWireGuardAdapterError::CleanupFailure,
        "recovery cleared a live worker reservation");

    {
        std::scoped_lock lock(gateMutex);
        releaseCreate = true;
    }
    gate.notify_all();
    worker.join();
    api->beforeCreate = {};

    expect(active.has_value() &&
            active->error == WindowsWireGuardAdapterError::CleanupFailure,
        "canceled worker did not fail closed after recovery");
    expect(adapter.instances().empty() && policy->pendingLuids.empty(),
        "canceled worker published or left cleanup debt after successful cleanup");
    expect(adapter.create(candidate(), wireGuardPlaintext()).created(),
        "slot was not reusable after canceled worker cleanup completed");
}

void failedCreateCleanupIsQuarantinedUntilReleaseSucceeds()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    auto configuration = adapterConfiguration();
    configuration.instances = 2U;
    WindowsWireGuardNtAdapter adapter(configuration, api, policy);

    policy->observeStandbySucceeds = false;
    policy->releaseSucceeds = false;
    const auto failed = adapter.createStandby(candidate(), wireGuardPlaintext());
    expect(failed.error == WindowsWireGuardAdapterError::CleanupFailure &&
            failed.handle != devour::agent::InvalidWindowsWireGuardInstanceHandle,
        "failed create cleanup did not retain a retry handle");
    expect(adapter.instances().empty() &&
            policy->pendingLuids == std::vector<std::uint64_t>{42U},
        "failed create cleanup forgot its pending permit");
    expect(adapter.createStandby(candidate(), wireGuardPlaintext()).error ==
            WindowsWireGuardAdapterError::CleanupFailure,
        "a slot with unfinished create cleanup was reused");

    policy->observeStandbySucceeds = true;
    policy->releaseSucceeds = true;
    expect(adapter.destroy(failed.handle).succeeded() &&
            policy->pendingLuids.empty(),
        "retry by failed-create handle did not release the pending permit");
    expect(adapter.createStandby(candidate(), wireGuardPlaintext()).created(),
        "slot was not reusable after failed-create cleanup completed");
}
void lifecycleOrderingIsGuarded()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    {
        WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
        const auto activated =
            adapter.create(candidate(), wireGuardPlaintext());
        expect(activated.created(), "activation failed");
        expect(adapter.candidateId(activated.handle) ==
                   std::optional<std::string>{
                       "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa"},
               "active candidate state missing");
        expect(adapter.instances().size() == 1U &&
                   adapter.instances().front().handle == activated.handle,
               "created instance was not listed");
        expect(events == std::vector<std::string>{"create",
                                                  "luid",
                                                  "configure",
                                                  "prepare",
                                                  "up",
                                                  "commit",
                                                  "state",
                                                  "observe"},
               "activation ordering changed");

        const auto disconnected = adapter.destroy(activated.handle);
        expect(disconnected.succeeded(), "destroy failed");
        expect(adapter.instances().empty(), "adapter remained active");
        expect(!adapter.candidateId(activated.handle).has_value() &&
                   !adapter.interfaceLuid(activated.handle).has_value(),
               "a destroyed handle still answered for an instance");
    }
    expect(events == std::vector<std::string>{"create",
                                              "luid",
                                              "configure",
                                              "prepare",
                                              "up",
                                              "commit",
                                              "state",
                                              "observe",
                                              "rollback",
                                              "down",
                                              "close",
                                              "release"},
           "cleanup ordering changed");
}

void executablePolicyRefusesNativeAdapterStart()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    auto config = adapterConfiguration();
    config.instances = 2U;
    WindowsWireGuardNtAdapter adapter(config, api, policy);
    for (const auto mode : {SplitTunnelMode::Exclude, SplitTunnelMode::Include}) {
        policy->applicationsMode = mode;
        expect(adapter.create(candidate(), wireGuardPlaintext()).error ==
                WindowsWireGuardAdapterError::BackendUnavailable &&
            adapter.createStandby(candidate(), wireGuardPlaintext()).error ==
                WindowsWireGuardAdapterError::BackendUnavailable &&
            events.empty() && adapter.instances().empty() && policy->pendingLuids.empty(),
            "executable selection reached the WireGuard driver or network policy");
    }
    policy->applicationsMode = SplitTunnelMode::Off;
    const auto active = adapter.create(candidate(), wireGuardPlaintext());
    const auto standby = adapter.createStandby(candidate(), wireGuardPlaintext());
    expect(active.created() && standby.created() && adapter.suspendActive(active.handle).succeeded(),
        "refused executable policy consumed the native slot");
    events.clear();
    for (const auto mode : {SplitTunnelMode::Exclude, SplitTunnelMode::Include}) {
        policy->applicationsMode = mode;
        expect(adapter.promoteStandby(standby.handle).error == WindowsWireGuardAdapterError::BackendUnavailable &&
            adapter.resumeActive(active.handle).error == WindowsWireGuardAdapterError::BackendUnavailable &&
            events.empty(), "executable selection reached a native payload transition");
    }
    expect(adapter.destroy(standby.handle).succeeded() && adapter.destroy(active.handle).succeeded(),
        "refused executable policy blocked native cleanup");
}

void invalidConfigurationNeverTouchesBackend()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    const auto result = adapter.create(
        candidate(), SecretBytes(std::vector<std::uint8_t>{0x01U, 0x02U}));
    expect(result.error == WindowsWireGuardAdapterError::InvalidConfiguration &&
               events.empty(),
           "invalid configuration reached backend");
}

void hostnameEndpointIsResolvedFreshBeforeMutation()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    auto resolver = std::make_shared<FakeEndpointResolver>(events);
    resolver->results = {ipv4(10U), ipv4(11U)};
    WindowsWireGuardNtAdapter adapter(
        adapterConfiguration(), api, policy, resolver);

    const auto plaintext = [] {
        return wireGuardPlaintext(
            0x11U, true, std::optional<std::string>{"wg-enx-01.example.net"});
    };
    const auto first = adapter.create(candidate(), plaintext());
    expect(first.created(), "v2 hostname activation failed");
    expect(!events.empty() && events.front() == "resolve" &&
               policy->preparedEndpoint ==
                   std::optional<WireGuardIpAddress>{ipv4(10U)} &&
               !policy->unresolvedHostnameObserved,
           "resolved endpoint did not reach WireGuard/WFP transaction");
    expect(adapter.destroy(first.handle).succeeded(),
           "first v2 destroy failed");

    const auto beforeSecond = events.size();
    expect(adapter.create(candidate(), plaintext()).created(),
           "second v2 hostname activation failed");
    expect(events.at(beforeSecond) == "resolve" &&
               policy->preparedEndpoint ==
                   std::optional<WireGuardIpAddress>{ipv4(11U)} &&
               resolver->hostnames ==
                   std::vector<std::string>{"wg-enx-01.example.net",
                                            "wg-enx-01.example.net"},
           "explicit reconnect reused a stale endpoint resolution");
}

class AvailableUplinkResolutionApi final
    : public devour::agent::IWindowsWireGuardEndpointResolutionApi {
public:
    explicit AvailableUplinkResolutionApi(const std::uint32_t interfaceType)
        : interfaceType_(interfaceType)
    {
    }

    [[nodiscard]] devour::agent::WindowsWireGuardInterfaceLookup interfaceForGuid(
        const std::array<std::uint8_t, 16>&) noexcept override
    {
        return {.reliable = true};
    }

    [[nodiscard]] std::optional<std::vector<WireGuardIpAddress>> resolveFresh(
        std::string_view, std::chrono::milliseconds) noexcept override
    {
        return std::vector<WireGuardIpAddress>{ipv4(10U)};
    }

    [[nodiscard]] std::optional<devour::agent::WindowsWireGuardEndpointRoute>
    bestRoute(const WireGuardIpAddress& address) noexcept override
    {
        if (!devour::agent::isAvailableWindowsWireGuardEndpointInterface(
                {.interfaceLuid = 77U, .interfaceType = interfaceType_,
                 .operational = true}, {})) {
            return std::nullopt;
        }
        return devour::agent::WindowsWireGuardEndpointRoute{
            .address = address, .interfaceLuid = 77U, .effectiveMetric = 20U};
    }

private:
    std::uint32_t interfaceType_;
};

void wwanAndPppActiveHostnameSurviveUnavailableStandbyUnderlay()
{
    for (const std::uint32_t type :
         {IF_TYPE_WWANPP, IF_TYPE_WWANPP2, IF_TYPE_PPP}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeApi>(events);
        auto policy = std::make_shared<FakePolicy>(events);
        policy->prepareStandbySucceeds = false;
        auto configuration = adapterConfiguration();
        configuration.instances = 2U;
        auto resolver = std::make_shared<devour::agent::WindowsWireGuardEndpointResolver>(
            devour::agent::WindowsWireGuardEndpointResolverConfiguration{
                .excludedAdapterGuids = {configuration.requestedGuid,
                    devour::agent::wireGuardTunnelSlotGuid(
                        configuration.requestedGuid, 1U)}},
            std::make_shared<AvailableUplinkResolutionApi>(type));
        WindowsWireGuardNtAdapter adapter(configuration, api, policy, resolver);
        const auto plaintext = [] {
            return wireGuardPlaintext(0x11U, true,
                std::optional<std::string>{"wg-enx-01.example.net"});
        };
        const auto active = adapter.create(candidate(), plaintext());
        expect(active.created() && policy->preparedEndpoint == ipv4(10U) &&
                   !policy->unresolvedHostnameObserved,
               "cold active hostname required a physical standby underlay");
        const auto activeLuid = adapter.interfaceLuid(active.handle);
        auto reserveCandidate = candidate();
        reserveCandidate.id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        reserveCandidate.entryCode = "enx_02";
        reserveCandidate.faultDomain = "enx/rack-b";
        const auto reserve = adapter.createStandby(reserveCandidate, plaintext());
        expect(reserve.error == WindowsWireGuardAdapterError::NetworkGuardFailure &&
                   adapter.instances().size() == 1U &&
                   adapter.interfaceLuid(active.handle) == activeLuid &&
                   adapter.candidateId(active.handle) == candidate().id &&
                   !adapter.health(active.handle).hardFailure &&
                   std::ranges::find(events, "prepare-standby") != events.end(),
               "unsupported standby underlay disrupted the active uplink");
        expect(adapter.destroy(active.handle).succeeded(),
               "WWAN/PPP active cleanup failed after reserve rejection");
    }
}

void hostnameResolutionFailsBeforeMutation()
{
    for (const bool resolverMissing : {true, false}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeApi>(events);
        auto policy = std::make_shared<FakePolicy>(events);
        std::shared_ptr<FakeEndpointResolver> resolver;
        if (!resolverMissing) {
            resolver = std::make_shared<FakeEndpointResolver>(events);
            resolver->results = {std::nullopt};
        }
        WindowsWireGuardNtAdapter adapter(
            adapterConfiguration(), api, policy, resolver);
        const auto result =
            adapter.create(candidate(),
                           wireGuardPlaintext(0x11U,
                                              true,
                                              std::optional<std::string>{
                                                  "wg-enx-01.example.net"}));
        expect(
            result.error ==
                    WindowsWireGuardAdapterError::EndpointResolutionFailure &&
                events == (resolverMissing
                               ? std::vector<std::string>{}
                               : std::vector<std::string>{"resolve"}),
            "failed hostname resolution reached a mutable boundary");
    }

    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    auto resolver =
        std::make_shared<FakeEndpointResolver>(events);
    auto linkLocal = ipv4(10U);
    linkLocal.bytes[0] = 169U;
    linkLocal.bytes[1] = 254U;
    resolver->results = {linkLocal};
    WindowsWireGuardNtAdapter adapter(
        adapterConfiguration(), api, policy, resolver);
    const auto result = adapter.create(
        candidate(),
        wireGuardPlaintext(
            0x11U,
            true,
            std::optional<std::string>{
                "wg-enx-01.example.net"}));
    expect(
        result.error ==
                WindowsWireGuardAdapterError::
                    EndpointResolutionFailure &&
            events == std::vector<std::string>{"resolve"},
        "invalid injected resolution reached a mutable boundary");
}

void backendUnavailableFailsBeforeMutation()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    api->isAvailable = false;
    auto policy = std::make_shared<FakePolicy>(events);
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    const auto result = adapter.create(candidate(), wireGuardPlaintext());
    expect(result.error == WindowsWireGuardAdapterError::BackendUnavailable &&
               events.empty(),
           "unavailable backend mutated state");
}

void configurationFailureCleansUpUnderGuardContract()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    api->configureSucceeds = false;
    auto policy = std::make_shared<FakePolicy>(events);
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    const auto result = adapter.create(candidate(), wireGuardPlaintext());
    expect(result.error == WindowsWireGuardAdapterError::ConfigurationFailure,
           "configuration failure was not classified");
    expect(events == std::vector<std::string>{"create",
                                              "luid",
                                              "configure",
                                              "rollback",
                                              "down",
                                              "close",
                                              "release"},
           "configuration failure cleanup ordering changed");
}

void commitAndObservationFailuresCleanUp()
{
    for (const bool failCommit : {true, false}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeApi>(events);
        auto policy = std::make_shared<FakePolicy>(events);
        policy->commitSucceeds = !failCommit;
        policy->observeSucceeds = failCommit;
        WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
        const auto result = adapter.create(candidate(), wireGuardPlaintext());
        expect(result.error ==
                   (failCommit
                        ? WindowsWireGuardAdapterError::NetworkCommitFailure
                        : WindowsWireGuardAdapterError::ObservationFailure),
               "post-up failure was not classified");
        const auto rollback = std::ranges::find(events, "rollback");
        const auto down = std::ranges::find(events, "down");
        const auto release = std::ranges::find(events, "release");
        expect(rollback < down && down < release,
               "post-up cleanup released guard out of order");
    }
}

void cleanupFailureOverridesSuccess()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    const auto created = adapter.create(candidate(), wireGuardPlaintext());
    expect(created.created(), "activation failed");
    policy->releaseSucceeds = false;
    const auto result = adapter.destroy(created.handle);
    expect(result.error == WindowsWireGuardAdapterError::CleanupFailure,
           "cleanup failure was hidden");
    expect(policy->pendingLuids == std::vector<std::uint64_t>{42U},
           "failed cleanup discarded durable pending state");

    // The instance is gone but its cleanup is not finished, so the handle
    // stays addressable: answering "already gone" would turn the caller's
    // retry into a false success over work still owed.
    expect(adapter.instances().empty() &&
               adapter.health(created.handle).hardFailure,
           "an instance with unfinished cleanup still looked live");

    policy->releaseSucceeds = true;
    expect(adapter.destroy(created.handle).succeeded() &&
               policy->pendingLuids.empty(),
           "the retry did not perform the release it owed");
    expect(events == std::vector<std::string>{"create",
                                              "luid",
                                              "configure",
                                              "prepare",
                                              "up",
                                              "commit",
                                              "state",
                                              "observe",
                                              "rollback",
                                              "down",
                                              "close",
                                              "release",
                                              "rollback",
                                              "release"},
           "same-process cleanup retry order changed");

    // Only now is the handle forgotten, and only now is the slot free again.
    expect(adapter.destroy(created.handle).succeeded() &&
               adapter.create(candidate(), wireGuardPlaintext()).created(),
           "a finished slot was not reusable");
}

// An interface that could not be brought down keeps its exemption. Withdrawing
// it — and with the last leg, the block itself — while the interface is still
// up is exactly the leak the deny-before-allow ordering exists to prevent.
void permitsSurviveAnInterfaceThatWouldNotGoDown()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    const auto created = adapter.create(candidate(), wireGuardPlaintext());
    expect(created.created(), "activation failed");

    api->downSucceeds = false;
    const auto result = adapter.destroy(created.handle);
    expect(result.error == WindowsWireGuardAdapterError::CleanupFailure,
           "a refused interface teardown was reported as success");
    expect(std::ranges::find(events, "release") == events.end(),
           "permits were withdrawn from an interface that was still up");
    expect(policy->pendingLuids == std::vector<std::uint64_t>{42U},
           "the leg was forgotten while its interface was still up");

    // The retry has no interface left to bring down — the handle was closed,
    // and WireGuardNT destroys an adapter it created once the last handle
    // goes — so the permits it still owes may now be withdrawn.
    api->downSucceeds = true;
    expect(adapter.destroy(created.handle).succeeded() &&
               policy->pendingLuids.empty(),
           "the retry did not withdraw the retained permits");
}

// A slot whose cleanup never finished is unusable but not "already active",
// and recovery must give it back. Leaving it quarantined after a successful
// recovery would cost the pool that slot for the life of the process, with
// nothing left in the journal to explain why.
void recoveryReturnsTheWholeCapacity()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    expect(adapter.capacity() == 1U, "single-slot fixture expected");
    const auto created = adapter.create(candidate(), wireGuardPlaintext());
    expect(created.created(), "activation failed");

    policy->releaseSucceeds = false;
    expect(!adapter.destroy(created.handle).succeeded(),
           "failed release was reported as success");

    // The slot is quarantined, not occupied: reporting "already active" would
    // have the caller record a clean disconnected state over an unusable slot.
    expect(adapter.create(candidate(), wireGuardPlaintext()).error ==
               WindowsWireGuardAdapterError::CleanupFailure,
           "a quarantined slot was reported as an active one");

    policy->releaseSucceeds = true;
    expect(adapter.recover().succeeded(), "recovery failed");
    expect(policy->pendingLuids.empty(), "recovery left a leg outstanding");
    expect(adapter.create(candidate(), wireGuardPlaintext()).created(),
           "recovery did not give the quarantined slot back");
}

// Without the backend there is no way to prove an interface is down, so its
// permits may not be withdrawn. A build that cannot reach the backend cannot
// create a tunnel either, so refusing costs only a retry.
void recoveryWithoutABackendWithdrawsNothing()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    api->isAvailable = false;
    auto policy = std::make_shared<FakePolicy>(events);
    policy->recoveryNeeded = true;
    policy->pendingLuids.push_back(42U);
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    expect(adapter.recover().error ==
               WindowsWireGuardAdapterError::CleanupFailure,
           "recovery claimed success without proving any interface down");
    expect(events.empty() && policy->pendingLuids.size() == 1U,
           "permits were withdrawn from an unproven interface");

    auto cleanApi = std::make_shared<FakeApi>(events);
    cleanApi->isAvailable = false;
    auto cleanPolicy = std::make_shared<FakePolicy>(events);
    WindowsWireGuardNtAdapter clean(
        adapterConfiguration(), cleanApi, cleanPolicy);
    expect(clean.recover().succeeded(),
           "an unreachable backend blocked recovery with nothing pending");
}

void duplicateActivationIsRejected()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    expect(adapter.create(candidate(), wireGuardPlaintext()).created(),
           "first activation failed");
    const auto before = events.size();
    const auto second = adapter.create(candidate(), wireGuardPlaintext());
    expect(second.error == WindowsWireGuardAdapterError::AlreadyActive &&
               events.size() == before,
           "duplicate activation reached backend");
}

// Two instances at once is the whole point of the pool: each takes its own
// adapter name, its own GUID and its own interface, and neither destroy nor a
// stale handle may touch the other.
void twoInstancesCoexistAndAreAddressedSeparately()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    auto configuration = adapterConfiguration();
    configuration.instances = 2U;
    WindowsWireGuardNtAdapter adapter(configuration, api, policy);
    expect(adapter.capacity() == 2U, "capacity did not follow configuration");

    const auto first = adapter.create(candidate(), wireGuardPlaintext());
    const auto second = adapter.create(candidate(), wireGuardPlaintext());
    expect(first.created() && second.created() &&
               first.handle != second.handle,
           "second instance was refused or aliased the first");
    expect(api->createdNames.size() == 2U &&
               api->createdNames[0] != api->createdNames[1] &&
               api->createdGuids.size() == 2U &&
               api->createdGuids[0] != api->createdGuids[1],
           "two instances shared an adapter identity");
    expect(adapter.interfaceLuid(first.handle) !=
               adapter.interfaceLuid(second.handle),
           "two instances shared an interface");
    expect(policy->pendingLuids.size() == 2U,
           "the second leg did not reach the network policy");
    expect(adapter.instances().size() == 2U, "pool did not list both legs");

    const auto third = adapter.create(candidate(), wireGuardPlaintext());
    expect(third.error == WindowsWireGuardAdapterError::AlreadyActive,
           "pool exceeded its capacity");

    const auto survivingLuid = adapter.interfaceLuid(second.handle);
    expect(adapter.destroy(first.handle).succeeded(), "destroy failed");
    expect(adapter.instances().size() == 1U &&
               adapter.instances().front().handle == second.handle &&
               adapter.interfaceLuid(second.handle) == survivingLuid,
           "destroying one instance disturbed the other");
    expect(policy->pendingLuids.size() == 1U &&
               policy->pendingLuids.front() == *survivingLuid,
           "destroying one leg released the other's network policy");

    // A handle is never reused. A caller still holding the destroyed one must
    // not be able to address the tunnel that took its slot.
    const auto replacement = adapter.create(candidate(), wireGuardPlaintext());
    expect(replacement.created() && replacement.handle != first.handle &&
               replacement.handle != second.handle,
           "a released handle was handed out again");

    expect(adapter.destroyAll().succeeded(), "destroyAll failed");
    expect(adapter.instances().empty() && policy->pendingLuids.empty(),
           "destroyAll left an instance behind");
}

void instanceIdentityIsDerivedFromThePin()
{
    const auto base = adapterConfiguration();
    // Slot 0 must stay byte-identical to the installer-owned adapter, name and
    // GUID: a renamed slot 0 could neither find nor recreate what an earlier
    // build left behind under the same pinned GUID.
    expect(devour::agent::windowsWireGuardInstanceAdapterName(
               base.adapterName, 0U) == base.adapterName &&
               devour::agent::windowsWireGuardInstanceAdapterName(
                   base.adapterName, 1U) == base.adapterName + L" 2",
           "slot names are not derived from the configured name");
    const auto firstGuid = devour::agent::windowsWireGuardInstanceAdapterGuid(
        base.requestedGuid, 0U);
    const auto secondGuid = devour::agent::windowsWireGuardInstanceAdapterGuid(
        base.requestedGuid, 1U);
    expect(firstGuid == base.requestedGuid,
           "the first slot did not keep the pinned GUID");
    expect(firstGuid != secondGuid &&
               std::equal(firstGuid.begin(),
                          firstGuid.end() - 1,
                          secondGuid.begin()),
           "slot GUIDs differ in more than the mixed byte");
}

// Recovery sweeps the whole slot name space, so the whole space has to be
// derivable — even from a build configured for one instance. A base name that
// only fits slot 0 must be refused at construction, not turn a clean startup
// into a cleanup failure the operator cannot act on.
void aBaseNameThatCannotCarryEverySlotIsRefused()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    auto configuration = adapterConfiguration();
    configuration.instances = 1U;
    configuration.adapterName = std::wstring(127U, L'a');

    bool refused = false;
    try {
        WindowsWireGuardNtAdapter adapter(configuration, api, policy);
        static_cast<void>(adapter.capacity());
    } catch (const std::invalid_argument&) {
        refused = true;
    }
    expect(refused,
           "a name that only fits slot 0 was accepted for the whole pool");

    configuration.adapterName = std::wstring(125U, L'a');
    WindowsWireGuardNtAdapter adapter(configuration, api, policy);
    expect(adapter.recover().succeeded(),
           "a name the whole slot space fits still failed recovery");

    // More protocol identities in the shared route/guard bound must not
    // silently expand the persistent WG slot namespace or change old names.
    static_assert(devour::agent::MaximumWireGuardAdapterSlots == 8U);
    configuration.adapterName = L"Devour";
    configuration.instances = devour::agent::MaximumWireGuardAdapterSlots + 1U;
    refused = false;
    try {
        WindowsWireGuardNtAdapter excessive(configuration, api, policy);
    } catch (const std::invalid_argument&) {
        refused = true;
    }
    expect(refused, "additional protocol capacity expanded the WG slot namespace");
}

void activationRequiresHealthyCleanJournal()
{
    for (const bool unhealthy : {true, false}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeApi>(events);
        auto policy = std::make_shared<FakePolicy>(events);
        policy->journalIsHealthy = !unhealthy;
        policy->recoveryNeeded = !unhealthy;
        if (policy->recoveryNeeded) {
            policy->pendingLuids.push_back(42U);
        }
        WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
        const auto result = adapter.create(candidate(), wireGuardPlaintext());
        expect(result.error ==
                       (unhealthy
                            ? WindowsWireGuardAdapterError::NetworkGuardFailure
                            : WindowsWireGuardAdapterError::CleanupFailure) &&
                   events.empty(),
               "unclean durable state reached adapter creation");
    }
}

// A leg this pool is holding is not a reason to refuse a second one; a leg
// nobody holds is.
void aHeldLegDoesNotBlockTheNextOne()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    auto configuration = adapterConfiguration();
    configuration.instances = 2U;
    WindowsWireGuardNtAdapter adapter(configuration, api, policy);
    const auto first = adapter.create(candidate(), wireGuardPlaintext());
    expect(first.created(), "first activation failed");
    expect(!policy->pendingLuids.empty(),
           "first leg left no durable policy behind");
    expect(adapter.create(candidate(), wireGuardPlaintext()).created(),
           "a pending leg of our own blocked the replacement");
}

// A teardown whose release failed leaves the slot free and the leg journaled.
// That leg is a stale permit for an interface nobody owns, and the pool must
// not build a new tunnel on top of it — the previous single-tunnel adapter
// failed closed here and so must this one.
void anUnownedLegBlocksNewInstances()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    auto configuration = adapterConfiguration();
    configuration.instances = 2U;
    WindowsWireGuardNtAdapter adapter(configuration, api, policy);
    const auto created = adapter.create(candidate(), wireGuardPlaintext());
    expect(created.created(), "activation failed");

    policy->releaseSucceeds = false;
    expect(!adapter.destroy(created.handle).succeeded(),
           "failed release was reported as success");
    expect(policy->pendingLuids.size() == 1U &&
               adapter.instances().empty(),
           "the leaked leg fixture is not in the expected state");

    const auto before = events.size();
    const auto blocked = adapter.create(candidate(), wireGuardPlaintext());
    expect(blocked.error == WindowsWireGuardAdapterError::CleanupFailure &&
               events.size() == before,
           "a new instance was built on top of an unowned leg");

    policy->releaseSucceeds = true;
    expect(adapter.recover().succeeded(), "recovery failed");
    expect(adapter.create(candidate(), wireGuardPlaintext()).created(),
           "reconciled state still blocked a new instance");
}

// Deny before allow: every adapter goes down before any permit is withdrawn.
// Asserted as an ordering rather than an exact transcript, because the sweep
// deliberately covers slots this process was not configured for.
[[nodiscard]] bool downBeforeRelease(const std::vector<std::string>& events)
{
    const auto missing = events.size();
    auto lastClose = missing;
    auto firstRollback = missing;
    auto firstRelease = missing;
    for (std::size_t index = 0U; index < events.size(); ++index) {
        if (events[index] == "close") {
            lastClose = index;
        } else if (events[index] == "rollback" && firstRollback == missing) {
            firstRollback = index;
        } else if (events[index] == "release" && firstRelease == missing) {
            firstRelease = index;
        }
    }
    return firstRollback != missing && firstRelease != missing &&
           (lastClose == missing ||
            (lastClose < firstRollback && lastClose < firstRelease));
}

void hashComparisonIgnoresCase()
{
    using devour::agent::isCanonicalSha256;
    using devour::agent::sha256Equals;

    const std::string lower(
        "d2ad6ce25634776f5067fd9d5750a5e3d2add1adde98eb1f56a2df194d0e9cbb");
    std::string upper = lower;
    std::ranges::transform(upper, upper.begin(), [](const char character) {
        return (character >= 'a' && character <= 'f')
            ? static_cast<char>(character - 'a' + 'A')
            : character;
    });

    // The agent hashes files in upper case and the installer writes them in
    // lower. Requiring one spelling meant the agent rejected the configuration
    // its own installer had just written, and -- because the client's image
    // hash is checked the same way -- the client could never have connected to
    // the agent either.
    expect(isCanonicalSha256(lower), "lower case digest must be accepted");
    expect(isCanonicalSha256(upper), "upper case digest must be accepted");
    expect(sha256Equals(lower, upper), "case must not decide equality");
    expect(sha256Equals(upper, lower), "comparison must be symmetric");
    expect(sha256Equals(lower, lower), "a digest must equal itself");

    // What must still be refused.
    std::string different = lower;
    different[0] = different[0] == 'a' ? 'b' : 'a';
    expect(!sha256Equals(lower, different), "different digests must not match");
    expect(!sha256Equals(lower, lower.substr(0, 63)),
           "a truncated digest must not match");
    expect(!isCanonicalSha256(lower.substr(0, 63)),
           "63 characters is not a digest");
    expect(!isCanonicalSha256(lower + "0"), "65 characters is not a digest");
    expect(!isCanonicalSha256(std::string(63, 'a') + "g"),
           "'g' is not a hexadecimal digit");
}

void recoveryOnAMachineWithNoAdapterSucceeds()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    // Every slot reports "there is no such adapter", which is what a machine
    // that has never run this agent looks like. Startup recovery must treat
    // that as nothing to do; reading it as an adapter it failed to clean up
    // stops the service on precisely every first installation.
    api->openStatus = WindowsWireGuardAdapterOpenStatus::NotFound;
    auto policy = std::make_shared<FakePolicy>(events);
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);

    const auto result = adapter.recover();
    expect(result.succeeded(), "recovery on a clean machine must succeed");
    expect(std::ranges::count(events, "down") == 0,
           "nothing should be brought down when nothing is there");
}

void absentRecoveryNeverOpensLibraryAdapterAndUnknownInventoryRefuses()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    api->adapterPresent = false;
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    expect(adapter.recover().succeeded() && events.empty(),
        "absent adapter recovery reached driver open/close operations");
    api->adapterPresent.reset();
    expect(adapter.recover().error == WindowsWireGuardAdapterError::CleanupFailure && events.empty(),
        "unreliable adapter inventory reached driver open or authorized cleanup");
}

void sharedDriverUpgradeRefusesBeforeAdapterOrNetworkMutation()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    api->preflightError = WindowsWireGuardAdapterError::SharedDriverUpgradeRequired;
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    const auto result = adapter.create(candidate(), wireGuardPlaintext());
    expect(result.error == WindowsWireGuardAdapterError::SharedDriverUpgradeRequired && events.empty(),
        "shared driver upgrade refusal created an adapter or mutated network state");
    expect(devour::agent::windowsWireGuardAdapterErrorCode(result.error) == "driver_upgrade_required",
        "shared driver refusal lost its precise public cause");
}

void loadedOldDriverRefusesEvenWhenForeignAdapterIsDown()
{
    for (const bool foreignUp : {false, true}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeApi>(events);
        auto policy = std::make_shared<FakePolicy>(events);
        api->runningDriverVersion = (1U << 16U); // 1.0 remains loaded after MainPC stops.
        api->foreignAdapterUp = foreignUp;
        WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
        const auto result = adapter.create(candidate(), wireGuardPlaintext());
        expect(result.error == WindowsWireGuardAdapterError::SharedDriverUpgradeRequired && events.empty() &&
            api->foreignAdapterUp == foreignUp,
            "old shared driver reached create or altered the foreign adapter after it was stopped");
    }
}

void staleReplacementDebtBlocksRecoveryBeforeNativeSweep()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    api->openStatus = WindowsWireGuardAdapterOpenStatus::Opened;
    auto policy = std::make_shared<FakePolicy>(events);
    policy->replacementDebt = true;
    policy->recoveryNeeded = true;
    policy->pendingLuids = {42U};
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    const auto before = events;
    for (const auto retry : {1U, 2U, 3U}) {
        expect(adapter.recover().error == WindowsWireGuardAdapterError::CleanupFailure &&
                events == before && policy->replacementDebt && policy->recoveryNeeded &&
                policy->pendingLuids == std::vector<std::uint64_t>{42U},
            "stale policy recovery swept replacement native state: " + std::to_string(retry));
    }
}

void replacementConflictRetainsNativeHandlesAcrossCleanupRetries()
{
    for (const bool createFailure : {false, true}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeApi>(events);
        auto policy = std::make_shared<FakePolicy>(events);
        auto configuration = adapterConfiguration();
        configuration.instances = 2U;
        WindowsWireGuardNtAdapter adapter(configuration, api, policy);
        auto handle = devour::agent::InvalidWindowsWireGuardInstanceHandle;
        if (!createFailure) {
            const auto active = adapter.create(candidate(), wireGuardPlaintext());
            expect(active.created(), "replacement cleanup fixture could not activate");
            handle = active.handle;
            events.clear();
        }
        policy->rollbackSucceeds = false;
        policy->afterRollback = [&] { policy->replacementDebt = true; };
        if (createFailure) {
            policy->observeStandbySucceeds = false;
            const auto failed = adapter.createStandby(candidate(), wireGuardPlaintext());
            expect(failed.error == WindowsWireGuardAdapterError::CleanupFailure,
                "create-local replacement conflict did not retain cleanup debt");
            handle = failed.handle;
        } else {
            expect(adapter.destroy(handle).error == WindowsWireGuardAdapterError::CleanupFailure,
                "destroy replacement conflict did not retain cleanup debt");
        }
        expect(handle != devour::agent::InvalidWindowsWireGuardInstanceHandle &&
                policy->replacementDebt && !api->closed &&
                std::ranges::find(events, "down") == events.end() &&
                std::ranges::find(events, "close") == events.end() &&
                std::ranges::find(events, "release") == events.end(),
            "known replacement conflict released the owned native handle or permit");
        for (const auto stop : {2U, 3U}) {
            events.clear();
            expect(adapter.destroy(handle).error == WindowsWireGuardAdapterError::CleanupFailure &&
                    adapter.destroyAll().error == WindowsWireGuardAdapterError::CleanupFailure &&
                    adapter.recover().error == WindowsWireGuardAdapterError::CleanupFailure &&
                    events == std::vector<std::string>{"rollback", "rollback"} && !api->closed &&
                    !policy->pendingLuids.empty(),
                "repeated Stop/recover lost or touched replacement native debt: " +
                    std::to_string(stop));
        }
    }
}

void unrelatedReplacementDebtDoesNotCancelOwnedActiveTeardown()
{
    for (const bool createFailure : {false, true}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeApi>(events);
        auto policy = std::make_shared<FakePolicy>(events);
        auto configuration = adapterConfiguration();
        configuration.instances = 2U;
        WindowsWireGuardNtAdapter adapter(configuration, api, policy);
        const auto recordOtherReplacement = [&] {
            policy->replacementLuids = {43U};
            policy->pendingLuids.push_back(43U);
            policy->recoveryNeeded = true;
        };
        auto handle = devour::agent::InvalidWindowsWireGuardInstanceHandle;
        if (!createFailure) {
            const auto active = adapter.create(candidate(), wireGuardPlaintext());
            expect(active.created(), "unrelated-debt fixture could not activate");
            handle = active.handle;
            recordOtherReplacement();
            events.clear();
        } else {
            policy->afterPrepareStandby = recordOtherReplacement;
            policy->observeStandbySucceeds = false;
        }
        policy->rollbackSucceeds = false; // Ordinary cleanup failure of LUID 42.
        if (createFailure) {
            const auto failed = adapter.createStandby(candidate(), wireGuardPlaintext());
            expect(failed.error == WindowsWireGuardAdapterError::CleanupFailure,
                "unrelated-debt create failure lost ordinary cleanup debt");
            handle = failed.handle;
        } else {
            expect(adapter.destroy(handle).error == WindowsWireGuardAdapterError::CleanupFailure,
                "unrelated-debt ordinary rollback failure was hidden");
        }
        expect(handle != devour::agent::InvalidWindowsWireGuardInstanceHandle && api->closed &&
                std::ranges::count(events, "down") == 1 &&
                std::ranges::count(events, "close") == 1 &&
                std::ranges::count(events, "release") == 1 &&
                policy->hasReplacementDebt(43U) && !policy->hasReplacementDebt(42U) &&
                policy->pendingLuids == std::vector<std::uint64_t>{43U},
            "another leg's replacement debt canceled this owned native teardown or was forgotten");
    }
}

void recoveryBringsAdaptersDownBeforeReleasingPermits()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    api->openStatus = WindowsWireGuardAdapterOpenStatus::Opened;
    auto policy = std::make_shared<FakePolicy>(events);
    policy->recoveryNeeded = true;
    policy->pendingLuids.push_back(42U);
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    expect(adapter.recover().succeeded(), "recovery failed");
    expect(downBeforeRelease(events),
           "recovered adapter cleanup order changed");
    // A previous run may have been configured for more instances than this
    // one. Sweeping only the configured slots would leave those adapters up
    // while their permits were revoked underneath them.
    expect(std::ranges::count(events, "down") ==
               static_cast<std::ptrdiff_t>(
                   devour::agent::MaximumWireGuardAdapterSlots),
           "recovery did not sweep the whole slot name space");
    expect(!policy->recoveryNeeded && policy->pendingLuids.empty(),
           "successful recovery retained pending state");
}

void recoveryCoversEverySlotAndLeg()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    api->openStatus = WindowsWireGuardAdapterOpenStatus::Opened;
    auto policy = std::make_shared<FakePolicy>(events);
    policy->recoveryNeeded = true;
    policy->pendingLuids = {42U, 43U};
    auto configuration = adapterConfiguration();
    configuration.instances = 2U;
    WindowsWireGuardNtAdapter adapter(configuration, api, policy);
    expect(adapter.recover().succeeded(), "multi-leg recovery failed");
    expect(downBeforeRelease(events) &&
               std::ranges::count(events, "release") == 2,
           "multi-leg recovery skipped a slot or a leg");
    expect(policy->pendingLuids.empty(),
           "multi-leg recovery left a leg outstanding");
}

// A previous run configured for two instances leaves two adapters and two
// legs. This run is configured for one. Its recovery must still bring the
// second adapter down before withdrawing its permits — revoking a permit from
// an interface that is still up inverts the one ordering that keeps the
// handover leak-safe.
void recoveryCoversSlotsBeyondTheConfiguredCapacity()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    api->openStatus = WindowsWireGuardAdapterOpenStatus::Opened;
    auto policy = std::make_shared<FakePolicy>(events);
    policy->recoveryNeeded = true;
    policy->pendingLuids = {42U, 43U};
    auto configuration = adapterConfiguration();
    configuration.instances = 1U;
    WindowsWireGuardNtAdapter adapter(configuration, api, policy);
    expect(adapter.recover().succeeded(), "narrowed-capacity recovery failed");
    expect(downBeforeRelease(events),
           "a permit was withdrawn before its adapter was down");
    expect(std::ranges::count(events, "down") >
               static_cast<std::ptrdiff_t>(configuration.instances),
           "recovery swept only the slots this build was configured for");
    expect(policy->pendingLuids.empty(),
           "narrowed-capacity recovery left a leg outstanding");
}

void missingRecoveredAdapterStillReleasesNetworkState()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    policy->recoveryNeeded = true;
    policy->pendingLuids.push_back(42U);
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    expect(adapter.recover().succeeded(), "missing-adapter recovery failed");
    expect(std::ranges::count(events, "open") ==
                   static_cast<std::ptrdiff_t>(
                       devour::agent::MaximumWireGuardAdapterSlots) &&
               std::ranges::find(events, "down") == events.end() &&
               events.back() == "release",
           "missing adapter did not preserve cleanup order");
}

void unsafeRecoveredAdapterRetainsGuard()
{
    for (const bool openFails : {true, false}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeApi>(events);
        api->openStatus = openFails
                              ? WindowsWireGuardAdapterOpenStatus::Failure
                              : WindowsWireGuardAdapterOpenStatus::Opened;
        api->downSucceeds = openFails;
        auto policy = std::make_shared<FakePolicy>(events);
        policy->recoveryNeeded = true;
        policy->pendingLuids.push_back(42U);
        WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
        const auto result = adapter.recover();
        expect(result.error == WindowsWireGuardAdapterError::CleanupFailure &&
                   policy->recoveryNeeded &&
                   std::ranges::find(events, "release") == events.end(),
               "unsafe recovered adapter released the guard");
    }
}

void libraryConfigurationIsStrictAndReadOnly()
{
    TemporaryDirectory temporary;
    const auto dll = temporary.path() / L"wireguard.dll";
    {
        std::ofstream output(dll, std::ios::binary);
        output << "not-a-real-dll";
    }
    const auto digest = devour::agent::fileSha256(dll);
    expect(digest.has_value(), "unable to hash fixture");
    const devour::agent::WindowsWireGuardNtLibraryConfiguration valid{
        .dllPath = dll,
        .expectedSha256 = *digest,
    };
    expect(devour::agent::isValidWindowsWireGuardNtLibraryConfiguration(valid),
           "valid pinned library fixture was rejected");

    auto wrongHash = valid;
    wrongHash.expectedSha256.front() =
        wrongHash.expectedSha256.front() == '0' ? '1' : '0';
    expect(!devour::agent::isValidWindowsWireGuardNtLibraryConfiguration(
               wrongHash),
           "wrong library hash was accepted");

    auto wrongName = valid;
    wrongName.dllPath = wrongName.dllPath.parent_path() / L"other.dll";
    expect(!devour::agent::isValidWindowsWireGuardNtLibraryConfiguration(
               wrongName),
           "wrong library filename was accepted");

    auto relative = valid;
    relative.dllPath = L"wireguard.dll";
    expect(
        !devour::agent::isValidWindowsWireGuardNtLibraryConfiguration(relative),
        "relative library path was accepted");
}

void adapterDiagnosticCategoriesAreNumericAndBounded()
{
    using devour::agent::windowsWireGuardAdapterDiagnosticCode;
    expect(windowsWireGuardAdapterDiagnosticCode("") == 0U &&
               windowsWireGuardAdapterDiagnosticCode("none") == 0U,
           "empty native error should be success");
    expect(windowsWireGuardAdapterDiagnosticCode("network_guard_failure") == 7U &&
               windowsWireGuardAdapterDiagnosticCode("observation_failure") == 10U &&
               windowsWireGuardAdapterDiagnosticCode("cleanup_failure") == 11U,
           "native failure stage disappeared from diagnostics");
    expect(windowsWireGuardAdapterDiagnosticCode("engine_start_failure") == 14U &&
        windowsWireGuardAdapterDiagnosticCode("driver_upgrade_required") == 15U &&
        windowsWireGuardAdapterDiagnosticCode("userspace_retirement_debt") == 27U,
        "append-only runtime and driver diagnostic categories disappeared");
    expect(windowsWireGuardAdapterDiagnosticCode("synthetic-sensitive-native-detail") == 65535U &&
               windowsWireGuardAdapterDiagnosticCode("unknown") == 65535U,
           "unrecognised native detail should map to the fixed unknown category");
}

void nativeWireGuardAdmitsOnlyProvenIsolatedUserspaceRows()
{
    using namespace devour::agent;
    enum class Kind { EndpointOnly, DetachedPayload, LivePayload, UnpreparedStandby,
        UnrelatedPayload, UnreadableJournal, ForeignGeneration, Recovered };
    for (const auto kind : {Kind::EndpointOnly, Kind::DetachedPayload, Kind::LivePayload,
             Kind::UnpreparedStandby, Kind::UnrelatedPayload, Kind::UnreadableJournal,
             Kind::ForeignGeneration, Kind::Recovered}) {
        std::vector<std::string> events;
        const auto api = std::make_shared<FakeApi>(events);
        const auto networkApi = std::make_shared<IsolationNetworkApi>();
        const auto journal = std::make_shared<IsolationJournal>();
        auto policy = std::make_shared<WindowsWireGuardNetworkPolicy>(networkApi, journal);
        auto parsed = parseWireGuardConfigurationV1(wireGuardPlaintext());
        expect(parsed.parsed(), "isolated userspace fixture configuration invalid");
        const auto& profile = *parsed.configuration;
        const auto lease = windowsUserspaceSlotIdentity(
            ProtocolEngineKind::Hysteria2, WindowsUserspaceSlot::Primary).endpointLeaseKey;
        expect(policy->prepareUserspaceEndpointLease(lease, profile.peer.endpoint, false, {}),
            "isolated userspace endpoint fixture failed");
        if (kind == Kind::DetachedPayload || kind == Kind::LivePayload || kind == Kind::UnpreparedStandby) {
            expect(policy->prepareUserspaceStandby(1001U, profile, lease), "isolated payload prepare failed");
            if (kind != Kind::UnpreparedStandby)
                expect(policy->promoteStandbyAdoptingAddresses(1001U, profile), "isolated payload promotion failed");
            if (kind == Kind::DetachedPayload)
                expect(policy->prepareUserspaceAdapterRetirement(1001U), "isolated payload retirement failed");
        }
        if (kind == Kind::UnrelatedPayload)
            expect(policy->prepare(2001U, profile), "unrelated payload fixture failed");
        if (kind == Kind::UnreadableJournal) journal->unreadable = true;
        if (kind == Kind::ForeignGeneration) ++journal->records.front().plan.endpoint.port;
        if (kind == Kind::Recovered) policy = std::make_shared<WindowsWireGuardNetworkPolicy>(networkApi, journal);
        auto configuration = adapterConfiguration(); configuration.instances = 2U;
        WindowsWireGuardNtAdapter adapter(configuration, api, policy);
        const auto active = adapter.create(candidate(), wireGuardPlaintext());
        if (kind != Kind::EndpointOnly && kind != Kind::DetachedPayload) {
            expect(active.error == WindowsWireGuardAdapterError::CleanupFailure && events.empty(),
                "native WG skipped live, unknown, unreadable, replaced or recovered network debt");
            continue;
        }
        expect(active.created(), "known inert userspace debt blocked initial native WG");
        auto reserveCandidate = candidate(); reserveCandidate.id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
        const auto reserve = adapter.createStandby(reserveCandidate, wireGuardPlaintext(0x44U));
        expect(reserve.created(), "known inert userspace debt blocked WG reserve beside live WG");
        expect(std::ranges::any_of(journal->records, [](const auto& record) {
            return record.plan.role == WindowsWireGuardNetworkPlanRole::Standby && record.plan.endpointOnly &&
                record.routeCreationReceipts.has_value() && record.addressesAdded.empty() &&
                record.routesAdded.empty() && !record.dnsChanged && !record.committed;
        }), "WG reserve published payload state or lacked endpoint ownership");
        const auto pending = policy->pendingInterfaceLuids();
        expect(std::ranges::find(pending, lease) != pending.end() &&
            (kind != Kind::DetachedPayload || std::ranges::find(pending, 1001U) != pending.end()),
            "native WG admission erased or took ownership of userspace retirement debt");
        const auto reserveDestroyed = adapter.destroy(reserve.handle);
        expect(reserveDestroyed.succeeded(), "native WG reserve teardown failed beside isolated userspace debt: " +
            std::string(windowsWireGuardAdapterErrorCode(reserveDestroyed.error)));
        const auto activeDestroyed = adapter.destroy(active.handle);
        expect(activeDestroyed.succeeded(), "native WG active teardown failed beside isolated userspace debt: " +
            std::string(windowsWireGuardAdapterErrorCode(activeDestroyed.error)));
        const auto remaining = policy->pendingInterfaceLuids();
        expect(std::ranges::find(remaining, lease) != remaining.end(),
            "native WG teardown removed another engine's endpoint lease");
    }
}

void foreignWireGuardUsesNativeDriverIdentityNotItsAlias()
{
    using devour::agent::windowsWireGuardNtDriverIdentity;
    expect(windowsWireGuardNtDriverIdentity(L"WireGuard", L"WireGuard") &&
        windowsWireGuardNtDriverIdentity(L"wireguard", L"root\\WIREGUARD"),
        "renaming a real WireGuard adapter to MainPC hid its shared driver");
    expect(!windowsWireGuardNtDriverIdentity(L"tap0901", L"WireGuard") &&
        !windowsWireGuardNtDriverIdentity(L"WireGuard", L"Wintun") &&
        !windowsWireGuardNtDriverIdentity(L"", L"WireGuard"),
        "a friendly name or unrelated driver gained WireGuard native identity");
}

void boundedNativeOperationRetainsLateCleanupAuthority()
{
    std::promise<void> release;
    const auto permitted = release.get_future().share();
    auto cleaned = std::make_shared<std::promise<unsigned>>();
    auto finalized = std::make_shared<std::promise<bool>>();
    auto workerId = std::make_shared<std::thread::id>();
    auto cleanupDone = cleaned->get_future();
    auto finalizeDone = finalized->get_future();
    const auto value = devour::agent::detail::runWindowsBoundedNativeOperation<unsigned>(
        [permitted, workerId] { *workerId = std::this_thread::get_id(); permitted.wait(); return 41U; },
        [cleaned](const auto late) { cleaned->set_value(late); }, std::chrono::milliseconds(5),
        [finalized, workerId] { finalized->set_value(*workerId == std::this_thread::get_id()); });
    expect(!value, "a blocked native worker did not return at its caller deadline");
    release.set_value();
    expect(cleanupDone.wait_for(std::chrono::seconds(2)) == std::future_status::ready &&
        cleanupDone.get() == 41U, "timed-out native work lost its late exact-handle cleanup");
    expect(finalizeDone.wait_for(std::chrono::seconds(2)) == std::future_status::ready && finalizeDone.get(),
        "a native mutex lease was finalized on a different thread from its worker");
    const auto immediate = devour::agent::detail::runWindowsBoundedNativeOperation<unsigned>(
        [] { return 7U; }, [](unsigned) { throw std::runtime_error("unexpected cleanup"); },
        std::chrono::seconds(2));
    expect(immediate && *immediate == 7U, "an in-budget native result was discarded");
}

void userspaceProcessOwnershipIsPerSlot()
{
    using namespace devour::agent;
    const auto& primary = windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, WindowsUserspaceSlot::Primary);
    const auto& reserve = windowsUserspaceSlotIdentity(ProtocolEngineKind::Hysteria2, WindowsUserspaceSlot::Reserve);
    expect(!windowsUserspaceProcessSlotIndependent(primary, 1U) &&
        windowsUserspaceProcessSlotIndependent(reserve, 1U) &&
        windowsUserspaceProcessSlotIndependent(primary, 2U),
        "an active owned primary prevented retirement of an independent reserve");
    expect(!windowsUserspaceProcessSlotIndependent(primary, 0U) &&
        !windowsUserspaceProcessSlotIndependent(primary, std::nullopt) &&
        !windowsUserspaceProcessSlotIndependent(primary, 5U),
        "unknown/foreign process inventory became slot retirement authority");
    using Clock = std::chrono::steady_clock;
    auto now = Clock::time_point{};
    unsigned observations = 0U;
    expect(detail::waitForWindowsNetworkAdapterReadiness([&]() -> std::optional<bool> {
        // A transient SCM enumeration error is busy rather than fatal.
        return ++observations >= 3U;
    }, [&] { return now; }, [&](const auto delay) { now += delay; }, std::chrono::seconds(2)) &&
        observations == 3U && now == Clock::time_point{} + std::chrono::milliseconds(100),
        "transient SCM inventory failed before its bounded retry");
}

void nativeDeadlineHasSpecificCodeAndRetainsCleanupDebt()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    api->createSucceeds = false;
    api->creationError = WindowsWireGuardAdapterError::AdapterOperationTimedOut;
    expect(adapter.create(candidate(), wireGuardPlaintext()).error ==
        WindowsWireGuardAdapterError::AdapterOperationTimedOut,
        "a timed-out WireGuard native create lost its exact failure code");
    api->createSucceeds = true;
    api->creationError = WindowsWireGuardAdapterError::None;
    const auto active = adapter.create(candidate(), wireGuardPlaintext());
    expect(active.created(), "native timeout cleanup fixture did not create an active leg");
    api->nativePending = true;
    policy->releaseSucceeds = false;
    expect(adapter.destroy(active.handle).error == WindowsWireGuardAdapterError::AdapterOperationTimedOut &&
        adapter.recover().error == WindowsWireGuardAdapterError::AdapterOperationTimedOut,
        "a timed-out close lost unresolved network cleanup debt or allowed concurrent recovery");
    api->nativePending = false;
    policy->releaseSucceeds = true;
    expect(adapter.destroy(active.handle).succeeded(), "completed native close debt was not recoverable");
}

void timedOutCreateIsSettledOnlyAfterItsLateResultIsGone()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    api->createSucceeds = false;
    api->creationError = WindowsWireGuardAdapterError::AdapterOperationTimedOut;
    expect(!adapter.create(candidate(), wireGuardPlaintext()).created(), "late create fixture unexpectedly succeeded");
    api->nativePending = true;
    api->adapterPresent = false;
    expect(!adapter.abandonedCreationSettled(), "a create still running in the driver was reported as finished");
    api->nativePending = false;
    api->adapterPresent = true;
    expect(!adapter.abandonedCreationSettled(), "a late adapter that is still present was reported as removed");
    api->adapterPresent.reset();
    expect(!adapter.abandonedCreationSettled(), "an unreadable adapter list was taken for proof");
    api->adapterPresent = false;
    expect(adapter.abandonedCreationSettled(), "a finished and removed create kept its slot forever");
    policy->pendingLuids.push_back(77U);
    expect(!adapter.abandonedCreationSettled(), "unowned network cleanup was ignored");
}

void aLateNativeCloseDoesNotRetainCompletedNetworkTeardown()
{
    std::vector<std::string> events;
    auto api = std::make_shared<FakeApi>(events);
    auto policy = std::make_shared<FakePolicy>(events);
    WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
    const auto active = adapter.create(candidate(), wireGuardPlaintext());
    expect(active.created(), "late close fixture did not create a live leg");
    api->closeLeavesNativePending = true;
    expect(adapter.destroy(active.handle).succeeded(),
        "a late exact-handle close turned completed network teardown into a failed Stop");
    expect(policy->pendingLuids.empty() && adapter.instances().empty() &&
        std::ranges::count(events, "release") == 1 &&
        adapter.destroy(active.handle).succeeded() && adapter.recover().succeeded(),
        "a late close retained network protection or rejected a repeated Stop");
    const auto createsBeforeRetry = std::ranges::count(events, "create");
    expect(adapter.create(candidate(), wireGuardPlaintext()).error ==
            WindowsWireGuardAdapterError::AdapterOperationTimedOut &&
        std::ranges::count(events, "create") == createsBeforeRetry,
        "a new Start reused a slot whose exact native close was still pending");

    // The native worker owns the old exact handle until PnP completes. A later
    // Start may reuse the slot once that separate operation has settled.
    api->closeLeavesNativePending = false;
    api->nativePending = false;
    const auto restarted = adapter.create(candidate(), wireGuardPlaintext());
    expect(restarted.created() && adapter.destroy(restarted.handle).succeeded(),
        "the completed native close permanently consumed a tunnel slot");
}

void aLateNativeDownReleasesOnlyAfterCompleteRouteRollback()
{
    for (const bool rollbackSucceeds : {true, false}) {
        std::vector<std::string> events;
        auto api = std::make_shared<FakeApi>(events);
        auto policy = std::make_shared<FakePolicy>(events);
        WindowsWireGuardNtAdapter adapter(adapterConfiguration(), api, policy);
        const auto active = adapter.create(candidate(), wireGuardPlaintext());
        expect(active.created(), "late DOWN fixture did not create a live leg");
        api->downLeavesNativePending = true;
        policy->rollbackSucceeds = rollbackSucceeds;
        const auto stopped = adapter.destroy(active.handle);
        if (!rollbackSucceeds) {
            expect(!stopped.succeeded() && !policy->pendingLuids.empty() &&
                std::ranges::find(events, "release") == events.end(),
                "late DOWN retired an exemption while tunnel routes still remained");
            policy->rollbackSucceeds = true;
            api->downLeavesNativePending = false;
            api->nativePending = false;
            expect(adapter.destroy(active.handle).succeeded(),
                "late DOWN network debt was not retriable after rollback recovered");
            continue;
        }
        expect(stopped.succeeded() && policy->pendingLuids.empty() &&
            adapter.destroy(active.handle).succeeded() && adapter.recover().succeeded(),
            "an overdue exact-handle DOWN retained completed network teardown or rejected Stop");
        const auto createsBeforeRetry = std::ranges::count(events, "create");
        expect(adapter.create(candidate(), wireGuardPlaintext()).error ==
                WindowsWireGuardAdapterError::AdapterOperationTimedOut &&
            std::ranges::count(events, "create") == createsBeforeRetry,
            "a pending native DOWN allowed conflicting slot reuse");
        api->downLeavesNativePending = false;
        api->nativePending = false;
        api->pendingDownHandle = nullptr;
        const auto restarted = adapter.create(candidate(), wireGuardPlaintext());
        expect(restarted.created() && adapter.destroy(restarted.handle).succeeded(),
            "a settled native DOWN required agent restart before Start");
    }
}

void nativeCloseWaitsForTheExactDownEvenBeforeItsLeaseStarts()
{
    const auto completion = std::make_shared<devour::agent::detail::WindowsNativeOperationCompletion>();
    std::promise<void> allowNativeDown;
    const auto permitted = allowNativeDown.get_future().share();
    const auto down = devour::agent::detail::runWindowsBoundedNativeOperation<bool>(
        [permitted] { permitted.wait(); return true; }, [](const bool) {},
        std::chrono::milliseconds(5), [completion] { completion->finish(); });
    const auto closed = std::make_shared<std::promise<bool>>();
    auto closeCompleted = closed->get_future();
    auto closeCaller = std::async(std::launch::async, [completion, closed] {
        return devour::agent::detail::runWindowsBoundedNativeOperationAfter<bool>(
            completion, [] { return true; },
            [closed](const bool value) { closed->set_value(value); }, std::chrono::seconds(2));
    });
    const bool callerReturnedBeforeDown = closeCaller.wait_for(std::chrono::milliseconds(500)) ==
        std::future_status::ready;
    const bool closeWaited = closeCompleted.wait_for(std::chrono::milliseconds(20)) == std::future_status::timeout;
    allowNativeDown.set_value();
    expect(!down && callerReturnedBeforeDown && !closeCaller.get() && closeWaited &&
        closeCompleted.wait_for(std::chrono::seconds(2)) == std::future_status::ready && closeCompleted.get() &&
        completion->completed(),
        "native close waited twice in foreground or overtook its timed-out exact-handle DOWN");
}

} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"driver identity ignores adapter alias", foreignWireGuardUsesNativeDriverIdentityNotItsAlias},
        {"native PnP deadline retains late cleanup", boundedNativeOperationRetainsLateCleanupAuthority},
        {"userspace process liveness per slot", userspaceProcessOwnershipIsPerSlot},
        {"native timeout code and retained debt", nativeDeadlineHasSpecificCodeAndRetainsCleanupDebt},
        {"timed-out create is settled only after its late result is gone", timedOutCreateIsSettledOnlyAfterItsLateResultIsGone},
        {"late native close releases completed network teardown", aLateNativeCloseDoesNotRetainCompletedNetworkTeardown},
        {"late native DOWN releases only after route rollback", aLateNativeDownReleasesOnlyAfterCompleteRouteRollback},
        {"native close waits for exact DOWN", nativeCloseWaitsForTheExactDownEvenBeforeItsLeaseStarts},
        {"native WG isolated userspace policy boundary", nativeWireGuardAdmitsOnlyProvenIsolatedUserspaceRows},
        {"executable policy refuses native WG start before mutation", executablePolicyRefusesNativeAdapterStart},
        {"native packing", nativePackingContainsExactSecrets},
        {"statistics parser", statisticsParserEnforcesPinnedAbi},
        {"native health", nativeHealthIsFreshBoundedAndFailClosed},
        {"active health refuses endpoint-only or suspended projection", activeHealthRejectsEndpointOnlyOrSuspendedPolicyProjection},
        {"unavailable peer statistics retain same-instance counters", unavailablePeerStatisticsRetainOnlySameInstanceCounters},
        {"promoted statistics keep exact native slot and keepalive", promotedStatisticsKeepTheirExactNativeSlotAndKeepalive},
        {"standby lifecycle", standbyLifecycleUsesEndpointOnlyPolicyAndFreshHandshake},
        {"durable role observe failure", durableRoleTransitionSurvivesObservationFailure},
        {"standby readiness after Up is mandatory", standbyReadinessRunsAfterUpAndFailureNeverPublishesHandle},
        {"partial suspend same-identity restoration",
         failedPartialSuspendCanReconcileTheSameActiveIdentity},
        {"nonblocking standby create", standbyCreationDoesNotBlockActiveHealthOrStop},
        {"canceled standby cleanup debt", canceledStandbyCreateRetainsCleanupDebt},
        {"recover in-flight create", recoveryCancelsButDoesNotClearInFlightCreate},
        {"failed create cleanup debt", failedCreateCleanupIsQuarantinedUntilReleaseSucceeds},
        {"guarded lifecycle", lifecycleOrderingIsGuarded},
        {"invalid configuration", invalidConfigurationNeverTouchesBackend},
        {
            "fresh hostname resolution",
            hostnameEndpointIsResolvedFreshBeforeMutation,
        },
        {"WWAN/PPP active hostname with unavailable standby underlay",
         wwanAndPppActiveHostnameSurviveUnavailableStandbyUnderlay},
        {
            "hostname resolution failure",
            hostnameResolutionFailsBeforeMutation,
        },
        {"backend unavailable", backendUnavailableFailsBeforeMutation},
        {
            "configuration cleanup",
            configurationFailureCleansUpUnderGuardContract,
        },
        {"post-up cleanup", commitAndObservationFailuresCleanUp},
        {"cleanup failure", cleanupFailureOverridesSuccess},
        {"retained permits", permitsSurviveAnInterfaceThatWouldNotGoDown},
        {"capacity returned", recoveryReturnsTheWholeCapacity},
        {"no backend", recoveryWithoutABackendWithdrawsNothing},
        {"duplicate activation", duplicateActivationIsRejected},
        {"two instances", twoInstancesCoexistAndAreAddressedSeparately},
        {"instance identity", instanceIdentityIsDerivedFromThePin},
        {"slot name space", aBaseNameThatCannotCarryEverySlotIsRefused},
        {"activation journal gate", activationRequiresHealthyCleanJournal},
        {"held leg", aHeldLegDoesNotBlockTheNextOne},
        {"unowned leg", anUnownedLegBlocksNewInstances},
        {"digest case", hashComparisonIgnoresCase},
        {"clean machine recovery", recoveryOnAMachineWithNoAdapterSucceeds},
        {"absent recovery avoids driver open", absentRecoveryNeverOpensLibraryAdapterAndUnknownInventoryRefuses},
        {"shared driver upgrade preflight", sharedDriverUpgradeRefusesBeforeAdapterOrNetworkMutation},
        {"old loaded driver with down foreign adapter", loadedOldDriverRefusesEvenWhenForeignAdapterIsDown},
        {"replacement debt blocks stale recovery",
         staleReplacementDebtBlocksRecoveryBeforeNativeSweep},
        {"replacement conflict retains native handles across cleanup retries",
         replacementConflictRetainsNativeHandlesAcrossCleanupRetries},
        {"unrelated replacement debt preserves owned active teardown",
         unrelatedReplacementDebtDoesNotCancelOwnedActiveTeardown},
        {"restart adapter", recoveryBringsAdaptersDownBeforeReleasingPermits},
        {"restart every slot", recoveryCoversEverySlotAndLeg},
        {
            "restart beyond capacity",
            recoveryCoversSlotsBeyondTheConfiguredCapacity,
        },
        {
            "missing restart adapter",
            missingRecoveredAdapterStillReleasesNetworkState,
        },
        {"unsafe restart adapter", unsafeRecoveredAdapterRetainsGuard},
        {"library configuration", libraryConfigurationIsStrictAndReadOnly},
        {"bounded adapter diagnostics", adapterDiagnosticCategoriesAreNumericAndBounded},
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
