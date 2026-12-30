#include "agent/windows/WindowsAgentManagedAwgRuntime.h"

#ifdef _WIN32

#include "ManagedAwgTestFixtures.h"
#include "agent/windows/WindowsProcessIdentity.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"
#include "agent/windows/WindowsWireGuardNetworkPolicy.h"
#include "diagnostics/DiagnosticLog.h"
#include <nlohmann/json.hpp>

#define NOMINMAX
#include <windows.h>

#include <array>
#include <algorithm>
#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <fstream>
#include <iostream>
#include <memory>
#include <map>
#include <optional>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::agent {
class DiagnosticActorTestFixture final {
public:
    [[nodiscard]] static AuthenticatedDiagnosticActor make(
        const std::shared_ptr<const IDiagnosticActorLifetime>& lifetime)
    {
        AuthenticatedDiagnosticActor::OwnerKey owner{};
        AuthenticatedDiagnosticActor::OwnerKey principal{};
        AuthenticatedDiagnosticActor::OwnerKey logon{};
        owner.fill(0x31U);
        principal.fill(0x42U);
        logon.fill(0x53U);
        return AuthenticatedDiagnosticActor(owner, 7U, lifetime, principal, logon);
    }
};
} // namespace devour::agent

namespace {
namespace profile = devour::profile;
namespace traffic = devour::traffic;
using namespace devour::agent;
using namespace managed_awg_fixture;

constexpr std::string_view CandidateId = "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";

struct Lifetime final : IDiagnosticActorLifetime {
    [[nodiscard]] bool alive() const noexcept override { return live; }
    bool live{true};
};

[[nodiscard]] std::filesystem::path currentExecutable()
{
    std::vector<wchar_t> buffer(32768U);
    const DWORD size = GetModuleFileNameW(nullptr, buffer.data(), static_cast<DWORD>(buffer.size()));
    if (size == 0U || size >= buffer.size()) throw std::runtime_error("unable to resolve current executable");
    return std::filesystem::path(std::wstring(buffer.data(), size));
}
[[nodiscard]] profile::SecretBytes secret(std::string_view text)
{
    return profile::SecretBytes(std::vector<std::uint8_t>(text.begin(), text.end()));
}

[[nodiscard]] AgentProfileCandidate candidate()
{
    return {.id = std::string(CandidateId), .protocol = "amneziawg", .encryptedConfiguration = secret("sealed-candidate")};
}

[[nodiscard]] WireGuardConfiguration wireGuard()
{
    WireGuardConfiguration config;
    config.interfaceConfiguration.addresses = {p4(10, 8, 0, 2, 32)};
    config.interfaceConfiguration.dnsServers = {v4(10, 8, 0, 1)};
    config.interfaceConfiguration.mtu = 1420;
    config.peer.endpoint = {.address = v4(93, 184, 216, 34), .port = 51820};
    config.peer.allowedNetworks = {p4(0, 0, 0, 0, 0)};
    return config;
}

class FakeRuntimeStore final : public IWindowsAmneziaWireGuardRuntimeStore {
public:
    [[nodiscard]] WindowsAmneziaWireGuardRuntimeStoreError save(profile::SecretBytes quick) override
    {
        ++saveCalls;
        saved.assign(quick.bytes().begin(), quick.bytes().end());
        return saveError;
    }

    [[nodiscard]] WindowsAmneziaWireGuardRuntimeStoreLoad load() override
    {
        return saved.empty() ? WindowsAmneziaWireGuardRuntimeStoreLoad{.error = WindowsAmneziaWireGuardRuntimeStoreError::NotFound}
                             : WindowsAmneziaWireGuardRuntimeStoreLoad{.quickConfiguration = secret("loaded")};
    }

    [[nodiscard]] WindowsAmneziaWireGuardRuntimeStoreError clear() noexcept override
    {
        ++clearCalls;
        if (clearError == WindowsAmneziaWireGuardRuntimeStoreError::None) saved.clear();
        return clearError;
    }

    [[nodiscard]] std::optional<std::string> protectedCipherDigest() noexcept override
    {
        return saved.empty() ? std::nullopt : std::optional<std::string>{managed_awg_fixture::h('E')};
    }

    [[nodiscard]] std::optional<bool> protectedRecordExists() noexcept override { return !saved.empty(); }

    WindowsAmneziaWireGuardRuntimeStoreError saveError{WindowsAmneziaWireGuardRuntimeStoreError::None};
    WindowsAmneziaWireGuardRuntimeStoreError clearError{WindowsAmneziaWireGuardRuntimeStoreError::None};
    std::size_t saveCalls{0U};
    std::size_t clearCalls{0U};
    std::vector<std::uint8_t> saved;
};

class FakeRuntimeApi final : public IWindowsAmneziaWireGuardRuntimeApi {
public:
    [[nodiscard]] std::optional<bool> serviceIdle(std::wstring_view) noexcept override { return serviceIdleValue; }

    [[nodiscard]] bool ensureService(std::wstring_view, const std::filesystem::path&, std::string_view) noexcept override
    {
        ++ensureCalls;
        return ensureResult;
    }

    [[nodiscard]] bool startService(std::wstring_view, std::chrono::milliseconds) noexcept override
    {
        ++startCalls;
        return startResult;
    }

    [[nodiscard]] bool stopService(std::wstring_view, std::chrono::milliseconds) noexcept override
    {
        ++stopCalls;
        if (helperLife) helperLife->live = false;
        if (onStop) onStop();
        return stopResult;
    }

    [[nodiscard]] WindowsAmneziaWireGuardNativeObservation observe(std::wstring_view, std::chrono::seconds) noexcept override
    {
        ++observeCalls;
        return observation;
    }

    bool ensureResult{true};
    bool startResult{true};
    bool stopResult{true};
    std::optional<bool> serviceIdleValue{true};
    std::size_t ensureCalls{0U};
    std::size_t startCalls{0U};
    std::size_t stopCalls{0U};
    std::size_t observeCalls{0U};
    WindowsAmneziaWireGuardNativeObservation observation{};
    std::shared_ptr<Lifetime> helperLife;
    std::function<void()> onStop;
};

class FakeWfpNative final : public IWindowsWfpNativeApi {
public:
    [[nodiscard]] bool reconcileAtomically(const WindowsWfpGuardDesiredState& desired, bool createIfAbsent = true) noexcept override
    {
        ++reconcileCalls;
        createFlags.push_back(createIfAbsent);
        states.push_back(desired);
        if (!reconcileResult) windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(2901), nativeStatus);
        return reconcileResult;
    }

    [[nodiscard]] bool observeExactly(const WindowsWfpGuardDesiredState& desired) noexcept override
    {
        ++observeCalls;
        observedStates.push_back(desired);
        return observeResult;
    }

    [[nodiscard]] bool disableGlobally() noexcept override
    {
        ++disableCalls;
        if (disableResult) states.clear();
        return disableResult;
    }

    [[nodiscard]] bool removeOwnedPolicy() noexcept override { return false; }
    [[nodiscard]] bool removeOwnedGlobalBlocks() noexcept override {
        ++openGlobalCalls;
        if (!openResult) return false;
        if (!states.empty()) {
            states.back().globalGuardEnabled = false;
            std::erase_if(states.back().filters, [](const auto& filter) {
                return filter.role == WindowsWfpGuardFilterRole::BlockIpv4 ||
                    filter.role == WindowsWfpGuardFilterRole::BlockIpv6;
            });
        }
        return true;
    }
    [[nodiscard]] bool observeOwnedGlobalBlocksAbsent() noexcept override {
        return openResult && (states.empty() || std::ranges::none_of(states.back().filters, [](const auto& filter) {
            return filter.role == WindowsWfpGuardFilterRole::BlockIpv4 || filter.role == WindowsWfpGuardFilterRole::BlockIpv6;
        }));
    }
    [[nodiscard]] bool removeOwnedBlocks() noexcept override {
        if (!openResult) return false;
        if (!states.empty()) std::erase_if(states.back().filters, [](const auto& filter) {
            return filter.action == WindowsWfpGuardAction::Block;
        });
        return true;
    }
    [[nodiscard]] bool observeOwnedBlocksAbsent() noexcept override {
        return openResult ? states.empty() || std::ranges::none_of(states.back().filters, [](const auto& filter) {
            return filter.action == WindowsWfpGuardAction::Block;
        }) : IWindowsWfpNativeApi::observeOwnedBlocksAbsent();
    }
    [[nodiscard]] bool reconcileTunnelDnsProtection(std::span<const WindowsWfpGuardTunnel> value) noexcept override {
        dnsTunnels.assign(value.begin(), value.end()); return true;
    }
    [[nodiscard]] bool observeTunnelDnsProtection(std::span<const WindowsWfpGuardTunnel> value) noexcept override {
        return std::ranges::equal(dnsTunnels, value);
    }
    std::optional<std::vector<WireGuardIpPrefix>> retainedLanRoutes() noexcept override { return std::vector<WireGuardIpPrefix>{}; }
    WindowsWfpProtectionObservation observeProtectionPolicy() noexcept override {
        return !observeResult ? WindowsWfpProtectionObservation::Unknown : states.empty() ? WindowsWfpProtectionObservation::Absent :
            states.back().globalGuardEnabled ? WindowsWfpProtectionObservation::Protected : WindowsWfpProtectionObservation::OwnedOpen;
    }

    bool reconcileResult{true};
    std::uint32_t nativeStatus{0};
    bool observeResult{true};
    bool disableResult{false};
    bool openResult{false};
    std::size_t openGlobalCalls{0U};
    std::size_t reconcileCalls{0U};
    std::size_t observeCalls{0U};
    std::size_t disableCalls{0U};
    std::vector<bool> createFlags;
    std::vector<WindowsWfpGuardDesiredState> states;
    std::vector<WindowsWfpGuardDesiredState> observedStates;
    std::vector<WindowsWfpGuardTunnel> dnsTunnels;
};

class FakeEndpoint final : public IWindowsManagedAwgEndpointPermit {
public:
    [[nodiscard]] std::optional<std::string> inspectApplicationId(const std::filesystem::path&, std::string_view) noexcept override
    {
        ++inspectCalls;
        return inspectResult;
    }

    [[nodiscard]] std::optional<std::string> applicationIdDigest() noexcept override { return applicationDigest; }

    [[nodiscard]] bool arm(const std::filesystem::path&, std::string_view, const WireGuardEndpoint&, std::uint64_t, std::string_view operation) noexcept override
    {
        ++armCalls;
        lastOperation = std::string(operation);
        if (armResult) armed = true;
        if (!armResult) windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(1901), nativeStatus);
        return armResult;
    }

    [[nodiscard]] bool observe() noexcept override
    {
        ++observeCalls;
        const bool result = observeResult && observeCalls != failObserveCall;
        if (!result && nativeStatus) windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(1902), nativeStatus);
        return result;
    }

    [[nodiscard]] bool remove() noexcept override
    {
        ++removeCalls;
        // Cleanup must never replace the original returned WFP status.
        windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(1999), ERROR_ACCESS_DENIED);
        SetLastError(ERROR_ACCESS_DENIED);
        if (removeResult) armed = false;
        return removeResult;
    }

    std::optional<std::string> inspectResult{managed_awg_fixture::h('1')};
    std::optional<std::string> applicationDigest{managed_awg_fixture::h('1')};
    bool armResult{true};
    std::uint32_t nativeStatus{0};
    std::size_t failObserveCall{0};
    bool observeResult{true};
    bool removeResult{true};
    bool armed{false};
    std::size_t inspectCalls{0U};
    std::size_t armCalls{0U};
    std::size_t observeCalls{0U};
    std::size_t removeCalls{0U};
    std::string lastOperation;
};

class FakeNetwork final : public IWindowsManagedAwgNetworkObserver {
public:
    [[nodiscard]] bool helperProcessExited(std::uint32_t pid, std::uint64_t creation) noexcept override
    {
        ++helperExitedCalls;
        lastPid = pid;
        lastCreation = creation;
        if (!helperExitedSequence.empty()) {
            const bool value = helperExitedSequence.front();
            helperExitedSequence.erase(helperExitedSequence.begin());
            return value;
        }
        return helperExited;
    }

    [[nodiscard]] std::optional<bool> adapterExists(const std::array<std::uint8_t, 16U>& guid) noexcept override
    {
        ++adapterExistsCalls;
        lastGuid = guid;
        if (adapterExistsSequence.empty()) return adapterExistsValue;
        const auto value = adapterExistsSequence.front();
        adapterExistsSequence.erase(adapterExistsSequence.begin());
        return value;
    }

    [[nodiscard]] WindowsManagedAwgNetworkProof observe(const std::array<std::uint8_t, 16U>& guid, std::uint64_t luid,
        const WindowsWireGuardNetworkPlan& expected) noexcept override
    {
        ++observeCalls;
        lastGuid = guid;
        lastLuid = luid;
        lastPlan = expected;
        observedPlans.push_back(expected);
        auto value = proof;
        if (!exactSequence.empty()) {
            value.exact = exactSequence.front();
            exactSequence.erase(exactSequence.begin());
        }
        if (!value.exact && nativeStatus) windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(3902), nativeStatus);
        return value;
    }

    bool helperExited{true};
    std::vector<bool> helperExitedSequence;
    std::uint32_t nativeStatus{0};
    std::optional<bool> adapterExistsValue{false};
    std::vector<std::optional<bool>> adapterExistsSequence;
    WindowsManagedAwgNetworkProof proof{.exact = true,
        .observedStateSha256 = shaText("{\"managed\":true}"),
        .observedStateCanonical = "{\"managed\":true}",
        .ifIndex = 12U,
        .mtu = 1420U,
        .metric = 25U};
    std::size_t helperExitedCalls{0U};
    std::size_t adapterExistsCalls{0U};
    std::size_t observeCalls{0U};
    std::uint32_t lastPid{0U};
    std::uint64_t lastCreation{0U};
    std::uint64_t lastLuid{0U};
    std::array<std::uint8_t, 16U> lastGuid{};
    WindowsWireGuardNetworkPlan lastPlan{};
    std::vector<WindowsWireGuardNetworkPlan> observedPlans;
    std::vector<bool> exactSequence;
};

class FakePhaseStore final : public IWindowsManagedAwgPhaseStore {
public:
    [[nodiscard]] WindowsManagedAwgPhaseLoad load() noexcept override
    {
        ++loadCalls;
        if (loadError != WindowsManagedAwgStoreError::None) return {.generationFloor = floor, .error = loadError, .interruptedWrite = interrupted};
        if (!record) return {.generationFloor = floor, .error = WindowsManagedAwgStoreError::NotFound, .interruptedWrite = interrupted};
        return {.record = record, .generationFloor = floor, .error = WindowsManagedAwgStoreError::None, .interruptedWrite = interrupted};
    }

    [[nodiscard]] WindowsManagedAwgStoreError prepare(const AgentManagedAwgStartRequest& request) noexcept override
    {
        ++prepareCalls;
        if (prepareError != WindowsManagedAwgStoreError::None) return prepareError;
        AgentManagedAwgJournalRecord next;
        next.phase = AgentManagedAwgJournalPhase::Prepared;
        next.request = request;
        next.revision = 1U;
        next.recordDigest = digestAgentManagedAwgJournalRecord(next);
        requestValidation=validateAgentManagedAwgStartRequest(request);
        for(const auto& [name,value]:std::vector<std::pair<std::string,std::string>>{
            {"principal",request.principalDigest},{"logon",request.logonDigest},{"candidate",request.candidateDigest},
            {"profile",request.profileDigest},{"quick",request.quickConfigurationSha256},{"cipher",request.sealedConfigRecordDigest},
            {"helper",request.helperSha256},{"appId",request.helperAppIdDigest}}) {
            if(!isCanonicalSha256(value)) invalidDigestNames+=name+":"+std::to_string(value.size())+",";
        }
        const auto encoded=encodeAgentManagedAwgJournal(next); encodeError=encoded.error;
        if (!encoded.encoded()) return WindowsManagedAwgStoreError::InvalidRecord;
        record = next;
        floor = request.generation;
        phases.push_back(next.phase);
        requests.push_back(request);
        return WindowsManagedAwgStoreError::None;
    }

    [[nodiscard]] WindowsManagedAwgStoreError replace(const AgentManagedAwgJournalRecord& expected, AgentManagedAwgJournalRecord next) noexcept override
    {
        ++replaceCalls;
        if (failedWritePhase == next.phase) return WindowsManagedAwgStoreError::StorageFailure;
        if (replaceError != WindowsManagedAwgStoreError::None) return replaceError;
        if (!record || record->recordDigest != expected.recordDigest) return WindowsManagedAwgStoreError::Conflict;
        next.revision = record->revision + 1U;
        next.recordDigest = digestAgentManagedAwgJournalRecord(next);
        if (!encodeAgentManagedAwgJournal(next).encoded()) return WindowsManagedAwgStoreError::InvalidRecord;
        record = next;
        floor = next.request.generation;
        phases.push_back(next.phase);
        return WindowsManagedAwgStoreError::None;
    }

    std::optional<AgentManagedAwgJournalRecord> record;
    std::optional<AgentManagedAwgJournalPhase> failedWritePhase;
    AgentManagedAwgValidationError requestValidation{AgentManagedAwgValidationError::None};
    AgentManagedAwgValidationError encodeError{AgentManagedAwgValidationError::None};
    std::string invalidDigestNames;
    std::uint64_t floor{0U};
    WindowsManagedAwgStoreError loadError{WindowsManagedAwgStoreError::None};
    WindowsManagedAwgStoreError prepareError{WindowsManagedAwgStoreError::None};
    WindowsManagedAwgStoreError replaceError{WindowsManagedAwgStoreError::None};
    bool interrupted{false};
    std::size_t loadCalls{0U};
    std::size_t prepareCalls{0U};
    std::size_t replaceCalls{0U};
    std::vector<AgentManagedAwgJournalPhase> phases;
    std::vector<AgentManagedAwgStartRequest> requests;
};

class FakePayloadPolicy final : public IWindowsWireGuardNetworkPolicy {
public:
    bool nativePayloadPolicySupported() const noexcept override { return true; }

    bool registerAgentManagedEndpoint(std::uint64_t luid, const WireGuardEndpoint& endpoint) override {
        ++registerCalls;
        auto [it, inserted] = registrations.emplace(luid, endpoint);
        const bool result = registerResult && (inserted || it->second == endpoint);
        if (!result && nativeStatus) windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(3901), nativeStatus);
        return result;
    }
    bool registerAgentManagedRecoveryEndpoint(std::uint64_t luid, const WireGuardConfiguration& configuration, bool proof,
        const std::array<std::uint8_t, 16U>&) override {
        recoveryProofs.push_back(proof); return registerAgentManagedEndpoint(luid, configuration.peer.endpoint);
    }
    std::optional<WindowsLanUnderlayRoute> unownedLegacyManagedRoute(std::uint64_t) const noexcept override { return legacyUnownedRoute; }
    bool prepare(std::uint64_t luid, const WireGuardConfiguration& configuration) override { ++prepareCalls; plans[luid] = makeWindowsWireGuardNetworkPlan(configuration); roles[luid] = WindowsWireGuardNetworkPlanRole::Active; if (!prepareResult && nativeStatus) windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(3901), nativeStatus); return prepareResult; }
    bool prepareStandby(std::uint64_t luid, const WireGuardConfiguration& configuration,
        const std::vector<std::array<std::uint8_t, 16U>>& excluded) override {
        ++standbyCalls; plans[luid] = makeWindowsWireGuardNetworkPlan(configuration); lastExcluded = excluded; roles[luid] = WindowsWireGuardNetworkPlanRole::Standby; if (!prepareResult && nativeStatus) windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(3901), nativeStatus); return prepareResult;
    }
    bool promoteStandby(std::uint64_t luid, const WireGuardConfiguration&) override {
        ++promoteCalls; if (!promoteResult) return false; roles[luid] = WindowsWireGuardNetworkPlanRole::Active; return true;
    }
    bool suspendActive(std::uint64_t luid) noexcept override {
        ++suspendCalls; if (!suspendResult) return false; roles[luid] = WindowsWireGuardNetworkPlanRole::SuspendedActive; return true;
    }
    bool resumeActive(std::uint64_t luid, const WireGuardConfiguration&) override {
        ++resumeCalls; if (!resumeResult) return false; roles[luid] = WindowsWireGuardNetworkPlanRole::Active; return true;
    }
    bool prepareProbeStandby(std::uint64_t luid, const WireGuardConfiguration& configuration,
        const std::vector<std::array<std::uint8_t, 16U>>& excluded) override { return prepareStandby(luid, configuration, excluded); }
    bool observeStandby(std::uint64_t luid, const WireGuardConfiguration&) override { return observeResult && roles.contains(luid) && roles[luid] == WindowsWireGuardNetworkPlanRole::Standby; }
    bool commit(std::uint64_t, const WireGuardConfiguration&) override { ++commitCalls; if (!commitResult && nativeStatus) windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(3901), nativeStatus); return commitResult; }
    bool observe(std::uint64_t luid, const WireGuardConfiguration&) override { return observeCurrent(luid); }
    bool observeCurrent(std::uint64_t luid) override { const bool result = observeResult && roles.contains(luid); if (!result && nativeStatus) windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(3901), nativeStatus); return result; }
    std::shared_ptr<const WindowsWireGuardNetworkPlan> currentPayloadPlan(std::uint64_t luid) const noexcept override {
        if (!roles.contains(luid) || !plans.contains(luid) || !planAvailable) return {};
        auto plan = plans.at(luid);
        plan.role = roles.at(luid);
        if (inverse) { plan.inverseMode = true; plan.routes = inverseRoutes; }
        plan.endpointOnly = plan.role != WindowsWireGuardNetworkPlanRole::Active;
        return std::make_shared<const WindowsWireGuardNetworkPlan>(std::move(plan));
    }
    bool rollback(std::uint64_t luid) noexcept override { rolledBack.push_back(luid); return onRollback ? onRollback() : cleanupResult; }
    bool release(std::uint64_t luid) noexcept override { released.push_back(luid); if (cleanupResult) roles.erase(luid); return cleanupResult; }
    bool releaseMissingInterface(std::uint64_t luid) noexcept override { return release(luid); }
    bool journalHealthy() const noexcept override { return true; }
    bool recoveryRequired() const noexcept override { return false; }
    std::vector<std::uint64_t> pendingInterfaceLuids() const noexcept override {
        std::vector<std::uint64_t> result; for (const auto& [luid, role] : roles) { (void)role; result.push_back(luid); } return result;
    }
    std::map<std::uint64_t, WireGuardEndpoint> registrations;
    std::map<std::uint64_t, WindowsWireGuardNetworkPlanRole> roles;
    std::map<std::uint64_t, WindowsWireGuardNetworkPlan> plans;
    std::vector<WireGuardIpPrefix> inverseRoutes;
    bool inverse{false}, planAvailable{true};
    std::vector<std::array<std::uint8_t, 16U>> lastExcluded;
    std::vector<std::uint64_t> rolledBack, released;
    std::function<bool()> onRollback;
    std::optional<WindowsLanUnderlayRoute> legacyUnownedRoute;
    std::vector<bool> recoveryProofs;
    std::size_t registerCalls{0U}, prepareCalls{0U}, standbyCalls{0U}, promoteCalls{0U}, suspendCalls{0U}, resumeCalls{0U}, commitCalls{0U};
    bool registerResult{true}, prepareResult{true}, promoteResult{true}, suspendResult{true}, resumeResult{true}, commitResult{true}, observeResult{true}, cleanupResult{true};
    std::uint32_t nativeStatus{0};
};

// Exercise the production managed runtime, recovered policy journal and WFP
// guard together. Only the OS observations/mutations are simulated here.
class RestartNetworkJournal final : public IWindowsWireGuardNetworkJournal {
public:
    WindowsWireGuardNetworkJournalLoad load() override { return {.records = records}; }
    WindowsWireGuardNetworkJournalError save(const WindowsWireGuardNetworkJournalRecord& value) override {
        expect(isValidWindowsWireGuardNetworkJournalRecord(value), "restart fixture produced an invalid policy receipt");
        const auto found = std::ranges::find(records, value.interfaceLuid, &WindowsWireGuardNetworkJournalRecord::interfaceLuid);
        if (found == records.end()) records.push_back(value); else *found = value;
        return WindowsWireGuardNetworkJournalError::None;
    }
    WindowsWireGuardNetworkJournalError clear(const WindowsWireGuardNetworkJournalRecord& value) override {
        const auto found = std::ranges::find(records, value.interfaceLuid, &WindowsWireGuardNetworkJournalRecord::interfaceLuid);
        if (found == records.end() || *found != value) return WindowsWireGuardNetworkJournalError::Conflict;
        records.erase(found); return WindowsWireGuardNetworkJournalError::None;
    }
    std::vector<WindowsWireGuardNetworkJournalRecord> records;
};

class RestartNetworkApi final : public IWindowsWireGuardNetworkApi {
public:
    explicit RestartNetworkApi(std::shared_ptr<WindowsWireGuardWfpLeakGuard> value) : guard(std::move(value)) {}
    std::optional<WindowsRouteInterfaceGuid> routeInterfaceGuid(std::uint64_t) noexcept override { return guid; }
    std::optional<bool> ownedRouteInterfaceExists(std::uint64_t, const WindowsRouteInterfaceGuid& expected) noexcept override {
        return live && expected == guid;
    }
    std::optional<bool> interfaceExists(std::uint64_t) noexcept override { return live; }
    bool registerAgentManagedEndpoint(std::uint64_t, const WireGuardEndpoint&) override { return true; }
    bool installLeakGuard(std::uint64_t luid, const WireGuardEndpoint& endpoint) override {
        return guard->installAgentManagedTunnel(luid, endpoint);
    }
    bool removeLeakGuard(std::uint64_t luid) noexcept override {
        ++removeGuardCalls;
        if (releaseFailure || releaseBusyRemaining > 0) {
            if (releaseBusyRemaining > 0) --releaseBusyRemaining;
            windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(3290U), ERROR_BUSY);
            return false;
        }
        return guard->remove(luid);
    }
    bool releaseGlobalGuard() noexcept override {
        ++releaseGlobalCalls;
        return guard->tunnelCount() == 0U && guard->disableGlobalGuard();
    }
    std::optional<WindowsWireGuardNetworkSnapshot> capture(std::uint64_t) override {
        return WindowsWireGuardNetworkSnapshot{.ipv4Mtu = 1500U, .ipv6Mtu = 1500U};
    }
    bool addAddress(std::uint64_t, const WireGuardIpPrefix& value) override { addresses.push_back(value); return true; }
    bool removeAddress(std::uint64_t, const WireGuardIpPrefix& value) noexcept override { std::erase(addresses, value); return true; }
    bool setMtu(std::uint64_t, WireGuardAddressFamily, std::uint32_t) override { return true; }
    bool restoreMtu(std::uint64_t, WireGuardAddressFamily, std::optional<std::uint32_t>) noexcept override { return true; }
    bool addRoute(std::uint64_t, const WireGuardIpPrefix& value) override { routes.push_back(value); return true; }
    WindowsOwnedRouteCreateResult createOwnedRoute(std::uint64_t luid, const WireGuardIpPrefix& value,
        const WindowsRouteInterfaceGuid& expected) override {
        if (expected != guid || !live) return WindowsOwnedRouteCreateResult::Failure;
        return addRoute(luid, value) ? WindowsOwnedRouteCreateResult::Created : WindowsOwnedRouteCreateResult::Failure;
    }
    bool finalizeOwnedRoute(std::uint64_t, const WireGuardIpPrefix&, const WindowsRouteInterfaceGuid& expected) override {
        return live && expected == guid;
    }
    bool removeOwnedRoute(std::uint64_t luid, const WireGuardIpPrefix& value, const WindowsRouteInterfaceGuid& expected) noexcept override {
        ++removeRouteCalls;
        if (!live || expected != guid) return false;
        if (routeBusyRemaining > 0) {
            --routeBusyRemaining;
            windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(3291U), ERROR_BUSY);
            ++routeBusyCalls; return false;
        }
        return removeRoute(luid, value);
    }
    bool removeRoute(std::uint64_t, const WireGuardIpPrefix& value) noexcept override { std::erase(routes, value); return true; }
    bool setDns(std::uint64_t, std::span<const WireGuardIpAddress> value) override { dns.assign(value.begin(), value.end()); return true; }
    bool restoreDns(std::uint64_t, const WindowsWireGuardNetworkSnapshot& value) noexcept override { dns = value.dnsServers; return true; }
    bool observe(std::uint64_t, const WindowsWireGuardNetworkPlan& expected) override {
        return live && routes == expected.routes && addresses == expected.interfaceAddresses && dns == expected.dnsServers;
    }
    std::shared_ptr<WindowsWireGuardWfpLeakGuard> guard;
    WindowsRouteInterfaceGuid guid{*windowsAmneziaWireGuardAdapterGuid(WindowsAmneziaWireGuardServiceName)};
    bool live{true}, releaseFailure{false};
    int routeBusyRemaining{0}, releaseBusyRemaining{0};
    std::size_t removeRouteCalls{0U}, routeBusyCalls{0U}, removeGuardCalls{0U}, releaseGlobalCalls{0U};
    std::vector<WireGuardIpPrefix> routes, addresses;
    std::vector<WireGuardIpAddress> dns;
};

struct Harness {
    std::wstring fixedServiceName;
    std::uint64_t fixedLuid;
    std::shared_ptr<FakeRuntimeStore> runtimeStore{std::make_shared<FakeRuntimeStore>()};
    std::shared_ptr<FakeRuntimeApi> runtimeApi{std::make_shared<FakeRuntimeApi>()};
    std::shared_ptr<WindowsAmneziaWireGuardRuntime> inner;
    std::shared_ptr<FakeWfpNative> native{std::make_shared<FakeWfpNative>()};
    std::shared_ptr<WindowsWireGuardWfpLeakGuard> guard;
    std::shared_ptr<FakeEndpoint> endpoint{std::make_shared<FakeEndpoint>()};
    std::shared_ptr<FakeNetwork> network{std::make_shared<FakeNetwork>()};
    std::shared_ptr<FakePhaseStore> journal{std::make_shared<FakePhaseStore>()};
    WindowsManagedAwgOwnerContext owner;
    WindowsAgentManagedAwgRuntime runtime;

    explicit Harness(std::wstring serviceName = std::wstring(WindowsAmneziaWireGuardServiceName), std::uint64_t luid = 55U)
        : fixedServiceName(std::move(serviceName)), fixedLuid(luid),
          inner(std::make_shared<WindowsAmneziaWireGuardRuntime>(innerConfiguration(), runtimeStore, runtimeApi)),
          guard(std::make_shared<WindowsWireGuardWfpLeakGuard>(native)),
          owner(ownerContext()),
          runtime(configuration(), inner, guard, endpoint, network, journal, [this] { ++capabilityChecks; return capabilityResult; })
    {
        runtimeApi->observation = nativeObservation(true, false, false);
    }

    [[nodiscard]] WindowsAmneziaWireGuardRuntimeConfiguration innerConfiguration() const
    {
        const auto executable = currentExecutable();
        const auto digest = fileSha256(executable);
        expect(digest.has_value(), "unable to hash current executable fixture");
        return {.helperExecutablePath = executable,
            .helperExecutableSha256 = *digest,
            .stateDirectory = executable.parent_path() / L"managed-awg-runtime-test-state" / fixedServiceName,
            .serviceName = fixedServiceName,
            .startTimeout = std::chrono::milliseconds(1000),
            .stopTimeout = std::chrono::milliseconds(1000),
            .maximumHandshakeAge = std::chrono::seconds(30)};
    }

    [[nodiscard]] WindowsAgentManagedAwgRuntimeConfiguration configuration()
    {
        WindowsAgentManagedAwgRuntimeConfiguration cfg;
        const auto innerConfig = innerConfiguration();
        cfg.library.requireAgentManagedFirewall = true;
        cfg.helperExecutablePath = innerConfig.helperExecutablePath;
        cfg.helperExecutableSha256 = innerConfig.helperExecutableSha256;
        cfg.ownerContext = [this](std::string_view) -> std::optional<WindowsManagedAwgOwnerContext> {
            ++ownerCalls;
            return ownerResult ? std::optional<WindowsManagedAwgOwnerContext>{owner} : std::nullopt;
        };
        return cfg;
    }

    [[nodiscard]] static WindowsManagedAwgOwnerContext ownerContext()
    {
        return {.machineSessionId = "aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",
            .sessionId = "99999999-8888-7777-6666-555555555555",
            .leaseId = "12345678-1234-1234-1234-123456789abc",
            .principalDigest = managed_awg_fixture::h('8'),
            .logonDigest = managed_awg_fixture::h('9'),
            .authorizationEpoch = 3,
            .profileDigest = managed_awg_fixture::h('b')};
    }

    [[nodiscard]] WindowsAmneziaWireGuardNativeObservation nativeObservation(bool healthy, bool auth, bool rx)
    {
        auto guid = windowsAmneziaWireGuardAdapterGuid(fixedServiceName);
        expect(guid.has_value(), "fixture service GUID missing");
        auto life = runtimeApi->helperLife;
        if (!life) life = std::make_shared<Lifetime>();
        runtimeApi->helperLife = life;
        WindowsAmneziaWireGuardNativeObservation observed;
        observed.engineHealthy = healthy;
        observed.nativeAuthenticated = auth;
        observed.rxObserved = rx;
        observed.interfaceLuid = fixedLuid;
        observed.rxBytes = rx ? 144U : 0U;
        observed.txBytes = 77U;
        observed.counterIdentity = traffic::TrafficCounterIdentity{
            .provenance = traffic::TrafficCounterProvenance::AmneziaWireGuardPeer,
            .epoch = [] {
                traffic::TrafficCounterEpoch epoch{};
                epoch[0] = 0x44U;
                epoch[31] = 0x55U;
                return epoch;
            }()};
        observed.helperPid = 4242U;
        observed.helperCreationTime = 999U;
        observed.helperImageSha256 = innerConfiguration().helperExecutableSha256;
        observed.adapterGuid = *guid;
        observed.helperIdentityVerified = true;
        observed.heldHelper = std::make_shared<AuthenticatedDiagnosticActor>(DiagnosticActorTestFixture::make(life));
        return observed;
    }

    bool capabilityResult{true};
    std::size_t capabilityChecks{0U};
    bool ownerResult{true};
    std::size_t ownerCalls{0U};
};

void startPreparesAndPersistsBeforeNativeStart()
{
    Harness h;
    const auto result = h.runtime.startManaged(candidate(), wireGuard(), secret("quick-config"));
    expect(result.created(), "managed start failed; error="+std::to_string(static_cast<unsigned>(result.error))+
        " phase="+std::to_string(h.journal->record?static_cast<unsigned>(h.journal->record->phase):0U)+
        " saves="+std::to_string(h.runtimeStore->saveCalls)+" starts="+std::to_string(h.runtimeApi->startCalls)+
        " requestValidation="+std::to_string(static_cast<unsigned>(h.journal->requestValidation))+
        " encodeError="+std::to_string(static_cast<unsigned>(h.journal->encodeError))+" invalid="+h.journal->invalidDigestNames);
    expect(h.capabilityChecks == 1U && h.journal->prepareCalls == 1U && h.runtimeApi->startCalls == 1U,
        "capability/prepare/start path not exercised");
    expect(!h.journal->requests.empty() && h.journal->requests.front().sealedConfigRecordDigest == managed_awg_fixture::h('e'),
        "prepared request did not bind protected quick config digest before start");
    expect(h.journal->phases.size() >= 7U && h.journal->phases[0] == AgentManagedAwgJournalPhase::Prepared &&
            h.journal->phases[1] == AgentManagedAwgJournalPhase::GlobalBlockArmed &&
            h.journal->phases[2] == AgentManagedAwgJournalPhase::EndpointPermitArmed &&
            h.journal->phases[3] == AgentManagedAwgJournalPhase::HelperStartRequested &&
            h.journal->phases[4] == AgentManagedAwgJournalPhase::HelperStarted &&
            h.journal->phases[5] == AgentManagedAwgJournalPhase::NativeObservationAccepted &&
            h.journal->phases[6] == AgentManagedAwgJournalPhase::TunnelPermitsCommitted,
        "managed start did not persist expected phase order");
    expect(h.native->disableCalls == 0U, "start used global disable instead of managed permits");
}

void managedStartAcceptsInterfaceHostCidrButRejectsNoncanonicalRouteBeforeHelper()
{
    Harness accepted;
    auto config = wireGuard();
    config.interfaceConfiguration.addresses = {p4(10, 7, 0, 7, 24)};
    const auto started = accepted.runtime.startManaged(candidate(), config, secret("quick-config"));
    expect(started.created() && accepted.runtimeApi->startCalls == 1U &&
        accepted.journal->requestValidation == AgentManagedAwgValidationError::None &&
        accepted.journal->requests.front().expectedInterfaceAddresses == config.interfaceConfiguration.addresses,
        "managed AWG journal refused an actual host address with its subnet prefix");
    expect(accepted.runtime.stop(started.handle).succeeded(), "host CIDR helper cleanup failed");

    Harness refused;
    config.peer.allowedNetworks = {p4(10, 7, 0, 7, 24)};
    const auto failed = refused.runtime.startManaged(candidate(), config, secret("quick-config"));
    expect(!failed.created() && failed.error == VpnAdapterError::ConfigurationFailure &&
        refused.journal->requestValidation == AgentManagedAwgValidationError::InvalidNetworkObservation &&
        refused.runtimeApi->startCalls == 0U,
        "interface CIDR admission also admitted a noncanonical route or started its helper");
}

void missingCapabilityFailsBeforeSecretSeal()
{
    Harness h;
    h.capabilityResult = false;
    const auto result = h.runtime.startManaged(candidate(), wireGuard(), secret("quick-config"));
    expect(result.error == VpnAdapterError::BackendUnavailable, "missing capability was not rejected");
    expect(h.runtimeStore->saveCalls == 0U && h.journal->prepareCalls == 0U && h.runtimeApi->startCalls == 0U,
        "missing capability sealed secret or started native helper");
}

void ownerContextFencesPreparedAuthority()
{
    Harness h;
    h.owner.principalDigest = managed_awg_fixture::h('7');
    h.owner.logonDigest = managed_awg_fixture::h('6');
    h.owner.authorizationEpoch = 99U;
    const auto result = h.runtime.startManaged(candidate(), wireGuard(), secret("quick-config"));
    expect(result.created(), "owner metadata fixture start failed");
    const auto& prepared = h.journal->requests.front();
    expect(prepared.principalDigest == managed_awg_fixture::h('7') && prepared.logonDigest == managed_awg_fixture::h('6') && prepared.authorizationEpoch == 99U,
        "prepared request did not bind owner principal/logon/epoch");

    Harness missing;
    missing.ownerResult = false;
    expect(missing.runtime.startManaged(candidate(), wireGuard(), secret("quick-config")).error == VpnAdapterError::BackendUnavailable &&
            missing.runtimeStore->saveCalls == 0U && missing.journal->prepareCalls == 0U,
        "missing owner context sealed config or prepared request");
}

void identityAndNetworkFailuresRetainGuardDebt()
{
    Harness badIdentity;
    badIdentity.runtimeApi->observation.helperImageSha256 = managed_awg_fixture::h('a');
    const auto identityResult = badIdentity.runtime.startManaged(candidate(), wireGuard(), secret("quick-config"));
    expect(identityResult.error == VpnAdapterError::ObservationFailure, "wrong helper identity accepted");
    expect(badIdentity.native->states.size() >= 1U && badIdentity.native->states.back().globalGuardEnabled,
        "identity failure did not leave global guard armed");
    expect(badIdentity.native->disableCalls == 0U, "identity failure disabled global guard");

    Harness badNetwork;
    badNetwork.network->proof.exact = false;
    const auto networkResult = badNetwork.runtime.startManaged(candidate(), wireGuard(), secret("quick-config"));
    expect(networkResult.error == VpnAdapterError::ObservationFailure, "inexact network accepted");
    expect(badNetwork.native->states.size() >= 1U && badNetwork.native->states.back().globalGuardEnabled,
        "network failure did not leave global guard armed");
    expect(badNetwork.native->disableCalls == 0U, "network failure disabled global guard");
}

void publicationRequiresNativeAuthRxAndDurablePhaseEight()
{
    Harness h;
    const auto started = h.runtime.startManaged(candidate(), wireGuard(), secret("quick-config"));
    expect(started.created(), "setup start failed");
    const auto early = h.runtime.health(started.handle);
    expect(early.engineHealthy && !early.hardFailure && !early.nativeAuthenticated && !early.rxObserved,
        "pre-auth health did not remain pre-online");
    expect(h.journal->record && h.journal->record->phase == AgentManagedAwgJournalPhase::TunnelPermitsCommitted,
        "pre-auth health published online");

    h.runtimeApi->observation = h.nativeObservation(true, true, true);
    const auto online = h.runtime.health(started.handle);
    expect(online.engineHealthy && online.nativeAuthenticated && online.rxObserved && !online.hardFailure,
        "auth/RX health failed");
    expect(h.journal->record && h.journal->record->phase == AgentManagedAwgJournalPhase::PublishedOnline,
        "auth/RX did not durably publish phase 8 before Online health");
}

void healthMismatchesFailClosed()
{
    Harness endpointMismatch;
    const auto endpointStarted = endpointMismatch.runtime.startManaged(candidate(), wireGuard(), secret("quick-config"));
    expect(endpointStarted.created(), "endpoint mismatch setup failed");
    endpointMismatch.endpoint->applicationDigest = managed_awg_fixture::h('2');
    endpointMismatch.runtimeApi->observation = endpointMismatch.nativeObservation(true, true, true);
    expect(endpointMismatch.runtime.health(endpointStarted.handle).hardFailure, "endpoint app-id mismatch did not fail health");

    Harness counterMismatch;
    const auto counterStarted = counterMismatch.runtime.startManaged(candidate(), wireGuard(), secret("quick-config"));
    expect(counterStarted.created(), "counter mismatch setup failed");
    counterMismatch.runtimeApi->observation = counterMismatch.nativeObservation(true, true, true);
    counterMismatch.runtimeApi->observation.counterIdentity = {};
    expect(counterMismatch.runtime.health(counterStarted.handle).hardFailure, "counter identity mismatch did not fail health");
}

void cleanupStopsAndProvesAbsenceBeforeCompletion()
{
    Harness h;
    const auto started = h.runtime.startManaged(candidate(), wireGuard(), secret("quick-config"));
    expect(started.created(), "cleanup setup start failed");
    h.network->adapterExistsSequence = {false};
    const auto stopped = h.runtime.stop(started.handle);
    expect(stopped.succeeded(), "cleanup failed");
    expect(h.runtimeApi->stopCalls >= 1U && h.network->helperExitedCalls == 1U && h.endpoint->removeCalls == 1U,
        "cleanup did not stop helper, prove helper exit, and remove endpoint permit");
    expect(h.journal->record && h.journal->record->phase == AgentManagedAwgJournalPhase::Completed,
        "cleanup did not persist completed phase");
    expect(h.native->disableCalls == 0U, "cleanup disabled global guard");
}

void disabledUnknownJournalRemainsDebt()
{
    Harness h;
    auto r = request();
    r.candidateId = std::string(CandidateId);
    r.generation = 1U;
    AgentManagedAwgJournalRecord debt;
    debt.phase = AgentManagedAwgJournalPhase::ProtectedTerminal;
    debt.request = r;
    debt.terminalReason = VpnAdapterError::NetworkGuardFailure;
    debt.revision = 1U;
    debt.recordDigest = digestAgentManagedAwgJournalRecord(debt);
    h.journal->record = debt;
    expect(!h.runtime.debtClean(), "protected-terminal journal was reported clean");

    h.journal->loadError = WindowsManagedAwgStoreError::InvalidRecord;
    expect(!h.runtime.debtClean(), "unknown/corrupt journal was reported clean");
}

void realOwnerFactoryRejectsMissingPrincipalLogonEpoch()
{
    StageProfileJournalRecord stage;
    stage.phase = StageProfileJournalPhase::Applied;
    stage.result = LocalAgentError::None;
    stage.payloadDigest.fill(0x44U);
    stage.request.candidates.push_back(candidate());

    protection::JournalRecord lease;
    lease.phase = protection::ProtectionPhase::ConnectingProtected;
    lease.generation.machineSessionId.fill(0x21U);
    lease.generation.value = 5U;
    lease.owner.principalDigest.fill(0x31U);
    lease.owner.logonDigest.fill(0x41U);
    lease.owner.authorizationEpoch = 9U;
    expect(windowsManagedAwgOwnerContext(stage, lease, CandidateId).has_value(), "valid owner context rejected");

    auto missingPrincipal = lease;
    missingPrincipal.owner.principalDigest = {};
    expect(!windowsManagedAwgOwnerContext(stage, missingPrincipal, CandidateId), "missing principal admitted");
    auto missingLogon = lease;
    missingLogon.owner.logonDigest = {};
    expect(!windowsManagedAwgOwnerContext(stage, missingLogon, CandidateId), "missing logon admitted");
    auto missingEpoch = lease;
    missingEpoch.owner.authorizationEpoch = 0U;
    expect(!windowsManagedAwgOwnerContext(stage, missingEpoch, CandidateId), "missing authorization epoch admitted");
}

void durableBoundaryFailuresNeverPublishOrRelease()
{
    for (const auto failed : {AgentManagedAwgJournalPhase::GlobalBlockArmed, AgentManagedAwgJournalPhase::EndpointPermitArmed,
         AgentManagedAwgJournalPhase::HelperStartRequested, AgentManagedAwgJournalPhase::HelperStarted,
         AgentManagedAwgJournalPhase::NativeObservationAccepted, AgentManagedAwgJournalPhase::TunnelPermitsCommitted}) {
        Harness h; h.journal->failedWritePhase=failed;
        const auto started=h.runtime.startManaged(candidate(),wireGuard(),secret("quick-config"));
        expect(!started.created(),"failed durable boundary returned active handle");
        expect(h.native->disableCalls==0U && !h.native->states.empty() && h.native->states.back().globalGuardEnabled,
            "durable boundary failure released protection");
        expect(h.journal->record && h.journal->record->phase==AgentManagedAwgJournalPhase::Completed,
            "failed start cleanup did not reach completed proof");
    }
    Harness h; const auto started=h.runtime.startManaged(candidate(),wireGuard(),secret("quick-config"));
    expect(started.created(),"publication fault fixture did not start");
    h.journal->failedWritePhase=AgentManagedAwgJournalPhase::PublishedOnline;
    h.runtimeApi->observation=h.nativeObservation(true,true,true);
    expect(h.runtime.health(started.handle).hardFailure,"publication IO failure claimed Online");
    expect(h.journal->record->phase==AgentManagedAwgJournalPhase::TunnelPermitsCommitted && !h.runtime.debtClean(),
        "failed publication lost cleanup debt");
    h.journal->failedWritePhase=AgentManagedAwgJournalPhase::PermitsRemoved;
    expect(!h.runtime.stop(started.handle).succeeded() && !h.runtime.debtClean(),"cleanup write failure released debt");
    h.journal->failedWritePhase.reset();
    expect(h.runtime.recover().succeeded() && h.runtime.debtClean(),"repeated cleanup did not recover durable failure");
    expect(h.native->disableCalls==0U,"cleanup recovery released machine guard");
}
[[nodiscard]] profile::SecretBytes payloadQuick()
{
    return secret("[Interface]\nPrivateKey = fixture\nAddress = 10.8.0.2/32\nDNS = 10.8.0.1\nMTU = 1420\n"
        "Jc = 5\n\n[Peer]\nPublicKey = fixture\nAllowedIPs = 0.0.0.0/0\nEndpoint = 93.184.216.34:51820\nPersistentKeepalive = 25\n");
}
[[nodiscard]] std::shared_ptr<WindowsAgentManagedAwgRuntime> managedPayloadRuntime(Harness& h,
    const std::shared_ptr<FakePayloadPolicy>& policy, const std::shared_ptr<WindowsWireGuardWfpLeakGuard>& guard)
{
    auto cfg = h.configuration(); cfg.networkPolicy = policy;
    cfg.excludedAdapterGuids = {*windowsAmneziaWireGuardAdapterGuid(WindowsAmneziaWireGuardServiceName),
        *windowsAmneziaWireGuardAdapterGuid(WindowsAmneziaWireGuardReserveServiceName)};
    return std::make_shared<WindowsAgentManagedAwgRuntime>(std::move(cfg), h.inner, guard,
        h.endpoint, h.network, h.journal, [&h] { ++h.capabilityChecks; return h.capabilityResult; });
}
void executablePolicyRefusesManagedStartBeforeMutation()
{
    Harness h;
    auto store = std::make_shared<SplitTunnelPolicyStore>();
    auto journal = std::make_shared<RestartNetworkJournal>();
    auto network = std::make_shared<RestartNetworkApi>(h.guard);
    auto config = h.configuration();
    config.networkPolicy = std::make_shared<WindowsWireGuardNetworkPolicy>(network, journal, store);
    WindowsAgentManagedAwgRuntime runtime(config, h.inner, h.guard, h.endpoint, h.network, h.journal,
        [] { return true; });
    for (const auto mode : {SplitTunnelMode::Exclude, SplitTunnelMode::Include}) {
        store->set({.mode = mode, .applicationsMode = mode, .executables = {R"(C:\Apps\qbittorrent.exe)"}});
        expect(runtime.startManaged(candidate(), wireGuard(), payloadQuick()).error == VpnAdapterError::BackendUnavailable &&
            runtime.startManagedStandby(candidate(), wireGuard(), payloadQuick()).error ==
                VpnAdapterError::BackendUnavailable &&
            h.ownerCalls == 0U && h.journal->prepareCalls == 0U && h.runtimeApi->startCalls == 0U &&
            h.endpoint->armCalls == 0U && h.native->reconcileCalls == 0U && journal->records.empty(),
            "executable selection reached managed AWG startup, filters or route journal");
    }
    store->set({});
    const auto active = runtime.startManaged(candidate(), wireGuard(), payloadQuick());
    h.runtimeApi->onStop = [&] { network->live = false; };
    expect(active.created() && runtime.stop(active.handle).succeeded(),
        "refused executable policy consumed the managed AWG slot");
}

void capabilitySnapshotVerifiesEachUniqueRuntimeOnceAndActivationRechecksPins()
{
    Harness primary;
    Harness reserve(std::wstring(WindowsAmneziaWireGuardReserveServiceName), 66U);
    auto policy = std::make_shared<FakePayloadPolicy>();
    auto first = managedPayloadRuntime(primary, policy, primary.guard);
    auto second = managedPayloadRuntime(reserve, policy, primary.guard);
    WindowsAgentManagedAwgRuntimePool pool(first, second);
    primary.capabilityChecks = reserve.capabilityChecks = 0U;
    const auto snapshot = pool.capabilitySnapshot();
    expect(snapshot.capacity == 2U && snapshot.credentialAdmissionAvailable && snapshot.supportsStandby &&
        snapshot.supportsActiveHandover && primary.capabilityChecks == 1U && reserve.capabilityChecks == 1U,
        "AWG snapshot repeated verifier calls for capacity, admission or support");
    reserve.capabilityResult = false;
    const auto missingReserve = pool.capabilitySnapshot();
    expect(missingReserve.capacity == 1U && !missingReserve.credentialAdmissionAvailable &&
        !missingReserve.supportsStandby && !missingReserve.supportsActiveHandover &&
        primary.capabilityChecks == 2U && reserve.capabilityChecks == 2U,
        "AWG snapshot reused a previous runtime result or skipped a unique runtime");
    primary.capabilityResult = false;
    const auto before = primary.capabilityChecks;
    expect(first->startManaged(candidate(), wireGuard(), payloadQuick()).error == VpnAdapterError::BackendUnavailable &&
        primary.capabilityChecks == before + 1U && primary.runtimeApi->startCalls == 0U && primary.runtimeStore->saveCalls == 0U,
        "actual activation trusted the earlier positive capability snapshot");
}
void pendingRouteReceiptStillStopsExactHelperBeforeRetryingRollback()
{
    Harness h;
    auto policy = std::make_shared<FakePayloadPolicy>();
    auto runtime = managedPayloadRuntime(h, policy, h.guard);
    const auto started = runtime->startManaged(candidate(), wireGuard(), payloadQuick());
    expect(started.created(), "pending receipt teardown setup failed");
    const auto before = h.runtimeApi->stopCalls;
    policy->onRollback = [&] { return h.runtimeApi->stopCalls > before; };
    expect(runtime->recover().succeeded() && h.runtimeApi->stopCalls == before + 1U &&
        policy->rolledBack == std::vector<std::uint64_t>{h.fixedLuid, h.fixedLuid} &&
        policy->released == std::vector<std::uint64_t>{h.fixedLuid} && runtime->debtClean(),
        "Pending route receipt prevented helper stop or was cleared before adapter absence");
    expect(h.journal->record->phase == AgentManagedAwgJournalPhase::Completed && h.native->disableCalls == 0U,
        "pending route recovery lost completion evidence or released machine protection");
}

void restartedManagedAwgFirstStopPaysTransientNetworkDebt()
{
    for (const auto [blocking, reconnectAfterRecovery] : {
        std::pair{false, false}, std::pair{false, true}, std::pair{true, false}, std::pair{true, true}}) {
        Harness h;
        if (!blocking) {
            h.native->openResult = true;
            expect(h.guard->setBlockingEnabled(false) && h.native->openGlobalCalls == 1U &&
                h.guard->observeProtectionPolicy() == WindowsWfpProtectionObservation::OwnedOpen &&
                h.native->observeProtectionPolicy() == WindowsWfpProtectionObservation::Absent &&
                h.native->observeOwnedBlocksAbsent(),
                "live NoBlocking composition did not prove native owned BLOCK absence before activation");
        }
        auto nativeNetwork = std::make_shared<RestartNetworkApi>(h.guard);
        auto networkJournal = std::make_shared<RestartNetworkJournal>();
        auto policy = std::make_shared<WindowsWireGuardNetworkPolicy>(nativeNetwork, networkJournal);
        auto cfg = h.configuration(); cfg.networkPolicy = policy;
        auto original = std::make_shared<WindowsAgentManagedAwgRuntime>(cfg, h.inner, h.guard,
            h.endpoint, h.network, h.journal, [] { return true; });
        const auto started = original->startManaged(candidate(), wireGuard(), payloadQuick());
        expect(started.created() && !networkJournal->records.empty() && h.endpoint->armed,
            "restart composition did not create exact route receipts and endpoint permits");
        h.runtimeApi->observation = h.nativeObservation(true, true, true);
        expect(!original->health(started.handle).hardFailure &&
            h.journal->record->phase == AgentManagedAwgJournalPhase::PublishedOnline,
            "restart composition did not publish Online before losing its agent");

        // A restarted agent receives durable policy/managed journals and a running
        // helper, without an in-memory native instance handle. All cleanup below
        // runs through new production runtime/policy objects and exact receipts.
        auto restartedInner = std::make_shared<WindowsAmneziaWireGuardRuntime>(h.innerConfiguration(), h.runtimeStore, h.runtimeApi);
        const auto restoredPolicy = std::make_shared<SplitTunnelPolicyStore>();
        const auto mode = blocking ? SplitTunnelMode::Include : SplitTunnelMode::Exclude;
        restoredPolicy->set({.mode = mode, .applicationsMode = mode, .executables = {R"(C:\Apps\qbittorrent.exe)"}});
        auto recoveredPolicy = std::make_shared<WindowsWireGuardNetworkPolicy>(nativeNetwork, networkJournal, restoredPolicy);
        cfg.networkPolicy = recoveredPolicy;
        WindowsAgentManagedAwgRuntime restored(cfg, restartedInner, h.guard, h.endpoint, h.network, h.journal, [] { return true; });
        expect(recoveredPolicy->recoveryRequired() && !restored.debtClean(), "restart lost durable live-session debt");
        const auto startsBefore = h.runtimeApi->startCalls;
        expect(restored.startManaged(candidate(), wireGuard(), payloadQuick()).error == VpnAdapterError::BackendUnavailable &&
            h.runtimeApi->startCalls == startsBefore && recoveredPolicy->recoveryRequired(),
            "restored executable policy started a helper or discarded the recovered native debt");
        VpnInstanceHandle stopHandle = started.handle;
        if (reconnectAfterRecovery) {
            // Production startup first retires the old helper/journals, then the
            // saved-session restore starts a new generation and publishes Online.
            h.runtimeApi->onStop = [&] {
                nativeNetwork->live = false;
                nativeNetwork->routes.clear(); nativeNetwork->addresses.clear(); nativeNetwork->dns.clear();
                // Match the live restart: helper teardown completes before
                // IP Helper's first absence read settles. The recovery must
                // still complete and admit a fresh generation in this agent.
                h.network->adapterExistsSequence = {std::nullopt, false};
                h.network->adapterExistsValue = false;
            };
            const auto absenceReadsBefore = h.network->adapterExistsCalls;
            expect(restored.recover().succeeded() && restored.debtClean() &&
                h.network->adapterExistsCalls >= absenceReadsBefore + 2U && h.network->adapterExistsSequence.empty(),
                "restarted agent did not retry unknown adapter absence and reconcile its old AWG generation");
            expect(!recoveredPolicy->nativePayloadPolicySupported(),
                "retiring recovered AWG debt discarded the executable policy");
            restoredPolicy->set({});
            nativeNetwork->live = true;
            h.runtimeApi->helperLife = std::make_shared<Lifetime>();
            h.runtimeApi->observation = h.nativeObservation(true, true, true);
            const auto resumed = restored.startManaged(candidate(), wireGuard(), payloadQuick());
            expect(resumed.created() && !restored.health(resumed.handle).hardFailure &&
                h.journal->record->phase == AgentManagedAwgJournalPhase::PublishedOnline &&
                h.journal->record->request.generation == 2U,
                "restarted saved session did not publish a fresh AWG generation Online");
            stopHandle = resumed.handle;
        }
        h.network->adapterExistsValue = true;
        nativeNetwork->routeBusyRemaining = 1;
        nativeNetwork->releaseBusyRemaining = 1;
        h.network->helperExitedSequence = {false, true};
        h.runtimeApi->onStop = [&] {
            nativeNetwork->live = false;
            nativeNetwork->routes.clear(); nativeNetwork->addresses.clear(); nativeNetwork->dns.clear();
            h.network->adapterExistsSequence = {std::nullopt, true, false};
            h.network->adapterExistsValue = false;
        };
        const auto stopsBefore = h.runtimeApi->stopCalls;
        const auto routesBefore = nativeNetwork->removeRouteCalls;
        const auto guardsBefore = nativeNetwork->removeGuardCalls;
        expect(restored.stop(stopHandle).succeeded(), "first Stop returned before transient recovered AWG debt was paid");
        expect(h.runtimeApi->stopCalls == stopsBefore + 1U && nativeNetwork->routeBusyCalls == 1U &&
            nativeNetwork->removeGuardCalls == guardsBefore + 2U && nativeNetwork->removeRouteCalls == routesBefore + 1U,
            "Stop skipped the native busy condition, repeated helper teardown, or mutated routes after adapter absence");
        expect(restored.debtClean() && recoveredPolicy->pendingInterfaceLuids().empty() && networkJournal->records.empty() &&
            h.journal->record->phase == AgentManagedAwgJournalPhase::Completed && !h.endpoint->armed &&
            h.guard->tunnelCount() == 0U && h.native->dnsTunnels.empty() &&
            (!blocking || (!h.native->states.empty() && h.native->states.back().tunnels.empty())),
            "first Stop retained owned route, endpoint/tunnel filter or durable debt");
        expect(h.native->disableCalls == 0U && (blocking ? !h.native->states.empty() && h.native->states.back().globalGuardEnabled :
                h.guard->observeProtectionPolicy() == WindowsWfpProtectionObservation::OwnedOpen &&
                    h.native->observeProtectionPolicy() == WindowsWfpProtectionObservation::Absent &&
                    h.native->observeOwnedBlocksAbsent()),
            "runtime cleanup bypassed coordinator authority to release the machine guard");
        expect(restored.stop(stopHandle).succeeded() && restored.debtClean(), "completed Stop replay acquired new debt");
        // The runtime proves zero payload/endpoint debt and retains the machine
        // guard. Exercise the same terminal policy/guard release entry points used
        // by owner Stop only after that proof; the fake native policy is now absent.
        h.native->disableResult = true;
        h.guard->stopConnectionProtection();
        expect(recoveredPolicy->releaseGlobalGuard() && nativeNetwork->releaseGlobalCalls == 1U &&
            h.native->disableCalls == (blocking ? 1U : 0U) && h.native->states.empty() && h.native->dnsTunnels.empty() &&
            h.native->observeProtectionPolicy() == WindowsWfpProtectionObservation::Absent &&
            h.guard->observeProtectionPolicy() == (blocking ? WindowsWfpProtectionObservation::Absent :
                WindowsWfpProtectionObservation::OwnedOpen) && !h.endpoint->armed,
            "terminal first-Stop release retained owned WFP policy after runtime debt reached zero");
    }
}

void postStopTransientCleanupAlsoCoversEmptyAndCompletedJournals()
{
    for (const bool completed : {false, true}) {
        Harness h;
        if (completed) {
            const auto started = h.runtime.startManaged(candidate(), wireGuard(), secret("quick-config"));
            expect(started.created() && h.runtime.stop(started.handle).succeeded(), "completed cleanup retry fixture failed");
        }
        h.network->adapterExistsSequence = {std::nullopt, true, false};
        const auto removeBefore = h.endpoint->removeCalls;
        expect(h.runtime.stopAll().succeeded() && h.runtime.debtClean() &&
            h.endpoint->removeCalls == removeBefore + 1U,
            "empty/completed metadata skipped bounded adapter absence or endpoint cleanup");
    }
}

void stoppedRecoveredHelperRevokesEndpointDespiteDelayedAdapterAbsence()
{
    for (const auto adapterPresence : {std::optional<bool>{true}, std::optional<bool>{}}) {
        Harness h;
        h.native->openResult = true;
        expect(h.guard->setBlockingEnabled(false), "delayed adapter fixture did not select NoBlocking");
        auto nativeNetwork = std::make_shared<RestartNetworkApi>(h.guard);
        auto networkJournal = std::make_shared<RestartNetworkJournal>();
        auto cfg = h.configuration();
        cfg.networkPolicy = std::make_shared<WindowsWireGuardNetworkPolicy>(nativeNetwork, networkJournal);
        WindowsAgentManagedAwgRuntime original(cfg, h.inner, h.guard, h.endpoint, h.network, h.journal, [] { return true; });
        const auto started = original.startManaged(candidate(), wireGuard(), payloadQuick());
        expect(started.created() && h.endpoint->armed, "delayed adapter fixture did not create endpoint permit");
        h.runtimeApi->observation = h.nativeObservation(true, true, true);
        expect(!original.health(started.handle).hardFailure, "delayed adapter fixture did not publish Online");

        auto restartedInner = std::make_shared<WindowsAmneziaWireGuardRuntime>(h.innerConfiguration(), h.runtimeStore, h.runtimeApi);
        auto recoveredPolicy = std::make_shared<WindowsWireGuardNetworkPolicy>(nativeNetwork, networkJournal);
        cfg.networkPolicy = recoveredPolicy;
        WindowsAgentManagedAwgRuntime restored(cfg, restartedInner, h.guard, h.endpoint, h.network, h.journal, [] { return true; });
        h.network->adapterExistsValue = adapterPresence;
        h.runtimeApi->onStop = [&] {
            nativeNetwork->live = false;
            nativeNetwork->routes.clear(); nativeNetwork->addresses.clear(); nativeNetwork->dns.clear();
        };
        const auto before = std::chrono::steady_clock::now();
        const auto stopped = restored.stop(started.handle);
        expect(!stopped.succeeded() && !restored.debtClean() &&
            h.journal->record->phase == AgentManagedAwgJournalPhase::HelperStopped &&
            !networkJournal->records.empty(),
            "delayed/unknown adapter absence silently completed owned cleanup debt");
        expect(!h.endpoint->armed && h.endpoint->removeCalls == 1U && h.runtimeApi->stopCalls == 1U &&
            h.network->helperExitedCalls == 1U && nativeNetwork->routes.empty(),
            "first Stop left dynamic endpoint permit after exact helper exit and successful payload rollback");
        expect(std::chrono::steady_clock::now() - before < std::chrono::seconds(5) &&
            h.native->disableCalls == 0U && h.guard->observeProtectionPolicy() == WindowsWfpProtectionObservation::OwnedOpen &&
            h.native->observeProtectionPolicy() == WindowsWfpProtectionObservation::Absent && h.native->observeOwnedBlocksAbsent(),
            "delayed adapter cleanup waited without bound or released unrelated machine protection");
        h.network->adapterExistsValue = false;
        expect(restored.stop(started.handle).succeeded() && restored.debtClean() && networkJournal->records.empty() &&
            h.guard->tunnelCount() == 0U && !h.endpoint->armed,
            "positive adapter absence did not settle retained cleanup debt");
    }
}

void persistentPostStopReleaseFailureRetainsOwnedDebt()
{
    Harness h;
    auto policy = std::make_shared<FakePayloadPolicy>();
    auto runtime = managedPayloadRuntime(h, policy, h.guard);
    const auto started = runtime->startManaged(candidate(), wireGuard(), payloadQuick());
    expect(started.created(), "persistent cleanup fixture did not start");
    policy->cleanupResult = false;
    const auto before = std::chrono::steady_clock::now();
    expect(!runtime->stop(started.handle).succeeded() && !runtime->debtClean() &&
        h.endpoint->armed && h.endpoint->removeCalls == 0U && !policy->roles.empty(),
        "persistent refusal cleared permits or durable debt without an exact release proof");
    const auto elapsed = std::chrono::steady_clock::now() - before;
    expect(elapsed >= std::chrono::milliseconds(1800) && elapsed < std::chrono::seconds(5) &&
        h.native->disableCalls == 0U, "persistent cleanup wait was unbounded or released machine protection");
    policy->cleanupResult = true;
    expect(runtime->stop(started.handle).succeeded() && runtime->debtClean() && !h.endpoint->armed,
        "retained persistent failure could not be paid by a later Stop");
}

void failedReserveStartSettlesOnceItsAdapterIsGone()
{
    Harness h;
    AmneziaWireGuardAdapter adapter(std::shared_ptr<IAmneziaWireGuardRuntime>(std::shared_ptr<void>{}, &h.runtime));
    h.network->proof.exact = false;
    h.network->adapterExistsSequence = {false};
    h.network->adapterExistsValue = true;
    expect(h.runtime.startManaged(candidate(), wireGuard(), secret("quick-config")).error == VpnAdapterError::CleanupFailure,
        "a failed start with a lingering adapter was reported as clean");
    const auto before = std::chrono::steady_clock::now();
    const auto stops = h.runtimeApi->stopCalls;
    expect(!adapter.abandonedCreationSettled(), "a lingering adapter was taken for a finished cleanup");
    h.runtimeApi->serviceIdleValue = false;
    h.network->adapterExistsValue = false;
    expect(!adapter.abandonedCreationSettled(), "a running helper was taken for a finished cleanup");
    expect(h.runtimeApi->stopCalls == stops && std::chrono::steady_clock::now() - before < std::chrono::seconds(1),
        "the check waited for a helper or an adapter that is still going away");
    h.runtimeApi->serviceIdleValue = true;
    expect(adapter.abandonedCreationSettled() && h.runtime.debtClean(),
        "the failed start blocked its slot after everything was gone");

    h.network->proof.exact = true;
    h.runtimeApi->helperLife->live = true; // The next start owns a fresh live helper.
    const auto started = h.runtime.startManaged(candidate(), wireGuard(), secret("quick-config"));
    expect(started.created(), "the settled slot refused the next start");
    const auto liveStops = h.runtimeApi->stopCalls;
    expect(adapter.abandonedCreationSettled() && h.runtimeApi->stopCalls == liveStops &&
        h.runtime.candidateId(started.handle) == CandidateId, "the check stopped a tunnel that is in use");
    expect(h.runtime.stopAll().succeeded(), "settled fixture did not stop");
}

void unownedLegacyRouteIsRetiredAfterOwnedAdapterDisappears()
{
    Harness primary;
    Harness reserve(std::wstring(WindowsAmneziaWireGuardReserveServiceName), 66U);
    auto policy = std::make_shared<FakePayloadPolicy>();
    auto first = managedPayloadRuntime(primary, policy, primary.guard);
    auto second = managedPayloadRuntime(reserve, policy, primary.guard);
    WindowsAgentManagedAwgRuntimePool pool(first, second);
    const auto active = pool.startManaged(candidate(), wireGuard(), payloadQuick());
    expect(active.created(), "legacy isolation setup failed");
    policy->legacyUnownedRoute = WindowsLanUnderlayRoute{.interfaceLuid = 43U,
        .destination = wireGuard().peer.endpoint.address, .source = v4(192, 168, 1, 20),
        .nextHop = v4(192, 168, 1, 1), .metric = 17U};
    expect(pool.recover().succeeded() && pool.debtClean(),
        "unowned legacy row kept AWG blocked after the exact helper and adapter disappeared");
    expect(primary.journal->record->phase == AgentManagedAwgJournalPhase::Completed &&
        primary.journal->record->observation->errorCode.starts_with("legacy_unowned_route:43:") &&
        policy->roles.empty() && policy->recoveryProofs == std::vector<bool>{true},
        "legacy tuple was not durable before shared mutation bookkeeping retirement");
    // Reproduce a terminal row persisted by the previous .92 cleanup path.
    primary.journal->record->phase = AgentManagedAwgJournalPhase::ProtectedTerminal;
    primary.journal->record->terminalReason = VpnAdapterError::CleanupFailure;
    primary.journal->record->recordDigest = digestAgentManagedAwgJournalRecord(*primary.journal->record);
    expect(pool.recover().succeeded() && pool.debtClean() &&
        primary.journal->record->phase == AgentManagedAwgJournalPhase::Completed,
        "a previously persisted legacy terminal row still blocked AWG at service recovery");
    primary.runtimeApi->helperLife->live = true; // The next start owns a fresh live helper.
    expect(first->startManaged(candidate(), wireGuard(), payloadQuick()).created(), "retired legacy row still blocked the next AWG generation");
    reserve.runtimeStore->saved = {1U};
    expect(!pool.recoveryDebtIsolatedToUnownedLegacyRoutes(), "unrelated second-slot runtime debt used the legacy exception");
}

void separateHelpersStayNeutralUntilAuthenticatedPromotion()
{
    Harness primary;
    Harness reserve(std::wstring(WindowsAmneziaWireGuardReserveServiceName), 66U);
    auto policy = std::make_shared<FakePayloadPolicy>();
    auto first = managedPayloadRuntime(primary, policy, primary.guard);
    auto second = managedPayloadRuntime(reserve, policy, primary.guard);
    WindowsAgentManagedAwgRuntimePool pool(first, second);
    expect(pool.supportsStandby() && pool.capacity() == 2U, "isolated pool did not expose two-slot capability");
    const auto active = pool.startManaged(candidate(), wireGuard(), payloadQuick());
    const auto standby = pool.startManagedStandby(candidate(), wireGuard(), payloadQuick());
    expect(active.created() && standby.created() && active.handle != standby.handle && pool.instances().size() == 2U &&
        pool.interfaceLuid(active.handle) == 55U && pool.interfaceLuid(standby.handle) == 66U, "two helper handles aliased");
    expect(primary.runtimeApi->startCalls == 1U && reserve.runtimeApi->startCalls == 1U &&
        primary.journal->record->request.expectedAdapterGuidNative != reserve.journal->record->request.expectedAdapterGuidNative &&
        primary.journal->record->request.helperServiceName != reserve.journal->record->request.helperServiceName,
        "pool did not start distinct fixed identities");
    const std::string reserveQuick(reserve.runtimeStore->saved.begin(), reserve.runtimeStore->saved.end());
    expect(reserveQuick.find("Address =") == std::string::npos && reserveQuick.find("DNS =") == std::string::npos &&
        reserveQuick.find("Table = off") != std::string::npos && reserveQuick.find("PersistentKeepalive = 1\n") != std::string::npos &&
        reserveQuick.find("AllowedIPs = 0.0.0.0/0") != std::string::npos,
        "standby quick installed payload or lost native peer probe configuration");
    expect(policy->standbyCalls == 1U && policy->commitCalls == 1U &&
        reserve.network->lastPlan.role == WindowsWireGuardNetworkPlanRole::Standby &&
        reserve.network->lastPlan.interfaceAddresses.empty() && reserve.network->lastPlan.routes.empty() &&
        reserve.network->lastPlan.dnsServers.empty() &&
        !reserve.journal->record->observation->payloadActive && reserve.journal->record->networkReceipt->tunnelPermitReceipts.empty() &&
        reserve.journal->record->networkReceipt->dnsPermitReceipts.empty(), "reserve installed payload or published active receipts");
    expect(pool.promoteStandby(standby.handle).error == VpnAdapterError::ObservationFailure && policy->promoteCalls == 0U,
        "reserve installed payload before real native handshake/RX proof");
    reserve.runtimeApi->observation = reserve.nativeObservation(true, true, true);
    expect(vpnAdapterReady(pool.health(standby.handle)) && reserve.journal->record->phase == AgentManagedAwgJournalPhase::TunnelPermitsCommitted,
        "reserve readiness fabricated payload Online or ignored native evidence");
    primary.runtimeApi->observation = primary.nativeObservation(true, true, true);
    expect(vpnAdapterReady(pool.health(active.handle)), "old active publication setup failed");
    primary.runtimeApi->observation = primary.nativeObservation(true, false, false);
    expect(pool.suspendActive(active.handle).succeeded() && pool.promoteStandby(standby.handle).succeeded() &&
        policy->suspendCalls == 1U && policy->promoteCalls == 1U && reserve.journal->record->observation->payloadActive &&
        agentManagedAwgOnlineReady(*reserve.journal->record), "authenticated reserve did not promote through shared durable policy");
    expect(pool.resumeActive(active.handle).succeeded() && policy->resumeCalls == 1U,
        "suspended active could not restore its payload during rollback");
    const auto activeStops = primary.runtimeApi->stopCalls;
    expect(pool.stop(standby.handle).succeeded() && primary.runtimeApi->stopCalls == activeStops &&
        pool.candidateId(active.handle) == CandidateId && policy->roles.contains(55U) && !policy->roles.contains(66U),
        "reserve teardown stopped or released live-slot obligations");
    expect(primary.native->disableCalls == 0U && reserve.native->disableCalls == 0U, "handover released global guard");
    expect(pool.stopAll().succeeded() && pool.debtClean(), "both helper debts did not clean");
}
void mixedReserveAndCleanupFailuresRemainSlotScoped()
{
    Harness primary;
    Harness reserve(std::wstring(WindowsAmneziaWireGuardReserveServiceName), 66U);
    auto policy = std::make_shared<FakePayloadPolicy>();
    auto first = managedPayloadRuntime(primary, policy, primary.guard);
    auto second = managedPayloadRuntime(reserve, policy, primary.guard);
    WindowsAgentManagedAwgRuntimePool pool(first, second);
    const auto standby = pool.startManagedStandby(candidate(), wireGuard(), payloadQuick());
    expect(standby.created() && primary.runtimeApi->startCalls == 0U && reserve.runtimeApi->startCalls == 1U,
        "WG-active mixed reserve used the active AWG helper identity");
    reserve.runtimeApi->stopResult = false;
    expect(!pool.recover().succeeded() && primary.runtimeApi->stopCalls >= 1U && reserve.runtimeApi->stopCalls >= 1U &&
        !pool.debtClean(), "failed slot stopped other-slot recovery or lost cleanup debt");
    reserve.runtimeApi->stopResult = true;
    expect(pool.recover().succeeded() && pool.debtClean(), "repeat recovery did not reconcile both isolated helpers");
    reserve.capabilityResult = false;
    expect(!pool.supportsStandby() && pool.capacity() == 1U && !pool.agentManagedAvailable(),
        "missing second native capability still advertised a reserve");
    bool rejected = false;
    try { WindowsAgentManagedAwgRuntimePool alias(first, first); } catch (const std::invalid_argument&) { rejected = true; }
    expect(rejected, "pool accepted one helper object as two instances");
}
void deadActiveHelperDoesNotPreventReservePromotion()
{
    Harness primary;
    Harness reserve(std::wstring(WindowsAmneziaWireGuardReserveServiceName), 66U);
    auto policy = std::make_shared<FakePayloadPolicy>();
    auto first = managedPayloadRuntime(primary, policy, primary.guard);
    auto second = managedPayloadRuntime(reserve, policy, primary.guard);
    WindowsAgentManagedAwgRuntimePool pool(first, second);
    const auto active = pool.startManaged(candidate(), wireGuard(), payloadQuick());
    const auto standby = pool.startManagedStandby(candidate(), wireGuard(), payloadQuick());
    expect(active.created() && standby.created(), "dead-active setup failed");
    primary.runtimeApi->observation.hardFailure = true; primary.runtimeApi->helperLife->live = false;
    reserve.runtimeApi->observation = reserve.nativeObservation(true, true, true);
    expect(pool.suspendActive(active.handle).succeeded() && primary.journal->record->phase == AgentManagedAwgJournalPhase::Completed &&
        pool.promoteStandby(standby.handle).succeeded(), "dead active helper prevented protected reserve promotion");
    expect(!pool.resumeActive(active.handle).succeeded(), "dead helper claimed rollback restoration");
    expect(pool.stopAll().succeeded() && pool.debtClean() && primary.native->disableCalls == 0U,
        "dead-helper handover released global guard or left debt");
}

void payloadReadbackRetriesOnlyAfterSuccessfulRouteCommit()
{
    Harness h;
    auto policy = std::make_shared<FakePayloadPolicy>();
    auto runtime = managedPayloadRuntime(h, policy, h.guard);
    h.network->exactSequence = {true, false, false, true};
    const auto started = runtime->startManaged(candidate(), wireGuard(), payloadQuick());
    expect(started.created() && h.network->observeCalls == 4U && h.runtimeApi->startCalls == 1U &&
        policy->prepareCalls == 1U && policy->commitCalls == 1U,
        "delayed exact payload publication recreated the helper, repeated writes, or refused before bounded retries");
    expect(runtime->stop(started.handle).succeeded(), "delayed-readback fixture failed cleanup");

    Harness failed;
    auto failedPolicy = std::make_shared<FakePayloadPolicy>();
    auto failedRuntime = managedPayloadRuntime(failed, failedPolicy, failed.guard);
    failed.network->exactSequence = {true, false, false, false, false};
    const auto rejected = failedRuntime->startManaged(candidate(), wireGuard(), payloadQuick());
    expect(!rejected.created() && rejected.error == VpnAdapterError::NetworkGuardFailure &&
        failed.network->observeCalls == 5U && failed.runtimeApi->startCalls == 1U,
        "persistent payload mismatch was accepted or retries exceeded three 250ms waits");
}

void failedRouteLifetimeCommitFailsConnectBeforeOnlinePublication()
{
    Harness h;
    auto policy = std::make_shared<FakePayloadPolicy>();
    policy->commitResult = false; // Includes failed temporary-route promotion.
    auto runtime = managedPayloadRuntime(h, policy, h.guard);
    const auto rejected = runtime->startManaged(candidate(), wireGuard(), payloadQuick());
    expect(!rejected.created() && rejected.error == VpnAdapterError::NetworkGuardFailure &&
        policy->commitCalls == 1U && h.runtimeApi->stopCalls > 0U && runtime->debtClean() &&
        std::ranges::find(h.journal->phases, AgentManagedAwgJournalPhase::TunnelPermitsCommitted) == h.journal->phases.end(),
        "route lifetime commit failure was hidden until a later Online route expiration");
}

void inversePayloadProofTracksCommittedRoutesDnsAndPromotion()
{
    Harness primary;
    Harness reserve(std::wstring(WindowsAmneziaWireGuardReserveServiceName), 66U);
    auto policy = std::make_shared<FakePayloadPolicy>();
    policy->inverse = true;
    policy->inverseRoutes = {p4(8, 8, 8, 0, 24), p4(10, 8, 0, 1, 32)};
    for (unsigned index = 0U; index < 64U; ++index)
        policy->inverseRoutes.push_back(p4(8, 9, 0, static_cast<std::uint8_t>(index), 32));
    auto first = managedPayloadRuntime(primary, policy, primary.guard);
    auto second = managedPayloadRuntime(reserve, policy, primary.guard);
    WindowsAgentManagedAwgRuntimePool pool(first, second);
    const auto active = pool.startManaged(candidate(), wireGuard(), payloadQuick());
    const auto standby = pool.startManagedStandby(candidate(), wireGuard(), payloadQuick());
    expect(active.created() && standby.created(), "inverse committed payload could not start");
    const auto assertCommitted = [&](const Harness& harness) {
        const auto& record = *harness.journal->record;
        expect(record.request.expectedAllowedRoutes == wireGuard().peer.allowedNetworks &&
            harness.network->lastPlan.inverseMode && (record.observation->payloadActive
                ? harness.network->lastPlan.routes == policy->inverseRoutes : harness.network->lastPlan.routes.empty()) &&
            harness.network->lastPlan.dnsServers.empty(), "native proof used peer AllowedIPs or unpublished DNS");
        if (record.observation->payloadActive)
            expect(record.observation->network.ownedRoutes == policy->inverseRoutes &&
                record.observation->network.dnsServers.empty() && record.networkReceipt->dnsPermitReceipts.empty(),
                "inverse receipt claimed original routes or adapter-wide DNS");
    };
    assertCommitted(primary); assertCommitted(reserve);
    policy->inverseRoutes.push_back(p4(9, 9, 9, 9, 32));
    primary.runtimeApi->observation = primary.nativeObservation(true, true, true);
    reserve.runtimeApi->observation = reserve.nativeObservation(true, true, true);
    expect(vpnAdapterReady(pool.health(active.handle)) && vpnAdapterReady(pool.health(standby.handle)),
        "learned committed inverse routes broke active or standby health");
    assertCommitted(primary); assertCommitted(reserve);
    expect(pool.suspendActive(active.handle).succeeded() && pool.promoteStandby(standby.handle).succeeded(),
        "inverse standby could not promote through committed proof");
    assertCommitted(reserve);
    expect(agentManagedAwgOnlineReady(*reserve.journal->record), "promoted inverse receipt failed Online validation");
    expect(pool.resumeActive(active.handle).succeeded(), "inverse suspended payload could not resume");
    assertCommitted(primary);
    policy->planAvailable = false;
    expect(pool.health(active.handle).hardFailure, "missing committed payload plan granted health proof");
    policy->planAvailable = true;
    expect(pool.stopAll().succeeded(), "inverse fake cleanup failed");
}

// Exercise the actual async JSONL sink and the runtime's failure path. The
// fake cleanup deliberately writes a different error after the original one.
std::vector<nlohmann::json> diagnosticAttempt(const std::function<void()>& attempt)
{
    namespace diag = devour::diagnostics;
    static std::uint64_t sequence = 0;
    const auto base = std::filesystem::canonical(std::filesystem::temp_directory_path());
    const auto drive = base.root_name().native();
    expect(drive.size() == 2 && drive[0] != L'W' && drive[0] != L'w', "unsafe diagnostic test TEMP");
    const auto parent = base / ("awg-native-diagnostic-" + std::to_string(GetCurrentProcessId()) + "-" +
        std::to_string(++sequence) + "-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    expect(std::filesystem::create_directory(parent), "diagnostic test parent not created");
    struct Cleanup {
        std::filesystem::path path;
        ~Cleanup() { diag::stop(); std::error_code ignored; std::filesystem::remove_all(path, ignored); }
    } cleanup{parent};
    const auto directory = parent / "logs";
    expect(diag::start({directory, diag::Role::Agent}), "diagnostic test sink did not start");
    attempt();
    diag::stop();
    std::vector<nlohmann::json> failures;
    for (const auto& file : std::filesystem::directory_iterator(directory)) {
        if (file.path().extension() != ".jsonl") continue;
        std::ifstream input(file.path());
        std::string line;
        while (std::getline(input, line)) {
            const auto event = nlohmann::json::parse(line);
            const auto& fields = event.at("fields");
            if (event.at("event") == "runtime_failure" && fields.value("operation", 0U) == 114U &&
                fields.value("probe_stage", 0U) >= 20U) {
                // Only fixed numeric fields: no executable/endpoint/config data.
                for (const auto& [key, value] : fields.items()) {
                    (void)key; expect(value.is_number_unsigned(), "AWG diagnostic contains nonnumeric value");
                }
                failures.push_back(fields);
            }
        }
    }
    return failures;
}

void exactNativeDiagnosticsSurviveCleanupAndKeepWrapperFlags()
{
    struct Case { unsigned kind, stage, flags, substep, status; };
    const std::vector<Case> cases{
        {0,20,1,2901,0x8032000dU}, // native guard reconcile
        {1,20,2,4050,0},          // guard phase journal
        {2,21,1,1901,0x80320009U}, // native endpoint provider error
        {3,21,2,4011,0},          // digest policy proof
        {4,21,4,1902,5},          // exact endpoint native read
        {5,21,8,4050,0},          // endpoint phase journal
        {6,22,1,3901,1168},       // native endpoint registration
        {7,23,18,4030,0},         // payload prepare policy
        {8,23,18,3901,87},        // payload commit native
        {9,23,18,4032,0},         // standby prepare policy
        {10,23,18,4035,0},        // missing committed payload plan
        {11,23,18,3902,1168},     // exact native network proof, all retries
        {12,23,18,3901,13},       // policy readback
        {13,23,17,4040,0},        // final endpoint proof
        {14,23,20,4050,0},        // final phase journal
    };
    for (const auto& test : cases) {
        Harness h;
        auto policy = std::make_shared<FakePayloadPolicy>();
        auto runtime = managedPayloadRuntime(h, policy, h.guard);
        switch (test.kind) {
        case 0: h.native->reconcileResult = false; h.native->nativeStatus = test.status; break;
        case 1: h.journal->failedWritePhase = AgentManagedAwgJournalPhase::GlobalBlockArmed; break;
        case 2: h.endpoint->armResult = false; h.endpoint->nativeStatus = test.status; break;
        case 3: h.endpoint->applicationDigest = managed_awg_fixture::h('2'); break;
        case 4: h.endpoint->observeResult = false; h.endpoint->nativeStatus = test.status; break;
        case 5: h.journal->failedWritePhase = AgentManagedAwgJournalPhase::EndpointPermitArmed; break;
        case 6: policy->registerResult = false; policy->nativeStatus = test.status; break;
        case 7: policy->prepareResult = false; break;
        case 8: policy->commitResult = false; policy->nativeStatus = test.status; break;
        case 9: policy->prepareResult = false; break;
        case 10: policy->planAvailable = false; break;
        case 11: h.network->exactSequence = {true, false, false, false, false}; h.network->nativeStatus = test.status; break;
        case 12: policy->observeResult = false; policy->nativeStatus = test.status; break;
        case 13: h.endpoint->failObserveCall = 3; break;
        case 14: h.journal->failedWritePhase = AgentManagedAwgJournalPhase::TunnelPermitsCommitted; break;
        default: throw std::runtime_error("unknown diagnostic case");
        }
        const auto failures = diagnosticAttempt([&] {
            const auto result = test.kind == 9
                ? runtime->startManagedStandby(candidate(), wireGuard(), payloadQuick())
                : runtime->startManaged(candidate(), wireGuard(), payloadQuick());
            expect(!result.created(), "diagnostic injection unexpectedly started");
        });
        expect(failures.size() == 1, "missing/duplicate AWG wrapper diagnostic for case " + std::to_string(test.kind));
        const auto& failure = failures.front();
        expect(failure.at("probe_stage") == test.stage && failure.at("error") == test.flags &&
            failure.at("native_substep") == test.substep && failure.at("system_error") == test.status,
            "wrong exact diagnostic for case " + std::to_string(test.kind) + ": " + failure.dump());
    }
}

void diagnosticRetryClearsRecoveredFailuresAndScopeRestoresCaller()
{
    WindowsManagedAwgDiagnosticScope outer;
    windowsManagedAwgDiagnosticFailure(static_cast<WindowsManagedAwgDiagnosticStep>(4999), 123);
    Harness h;
    auto policy = std::make_shared<FakePayloadPolicy>();
    auto runtime = managedPayloadRuntime(h, policy, h.guard);
    h.network->exactSequence = {true, false, false, true};
    h.network->nativeStatus = 1168;
    const auto failures = diagnosticAttempt([&] {
        const auto result = runtime->startManaged(candidate(), wireGuard(), payloadQuick());
        expect(result.created(), "recovered proof did not start");
        expect(runtime->stop(result.handle).succeeded(), "recovered proof cleanup failed");
    });
    expect(failures.empty(), "successful retry emitted failure");
    const auto detail = windowsManagedAwgDiagnosticDetail();
    expect(static_cast<unsigned>(detail.step) == 4999 && detail.status == 123,
        "managed start leaked/replaced its caller diagnostic context");
}
} // namespace

int main()
{
    const std::vector<std::pair<std::string, std::function<void()>>> tests{
        {"prepare before start", startPreparesAndPersistsBeforeNativeStart},
        {"executable policy refuses managed AWG start before mutation", executablePolicyRefusesManagedStartBeforeMutation},
        {"interface host CIDR before helper", managedStartAcceptsInterfaceHostCidrButRejectsNoncanonicalRouteBeforeHelper},
        {"capability before seal", missingCapabilityFailsBeforeSecretSeal},
        {"owner authority", ownerContextFencesPreparedAuthority},
        {"failure retains guard", identityAndNetworkFailuresRetainGuardDebt},
        {"online publication", publicationRequiresNativeAuthRxAndDurablePhaseEight},
        {"health mismatches", healthMismatchesFailClosed},
        {"cleanup order", cleanupStopsAndProvesAbsenceBeforeCompletion},
        {"debt remains", disabledUnknownJournalRemainsDebt},
        {"real owner factory", realOwnerFactoryRejectsMissingPrincipalLogonEpoch},
        {"durable boundary failures", durableBoundaryFailuresNeverPublishOrRelease},
        {"isolated helpers and promotion", separateHelpersStayNeutralUntilAuthenticatedPromotion},
        {"bounded capability verifier calls and fresh activation pins", capabilitySnapshotVerifiesEachUniqueRuntimeOnceAndActivationRechecksPins},
        {"mixed reserve and recovery", mixedReserveAndCleanupFailuresRemainSlotScoped},
        {"pending route receipt helper lifetime teardown", pendingRouteReceiptStillStopsExactHelperBeforeRetryingRollback},
        {"restarted AWG first Stop pays transient route and filter debt", restartedManagedAwgFirstStopPaysTransientNetworkDebt},
        {"empty and completed AWG Stop retries absence", postStopTransientCleanupAlsoCoversEmptyAndCompletedJournals},
        {"stopped recovered AWG helper revokes endpoint despite delayed adapter absence", stoppedRecoveredHelperRevokesEndpointDespiteDelayedAdapterAbsence},
        {"persistent AWG Stop failure stays protected and bounded", persistentPostStopReleaseFailureRetainsOwnedDebt},
        {"failed AWG reserve start settles once its adapter is gone", failedReserveStartSettlesOnceItsAdapterIsGone},
        {"legacy route retirement permits next AWG generation", unownedLegacyRouteIsRetiredAfterOwnedAdapterDisappears},
        {"dead active helper promotion", deadActiveHelperDoesNotPreventReservePromotion},
        {"bounded delayed payload readback", payloadReadbackRetriesOnlyAfterSuccessfulRouteCommit},
        {"route lifetime commit fails connect before Online", failedRouteLifetimeCommitFailsConnectBeforeOnlinePublication},
        {"inverse committed startup health promotion receipt", inversePayloadProofTracksCommittedRoutesDnsAndPromotion},
        {"exact native diagnostic stages flags cleanup (15 cases)", exactNativeDiagnosticsSurviveCleanupAndKeepWrapperFlags},
        {"diagnostic recovered retry and caller isolation", diagnosticRetryClearsRecoveredFailuresAndScopeRestoresCaller},
    };
    std::size_t passed = 0;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& ex) {
            std::cerr << "[FAIL] " << name << ": " << ex.what() << '\n';
        }
    }
    return passed == tests.size() ? 0 : 1;
}

#else
int main() { return 0; }
#endif
