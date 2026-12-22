#include "agent/windows/WindowsWireGuardWfpLeakGuard.h"
#include "agent/windows/WindowsWfpObservationReuse.h"
#include "agent/windows/WindowsBootstrapProtectionRelease.h"
#include "agent/windows/WindowsManagedAwgDiagnostics.h"
#include "agent/windows/WindowsInversePolicyService.h"
#include "agent/windows/WindowsProtectionCoordinator.h"
#include "agent/LocalAgentWire.h"
#include "agent/WindowsClientUserContract.h"
#include "CorpVpnRouteFixture.h"
#include "agent/OpenVpnLanProfile.h"
#include "../../tools/diagnostics/WindowsForeignVpnConnectEvaluationPlan.h"
#include <objbase.h>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <functional>
#include <fstream>
#include <future>
#include <chrono>
#include <thread>
#include <iostream>
#include <memory>
#include <map>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace devour::agent {
class DiagnosticActorTestFixture {
public:
    static AuthenticatedDiagnosticActor make(const std::uint8_t principal,
        const std::shared_ptr<const IDiagnosticActorLifetime>& lifetime)
    {
        AuthenticatedDiagnosticActor::OwnerKey owner{}, user{}, logon{};
        owner[0] = 9U; user[0] = principal; logon[0] = 3U;
        return AuthenticatedDiagnosticActor(owner, 1U, lifetime, user, logon);
    }
    static AuthenticatedDiagnosticActor freshProcess(const std::uint8_t process,
        const std::uint8_t principal, const std::shared_ptr<const IDiagnosticActorLifetime>& lifetime)
    {
        AuthenticatedDiagnosticActor::OwnerKey owner{}, user{}, logon{};
        owner[0] = process; logon[0] = 3U;
        user = windowsUserPrincipalDigest(principal == 1U
            ? "S-1-5-21-1111111111-2222222222-3333333333-1001"
            : "S-1-5-21-1111111111-2222222222-3333333333-1002");
        return AuthenticatedDiagnosticActor(owner, 1U, lifetime, user, logon);
    }
};
}

namespace {

using devour::agent::IWindowsWfpNativeApi;
using devour::agent::IWindowsWfpReconciliationTransaction;
using devour::agent::IWindowsWfpOwnedPolicyRemovalTransaction;
using devour::agent::makeWindowsWfpGuardDesiredState;
using devour::agent::MaximumWindowsWfpGuardTunnels;
using devour::agent::removeWindowsWfpOwnedPolicy;
using devour::agent::removeWindowsWfpOwnedPolicyTransaction;
using devour::agent::reconcileWindowsWfpGuardPolicyTransaction;
using devour::agent::RoutingRuleNetwork;
using devour::agent::windowsWfpGuardFilterEnumerationOptions;

const std::array lanDnsCallers{
    devour::agent::WindowsWfpLanDnsCaller{{1U}, {2U}},
    devour::agent::WindowsWfpLanDnsCaller{{3U}, {4U}},
};
using devour::agent::windowsWfpGuardFilterIdentity;
using devour::agent::windowsWfpGuardRoleScope;
using devour::agent::windowsWfpOwnedPolicySnapshotIsSafeToRemove;
using devour::agent::WindowsWfpGuardAction;
using devour::agent::WindowsWfpGuardConditionKind;
using devour::agent::WindowsWfpGuardDesiredState;
using devour::agent::WindowsWfpGuardFilter;
using devour::agent::WindowsWfpGuardFilterIdentity;
using devour::agent::WindowsWfpGuardFilterRole;
using devour::agent::WindowsWfpGuardFilterScope;
using devour::agent::WindowsWfpGuardProviderStatus;
using devour::agent::WindowsWfpOwnedPolicyFilterSnapshot;
using devour::agent::WindowsWfpOwnedPolicySnapshot;
using devour::agent::WindowsWfpGuardTunnel;
using devour::agent::WindowsWireGuardWfpLeakGuard;
using devour::agent::WireGuardAddressFamily;
using devour::agent::WireGuardEndpoint;
using devour::agent::WireGuardIpAddress;
using devour::agent::WireGuardIpPrefix;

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
    WireGuardIpAddress address;
    address.family = WireGuardAddressFamily::Ipv4;
    address.bytes[0] = a;
    address.bytes[1] = b;
    address.bytes[2] = c;
    address.bytes[3] = d;
    return address;
}

[[nodiscard]] WireGuardIpAddress ipv6()
{
    WireGuardIpAddress address;
    address.family = WireGuardAddressFamily::Ipv6;
    address.bytes = {
        0x20U, 0x01U, 0x0dU, 0xb8U,
        0U, 0U, 0U, 0U,
        0U, 0U, 0U, 0U,
        0U, 0U, 0U, 9U};
    return address;
}

[[nodiscard]] WireGuardEndpoint ipv4Endpoint(
    const std::uint8_t last = 9U)
{
    return {
        .address = ipv4(198U, 51U, 100U, last),
        .port = 51820U,
    };
}

[[nodiscard]] std::optional<WindowsWfpGuardDesiredState>
stateFor(std::vector<WindowsWfpGuardTunnel> tunnels)
{
    return makeWindowsWfpGuardDesiredState(tunnels);
}

[[nodiscard]] const WindowsWfpGuardFilter& filter(
    const WindowsWfpGuardDesiredState& state,
    const WindowsWfpGuardFilterRole role,
    const std::uint64_t scopeLuid = 0U)
{
    const auto iterator = std::find_if(
        state.filters.begin(),
        state.filters.end(),
        [role, scopeLuid](const WindowsWfpGuardFilter& candidate) {
            return candidate.role == role &&
                candidate.scopeLuid == scopeLuid;
        });
    if (iterator == state.filters.end()) {
        throw std::runtime_error("expected filter is absent");
    }
    return *iterator;
}

[[nodiscard]] std::size_t countRole(
    const WindowsWfpGuardDesiredState& state,
    const WindowsWfpGuardFilterRole role)
{
    return static_cast<std::size_t>(std::count_if(
        state.filters.begin(),
        state.filters.end(),
        [role](const WindowsWfpGuardFilter& candidate) {
            return candidate.role == role;
        }));
}

[[nodiscard]] bool hasRole(
    const WindowsWfpGuardDesiredState& state,
    const WindowsWfpGuardFilterRole role)
{
    return countRole(state, role) > 0U;
}

[[nodiscard]] WindowsWfpOwnedPolicySnapshot ownedPolicySnapshot(
    const std::size_t filters = 1U)
{
    WindowsWfpOwnedPolicySnapshot snapshot{
        .providerPresent = true,
        .providerMarkerMatches = true,
        .subLayerPresent = true,
        .subLayerProviderKeyMatches = true,
        .subLayerMarkerMatches = true,
    };
    snapshot.filters.assign(filters, WindowsWfpOwnedPolicyFilterSnapshot{
        .providerKeyMatches = true,
        .subLayerKeyMatches = true,
        .ownershipTagMatches = true,
    });
    return snapshot;
}

class FakeOwnedPolicyRemovalTransaction final
    : public IWindowsWfpOwnedPolicyRemovalTransaction {
public:
    explicit FakeOwnedPolicyRemovalTransaction(
        WindowsWfpOwnedPolicySnapshot initial = ownedPolicySnapshot())
        : state(std::move(initial))
    {
    }

    [[nodiscard]] bool begin() noexcept override
    {
        ++beginCalls;
        if (failBegin) {
            return false;
        }
        staged = state;
        return true;
    }

    [[nodiscard]] std::optional<WindowsWfpOwnedPolicySnapshot>
    loadExactlyOwnedPolicySnapshot() noexcept override
    {
        ++snapshotCalls;
        if (failSnapshot || !staged.has_value()) {
            return std::nullopt;
        }
        return *staged;
    }

    [[nodiscard]] bool deleteFilters() noexcept override
    {
        ++deleteFilterCalls;
        if (failDeleteFilters || !staged.has_value()) {
            return false;
        }
        staged->filters.clear();
        return true;
    }

    [[nodiscard]] bool deleteSubLayer() noexcept override
    {
        ++deleteSubLayerCalls;
        if (failDeleteSubLayer || !staged.has_value()) {
            return false;
        }
        staged->subLayerPresent = false;
        return true;
    }

    [[nodiscard]] bool deleteProvider() noexcept override
    {
        ++deleteProviderCalls;
        if (failDeleteProvider || !staged.has_value()) {
            return false;
        }
        staged->providerPresent = false;
        return true;
    }

    [[nodiscard]] bool commit() noexcept override
    {
        ++commitCalls;
        if (failCommit || !staged.has_value()) {
            return false;
        }
        state = *staged;
        return true;
    }

    [[nodiscard]] bool verifyAbsent() noexcept override
    {
        ++verifyAbsentCalls;
        return !failVerifyAbsent &&
            !state.providerPresent &&
            !state.subLayerPresent &&
            state.filters.empty();
    }

    WindowsWfpOwnedPolicySnapshot state;
    std::optional<WindowsWfpOwnedPolicySnapshot> staged;
    bool failBegin{false};
    bool failSnapshot{false};
    bool failDeleteFilters{false};
    bool failDeleteSubLayer{false};
    bool failDeleteProvider{false};
    bool failCommit{false};
    bool failVerifyAbsent{false};
    std::size_t beginCalls{0U};
    std::size_t snapshotCalls{0U};
    std::size_t deleteFilterCalls{0U};
    std::size_t deleteSubLayerCalls{0U};
    std::size_t deleteProviderCalls{0U};
    std::size_t commitCalls{0U};
    std::size_t verifyAbsentCalls{0U};
};

class FakeWfpNativeApi final : public IWindowsWfpNativeApi {
public:
    bool reconcileTunnelDnsProtection(const std::span<const WindowsWfpGuardTunnel> tunnels) noexcept override
    {
        ++dnsReconcileCalls;
        const auto desired = devour::agent::makeWindowsWfpTunnelDnsProtection(tunnels);
        if (failDnsPublication || !desired) return false;
        dnsFilters = *desired;
        if (dnsFilters.empty()) lanDnsFilters.clear();
        return true;
    }
    bool observeTunnelDnsProtection(const std::span<const WindowsWfpGuardTunnel> tunnels) noexcept override
    {
        const auto desired = devour::agent::makeWindowsWfpTunnelDnsProtection(tunnels);
        return !failDnsReadback && desired && dnsFilters == *desired;
    }
    bool reconcileTunnelIpv6Protection(const std::span<const WindowsWfpGuardTunnel> tunnels,
        const std::span<const std::uint64_t> limited) noexcept override
    {
        const auto desired = devour::agent::makeWindowsWfpTunnelIpv6Protection(tunnels, limited);
        if (!desired) return false;
        ipv6Filters = *desired;
        return true;
    }
    bool observeTunnelIpv6Protection() noexcept override { return !failIpv6Readback; }
    std::vector<WindowsWfpGuardFilter> ipv6Filters;
    bool failIpv6Readback{false};
    bool retireRoutingRulesForTunnel(const std::uint64_t luid) noexcept override
    {
        lastRetiredRoutingLuid = luid;
        return !failRoutingRetirement;
    }
    std::uint64_t lastRetiredRoutingLuid{0U};
    bool failRoutingRetirement{false};
    std::size_t dnsReconcileCalls{0U};
    bool failDnsPublication{false};
    bool failDnsReadback{false};
    std::vector<WindowsWfpGuardFilter> dnsFilters;
    std::vector<WindowsWfpGuardFilter> lanDnsFilters;
    bool setLanDns(const std::optional<devour::agent::WindowsLanDnsBinding>& binding) noexcept override
    {
        if (!binding) { lanDnsFilters.clear(); return true; }
        const auto permits = devour::agent::makeWindowsWfpLanDnsPermits(*binding,
            std::span{lanDnsCallers}.first(binding->useRulesResolver ? 2U : 1U));
        if (dnsFilters.empty() || !permits) return false;
        lanDnsFilters = *permits;
        return true;
    }
    std::optional<std::vector<std::uint8_t>> applicationIdForExecutable(const std::string_view path) noexcept override
    {
        if (failApplicationId || path == missingApplicationPath) return {};
        return std::vector<std::uint8_t>(path.begin(), path.end());
    }
    bool failApplicationId{false};
    std::string missingApplicationPath;
    bool setDirectLanChoice(const std::optional<WireGuardEndpoint>&, bool = false) noexcept override
    { ++directLanCalls; return true; }
    std::size_t directLanCalls{0U};
    void interruptBlockingOpenOnly() noexcept override
    { ++interruptionCalls; if (stoppedCleanupNative) stoppedCleanupNative->interruptBlockingOpenOnly(); }
    void deferBootstrapAuthorityReconciliation(const bool blocked) noexcept override
    { authorityReconciliationDeferred = blocked; }
    bool resetBlockingInterruptionAfterCleanup() noexcept override
    {
        ++interruptionResetCalls;
        return stoppedCleanupNative ? stoppedCleanupNative->resetBlockingInterruptionAfterCleanup() : observeOwnedBlocksAbsent();
    }
    bool retireAndResetStoppedOwnerReleaseAfterCleanup() noexcept override
    {
        if (!stoppedCleanupNative) return IWindowsWfpNativeApi::retireAndResetStoppedOwnerReleaseAfterCleanup();
        ++interruptionResetCalls;
        if (beforeStoppedCleanup) beforeStoppedCleanup();
        return stoppedCleanupNative->retireAndResetStoppedOwnerReleaseAfterCleanup();
    }
    std::shared_ptr<devour::agent::WindowsSystemWfpNativeApi> stoppedCleanupNative;
    std::function<void()> beforeStoppedCleanup;
    std::size_t interruptionResetCalls{0U};
    [[nodiscard]] bool setProtectionPersistence(const bool persistent) noexcept override
    {
        if (failPersistence) return false;
        requestedPersistentLifetime = persistent;
        persistentLifetime = devour::agent::windowsWfpGuardPersistentLifetime(persistent, {},
            sessionOnlyLifetime, state && state->inverseMode);
        return true;
    }

    bool setSessionOnlyPolicyLifetime(const bool sessionOnly) noexcept override
    {
        sessionOnlyLifetime = sessionOnly;
        return true;
    }

    void endSessionWithoutGuardDestructor() noexcept
    {
        // Models BFE RPC rundown, not a C++ destructor or orderly service stop.
        if (!persistentLifetime) state.reset();
        ipv6Filters.clear();
    }

    [[nodiscard]] devour::agent::WindowsWfpProtectionObservation observeProtectionPolicy() noexcept override
    {
        ++policyObservationCalls;
        using Observation = devour::agent::WindowsWfpProtectionObservation;
        if (failRead || failObservation || foreignOwnedPolicy || unknownOwnedPermit) return Observation::Unknown;
        return !state ? Observation::Absent : state->globalGuardEnabled ? Observation::Protected : Observation::OwnedOpen;
    }
    [[nodiscard]] bool reconcileAtomically(
        const WindowsWfpGuardDesiredState& desired,
        const bool createIfAbsent = true) noexcept override
    { return reconcileSelectorScope(desired, createIfAbsent, false); }

    [[nodiscard]] bool reconcileAuthorizedSelectorPolicyAtomically(
        const WindowsWfpGuardDesiredState& desired, const bool createIfAbsent = true) noexcept override
    { return reconcileSelectorScope(desired, createIfAbsent, true); }

    [[nodiscard]] bool reconcileSelectorScope(const WindowsWfpGuardDesiredState& desired,
        const bool createIfAbsent, const bool authorizedSelectorReplacement) noexcept
    {
        ++reconcileCalls;
        const bool retainedSelectors = state && std::ranges::any_of(state->filters, [](const auto& filter) {
            return filter.role >= WindowsWfpGuardFilterRole::InverseBlockIpv4 &&
                filter.role <= WindowsWfpGuardFilterRole::ApplicationDhcpIpv6;
        });
        if (failRead || foreignOwnedPolicy) return false;
        if (!desired.inverseMode && retainedSelectors && !authorizedSelectorReplacement) {
            ++refusedSelectorReplacements;
            return false;
        }
        lastDesired = desired;
        if (publicationAdmission) {
            try { if (!publicationAdmission(desired)) return false; }
            catch (...) { return false; }
        }
        if (std::ranges::any_of(desired.filters, [](const auto& filter) {
            return filter.action == WindowsWfpGuardAction::Block;
        })) ++blockPublications;
        if (beforeReconcileCommit) beforeReconcileCommit();
        if (failReconcile) {
            return false;
        }
        if (!createIfAbsent && !state.has_value() && !desired.tunnels.empty()) {
            return false;
        }
        if (createIfAbsent || state.has_value()) {
            const auto merged = effective(desired);
            if (!merged) {
                return false;
            }
            state = merged;
            persistentLifetime = devour::agent::windowsWfpGuardPersistentLifetime(requestedPersistentLifetime, {},
                sessionOnlyLifetime, desired.inverseMode);
        }
        return true;
    }

    [[nodiscard]] bool observeExactly(
        const WindowsWfpGuardDesiredState& desired) noexcept override
    {
        ++observeCalls;
        lastObservation = desired;
        if (observationAdmission) {
            try { if (!observationAdmission(desired)) return false; }
            catch (...) { return false; }
        }
        return !failObservation && state == effective(desired);
    }

    [[nodiscard]] bool disableGlobally() noexcept override
    {
        ++disableCalls;
        if (failDisable || (state && !state->retainedLanRoutes.empty())) {
            return false;
        }
        state.reset();
        return true;
    }

    [[nodiscard]] bool removeOwnedPolicy() noexcept override
    {
        ++removeOwnedPolicyCalls;
        if (unknownOwnedPermit) return false;
        FakeOwnedPolicyRemovalTransaction transaction(
            state.has_value() ? ownedPolicySnapshot(state->filters.size())
                              : WindowsWfpOwnedPolicySnapshot{});
        transaction.failDeleteFilters = failRemoveOwnedPolicy;
        if (foreignOwnedPolicy) {
            if (transaction.state.filters.empty()) {
                transaction.state.filters.push_back({});
            }
            transaction.state.filters.front().ownershipTagMatches = false;
        }
        if (!removeWindowsWfpOwnedPolicyTransaction(transaction)) {
            return false;
        }
        state.reset();
        return true;
    }

    [[nodiscard]] bool removeOwnedBlocksForOwnerRelease() noexcept override
    {
        ++ownerReleaseSweeps;
        if (ownerReleaseFailuresRemaining != 0U) {
            --ownerReleaseFailuresRemaining;
            return false;
        }
        return removeOwnedBlocksInScope(true);
    }

    [[nodiscard]] bool removeOwnedBlocks() noexcept override
    { return removeOwnedBlocksInScope(true); }

    [[nodiscard]] bool removeOwnedGlobalBlocks() noexcept override
    { return removeOwnedBlocksInScope(false) && observeOwnedBlocksAbsentInScope(false); }

    [[nodiscard]] bool removeOwnedBlocksInScope(const bool includeRetainedSplit) noexcept
    {
        ++removeOwnedBlocksCalls;
        removalScopes.push_back(includeRetainedSplit);
        if (failRemoveOwnedPolicy || foreignOwnedPolicy) return false;
        unknownOwnedBlock = false;
        unknownOwnedPermit = false;
        persistentLifetime = false;
        if (state) {
            std::erase_if(state->filters, [includeRetainedSplit](const auto& filter) {
                return filter.action == WindowsWfpGuardAction::Block &&
                    devour::agent::detail::windowsWfpOwnedBlockSweepIncludesRole(filter.role, includeRetainedSplit);
            });
            state->globalGuardEnabled = false;
            state->retainedLanRoutes.clear();
            if (!includeRetainedSplit) persistentLifetime = std::ranges::any_of(state->filters, [](const auto& filter) {
                return filter.action == WindowsWfpGuardAction::Block;
            });
        }
        return true;
    }

    [[nodiscard]] bool prepareOpenPolicy(const bool createIfAbsent) noexcept override
    { return prepareOpenPolicyInScope(createIfAbsent, true); }

    [[nodiscard]] bool prepareGlobalOpenPolicy(const bool createIfAbsent) noexcept override
    { return prepareOpenPolicyInScope(createIfAbsent, false); }

    [[nodiscard]] bool prepareOpenPolicyInScope(const bool createIfAbsent, const bool includeRetainedSplit) noexcept
    {
        ++openPreparationCalls;
        if (!removeOwnedBlocksInScope(includeRetainedSplit)) return false;
        lastDesired = makeWindowsWfpGuardDesiredState({});
        if (createIfAbsent && !state) state = lastDesired;
        return observeOwnedBlocksAbsentInScope(includeRetainedSplit);
    }

    [[nodiscard]] bool observeOwnedBlocksAbsent() noexcept override
    { return observeOwnedBlocksAbsentInScope(true); }

    [[nodiscard]] bool observeOwnedGlobalBlocksAbsent() noexcept override
    { return observeOwnedBlocksAbsentInScope(false); }

    [[nodiscard]] bool observeOwnedBlocksAbsentInScope(const bool includeRetainedSplit) noexcept
    {
        ++ownedBlockObservationCalls;
        observationScopes.push_back(includeRetainedSplit);
        return !failRead && !failObservation && !foreignOwnedPolicy && !unknownOwnedBlock &&
            (!state || std::ranges::none_of(state->filters, [includeRetainedSplit](const auto& filter) {
                return filter.action == WindowsWfpGuardAction::Block &&
                    devour::agent::detail::windowsWfpOwnedBlockSweepIncludesRole(filter.role, includeRetainedSplit);
            }));
    }

    [[nodiscard]] devour::agent::WindowsWfpOwnedBlockObservation observeOwnedBlockDebt() noexcept override
    {
        using Debt = devour::agent::WindowsWfpOwnedBlockObservation;
        if (failRead || failObservation || foreignOwnedPolicy) { ++ownedBlockObservationCalls; return Debt::Unknown; }
        return observeOwnedBlocksAbsent() ? Debt::Absent : Debt::Present;
    }

    std::optional<std::vector<WireGuardIpPrefix>> retainedLanRoutes() noexcept override
    {
        if (failRead) {
            return std::nullopt;
        }
        return state ? state->retainedLanRoutes : std::vector<WireGuardIpPrefix>{};
    }

    bool releaseLanPolicy() noexcept override
    {
        if (failRelease || failRead) {
            return false;
        }
        if (state) {
            if (std::any_of(state->tunnels.begin(), state->tunnels.end(),
                    [](const auto& tunnel) { return !tunnel.lanRoutes.empty(); })) {
                return false;
            }
            state = makeWindowsWfpGuardDesiredState(
                state->tunnels,
                std::span<const WireGuardIpPrefix>{},
                state->globalGuardEnabled, state->inverseMode, state->inversePrefixes,
                state->applicationsMode, state->applications);
        }
        return true;
    }

    std::optional<WindowsWfpGuardDesiredState> effective(
        const WindowsWfpGuardDesiredState& desired) const
    {
        const auto retained = state ? state->retainedLanRoutes
                                    : std::vector<WireGuardIpPrefix>{};
        if (!retained.empty() && !desired.retainedLanRoutes.empty() &&
            retained != desired.retainedLanRoutes) {
            return std::nullopt;
        }
        const bool retainedGlobal = state && state->globalGuardEnabled;
        return makeWindowsWfpGuardDesiredState(desired.tunnels,
            retained.empty() ? desired.retainedLanRoutes : retained,
            !desired.inverseMode && (desired.globalGuardEnabled || retainedGlobal),
            desired.inverseMode, desired.inversePrefixes, desired.applicationsMode, desired.applications);
    }

    bool failReconcile{false};
    bool failObservation{false};
    bool failDisable{false};
    bool failRemoveOwnedPolicy{false};
    bool failRead{false};
    bool failRelease{false};
    bool failPersistence{false};
    bool persistentLifetime{false};
    bool requestedPersistentLifetime{false};
    bool sessionOnlyLifetime{false};
    bool authorityReconciliationDeferred{false};
    std::size_t policyObservationCalls{0U};
    std::function<void()> beforeReconcileCommit;
    std::function<bool(const WindowsWfpGuardDesiredState&)> publicationAdmission;
    std::function<bool(const WindowsWfpGuardDesiredState&)> observationAdmission;
    std::size_t interruptionCalls{0U};
    bool foreignOwnedPolicy{false};
    bool unknownOwnedPermit{false};
    bool unknownOwnedBlock{false};
    std::size_t openPreparationCalls{0U};
    std::size_t removeOwnedBlocksCalls{0U};
    std::size_t ownerReleaseSweeps{0U};
    std::size_t ownerReleaseFailuresRemaining{0U};
    std::vector<bool> removalScopes;
    std::vector<bool> observationScopes;
    std::size_t ownedBlockObservationCalls{0U};
    std::size_t reconcileCalls{0U};
    std::size_t refusedSelectorReplacements{0U};
    std::size_t blockPublications{0U};
    std::size_t observeCalls{0U};
    std::size_t disableCalls{0U};
    std::size_t removeOwnedPolicyCalls{0U};
    std::optional<WindowsWfpGuardDesiredState> lastDesired;
    std::optional<WindowsWfpGuardDesiredState> lastObservation;
    std::optional<WindowsWfpGuardDesiredState> state;
};

class FakeWfpReconciliationTransaction final
    : public IWindowsWfpReconciliationTransaction {
public:
    [[nodiscard]] bool begin() noexcept override
    {
        events.push_back(1U);
        if (failBegin) {
            return false;
        }
        stagedProviderStatus = providerState;
        stagedInstalled = installed;
        stagedState = state;
        return true;
    }

    [[nodiscard]] WindowsWfpGuardProviderStatus providerStatus()
        noexcept override
    {
        events.push_back(2U);
        return stagedProviderStatus;
    }

    [[nodiscard]] bool subLayerIsOwned() noexcept override
    {
        events.push_back(3U);
        return subLayerOwned;
    }

    [[nodiscard]] bool collectOwnedFilters(
        std::vector<WindowsWfpGuardFilterIdentity>& identities,
        bool& allRecognised) noexcept override
    {
        events.push_back(4U);
        allRecognised = recognised;
        identities = stagedInstalled;
        return !failCollect;
    }

    [[nodiscard]] std::optional<std::vector<WireGuardIpPrefix>>
    readLanRoutes(
        std::span<const WindowsWfpGuardFilterIdentity>,
        const bool allowDisabledFilters) noexcept override
    {
        events.push_back(5U);
        allowDisabledLanRead = allowDisabledFilters;
        if (failRead) {
            return std::nullopt;
        }
        return retainedLan;
    }

    [[nodiscard]] std::optional<bool> readGlobalGuardEnabled(
        std::span<const WindowsWfpGuardFilterIdentity>) noexcept override
    {
        events.push_back(6U);
        if (failRead) {
            return std::nullopt;
        }
        return retainedGlobal;
    }

    [[nodiscard]] bool addProviderAndSubLayer() noexcept override
    {
        events.push_back(7U);
        if (failAddBoundary) {
            return false;
        }
        stagedProviderStatus = WindowsWfpGuardProviderStatus::ActiveOwned;
        return true;
    }

    [[nodiscard]] bool deleteFilters(
        const std::span<const WindowsWfpGuardFilterIdentity> identities)
        noexcept override
    {
        events.push_back(8U);
        if (failDeleteFilters) {
            return false;
        }
        deletedFilters.insert(
            deletedFilters.end(),
            identities.begin(),
            identities.end());
        for (const auto& identity : identities) {
            stagedInstalled.erase(
                std::remove(
                    stagedInstalled.begin(),
                    stagedInstalled.end(),
                    identity),
                stagedInstalled.end());
        }
        return true;
    }

    [[nodiscard]] bool deleteSubLayer() noexcept override
    {
        events.push_back(9U);
        return !failDeleteSubLayer;
    }

    [[nodiscard]] bool deleteProvider() noexcept override
    {
        events.push_back(10U);
        if (failDeleteProvider) {
            return false;
        }
        stagedProviderStatus = WindowsWfpGuardProviderStatus::Absent;
        return true;
    }

    [[nodiscard]] bool filterMatches(
        const WindowsWfpGuardFilter&,
        const WireGuardEndpoint&) noexcept override
    {
        events.push_back(11U);
        return filtersMatch;
    }

    [[nodiscard]] bool deleteFilter(
        const WindowsWfpGuardFilterIdentity identity) noexcept override
    {
        events.push_back(12U);
        return deleteFilters(std::span<const WindowsWfpGuardFilterIdentity>(
            &identity, 1U));
    }

    [[nodiscard]] bool addFilter(
        const WindowsWfpGuardFilter& desired,
        const WireGuardEndpoint&) noexcept override
    {
        events.push_back(13U);
        if (failAddFilter) {
            return false;
        }
        addedFilters.push_back(desired);
        stagedInstalled.push_back(windowsWfpGuardFilterIdentity(desired));
        if (interruptBeforeCommit) interrupted = true;
        return true;
    }

    [[nodiscard]] bool commit() noexcept override
    {
        events.push_back(14U);
        if (failCommit) {
            return false;
        }
        providerState = stagedProviderStatus;
        installed = stagedInstalled;
        if (stagedProviderStatus == WindowsWfpGuardProviderStatus::Absent) {
            state.reset();
        } else {
            state = makeWindowsWfpGuardDesiredState(
                requestedTunnels,
                retainedLan,
                requestedGlobal || retainedGlobal);
        }
        if (interruptDuringCommit) interrupted = true;
        return true;
    }

    [[nodiscard]] bool blockingInterrupted() const noexcept override { return interrupted; }
    [[nodiscard]] bool removeInterruptedBlocks() noexcept override
    {
        ++interruptedRemovalCalls;
        events.push_back(15U);
        if (state) {
            std::erase_if(state->filters, [](const auto& filter) {
                return filter.action == WindowsWfpGuardAction::Block;
            });
            state->globalGuardEnabled = false;
            state->retainedLanRoutes.clear();
        }
        return true;
    }

    WindowsWfpGuardProviderStatus providerState{
        WindowsWfpGuardProviderStatus::ActiveOwned};
    WindowsWfpGuardProviderStatus stagedProviderStatus{
        WindowsWfpGuardProviderStatus::ActiveOwned};
    std::vector<WindowsWfpGuardFilterIdentity> installed;
    std::vector<WindowsWfpGuardFilterIdentity> stagedInstalled;
    std::vector<WindowsWfpGuardFilterIdentity> deletedFilters;
    std::vector<WindowsWfpGuardFilter> addedFilters;
    std::vector<WireGuardIpPrefix> retainedLan;
    std::vector<WindowsWfpGuardTunnel> requestedTunnels;
    std::optional<WindowsWfpGuardDesiredState> state;
    std::optional<WindowsWfpGuardDesiredState> stagedState;
    std::vector<std::uint8_t> events;
    bool interrupted{false};
    bool interruptBeforeCommit{false};
    bool interruptDuringCommit{false};
    std::size_t interruptedRemovalCalls{0U};
    bool retainedGlobal{false};
    bool requestedGlobal{false};
    bool allowDisabledLanRead{false};
    bool subLayerOwned{true};
    bool recognised{true};
    bool filtersMatch{true};
    bool failBegin{false};
    bool failCollect{false};
    bool failRead{false};
    bool failAddBoundary{false};
    bool failDeleteFilters{false};
    bool failDeleteSubLayer{false};
    bool failDeleteProvider{false};
    bool failAddFilter{false};
    bool failCommit{false};
};

void coordinatorBlockFirstUsesOnlyExistingRolesAndRequiresReadback()
{
    using Observation = devour::agent::WindowsWfpProtectionObservation;
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.observeProtectionPolicy() == Observation::Absent && native->reconcileCalls == 0U,
        "clean observation installed protection");
    expect(guard.armAndObserveGlobalGuard() && native->state &&
        native->state->globalGuardEnabled && native->state->tunnels.empty(),
        "block-first recovery required a running tunnel");
    const auto legacyDesired = makeWindowsWfpGuardDesiredState({}, {}, true);
    expect(legacyDesired && native->state == legacyDesired &&
        guard.observeProtectionPolicy() == Observation::Protected,
        "standalone block changed existing persisted roles or lacked readback");
    native->failObservation = true;
    expect(!guard.armAndObserveGlobalGuard() && native->state->globalGuardEnabled &&
        guard.observeProtectionPolicy() == Observation::Unknown,
        "failed readback reported protection or opened the native guard");
    native->failObservation = false;
    native->failRead = true;
    const auto calls = native->reconcileCalls;
    expect(!guard.armAndObserveGlobalGuard() && native->reconcileCalls == calls,
        "unreadable LAN obligations were bypassed by block-first reconciliation");
}

void protectionObservationRejectsIncompleteDisabledOrForeignPolicy()
{
    using Observation = devour::agent::WindowsWfpProtectionObservation;
    using devour::agent::observeWindowsWfpProtectionTransaction;
    FakeWfpReconciliationTransaction transaction;
    transaction.retainedGlobal = true;
    expect(observeWindowsWfpProtectionTransaction(transaction) == Observation::Protected,
        "complete owned global block was unavailable");
    expect(transaction.addedFilters.empty() && transaction.deletedFilters.empty() &&
        std::none_of(transaction.events.begin(), transaction.events.end(),
            [](const auto value) { return value == 7U || value == 8U || value == 9U || value == 10U || value >= 12U; }),
        "protection observation mutated policy or committed a transaction");
    transaction.filtersMatch = false;
    expect(observeWindowsWfpProtectionTransaction(transaction) == Observation::Unknown,
        "incomplete or malformed global block was reported protected");
    transaction.filtersMatch = true;
    for (const auto status : {WindowsWfpGuardProviderStatus::DisabledOwned,
                             WindowsWfpGuardProviderStatus::Foreign, WindowsWfpGuardProviderStatus::Error}) {
        transaction.providerState = status;
        expect(observeWindowsWfpProtectionTransaction(transaction) == Observation::Unknown,
            "disabled or foreign policy became protection authority");
    }
    transaction.providerState = WindowsWfpGuardProviderStatus::Absent;
    expect(observeWindowsWfpProtectionTransaction(transaction) == Observation::Unknown,
        "orphaned owned filter evidence became proven absence");
    transaction.retainedGlobal = false;
    expect(observeWindowsWfpProtectionTransaction(transaction) == Observation::Absent,
        "independently empty native policy was not recognized");
}

void invalidInputsDoNotReachNativeBoundary()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);

    auto zeroAddress = ipv4Endpoint();
    zeroAddress.address = {};
    auto nonCanonical = ipv4Endpoint();
    nonCanonical.address.bytes[15] = 1U;
    auto invalidFamily = ipv4Endpoint();
    invalidFamily.address.family =
        static_cast<WireGuardAddressFamily>(5U);
    auto zeroPort = ipv4Endpoint();
    zeroPort.port = 0U;

    expect(
        !guard.install(0U, ipv4Endpoint()) &&
            !guard.install(7U, zeroAddress) &&
            !guard.install(7U, nonCanonical) &&
            !guard.install(7U, invalidFamily) &&
            !guard.install(7U, zeroPort) &&
            native->reconcileCalls == 0U,
        "invalid guard inputs reached the native boundary");
}

void ipv4StateHasExactArbitrationMatrix()
{
    const auto state = stateFor({{7U, ipv4Endpoint()}});
    expect(state.has_value(), "IPv4 state was rejected");
    // Exactly the 0.3.43 filter set: a newer agent must not persist anything
    // an older one cannot read.
    expect(state->filters.size() == 9U, "wrong filter count");
    expect(
        hasRole(*state, WindowsWfpGuardFilterRole::EndpointIpv4) &&
            !hasRole(
                *state,
                WindowsWfpGuardFilterRole::EndpointIpv6),
        "endpoint family was not exact");

    const auto& tunnel = filter(
        *state, WindowsWfpGuardFilterRole::TunnelIpv4, 7U);
    expect(
        tunnel.action == WindowsWfpGuardAction::Permit &&
            tunnel.weight == 13U &&
            tunnel.conditions.size() == 1U &&
            tunnel.conditions[0].kind ==
                WindowsWfpGuardConditionKind::
                    LocalInterface &&
            tunnel.conditions[0].integerValue == 7U,
        "tunnel permit contract changed");

    // Loopback by the stack's flag (own addresses included), not by 127/8.
    for (const auto role : {WindowsWfpGuardFilterRole::LoopbackIpv4,
             WindowsWfpGuardFilterRole::LoopbackIpv6}) {
        const auto& loopback = filter(*state, role);
        expect(loopback.action == WindowsWfpGuardAction::Permit &&
                   loopback.persistent && loopback.weight == 11U &&
                   loopback.conditions.size() == 1U &&
                   loopback.conditions[0].kind == WindowsWfpGuardConditionKind::Flags &&
                   loopback.conditions[0].integerValue == 1U,
            "loopback permit is not the IS_LOOPBACK flag");
    }


    const auto& endpoint = filter(
        *state, WindowsWfpGuardFilterRole::EndpointIpv4, 7U);
    expect(
        endpoint.action == WindowsWfpGuardAction::Permit &&
            endpoint.weight == 12U &&
            endpoint.conditions.size() == 3U &&
            endpoint.conditions[0].kind ==
                WindowsWfpGuardConditionKind::RemoteAddress &&
            endpoint.conditions[0].addressPrefix.has_value() &&
            endpoint.conditions[0].addressPrefix->prefixLength ==
                32U &&
            endpoint.conditions[1].integerValue == 17U &&
            endpoint.conditions[2].integerValue == 51820U,
        "endpoint exemption is not exact UDP address/port");

    const auto& block = filter(
        *state, WindowsWfpGuardFilterRole::BlockIpv4);
    expect(
        block.action == WindowsWfpGuardAction::Block &&
            block.weight == 0U && block.persistent &&
            block.conditions.empty(),
        "terminating IPv4 block changed");
}

void ipv6StateUsesExactAddressAndDualStackMaintenance()
{
    const WireGuardEndpoint endpoint{
        .address = ipv6(),
        .port = 51821U,
    };
    const auto state = stateFor({{9U, endpoint}});
    expect(state.has_value(), "IPv6 state was rejected");
    expect(
        hasRole(*state, WindowsWfpGuardFilterRole::EndpointIpv6) &&
            !hasRole(
                *state,
                WindowsWfpGuardFilterRole::EndpointIpv4),
        "IPv6 endpoint exemption was not family-specific");

    const auto& exemption = filter(
        *state, WindowsWfpGuardFilterRole::EndpointIpv6, 9U);
    expect(
        exemption.conditions[0].addressPrefix.has_value() &&
            exemption.conditions[0].addressPrefix->address ==
                endpoint.address &&
            exemption.conditions[0].addressPrefix->prefixLength ==
                128U,
        "IPv6 endpoint address was widened");

    const auto& dhcpV4 = filter(
        *state, WindowsWfpGuardFilterRole::DhcpIpv4);
    const auto& dhcpV6 = filter(
        *state, WindowsWfpGuardFilterRole::DhcpIpv6);
    expect(
        dhcpV4.conditions.size() == 3U &&
            dhcpV4.conditions[1].integerValue == 68U &&
            dhcpV4.conditions[2].integerValue == 67U &&
            dhcpV6.conditions.size() == 3U &&
            dhcpV6.conditions[1].integerValue == 546U &&
            dhcpV6.conditions[2].integerValue == 547U,
        "bounded DHCP maintenance exceptions changed");
}

// The whole point of the rework: a second tunnel adds its own permits instead
// of taking over the first tunnel's. Sharing one filter identity per role is
// what made two simultaneous tunnels impossible.
void secondTunnelAddsItsOwnFiltersInsteadOfReplacing()
{
    const auto state = stateFor({
        {7U, ipv4Endpoint(9U)},
        {8U, ipv4Endpoint(10U)},
    });
    expect(state.has_value(), "two-tunnel state was rejected");

    expect(
        countRole(*state, WindowsWfpGuardFilterRole::TunnelIpv4) ==
                2U &&
            countRole(
                *state,
                WindowsWfpGuardFilterRole::TunnelIpv6) == 2U &&
            countRole(
                *state,
                WindowsWfpGuardFilterRole::EndpointIpv4) == 2U,
        "per-tunnel permits were not duplicated per tunnel");

    const auto& firstPermit = filter(
        *state, WindowsWfpGuardFilterRole::TunnelIpv4, 7U);
    const auto& secondPermit = filter(
        *state, WindowsWfpGuardFilterRole::TunnelIpv4, 8U);
    expect(
        firstPermit.conditions[0].integerValue == 7U &&
            secondPermit.conditions[0].integerValue == 8U,
        "tunnel permits do not name their own interface");

    // Global policy stays single-instance. Duplicating the block per tunnel
    // would multiply the objects that arbitration has to resolve and make
    // removal of one tunnel able to drop a block another still relies on.
    expect(
        countRole(*state, WindowsWfpGuardFilterRole::BlockIpv4) ==
                1U &&
            countRole(
                *state,
                WindowsWfpGuardFilterRole::BlockIpv6) == 1U &&
            countRole(
                *state,
                WindowsWfpGuardFilterRole::LoopbackIpv4) == 1U &&
            countRole(
                *state,
                WindowsWfpGuardFilterRole::DhcpIpv4) == 1U,
        "global policy was duplicated per tunnel");
}

// Strict/legacy canonical state keeps its durable block representation. Native
// Normal sessions project these same roles to process lifetime below.
void blocksArePersistentAndPermitsAreNot()
{
    const auto state = stateFor({{7U, ipv4Endpoint()}});
    expect(state.has_value(), "state was rejected");

    expect(
        filter(*state, WindowsWfpGuardFilterRole::BlockIpv4)
                .persistent &&
            filter(*state, WindowsWfpGuardFilterRole::BlockIpv6)
                .persistent &&
            filter(*state, WindowsWfpGuardFilterRole::LoopbackIpv4)
                .persistent &&
            filter(*state, WindowsWfpGuardFilterRole::DhcpIpv4)
                .persistent,
        "global block or bootstrap exception is not persistent");

    expect(
        !filter(*state, WindowsWfpGuardFilterRole::TunnelIpv4, 7U)
                .persistent &&
            !filter(
                 *state,
                 WindowsWfpGuardFilterRole::TunnelIpv6,
                 7U)
                .persistent &&
            !filter(
                 *state,
                 WindowsWfpGuardFilterRole::EndpointIpv4,
                 7U)
                .persistent,
        "a tunnel permit would survive the agent that owns it");
}

[[nodiscard]] std::vector<WireGuardIpPrefix> lanRoutes();

void normalCrashLifetimeIncludesGlobalAndLanBlocksButStrictRemainsExplicit()
{
    using devour::agent::windowsWfpGuardFilterForLifetime;
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.setProtectionPersistence(false) && guard.install(7U, ipv4Endpoint()) &&
        guard.installLan(8U, ipv4Endpoint(10U), lanRoutes(), false),
        "Normal primary and LAN guard setup failed");
    expect(native->state && native->state->globalGuardEnabled,
        "Normal policy lost live protection");
    bool sawLanBlock = false;
    for (const auto& canonical : native->state->filters) {
        const auto dynamic = windowsWfpGuardFilterForLifetime(canonical, false);
        expect(!dynamic.persistent && dynamic.role == canonical.role &&
            dynamic.conditions == canonical.conditions &&
            dynamic.action == canonical.action && dynamic.weight == canonical.weight &&
            windowsWfpGuardFilterIdentity(dynamic) == windowsWfpGuardFilterIdentity(canonical),
            "Normal process-lifetime projection changed enforcement or retained persistence");
        sawLanBlock = sawLanBlock || canonical.role == WindowsWfpGuardFilterRole::LanBlockIpv4;
    }
    expect(sawLanBlock, "LAN crash obligation was not exercised");
    native->endSessionWithoutGuardDestructor();
    expect(!native->state, "hard agent death retained a Normal block without any destructor");

    auto strict = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard strictGuard(strict);
    expect(strictGuard.setProtectionPersistence(true) && strictGuard.install(9U, ipv4Endpoint()),
        "explicit Strict setup failed");
    strict->endSessionWithoutGuardDestructor();
    expect(strict->state && strict->state->globalGuardEnabled &&
        windowsWfpGuardFilterForLifetime(
            filter(*strict->state, WindowsWfpGuardFilterRole::BlockIpv4), true).persistent,
        "explicit Strict persistence was weakened");
}

void failedNormalCleanupIgnoresCacheDebtButRefusesForeignPolicy()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.install(7U, ipv4Endpoint()) &&
        guard.installLan(8U, ipv4Endpoint(10U), lanRoutes(), false), "guard setup failed");
    expect(!guard.disableGlobalGuard(), "normal teardown ignored active native obligations");
    native->foreignOwnedPolicy = true;
    expect(!guard.releaseFailedNormalPolicy() && guard.tunnelCount() == 2U && native->state,
        "failure cleanup deleted a foreign collision or forgot its cache");
    native->foreignOwnedPolicy = false;
    guard.stopConnectionProtection(); // terminal failed request, not ordinary retry cleanup
    expect(guard.releaseFailedNormalPolicy() && !native->state && guard.tunnelCount() == 0U,
        "failed Normal operation stranded owned block behind stale journal/cache debt");
    expect(guard.install(9U, ipv4Endpoint()) && guard.tunnelCount() == 1U,
        "cleanup left the next connection poisoned by stale cache");
}

void noBlockingRemovesOldBlocksAndSuppressesEveryEngineGuardPath()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.install(7U, ipv4Endpoint()) &&
        guard.installLan(8U, ipv4Endpoint(10U), lanRoutes(), false), "initial protected tunnels failed");
    const auto blockWrites = native->blockPublications;
    expect(guard.setBlockingEnabled(false) && !guard.blockingEnabled() && guard.tunnelCount() == 2U &&
        native->state && std::ranges::none_of(native->state->filters, [](const auto& filter) {
            return filter.action == WindowsWfpGuardAction::Block;
        }), "NoBlocking failed to open Internet or discarded live tunnel inventory");
    expect(guard.armAndObserveGlobalGuard() &&
        guard.install(11U, ipv4Endpoint()) && guard.observe(11U, ipv4Endpoint()) && guard.remove(11U) &&
        guard.installEndpointOnly(12U, ipv4Endpoint(), true) && guard.observeEndpointOnly(12U, ipv4Endpoint(), true) && guard.remove(12U) &&
        guard.installAgentManagedTunnel(13U, ipv4Endpoint()) && guard.observeAgentManagedTunnel(13U, ipv4Endpoint()) && guard.remove(13U) &&
        guard.installAgentManagedEndpointOnly(14U, ipv4Endpoint()) && guard.observeAgentManagedEndpointOnly(14U, ipv4Endpoint()) && guard.remove(14U) &&
        guard.installLan(15U, ipv4Endpoint(10U), lanRoutes(), false) &&
        guard.observeLan(15U, ipv4Endpoint(10U), lanRoutes(), false) && guard.remove(15U) &&
        guard.releaseLanPolicy() && guard.disableGlobalGuard(),
        "one engine's legacy guard path refused NoBlocking operation");
    expect(native->blockPublications == blockWrites && native->state &&
        std::ranges::none_of(native->state->filters, [](const auto& filter) {
            return filter.action == WindowsWfpGuardAction::Block;
        }) && native->openPreparationCalls == 0U,
        "NoBlocking published a block directly or through the lifetime handoff barrier");
    expect(guard.setBlockingEnabled(true) && guard.armAndObserveGlobalGuard() &&
        native->blockPublications > blockWrites && guard.tunnelCount() == 2U,
        "explicit blocking mode could not protect the retained live tunnels");
}

void noBlockingRefusesForeignPolicyWithoutRearming()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.install(7U, ipv4Endpoint()), "protected setup failed");
    const auto blockWrites = native->blockPublications;
    native->foreignOwnedPolicy = true;
    expect(!guard.setBlockingEnabled(false) && !guard.blockingEnabled() &&
        !guard.armAndObserveGlobalGuard() && !guard.setProtectionPersistence(true) &&
        native->blockPublications == blockWrites && guard.tunnelCount() == 1U,
        "foreign collision was removed or a refused open operation rearmed a block");
}

void provenOpenModeTicksDoNotTouchBfeAndBlockingInvalidatesItsProof()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.setBlockingEnabled(false), "initial open proof failed");
    const auto reads = native->ownedBlockObservationCalls;
    const auto removals = native->removeOwnedBlocksCalls;
    const auto preparations = native->openPreparationCalls;
    native->failRead = true;
    native->failRemoveOwnedPolicy = true;
    native->failPersistence = true;
    for (unsigned tick = 0U; tick < 10U; ++tick) {
        expect(guard.setBlockingEnabled(false) && guard.setProtectionPersistence(false) &&
            guard.install(7U, ipv4Endpoint()) && guard.observe(7U, ipv4Endpoint()) && guard.remove(7U) &&
            guard.armAndObserveGlobalGuard() && guard.disableGlobalGuard() && guard.releaseLanPolicy() &&
            guard.observeProtectionPolicy() == devour::agent::WindowsWfpProtectionObservation::OwnedOpen,
            "transient BFE failure invalidated an unchanged proven open mode");
    }
    expect(native->ownedBlockObservationCalls == reads && native->removeOwnedBlocksCalls == removals &&
        native->openPreparationCalls == preparations && native->blockPublications == 0U,
        "an unchanged NoBlocking tick reopened or mutated WFP");
    native->failRead = false; native->failRemoveOwnedPolicy = false; native->failPersistence = false;
    expect(guard.setBlockingEnabled(true) && guard.armAndObserveGlobalGuard(), "explicit arm failed");
    expect(guard.setBlockingEnabled(false) && native->removeOwnedBlocksCalls > removals &&
        native->ownedBlockObservationCalls > reads, "an old open proof bypassed a later owned BLOCK release");
}

void unavailableStartupReadIsUnknownButConfirmedOwnedDebtSurvivesIt()
{
    using Observation = devour::agent::WindowsWfpProtectionObservation;
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    native->failRead = true; native->failRemoveOwnedPolicy = true;
    expect(!guard.setBlockingEnabled(false) && guard.observeProtectionPolicy() == Observation::Unknown,
        "a failed startup enumeration manufactured confirmed owned block debt");
    native->failRead = false; native->unknownOwnedBlock = true;
    expect(guard.observeProtectionPolicy() == Observation::Protected, "an exact-owned remnant was not retained as debt");
    expect(!guard.deferUnconfirmedOpenPolicyInspection(), "confirmed owned BLOCK debt was deferred as optional inspection");
    native->failRead = true;
    expect(guard.observeProtectionPolicy() == Observation::Protected && !guard.setBlockingEnabled(false),
        "a transient read failure erased already confirmed owned block debt");
    native->failRead = false; native->failRemoveOwnedPolicy = false;
    expect(guard.setBlockingEnabled(false) && guard.observeProtectionPolicy() == Observation::OwnedOpen,
        "bounded startup retry could not clear confirmed owned debt after BFE recovered");
}

void boundedUnknownStartupMayRunOpenWithoutFurtherWfpIo()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    native->failRead = true; native->failRemoveOwnedPolicy = true;
    for (unsigned attempt = 0U; attempt < 3U; ++attempt)
        expect(!guard.setBlockingEnabled(false), "unavailable startup BFE unexpectedly succeeded");
    expect(native->removeOwnedBlocksCalls == 3U && guard.deferUnconfirmedOpenPolicyInspection() &&
        guard.openPolicyInspectionDeferred(), "unconfirmed optional WFP failure could not finish its bounded retry budget");
    const auto reads = native->ownedBlockObservationCalls;
    const auto removals = native->removeOwnedBlocksCalls;
    expect(guard.setBlockingEnabled(false) && guard.setProtectionPersistence(false) &&
        guard.install(7U, ipv4Endpoint()) && guard.observe(7U, ipv4Endpoint()) && guard.remove(7U) &&
        guard.armAndObserveGlobalGuard() && guard.releaseFailedNormalPolicy() && guard.disableGlobalGuard() &&
        guard.releaseLanPolicy() && guard.observeProtectionPolicy() == devour::agent::WindowsWfpProtectionObservation::Unknown,
        "an optional unavailable WFP inspection blocked a NoBlocking engine or manufactured a positive absence proof");
    expect(native->ownedBlockObservationCalls == reads && native->removeOwnedBlocksCalls == removals &&
        native->openPreparationCalls == 0U && native->blockPublications == 0U,
        "deferred NoBlocking operation touched WFP after its bounded startup budget");
    expect(guard.setBlockingEnabled(true) && !guard.openPolicyInspectionDeferred() &&
        !guard.setBlockingEnabled(false), "explicit blocking mode inherited an unverified open admission");
}

void deferredOpenRetryBackoffClearsHistoricalBlocksAfterBfeRecovers()
{
    using namespace std::chrono_literals;
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    native->failRead = true; native->failRemoveOwnedPolicy = true;
    expect(!guard.setBlockingEnabled(false) && guard.deferUnconfirmedOpenPolicyInspection(), "deferred fixture failed");
    const auto started = std::chrono::steady_clock::time_point{};
    devour::agent::WindowsWfpDeferredOpenRetryBudget budget(started);
    int retries = 0;
    const auto retry = [&] {
        ++retries;
        return guard.retryDeferredOpenPolicyInspection([&] {
            return native->removeOwnedBlocks() && native->observeOwnedBlocksAbsent();
        });
    };
    expect(!budget.admit(started + 4s) && retries == 0, "deferred WFP inspection ignored its initial backoff");
    expect(budget.admit(started + 5s) && !retry() && guard.openPolicyInspectionDeferred(),
        "a deferred retry failure changed the open engine admission");
    expect(!budget.admit(started + 19s), "deferred WFP retries ran every health tick");
    native->failRead = false; native->failRemoveOwnedPolicy = false; native->unknownOwnedBlock = true;
    expect(budget.admit(started + 20s) && retry() && !native->unknownOwnedBlock &&
        !guard.openPolicyInspectionDeferred(), "historical owned BLOCK survived after BFE recovered");
    budget.complete();
    const auto reads = native->ownedBlockObservationCalls;
    const auto removals = native->removeOwnedBlocksCalls;
    expect(!budget.admit(started + 100s) && retries == 2 && guard.setBlockingEnabled(false) &&
        guard.observeProtectionPolicy() == devour::agent::WindowsWfpProtectionObservation::OwnedOpen &&
        native->ownedBlockObservationCalls == reads && native->removeOwnedBlocksCalls == removals,
        "positively absent owned BLOCKs did not retire deferred WFP inspection");
}

void deferredNativeRetryDoesNotHoldHealthMutexAndFencesNewBlockingMode()
{
    using namespace std::chrono_literals;
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    native->failRead = true; native->failRemoveOwnedPolicy = true;
    expect(!guard.setBlockingEnabled(false) && guard.deferUnconfirmedOpenPolicyInspection(), "deferred concurrency fixture failed");
    std::promise<void> entered;
    std::promise<void> finish;
    auto finished = finish.get_future();
    auto retry = std::async(std::launch::async, [&] {
        return guard.retryDeferredOpenPolicyInspection([&] {
            entered.set_value(); finished.wait();
            native->failRead = false; native->failRemoveOwnedPolicy = false;
            return native->removeOwnedBlocks() && native->observeOwnedBlocksAbsent();
        });
    });
    entered.get_future().wait();
    auto health = std::async(std::launch::async, [&] { return guard.observeProtectionPolicy(); });
    const bool healthReturned = health.wait_for(200ms) == std::future_status::ready;
    auto enable = std::async(std::launch::async, [&] { return guard.setBlockingEnabled(true); });
    const bool modeFenced = enable.wait_for(0ms) != std::future_status::ready;
    finish.set_value();
    const bool released = retry.get();
    const auto observation = health.get();
    const bool enabled = enable.get();
    expect(healthReturned && observation == devour::agent::WindowsWfpProtectionObservation::Unknown && modeFenced &&
        released && enabled && guard.blockingEnabled() && !guard.openPolicyInspectionDeferred(),
        "a stalled independent WFP retry blocked health or raced a new blocking mode");
    expect(guard.armAndObserveGlobalGuard(), "new blocking mode inherited a stale deferred cleanup proof");
}

void openModeRecoversUnknownOwnedBlocksWithoutRetainedPolicyReconciliation()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.install(7U, ipv4Endpoint()), "protected fixture failed");
    native->unknownOwnedBlock = true;
    native->unknownOwnedPermit = true;
    const auto writes = native->blockPublications;
    const auto reconciliations = native->reconcileCalls;
    expect(guard.setBlockingEnabled(false) && !native->unknownOwnedBlock &&
        !native->unknownOwnedPermit && guard.armAndObserveGlobalGuard() && guard.setProtectionPersistence(true) &&
        !native->persistentLifetime && guard.observeProtectionPolicy() ==
            devour::agent::WindowsWfpProtectionObservation::OwnedOpen,
        "obsolete owned tag prevented open-mode block release");
    // Only an explicit blocking transition invalidates the open proof. A new
    // exact-owned remnant after that transition is again mandatory cleanup.
    expect(guard.setBlockingEnabled(true), "explicit proof invalidation failed");
    native->unknownOwnedBlock = true;
    expect(guard.setBlockingEnabled(false) && guard.install(9U, ipv4Endpoint()) && guard.remove(9U) &&
        !native->unknownOwnedBlock && guard.disableGlobalGuard() &&
        guard.releaseLanPolicy() && native->reconcileCalls == reconciliations &&
        native->blockPublications == writes && native->openPreparationCalls == 0U,
        "open-mode legacy path reconciled retained blocks or stranded a later remnant");
    native->unknownOwnedPermit = true;
    guard.stopConnectionProtection(); // coordinator has ended the Normal request
    expect(guard.setBlockingEnabled(true) && guard.releaseFailedNormalPolicy() &&
        guard.tunnelCount() == 0U && !native->unknownOwnedPermit &&
        native->observeOwnedBlocksAbsent(),
        "Normal terminal cleanup retained obsolete owned permit debt");
}

void obsoleteOwnedBlockRemovalRequiresBothContainerKeysAndMarkers()
{
    auto boundary = ownedPolicySnapshot();
    auto filter = boundary.filters.front();
    filter.ownershipTagMatches = false;
    filter.disabled = true;
    filter.bootTime = true;
    using devour::agent::windowsWfpOwnedBlockIsSafeToRemove;
    expect(windowsWfpOwnedBlockIsSafeToRemove(boundary, filter, true) &&
        !windowsWfpOwnedBlockIsSafeToRemove(boundary, filter, false),
        "obsolete/disabled/boot-time owned block was refused or a permit authorized deletion");
    expect(devour::agent::windowsWfpOwnedPermitIsSafeToRemove(boundary, filter, false) &&
        !devour::agent::windowsWfpOwnedPermitIsSafeToRemove(boundary, filter, true),
        "obsolete exact-owned permit was refused or a positively live permit was removed");
    for (const auto missing : {0U, 1U, 2U, 3U, 4U}) {
        auto changedBoundary = boundary;
        auto changedFilter = filter;
        if (missing == 0U) changedFilter.providerKeyMatches = false;
        if (missing == 1U) changedFilter.subLayerKeyMatches = false;
        if (missing == 2U) changedBoundary.providerMarkerMatches = false;
        if (missing == 3U) changedBoundary.subLayerProviderKeyMatches = false;
        if (missing == 4U) changedBoundary.subLayerMarkerMatches = false;
        expect(!windowsWfpOwnedBlockIsSafeToRemove(changedBoundary, changedFilter, true),
            "foreign provider/sublayer collision authorized block deletion");
        expect(!devour::agent::windowsWfpOwnedPermitIsSafeToRemove(changedBoundary, changedFilter, false),
            "foreign provider/sublayer collision authorized permit deletion");
    }
    expect(!windowsWfpOwnedPolicySnapshotIsSafeToRemove(WindowsWfpOwnedPolicySnapshot{
        .filters = {filter}}), "unknown action acquired full-policy removal authority without recognition");
}

void directActionEnumerationSelectorsPreserveEveryRemovalCandidate()
{
    // Exhaust the boundary, exact-container, tag, lifetime and live-permit
    // dimensions against the query projection used by the native collector.
    // The read-only native probe separately checks BFE selector coverage.
    const GUID expectedProvider{0xee01ca65, 0xc18f, 0x466e, {0x8b, 0xd5, 0x68, 0x55, 0x46, 0x97, 0xa0, 0x36}};
    for (const bool removePermits : {false, true}) {
        for (const bool unknownOnly : {false, true}) {
            const auto query = devour::agent::detail::windowsWfpOwnedBlockSweepEnumeration(
                FWPM_LAYER_OUTBOUND_TRANSPORT_V4, removePermits, unknownOnly);
            expect(IsEqualGUID(query.layerKey, FWPM_LAYER_OUTBOUND_TRANSPORT_V4) &&
                query.enumType == FWP_FILTER_ENUM_FULLY_CONTAINED &&
                query.flags == (FWP_FILTER_ENUM_FLAG_INCLUDE_BOOTTIME | FWP_FILTER_ENUM_FLAG_INCLUDE_DISABLED) &&
                query.numFilterConditions == 0U && query.filterCondition == nullptr &&
                query.providerContextTemplate == nullptr,
                "owned sweep query changed layer, lifetime coverage or condition scope");
            expect(unknownOnly ? query.providerKey && IsEqualGUID(*query.providerKey, expectedProvider)
                               : query.providerKey == nullptr,
                "ordinary transition sweep acquired a provider restriction or unknown-only sweep lost its exact provider");
            expect(query.actionMask == ((FWP_ACTION_BLOCK & ~FWP_ACTION_FLAG_TERMINATING) |
                (removePermits ? (FWP_ACTION_PERMIT & ~FWP_ACTION_FLAG_TERMINATING) : 0U)),
                "direct-action query mask changed BLOCK/PERMIT coverage");
        }
    }
    std::size_t accepted = 0U;
    for (unsigned bits = 0U; bits < (1U << 13U); ++bits) {
        const auto bit = [bits](const unsigned index) { return (bits & (1U << index)) != 0U; };
        const WindowsWfpOwnedPolicySnapshot boundary{
            .providerPresent = bit(0),
            .providerMarkerMatches = bit(1),
            .subLayerPresent = bit(2),
            .subLayerProviderKeyMatches = bit(3),
            .subLayerMarkerMatches = bit(4),
        };
        const WindowsWfpOwnedPolicyFilterSnapshot filter{
            .providerKeyMatches = bit(5),
            .subLayerKeyMatches = bit(6),
            .ownershipTagMatches = bit(7),
            .disabled = bit(8),
            .bootTime = bit(9),
        };
        const bool livePermit = bit(10);
        const bool removeStalePermits = bit(11);
        const bool unrecognisedOnly = bit(12);
        const auto query = devour::agent::detail::windowsWfpOwnedBlockSweepEnumeration(
            FWPM_LAYER_OUTBOUND_TRANSPORT_V4, removeStalePermits, unrecognisedOnly);
        // 0=BLOCK, 1=PERMIT, 2=any other action. Transition objects retain
        // the all-provider enumeration and do not use these final predicates.
        for (unsigned action = 0U; action < 3U; ++action) {
            const bool oldCandidate = (!unrecognisedOnly || !filter.ownershipTagMatches) &&
                (devour::agent::windowsWfpOwnedBlockIsSafeToRemove(boundary, filter, action == 0U) ||
                 (removeStalePermits && action == 1U &&
                  devour::agent::windowsWfpOwnedPermitIsSafeToRemove(boundary, filter, livePermit)));
            const FWP_ACTION_TYPE nativeAction = action == 0U ? FWP_ACTION_BLOCK :
                action == 1U ? FWP_ACTION_PERMIT : FWP_ACTION_CALLOUT_TERMINATING;
            const bool selectedAction = (nativeAction & query.actionMask) != 0U;
            const bool selectedProvider = !query.providerKey || filter.providerKeyMatches;
            expect(!oldCandidate || (selectedAction && selectedProvider),
                "native action/provider prefilter excluded an accepted direct-action removal candidate");
            accepted += oldCandidate ? 1U : 0U;
        }
    }
    expect(accepted != 0U, "selector implication had no positive removal candidates");
}

void obsoleteDirectActionsRemainReadOnlyRecognisableAndFullyRemovable()
{
    auto snapshot = ownedPolicySnapshot(2U);
    snapshot.filters[0].ownershipTagMatches = false;
    snapshot.filters[0].permitAction = true;
    snapshot.filters[1].ownershipTagMatches = false;
    snapshot.filters[1].blockAction = true;
    FakeOwnedPolicyRemovalTransaction transaction(snapshot);
    expect(devour::agent::recognizeWindowsWfpOwnedPolicyForRemoval(transaction) &&
        transaction.deleteFilterCalls == 0U && transaction.commitCalls == 0U && transaction.state == snapshot,
        "obsolete direct-action ownership required mutation or refused exact owned namespace");
    expect(removeWindowsWfpOwnedPolicyTransaction(transaction) && transaction.state.filters.empty(),
        "obsolete own direct action remained full-cleanup debt");
    snapshot.filters.front().providerKeyMatches = false;
    FakeOwnedPolicyRemovalTransaction foreign(snapshot);
    expect(!removeWindowsWfpOwnedPolicyTransaction(foreign) && foreign.deleteFilterCalls == 0U &&
        foreign.state == snapshot, "direct PERMIT evidence authorized another provider's filter removal");
}

void roleScopesSeparateGlobalPolicyFromTunnelPolicy()
{
    expect(
        windowsWfpGuardRoleScope(
            WindowsWfpGuardFilterRole::TunnelIpv4) ==
                WindowsWfpGuardFilterScope::Tunnel &&
            windowsWfpGuardRoleScope(
                WindowsWfpGuardFilterRole::EndpointIpv6) ==
                WindowsWfpGuardFilterScope::Tunnel,
        "tunnel roles are not tunnel-scoped");
    expect(
        windowsWfpGuardRoleScope(
            WindowsWfpGuardFilterRole::BlockIpv4) ==
                WindowsWfpGuardFilterScope::Global &&
            windowsWfpGuardRoleScope(
                WindowsWfpGuardFilterRole::DhcpIpv6) ==
                WindowsWfpGuardFilterScope::Global &&
            windowsWfpGuardRoleScope(
                WindowsWfpGuardFilterRole::LoopbackIpv4) ==
                WindowsWfpGuardFilterScope::Global,
        "global roles are not global-scoped");
}

void duplicateAndOversizedTunnelSetsAreRejected()
{
    expect(
        !stateFor({{7U, ipv4Endpoint(9U)}, {7U, ipv4Endpoint(10U)}})
             .has_value(),
        "the same interface was accepted twice");

    std::vector<WindowsWfpGuardTunnel> tooMany;
    for (std::size_t index = 0U;
         index <= MaximumWindowsWfpGuardTunnels;
         ++index) {
        tooMany.push_back({
            .interfaceLuid = static_cast<std::uint64_t>(index + 1U),
            .endpoint = ipv4Endpoint(
                static_cast<std::uint8_t>(index + 1U)),
        });
    }
    expect(
        !stateFor(tooMany).has_value(),
        "the tunnel cap was not enforced");
}

void tunnelOrderDoesNotChangeTheDesiredState()
{
    const auto forward = stateFor({
        {7U, ipv4Endpoint(9U)},
        {8U, ipv4Endpoint(10U)},
    });
    const auto reversed = stateFor({
        {8U, ipv4Endpoint(10U)},
        {7U, ipv4Endpoint(9U)},
    });
    expect(
        forward.has_value() && reversed.has_value() &&
            *forward == *reversed,
        "insertion order leaked into the desired state");
}

void endpointOnlyStateHasOnlyExactEndpointPermit()
{
    const auto state = stateFor({WindowsWfpGuardTunnel{
        .interfaceLuid = 7U,
        .endpoint = ipv4Endpoint(9U),
        .endpointOnly = true,
    }});
    expect(state.has_value(), "endpoint-only state was rejected");
    expect(!hasRole(*state, WindowsWfpGuardFilterRole::TunnelIpv4) &&
            !hasRole(*state, WindowsWfpGuardFilterRole::TunnelIpv6) &&
            hasRole(*state, WindowsWfpGuardFilterRole::EndpointIpv4) &&
            hasRole(*state, WindowsWfpGuardFilterRole::BlockIpv4) &&
            hasRole(*state, WindowsWfpGuardFilterRole::BlockIpv6),
        "endpoint-only standby installed tunnel payload permits or lost the block");
    const auto& endpoint = filter(
        *state, WindowsWfpGuardFilterRole::EndpointIpv4, 7U);
    expect(endpoint.conditions.size() == 3U &&
            endpoint.conditions[0].kind == WindowsWfpGuardConditionKind::RemoteAddress &&
            endpoint.conditions[0].addressPrefix.has_value() &&
            endpoint.conditions[0].addressPrefix->address == ipv4Endpoint(9U).address &&
            endpoint.conditions[0].addressPrefix->prefixLength == 32U &&
            endpoint.conditions[1].kind == WindowsWfpGuardConditionKind::IpProtocol &&
            endpoint.conditions[1].integerValue == 17U &&
            endpoint.conditions[2].kind == WindowsWfpGuardConditionKind::RemotePort &&
            endpoint.conditions[2].integerValue == 51820U,
        "endpoint-only standby permit widened beyond exact endpoint/protocol/port");
}

void standbyTransportPermitBindsTheAgentAndUnderlay()
{
    const auto state = stateFor({WindowsWfpGuardTunnel{
        .interfaceLuid = 7U, .endpoint = ipv4Endpoint(9U), .endpointOnly = true,
        .endpointUnderlayLuid = 42U, .endpointApplicationId = {1U, 2U, 3U},
    }});
    expect(state && !hasRole(*state, WindowsWfpGuardFilterRole::TunnelIpv4) &&
        !hasRole(*state, WindowsWfpGuardFilterRole::TunnelIpv6), "restricted reserve published a payload permit");
    const auto& permit = filter(*state, WindowsWfpGuardFilterRole::EndpointIpv4, 7U);
    expect(permit.conditions.size() == 5U && permit.conditions[3].integerValue == 42U &&
        permit.conditions[4].kind == WindowsWfpGuardConditionKind::ApplicationId &&
        permit.conditions[4].applicationId == std::vector<std::uint8_t>{1U, 2U, 3U},
        "reserve endpoint permit omitted the underlay or agent identity");
}

void managedEndpointOnlyStateHasNoGenericEndpointOrPayloadPermit()
{
    WindowsWfpGuardTunnel tunnel{.interfaceLuid = 8U,
        .endpoint = ipv4Endpoint(10U), .endpointOnly = true,
        .agentManagedEndpoint = true};
    const auto state = stateFor({tunnel});
    expect(state && state->globalGuardEnabled &&
            !hasRole(*state, WindowsWfpGuardFilterRole::TunnelIpv4) &&
            !hasRole(*state, WindowsWfpGuardFilterRole::TunnelIpv6) &&
            !hasRole(*state, WindowsWfpGuardFilterRole::EndpointIpv4) &&
            !hasRole(*state, WindowsWfpGuardFilterRole::EndpointIpv6) &&
            hasRole(*state, WindowsWfpGuardFilterRole::BlockIpv4) &&
            hasRole(*state, WindowsWfpGuardFilterRole::BlockIpv6),
        "managed standby added an unbound endpoint or payload permit");
    tunnel.endpointTcp = true;
    expect(!stateFor({tunnel}), "managed UDP endpoint accepted TCP");
    tunnel.endpointTcp = false;
    tunnel.viaPrimary = true;
    expect(!stateFor({tunnel}), "managed endpoint accepted nested LAN semantics");
}

void tcpEndpointLeaseHasOnlyExactTcpPermitAndKeepsGlobalBlock()
{
    auto endpoint = ipv4Endpoint(10U);
    endpoint.port = 443U;
    const WindowsWfpGuardTunnel lease{.interfaceLuid = ~std::uint64_t{0} - 1U,
        .endpoint = endpoint, .endpointTcp = true, .endpointOnly = true};
    const auto state = stateFor({lease});
    expect(state && !hasRole(*state, WindowsWfpGuardFilterRole::TunnelIpv4) &&
            !hasRole(*state, WindowsWfpGuardFilterRole::TunnelIpv6) &&
            hasRole(*state, WindowsWfpGuardFilterRole::BlockIpv4) &&
            hasRole(*state, WindowsWfpGuardFilterRole::BlockIpv6),
        "TCP lease granted payload permits or lost persistent protection");
    const auto& permit = filter(*state, WindowsWfpGuardFilterRole::EndpointIpv4, lease.interfaceLuid);
    expect(permit.conditions.size() == 3U && permit.conditions[0].addressPrefix &&
            permit.conditions[0].addressPrefix->address == endpoint.address &&
            permit.conditions[0].addressPrefix->prefixLength == 32U &&
            permit.conditions[1].kind == WindowsWfpGuardConditionKind::IpProtocol &&
            permit.conditions[1].integerValue == 6U &&
            permit.conditions[2].kind == WindowsWfpGuardConditionKind::RemotePort &&
            permit.conditions[2].integerValue == 443U,
        "TCP lease permit widened beyond exact endpoint/protocol/port");
    auto invalidActive = lease;
    invalidActive.endpointOnly = false;
    expect(!stateFor({invalidActive}), "TCP lease flag widened ordinary active tunnel semantics");
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.installEndpointOnly(lease.interfaceLuid, endpoint, true) &&
            guard.observeEndpointOnly(lease.interfaceLuid, endpoint, true) &&
            !guard.observeEndpointOnly(lease.interfaceLuid, endpoint, false),
        "TCP lease readback accepted UDP proof");
}

void managedPromotionAndSuspensionPreserveOtherLegsWithoutBroadEndpointPermit()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.install(7U, ipv4Endpoint(9U)) &&
            guard.installAgentManagedEndpointOnly(8U, ipv4Endpoint(10U)) &&
            guard.observeAgentManagedEndpointOnly(8U, ipv4Endpoint(10U)),
        "mixed WG active and managed standby failed");
    expect(native->state && countRole(*native->state, WindowsWfpGuardFilterRole::TunnelIpv4) == 1U &&
            countRole(*native->state, WindowsWfpGuardFilterRole::EndpointIpv4) == 1U &&
            filter(*native->state, WindowsWfpGuardFilterRole::EndpointIpv4, 7U).scopeLuid == 7U &&
            !guard.observeAgentManagedTunnel(8U, ipv4Endpoint(10U)) &&
            !guard.observe(8U, ipv4Endpoint(10U)),
        "managed standby added payload permits or used ordinary guard proof");
    const auto beforeMismatch = native->state;
    const auto reconcileBeforeMismatch = native->reconcileCalls;
    expect(!guard.installAgentManagedTunnel(8U, ipv4Endpoint(11U)) &&
            !guard.install(8U, ipv4Endpoint(10U)) &&
            !guard.installEndpointOnly(8U, ipv4Endpoint(10U)) &&
            native->state == beforeMismatch && native->reconcileCalls == reconcileBeforeMismatch,
        "managed endpoint rebinding or ordinary fallback reached reconciliation");

    expect(guard.installAgentManagedTunnel(8U, ipv4Endpoint(10U)) &&
            guard.observeAgentManagedTunnel(8U, ipv4Endpoint(10U)) &&
            native->state && countRole(*native->state, WindowsWfpGuardFilterRole::TunnelIpv4) == 2U &&
            countRole(*native->state, WindowsWfpGuardFilterRole::TunnelIpv6) == 2U &&
            countRole(*native->state, WindowsWfpGuardFilterRole::EndpointIpv4) == 1U,
        "managed promotion lost a leg or introduced an unbound endpoint permit");
    expect(guard.setBypass(8U, {{ipv4(8U, 8U, 4U, 0U), 24U}}) &&
            guard.observeAgentManagedTunnel(8U, ipv4Endpoint(10U)),
        "managed active observation rejected its split-tunnel policy");
    expect(guard.installAgentManagedEndpointOnly(8U, ipv4Endpoint(10U)) &&
            guard.observeAgentManagedEndpointOnly(8U, ipv4Endpoint(10U)) &&
            !guard.observeAgentManagedTunnel(8U, ipv4Endpoint(10U)) &&
            native->state && countRole(*native->state, WindowsWfpGuardFilterRole::TunnelIpv4) == 1U &&
            countRole(*native->state, WindowsWfpGuardFilterRole::EndpointIpv4) == 1U &&
            !hasRole(*native->state, WindowsWfpGuardFilterRole::BypassPermitIpv4) &&
            guard.observe(7U, ipv4Endpoint(9U)),
        "managed suspension retained payload permits or disturbed the active WG leg");
}

void managedReadbackFailureRetainsBlockAndRestartCleanupNeedsNoRegistration()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    {
        WindowsWireGuardWfpLeakGuard original(native);
        expect(original.installAgentManagedEndpointOnly(8U, ipv4Endpoint(10U)),
            "initial managed standby failed");
        native->failObservation = true;
        expect(!original.installAgentManagedTunnel(8U, ipv4Endpoint(10U)) &&
                original.tunnels().size() == 1U && original.tunnels().front().endpointOnly &&
                native->state && native->state->globalGuardEnabled,
            "failed managed readback reported success or discarded fail-closed intent");
    }
    native->failObservation = false;
    WindowsWireGuardWfpLeakGuard restarted(native);
    native->failReconcile = true;
    expect(!restarted.remove(8U) && native->state && !native->state->tunnels.empty(),
        "failed restarted managed cleanup hid native permits");
    native->failReconcile = false;
    expect(restarted.remove(8U) && native->state && native->state->tunnels.empty() &&
            native->state->globalGuardEnabled &&
            hasRole(*native->state, WindowsWfpGuardFilterRole::BlockIpv4) &&
            hasRole(*native->state, WindowsWfpGuardFilterRole::BlockIpv6),
        "managed restart cleanup required ephemeral state or disabled persistent protection");
}

void ordinaryStandbyPromotionRestoresTunnelPermits()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.installEndpointOnly(7U, ipv4Endpoint()) &&
            !guard.observe(7U, ipv4Endpoint()) &&
            guard.install(7U, ipv4Endpoint()) && guard.observe(7U, ipv4Endpoint()) &&
            !guard.observeEndpointOnly(7U, ipv4Endpoint()) && native->state &&
            hasRole(*native->state, WindowsWfpGuardFilterRole::TunnelIpv4) &&
            hasRole(*native->state, WindowsWfpGuardFilterRole::TunnelIpv6) &&
            hasRole(*native->state, WindowsWfpGuardFilterRole::EndpointIpv4),
        "ordinary WG standby promotion retained endpoint-only semantics");
}

void installationReconcilesTheWholeGuard()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.install(7U, ipv4Endpoint()), "install failed");
    expect(
        native->reconcileCalls == 1U &&
            native->lastDesired.has_value() &&
            native->lastDesired->tunnels.size() == 1U &&
            native->lastDesired->tunnels[0].interfaceLuid == 7U &&
            native->state == native->lastDesired,
        "install was not one normalized reconciliation");
}

// Adding a tunnel must not evict the one already carrying traffic. This is the
// property that makes make-before-break expressible at the firewall layer.
void addingATunnelKeepsThePreviousOneInstalled()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(
        guard.install(7U, ipv4Endpoint(9U)),
        "first install failed");
    expect(
        guard.install(8U, ipv4Endpoint(10U)),
        "second install failed");

    expect(
        native->state.has_value() &&
            native->state->tunnels.size() == 2U,
        "the second tunnel replaced the first");
    expect(
        guard.tunnels().size() == 2U,
        "guard inventory lost a tunnel");
    expect(
        guard.observe(7U, ipv4Endpoint(9U)) &&
            guard.observe(8U, ipv4Endpoint(10U)),
        "both tunnels should still be observable");
}

// Removing one tunnel narrows the policy to the survivors. It must never take
// the guard down: the tunnel still running depends on that block.
void removingOneTunnelLeavesTheOtherProtected()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(
        guard.install(7U, ipv4Endpoint(9U)) &&
            guard.install(8U, ipv4Endpoint(10U)),
        "installs failed");

    expect(guard.remove(7U), "removal failed");
    expect(
        native->state.has_value() &&
            native->state->tunnels.size() == 1U &&
            native->state->tunnels[0].interfaceLuid == 8U,
        "removal did not narrow to the surviving tunnel");
    expect(
        native->disableCalls == 0U,
        "removing a tunnel tore the whole guard down");
    expect(
        countRole(
            *native->state,
            WindowsWfpGuardFilterRole::BlockIpv4) == 1U,
        "the surviving tunnel lost its block");
    expect(
        !guard.observe(7U, ipv4Endpoint(9U)) &&
            guard.observe(8U, ipv4Endpoint(10U)),
        "observation accepted the removed tunnel");
}

// Even with no tunnels left the block stays installed. Stopping a tunnel is
// not a request to stop protecting the machine; only an explicit teardown is.
void removingTheLastTunnelKeepsTheBlockInstalled()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.install(7U, ipv4Endpoint()), "install failed");
    expect(guard.remove(7U), "removal failed");

    expect(
        native->state.has_value() &&
            native->state->tunnels.empty() &&
            countRole(
                *native->state,
                WindowsWfpGuardFilterRole::BlockIpv4) == 1U &&
            countRole(
                *native->state,
                WindowsWfpGuardFilterRole::BlockIpv6) == 1U,
        "the last removal dropped the leak block");
    expect(
        countRole(
            *native->state,
            WindowsWfpGuardFilterRole::TunnelIpv4) == 0U,
        "a permit outlived its tunnel");
    expect(
        native->disableCalls == 0U,
        "removing the last tunnel disabled the guard");
}

void explicitTeardownIsTheOnlyWayToStopBlocking()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.install(7U, ipv4Endpoint()), "install failed");

    expect(!guard.disableGlobalGuard() && native->disableCalls == 0U,
           "explicit teardown bypassed active tunnel cleanup");
    expect(guard.remove(7U), "tunnel cleanup failed");
    guard.stopConnectionProtection(); // explicit full teardown authority
    native->failDisable = true;
    expect(
        !guard.disableGlobalGuard() && native->state.has_value(),
        "failed teardown was reported as success");

    native->failDisable = false;
    expect(
        guard.disableGlobalGuard() && !native->state.has_value() &&
            guard.tunnels().empty(),
        "explicit teardown did not remove the guard");
}

void cleanupPreservesPersistedIntentAcrossWrapperRestart()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard cleanStart(native);
    expect(cleanStart.remove(7U) && !native->state.has_value(),
           "cleanup on a clean start unexpectedly installed protection");
    expect(cleanStart.install(7U, ipv4Endpoint()), "install failed");

    WindowsWireGuardWfpLeakGuard restarted(native);
    expect(restarted.remove(7U) && native->state.has_value() &&
               native->state->tunnels.empty() &&
               countRole(*native->state,
                   WindowsWfpGuardFilterRole::BlockIpv4) == 1U &&
               countRole(*native->state,
                   WindowsWfpGuardFilterRole::BlockIpv6) == 1U,
           "restart recovery discarded persistent protection");
    restarted.stopConnectionProtection(); // explicit full release after recovery
    expect(restarted.disableGlobalGuard() && !native->state.has_value(),
           "explicit release failed after recovered cleanup");
    expect(restarted.remove(7U) && !native->state.has_value(),
           "idempotent cleanup re-enabled released protection");
}

void failedReconciliationPreservesPreviousState()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(
        guard.install(7U, ipv4Endpoint(9U)),
        "initial install failed");
    const auto prior = native->state;

    native->failReconcile = true;
    expect(
        !guard.install(8U, ipv4Endpoint(10U)),
        "reconciliation failure was hidden");
    expect(
        native->state == prior && native->reconcileCalls == 2U,
        "failed reconciliation changed prior state");
    // The inventory must not record a tunnel the firewall never accepted, or
    // the next reconciliation would ask for a state built on a lie.
    expect(
        guard.tunnels().size() == 1U &&
            guard.tunnels()[0].interfaceLuid == 7U,
        "failed install was recorded in the inventory");
}

void observationIsFailClosedAndDoesNotMutate()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    const auto endpoint = ipv4Endpoint();
    expect(guard.install(7U, endpoint), "install failed");
    const auto state = native->state;

    native->failObservation = true;
    expect(
        !guard.observe(7U, endpoint),
        "observation failure was accepted");
    expect(
        native->state == state && native->reconcileCalls == 1U &&
            native->observeCalls == 1U,
        "observation mutated native state");
}

void unavailableHealthReadKeepsOnlyAnUnchangedPositivelyObservedPolicy()
{
    for (const bool persistent : {false, true}) {
        auto native = std::make_shared<FakeWfpNativeApi>();
        WindowsWireGuardWfpLeakGuard guard(native);
        expect(guard.setProtectionPersistence(persistent) && guard.install(7U, ipv4Endpoint()) &&
            guard.observe(7U, ipv4Endpoint()), "initial working tunnel policy was not positively observed");
        const auto writes = native->reconcileCalls;
        native->failObservation = true;
        expect(guard.observe(7U, ipv4Endpoint()) && native->reconcileCalls == writes,
            "a transient BFE health read stopped an unchanged previously observed tunnel policy");
        native->failObservation = false;
        native->state = makeWindowsWfpGuardDesiredState({});
        expect(!guard.observe(7U, ipv4Endpoint()), "confirmed missing tunnel policy was hidden by an old health proof");
        native->failObservation = true;
        expect(!guard.observe(7U, ipv4Endpoint()), "a later unavailable read revived a policy proof retired by a confirmed mismatch");
    }
}

void removalIsRetriableAndIdempotent()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.install(7U, ipv4Endpoint()), "install failed");

    native->failReconcile = true;
    expect(
        !guard.remove(7U) && guard.tunnels().size() == 1U,
        "failed removal discarded retry state");

    native->failReconcile = false;
    expect(
        guard.remove(7U) && guard.tunnels().empty() &&
            guard.remove(7U),
        "owned removal was not retriable and idempotent");
}

[[nodiscard]] std::vector<WireGuardIpPrefix> lanRoutes();

void uninstallCleanupIsExplicitAndIdempotent()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.install(7U, ipv4Endpoint()) &&
        guard.installLan(8U, ipv4Endpoint(10U), lanRoutes(), true),
        "fixture setup failed");
    expect(native->state && native->state->globalGuardEnabled &&
        hasRole(*native->state, WindowsWfpGuardFilterRole::LanBlockIpv4),
        "fixture did not contain mixed primary/LAN policy");

    expect(removeWindowsWfpOwnedPolicy(*native) &&
        !native->state &&
        native->removeOwnedPolicyCalls == 1U,
        "uninstall cleanup did not remove all owned policy");
    expect(removeWindowsWfpOwnedPolicy(*native) &&
        !native->state &&
        native->removeOwnedPolicyCalls == 2U,
        "uninstall cleanup was not idempotent");
}

void uninstallCleanupFailurePreservesPolicy()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.install(7U, ipv4Endpoint()), "fixture setup failed");
    const auto before = native->state;

    native->failRemoveOwnedPolicy = true;
    expect(!removeWindowsWfpOwnedPolicy(*native) &&
        native->state == before,
        "failed uninstall cleanup changed policy");
    native->failRemoveOwnedPolicy = false;
    native->foreignOwnedPolicy = true;
    expect(!removeWindowsWfpOwnedPolicy(*native) &&
        native->state == before,
        "foreign ownership conflict was removed");
}

void ownedPolicyTransactionRejectsForeignWithoutMutation()
{
    auto foreign = ownedPolicySnapshot();
    foreign.filters.front().ownershipTagMatches = false;
    FakeOwnedPolicyRemovalTransaction transaction(foreign);
    expect(!removeWindowsWfpOwnedPolicyTransaction(transaction),
        "foreign filter was removed");
    expect(transaction.state == foreign &&
        transaction.beginCalls == 1U &&
        transaction.snapshotCalls == 1U &&
        transaction.deleteFilterCalls == 0U &&
        transaction.commitCalls == 0U &&
        transaction.verifyAbsentCalls == 0U,
        "foreign filter cleanup mutated or committed");
}

void ownedPolicyTransactionDeleteFailureRollsBack()
{
    const auto before = ownedPolicySnapshot(2U);
    FakeOwnedPolicyRemovalTransaction transaction(before);
    transaction.failDeleteFilters = true;
    expect(!removeWindowsWfpOwnedPolicyTransaction(transaction),
        "delete failure was reported as success");
    expect(transaction.state == before &&
        transaction.deleteFilterCalls == 1U &&
        transaction.deleteSubLayerCalls == 0U &&
        transaction.commitCalls == 0U,
        "delete failure did not roll back staged cleanup");
}

void ownedPolicyTransactionMissingObjectsIsIdempotent()
{
    FakeOwnedPolicyRemovalTransaction transaction(WindowsWfpOwnedPolicySnapshot{});
    expect(removeWindowsWfpOwnedPolicyTransaction(transaction),
        "missing owned policy was not idempotent");
    expect(!transaction.state.providerPresent &&
        !transaction.state.subLayerPresent &&
        transaction.state.filters.empty() &&
        transaction.deleteFilterCalls == 1U &&
        transaction.deleteSubLayerCalls == 1U &&
        transaction.deleteProviderCalls == 1U &&
        transaction.commitCalls == 1U &&
        transaction.verifyAbsentCalls == 1U,
        "missing policy cleanup did not complete the transaction");
}

void ownedPolicyTransactionPostAbsenceFailureFails()
{
    FakeOwnedPolicyRemovalTransaction transaction(ownedPolicySnapshot());
    transaction.failVerifyAbsent = true;
    expect(!removeWindowsWfpOwnedPolicyTransaction(transaction),
        "post-absence failure was accepted");
    expect(transaction.commitCalls == 1U &&
        transaction.verifyAbsentCalls == 1U,
        "post-absence failure did not happen after commit");
}

void disabledOwnedRemovalProofIsReadOnlyAndDistinctFromHealth()
{
    FakeWfpReconciliationTransaction health;
    health.providerState=WindowsWfpGuardProviderStatus::DisabledOwned;
    expect(observeWindowsWfpProtectionTransaction(health)==devour::agent::WindowsWfpProtectionObservation::Unknown,
        "disabled policy incorrectly proves healthy protection");
    auto exact=ownedPolicySnapshot(2U);exact.filters[0].disabled=true;exact.filters[1].bootTime=true;
    FakeOwnedPolicyRemovalTransaction removal(exact);
    expect(recognizeWindowsWfpOwnedPolicyForRemoval(removal),"exact disabled-owned removal proof refused");
    expect(removal.deleteFilterCalls==0 && removal.deleteProviderCalls==0 && removal.commitCalls==0,
        "read-only recovery proof mutated WFP");
    for(unsigned failure=0;failure<3;++failure){
        FakeOwnedPolicyRemovalTransaction bad(exact);
        if(failure==0)bad.failBegin=true;
        if(failure==1)bad.failSnapshot=true;
        if(failure==2)bad.state.filters[0].ownershipTagMatches=false;
        expect(!recognizeWindowsWfpOwnedPolicyForRemoval(bad),"foreign/incomplete removal proof accepted");
    }
}
void ownedPolicyTransactionRemovesDisabledOwnedFilters()
{
    auto snapshot = ownedPolicySnapshot(2U);
    snapshot.filters[0].disabled = true;
    snapshot.filters[1].bootTime = true;
    FakeOwnedPolicyRemovalTransaction transaction(snapshot);
    expect(removeWindowsWfpOwnedPolicyTransaction(transaction),
        "disabled or boot-time owned filters were not removed");
    expect(!transaction.state.providerPresent &&
        !transaction.state.subLayerPresent &&
        transaction.state.filters.empty(),
        "disabled owned filters remained after cleanup");
}

void nullNativeDependencyIsRejected()
{
    bool threw = false;
    try {
        WindowsWireGuardWfpLeakGuard guard(nullptr);
    } catch (const std::invalid_argument&) {
        threw = true;
    }
    expect(threw, "null native dependency was accepted");
}

[[nodiscard]] std::vector<WireGuardIpPrefix> lanRoutes()
{
    return {{ipv4(10U, 40U, 0U, 0U), 16U},
            {ipv4(172U, 20U, 8U, 0U), 24U},
            {ipv4(192U, 168U, 77U, 0U), 24U}};
}

[[nodiscard]] std::vector<WindowsWfpGuardFilterIdentity> identitiesFor(
    const WindowsWfpGuardDesiredState& state)
{
    std::vector<WindowsWfpGuardFilterIdentity> identities;
    identities.reserve(state.filters.size());
    for (const auto& candidate : state.filters) {
        identities.push_back(windowsWfpGuardFilterIdentity(candidate));
    }
    return identities;
}

// What survives a crash or reboot must be readable by 0.3.43, so a rollback
// can still recognise, rewrite and release it: only the persistent roles and
// the role numbering 0.3.43 knows, nothing in another layer.
void persistedPolicyStaysReadableByPreviousRelease()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.install(7U, ipv4Endpoint()) &&
            guard.installLan(8U, ipv4Endpoint(10U), lanRoutes(), true) &&
            guard.setBypass(7U, {{ipv4(8U, 8U, 4U, 0U), 24U}}),
        "compatibility fixture failed");
    const auto& state = *native->state;
    for (const auto& candidate : state.filters) {
        expect(static_cast<unsigned>(candidate.role) <=
                static_cast<unsigned>(WindowsWfpGuardFilterRole::BypassDnsBlockIpv4),
            "a role 0.3.43 cannot read was installed");
        if (candidate.persistent) {
            const auto role = candidate.role;
            expect(role == WindowsWfpGuardFilterRole::LoopbackIpv4 ||
                    role == WindowsWfpGuardFilterRole::LoopbackIpv6 ||
                    role == WindowsWfpGuardFilterRole::DhcpIpv4 ||
                    role == WindowsWfpGuardFilterRole::DhcpIpv6 ||
                    role == WindowsWfpGuardFilterRole::BlockIpv4 ||
                    role == WindowsWfpGuardFilterRole::BlockIpv6 ||
                    role == WindowsWfpGuardFilterRole::LanBlockIpv4,
                "a new kind of persistent filter was installed");
        }
    }
}

// Upgrade from the 0.3.43 guard: the loopback and tunnel permits keep their
// keys but changed conditions, and a permit of a tunnel that no longer exists
// is stale. One transaction must end with exactly the new policy - under the
// same keys, so that 0.3.43 can equally read and rewrite it after a rollback.
void upgradeReplacesChangedFiltersUnderTheSameKeys()
{
    const auto requested = stateFor({{7U, ipv4Endpoint()}});
    const auto staleTunnel = stateFor({{6U, ipv4Endpoint(9U)}});
    expect(requested.has_value() && staleTunnel.has_value(), "upgrade fixture rejected");

    std::vector<WindowsWfpGuardFilterIdentity> previous = identitiesFor(*requested);
    const auto stale = windowsWfpGuardFilterIdentity(
        filter(*staleTunnel, WindowsWfpGuardFilterRole::TunnelIpv4, 6U));
    previous.push_back(stale);

    FakeWfpReconciliationTransaction transaction;
    transaction.providerState = WindowsWfpGuardProviderStatus::ActiveOwned;
    transaction.installed = previous;
    transaction.retainedGlobal = true;
    // Every old filter reads back differently from the new definition.
    transaction.filtersMatch = false;

    expect(reconcileWindowsWfpGuardPolicyTransaction(transaction, *requested),
        "upgrade reconciliation failed");
    auto finalSet = transaction.installed;
    auto expected = identitiesFor(*requested);
    std::sort(finalSet.begin(), finalSet.end());
    std::sort(expected.begin(), expected.end());
    expect(finalSet == expected, "upgrade did not end with exactly the new policy");
    expect(std::find(transaction.deletedFilters.begin(), transaction.deletedFilters.end(),
               stale) != transaction.deletedFilters.end(),
        "stale filter of a gone tunnel survived the upgrade");
    expect(transaction.addedFilters.size() == requested->filters.size(),
        "changed filters were not re-added with their new definition");
}

void disabledOwnedProviderIsRecreatedWithRetainedPolicy()
{
    const auto requested = stateFor({{7U, ipv4Endpoint()}});
    expect(requested.has_value(), "requested fixture rejected");
    const auto retained = lanRoutes();
    const auto before = makeWindowsWfpGuardDesiredState({}, retained, true);
    const auto after = makeWindowsWfpGuardDesiredState(
        requested->tunnels,
        retained,
        true);
    expect(before.has_value() && after.has_value(), "retained fixture rejected");

    FakeWfpReconciliationTransaction transaction;
    transaction.providerState = WindowsWfpGuardProviderStatus::DisabledOwned;
    transaction.installed = identitiesFor(*before);
    transaction.retainedLan = retained;
    transaction.retainedGlobal = true;
    transaction.requestedTunnels = requested->tunnels;
    transaction.requestedGlobal = requested->globalGuardEnabled;

    expect(
        reconcileWindowsWfpGuardPolicyTransaction(transaction, *requested),
        "disabled owned provider was not reconciled");
    expect(
        transaction.providerState == WindowsWfpGuardProviderStatus::ActiveOwned,
        "disabled provider was not recreated as active");
    expect(
        transaction.allowDisabledLanRead,
        "disabled provider did not relax retained LAN read before rebuild");
    expect(
        transaction.deletedFilters == identitiesFor(*before),
        "recreation did not delete exactly the previously owned filters");
    expect(
        transaction.addedFilters == after->filters,
        "recreation did not add the full retained merged desired policy");
    expect(
        std::find(transaction.events.begin(), transaction.events.end(), 11U) ==
                transaction.events.end() &&
            std::find(transaction.events.begin(), transaction.events.end(), 12U) ==
                transaction.events.end(),
        "recreation reused disabled-provider filters instead of replacing them");

    const auto deleteFilters = std::find(
        transaction.events.begin(), transaction.events.end(), 8U);
    const auto deleteSubLayer = std::find(
        transaction.events.begin(), transaction.events.end(), 9U);
    const auto deleteProvider = std::find(
        transaction.events.begin(), transaction.events.end(), 10U);
    const auto addBoundary = std::find(
        transaction.events.begin(), transaction.events.end(), 7U);
    expect(
        deleteFilters < deleteSubLayer && deleteSubLayer < deleteProvider &&
            deleteProvider < addBoundary,
        "disabled-provider reconstruction order changed");
}

void activeProviderDoesNotRelaxRetainedLanRead()
{
    const auto requested = stateFor({{7U, ipv4Endpoint()}});
    expect(requested.has_value(), "requested fixture rejected");

    FakeWfpReconciliationTransaction transaction;
    expect(
        reconcileWindowsWfpGuardPolicyTransaction(transaction, *requested),
        "active owned provider reconciliation failed");
    expect(
        !transaction.allowDisabledLanRead,
        "active provider accepted disabled retained LAN filters");
}

void foreignProviderStopsReconciliationBeforeMutation()
{
    const auto requested = stateFor({{7U, ipv4Endpoint()}});
    expect(requested.has_value(), "requested fixture rejected");

    FakeWfpReconciliationTransaction transaction;
    transaction.providerState = WindowsWfpGuardProviderStatus::Foreign;
    transaction.installed = identitiesFor(*requested);

    expect(
        !reconcileWindowsWfpGuardPolicyTransaction(transaction, *requested),
        "foreign provider was accepted");
    expect(
        transaction.deletedFilters.empty() &&
            transaction.addedFilters.empty() &&
            transaction.events == std::vector<std::uint8_t>{1U, 2U},
        "foreign provider path mutated policy or read past ownership");
}

void ownedPolicySnapshotRejectsForeignOrMalformedObjects()
{
    WindowsWfpOwnedPolicySnapshot owned{
        .providerPresent = true,
        .providerMarkerMatches = true,
        .subLayerPresent = true,
        .subLayerProviderKeyMatches = true,
        .subLayerMarkerMatches = true,
        .filters = {
            WindowsWfpOwnedPolicyFilterSnapshot{
                .providerKeyMatches = true,
                .subLayerKeyMatches = true,
                .ownershipTagMatches = true,
                .disabled = true,
            },
        },
    };
    expect(windowsWfpOwnedPolicySnapshotIsSafeToRemove(owned),
        "owned disabled remnants were rejected");

    auto foreignProvider = owned;
    foreignProvider.providerMarkerMatches = false;
    expect(!windowsWfpOwnedPolicySnapshotIsSafeToRemove(foreignProvider),
        "foreign provider marker was accepted");

    auto foreignSubLayer = owned;
    foreignSubLayer.subLayerProviderKeyMatches = false;
    expect(!windowsWfpOwnedPolicySnapshotIsSafeToRemove(foreignSubLayer),
        "foreign sublayer provider was accepted");

    auto malformedFilter = owned;
    malformedFilter.filters[0].ownershipTagMatches = false;
    expect(!windowsWfpOwnedPolicySnapshotIsSafeToRemove(malformedFilter),
        "malformed owned filter tag was accepted");
}

void nativeEnumerationIncludesDisabledAndBootTimeRemnants()
{
    const auto options = windowsWfpGuardFilterEnumerationOptions();
    expect(options.includeDisabled,
        "WFP enumeration would miss disabled owned remnants");
    expect(options.includeBootTime,
        "WFP enumeration would miss boot-time owned remnants");
}

[[nodiscard]] bool prefixMatches(
    const WireGuardIpPrefix& prefix, const WireGuardIpAddress& address)
{
    if (prefix.address.family != address.family) {
        return false;
    }
    for (std::size_t bit = 0U; bit < prefix.prefixLength; ++bit) {
        const auto mask = static_cast<std::uint8_t>(0x80U >> (bit % 8U));
        if ((prefix.address.bytes[bit / 8U] & mask) !=
            (address.bytes[bit / 8U] & mask)) {
            return false;
        }
    }
    return true;
}

void lanOnlyPolicyDoesNotInstallGlobalInternetKillSwitch()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.installLan(8U, ipv4Endpoint(10U), lanRoutes(), true),
        "LAN-only install failed");
    expect(native->state && !native->state->globalGuardEnabled &&
        countRole(*native->state, WindowsWfpGuardFilterRole::LanTunnelIpv4) == 3U &&
        countRole(*native->state, WindowsWfpGuardFilterRole::LanBlockIpv4) == 3U &&
        !hasRole(*native->state, WindowsWfpGuardFilterRole::BlockIpv4) &&
        !hasRole(*native->state, WindowsWfpGuardFilterRole::BlockIpv6) &&
        !hasRole(*native->state, WindowsWfpGuardFilterRole::DhcpIpv4),
        "LAN-only policy installed the full VPN kill switch");

    expect(guard.remove(8U) && native->state &&
        !native->state->globalGuardEnabled &&
        countRole(*native->state, WindowsWfpGuardFilterRole::LanBlockIpv4) == 3U &&
        !hasRole(*native->state, WindowsWfpGuardFilterRole::BlockIpv4),
        "LAN-only disconnect widened into global blocking");

    expect(guard.releaseLanPolicy() && native->state &&
        native->state->filters.empty() &&
        !native->state->globalGuardEnabled,
        "LAN-only release retained global policy");
}

void primaryGlobalGuardSurvivesRestartedCleanup()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard first(native);
    expect(first.install(7U, ipv4Endpoint()), "primary setup failed");

    WindowsWireGuardWfpLeakGuard restarted(native);
    expect(restarted.remove(7U) && native->state &&
        native->state->globalGuardEnabled &&
        native->state->tunnels.empty() &&
        hasRole(*native->state, WindowsWfpGuardFilterRole::BlockIpv4) &&
        hasRole(*native->state, WindowsWfpGuardFilterRole::BlockIpv6),
        "restarted primary cleanup dropped durable global guard");
}

// WFP same-sublayer arbitration: the highest-weight matching terminating
// action wins. Exercise traffic outcomes, not merely the number of objects.
[[nodiscard]] WindowsWfpGuardAction classify(
    const WindowsWfpGuardDesiredState& state, const std::uint64_t luid,
    const WireGuardIpAddress& remote, const std::uint8_t protocol = 6U,
    const std::uint16_t remotePort = 443U, const std::uint16_t localPort = 45000U,
    const std::span<const std::uint8_t> applicationId = {}, const bool allowUnmatched = false,
    const std::span<const std::uint8_t> userIdentity = {})
{
    // An outbound, non-loopback connection of some other application whose
    // local address and next hop are both on interface `luid`.
    const WindowsWfpGuardFilter* selected = nullptr;
    for (const auto& candidate : state.filters) {
        if (candidate.family != remote.family) {
            continue;
        }
        const bool matches = std::all_of(candidate.conditions.begin(), candidate.conditions.end(),
            [&](const auto& condition) {
                switch (condition.kind) {
                case WindowsWfpGuardConditionKind::NextHopInterface:
                case WindowsWfpGuardConditionKind::LocalInterface:
                    return condition.integerValue == luid;
                case WindowsWfpGuardConditionKind::NextHopInterfaceNotEqual:
                case WindowsWfpGuardConditionKind::LocalInterfaceNotEqual:
                    return condition.integerValue != luid;
                case WindowsWfpGuardConditionKind::Flags:
                    return false; // not loopback
                case WindowsWfpGuardConditionKind::ArrivalInterface:
                case WindowsWfpGuardConditionKind::NextHopInterfaceEmpty:
                    return false; // ordinary outbound initial authorization
                case WindowsWfpGuardConditionKind::RemoteAddress:
                    return condition.addressPrefix && prefixMatches(*condition.addressPrefix, remote);
                case WindowsWfpGuardConditionKind::IpProtocol:
                    return condition.integerValue == protocol;
                case WindowsWfpGuardConditionKind::RemotePort:
                    return condition.integerValue == remotePort;
                case WindowsWfpGuardConditionKind::LocalPort:
                    return condition.integerValue == localPort;
                case WindowsWfpGuardConditionKind::ApplicationId:
                    return std::ranges::equal(condition.applicationId, applicationId);
                case WindowsWfpGuardConditionKind::UserIdentity:
                    return std::ranges::equal(condition.userSecurityDescriptor, userIdentity);
                }
                return false;
            });
        if (matches && (!selected || (candidate.maximumWeight && !selected->maximumWeight) ||
                (candidate.maximumWeight == selected->maximumWeight && candidate.weight > selected->weight))) {
            selected = &candidate;
        }
    }
    if (!selected && allowUnmatched) return WindowsWfpGuardAction::Permit;
    expect(selected != nullptr, "classification has no terminating filter");
    return selected->action;
}

void routingRuleFiltersEnforceEachForwardingAction()
{
    const auto direct = ipv4(203U, 0U, 113U, 7U);
    const auto proxy = ipv4(203U, 0U, 113U, 8U);
    const auto blocked = ipv4(203U, 0U, 113U, 9U);
    const auto fallback = ipv4(192U, 0U, 2U, 1U);
    const auto state = stateFor({{.interfaceLuid = 7U, .endpoint = ipv4Endpoint(),
        .routingRulesActive = true, .routingDirectUnderlayLuid = 1U,
        .routingDirect = {{ipv4(203U, 0U, 113U, 0U), 24U}}, .routingProxy = {{proxy, 32U}},
        .routingBlock = {{{blocked, 32U}}, {{ipv6(), 128U}}}}});
    expect(state.has_value(), "routing filter fixture refused");
    expect(classify(*state, 1U, direct) == WindowsWfpGuardAction::Permit &&
        classify(*state, 2U, direct) == WindowsWfpGuardAction::Block &&
        classify(*state, 1U, direct, 17U, 53U) == WindowsWfpGuardAction::Block,
        "Direct overrode interface binding or physical DNS protection");
    for (const auto& address : {proxy, fallback})
        expect(classify(*state, 1U, address) == WindowsWfpGuardAction::Block &&
            classify(*state, 7U, address) == WindowsWfpGuardAction::Permit,
            "explicit or final Proxy escaped the tunnel");
    for (const auto& address : {blocked, ipv6()})
        for (const auto luid : {1U, 7U})
            for (const auto protocol : {std::uint8_t{1}, std::uint8_t{6}, std::uint8_t{17}})
                expect(classify(*state, luid, address, protocol) == WindowsWfpGuardAction::Block,
                    "destination Block lost precedence over another permit");
}

void routingRuleBlocksUseNativeProtocolAndDistinctIdentities()
{
    const WireGuardIpPrefix paired{ipv4(203U, 0U, 113U, 7U), 32U};
    const WireGuardIpPrefix tcpOnly{ipv4(203U, 0U, 113U, 8U), 32U};
    const WireGuardIpPrefix udpOnly{ipv6(), 128U};
    WindowsWfpGuardTunnel leg{.interfaceLuid = 7U, .endpoint = ipv4Endpoint(), .routingRulesActive = true,
        .routingBlock = {{paired, RoutingRuleNetwork::Tcp}, {paired, RoutingRuleNetwork::Udp},
            {tcpOnly, RoutingRuleNetwork::Tcp}, {udpOnly, RoutingRuleNetwork::Udp}}};
    const auto state = stateFor({leg});
    expect(state.has_value(), "same-prefix TCP and UDP blocks conflicted");
    expect(classify(*state, 7U, tcpOnly.address, 6U) == WindowsWfpGuardAction::Block &&
        classify(*state, 7U, tcpOnly.address, 17U) == WindowsWfpGuardAction::Permit &&
        classify(*state, 7U, udpOnly.address, 17U) == WindowsWfpGuardAction::Block &&
        classify(*state, 7U, udpOnly.address, 6U) == WindowsWfpGuardAction::Permit &&
        classify(*state, 7U, paired.address, 1U) == WindowsWfpGuardAction::Permit,
        "protocol-qualified selector acquired broader or narrower blocking authority");

    std::vector<WindowsWfpGuardFilterIdentity> pairedIdentities;
    for (const auto& block : leg.routingBlock) {
        const std::uint8_t protocol = block.network == RoutingRuleNetwork::Tcp ? 6U : 17U;
        const auto projected = std::ranges::find_if(state->filters, [&](const auto& candidate) {
            return candidate.action == WindowsWfpGuardAction::Block && candidate.lanPrefix == block.prefix &&
                std::ranges::any_of(candidate.conditions, [&](const auto& condition) {
                    return condition.kind == WindowsWfpGuardConditionKind::IpProtocol && condition.integerValue == protocol;
                });
        });
        expect(projected != state->filters.end() && projected->persistent, "qualified persistent block missing");
        const auto tag = devour::agent::windowsWfpGuardOwnershipTagBytes(*projected, leg.endpoint);
        expect(devour::agent::windowsWfpGuardOwnsTag(tag) && tag[35] == protocol &&
            !devour::agent::detail::windowsWfpOwnedBlockSweepIncludesRole(projected->role, false),
            "qualified block lost durable owner or selective lifetime");
        auto invalidTag = tag;
        invalidTag[35] = 1U;
        expect(!devour::agent::windowsWfpGuardOwnsTag(invalidTag), "unknown protocol acquired routing owner authority");
        expect(devour::agent::detail::visitWindowsWfpGuardFilterProjection(*projected, [&](const FWPM_FILTER0& native) {
            if (native.action.type != FWP_ACTION_BLOCK || native.numFilterConditions != 2U) return false;
            return std::ranges::any_of(std::span(native.filterCondition, native.numFilterConditions), [&](const auto& condition) {
                return IsEqualGUID(condition.fieldKey, FWPM_CONDITION_IP_PROTOCOL) && condition.matchType == FWP_MATCH_EQUAL &&
                    condition.conditionValue.type == FWP_UINT8 && condition.conditionValue.uint8 == protocol;
            });
        }), "native WFP block did not project an exact IP protocol match");
        if (block.prefix == paired) pairedIdentities.push_back(windowsWfpGuardFilterIdentity(*projected));
    }
    expect(pairedIdentities.size() == 2U && pairedIdentities[0] != pairedIdentities[1],
        "same-prefix TCP and UDP blocks reused the same WFP key");
    std::ranges::reverse(leg.routingBlock);
    expect(stateFor({leg}) == state, "routing block normal form depended on input ordering");
    leg.routingBlock.push_back(leg.routingBlock.front());
    expect(!stateFor({leg}), "duplicate protocol-qualified block accepted");
    leg.routingBlock = {{{leg.endpoint.address, 32U}, RoutingRuleNetwork::Tcp}};
    const auto endpointTcpBlocked = stateFor({leg});
    expect(endpointTcpBlocked && classify(*endpointTcpBlocked, 1U, leg.endpoint.address, 17U, leg.endpoint.port) ==
        WindowsWfpGuardAction::Permit && classify(*endpointTcpBlocked, 7U, leg.endpoint.address, 6U) ==
        WindowsWfpGuardAction::Block, "TCP block removed UDP tunnel admission or permitted TCP payload");
    for (const auto network : {RoutingRuleNetwork::Udp, RoutingRuleNetwork::Any, static_cast<RoutingRuleNetwork>(0xffU)}) {
        leg.routingBlock.front().network = network;
        expect(!stateFor({leg}), "endpoint-conflicting or unknown block network accepted");
    }
}

void routingRulesKeepVerifiedLanAndDiscoveryReachable()
{
    using namespace devour::agent;
    const auto gateway = ipv4(192U, 168U, 77U, 1U);
    const auto blocked = ipv4(192U, 168U, 77U, 66U);
    const auto external = ipv4(203U, 0U, 113U, 10U);
    const auto lan = makeWindowsWfpDirectLanPermits({.underlayLuid = 1U,
        .prefixes = {{ipv4(192U, 168U, 77U, 0U), 24U}}}, true, true);
    expect(lan.has_value(), "verified physical LAN projection refused");
    auto state = stateFor({{.interfaceLuid = 7U, .endpoint = ipv4Endpoint(),
        .routingRulesActive = true, .routingLanAccess = true,
        .routingBlock = {{{blocked, 32U}, RoutingRuleNetwork::Tcp}}}});
    expect(state.has_value(), "LAN Block did not coexist with final Proxy");
    state->filters.insert(state->filters.end(), lan->begin(), lan->end());
    expect(classify(*state, 1U, gateway, 6U, 80U) == WindowsWfpGuardAction::Permit &&
        classify(*state, 1U, blocked, 6U, 3389U) == WindowsWfpGuardAction::Block &&
        classify(*state, 1U, blocked, 17U, 3389U) == WindowsWfpGuardAction::Permit &&
        classify(*state, 1U, ipv4(10U, 2U, 3U, 4U), 6U, 80U) == WindowsWfpGuardAction::Permit &&
        classify(*state, 1U, ipv4(224U, 0U, 0U, 251U), 17U, 5353U) == WindowsWfpGuardAction::Permit &&
        classify(*state, 2U, gateway) == WindowsWfpGuardAction::Block &&
        classify(*state, 1U, external) == WindowsWfpGuardAction::Block &&
        classify(*state, 7U, external) == WindowsWfpGuardAction::Permit,
        "native LAN permit extended beyond verified underlay or bypassed an explicit rule");

    const auto endpoint = ipv4Endpoint();
    auto finalBlock = stateFor({{.interfaceLuid = 7U, .endpoint = endpoint,
        .routingRulesActive = true, .routingLanAccess = true,
        .routingBlock = {{{endpoint.address, 32U}, RoutingRuleNetwork::Any, true},
            {{gateway, 32U}, RoutingRuleNetwork::Any, true}}}});
    expect(finalBlock.has_value(), "implicit final Block conflicts with the WireGuard transport");
    finalBlock->filters.insert(finalBlock->filters.end(), lan->begin(), lan->end());
    expect(classify(*finalBlock, 1U, endpoint.address, 17U, endpoint.port) == WindowsWfpGuardAction::Permit &&
        classify(*finalBlock, 7U, endpoint.address, 6U, 443U) == WindowsWfpGuardAction::Block &&
        classify(*finalBlock, 1U, gateway, 6U, 80U) == WindowsWfpGuardAction::Permit,
        "final Block overrode exact WireGuard transport or default physical LAN");
}

void liveRoutingRulesKeepExplicitBlocksAndRespectKillSwitch()
{
    using namespace devour::agent;
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    const auto blocked = ipv4(203U, 0U, 113U, 7U);
    const auto active = ipv4Endpoint();
    const WireGuardEndpoint reserve{ipv4(203U, 0U, 113U, 48U), active.port};
    const auto publicIp = ipv4(203U, 0U, 113U, 99U);
    const auto publish = [&] {
        return guard.setRoutingRules(7U, {}, {{publicIp, 32U}}, {{{blocked, 32U}, RoutingRuleNetwork::Tcp}});
    };
    expect(guard.install(7U, active) && guard.installEndpointOnly(8U, reserve) && publish(),
        "routing policy with a prepared reserve refused");
    const auto permitted = [&](auto luid, const auto& destination, auto protocol, auto port) {
        return classify(*native->state, luid, destination, protocol, port, 45000U, {}, true) == WindowsWfpGuardAction::Permit;
    };
    const auto transport = [&](const auto& endpoint) { return permitted(1U, endpoint.address, 17U, endpoint.port); };
    expect(native->state && native->state->globalGuardEnabled && !permitted(1U, publicIp, 6U, 443U) &&
        permitted(7U, publicIp, 6U, 443U) && transport(active) && transport(reserve) &&
        !permitted(1U, active.address, 6U, 22U) && !permitted(1U, reserve.address, 6U, 22U),
        "strict allowed physical payload or blocked an admitted transport");
    // A foreign VPN lacking transport proof refuses ordinary blocking
    // projection. Open routing and its retirement must avoid that projection.
    native->publicationAdmission = [](const auto& desired) { return !desired.globalGuardEnabled; };
    expect(guard.setBlockingEnabled(false) && native->state && !native->persistentLifetime &&
        !native->state->globalGuardEnabled && !permitted(1U, publicIp, 6U, 443U) &&
        permitted(7U, publicIp, 6U, 443U) && permitted(1U, ipv4(1U, 1U, 1U, 1U), 6U, 443U) &&
        permitted(1U, active.address, 6U, 22U) && permitted(1U, reserve.address, 6U, 22U) &&
        transport(active) && transport(reserve) && !permitted(1U, blocked, 6U, 443U) &&
        !permitted(7U, blocked, 6U, 443U) && permitted(1U, blocked, 17U, 443U),
        "NoBlocking armed global protection or lost explicit Via VPN or Block selectors");
    expect(guard.setRoutingRules(7U, {}, {}, {}, 0U, false) && native->observeOwnedBlocksAbsent() &&
        guard.observeEndpointOnly(8U, reserve) && publish() && guard.observeEndpointOnly(8U, reserve),
        "open live on/off tried to publish a global guard or disturbed the reserve");
    expect(guard.remove(7U) && guard.observeEndpointOnly(8U, reserve) && native->observeOwnedBlocksAbsent(),
        "retiring the last leg in open mode kept its durable blocks");
}

void noBlockingRoutingRulesLeaveNoBlocksAfterOwnerLifetime()
{
    using namespace devour::agent;
    const auto proxy = WireGuardIpPrefix{ipv4(203U, 0U, 113U, 49U), 32U};
    const auto blocked = WireGuardIpPrefix{ipv4(203U, 0U, 113U, 50U), 32U};
    for (const bool orderly : {false, true}) {
        const auto native = std::make_shared<FakeWfpNativeApi>();
        WindowsWireGuardWfpLeakGuard guard(native);
        expect(guard.setBlockingEnabled(false) && guard.install(7U, ipv4Endpoint()) &&
            guard.setRoutingRules(7U, {}, {proxy}, {{blocked, RoutingRuleNetwork::Any}}) &&
            !native->observeOwnedBlocksAbsent(), "NoBlocking lost its active routing rules");
        if (orderly) {
            guard.stopConnectionProtection();
            expect(guard.disableGlobalGuard(), "orderly owner exit did not open the native policy");
        } else {
            native->endSessionWithoutGuardDestructor();
        }
        expect(native->observeOwnedBlocksAbsent(),
            "routing BLOCKs outlived their NoBlocking owner session");
    }
    auto legacy = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard strict(legacy);
    expect(strict.setProtectionPersistence(true) && strict.install(7U, ipv4Endpoint()) &&
        strict.setRoutingRules(7U, {}, {proxy}, {{blocked, RoutingRuleNetwork::Any}}),
        "durable legacy routing fixture could not publish");
    legacy->endSessionWithoutGuardDestructor();
    expect(!legacy->observeOwnedBlocksAbsent() && removeWindowsWfpOwnedPolicy(*legacy) &&
        legacy->observeOwnedBlocksAbsent(), "independent maintenance left old durable routing filters installed");
}

void noBlockingSelectiveRulesRetainEnforcementButExpireOnRundown()
{
    using namespace devour::agent;
    for (const auto mode : {SplitTunnelMode::Off, SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        auto native = std::make_shared<FakeWfpNativeApi>();
        WindowsWireGuardWfpLeakGuard guard(native);
        expect(guard.setBlockingEnabled(false) && guard.setApplicationPolicy(mode,
            mode == SplitTunnelMode::Off ? std::vector<std::string>{} : std::vector<std::string>{"C:\\Fixture\\App.exe"}) &&
            guard.setInversePolicy(true, {{{WireGuardAddressFamily::Ipv4, {203U, 0U, 113U, 90U}}, 32U}}) &&
            guard.install(7U, ipv4Endpoint()) && guard.observeInverseProtection() &&
            !native->observeOwnedBlocksAbsent(), "NoBlocking lost active selective enforcement");
        native->endSessionWithoutGuardDestructor();
        expect(native->observeOwnedBlocksAbsent(), "NoBlocking selective blocks survived BFE session rundown");
    }
}

void bootstrapSelectorsOnlySurviveRundownWithPersistentProtection()
{
    using namespace devour::agent;
    const std::vector<WireGuardIpPrefix> prefixes{{ipv4(203U, 0U, 113U, 90U), 32U}};
    for (const bool persistent : {false, true}) {
        auto native = std::make_shared<FakeWfpNativeApi>();
        WindowsWireGuardWfpLeakGuard guard(native);
        beginWindowsBootstrapProtectionRestore(guard, false);
        expect(restoreWindowsBootstrapSelectivePolicy(guard, persistent, persistent, [&] {
            return guard.setInversePolicy(true, prefixes);
        }) && guard.observeInverseProtection() && !native->observeOwnedBlocksAbsent(),
            "bootstrap lost exact selective enforcement");
        native->endSessionWithoutGuardDestructor();
        expect(native->observeOwnedBlocksAbsent() == !persistent,
            "bootstrap inverse protection outlived its authorized crash lifetime");
    }
}

void partialTunnelIpv6ProtectionMatchesOnlyPublicUnderlayEgress()
{
    using namespace devour::agent;
    const WireGuardEndpoint transport{ipv6(), 51820U};
    const std::array tunnels{WindowsWfpGuardTunnel{.interfaceLuid = 7U, .endpoint = transport},
        WindowsWfpGuardTunnel{.interfaceLuid = 8U, .endpoint = ipv4Endpoint(), .endpointOnly = true}};
    WindowsWfpGuardDesiredState session;
    session.filters = makeWindowsWfpTunnelIpv6Protection(tunnels,
        std::span<const std::uint64_t>{&tunnels[0].interfaceLuid, 1U}).value();
    auto otherPublic = ipv6();
    otherPublic.bytes.back() ^= 1U;
    const auto filtered = [&](const std::uint64_t luid, const WireGuardIpAddress& address,
                              const std::uint8_t protocol = 6U, const std::uint16_t port = 443U) {
        return classify(session, luid, address, protocol, port, 45000U, {}, true) == WindowsWfpGuardAction::Block;
    };
    expect(filtered(1U, otherPublic) && filtered(8U, otherPublic) && !filtered(7U, otherPublic),
        "public IPv6 escaped on the underlay or used an endpoint-only reserve as payload");
    expect(!filtered(1U, transport.address, 17U, transport.port) && filtered(1U, transport.address),
        "IPv6 tunnel transport was blocked or exempted beyond its exact tuple");
    const std::array tcpTunnel{WindowsWfpGuardTunnel{.interfaceLuid = 7U, .endpoint = transport, .endpointTcp = true}};
    const WindowsWfpGuardDesiredState tcpSession{.filters = makeWindowsWfpTunnelIpv6Protection(tcpTunnel,
        std::span<const std::uint64_t>{&tcpTunnel[0].interfaceLuid, 1U}).value()};
    expect(classify(tcpSession, 1U, transport.address, 6U, transport.port) == WindowsWfpGuardAction::Permit &&
        classify(tcpSession, 1U, transport.address, 17U, transport.port) == WindowsWfpGuardAction::Block,
        "OpenVPN IPv6 outer TCP transport opened a UDP hole or was blocked");
    for (const auto& lan : {WireGuardIpAddress{WireGuardAddressFamily::Ipv6, {0xfeU, 0x80U}},
             WireGuardIpAddress{WireGuardAddressFamily::Ipv6, {0xfcU}},
             WireGuardIpAddress{WireGuardAddressFamily::Ipv6, {0xffU, 0x02U}}, ipv4(8U, 8U, 8U, 8U)})
        expect(!filtered(1U, lan), "the session IPv6 block covered LAN, multicast or IPv4");
    expect(std::ranges::all_of(session.filters, [](const auto& filter) { return !filter.persistent; }) &&
        makeWindowsWfpTunnelIpv6Protection(tunnels, {}).value().empty(),
        "the session lost its dynamic lifetime or kept protection after its last limited payload");
}

void sessionIpv6ProtectionFollowsOwnerAndPayload()
{
    using namespace devour::agent;
    for (const bool orderly : {false, true}) {
        const auto native = std::make_shared<FakeWfpNativeApi>();
        WindowsWireGuardWfpLeakGuard guard(native);
        expect(guard.setBlockingEnabled(false) && guard.install(7U, ipv4Endpoint()) &&
            guard.setSessionIpv6Protection(7U, true) && !native->ipv6Filters.empty(),
            "NoBlocking failed to admit a guarded IPv4-only payload");
        native->failIpv6Readback = true;
        expect(!guard.observeSessionIpv6Protection(), "missing native IPv6 proof was accepted");
        native->failIpv6Readback = false;
        expect(guard.remove(7U) && native->ipv6Filters.empty(), "payload retirement left its IPv6 blocks");
        expect(guard.install(7U, ipv4Endpoint()) && guard.setSessionIpv6Protection(7U, true),
            "second IPv4-only payload could not arm its session guard");
        if (orderly) {
            guard.stopConnectionProtection();
            expect(guard.disableGlobalGuard() && !guard.setSessionIpv6Protection(7U, true),
                "owner Stop failed to retire and fence IPv6 protection");
        } else {
            native->endSessionWithoutGuardDestructor();
        }
        expect(native->ipv6Filters.empty(), "IPv6 session filters outlived their owner");
    }
}

void stoppedRoutingRulesRequireFreshNativeOpeningBeforeExactRetirement()
{
    using namespace devour::agent;
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    const WireGuardIpPrefix proxy{ipv4(203U, 0U, 113U, 99U), 32U};
    expect(guard.install(7U, ipv4Endpoint()) && guard.setRoutingRules(7U, {}, {proxy}, {}),
        "owner Stop routing fixture could not publish active rules");
    expect(!guard.retireRoutingRulesForStop(7U) && native->lastRetiredRoutingLuid == 0U,
        "a live tunnel gained owner Stop retirement authority");
    guard.interruptBlockingOpenOnly();
    expect(!guard.retireRoutingRulesForStop(7U) && native->lastRetiredRoutingLuid == 0U,
        "the interruption latch was accepted as proof of filter withdrawal");
    expect(guard.releaseFailedNormalPolicy(), "owned terminal opening failed");
    native->failDnsReadback = true;
    expect(!guard.retireRoutingRulesForStop(7U) && native->lastRetiredRoutingLuid == 0U,
        "retirement accepted an unproved tunnel DNS state");
    native->failDnsReadback = false;
    native->failRoutingRetirement = true;
    expect(!guard.retireRoutingRulesForStop(7U), "failed scoped deletion was reported clean");
    native->failRoutingRetirement = false;
    expect(guard.retireRoutingRulesForStop(7U) && native->lastRetiredRoutingLuid == 7U &&
        !guard.setRoutingRules(7U, {}, {proxy}, {}),
        "terminal cleanup changed routing publication authority");
}

struct NativeAuthorizationFrame {
    FWP_VALUE0 nextHop{};
    FWP_VALUE0 arrival{};
    FWP_VALUE0 local{};
    FWP_VALUE0 flags{};
    WireGuardIpAddress remote;
    std::uint8_t protocol{6U};
    std::uint16_t port{443U};
    std::span<const std::uint8_t> application;
    std::span<const std::uint8_t> userIdentity;
};

bool nativeProjectionMatchesFrame(const WindowsWfpGuardFilter& filter, const NativeAuthorizationFrame& frame)
{
    if (filter.family != frame.remote.family) return false;
    return devour::agent::detail::visitWindowsWfpGuardFilterProjection(filter,[&](const FWPM_FILTER0& native) {
        for (UINT32 index = 0U; index < native.numFilterConditions; ++index) {
            const auto& condition = native.filterCondition[index];
            const auto& expected = condition.conditionValue;
            const FWP_VALUE0* actual = nullptr;
            if (IsEqualGUID(condition.fieldKey,FWPM_CONDITION_IP_NEXTHOP_INTERFACE)) actual = &frame.nextHop;
            else if (IsEqualGUID(condition.fieldKey,FWPM_CONDITION_IP_ARRIVAL_INTERFACE)) actual = &frame.arrival;
            else if (IsEqualGUID(condition.fieldKey,FWPM_CONDITION_IP_LOCAL_INTERFACE)) actual = &frame.local;
            else if (IsEqualGUID(condition.fieldKey,FWPM_CONDITION_FLAGS)) actual = &frame.flags;
            if (actual) {
                // Actual native FWP_EMPTY is distinct from a numeric zero LUID.
                if (actual->type != expected.type) return false;
                if (expected.type == FWP_EMPTY) {
                    if (condition.matchType != FWP_MATCH_EQUAL) return false;
                } else if (expected.type == FWP_UINT64) {
                    if (!actual->uint64 || !expected.uint64) return false;
                    const bool equal = *actual->uint64 == *expected.uint64;
                    if ((condition.matchType == FWP_MATCH_EQUAL && !equal) ||
                        (condition.matchType == FWP_MATCH_NOT_EQUAL && equal) ||
                        (condition.matchType != FWP_MATCH_EQUAL && condition.matchType != FWP_MATCH_NOT_EQUAL)) return false;
                } else if (expected.type == FWP_UINT32 && condition.matchType == FWP_MATCH_FLAGS_ALL_SET) {
                    if ((actual->uint32 & expected.uint32) != expected.uint32) return false;
                } else return false;
                continue;
            }
            if (IsEqualGUID(condition.fieldKey,FWPM_CONDITION_IP_REMOTE_ADDRESS)) {
                if (expected.type == FWP_V4_ADDR_MASK && expected.v4AddrMask) {
                    const auto& b = frame.remote.bytes;
                    const std::uint32_t host = (static_cast<std::uint32_t>(b[0]) << 24U) |
                        (static_cast<std::uint32_t>(b[1]) << 16U) | (static_cast<std::uint32_t>(b[2]) << 8U) | b[3];
                    if ((host & expected.v4AddrMask->mask) != expected.v4AddrMask->addr) return false;
                } else if (expected.type == FWP_V6_ADDR_MASK && expected.v6AddrMask) {
                    WireGuardIpPrefix prefix{.address = {.family = WireGuardAddressFamily::Ipv6},
                        .prefixLength = expected.v6AddrMask->prefixLength};
                    std::copy_n(expected.v6AddrMask->addr,16U,prefix.address.bytes.begin());
                    if (!prefixMatches(prefix,frame.remote)) return false;
                } else return false;
            } else if (IsEqualGUID(condition.fieldKey,FWPM_CONDITION_IP_PROTOCOL)) {
                if (expected.type != FWP_UINT8 || expected.uint8 != frame.protocol) return false;
            } else if (IsEqualGUID(condition.fieldKey,FWPM_CONDITION_IP_REMOTE_PORT)) {
                if (expected.type != FWP_UINT16 || expected.uint16 != frame.port) return false;
            } else if (IsEqualGUID(condition.fieldKey,FWPM_CONDITION_ALE_APP_ID)) {
                if (expected.type != FWP_BYTE_BLOB_TYPE || !expected.byteBlob ||
                    !std::ranges::equal(frame.application,std::span<const std::uint8_t>(
                        expected.byteBlob->data,expected.byteBlob->size))) return false;
            } else if (IsEqualGUID(condition.fieldKey,FWPM_CONDITION_ALE_USER_ID)) {
                if (expected.type != FWP_SECURITY_DESCRIPTOR_TYPE || !expected.sd ||
                    !std::ranges::equal(frame.userIdentity, std::span<const std::uint8_t>(
                        expected.sd->data, expected.sd->size))) return false;
            } else return false;
        }
        return true;
    });
}

void shadowsocksTcpUdpPermitsAreBoundToPinnedApplicationPeerAndPhysicalInterface()
{
    using devour::agent::makeWindowsWfpXrayEndpointPermits;
    const std::vector<std::uint8_t> xray{'x','r','a','y'}, other{'u','s','e','r'};
    for (const auto remote : {ipv4(203U,0U,113U,7U), ipv6()}) {
        const WireGuardEndpoint endpoint{remote, 8388U};
        const auto permits = makeWindowsWfpXrayEndpointPermits(endpoint, 1U, xray);
        expect(permits && permits->size() == 4U, "SS requires TCP/UDP initial and response permits");
        // Model the real SS bootstrap lease: global blocks are active and
        // its app-managed endpoint contributes no generic transport permit.
        const auto bootstrap = stateFor({WindowsWfpGuardTunnel{
            .interfaceLuid = 7U, .endpoint = endpoint,
            .endpointOnly = true, .agentManagedEndpoint = true}});
        expect(bootstrap && bootstrap->globalGuardEnabled &&
            countRole(*bootstrap,WindowsWfpGuardFilterRole::BlockIpv4) == 1U &&
            countRole(*bootstrap,WindowsWfpGuardFilterRole::BlockIpv6) == 1U &&
            !hasRole(*bootstrap,WindowsWfpGuardFilterRole::EndpointIpv4) &&
            !hasRole(*bootstrap,WindowsWfpGuardFilterRole::EndpointIpv6) &&
            !hasRole(*bootstrap,WindowsWfpGuardFilterRole::TunnelIpv4) &&
            !hasRole(*bootstrap,WindowsWfpGuardFilterRole::TunnelIpv6),
            "SS bootstrap fixture lacks all-family blocks or adds an unbound permit");
        auto desired = *bootstrap;
        desired.filters.insert(desired.filters.end(), permits->begin(), permits->end());
        for (const auto protocol : {std::uint8_t{6U}, std::uint8_t{17U}}) {
            expect(classify(desired,1U,remote,protocol,8388U,45000U,xray) == WindowsWfpGuardAction::Permit &&
                classify(desired,2U,remote,protocol,8388U,45000U,xray) == WindowsWfpGuardAction::Block &&
                classify(desired,1U,remote,protocol,8388U,45000U,other) == WindowsWfpGuardAction::Block &&
                classify(desired,1U,remote,protocol,8389U,45000U,xray) == WindowsWfpGuardAction::Block &&
                classify(desired,1U,remote,protocol,53U,45000U,xray) == WindowsWfpGuardAction::Block,
                "SS transport permit widened the interface, application or peer port");
            auto elsewhere = remote;
            ++elsewhere.bytes[remote.family == WireGuardAddressFamily::Ipv4 ? 3U : 15U];
            expect(classify(desired,1U,elsewhere,protocol,8388U,45000U,xray) == WindowsWfpGuardAction::Block,
                "SS transport permit widened the resolved peer address");
        }
        expect(classify(desired,1U,remote,1U,8388U,45000U,xray) == WindowsWfpGuardAction::Block,
            "SS transport permit allowed another IP protocol");
        const auto wireGuard = makeWindowsWfpXrayEndpointPermits(endpoint, 1U, xray,
            devour::agent::SplitTunnelMode::Off, {}, true);
        expect(wireGuard && wireGuard->size() == 2U, "Xray WireGuard reserve did not keep only its UDP pair");
        auto wireGuardState = *bootstrap;
        wireGuardState.filters.insert(wireGuardState.filters.end(), wireGuard->begin(), wireGuard->end());
        auto anotherHost = remote;
        ++anotherHost.bytes[remote.family == WireGuardAddressFamily::Ipv4 ? 3U : 15U];
        expect(classify(wireGuardState,1U,remote,17U,8388U,45000U,xray) == WindowsWfpGuardAction::Permit &&
            classify(wireGuardState,1U,remote,6U,8388U,45000U,xray) == WindowsWfpGuardAction::Block &&
            classify(wireGuardState,1U,anotherHost,17U,8388U,45000U,xray) == WindowsWfpGuardAction::Block,
            "Xray WireGuard reserve granted payload Freedom or a TCP endpoint exception");
        for (const auto& permit : *permits) {
            expect(!permit.persistent && permit.scopeLuid == 1U && permit.family == remote.family &&
                permit.conditions.size() <= 8U &&
                !devour::agent::windowsWfpGuardFilterForLifetime(permit,true).persistent,
                "SS dynamic permit outlived the managed session or overflowed native conditions");
        }
        UINT64 exactLuid = 1U, otherLuid = 2U, numericZero = 0U;
        NativeAuthorizationFrame frame;
        frame.nextHop.type = FWP_EMPTY;
        frame.local.type = FWP_UINT64; frame.local.uint64 = &exactLuid;
        frame.arrival.type = FWP_UINT64; frame.arrival.uint64 = &exactLuid;
        frame.flags.type = FWP_UINT32; frame.flags.uint32 = FWP_CONDITION_FLAG_IS_REAUTHORIZE;
        frame.remote = remote; frame.port = 8388U; frame.application = xray;
        const auto nativeClassify = [&](const NativeAuthorizationFrame& value) {
            const WindowsWfpGuardFilter* selected = nullptr;
            for (const auto& filter : desired.filters) if (nativeProjectionMatchesFrame(filter,value) &&
                (!selected || filter.weight > selected->weight)) selected = &filter;
            expect(selected != nullptr,"SS native authorization frame lacked terminating policy");
            return selected->action;
        };
        for (const auto protocol : {std::uint8_t{6U}, std::uint8_t{17U}}) {
            frame.protocol = protocol;
            expect(nativeClassify(frame) == WindowsWfpGuardAction::Permit,
                "SS exact TCP/UDP response reauthorization was blocked");
            frame.arrival.uint64 = &otherLuid;
            expect(nativeClassify(frame) == WindowsWfpGuardAction::Block,
                "SS response arrived through another physical interface");
            frame.arrival.uint64 = &exactLuid; frame.local.uint64 = &otherLuid;
            expect(nativeClassify(frame) == WindowsWfpGuardAction::Block,
                "SS response used a local address from another interface");
            frame.local.uint64 = &exactLuid; frame.flags.uint32 = 0U;
            expect(nativeClassify(frame) == WindowsWfpGuardAction::Block,
                "SS unsolicited input borrowed a reauthorization permit");
            frame.flags.uint32 = FWP_CONDITION_FLAG_IS_REAUTHORIZE; frame.application = other;
            expect(nativeClassify(frame) == WindowsWfpGuardAction::Block,
                "SS response borrowed another application's permit");
            frame.application = xray; frame.nextHop.type = FWP_UINT64; frame.nextHop.uint64 = &numericZero;
            expect(nativeClassify(frame) == WindowsWfpGuardAction::Block,
                "SS numeric zero next-hop was mistaken for a native empty response path");
            frame.nextHop.type = FWP_EMPTY;
        }
        expect(!makeWindowsWfpXrayEndpointPermits(endpoint,0U,xray) &&
            !makeWindowsWfpXrayEndpointPermits(endpoint,1U,{}) &&
            !makeWindowsWfpXrayEndpointPermits({remote,0U},1U,xray),
            "SS transport permits accepted incomplete binding proof");
    }
    expect(!makeWindowsWfpXrayEndpointPermits({{},8388U},1U,xray),
        "SS transport permit accepted an unspecified endpoint");
}

void responseReauthorizationUsesNativeEmptyNextHopWithoutOpeningOutbound()
{
    using devour::agent::WindowsForeignVpnTransportProof;
    const auto nativeClassify = [](const WindowsWfpGuardDesiredState& state, const NativeAuthorizationFrame& frame) {
        const WindowsWfpGuardFilter* selected = nullptr;
        for (const auto& filter : state.filters) if (nativeProjectionMatchesFrame(filter,frame) &&
            (!selected || filter.weight > selected->weight)) selected = &filter;
        expect(selected != nullptr,"native-shaped response has no terminating policy");
        return selected->action;
    };
    UINT64 localLuid = 1U, arrivalLuid = 1U, otherLuid = 2U, numericZero = 0U;
    NativeAuthorizationFrame frame;
    frame.nextHop.type = FWP_EMPTY;
    frame.local.type = FWP_UINT64; frame.local.uint64 = &localLuid;
    frame.arrival.type = FWP_UINT64; frame.arrival.uint64 = &arrivalLuid;
    frame.flags.type = FWP_UINT32; frame.flags.uint32 = FWP_CONDITION_FLAG_IS_REAUTHORIZE;
    auto lan6 = ipv6(); lan6.bytes = {0xfdU,0x12U}; lan6.bytes.back() = 4U;
    const devour::agent::WindowsDirectLanPolicy lan{1U,{
        {ipv4(192U,168U,77U,0U),24U},
        devour::agent::direct_lan_detail::network(lan6,64U)}};
    const auto lanPermits = devour::agent::makeWindowsWfpDirectLanPermits(lan);
    expect(lanPermits && lanPermits->size() == 8U,"LAN did not pair initial/response filters and DNS blocks");
    auto desired = *stateFor({{7U,ipv4Endpoint()}});
    desired.filters.insert(desired.filters.end(),lanPermits->begin(),lanPermits->end());
    for (const auto remote : {ipv4(192U,168U,77U,8U),lan6}) {
        frame.remote = remote;
        expect(nativeClassify(desired,frame) == WindowsWfpGuardAction::Permit,
            "native FWP_EMPTY next-hop inbound response was blocked on the exact LAN interface");
        frame.port = 53U;
        expect(nativeClassify(desired,frame) == WindowsWfpGuardAction::Block,
            "native response DNS escaped through physical LAN permission");
        frame.port = 443U;
        frame.flags.uint32 = 0U;
        expect(nativeClassify(desired,frame) == WindowsWfpGuardAction::Block,"initial inbound traffic used a response-only permit");
        frame.flags.uint32 = FWP_CONDITION_FLAG_IS_REAUTHORIZE;
        frame.arrival.uint64 = &otherLuid;
        expect(nativeClassify(desired,frame) == WindowsWfpGuardAction::Block,"response crossed the wrong arrival interface");
        frame.arrival.uint64 = &arrivalLuid; frame.local.uint64 = &otherLuid;
        expect(nativeClassify(desired,frame) == WindowsWfpGuardAction::Block,"response crossed the wrong local interface");
        frame.local.uint64 = &localLuid;
        frame.nextHop.type = FWP_UINT64; frame.nextHop.uint64 = &numericZero;
        expect(nativeClassify(desired,frame) == WindowsWfpGuardAction::Block,"numeric zero next-hop was mistaken for FWP_EMPTY");
        frame.nextHop.type = FWP_EMPTY;
    }
    // Outbound has a numeric next hop and no arrival value; the response
    // filter must not match even if its reauthorize flag is present.
    frame.remote = ipv4(192U,168U,77U,8U);
    frame.nextHop.type = FWP_UINT64; frame.nextHop.uint64 = &otherLuid;
    frame.arrival.type = FWP_EMPTY;
    expect(nativeClassify(desired,frame) == WindowsWfpGuardAction::Block,"outbound on another NIC used the response permit");

    const std::vector<std::uint8_t> system{'S','y','s','t','e','m'}, app{'o','v','p','n'}, otherApp{'o','t','h','e','r'};
    const std::filesystem::path executable = L"C:\\Program Files\\OpenVPN\\bin\\openvpn.exe";
    const std::vector<devour::agent::WindowsWfpForeignApplication> apps{{executable,app}};
    devour::agent::WindowsForeignVpnInventory foreign{.splitVpns = {
        {.interfaceLuid = 8U,.routes = {{ipv4(10U,40U,0U,0U),16U}},.kernelWireGuard = true,
            .outerTransports = {{1U,{ipv4(203U,0U,113U,8U),51820U},17U,WindowsForeignVpnTransportProof::WireGuardPeer}}},
        {.interfaceLuid = 9U,.routes = {{ipv4(172U,20U,0U,0U),16U}},.openVpn = true,
            .outerTransports = {{1U,{lan6,1194U},6U,WindowsForeignVpnTransportProof::OpenVpnEstablishedTcp,executable}}}},
        .underlayLuids = {1U}};
    const auto foreignPermits = devour::agent::makeWindowsWfpForeignSplitPermits(foreign,system,apps);
    expect(foreignPermits && foreignPermits->size() == 8U,"foreign transport/payload lacked paired response filters");
    desired = *stateFor({{7U,ipv4Endpoint()}});
    desired.filters.insert(desired.filters.end(),foreignPermits->begin(),foreignPermits->end());
    frame.nextHop.type = FWP_EMPTY; frame.arrival.type = FWP_UINT64; frame.arrival.uint64 = &arrivalLuid;
    frame.remote = ipv4(203U,0U,113U,8U); frame.protocol = 17U; frame.port = 51820U; frame.application = system;
    expect(nativeClassify(desired,frame) == WindowsWfpGuardAction::Permit,"proved WG response failed native projection");
    ++frame.port;
    expect(nativeClassify(desired,frame) == WindowsWfpGuardAction::Block,"response permit widened exact peer port");
    --frame.port; frame.remote.bytes[3] = 9U;
    expect(nativeClassify(desired,frame) == WindowsWfpGuardAction::Block,"response permit widened exact peer address");
    frame.remote = lan6; frame.protocol = 6U; frame.port = 1194U; frame.application = app;
    expect(nativeClassify(desired,frame) == WindowsWfpGuardAction::Permit,"proved OpenVPN IPv6 response failed native projection");
    frame.protocol = 17U;
    expect(nativeClassify(desired,frame) == WindowsWfpGuardAction::Block,"OpenVPN response permit widened exact TCP protocol");
    frame.protocol = 6U;
    frame.arrival.uint64 = &otherLuid;
    expect(nativeClassify(desired,frame) == WindowsWfpGuardAction::Block,"outer response escaped its proved underlay interface");
    frame.arrival.uint64 = &arrivalLuid;
    frame.application = otherApp;
    expect(nativeClassify(desired,frame) == WindowsWfpGuardAction::Block,"response permit widened exact executable binding");
    localLuid = 8U; arrivalLuid = 8U; frame.remote = ipv4(10U,40U,1U,2U); frame.application = {};
    expect(nativeClassify(desired,frame) == WindowsWfpGuardAction::Permit,"foreign split payload response was blocked");
    arrivalLuid = 1U;
    expect(nativeClassify(desired,frame) == WindowsWfpGuardAction::Block,"foreign payload response escaped its tunnel interface");
    auto boundary = lanPermits->front();
    boundary.conditions.resize(10U, boundary.conditions.front());
    expect(devour::agent::detail::visitWindowsWfpGuardFilterProjection(boundary,
        [](const FWPM_FILTER0& value) { return value.numFilterConditions == 10U && value.filterCondition; }),
        "native exact condition bound was refused");
    auto excessive = boundary;
    excessive.conditions.resize(11U, excessive.conditions.front());
    expect(!devour::agent::detail::visitWindowsWfpGuardFilterProjection(excessive,
        [](const FWPM_FILTER0&) { return true; }),"native condition overflow was accepted");
}

void networkNotificationsCannotQueueInterruptedBfeSweeps()
{
    std::mutex nativeMutex;
    std::atomic<bool> interrupted{true};
    unsigned refreshes = 0U;
    std::unique_lock holder(nativeMutex);
    // The real notification dispatcher must complete a Stop-time route storm
    // without even waiting on State, rather than launch one BFE writer for
    // each route/interface/address callback produced by adapter removal.
    auto storm = std::async(std::launch::async, [&] {
        for (unsigned i = 0U; i < 200U; ++i)
            devour::agent::detail::runWindowsWfpNetworkNotification(nativeMutex, interrupted,
                [&] { ++refreshes; });
    });
    const bool independent = storm.wait_for(std::chrono::milliseconds(100)) == std::future_status::ready;
    holder.unlock(); storm.get();
    expect(independent && refreshes == 0U && interrupted.load(),
        "interrupted notification storm queued native work or changed Stop authority");

    // A callback admitted before Stop may be queued behind a real mutation.
    // Its second check is necessary even though the fast check passed.
    interrupted.store(false); holder.lock();
    std::promise<void> entered;
    auto queued = std::async(std::launch::async, [&] {
        entered.set_value();
        devour::agent::detail::runWindowsWfpNetworkNotification(nativeMutex, interrupted,
            [&] { ++refreshes; });
    });
    const bool started = entered.get_future().wait_for(std::chrono::seconds(2)) == std::future_status::ready;
    interrupted.store(true); holder.unlock(); queued.get();
    expect(started && refreshes == 0U, "pre-Stop queued notification refreshed interrupted native policy");
    // A notification after an authorized reset reads only current state.
    interrupted.store(false);
    devour::agent::detail::runWindowsWfpNetworkNotification(nativeMutex, interrupted,
        [&] { ++refreshes; });
    expect(refreshes == 1U, "fresh post-reset notification lost current policy refresh");
}

void emergencyOpenDoesNotWaitForGuardAndFencesLateNativeCommit()
{
    const auto desired = *stateFor({{7U, ipv4Endpoint()}});
    FakeWfpReconciliationTransaction alreadyInterrupted;
    alreadyInterrupted.interrupted = true;
    expect(!reconcileWindowsWfpGuardPolicyTransaction(alreadyInterrupted, desired) &&
        alreadyInterrupted.events.empty(), "interrupted native arm began a transaction");

    FakeWfpReconciliationTransaction beforeCommit;
    beforeCommit.interruptBeforeCommit = true;
    expect(!reconcileWindowsWfpGuardPolicyTransaction(beforeCommit, desired) &&
        std::ranges::find(beforeCommit.events, 14U) == beforeCommit.events.end(),
        "arm committed after the lock-free open latch was published");

    FakeWfpReconciliationTransaction lateCommit;
    lateCommit.requestedTunnels = desired.tunnels;
    lateCommit.requestedGlobal = true;
    lateCommit.interruptDuringCommit = true;
    expect(!reconcileWindowsWfpGuardPolicyTransaction(lateCommit, desired) &&
        lateCommit.interruptedRemovalCalls == 1U && lateCommit.state &&
        std::ranges::none_of(lateCommit.state->filters, [](const auto& filter) {
            return filter.action == WindowsWfpGuardAction::Block;
        }) && lateCommit.events.back() == 15U,
        "native commit returning after emergency release left a Devour block");

    // The callback executes inside install's wrapper mutex. Taking that mutex
    // from interruptBlockingOpenOnly would deadlock this exact sequence.
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    bool interruptedInsideArm = false;
    native->beforeReconcileCommit = [&] {
        guard.interruptBlockingOpenOnly();
        interruptedInsideArm = !guard.blockingEnabled();
    };
    expect(!guard.install(7U, ipv4Endpoint()) && interruptedInsideArm &&
        native->interruptionCalls == 1U && native->observeOwnedBlocksAbsent() &&
        !guard.setBlockingEnabled(true),
        "emergency open waited for the busy guard, allowed late blocks, or rearmed before service restart");
    native->beforeReconcileCommit = {};
    expect(guard.setBlockingEnabled(false) && guard.resetBlockingInterruptionAfterCleanup() &&
        native->interruptionResetCalls == 1U && guard.setBlockingEnabled(true) && guard.install(7U, ipv4Endpoint()),
        "an explicitly stopped, quiescent guard could not safely rearm without a service restart");
    guard.interruptBlockingOpenOnly();
    expect(!guard.resetBlockingInterruptionAfterCleanup(),
        "an interrupted guard with a live tunnel was reset before engine teardown");
}

void ownerStopInterruptsSelectivePoliciesAndForbidsLateRearm()
{
    using devour::agent::SplitTunnelMode;
    for (const bool applicationPolicy : {false, true}) {
        auto native = std::make_shared<FakeWfpNativeApi>();
        WindowsWireGuardWfpLeakGuard guard(native);
        expect(guard.setBlockingEnabled(true), "selective Stop protected fixture");
        const std::vector<WireGuardIpPrefix> prefixes = applicationPolicy
            ? std::vector<WireGuardIpPrefix>{} : std::vector<WireGuardIpPrefix>{{ipv4(203U, 0U, 113U, 9U), 32U}};
        if (applicationPolicy)
            expect(guard.setApplicationPolicy(SplitTunnelMode::Include, {"C:\\Apps\\Selected.exe"}), "application Stop fixture");
        expect(guard.setInversePolicy(true, prefixes) && guard.observeInverseProtection(), "selective BLOCK fixture");
        guard.interruptBlockingOpenOnly();
        const auto blocksAtStop = native->blockPublications;
        expect(native->interruptionCalls == 1U && !guard.blockingEnabled() && !guard.setBlockingEnabled(true),
            "selective policy prevented owner Stop interruption or accepted rearm");
        expect(guard.setBlockingEnabled(false) && guard.armAndObserveGlobalGuard() && native->observeOwnedBlocksAbsent(),
            "interrupted selective policy republished BLOCK during open cleanup");
        expect(guard.setInversePolicy(true, prefixes) && native->blockPublications == blocksAtStop &&
            native->observeOwnedBlocksAbsent(), "late selective projection rearmed after owner Stop");
    }
}

void noBlockingRetainsAddressAndApplicationSelectorsUntilOwnerStop()
{
    using devour::agent::SplitTunnelMode;
    using Observation = devour::agent::WindowsWfpProtectionObservation;
    for (const auto appMode : {SplitTunnelMode::Off, SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        for (const bool addresses : {false, true}) {
            auto native = std::make_shared<FakeWfpNativeApi>();
            WindowsWireGuardWfpLeakGuard guard(native);
            expect(guard.setBlockingEnabled(false), "NoBlocking selective fixture");
            const std::vector<std::string> apps = appMode == SplitTunnelMode::Off
                ? std::vector<std::string>{} : std::vector<std::string>{"C:\\Apps\\Selected.exe"};
            const std::vector<WireGuardIpPrefix> prefixes = addresses
                ? std::vector<WireGuardIpPrefix>{{ipv4(203U, 0U, 113U, 9U), 32U}, {ipv6(), 128U}}
                : std::vector<WireGuardIpPrefix>{};
            const bool selective = addresses || appMode != SplitTunnelMode::Off;
            expect(guard.setApplicationPolicy(appMode, apps) && guard.setInversePolicy(addresses, prefixes) &&
                guard.install(7U, ipv4Endpoint()) && guard.observe(7U, ipv4Endpoint()) &&
                guard.armAndObserveGlobalGuard() && guard.setProtectionPersistence(true) &&
                guard.releaseLanPolicy() && guard.remove(7U) && guard.disableGlobalGuard() &&
                guard.releaseFailedNormalPolicy(), "NoBlocking selector or engine path refused operation");
            expect(!guard.blockingEnabled() && native->observeOwnedBlocksAbsent() == !selective &&
                guard.observeInverseProtection() == selective &&
                guard.observeProtectionPolicy() == (selective ? Observation::Protected : Observation::OwnedOpen),
                "NoBlocking lost independent selective BLOCK or reported it as full Open");
            if (!selective) { expect(native->blockPublications == 0U, "global NoBlocking published BLOCK"); continue; }
            expect(native->state && !hasRole(*native->state, WindowsWfpGuardFilterRole::BlockIpv4) &&
                !hasRole(*native->state, WindowsWfpGuardFilterRole::BlockIpv6),
                "selective NoBlocking installed a whole-machine BLOCK");
            // Failure must retain the last accepted selectors, without direct fallback.
            native->failReconcile = true;
            expect(!guard.install(8U, ipv4Endpoint()) && guard.observeInverseProtection() &&
                !native->observeOwnedBlocksAbsent(), "failed replacement leaked selected traffic");
            native->failReconcile = false;
            expect(guard.setBlockingEnabled(true) && guard.setBlockingEnabled(false) &&
                guard.install(9U, ipv4Endpoint()) && guard.observe(9U, ipv4Endpoint()) &&
                guard.remove(9U) && guard.releaseFailedNormalPolicy() && guard.observeInverseProtection(),
                "protected reconnect or mode switch removed selected protection");
            guard.interruptBlockingOpenOnly();
            expect(guard.setBlockingEnabled(false) && guard.releaseFailedNormalPolicy() &&
                guard.resetBlockingInterruptionAfterCleanup(), "selective Stop cleanup/reset failed");
            const auto writes = native->blockPublications;
            expect(guard.armAndObserveGlobalGuard() && guard.releaseLanPolicy() && guard.disableGlobalGuard() &&
                guard.releaseFailedNormalPolicy() && guard.setInversePolicy(addresses, prefixes) &&
                guard.setBlockingEnabled(true) && !guard.blockingEnabled() && native->blockPublications == writes &&
                native->observeOwnedBlocksAbsent() && guard.observeProtectionPolicy() == Observation::OwnedOpen,
                "post-Stop cleanup/reset or a late selector update rearmed selected BLOCK");
            expect(guard.beginConnectionProtection() && guard.setBlockingEnabled(false) &&
                guard.observeInverseProtection() && guard.observeProtectionPolicy() == Observation::Protected,
                "new admitted NoBlocking connection lost cached selected protection");
        }
    }
}

void stoppedExcludeSessionAdmitsDormantIncludeBeforeInterruptionReset()
{
    using devour::agent::SplitTunnelMode;
    const std::string path = "C:\\Apps\\Selected.exe";
    for (const auto nextMode : {SplitTunnelMode::Include, SplitTunnelMode::Exclude, SplitTunnelMode::Off}) {
        auto native = std::make_shared<FakeWfpNativeApi>();
        WindowsWireGuardWfpLeakGuard guard(native);
        expect(guard.setBlockingEnabled(false) &&
            guard.setApplicationPolicy(SplitTunnelMode::Exclude, {path}) &&
            guard.setInversePolicy(false, {}) && guard.install(7U, ipv4Endpoint()),
            "apps Exclude session fixture");
        guard.interruptBlockingOpenOnly();
        expect(guard.remove(7U) && guard.releaseFailedNormalPolicy() && native->observeOwnedBlocksAbsent(),
            "stopped apps Exclude session did not retire its native guard");
        const auto publications = native->blockPublications;
        const auto mutations = native->reconcileCalls;
        const auto apps = nextMode == SplitTunnelMode::Off
            ? std::vector<std::string>{} : std::vector<std::string>{path};
        expect(guard.setApplicationPolicy(nextMode, apps) &&
            guard.setInversePolicy(nextMode == SplitTunnelMode::Include, {}),
            "explicit policy after Stop was refused before the next Connect could reset interruption");
        expect(native->blockPublications == publications && native->reconcileCalls == mutations &&
            native->observeOwnedBlocksAbsent() && !guard.beginConnectionProtection(),
            "dormant policy admission published a BLOCK or bypassed Stop cleanup");
        if (nextMode == SplitTunnelMode::Off) {
            expect(guard.stageDormantPolicy({}, {}) && native->reconcileCalls == mutations,
                "durable dormant Off performed native publication before cleanup/reset");
        }
        expect(guard.resetBlockingInterruptionAfterCleanup(), "dormant next Connect cleanup/reset fixture");
        if (nextMode == SplitTunnelMode::Off) {
            native->failReconcile = true;
            expect(!guard.beginConnectionProtection() && native->blockPublications == publications &&
                guard.tunnelCount() == 0U && native->observeOwnedBlocksAbsent(),
                "failed authorized selector withdrawal admitted Connect or published a BLOCK");
            native->failReconcile = false;
            native->failObservation = true;
            expect(!guard.beginConnectionProtection(), "unproved authorized selector withdrawal admitted Connect");
            native->failObservation = false;
        }
        expect(guard.beginConnectionProtection(),
            "new Connect could not activate the admitted dormant policy after cleanup/reset");
        expect(native->observeOwnedBlocksAbsent() == (nextMode == SplitTunnelMode::Off),
            "new Connect did not use the latest admitted application policy");
    }
}

void dormantExcludedDnsAnswersNeverBecomeInverseSelectors()
{
    using namespace devour::agent;
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    guard.interruptBlockingOpenOnly();
    const SplitTunnelPolicy policy{.mode = SplitTunnelMode::Exclude, .domains = {"api.ipify.org"}};
    const std::vector<WireGuardIpPrefix> learned{{ipv4(8U,6U,112U,0U),32U}, {ipv4(8U,47U,69U,0U),32U}};
    expect(guard.stageDormantPolicy(policy, learned) && !guard.observeInverseProtection() && native->reconcileCalls == 0U,
        "stopped excluded DNS answers became inverse selectors or triggered native publication");
    expect(!guard.stageDormantPolicy({.mode = SplitTunnelMode::Exclude}, learned) &&
        !guard.stageDormantPolicy(policy, {{ipv6(),128U}}) &&
        !guard.stageDormantPolicy(policy, {{ipv4(192U,168U,77U,1U),32U}}) &&
        !guard.stageDormantPolicy(policy, {{ipv4(8U,6U,112U,0U),24U}}),
        "dormant excluded DNS accepted missing domains, IPv6, or broad learned authority");
    expect(guard.resetBlockingInterruptionAfterCleanup() && guard.beginConnectionProtection() &&
        native->lastDesired && native->lastDesired->inversePrefixes.empty() && !native->lastDesired->inverseMode,
        "resumed Sites Exclude cached DNS answers armed inverse protection");
}

void inverseServiceAdmitsAfterStoppedExcludeAndReconcilesExplicitOff()
{
    using namespace devour::agent;
    class Lifetime final : public IDiagnosticActorLifetime {
    public:
        bool alive() const noexcept override { return true; }
    };
    class State final : public IWindowsInversePolicyState {
    public:
        WindowsInversePolicyLoad current{WindowsInversePolicyLoadStatus::Missing, {}};
        unsigned writes{0U};
        WindowsInversePolicyLoad load() override { return current; }
        bool save(const WindowsInversePolicyRecord& record) override
        { ++writes; current = {WindowsInversePolicyLoadStatus::Loaded, record}; return true; }
    };
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    auto policy = std::make_shared<SplitTunnelPolicyStore>();
    auto state = std::make_shared<State>();
    auto lifetime = std::make_shared<Lifetime>();
    const auto actor = DiagnosticActorTestFixture::make(1U, lifetime);
    WindowsInversePolicyService service(policy, state, {
        .configureApplications = [&](const auto& next) {
            return guard.setApplicationPolicy(next.applicationsMode, next.executables);
        },
        .protect = [&](const auto& prefixes) {
            return guard.setInversePolicy(policy->snapshot().mode == SplitTunnelMode::Include, prefixes);
        },
        .configureDns = [](const auto&) { return true; },
        .noOrphanDns = [] { return true; },
        .modeChangeAllowed = [&] { return guard.tunnelCount() == 0U; },
    });
    SplitTunnelPolicy selected{.mode = SplitTunnelMode::Exclude,
        .applicationsMode = SplitTunnelMode::Exclude, .executables = {"C:\\Apps\\Selected.exe"}};
    expect(guard.setBlockingEnabled(false) && service.restore() &&
        service.apply(actor, selected) == LocalAgentError::None && guard.install(7U, ipv4Endpoint()),
        "service apps Exclude session fixture");
    guard.interruptBlockingOpenOnly();
    expect(guard.remove(7U) && guard.releaseFailedNormalPolicy() && native->observeOwnedBlocksAbsent(),
        "service Exclude Stop cleanup");
    selected.mode = selected.applicationsMode = SplitTunnelMode::Include;
    const auto admitted = service.apply(actor, selected);
    expect(admitted == LocalAgentError::None,
        admitted == LocalAgentError::Unavailable && state->current.record.policy == selected
            ? "native dormant Include activation returned Unavailable after durable save"
            : "dormant Include admission failed before native activation");
    expect(service.ready() && state->current.record.policy == selected &&
        native->observeOwnedBlocksAbsent() && !guard.beginConnectionProtection(),
        "durable dormant policy escaped the interruption fence");
    expect(service.apply(actor, {}, false) == LocalAgentError::Rejected &&
        service.apply(DiagnosticActorTestFixture::make(2U, lifetime), {}) == LocalAgentError::Rejected,
        "implicit Off or a foreign principal released retained application policy");
    expect(service.apply(actor, {}) == LocalAgentError::None && service.ready() &&
        state->current.record.policy == SplitTunnelPolicy{},
        "same-principal explicit Off could not reconcile retained application authority after Stop");
    const auto writes = state->writes;
    const SplitTunnelPolicy sites{.mode = SplitTunnelMode::Exclude, .prefixes = {{0x08080808U, 32U}}};
    expect(service.apply(actor, selected, false) == LocalAgentError::Rejected &&
        service.apply(actor, sites, false) == LocalAgentError::None && state->writes == writes,
        "old Connect replay restored Include or the next sites Exclude stayed blocked after explicit Off");
    expect(guard.resetBlockingInterruptionAfterCleanup() && guard.beginConnectionProtection() &&
        native->observeOwnedBlocksAbsent(), "full-tunnel/site Exclude Start retained old app BLOCK");
}

namespace liveComposition {
using namespace devour::agent;
using namespace devour::agent::protection;

class Lifetime final : public IDiagnosticActorLifetime {
public:
    bool alive() const noexcept override { return true; }
};

class InverseState final : public IWindowsInversePolicyState {
public:
    WindowsInversePolicyLoad current{WindowsInversePolicyLoadStatus::Missing, {}};
    unsigned writes{0U};
    WindowsInversePolicyLoad load() override { return current; }
    bool save(const WindowsInversePolicyRecord& record) override
    { ++writes; current = {WindowsInversePolicyLoadStatus::Loaded, record}; return true; }
};

class JournalIo final : public IWindowsProtectionStateFileIo {
public:
    WindowsProtectionStateFileIoError lock() override { return WindowsProtectionStateFileIoError::None; }
    WindowsProtectionStateFileRead readProtected(const WindowsProtectionStateFile file,
        const std::size_t maximumBytes) override
    {
        const auto& bytes = files[file == WindowsProtectionStateFile::Record ? 0U : 1U];
        if (!bytes) return {.error = WindowsProtectionStateFileIoError::NotFound};
        if (bytes->size() > maximumBytes) return {.error = WindowsProtectionStateFileIoError::Oversize};
        return {.bytes = *bytes};
    }
    WindowsProtectionStateFileIoError writeAtomicProtected(const WindowsProtectionStateFile file,
        const std::span<const std::uint8_t> bytes) override
    {
        files[file == WindowsProtectionStateFile::Record ? 0U : 1U] =
            std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        return WindowsProtectionStateFileIoError::None;
    }
    WindowsProtectionStateFileRead readOwnerStopProtected(const std::size_t maximumBytes) override
    {
        if (!ownerStop) return {.error = WindowsProtectionStateFileIoError::NotFound};
        if (ownerStop->size() > maximumBytes) return {.error = WindowsProtectionStateFileIoError::Oversize};
        return {.bytes = *ownerStop};
    }
    WindowsProtectionStateFileIoError writeOwnerStopProtected(const std::span<const std::uint8_t> bytes) override
    {
        ownerStop = std::vector<std::uint8_t>(bytes.begin(), bytes.end());
        return WindowsProtectionStateFileIoError::None;
    }
    std::array<std::optional<std::vector<std::uint8_t>>, 2U> files;
    std::optional<std::vector<std::uint8_t>> ownerStop;
};

// The coordinator adapter replaces only OS/engine boundaries. Ownership,
// durable journal/reducer, inverse admission, policy binding and WFP wrapper
// all execute their production implementations in their pipe dispatch order.
class CoordinatorNative final : public IWindowsProtectionCoordinatorNative {
public:
    CoordinatorNative(WindowsWireGuardWfpLeakGuard& guard, FakeWfpNativeApi& wfp) : guard_(guard), wfp_(wfp) {}
    ProtectionError beginConnectionProtection() override
    {
        const auto calls = wfp_.reconcileCalls;
        const bool begun = guard_.beginConnectionProtection();
        if (wfp_.reconcileCalls != calls && wfp_.lastDesired) {
            beginPolicies.emplace_back(wfp_.lastDesired->applicationsMode, wfp_.lastDesired->inverseMode);
            beginDesiredStates.push_back(*wfp_.lastDesired);
        }
        if (!begun) lastFailure = "begin";
        return begun ? ProtectionError::None : ProtectionError::RecoveryRequired;
    }
    void stopConnectionProtection() noexcept override { guard_.stopConnectionProtection(); }
    ProtectionError configureProtectionMode(const ProtectionMode mode) override
    {
        // Match WindowsProtectionRuntime for the injected no-LAN engine:
        // Strict persists first, global mode changes, then lifetime is final.
        if (mode == ProtectionMode::Strict && !guard_.setProtectionPersistence(true)) {
            lastFailure = "configure.strictPersistence"; return ProtectionError::RecoveryRequired;
        }
        (void)guard_.setDirectLanChoice(std::nullopt);
        if (!guard_.setBlockingEnabled(mode != ProtectionMode::NoBlocking)) {
            lastFailure = "configure.blocking"; return ProtectionError::RecoveryRequired;
        }
        configuredMode_ = mode;
        if (!guard_.setProtectionPersistence(mode == ProtectionMode::Strict)) {
            lastFailure = "configure.persistence"; return ProtectionError::RecoveryRequired;
        }
        return ProtectionError::None;
    }
    bool hasUserScopes() const noexcept override { return true; }
    ProtectionError admitUserCommand(const AuthenticatedDiagnosticActor& actor,
        const LocalAgentWireRequest& request, const JournalRecord& record, const Generation& captured) override
    {
        const WindowsClientUserPolicy users{.allowedSids = {
            "S-1-5-21-1111111111-2222222222-3333333333-1001", "S-1-5-21-1111111111-2222222222-3333333333-1002"},
            .knownSids = {"S-1-5-21-1111111111-2222222222-3333333333-1001", "S-1-5-21-1111111111-2222222222-3333333333-1002"},
            .legacySid = "S-1-5-21-1111111111-2222222222-3333333333-1001", .epoch = 1U};
        const auto found = std::ranges::find_if(users.allowedSids,
            [&](const auto& sid) { return windowsUserPrincipalDigest(sid) == actor.principalKey(); });
        if (found == users.allowedSids.end()) return ProtectionError::Unauthorized;
        const bool clean = windowsProtectionOpenAdmissionAllowed(record.mode, observeProtection());
        switch (admitWindowsUserCommand(users, *found, actor, record, windowsUserCommandForAgentCommand(request.command),
            captured.value, clean, clean && cleanHandoffNativeProof())) {
        case WindowsUserAdmission::Allowed: return ProtectionError::None;
        case WindowsUserAdmission::MachineBusy: return ProtectionError::MachineBusy;
        case WindowsUserAdmission::StaleGeneration: return ProtectionError::StaleGeneration;
        case WindowsUserAdmission::CleanupRequired: return ProtectionError::CleanupRequired;
        default: return ProtectionError::Unauthorized;
        }
    }
    bool cleanHandoffNativeProof() override { return guard_.tunnelCount() == 0U && wfp_.observeOwnedBlocksAbsent(); }
    bool resetAfterCompletedOwnerRelease() override { return guard_.resetBlockingInterruptionAfterCleanup(); }
    bool userInternetReleased() override { return cleanHandoffNativeProof(); }
    ClockSample trustedClock() override
    {
        ClockSample now{.bootElapsedMs = 10'000U, .wallUnixSeconds = 2'000'000'000U, .trusted = true};
        now.bootIdDigest[0] = 1U;
        return now;
    }
    WindowsProtectionObservation observeProtection() override
    {
        const auto observed = guard_.observeProtectionPolicy();
        const bool protectedPolicy = observed == WindowsWfpProtectionObservation::Protected;
        return {.state = protectedPolicy ? WindowsProtectionObservedState::OwnedGuarded
            : observed == WindowsWfpProtectionObservation::OwnedOpen ? WindowsProtectionObservedState::CleanOpen
            : WindowsProtectionObservedState::Unknown,
            .preexistingGuard = protectedPolicy, .nativeOwnedGuard = protectedPolicy,
            .selectiveGuard = guard_.observeInverseProtection()};
    }
    bool guardedEngineAvailable(const std::optional<LocalAgentSessionSelection>&) override { return true; }
    WindowsProtectionSelectionProofResult originalSelectionProof(const std::optional<LocalAgentSessionSelection>&) override
    {
        SelectionReference proof{.stagedSelectionPresent = true, .profileValidityAnchorPresent = true,
            .lanSelectionPresent = true, .lanRequested = false, .originalValidityProofPreserved = true};
        proof.stagedSelectionDigest[0] = 1U; proof.profileValidityAnchorDigest[0] = 2U; proof.lanSelectionDigest[0] = 3U;
        return {.proof = proof};
    }
    ConnectionReadinessEvidence readinessEvidence() override
    { return {.engineAccepted = true, .nativeHandshakeFresh = true, .peerRxObserved = true, .peerRxRequired = true}; }
    ProtectionError armAndObserveBlock(const Generation&) override
    {
        if (configuredMode_ == ProtectionMode::NoBlocking) return ProtectionError::None;
        (void)guard_.setDirectLanChoice(std::nullopt);
        if (!guard_.armAndObserveGlobalGuard()) { lastFailure = "arm"; return ProtectionError::RecoveryRequired; }
        return ProtectionError::None;
    }
    ProtectionError stopAllAndProveClean(ProtectionReleaseReason, const Generation&) override
    {
        for (const auto& tunnel : guard_.tunnels())
            if (!guard_.remove(tunnel.interfaceLuid)) return ProtectionError::CleanupRequired;
        return ProtectionError::None;
    }
    ProtectionError releaseOwnedGuard(ProtectionReleaseReason, const Generation&) override
    { return guard_.disableGlobalGuard() ? ProtectionError::None : ProtectionError::CleanupRequired; }
    ProtectionError releaseNormalFailureGuard(ProtectionReleaseReason, const Generation&) override
    {
        if (configuredMode_ == ProtectionMode::Strict) return ProtectionError::RecoveryRequired;
        return guard_.releaseFailedNormalPolicy() ? ProtectionError::None : ProtectionError::RecoveryRequired;
    }
    ProtectionError resumeOriginalSelection(const SelectionReference&, const Generation&) override
    { return ProtectionError::Unavailable; }
    std::vector<std::pair<SplitTunnelMode, bool>> beginPolicies;
    std::vector<WindowsWfpGuardDesiredState> beginDesiredStates;
    std::string lastFailure;
private:
    WindowsWireGuardWfpLeakGuard& guard_;
    FakeWfpNativeApi& wfp_;
    ProtectionMode configuredMode_{ProtectionMode::NoBlocking};
};

// OS snapshots stop at this seam. Inventory ownership/classification, outer
// transport proof and permit construction still use the production helpers.
struct NativeInventorySnapshot {
    std::vector<MIB_IF_ROW2> interfaces;
    std::vector<MIB_IPFORWARD_ROW2> routes;
    std::vector<std::array<std::uint8_t, 16U>> ownedGuids;
    WindowsForeignVpnTransportSource transportSource;
    std::function<std::optional<std::vector<WindowsForeignVpnOuterTransport>>(
        const MIB_IF_ROW2&, std::span<const std::uint64_t>, const WindowsForeignVpnTransportConfiguration&)> configuredTransportSource;
    std::vector<WindowsForeignVpnRememberedEndpoint> remembered;
    std::vector<WindowsForeignVpnInventoryPolicy> evaluations;
    std::vector<std::string> evaluationSites;
    std::vector<bool> evaluationPayloads;
    std::vector<WindowsWfpGuardFilter> lastProjectedPermits;
    std::vector<WindowsWfpForeignApplication> foreignApplications{{L"C:\\Program Files\\OpenVPN\\bin\\openvpn.exe", {'o', 'v'}}};
    WindowsForeignVpnInventoryError lastError{WindowsForeignVpnInventoryError::None};
    WindowsForeignVpnInventoryDetail lastDetail;
    unsigned publications{0U};
    std::uint64_t reconnectTick{};
    unsigned reconnectWaitCount{};
    bool reconnectWaitCompleted{false};

    static MIB_IPFORWARD_ROW2 route(const std::uint64_t luid, const WireGuardIpAddress& address,
        const std::uint8_t prefix)
    {
        MIB_IPFORWARD_ROW2 row{};
        row.InterfaceLuid.Value = luid; row.ValidLifetime = 0xffffffffU;
        row.DestinationPrefix.Prefix.si_family = AF_INET;
        std::memcpy(&row.DestinationPrefix.Prefix.Ipv4.sin_addr, address.bytes.data(), 4U);
        row.DestinationPrefix.PrefixLength = prefix;
        return row;
    }
    NativeInventorySnapshot()
    {
        MIB_IF_ROW2 underlay{};
        underlay.InterfaceLuid.Value = 1U; underlay.InterfaceIndex = 11U;
        underlay.InterfaceGuid.Data1 = 1U; underlay.Type = IF_TYPE_ETHERNET_CSMACD;
        underlay.OperStatus = IfOperStatusUp;
        underlay.InterfaceAndOperStatusFlags.HardwareInterface = TRUE;
        MIB_IF_ROW2 owned{};
        owned.InterfaceLuid.Value = 7U; owned.InterfaceIndex = 77U;
        owned.InterfaceGuid.Data1 = 7U; owned.Type = IF_TYPE_PROP_VIRTUAL;
        owned.OperStatus = IfOperStatusUp;
        std::copy_n(L"Devour", 7U, owned.Alias);
        interfaces = {underlay, owned};
        routes = {route(1U, ipv4(0U, 0U, 0U, 0U), 0U), route(7U, ipv4(10U, 77U, 0U, 0U), 24U)};
        std::array<std::uint8_t, 16U> guid{};
        std::memcpy(guid.data(), &owned.InterfaceGuid, guid.size());
        ownedGuids.push_back(guid);
    }
    void addNeighbour(const std::uint32_t type, const std::wstring_view description)
    {
        MIB_IF_ROW2 row{};
        row.InterfaceLuid.Value = 8U; row.InterfaceIndex = 88U;
        row.InterfaceGuid.Data1 = 8U; row.Type = type; row.OperStatus = IfOperStatusUp;
        std::ranges::copy(description, row.Description);
        interfaces.push_back(row);
        routes.push_back(route(8U, ipv4(10U, 40U, 0U, 0U), 16U));
    }
    std::optional<WindowsForeignVpnInventory> inventory(const std::span<const std::uint64_t> ownedLuids = {},
        const WindowsForeignVpnInventoryPolicy policy = WindowsForeignVpnInventoryPolicy::ProtectedTunnel)
    {
        return makeWindowsForeignVpnInventory(interfaces, routes, ownedGuids, ownedLuids, &lastError,
            transportSource, {}, {}, {}, {}, &lastDetail, policy);
    }
    bool admit(const WindowsWfpGuardDesiredState& desired, const std::string_view site = "reconcile")
    {
        ++publications;
        if (!windowsWfpGuardNeedsForeignVpnInventory(desired)) return true;
        std::vector<std::uint64_t> ownedLuids;
        for (const auto& tunnel : desired.tunnels) ownedLuids.push_back(tunnel.interfaceLuid);
        const auto policy = windowsWfpForeignVpnInventoryPolicy(desired);
        const auto configuration = windowsWfpForeignVpnTransportConfiguration(desired, &remembered);
        evaluations.push_back(policy);
        evaluationSites.emplace_back(site);
        evaluationPayloads.push_back(!configuration.ownedTunnelLuids.empty());
        const WindowsForeignVpnTransportSource configuredSource = configuredTransportSource
            ? WindowsForeignVpnTransportSource{[&](const auto& vpn, const auto underlays) {
                return configuredTransportSource(vpn, underlays, configuration);
            }} : transportSource;
        const auto observed = waitWindowsForeignVpnReconnectInventory([&] {
            return makeWindowsForeignVpnInventory(interfaces, routes, ownedGuids, ownedLuids, &lastError,
                configuredSource, {}, {}, {}, {}, &lastDetail, policy);
        }, reconnectWaitCompleted ? 0U : 8000U, [&] { return reconnectTick; }, [&](const auto ms) {
            reconnectTick += ms; ++reconnectWaitCount;
        });
        if (observed) reconnectWaitCompleted = windowsForeignVpnInventoryHasReconnect(*observed);
        // The production native path resolves/re-pins these images before
        // checking that Include does not select the foreign VPN itself.
        if (observed && desired.applicationsMode == SplitTunnelMode::Include &&
            std::ranges::any_of(foreignApplications, [&](const auto& app) {
                return std::ranges::find(desired.applications, app.applicationId) != desired.applications.end() &&
                    std::ranges::any_of(observed->splitVpns, [&](const auto& vpn) {
                        return std::ranges::any_of(vpn.outerTransports, [&](const auto& outer) {
                            return _wcsicmp(outer.executablePath.c_str(), app.executablePath.c_str()) == 0;
                        });
                    });
            })) return false;
        const std::array<std::uint8_t, 2U> systemApplication{'s', 0U};
        const auto permits = observed ? makeWindowsWfpForeignSplitPermits(*observed, systemApplication, foreignApplications) : std::nullopt;
        if (!permits) return false;
        lastProjectedPermits = *permits;
        return true;
    }
};

struct Fixture {
    NativeInventorySnapshot inventory;
    std::shared_ptr<FakeWfpNativeApi> wfp{std::make_shared<FakeWfpNativeApi>()};
    WindowsWireGuardWfpLeakGuard guard{wfp};
    std::shared_ptr<SplitTunnelPolicyStore> policy{std::make_shared<SplitTunnelPolicyStore>()};
    std::shared_ptr<InverseState> state{std::make_shared<InverseState>()};
    unsigned dnsCalls{0U};
    std::vector<SplitTunnelPolicy> dnsPolicies;
    bool dnsFails{false};
    bool startupRecoveryPending{false};
    WindowsInversePolicyService service{policy, state, {
        .configureApplications = [this](const auto& next) { return guard.setApplicationPolicy(next.applicationsMode, next.executables); },
        .protect = [this](const auto& learned) {
            const auto current = policy->snapshot();
            if (current.mode != SplitTunnelMode::Include) return learned.empty() && guard.setInversePolicy(false, {});
            // The production network-policy boundary adds configured static
            // selectors before passing resolved DNS selectors to the guard.
            // Passing only learned here would erase a saved Sites Include
            // prefix during activation immediately after dormant begin.
            std::vector<WireGuardIpPrefix> prefixes;
            const auto append = [&](const auto& prefix) {
                if (std::ranges::find(prefixes, prefix) == prefixes.end()) prefixes.push_back(prefix);
            };
            for (const auto& prefix : current.prefixes) {
                WireGuardIpPrefix native{.prefixLength = prefix.length};
                for (std::size_t i = 0U; i < 4U; ++i)
                    native.address.bytes[i] = static_cast<std::uint8_t>(prefix.address >> (24U - i * 8U));
                append(native);
            }
            for (const auto& prefix : current.ipv6Prefixes)
                append(WireGuardIpPrefix{{WireGuardAddressFamily::Ipv6, prefix.address}, prefix.length});
            for (const auto& prefix : learned) append(prefix);
            return guard.setInversePolicy(true, prefixes);
        },
        .configureDns = [this](const auto& next) { ++dnsCalls; dnsPolicies.push_back(next); return !dnsFails; },
        .noOrphanDns = [] { return true; },
        .modeChangeAllowed = [this] { return guard.tunnelCount() == 0U; },
        .dormantStagingAllowed = [this] { return guard.connectionProtectionStopped(); },
        .stageDormantPolicy = [this](const auto& next, const auto& learned) { return guard.stageDormantPolicy(next, learned); },
    }};
    std::shared_ptr<JournalIo> ioOwner{std::make_shared<JournalIo>()};
    JournalIo& io{*ioOwner};
    WindowsProtectionStateStore store{ioOwner};
    CoordinatorNative native{guard, *wfp};
    WindowsProtectionCoordinator coordinator{store, native, {
        .machineSessionId = {1U}, .defaultMode = ProtectionMode::NoBlocking,
        .connectionAdmission = [this] { return startupRecoveryPending ? ProtectionError::CleanupRequired : ProtectionError::None; },
        .startupRecovery = [this] {
            if (!startupRecoveryPending) return ProtectionError::None;
            if (!service.restore()) return ProtectionError::CleanupRequired;
            startupRecoveryPending = false;
            return ProtectionError::None;
        },
        .cancelUnreadyConnect = [this] { guard.interruptBlockingOpenOnly(); },
        .emergencyReleaseOwnedPolicy = [this] { return wfp->removeOwnedBlocksForOwnerRelease(); },
    }};
    std::shared_ptr<Lifetime> lifetime{std::make_shared<Lifetime>()};
    unsigned dispatches{0U};

    Fixture()
    {
        wfp->publicationAdmission = [this](const auto& desired) { return inventory.admit(desired); };
    }

    AuthenticatedDiagnosticActor actor(const std::uint8_t process = 9U, const std::uint8_t principal = 1U)
    { return DiagnosticActorTestFixture::freshProcess(process, principal, lifetime); }

    void chooseProtectionMode(const AuthenticatedDiagnosticActor& caller, const ProtectionMode mode)
    {
        if (mode == ProtectionMode::NoBlocking) return;
        LocalAgentWireRequest request;
        request.command = LocalAgentCommand::SetProtectionMode;
        request.context = {.requestId = "live-mode-choice", .idempotencyKey = "live-mode-choice"};
        request.protectionMutation = ProtectionMutation{.expected = coordinator.captureGeneration(), .mode = mode};
        const auto result = coordinator.handle(caller, request, coordinator.captureGeneration(), [] { return LocalAgentWireResponse{}; });
        expect(result.protection && result.protection->error == ProtectionError::None &&
            coordinator.snapshot().record.mode == mode, "live composition protection-mode preference was not admitted");
    }

    LocalAgentWireResponse set(const AuthenticatedDiagnosticActor& caller, const SplitTunnelPolicy& next)
    {
        LocalAgentWireRequest request;
        request.command = LocalAgentCommand::SetSplitTunnelPolicy;
        request.context.requestId = "live-set";
        request.splitTunnelPolicy = next;
        request.applicationPolicyUpdate = true;
        return coordinator.handle(caller, request, coordinator.captureGeneration(), [&] {
            ++dispatches;
            const auto applied = service.apply(caller, next, true);
            if (applied != LocalAgentError::None) return LocalAgentWireResponse{.error = applied};
            return LocalAgentWireResponse{.error = policy->bindConnection(next, caller.principalKey(), caller.authorizationEpoch())
                ? LocalAgentError::None : LocalAgentError::Rejected};
        });
    }
    LocalAgentWireResponse connect(const AuthenticatedDiagnosticActor& caller, const SplitTunnelPolicy& next,
        const std::string& id)
    {
        LocalAgentWireRequest request;
        request.command = LocalAgentCommand::ConnectSession;
        request.context = {.requestId = id, .idempotencyKey = id};
        request.splitTunnelPolicy = next;
        request.sessionSelection = LocalAgentSessionSelection{
            .profileId = "11111111-1111-4111-8111-111111111111", .deviceId = "22222222-2222-4222-8222-222222222222",
            .manifestVersion = 4U, .candidateId = "33333333-3333-4333-8333-333333333333"};
        return coordinator.handle(caller, request, coordinator.captureGeneration(), [&] {
            ++dispatches;
            const auto applied = service.apply(caller, next, false);
            if (applied != LocalAgentError::None) return LocalAgentWireResponse{.error = applied};
            if (!policy->bindConnection(next, caller.principalKey(), caller.authorizationEpoch()) || !guard.install(7U, ipv4Endpoint()))
                return LocalAgentWireResponse{.error = LocalAgentError::Rejected};
            std::vector<WireGuardIpPrefix> bypass;
            if (next.mode == SplitTunnelMode::Exclude) {
                for (const auto& prefix : next.prefixes) {
                    WireGuardIpPrefix native{.prefixLength = prefix.length};
                    for (std::size_t i = 0U; i < 4U; ++i)
                        native.address.bytes[i] = static_cast<std::uint8_t>(prefix.address >> (24U - i * 8U));
                    bypass.push_back(native);
                }
            }
            if (!guard.setBypass(7U, bypass)) return LocalAgentWireResponse{.error = LocalAgentError::Rejected};
            return LocalAgentWireResponse{.session = LocalAgentSessionResult{.state = LocalAgentConnectionState::Connected,
                .selection = request.sessionSelection}};
        });
    }
    LocalAgentWireResponse stop(const AuthenticatedDiagnosticActor& caller)
    {
        LocalAgentWireRequest request;
        request.command = LocalAgentCommand::ReleaseOwnedProtection;
        request.context = {.requestId = "live-stop", .idempotencyKey = "live-stop"};
        request.protectionMutation = ProtectionMutation{.expected = coordinator.captureGeneration()};
        return coordinator.handle(caller, request, coordinator.captureGeneration(), [] { return LocalAgentWireResponse{}; });
    }
};

// This uses WindowsSystemWfpNativeApi's literal State mutex. Only exact-owned
// BFE absence readback is replaced; lease acquisition/deadline/Stop epochs and
// both retirement/reset proof boundaries execute production code.
class GatedOwnedBlockProof final : public IWindowsWfpOwnedBlockProof {
public:
    std::promise<void> entered, released, contended;
    std::shared_future<void> release{released.get_future().share()};
    std::atomic<unsigned> observations{0U};
    std::atomic<bool> contentionPublished{false};
    WindowsWfpOwnedBlockObservation observeOwnedBlockDebt() noexcept override
    {
        if (observations.fetch_add(1U) == 0U) { entered.set_value(); release.wait(); }
        return WindowsWfpOwnedBlockObservation::Absent;
    }
    void cleanupLeaseContended() noexcept override
    { if (!contentionPublished.exchange(true)) contended.set_value(); }
};

class PausedNativeDebtRead final {
public:
    std::shared_ptr<GatedOwnedBlockProof> proof{std::make_shared<GatedOwnedBlockProof>()};
    std::shared_ptr<WindowsSystemWfpNativeApi> native{std::make_shared<WindowsSystemWfpNativeApi>(proof)};
    std::future<void> entered{proof->entered.get_future()}, contended{proof->contended.get_future()};
    std::future<WindowsWfpOwnedBlockObservation> holder{std::async(std::launch::async,
        [held = native] { return held->observeOwnedBlockDebt(); })};
    ~PausedNativeDebtRead() { resume(); if (holder.valid()) (void)holder.get(); }
    void resume() { if (!released_) { released_ = true; proof->released.set_value(); } }
private:
    bool released_{false};
};

void productionStoppedConnectWaitsForActualNativeStateMutex()
{
    Fixture fixture;
    const SplitTunnelPolicy off;
    const auto actor = fixture.actor();
    expect(fixture.service.restore() && fixture.coordinator.initialize().error == ProtectionError::None &&
        fixture.set(actor, off).error == LocalAgentError::None, "contended State fixture admission");
    const auto first = fixture.connect(actor, off, "native-state-first-connect");
    expect(first.session && first.session->succeeded(), "contended State initial Connect");
    PausedNativeDebtRead held;
    expect(held.entered.wait_for(std::chrono::seconds(2)) == std::future_status::ready,
        "actual native State mutex holder did not enter readback");
    fixture.wfp->stoppedCleanupNative = held.native;
    const auto stopped = fixture.stop(actor);
    expect(stopped.protection && fixture.wfp->interruptionCalls != 0U,
        "contended State owner Stop was not accepted independently");
    auto reconnect = std::async(std::launch::async, [&] {
        return fixture.connect(actor, off, "native-state-reconnect");
    });
    const bool waited = held.contended.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
    // Start after a deterministic real try-lock miss. A short legitimate
    // native observation may drain inside the new 75 ms admission budget.
    const bool premature = reconnect.wait_for(std::chrono::milliseconds(15)) == std::future_status::ready;
    held.resume();
    const auto result = reconnect.get();
    expect(waited && !premature && result.session && result.session->succeeded() &&
        result.session->state == LocalAgentConnectionState::Connected &&
        fixture.coordinator.snapshot().error == ProtectionError::None && held.proof->observations == 3U,
        "Connect refused transient State contention or omitted either fresh native cleanup proof");
}

void actualNativeStateCleanupDeadlineRetainsStopAndCanRetry()
{
    PausedNativeDebtRead held;
    expect(held.entered.wait_for(std::chrono::seconds(2)) == std::future_status::ready,
        "deadline holder did not enter actual State lease");
    held.native->interruptBlockingOpenOnly();
    const auto started = std::chrono::steady_clock::now();
    auto cleanup = std::async(std::launch::async, [&] {
        return held.native->retireAndResetStoppedOwnerReleaseAfterCleanup();
    });
    const bool contended = held.contended.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
    const bool completed = cleanup.wait_for(std::chrono::milliseconds(150)) == std::future_status::ready;
    const auto elapsed = std::chrono::steady_clock::now() - started;
    held.resume();
    const bool result = cleanup.get();
    expect(contended && completed && !result && elapsed >= std::chrono::milliseconds(60) &&
        elapsed < std::chrono::milliseconds(150), "native State lease exceeded its 75 ms acquisition budget");
    std::cout << "CLEANUP_STATE_LEASE budget_ms=75 elapsed_us="
        << std::chrono::duration_cast<std::chrono::microseconds>(elapsed).count()
        << " refused=1 stop_fence_preserved=1\n";
    if (held.holder.valid()) (void)held.holder.get();
    expect(held.native->retireAndResetStoppedOwnerReleaseAfterCleanup() && held.proof->observations == 3U,
        "deadline discarded Stop interruption or made the successful retry skip a cleanup proof");
}

void productionConnectReturnsPromptlyOnStalledNativeStateAndRetriesSafely()
{
    Fixture fixture;
    const SplitTunnelPolicy off;
    const auto actor = fixture.actor();
    expect(fixture.service.restore() && fixture.coordinator.initialize().error == ProtectionError::None &&
        fixture.set(actor, off).error == LocalAgentError::None, "stalled State fixture admission");
    const auto first = fixture.connect(actor, off, "stalled-state-first-connect");
    expect(first.session && first.session->succeeded(),
        "stalled State initial Connect");
    PausedNativeDebtRead held;
    expect(held.entered.wait_for(std::chrono::seconds(2)) == std::future_status::ready,
        "stalled State holder did not enter native readback");
    fixture.wfp->stoppedCleanupNative = held.native;
    (void)fixture.stop(actor);
    const auto dispatches = fixture.dispatches;
    const auto started = std::chrono::steady_clock::now();
    auto connecting = std::async(std::launch::async, [&] {
        return fixture.connect(actor, off, "stalled-state-reconnect");
    });
    const bool completed = connecting.wait_for(std::chrono::milliseconds(150)) == std::future_status::ready;
    const auto elapsed = std::chrono::steady_clock::now() - started;
    // Always release before assertions, including the old 2500 ms mutation.
    held.resume();
    const auto refused = connecting.get();
    if (held.holder.valid()) (void)held.holder.get();
    expect(completed && elapsed < std::chrono::milliseconds(150) &&
        (!refused.session || !refused.session->succeeded()) && fixture.dispatches == dispatches &&
        held.proof->observations == 1U && !fixture.guard.beginConnectionProtection(),
        "stalled stale cleanup delayed Connect or bypassed the native quiescence/Stop fence");
    std::cout << "CLEANUP_CONNECT_ADMISSION budget_ms=75 elapsed_us="
        << std::chrono::duration_cast<std::chrono::microseconds>(elapsed).count()
        << " refused=1 engine_dispatches=0\n";
    const auto retried = fixture.connect(actor, off, "stalled-state-settled-reconnect");
    expect(retried.session && retried.session->succeeded() && held.proof->observations == 3U &&
        fixture.coordinator.snapshot().error == ProtectionError::None,
        "prompt contention refusal poisoned the next Connect or skipped either fresh native proof");
}

void newerStopPreemptsActualNativeStateCleanupWait()
{
    PausedNativeDebtRead held;
    expect(held.entered.wait_for(std::chrono::seconds(2)) == std::future_status::ready,
        "Stop holder did not enter actual State lease");
    held.native->interruptBlockingOpenOnly();
    auto cleanup = std::async(std::launch::async, [&] {
        return held.native->retireAndResetStoppedOwnerReleaseAfterCleanup();
    });
    const bool contended = held.contended.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
    held.native->interruptBlockingOpenOnly();
    const bool preempted = cleanup.wait_for(std::chrono::seconds(1)) == std::future_status::ready;
    held.resume();
    const bool result = cleanup.get();
    if (held.holder.valid()) (void)held.holder.get();
    expect(contended && preempted && !result && held.proof->observations == 1U,
        "new Stop waited for State holder or allowed an older cleanup to reset its interruption");
    expect(held.native->retireAndResetStoppedOwnerReleaseAfterCleanup() && held.proof->observations == 3U,
        "newer Stop did not retain the interruption required for a fresh authorized cleanup retry");
}

void nativeStoppedCleanupKeepsBothProofsAndRejectsStopDuringEither()
{
    class ScriptedProof final : public IWindowsWfpOwnedBlockProof {
    public:
        WindowsSystemWfpNativeApi* native{nullptr};
        unsigned calls{0U}, stopAt{0U}, failedAt{0U};
        WindowsWfpOwnedBlockObservation failure{WindowsWfpOwnedBlockObservation::Unknown};
        WindowsWfpOwnedBlockObservation observeOwnedBlockDebt() noexcept override
        {
            ++calls;
            if (calls == stopAt) native->interruptBlockingOpenOnly();
            return calls == failedAt ? failure : WindowsWfpOwnedBlockObservation::Absent;
        }
    };
    for (const unsigned boundary : {1U, 2U}) {
        auto proof = std::make_shared<ScriptedProof>();
        WindowsSystemWfpNativeApi native(proof);
        proof->native = &native; proof->stopAt = boundary;
        native.interruptBlockingOpenOnly();
        expect(!native.retireAndResetStoppedOwnerReleaseAfterCleanup() && proof->calls == boundary,
            "newer Stop during a native readback was cleared or allowed the next stale proof");
        expect(native.retireAndResetStoppedOwnerReleaseAfterCleanup() && proof->calls == boundary + 2U,
            "Stop during a native readback lost interruption or skipped either retry proof");
        for (const auto debt : {WindowsWfpOwnedBlockObservation::Unknown, WindowsWfpOwnedBlockObservation::Present}) {
            proof = std::make_shared<ScriptedProof>();
            WindowsSystemWfpNativeApi failed(proof);
            proof->native = &failed; proof->failedAt = boundary; proof->failure = debt;
            failed.interruptBlockingOpenOnly();
            expect(!failed.retireAndResetStoppedOwnerReleaseAfterCleanup() && proof->calls == boundary,
                "unknown or present owned BLOCK debt was reset at a native proof boundary");
            expect(failed.retireAndResetStoppedOwnerReleaseAfterCleanup() && proof->calls == boundary + 2U,
                "failed native proof did not retain interruption and require two fresh retry proofs");
        }
    }
}

void wrapperStopAfterCaptureCannotClearFenceOrPoisonRetry()
{
    class AbsentProof final : public IWindowsWfpOwnedBlockProof {
    public:
        WindowsWfpOwnedBlockObservation observeOwnedBlockDebt() noexcept override
        { return WindowsWfpOwnedBlockObservation::Absent; }
    };
    Fixture fixture;
    const SplitTunnelPolicy off;
    const auto actor = fixture.actor();
    expect(fixture.service.restore() && fixture.coordinator.initialize().error == ProtectionError::None &&
        fixture.set(actor, off).error == LocalAgentError::None, "wrapper Stop race fixture admission");
    const auto first = fixture.connect(actor, off, "wrapper-stop-first-connect");
    expect(first.session && first.session->succeeded(), "wrapper Stop race initial Connect");
    fixture.wfp->stoppedCleanupNative = std::make_shared<WindowsSystemWfpNativeApi>(std::make_shared<AbsentProof>());
    (void)fixture.stop(actor);
    const auto dispatches = fixture.dispatches;
    fixture.wfp->beforeStoppedCleanup = [&] { fixture.guard.interruptBlockingOpenOnly(); };
    const auto rejected = fixture.connect(actor, off, "wrapper-stop-raced-connect");
    expect(!rejected.session || !rejected.session->succeeded(), "wrapper's newer Stop was cleared by native completion");
    expect(fixture.dispatches == dispatches && !fixture.guard.beginConnectionProtection(),
        "wrapper Stop race reached engine work or lost the stopped fence");
    fixture.wfp->beforeStoppedCleanup = {};
    const auto retried = fixture.connect(actor, off, "wrapper-stop-retry-connect");
    expect(retried.session && retried.session->succeeded(),
        "wrapper/newer-native Stop epoch mismatch permanently poisoned the next authorized retry");
}

void stoppedSessionStagesFromFreshClient(const SplitTunnelMode nextMode, const bool applicationPolicy,
    const ProtectionMode protectionMode, const bool priorApplicationPolicy = true)
{
    Fixture fixture;
    const auto initial = priorApplicationPolicy ? SplitTunnelPolicy{
        .mode = SplitTunnelMode::Exclude, .applicationsMode = SplitTunnelMode::Exclude,
        .executables = {"C:\\Apps\\Selected.exe"}} : SplitTunnelPolicy{};
    expect(fixture.service.restore() && fixture.coordinator.initialize().error == ProtectionError::None,
        "live composition initialization");
    const auto original = fixture.actor();
    fixture.chooseProtectionMode(original, protectionMode);
    expect(fixture.set(original, initial).error == LocalAgentError::None, "live composition initial policy admission");
    const auto connected = fixture.connect(original, initial, "live-first-connect");
    expect(connected.session && connected.session->succeeded() &&
        fixture.coordinator.observeConnection().record.phase == ProtectionPhase::OnlineProtected,
        "live composition did not establish initial online session");
    const auto stopped = fixture.stop(original);
    expect(stopped.protection && (stopped.protection->error == ProtectionError::None ||
        stopped.protection->error == ProtectionError::DurableWriteRequired) && fixture.wfp->interruptionCalls != 0U,
        "live composition owner Stop did not interrupt protection");
    // A fresh CLI/GUI process starts now, without service restart, timer cleanup
    // or a speculative Connect that would have repaired the coordinator first.
    const auto fresh = fixture.actor(10U);
    const auto next = nextMode == SplitTunnelMode::Off ? SplitTunnelPolicy{} : applicationPolicy ? SplitTunnelPolicy{
        .mode = nextMode, .applicationsMode = nextMode, .executables = {"C:\\Apps\\Selected.exe"}}
        : SplitTunnelPolicy{.mode = nextMode, .prefixes = {{0xcb007109U, 32U}}};
    const auto publications = fixture.wfp->blockPublications;
    const auto reconciliations = fixture.wfp->reconcileCalls;
    const auto dnsCalls = fixture.dnsCalls;
    const auto dispatches = fixture.dispatches;
    const auto admitted = fixture.set(fresh, next);
    expect(admitted.error == LocalAgentError::None && fixture.dispatches == dispatches + 1U &&
        fixture.state->current.record.policy == next &&
        fixture.policy->matchesConnection(next, fresh.principalKey(), fresh.authorizationEpoch()),
        "production coordinator rejected fresh-process SetPolicy immediately after owner Stop (agent error=" +
            std::to_string(static_cast<unsigned>(admitted.error)) + ")");
    expect(fixture.wfp->blockPublications == publications && fixture.wfp->reconcileCalls == reconciliations &&
        fixture.dnsCalls == dnsCalls + 1U && !fixture.dnsPolicies.empty() &&
        fixture.dnsPolicies.back() == SplitTunnelPolicy{} && !fixture.service.ready() && !fixture.guard.beginConnectionProtection(),
        "post-Stop dormant staging failed forced DNS disarm, published native selectors or cleared the interruption fence");
    const auto beforeForeign = fixture.dispatches;
    const auto foreign = fixture.set(fixture.actor(11U, 2U), next);
    expect((foreign.error != LocalAgentError::None ||
        (foreign.protection && foreign.protection->error != ProtectionError::None)) &&
        fixture.dispatches == beforeForeign && fixture.state->current.record.policy == next,
        "foreign principal crossed the stopped owner policy fence");
    // The real service can still owe its startup policy/DNS recovery after an
    // earlier failed activation. Its restore callback must finish safely while
    // selectors remain stopped, then let this Connect activate them.
    fixture.startupRecoveryPending = true;
    fixture.native.beginPolicies.clear();
    fixture.native.beginDesiredStates.clear();
    const auto restarted = fixture.connect(fresh, next, "live-second-connect");
    const auto current = fixture.coordinator.snapshot();
    const auto details = " agent=" + std::to_string(static_cast<unsigned>(restarted.error)) +
        " session_error=" + std::to_string(restarted.session ? static_cast<unsigned>(restarted.session->error) : 999U) +
        " session_detail=" + std::to_string(restarted.session ? static_cast<unsigned>(restarted.session->sessionError) : 999U) +
        " session_state=" + std::to_string(restarted.session ? static_cast<unsigned>(restarted.session->state) : 999U) +
        " protection_error=" + std::to_string(restarted.protection ? static_cast<unsigned>(restarted.protection->error) : 999U) +
        " coordinator_error=" + std::to_string(static_cast<unsigned>(current.error)) +
        " phase=" + std::to_string(static_cast<unsigned>(current.record.phase)) +
        " ready=" + std::to_string(fixture.service.ready()) +
        " recovery_pending=" + std::to_string(fixture.startupRecoveryPending) +
        " resets=" + std::to_string(fixture.wfp->interruptionResetCalls) +
        " dispatches=" + std::to_string(fixture.dispatches) +
        " native_failure=" + fixture.native.lastFailure +
        " selector_refusals=" + std::to_string(fixture.wfp->refusedSelectorReplacements);
    expect(restarted.session && restarted.session->succeeded() &&
        restarted.session->state == LocalAgentConnectionState::Connected && fixture.wfp->interruptionResetCalls != 0U &&
        fixture.service.ready() && !fixture.startupRecoveryPending,
        "staged policy and cleanup-proof Connect remained mutually blocked" + details);
    // The native desired-state inverseMode flag denotes selective protection,
    // including Apps Exclude; it is not only the site Include preference.
    const bool selected = next.mode == SplitTunnelMode::Include || next.applicationsMode != SplitTunnelMode::Off;
    expect(fixture.wfp->state && fixture.wfp->state->applicationsMode == next.applicationsMode &&
        fixture.wfp->state->inverseMode == selected && current.record.mode == protectionMode &&
        fixture.wfp->requestedPersistentLifetime == (protectionMode == ProtectionMode::Strict),
        "connected native policy or persistence did not match the staged request" + details);
    expect(!fixture.native.beginPolicies.empty() &&
        std::ranges::all_of(fixture.native.beginPolicies, [&](const auto& published) {
        return published.first == next.applicationsMode && published.second == selected;
    }), "next Connect republished the old selectors before activating the newly staged policy");
    const auto expectedPrefixes = !applicationPolicy && nextMode == SplitTunnelMode::Include
        ? std::vector<WireGuardIpPrefix>{{ipv4(203U, 0U, 113U, 9U), 32U}} : std::vector<WireGuardIpPrefix>{};
    const auto expectedApplications = next.applicationsMode == SplitTunnelMode::Off
        ? std::vector<std::vector<std::uint8_t>>{} : std::vector<std::vector<std::uint8_t>>{
            std::vector<std::uint8_t>(next.executables.front().begin(), next.executables.front().end())};
    expect(std::ranges::all_of(fixture.native.beginDesiredStates, [&](const auto& published) {
        return published.tunnels.empty() && published.inversePrefixes == expectedPrefixes &&
            published.applications == expectedApplications &&
            windowsWfpGuardNeedsForeignVpnInventory(published) ==
                (next.applicationsMode != SplitTunnelMode::Off);
    }), "admitted Connect did not publish the exact saved selectors before dispatching a replacement engine" + details);
    const auto expectedBypass = !applicationPolicy && nextMode == SplitTunnelMode::Exclude
        ? std::vector<WireGuardIpPrefix>{{ipv4(203U, 0U, 113U, 9U), 32U}} : std::vector<WireGuardIpPrefix>{};
    expect(fixture.guard.tunnels().size() == 1U && fixture.guard.tunnels().front().bypassRoutes == expectedBypass,
        "replacement engine did not project the saved Sites Exclude prefixes into the WFP wrapper" + details);
    const auto& published = *fixture.wfp->state;
    expect(published.inversePrefixes == expectedPrefixes && published.applications == expectedApplications,
        "service activation or engine installation lost the exact admitted static selectors" + details);
    const auto selectedAddress = ipv4(203U, 0U, 113U, 9U);
    const auto ordinaryAddress = ipv4(203U, 0U, 113U, 10U);
    const std::vector<std::uint8_t> otherApplication{'o', 't', 'h', 'e', 'r'};
    const auto application = expectedApplications.empty() ? otherApplication : expectedApplications.front();
    const auto physical = [&](const auto& address, const auto& image) {
        return classify(published, 1U, address, 6U, 443U, 45000U, image, true);
    };
    if (nextMode != SplitTunnelMode::Off) {
        const bool include = nextMode == SplitTunnelMode::Include;
        const bool needsInventory = applicationPolicy || (!include && protectionMode != ProtectionMode::NoBlocking);
        expect(windowsWfpGuardNeedsForeignVpnInventory(published) == needsInventory,
            "connected split mode selected the wrong production foreign-inventory admission path" + details);
        expect(physical(selectedAddress, application) == (include ? WindowsWfpGuardAction::Block : WindowsWfpGuardAction::Permit),
            "connected split policy changed the selected physical egress decision" + details);
        const bool ordinaryBlocked = !include && (applicationPolicy || protectionMode != ProtectionMode::NoBlocking);
        expect(physical(ordinaryAddress, otherApplication) ==
                (ordinaryBlocked ? WindowsWfpGuardAction::Block : WindowsWfpGuardAction::Permit) &&
            classify(published, 7U, selectedAddress, 6U, 443U, 45000U, application, true) == WindowsWfpGuardAction::Permit,
            "connected split policy widened unrelated physical traffic or blocked selected tunnel egress" + details);
    }
}

void stoppedFullSessionRefusesUnprovedForeignTransportWithoutDroppingAppsPolicy()
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        Fixture fixture;
        const auto original = fixture.actor();
        expect(fixture.service.restore() && fixture.coordinator.initialize().error == ProtectionError::None,
            "unsupported neighbour composition initialization");
        fixture.chooseProtectionMode(original, mode);
        expect(fixture.set(original, {}).error == LocalAgentError::None,
            "unsupported neighbour full-policy admission");
        const auto connected = fixture.connect(original, {}, "unsupported-neighbour-first-connect");
        expect(connected.session && connected.session->succeeded(), "unsupported neighbour initial full Connect");
        (void)fixture.stop(original);
        const auto fresh = fixture.actor(10U);
        const SplitTunnelPolicy next{.mode = SplitTunnelMode::Exclude,
            .applicationsMode = SplitTunnelMode::Exclude, .executables = {"C:\\Apps\\Selected.exe"}};
        expect(fixture.set(fresh, next).error == LocalAgentError::None,
            "unsupported neighbour blocked dormant Apps Exclude preference admission");
        fixture.inventory.addNeighbour(IF_TYPE_PROP_VIRTUAL, L"Unproved Wintun neighbour");
        const auto dispatches = fixture.dispatches;
        const auto publications = fixture.wfp->blockPublications;
        const auto result = fixture.connect(fresh, next, "unsupported-neighbour-second-connect");
        expect((!result.session || !result.session->succeeded()) && fixture.native.lastFailure == "begin" &&
            fixture.dispatches == dispatches && fixture.guard.tunnelCount() == 0U &&
            fixture.wfp->blockPublications == publications && fixture.wfp->observeOwnedBlocksAbsent(),
            "unproved neighbouring transport reached engine dispatch or published selected BLOCKs");
        expect(fixture.inventory.lastError == WindowsForeignVpnInventoryError::UnsupportedTransport &&
            fixture.inventory.lastDetail == WindowsForeignVpnInventoryDetail{7U, 8U, 88U, IF_TYPE_PROP_VIRTUAL} &&
            fixture.state->current.record.policy == next &&
            fixture.policy->matchesConnection(next, fresh.principalKey(), fresh.authorizationEpoch()) &&
            !fixture.service.ready() && fixture.wfp->lastDesired &&
            fixture.wfp->lastDesired->applicationsMode == SplitTunnelMode::Exclude,
            "native publication refusal lost exact producer attribution or retained application authority");
    }
}

void inventoryRefusalDiagnosticsDistinguishUnsupportedProducers()
{
    using Error = WindowsForeignVpnInventoryError;
    const auto refusal = [](NativeInventorySnapshot& snapshot, const Error error, const std::uint32_t substep,
        const std::uint32_t type) {
        expect(!snapshot.inventory() && snapshot.lastError == error &&
            snapshot.lastDetail == WindowsForeignVpnInventoryDetail{substep, 8U, 88U, type,
                substep == 8U ? 6317U : 0U, 0U},
            "inventory refusal did not attribute the exact producer substep=" + std::to_string(substep));
    };
    NativeInventorySnapshot unknown;
    unknown.addNeighbour(IF_TYPE_PPP, L"Unproved uplink");
    refusal(unknown, Error::UnsupportedTransport, 6U, IF_TYPE_PPP);

    NativeInventorySnapshot missing;
    missing.addNeighbour(IF_TYPE_PROP_VIRTUAL, L"WireGuard Tunnel");
    refusal(missing, Error::UnsupportedTransport, 7U, IF_TYPE_PROP_VIRTUAL);
    missing.transportSource = [](const auto&, const auto&)
        -> std::optional<std::vector<WindowsForeignVpnOuterTransport>> { return std::nullopt; };
    refusal(missing, Error::UnsupportedTransport, 8U, IF_TYPE_PROP_VIRTUAL);
    const auto callerActive = devour::agent::managedAwgDiagnostic::active;
    const auto callerDetail = devour::agent::windowsManagedAwgDiagnosticDetail();
    missing.transportSource = [](const auto&, const auto&)
        -> std::optional<std::vector<WindowsForeignVpnOuterTransport>> {
        (void)devour::agent::windowsManagedAwgDiagnosticFailure(
            static_cast<devour::agent::WindowsManagedAwgDiagnosticStep>(6286U), ERROR_ACCESS_DENIED);
        return std::nullopt;
    };
    expect(!missing.inventory() && missing.lastDetail == WindowsForeignVpnInventoryDetail{
            8U, 8U, 88U, IF_TYPE_PROP_VIRTUAL, 6286U, ERROR_ACCESS_DENIED} &&
        devour::agent::managedAwgDiagnostic::active == callerActive &&
        devour::agent::windowsManagedAwgDiagnosticDetail().step == callerDetail.step &&
        devour::agent::windowsManagedAwgDiagnosticDetail().status == callerDetail.status,
        "foreign native8 lost proof/native failure outside managed start or contaminated caller diagnostics");
    missing.transportSource = [](const auto&, const auto&)
        -> std::optional<std::vector<WindowsForeignVpnOuterTransport>> {
        return std::vector<WindowsForeignVpnOuterTransport>{};
    };
    refusal(missing, Error::UnsupportedTransport, 8U, IF_TYPE_PROP_VIRTUAL);
    missing.transportSource = [](const auto&, const auto&)
        -> std::optional<std::vector<WindowsForeignVpnOuterTransport>> {
        return std::vector<WindowsForeignVpnOuterTransport>{{.underlayLuid = 1U,
            .endpoint = {ipv4(198U, 51U, 100U, 8U), 443U}, .ipProtocol = 6U,
            .proof = WindowsForeignVpnTransportProof::OpenVpnEstablishedTcp}};
    };
    refusal(missing, Error::UnsupportedTransport, 9U, IF_TYPE_PROP_VIRTUAL);
    missing.transportSource = [](const auto&, const auto&)
        -> std::optional<std::vector<WindowsForeignVpnOuterTransport>> {
        return std::vector<WindowsForeignVpnOuterTransport>{{.underlayLuid = 1U,
            .endpoint = {ipv4(198U, 51U, 100U, 8U), 51820U}, .ipProtocol = 17U,
            .proof = WindowsForeignVpnTransportProof::Unverified}};
    };
    refusal(missing, Error::UntrustedTransport, 10U, IF_TYPE_PROP_VIRTUAL);

    NativeInventorySnapshot supported;
    supported.lastError = Error::UnsupportedTransport;
    supported.lastDetail = {9U, 8U, 88U, IF_TYPE_PROP_VIRTUAL};
    const auto inventory = supported.inventory();
    expect(inventory && inventory->splitVpns.empty() && supported.lastError == Error::None &&
        supported.lastDetail == WindowsForeignVpnInventoryDetail{},
        "successful no-neighbour inventory kept stale refusal detail or adopted the owned adapter");
}

void configureLanOnlyTap(NativeInventorySnapshot& snapshot)
{
    snapshot.addNeighbour(IF_TYPE_PROP_VIRTUAL, L"TAP-Windows Adapter V9 #4");
    snapshot.routes.pop_back();
    for (const auto& prefix : std::vector<WireGuardIpPrefix>{
        {ipv4(192U,168U,13U,0U),24U}, {ipv4(192U,168U,77U,0U),24U},
        {ipv4(192U,168U,13U,12U),30U}, {ipv4(192U,168U,13U,13U),32U},
        {ipv4(192U,168U,13U,15U),32U}, {ipv4(224U,0U,0U,0U),4U},
        {ipv4(255U,255U,255U,255U),32U}})
        snapshot.routes.push_back(NativeInventorySnapshot::route(8U, prefix.address, prefix.prefixLength));
    MIB_IPFORWARD_ROW2 link{};
    link.InterfaceLuid.Value = 8U; link.ValidLifetime = 0xffffffffU;
    link.DestinationPrefix.Prefix.si_family = AF_INET6;
    link.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte[0] = 0xfeU;
    link.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte[1] = 0x80U;
    link.DestinationPrefix.PrefixLength = 64U;
    snapshot.routes.push_back(link);
    snapshot.transportSource = [](const auto&, const auto underlays)
        -> std::optional<std::vector<WindowsForeignVpnOuterTransport>> {
        if (underlays.empty()) return std::nullopt;
        return std::vector<WindowsForeignVpnOuterTransport>{{.underlayLuid = underlays.front(),
            .ipProtocol = 17U, .proof = WindowsForeignVpnTransportProof::LanOnlyOpenVpnUdp,
            .executablePath = L"C:\\Program Files\\OpenVPN\\bin\\openvpn.exe", .localPort = 11940U}};
    };
}

void lanOnlyTapAcceptedForBothApplicationModes()
{
    for (const auto appMode : {SplitTunnelMode::Exclude, SplitTunnelMode::Include})
        for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
            Fixture fixture;
            const auto owner = fixture.actor();
            expect(fixture.service.restore() && fixture.coordinator.initialize().error == ProtectionError::None,
                "LAN TAP initial restore");
            fixture.chooseProtectionMode(owner, mode);
            const SplitTunnelPolicy next{.mode = appMode, .applicationsMode = appMode,
                .executables = {"C:\\Apps\\Selected.exe"}};
            expect(fixture.set(owner, next).error == LocalAgentError::None, "LAN TAP application admission");
            configureLanOnlyTap(fixture.inventory);
            const auto previousDispatches = fixture.dispatches;
            const auto connected = fixture.connect(owner, next, "lan-tap-app-connect");
            expect(connected.session && connected.session->succeeded() && fixture.dispatches == previousDispatches + 1U &&
                fixture.inventory.lastError == WindowsForeignVpnInventoryError::None,
                "LAN-only TAP refused Apps mode=" + std::to_string(static_cast<unsigned>(appMode)) +
                " protection=" + std::to_string(static_cast<unsigned>(mode)) + " failure=" + fixture.native.lastFailure);
            expect(fixture.state->current.record.policy == next && fixture.guard.tunnelCount() == 1U,
                "LAN TAP acceptance lost saved selectors");
        }
}

void signedWritableTapAcceptedForBothApplicationModes()
{
    for (const auto appMode : {SplitTunnelMode::Exclude, SplitTunnelMode::Include})
        for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
            Fixture fixture;
            const auto owner = fixture.actor();
            expect(fixture.service.restore() && fixture.coordinator.initialize().error == ProtectionError::None,
                "signed writable TAP initial restore");
            fixture.chooseProtectionMode(owner, mode);
            const SplitTunnelPolicy next{.mode = appMode, .applicationsMode = appMode,
                .executables = {"C:\\Apps\\Selected.exe"}};
            expect(fixture.set(owner, next).error == LocalAgentError::None, "signed writable TAP application admission");
            configureLanOnlyTap(fixture.inventory);
            const std::filesystem::path executable = L"D:\\Program Files\\OpenVPN\\bin\\openvpn.exe";
            fixture.inventory.foreignApplications = {{executable, {'o','v'}, WindowsOpenVpnImageProof::SignedEndpointPinned}};
            fixture.inventory.transportSource = [&](const auto&, const auto underlays)
                -> std::optional<std::vector<WindowsForeignVpnOuterTransport>> {
                return std::vector<WindowsForeignVpnOuterTransport>{{underlays.front(),
                    {ipv4(212U,164U,73U,42U),4000U},6U,WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint,executable}};
            };
            const auto before = fixture.dispatches;
            const auto connected = fixture.connect(owner, next, "signed-writable-tap-app-connect");
            expect(connected.session && connected.session->succeeded() && fixture.dispatches == before + 1U &&
                fixture.inventory.lastError == WindowsForeignVpnInventoryError::None,
                "signed writable TAP refused exact live setup Apps mode=" + std::to_string(static_cast<unsigned>(appMode)) +
                " protection=" + std::to_string(static_cast<unsigned>(mode)) + " failure=" + fixture.native.lastFailure);
        }
}

void signedWritableTapEveryConnectAndSessionEvaluationUsesAppsAuthority()
{
    for (const auto appMode : {SplitTunnelMode::Exclude, SplitTunnelMode::Include})
      for (const auto protectionMode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        Fixture fixture;
        const auto owner = fixture.actor();
        expect(fixture.service.restore() && fixture.coordinator.initialize().error == ProtectionError::None,
            "all-pass signed writable initial restore");
        fixture.chooseProtectionMode(owner, protectionMode);
        const SplitTunnelPolicy selected{.mode = appMode, .applicationsMode = appMode,
            .executables = {"C:\\Apps\\Selected.exe"}};
        configureLanOnlyTap(fixture.inventory);
        const std::filesystem::path image = L"D:\\Program Files\\OpenVPN\\bin\\openvpn.exe";
        const WireGuardEndpoint peer{ipv4(212U,164U,73U,42U),4000U};
        fixture.inventory.foreignApplications = {{image, {'o','v'}, WindowsOpenVpnImageProof::SignedEndpointPinned}};
        WindowsForeignVpnSocketBindingKind bindingKind = WindowsForeignVpnSocketBindingKind::Physical;
        unsigned physicalResolutions = 0U;
        fixture.inventory.configuredTransportSource = [&](const auto& vpn, const auto physical, const auto& configuration)
            -> std::optional<std::vector<WindowsForeignVpnOuterTransport>> {
            // The fake respects the literal native configuration, unlike the
            // old prebuilt-transport fixture that accepted a ProtectedTunnel
            // second pass without ever checking allowLanOnlyOpenVpnSockets.
            if (!configuration.allowLanOnlyOpenVpnSockets || !configuration.rememberedOpenVpnEndpoints) return std::nullopt;
            MIB_TCPROW_OWNER_PID tcp{};
            tcp.dwOwningPid = 91U; tcp.dwState = MIB_TCP_STATE_ESTAB;
            const auto local = bindingKind == WindowsForeignVpnSocketBindingKind::Physical
                ? ipv4(192U,168U,0U,10U) : ipv4(10U,77U,0U,2U);
            std::memcpy(&tcp.dwLocalAddr, local.bytes.data(), 4U);
            std::memcpy(&tcp.dwRemoteAddr, peer.address.bytes.data(), 4U);
            tcp.dwRemotePort = htons(peer.port); tcp.dwLocalPort = htons(53001U);
            auto projected = projectWindowsLanOnlyOpenVpnTcp(std::vector<MIB_TCPROW_OWNER_PID>{tcp},
                std::vector<MIB_TCP6ROW_OWNER_PID>{}, 91U, image, physical, configuration.ownedTunnelLuids,
                [&](const auto&, const auto&) -> std::optional<std::uint64_t> { ++physicalResolutions; return 1U; },
                [&](const auto&) -> std::optional<WindowsForeignVpnSocketBinding> {
                    return WindowsForeignVpnSocketBinding{bindingKind,
                        bindingKind == WindowsForeignVpnSocketBindingKind::Physical ? 1U :
                        bindingKind == WindowsForeignVpnSocketBindingKind::Foreign ? 8U : 7U};
                }, WindowsOpenVpnImageProof::SignedEndpointPinned);
            if (!projected) return std::nullopt;
            auto& remembered = *configuration.rememberedOpenVpnEndpoints;
            for (const auto& outer : *projected) if (outer.proof == WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint) {
                if (!rememberWindowsOpenVpnEndpoint(remembered, vpn, outer)) return std::nullopt;
            }
            const auto retained = projectWindowsRememberedOpenVpnEndpoints(remembered, vpn, physical,
                [](const auto& outer) { return outer.underlayLuid == 1U; });
            for (const auto& outer : retained)
                if (std::ranges::find(*projected, outer) == projected->end()) projected->push_back(outer);
            return projected;
        };
        fixture.wfp->observationAdmission = [&](const auto& desired) { return fixture.inventory.admit(desired, "readback"); };
        expect(fixture.set(owner, selected).error == LocalAgentError::None, "all-pass Apps admission");
        fixture.inventory.evaluations.clear(); fixture.inventory.evaluationSites.clear(); fixture.inventory.evaluationPayloads.clear();
        const auto result = fixture.connect(owner, selected, "every-evaluation-apps-connect");
        const auto connectEvaluationCount = fixture.inventory.evaluationSites.size();
        expect(result.session && result.session->succeeded() &&
            fixture.coordinator.observeConnection().record.phase == ProtectionPhase::OnlineProtected,
            "signed writable Apps did not reach production coordinator Online");
        expect(fixture.inventory.evaluations.size() >= 4U && std::ranges::all_of(fixture.inventory.evaluations,
            [](const auto policy) { return policy == WindowsForeignVpnInventoryPolicy::ApplicationLanOnly; }),
            "publication/readback/Online evaluation silently used ProtectedTunnel");
        const auto probePlan = windowsForeignVpnConnectEvaluationPlan(protectionMode != ProtectionMode::NoBlocking);
        expect(probePlan.size() == fixture.inventory.evaluationSites.size(),
            "probe evaluation count drifted from production coordinator Connect and first Online health read");
        for (std::size_t i=0U; i<probePlan.size(); ++i)
            expect(probePlan[i].site == fixture.inventory.evaluationSites[i] &&
                probePlan[i].payloadPresent == fixture.inventory.evaluationPayloads[i],
                "probe evaluation order/configuration drifted at ordinal=" + std::to_string(i+1U));
        std::cout << "APPS_CONNECT_ORDER mode=" << static_cast<unsigned>(appMode)
            << " protection=" << static_cast<unsigned>(protectionMode)
            << " connect_count=" << connectEvaluationCount << " sites=";
        for (std::size_t i=0U; i<fixture.inventory.evaluationSites.size(); ++i)
            std::cout << fixture.inventory.evaluationSites[i] << '@' << fixture.inventory.evaluationPayloads[i] << ',';
        std::cout << '\n';
        const auto learned = fixture.inventory.remembered;
        const auto learnedPermits = fixture.inventory.lastProjectedPermits;
        bindingKind = WindowsForeignVpnSocketBindingKind::OwnedTunnel;
        const auto resolves = physicalResolutions;
        expect(fixture.guard.observe(7U, ipv4Endpoint()) && fixture.guard.observeInverseProtection() &&
            fixture.inventory.remembered == learned && fixture.inventory.lastProjectedPermits == learnedPermits &&
            physicalResolutions == resolves,
            "nested OpenVPN socket needed a physical permit or lost its learned endpoint");
        bindingKind = WindowsForeignVpnSocketBindingKind::Transient;
        expect(fixture.guard.observe(7U, ipv4Endpoint()) && fixture.inventory.remembered == learned &&
            fixture.inventory.lastProjectedPermits == learnedPermits,
            "vanished OpenVPN binding refused an active session");
        bindingKind = WindowsForeignVpnSocketBindingKind::Foreign;
        expect(!fixture.guard.observe(7U, ipv4Endpoint()) && fixture.guard.tunnelCount() == 1U,
            "different foreign socket binding became a physical/tunnel exception or tore down payload");
        bindingKind = WindowsForeignVpnSocketBindingKind::Transient;
        const auto stopped = fixture.stop(owner);
        // The real owner Stop opens independently; its normal timer turn
        // retires payload metadata and adapter/journal cleanup afterwards.
        (void)fixture.coordinator.tick();
        expect(fixture.guard.tunnelCount() == 0U && fixture.inventory.remembered == learned,
            "Stop lost exact reconnect observation or retained a payload; tunnels=" + std::to_string(fixture.guard.tunnelCount()) +
            " cache=" + std::to_string(fixture.inventory.remembered.size()) +
            " expected=" + std::to_string(learned.size()) + " agent=" + std::to_string(static_cast<unsigned>(stopped.error)) +
            " protection=" + std::to_string(stopped.protection ? static_cast<unsigned>(stopped.protection->error) : 0U));
        const auto reconnected = fixture.connect(owner, selected, "vanished-binding-next-apps-connect");
        expect(reconnected.session && reconnected.session->succeeded() &&
            fixture.coordinator.observeConnection().record.phase == ProtectionPhase::OnlineProtected,
            "learned vanished binding refused next production Apps Connect");
        std::cout << "APPS_CONNECT_EVALUATIONS mode=" << static_cast<unsigned>(appMode)
            << " count=" << fixture.inventory.evaluations.size()
            << " application_lan_only=1 nested=1 vanished=1 next_connect_online=1 foreign_refused=1\n";
    }
}

void reconnectingOpenVpnShortAndLongGapsReachOnlineWithoutBroadPermits()
{
    using namespace devour::agent;
    unsigned rows{};
    for (const auto mode : {SplitTunnelMode::Exclude, SplitTunnelMode::Include})
    for (const auto protection : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict})
    for (const bool longGap : {false, true}) {
        Fixture fixture;
        const auto actor = fixture.actor();
        expect(fixture.service.restore() && fixture.coordinator.initialize().error == ProtectionError::None, "gap initial restore");
        fixture.chooseProtectionMode(actor, protection);
        configureLanOnlyTap(fixture.inventory);
        const std::filesystem::path image = L"D:\\Program Files\\OpenVPN\\bin\\openvpn.exe";
        fixture.inventory.foreignApplications = {{image, {'o','v'}, WindowsOpenVpnImageProof::SignedEndpointPinned}};
        fixture.inventory.configuredTransportSource = [&](const auto& vpn, const auto physical, const auto& configuration)
            -> std::optional<std::vector<WindowsForeignVpnOuterTransport>> {
            if (!configuration.allowLanOnlyOpenVpnSockets) return std::nullopt;
            if (longGap || fixture.inventory.reconnectTick < 6000U) {
                const auto reconnect = makeWindowsOpenVpnReconnectEvidence(image, WindowsOpenVpnImageProof::SignedEndpointPinned,
                    true, true, true, false, false);
                return std::vector{*reconnect};
            }
            expect(physical.size() == 1U && physical.front() == 1U, "gap foreign interface became physical");
            const WindowsForeignVpnOuterTransport exact{1U, {ipv4(109U,202U,2U,176U),4000U},6U,
                WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint,image};
            expect(configuration.rememberedOpenVpnEndpoints &&
                rememberWindowsOpenVpnEndpoint(*configuration.rememberedOpenVpnEndpoints, vpn, exact), "gap exact endpoint not learned");
            return std::vector{exact};
        };
        fixture.wfp->observationAdmission = [&](const auto& desired) { return fixture.inventory.admit(desired, "gap-readback"); };
        const SplitTunnelPolicy policy{.mode = mode, .applicationsMode = mode, .executables = {"C:\\Apps\\Selected.exe"}};
        expect(fixture.set(actor, policy).error == LocalAgentError::None, "gap Apps selection refused");
        const auto result = fixture.connect(actor, policy, longGap ? "long-openvpn-gap" : "short-openvpn-gap");
        expect(result.session && result.session->succeeded() &&
            fixture.coordinator.observeConnection().record.phase == ProtectionPhase::OnlineProtected, "gap Connect did not reach Online");
        expect(fixture.inventory.reconnectTick == (longGap ? 8000U : 6000U) &&
            fixture.inventory.reconnectWaitCount == (longGap ? 40U : 30U), "gap wait repeated across publication/readback or exceeded budget");
        const auto& permits = fixture.inventory.lastProjectedPermits;
        const auto endpointCount = std::ranges::count_if(permits, [](const auto& permit) {
            return permit.role == WindowsWfpGuardFilterRole::EndpointIpv4 || permit.role == WindowsWfpGuardFilterRole::EndpointIpv6;
        });
        expect(!permits.empty() && endpointCount == (longGap ? 0U : 2U), "gap generated broad/guessed transport permission");
        expect(!longGap || fixture.inventory.remembered.empty(), "long gap guessed an endpoint to remember");
        ++rows;
    }
    std::cout << "OPENVPN_RECONNECT_ONLINE rows=" << rows << " short_wait_ms=6000 long_wait_ms=8000 long_endpoint_permits=0 repeated_waits=0\n";
}

void reconnectEvidenceRequiresLanOnlyPinnedApplicationAndIncludeKeepsSelectionRule()
{
    using namespace devour::agent;
    NativeInventorySnapshot snapshot; configureLanOnlyTap(snapshot);
    const std::filesystem::path image = L"D:\\Program Files\\OpenVPN\\bin\\openvpn.exe";
    const auto gap = *makeWindowsOpenVpnReconnectEvidence(image, WindowsOpenVpnImageProof::SignedEndpointPinned,
        true, true, true, false, false);
    snapshot.transportSource = [&](const auto&, const auto) { return std::optional{std::vector{gap}}; };
    const auto inventory = snapshot.inventory({}, WindowsForeignVpnInventoryPolicy::ApplicationLanOnly);
    const std::array<WindowsWfpForeignApplication,1U> apps{{{image, {'o','v'}, WindowsOpenVpnImageProof::SignedEndpointPinned}}};
    expect(inventory && makeWindowsWfpForeignSplitPermits(*inventory, {}, apps).has_value(), "valid no-endpoint gap rejected");
    expect(!makeWindowsWfpForeignSplitPermits(*inventory, {}, {}), "gap bypassed pinned app identity");
    auto untrustedApps = apps; untrustedApps.front().imageProof = WindowsOpenVpnImageProof::Untrusted;
    expect(!makeWindowsWfpForeignSplitPermits(*inventory, {}, untrustedApps), "gap accepted untrusted app identity");
    auto forged = *inventory; forged.splitVpns.front().lanOnly = false;
    expect(!makeWindowsWfpForeignSplitPermits(forged, {}, apps), "gap admitted non-LAN VPN");
    forged = *inventory; forged.splitVpns.front().outerTransports.front().underlayLuid = 1U;
    expect(!makeWindowsWfpForeignSplitPermits(forged, {}, apps), "gap invented physical identity");
    expect(!snapshot.inventory({}, WindowsForeignVpnInventoryPolicy::ProtectedTunnel), "gap bypassed Full-mode transport proof");
    snapshot.foreignApplications = {apps.front()};
    const std::array<std::vector<std::uint8_t>,1U> selectedApps{{{'o','v'}}};
    auto selected = makeWindowsWfpGuardDesiredState({}, {}, false, true, {}, SplitTunnelMode::Include, selectedApps);
    expect(selected && windowsWfpGuardNeedsForeignVpnInventory(*selected),
        "selected-OpenVPN Include regression must construct an admitted inverse-policy inventory request");
    expect(!snapshot.admit(*selected), "Include selected OpenVPN itself bypassed image selection refusal during gap");
}

void fullAndSitesNeverOptIntoOpenVpnLearningOrReconnectWork()
{
    std::vector<WindowsForeignVpnRememberedEndpoint> remembered;
    const std::vector<WireGuardIpPrefix> sites{{ipv4(203U, 0U, 113U, 42U), 32U}};
    const std::vector<std::vector<std::uint8_t>> applications{{'a', 'p', 'p'}};
    for (const auto mode : {SplitTunnelMode::Off, SplitTunnelMode::Exclude, SplitTunnelMode::Include}) {
        auto tunnel = WindowsWfpGuardTunnel{7U, ipv4Endpoint()};
        if (mode == SplitTunnelMode::Exclude) tunnel.bypassRoutes = sites;
        const std::array<WindowsWfpGuardTunnel, 1U> tunnels{tunnel};
        const auto desired = makeWindowsWfpGuardDesiredState(tunnels, {}, true,
            mode == SplitTunnelMode::Include, mode == SplitTunnelMode::Include ? sites : std::vector<WireGuardIpPrefix>{});
        expect(desired.has_value(), "Full/Sites inventory configuration fixture rejected");
        const auto configuration = windowsWfpForeignVpnTransportConfiguration(*desired, &remembered);
        expect(!configuration.allowLanOnlyOpenVpnSockets && !configuration.rememberedOpenVpnEndpoints &&
            configuration.reconnectWaitBudgetMs == 0U,
            "Full/Sites added endpoint learning or reconnect work outside an Apps inventory");

        // The notification dispatcher executes only the canonical refresh.
        // Its production inventory admission must not start the Apps-only
        // reconnect path, and the Stop latch forbids even that canonical read.
        NativeInventorySnapshot snapshot;
        std::mutex lease; std::atomic<bool> interrupted{false};
        bool admitted = false; unsigned canonicalRefreshes = 0U;
        detail::runWindowsWfpNetworkNotification(lease, interrupted, [&] {
            ++canonicalRefreshes; admitted = snapshot.admit(*desired, "network-notification");
        });
        const auto requiredReads = windowsWfpGuardNeedsForeignVpnInventory(*desired) ? 1U : 0U;
        expect(admitted && canonicalRefreshes == 1U && snapshot.evaluations.size() == requiredReads &&
            snapshot.reconnectWaitCount == 0U && snapshot.remembered.empty(),
            "Full/Sites canonical notification added a second inventory or Apps reconnect work");
        interrupted.store(true);
        for (unsigned notification = 0U; notification < 200U; ++notification)
            detail::runWindowsWfpNetworkNotification(lease, interrupted, [&] {
                ++canonicalRefreshes; (void)snapshot.admit(*desired, "stopping-network-notification");
            });
        expect(canonicalRefreshes == 1U && snapshot.evaluations.size() == requiredReads,
            "Full/Sites Stop-time notifications started another native inventory");
    }
    for (const auto mode : {SplitTunnelMode::Exclude, SplitTunnelMode::Include}) {
        const auto desired = makeWindowsWfpGuardDesiredState({}, {}, false, true, {}, mode, applications);
        expect(desired.has_value(), "Apps inventory configuration fixture rejected");
        const auto configuration = windowsWfpForeignVpnTransportConfiguration(*desired, &remembered);
        expect(configuration.allowLanOnlyOpenVpnSockets && configuration.rememberedOpenVpnEndpoints == &remembered &&
            configuration.reconnectWaitBudgetMs == 8000U,
            "removing background learning changed the retained Apps reconnect/cache behavior");
    }
}

void nestedOpenVpnProofNeedsExactOwnedPayloadAndAddsNoPhysicalPermit()
{
    NativeInventorySnapshot snapshot; configureLanOnlyTap(snapshot);
    const std::filesystem::path image = L"D:\\Program Files\\OpenVPN\\bin\\openvpn.exe";
    snapshot.foreignApplications = {{image, {'o','v'}, WindowsOpenVpnImageProof::SignedEndpointPinned}};
    std::erase_if(snapshot.interfaces, [](const auto& row) { return row.InterfaceLuid.Value == 1U; });
    std::erase_if(snapshot.routes, [](const auto& row) { return row.InterfaceLuid.Value == 1U; });
    WindowsForeignVpnOuterTransport nested{7U, {ipv4(212U,164U,73U,42U),4000U},6U,
        WindowsForeignVpnTransportProof::OwnedTunnelOpenVpnEndpoint,image};
    snapshot.transportSource = [&](const auto&, const auto&) -> std::optional<std::vector<WindowsForeignVpnOuterTransport>> {
        return std::vector<WindowsForeignVpnOuterTransport>{nested};
    };
    const std::array<std::uint64_t,1U> owned{7U};
    auto inventory = snapshot.inventory(owned, WindowsForeignVpnInventoryPolicy::ApplicationLanOnly);
    const auto permits = inventory ? makeWindowsWfpForeignSplitPermits(*inventory, {}, snapshot.foreignApplications) : std::nullopt;
    expect(inventory && inventory->underlayLuids.empty() && permits && !permits->empty() &&
        std::ranges::none_of(*permits, [](const auto& permit) {
            return permit.role == WindowsWfpGuardFilterRole::EndpointIpv4 || permit.role == WindowsWfpGuardFilterRole::EndpointIpv6;
        }), "nested OpenVPN socket required or created a physical outer endpoint permit");
    inventory->ownedTunnelLuids.clear();
    expect(!makeWindowsWfpForeignSplitPermits(*inventory, {}, snapshot.foreignApplications),
        "nested transport without exact owned payload identity was accepted");
    nested.underlayLuid = 8U;
    expect(!snapshot.inventory(owned, WindowsForeignVpnInventoryPolicy::ApplicationLanOnly),
        "nested transport through foreign payload passed inventory");
    nested.underlayLuid = 7U;
    expect(!snapshot.inventory(owned, WindowsForeignVpnInventoryPolicy::ProtectedTunnel),
        "nested writable transport escaped ApplicationLanOnly policy");
}

void signedWritableTapEndpointPermitCannotWidenOrPinLocalPort()
{
    NativeInventorySnapshot snapshot; configureLanOnlyTap(snapshot);
    const std::filesystem::path executable = L"D:\\Program Files\\OpenVPN\\bin\\openvpn.exe";
    const auto remote = ipv4(212U,164U,73U,42U);
    snapshot.foreignApplications = {{executable, {'o','v'}, WindowsOpenVpnImageProof::SignedEndpointPinned}};
    snapshot.transportSource = [&](const auto&, const auto underlays)
        -> std::optional<std::vector<WindowsForeignVpnOuterTransport>> {
        return std::vector<WindowsForeignVpnOuterTransport>{{underlays.front(), {remote,4000U},6U,
            WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint,executable}};
    };
    auto inventory = snapshot.inventory({}, WindowsForeignVpnInventoryPolicy::ApplicationLanOnly);
    expect(inventory && inventory->splitVpns.front().routes.size() == 5U, "signed writable TAP route admission");
    const auto permits = makeWindowsWfpForeignSplitPermits(*inventory, {}, snapshot.foreignApplications);
    expect(permits.has_value(), "signed writable TAP remote endpoint publication");
    auto desired = *stateFor({{7U, ipv4Endpoint()}});
    desired.filters.insert(desired.filters.end(), permits->begin(), permits->end());
    const auto& app = snapshot.foreignApplications.front().applicationId;
    const std::vector<std::uint8_t> otherSystem{'s'}, otherUser{'u'};
    expect(classify(desired,1U,remote,6U,4000U,52244U,app) == WindowsWfpGuardAction::Permit &&
        classify(desired,1U,remote,6U,4000U,54123U,app) == WindowsWfpGuardAction::Permit,
        "changed reconnect local port deadlocked a previously learned server endpoint");
    expect(classify(desired,1U,remote,6U,4001U,52244U,app) == WindowsWfpGuardAction::Block &&
        classify(desired,1U,ipv4(212U,164U,73U,43U),6U,4000U,52244U,app) == WindowsWfpGuardAction::Block &&
        classify(desired,1U,remote,17U,4000U,52244U,app) == WindowsWfpGuardAction::Block &&
        classify(desired,2U,remote,6U,4000U,52244U,app) == WindowsWfpGuardAction::Block &&
        classify(desired,1U,remote,6U,4000U,52244U,otherSystem) == WindowsWfpGuardAction::Block &&
        classify(desired,1U,remote,6U,4000U,52244U,otherUser) == WindowsWfpGuardAction::Block,
        "writable executable permission escaped exact endpoint/protocol/underlay/ALE identity");
    auto& outer = inventory->splitVpns.front().outerTransports.front();
    const auto proven = outer;
    outer.localPort = 52244U;
    expect(!makeWindowsWfpForeignSplitPermits(*inventory, {}, snapshot.foreignApplications),
        "signed endpoint proof accepted a forbidden local-port pin");
    outer = proven; outer.endpoint.port = 0U;
    expect(!makeWindowsWfpForeignSplitPermits(*inventory, {}, snapshot.foreignApplications),
        "signed endpoint proof accepted a broad remote port");
    outer = proven; outer.ipProtocol = 17U;
    const auto udpPermits = makeWindowsWfpForeignSplitPermits(*inventory, {}, snapshot.foreignApplications);
    expect(udpPermits.has_value(), "independently proved UDP remote endpoint was refused");
    desired = *stateFor({{7U, ipv4Endpoint()}});
    desired.filters.insert(desired.filters.end(), udpPermits->begin(), udpPermits->end());
    expect(classify(desired,1U,remote,17U,4000U,52244U,app) == WindowsWfpGuardAction::Permit &&
        classify(desired,1U,remote,17U,4000U,54123U,app) == WindowsWfpGuardAction::Permit &&
        classify(desired,1U,remote,17U,4001U,54123U,app) == WindowsWfpGuardAction::Block,
        "signed UDP endpoint permission widened remote tuple or pinned the local port");
    outer.proof = WindowsForeignVpnTransportProof::LanOnlyOpenVpnUdp;
    outer.endpoint = {}; outer.localPort = 52244U;
    expect(!makeWindowsWfpForeignSplitPermits(*inventory, {}, snapshot.foreignApplications),
        "unprotected executable obtained the protected-only UDP local-port permission");
    outer = proven;
    snapshot.foreignApplications.front().imageProof = WindowsOpenVpnImageProof::Untrusted;
    expect(!makeWindowsWfpForeignSplitPermits(*inventory, {}, snapshot.foreignApplications),
        "untrusted publisher reached WFP publication");
    snapshot.foreignApplications.front().imageProof = WindowsOpenVpnImageProof::SignedEndpointPinned;
    expect(!snapshot.inventory() && snapshot.lastDetail.substep == 10U,
        "signed writable fallback escaped the application LAN-only inventory policy");
}

void applicationInventoryRejectsInternetAndUninventoriedTap()
{
    for (const auto appMode : {SplitTunnelMode::Exclude, SplitTunnelMode::Include}) {
        const std::vector<std::vector<std::uint8_t>> selected{{'u'}};
        const auto desired = makeWindowsWfpGuardDesiredState({}, {}, false, true, {}, appMode, selected);
        expect(desired.has_value(), "application internet-route test policy");
        for (const auto& extra : std::vector<std::vector<WireGuardIpPrefix>>{
            {{ipv4(0U,0U,0U,0U),0U}},
            {{ipv4(0U,0U,0U,0U),1U}, {ipv4(128U,0U,0U,0U),1U}},
            {{ipv4(8U,8U,8U,0U),24U}}, {{ipv4(192U,0U,0U,0U),8U}},
            {{ipv4(169U,254U,0U,0U),15U}}, {{ipv4(224U,0U,0U,0U),3U}},
            {{ipv4(100U,64U,0U,0U),10U}}, {{ipv4(240U,0U,0U,0U),4U}}}) {
            NativeInventorySnapshot snapshot; configureLanOnlyTap(snapshot);
            for (const auto& route : extra)
                snapshot.routes.push_back(NativeInventorySnapshot::route(8U, route.address, route.prefixLength));
            expect(!snapshot.admit(*desired) && snapshot.lastError != WindowsForeignVpnInventoryError::None,
                "application inventory accepted public/broad/special-looking TAP prefix");
        }
        NativeInventorySnapshot snapshot; configureLanOnlyTap(snapshot);
        auto localPublic = NativeInventorySnapshot::route(8U, ipv4(8U,8U,8U,8U),32U);
        localPublic.Loopback = TRUE;
        snapshot.routes.push_back(localPublic);
        expect(!snapshot.admit(*desired) && snapshot.lastDetail.substep == 18U,
            "public route marked local escaped strict application inventory");
        snapshot.routes.pop_back();
        snapshot.transportSource = {};
        expect(!snapshot.admit(*desired) && snapshot.lastDetail.substep == 7U,
            "LAN TAP without transport inventory was accepted");
        snapshot.transportSource = [](const auto&, const auto&) -> std::optional<std::vector<WindowsForeignVpnOuterTransport>> { return {}; };
        expect(!snapshot.admit(*desired) && snapshot.lastDetail.substep == 8U,
            "LAN TAP with failed native process inventory was accepted");
        snapshot.ownedGuids.clear();
        expect(!snapshot.admit(*desired) && snapshot.lastError == WindowsForeignVpnInventoryError::OwnedIdentityUnavailable,
            "unavailable inventory ownership was accepted");
    }
}

void applicationInventoryRejectsNonlocalIpv6()
{
    for (const auto& address : std::vector<WireGuardIpAddress>{
        {WireGuardAddressFamily::Ipv6, {0xfeU,0x80U}}, {WireGuardAddressFamily::Ipv6, {0xfcU}},
        {WireGuardAddressFamily::Ipv6, {0x20U,0x01U}}}) {
        NativeInventorySnapshot snapshot; configureLanOnlyTap(snapshot);
        auto route = snapshot.routes.back();
        std::memcpy(&route.DestinationPrefix.Prefix.Ipv6.sin6_addr, address.bytes.data(), 16U);
        route.DestinationPrefix.PrefixLength = address.bytes[0] == 0xfeU ? 9U : 32U;
        snapshot.routes.push_back(route);
        expect(!snapshot.inventory({}, WindowsForeignVpnInventoryPolicy::ApplicationLanOnly) && snapshot.lastDetail.substep == 18U,
            "application inventory accepted broad link-local/ULA/public IPv6");
    }
}

void lanTapRouteNotificationRechecksWithoutWideningOldPermits()
{
    for (const auto mode : {SplitTunnelMode::Exclude, SplitTunnelMode::Include}) {
        NativeInventorySnapshot snapshot; configureLanOnlyTap(snapshot);
        const std::vector<std::uint8_t> user{'u'};
        const std::vector<std::vector<std::uint8_t>> selected{mode == SplitTunnelMode::Include ? user : std::vector<std::uint8_t>{'x'}};
        const auto desired = makeWindowsWfpGuardDesiredState({}, {}, false, true, {}, mode, selected);
        expect(desired && snapshot.admit(*desired), "route notification initial LAN admission");
        const auto inventory = snapshot.inventory({}, WindowsForeignVpnInventoryPolicy::ApplicationLanOnly);
        const std::vector<WindowsWfpForeignApplication> apps{{L"C:\\Program Files\\OpenVPN\\bin\\openvpn.exe", {'o','v'}}};
        const auto permits = makeWindowsWfpForeignSplitPermits(*inventory, {}, apps);
        expect(permits.has_value(), "route notification initial bounded permits");
        auto protectedState = *desired;
        protectedState.filters.insert(protectedState.filters.end(), permits->begin(), permits->end());
        std::mutex lease; std::atomic<bool> interrupted{false}; bool admitted = true; unsigned calls{};
        snapshot.routes.push_back(NativeInventorySnapshot::route(8U, ipv4(8U,8U,8U,0U),24U));
        detail::runWindowsWfpNetworkNotification(lease, interrupted, [&] { ++calls; admitted = snapshot.admit(*desired); });
        expect(calls == 1U && !admitted && snapshot.lastDetail.substep == 18U,
            "route notification reused stale LAN-only classification");
        expect(classify(protectedState,8U,ipv4(8U,8U,8U,8U),6U,443U,45000U,user) == WindowsWfpGuardAction::Block &&
            classify(protectedState,8U,ipv4(192U,168U,77U,9U),6U,443U,45000U,user) == WindowsWfpGuardAction::Permit,
            "retained LAN permits widened public payload or disrupted LAN destination");
    }
}

void lanTapSocketPermitHasNoUserOrSystemWildcard()
{
    NativeInventorySnapshot snapshot; configureLanOnlyTap(snapshot);
    auto inventory = snapshot.inventory({}, WindowsForeignVpnInventoryPolicy::ApplicationLanOnly);
    const std::vector<WindowsWfpForeignApplication> apps{{L"C:\\Program Files\\OpenVPN\\bin\\openvpn.exe", {'o','v'}}};
    const auto permits = makeWindowsWfpForeignSplitPermits(*inventory, {}, apps);
    const std::vector<std::vector<std::uint8_t>> selected{{'x'}};
    const std::vector<std::uint8_t> user{'u'}, system{'s'};
    auto desired = *makeWindowsWfpGuardDesiredState({}, {}, false, true, {}, SplitTunnelMode::Exclude, selected);
    desired.filters.insert(desired.filters.end(), permits->begin(), permits->end());
    const auto remote = ipv4(203U,0U,113U,8U);
    expect(classify(desired,1U,remote,17U,1194U,11940U,apps.front().applicationId) == WindowsWfpGuardAction::Permit &&
        classify(desired,1U,remote,17U,1194U,11941U,apps.front().applicationId) == WindowsWfpGuardAction::Block &&
        classify(desired,1U,remote,6U,1194U,11940U,apps.front().applicationId) == WindowsWfpGuardAction::Block &&
        classify(desired,2U,remote,17U,1194U,11940U,apps.front().applicationId) == WindowsWfpGuardAction::Block &&
        classify(desired,1U,remote,17U,1194U,11940U,user) == WindowsWfpGuardAction::Block &&
        classify(desired,1U,remote,17U,1194U,11940U,system) == WindowsWfpGuardAction::Block,
        "LAN TAP socket permit escaped app/underlay/protocol/observed-port scope");
    inventory->splitVpns.front().lanOnly = false;
    expect(!makeWindowsWfpForeignSplitPermits(*inventory, {}, apps), "UDP socket proof escaped application LAN-only policy");
    expect(!snapshot.inventory() && snapshot.lastDetail.substep == 10U,
        "default full-tunnel inventory accepted LAN-only UDP proof");
}

template<class Test>
void forEachProtectionMode(Test&& test)
{
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        try { test(mode); }
        catch (const std::exception& error) {
            throw std::runtime_error("protection mode=" + std::to_string(static_cast<unsigned>(mode)) + ": " + error.what());
        }
    }
}
} // namespace liveComposition

void productionStoppedSessionAdmitsOffFromFreshClient()
{ liveComposition::forEachProtectionMode([](const auto mode) { liveComposition::stoppedSessionStagesFromFreshClient(devour::agent::SplitTunnelMode::Off, true, mode); }); }
void productionStoppedSessionAdmitsExcludeFromFreshClient()
{ liveComposition::forEachProtectionMode([](const auto mode) { liveComposition::stoppedSessionStagesFromFreshClient(devour::agent::SplitTunnelMode::Exclude, true, mode); }); }
void productionStoppedSessionAdmitsIncludeFromFreshClient()
{ liveComposition::forEachProtectionMode([](const auto mode) { liveComposition::stoppedSessionStagesFromFreshClient(devour::agent::SplitTunnelMode::Include, true, mode); }); }
void productionStoppedSessionAdmitsSiteExcludeFromFreshClient()
{ liveComposition::forEachProtectionMode([](const auto mode) { liveComposition::stoppedSessionStagesFromFreshClient(devour::agent::SplitTunnelMode::Exclude, false, mode); }); }
void productionStoppedSessionAdmitsSiteIncludeFromFreshClient()
{ liveComposition::forEachProtectionMode([](const auto mode) { liveComposition::stoppedSessionStagesFromFreshClient(devour::agent::SplitTunnelMode::Include, false, mode); }); }

void productionStoppedFullSessionAdmitsAppExcludeFromFreshClient()
{ liveComposition::forEachProtectionMode([](const auto mode) { liveComposition::stoppedSessionStagesFromFreshClient(devour::agent::SplitTunnelMode::Exclude, true, mode, false); }); }
void productionStoppedFullSessionAdmitsAppIncludeFromFreshClient()
{ liveComposition::forEachProtectionMode([](const auto mode) { liveComposition::stoppedSessionStagesFromFreshClient(devour::agent::SplitTunnelMode::Include, true, mode, false); }); }
void productionStoppedFullSessionAdmitsSiteExcludeFromFreshClient()
{ liveComposition::forEachProtectionMode([](const auto mode) { liveComposition::stoppedSessionStagesFromFreshClient(devour::agent::SplitTunnelMode::Exclude, false, mode, false); }); }
void productionStoppedFullSessionAdmitsSiteIncludeFromFreshClient()
{ liveComposition::forEachProtectionMode([](const auto mode) { liveComposition::stoppedSessionStagesFromFreshClient(devour::agent::SplitTunnelMode::Include, false, mode, false); }); }

void productionAlreadyOffRetriesDnsDisarmBeforeFreshClientAdmission()
{
    using namespace devour::agent;
    liveComposition::forEachProtectionMode([](const auto protectionMode) {
    liveComposition::Fixture fixture;
    const auto original = fixture.actor();
    expect(fixture.coordinator.initialize().error == protection::ProtectionError::None,
        "failed-maintenance coordinator setup");
    fixture.chooseProtectionMode(original, protectionMode);
    fixture.state->current = {WindowsInversePolicyLoadStatus::Loaded,
        {.principal = original.principalKey(), .policy = {.mode = SplitTunnelMode::Include,
            .domains = {"example.test"}}}};
    expect(!releaseWindowsInversePolicyForMaintenance(*fixture.state, [] { return false; }, [] { return false; }) &&
        fixture.state->current.record.policy == SplitTunnelPolicy{},
        "failed maintenance did not save its durable Off tombstone before DNS/guard cleanup");
    fixture.dnsFails = true;
    fixture.startupRecoveryPending = true;
    expect(!fixture.service.restore() && !fixture.service.ready(),
        "failed-maintenance durable Off fixture did not retain native cleanup debt");
    const auto fresh = fixture.actor(10U);
    const auto dnsCalls = fixture.dnsCalls;
    const auto reconciliations = fixture.wfp->reconcileCalls;
    const auto result = fixture.set(fresh, {});
    expect(result.error == LocalAgentError::Unavailable && fixture.dnsCalls == dnsCalls + 1U &&
        !fixture.dnsPolicies.empty() && fixture.dnsPolicies.back() == SplitTunnelPolicy{} &&
        fixture.wfp->reconcileCalls == reconciliations && !fixture.service.ready() &&
        fixture.state->current.record.policy == SplitTunnelPolicy{} &&
        fixture.policy->ownedBy(fresh.principalKey(), fresh.authorizationEpoch()),
        "durable Off acknowledged failed DNS disarm or treated saved preference as native cleanup proof");
    const auto beforeBlockedConnect = fixture.dispatches;
    const auto blocked = fixture.connect(fresh, {}, "live-debt-connect");
    expect((!blocked.session || !blocked.session->succeeded()) && fixture.dispatches == beforeBlockedConnect &&
        fixture.guard.tunnelCount() == 0U,
        "failed DNS cleanup admitted engine dispatch or installed a tunnel");
    fixture.dnsFails = false;
    const auto connected = fixture.connect(fresh, {}, "live-repaired-connect");
    expect(connected.session && connected.session->succeeded() && !fixture.startupRecoveryPending && fixture.service.ready() &&
        fixture.coordinator.snapshot().record.mode == protectionMode &&
        fixture.wfp->requestedPersistentLifetime == (protectionMode == protection::ProtectionMode::Strict),
        "already-Off fresh client remained blocked after proven native cleanup");
    });
}

void selectiveReleaseCannotReportOpenWhileAnyOwnedBlockRemains()
{
    using devour::agent::SplitTunnelMode;
    using Observation = devour::agent::WindowsWfpProtectionObservation;
    for (const bool persistent : {false, true}) {
        for (const bool applicationPolicy : {false, true}) {
            auto native = std::make_shared<FakeWfpNativeApi>();
            WindowsWireGuardWfpLeakGuard guard(native);
            expect(guard.setProtectionPersistence(persistent), "selective release lifetime fixture");
            if (applicationPolicy)
                expect(guard.setApplicationPolicy(SplitTunnelMode::Include, {"C:\\Apps\\Selected.exe"}),
                    "selective application release fixture");
            const std::vector<WireGuardIpPrefix> prefixes = applicationPolicy
                ? std::vector<WireGuardIpPrefix>{}
                : std::vector<WireGuardIpPrefix>{{ipv4(203U, 0U, 113U, 9U), 32U}};
            expect(guard.setInversePolicy(true, prefixes) && guard.observeProtectionPolicy() == Observation::Protected,
                "selective owned BLOCK was reported open before Stop");
            guard.interruptBlockingOpenOnly();
            native->failRemoveOwnedPolicy = true;
            expect(!guard.setBlockingEnabled(false) && guard.observeProtectionPolicy() == Observation::Protected &&
                !guard.resetBlockingInterruptionAfterCleanup(),
                "failed selective release reported Open or allowed a new arm while BLOCK remained");
            native->failRemoveOwnedPolicy = false;
            expect(guard.setBlockingEnabled(false) && guard.releaseFailedNormalPolicy() &&
                native->observeOwnedBlocksAbsent() && guard.resetBlockingInterruptionAfterCleanup() &&
                guard.beginConnectionProtection() && guard.setBlockingEnabled(true) && guard.armAndObserveGlobalGuard() &&
                guard.observeProtectionPolicy() == Observation::Protected,
                "selective Stop cleanup failed to open or poisoned the next protected Start");
        }
    }
}

// Own every byte read by the production exact-filter comparator. Nothing in
// this fake opens BFE, adds a real filter, or touches an adapter/service.
struct AwgNativeFilterSnapshot {
    FWPM_FILTER0 value{};
    GUID provider{};
    std::vector<std::uint8_t> tag;
    std::vector<FWPM_FILTER_CONDITION0> conditions;
    std::vector<FWP_V4_ADDR_AND_MASK> v4;
    std::vector<FWP_V6_ADDR_AND_MASK> v6;
    std::vector<FWP_BYTE_BLOB> blobs;
    std::vector<std::vector<std::uint8_t>> blobBytes;
    explicit AwgNativeFilterSnapshot(const FWPM_FILTER0& source) : value(source)
    {
        if (source.providerKey) { provider = *source.providerKey; value.providerKey = &provider; }
        tag.assign(source.providerData.data, source.providerData.data + source.providerData.size);
        value.providerData = {static_cast<UINT32>(tag.size()), tag.data()};
        conditions.assign(source.filterCondition, source.filterCondition + source.numFilterConditions);
        v4.resize(conditions.size()); v6.resize(conditions.size());
        blobs.resize(conditions.size()); blobBytes.resize(conditions.size());
        for (std::size_t i = 0; i < conditions.size(); ++i) {
            auto& condition = conditions[i].conditionValue;
            if (condition.type == FWP_V4_ADDR_MASK) {
                v4[i] = *condition.v4AddrMask; condition.v4AddrMask = &v4[i];
            } else if (condition.type == FWP_V6_ADDR_MASK) {
                v6[i] = *condition.v6AddrMask; condition.v6AddrMask = &v6[i];
            } else if (condition.type == FWP_BYTE_BLOB_TYPE) {
                const auto& original = *condition.byteBlob;
                blobBytes[i].assign(original.data, original.data + original.size);
                blobs[i] = {static_cast<UINT32>(blobBytes[i].size()), blobBytes[i].data()};
                condition.byteBlob = &blobs[i];
            }
        }
        value.filterCondition = conditions.data();
    }
};

struct AwgNativeProviderSnapshot {
    FWPM_PROVIDER0 value{};
    std::vector<std::uint8_t> tag;
    std::wstring service;
    explicit AwgNativeProviderSnapshot(const FWPM_PROVIDER0& source) : value(source)
    {
        if (source.providerData.size) tag.assign(source.providerData.data, source.providerData.data + source.providerData.size);
        value.providerData = {static_cast<UINT32>(tag.size()), tag.data()};
        if (source.serviceName) { service = source.serviceName; value.serviceName = service.data(); }
    }
};

struct AwgNativeSubLayerSnapshot {
    FWPM_SUBLAYER0 value{};
    GUID provider{};
    std::vector<std::uint8_t> tag;
    explicit AwgNativeSubLayerSnapshot(const FWPM_SUBLAYER0& source) : value(source)
    {
        if (source.providerKey) { provider = *source.providerKey; value.providerKey = &provider; }
        if (source.providerData.size) tag.assign(source.providerData.data, source.providerData.data + source.providerData.size);
        value.providerData = {static_cast<UINT32>(tag.size()), tag.data()};
    }
};

class FakeAwgEndpointNative final : public devour::agent::IWindowsManagedAwgEndpointNativeApi {
public:
    struct Session {
        std::optional<GUID> provider;
        std::unique_ptr<AwgNativeFilterSnapshot> filter;
        bool committed{false};
    };
    struct MetadataSession {
        std::unique_ptr<AwgNativeProviderSnapshot> provider;
        std::unique_ptr<AwgNativeSubLayerSnapshot> subLayer;
        bool committed{false};
    };
    std::map<HANDLE, Session> sessions;
    std::map<HANDLE, MetadataSession> metadataSessions;
    std::unique_ptr<AwgNativeProviderSnapshot> guardProvider;
    std::unique_ptr<AwgNativeSubLayerSnapshot> guardSubLayer;
    std::vector<std::unique_ptr<AwgNativeFilterSnapshot>> guardFilters;
    bool persistentGuard{false};
    std::uint32_t failStep{0U};
    DWORD failureStatus{ERROR_ACCESS_DENIED};
    bool mismatchProvider{false};
    bool duplicateProviderMutation{false};
    bool mismatchGuardProvider{false};
    bool mismatchGuardSubLayer{false};
    bool shiftGuardSubLayerWeight{false};
    bool skipSubLayerPublication{false};
    unsigned metadataProviderAdds{0U};
    unsigned metadataSubLayerAdds{0U};
    HANDLE substituteReadSession{nullptr};
    unsigned nextGuid{0U};
    std::uintptr_t nextSession{0U};
    unsigned aborts{0U};
    unsigned closes{0U};
    std::function<void()> onCommit;
    std::function<void()> onDynamicBegin;

    static bool same(const GUID& a, const GUID& b) { return std::memcmp(&a, &b, sizeof(GUID)) == 0; }
    DWORD applicationId(const std::filesystem::path&, std::vector<std::uint8_t>& bytes) noexcept override
    { if (failStep == 1008U) return failureStatus; bytes = {1U, 2U, 3U, 4U}; return ERROR_SUCCESS; }
    DWORD createGuid(GUID& key) noexcept override
    {
        const bool provider = (nextGuid % 2U) == 0U;
        if (failStep == (provider ? 1011U : 1012U)) return failureStatus;
        key = {}; key.Data1 = ++nextGuid;
        if (provider && duplicateProviderMutation) key.Data1 = 0x4713da92U;
        return ERROR_SUCCESS;
    }
    DWORD openDynamicEngine(HANDLE& engine) noexcept override
    {
        if (failStep == 1013U) return failureStatus;
        engine = reinterpret_cast<HANDLE>(++nextSession * 16U);
        sessions.emplace(engine, Session{}); return ERROR_SUCCESS;
    }
    DWORD openMetadataEngine(HANDLE& engine) noexcept override
    {
        if (failStep == 1030U) return failureStatus;
        engine = reinterpret_cast<HANDLE>(++nextSession * 16U);
        metadataSessions.emplace(engine, MetadataSession{}); return ERROR_SUCCESS;
    }
    DWORD closeEngine(const HANDLE engine) noexcept override
    { ++closes; sessions.erase(engine); metadataSessions.erase(engine); SetLastError(ERROR_INVALID_DATA); return ERROR_SUCCESS; }
    DWORD begin(const HANDLE engine) noexcept override
    {
        const bool metadata = metadataSessions.contains(engine);
        if (!metadata && onDynamicBegin) onDynamicBegin();
        return failStep == (metadata ? 1031U : 1015U) ? failureStatus : ERROR_SUCCESS;
    }
    DWORD addProvider(const HANDLE engine, const FWPM_PROVIDER0& provider, PSECURITY_DESCRIPTOR) noexcept override
    {
        if (const auto found = metadataSessions.find(engine); found != metadataSessions.end()) {
            if (failStep == 1034U) return failureStatus;
            if (provider.flags != FWPM_PROVIDER_FLAG_PERSISTENT) return ERROR_INVALID_DATA;
            if (guardProvider) return static_cast<DWORD>(FWP_E_ALREADY_EXISTS);
            found->second.provider = std::make_unique<AwgNativeProviderSnapshot>(provider);
            ++metadataProviderAdds;
            return ERROR_SUCCESS;
        }
        if (failStep == 1016U) return failureStatus;
        if (provider.flags != 0U) return static_cast<DWORD>(FWP_E_DYNAMIC_SESSION_IN_PROGRESS);
        for (const auto& [key, session] : sessions)
            if (session.provider && same(*session.provider, provider.providerKey))
                return static_cast<DWORD>(FWP_E_ALREADY_EXISTS);
        sessions.at(engine).provider = provider.providerKey; return ERROR_SUCCESS;
    }
    DWORD addSubLayer(const HANDLE engine, const FWPM_SUBLAYER0& subLayer, PSECURITY_DESCRIPTOR) noexcept override
    {
        if (failStep == 1037U) return failureStatus;
        if (!metadataSessions.contains(engine)) return static_cast<DWORD>(FWP_E_DYNAMIC_SESSION_IN_PROGRESS);
        if (subLayer.flags != FWPM_SUBLAYER_FLAG_PERSISTENT) return ERROR_INVALID_DATA;
        auto& staged = metadataSessions.at(engine);
        const auto* provider = staged.provider ? staged.provider.get() : guardProvider.get();
        if (!provider || !subLayer.providerKey || !same(provider->value.providerKey, *subLayer.providerKey))
            return static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND);
        if (guardSubLayer) return static_cast<DWORD>(FWP_E_ALREADY_EXISTS);
        staged.subLayer = std::make_unique<AwgNativeSubLayerSnapshot>(subLayer);
        ++metadataSubLayerAdds;
        return ERROR_SUCCESS;
    }
    DWORD addFilter(const HANDLE engine, const FWPM_FILTER0& filter, PSECURITY_DESCRIPTOR) noexcept override
    {
        if (failStep == 1017U) return failureStatus;
        auto& session = sessions.at(engine);
        if (!filter.providerKey || !session.provider || !same(*session.provider, *filter.providerKey))
            return static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND);
        if (!guardSubLayer || !same(filter.subLayerKey, guardSubLayer->value.subLayerKey))
            return static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND);
        if (filter.flags != 0U) return ERROR_INVALID_FLAGS;
        session.filter = std::make_unique<AwgNativeFilterSnapshot>(filter); return ERROR_SUCCESS;
    }
    DWORD commit(const HANDLE engine) noexcept override
    {
        if (const auto found = metadataSessions.find(engine); found != metadataSessions.end()) {
            if (failStep == 1038U) return failureStatus;
            auto& staged = found->second;
            if (staged.provider) guardProvider = std::move(staged.provider);
            if (staged.subLayer && !skipSubLayerPublication) guardSubLayer = std::move(staged.subLayer);
            staged.committed = true;
            return ERROR_SUCCESS;
        }
        if (onCommit) onCommit();
        if (failStep == 1018U) return failureStatus;
        sessions.at(engine).committed = true; return ERROR_SUCCESS;
    }
    void abort(const HANDLE engine) noexcept override
    {
        ++aborts;
        if (metadataSessions.contains(engine)) metadataSessions.at(engine) = {};
        else sessions.at(engine) = {};
        SetLastError(ERROR_INVALID_DATA);
    }
    DWORD readFilter(const HANDLE engine, const GUID& key,
        const std::function<void(const FWPM_FILTER0*)>& visitor) noexcept override
    {
        if (failStep == 1019U) return failureStatus;
        const auto found = sessions.find(engine);
        if (found == sessions.end() || !found->second.committed || !found->second.filter ||
            !same(found->second.filter->value.filterKey, key)) return static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND);
        auto& actual = substituteReadSession ? sessions.at(substituteReadSession).filter->value : found->second.filter->value;
        GUID foreign{}; foreign.Data1 = 0xdeadbeefU;
        GUID* saved = actual.providerKey;
        if (mismatchProvider) actual.providerKey = &foreign;
        visitor(&actual); actual.providerKey = saved; return ERROR_SUCCESS;
    }
    DWORD readProvider(const HANDLE engine, const GUID& key,
        const std::function<void(const FWPM_PROVIDER0*)>& visitor) noexcept override
    {
        if (failStep == 1032U) return failureStatus;
        auto* snapshot = guardProvider.get();
        if (const auto found = metadataSessions.find(engine); found != metadataSessions.end() &&
                !found->second.committed && found->second.provider)
            snapshot = found->second.provider.get();
        if (!snapshot || !same(key, snapshot->value.providerKey)) return static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND);
        auto actual = snapshot->value;
        if (mismatchGuardProvider) actual.flags |= FWPM_PROVIDER_FLAG_DISABLED;
        visitor(&actual); return ERROR_SUCCESS;
    }
    DWORD readSubLayer(const HANDLE engine, const GUID& key,
        const std::function<void(const FWPM_SUBLAYER0*)>& visitor) noexcept override
    {
        if (failStep == 1035U) return failureStatus;
        auto* snapshot = guardSubLayer.get();
        if (const auto found = metadataSessions.find(engine); found != metadataSessions.end() &&
                !found->second.committed && found->second.subLayer)
            snapshot = found->second.subLayer.get();
        if (!snapshot || !same(key, snapshot->value.subLayerKey)) return static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND);
        auto actual = snapshot->value;
        if (mismatchGuardSubLayer) actual.flags = 0U;
        // BFE stores the nearest free weight when the requested one is taken.
        if (shiftGuardSubLayerWeight) ++actual.weight;
        visitor(&actual); return ERROR_SUCCESS;
    }
    DWORD removeUnusedGuardMetadata()
    {
        if (std::ranges::any_of(sessions, [&](const auto& entry) {
                return entry.second.filter && guardSubLayer &&
                    same(entry.second.filter->value.subLayerKey, guardSubLayer->value.subLayerKey);
            })) return static_cast<DWORD>(FWP_E_IN_USE);
        guardSubLayer.reset(); guardProvider.reset(); return ERROR_SUCCESS;
    }
    void setGuardMode(const int mode)
    {
        const auto desired = makeWindowsWfpGuardDesiredState({}, {}, mode != 0);
        expect(desired.has_value(), "native guard mode projection");
        persistentGuard = mode == 2;
        guardFilters.clear();
        for (const auto& filter : desired->filters) {
            if (filter.action != WindowsWfpGuardAction::Block) continue;
            const auto projected = devour::agent::windowsWfpGuardFilterForLifetime(filter, persistentGuard);
            expect(devour::agent::detail::visitWindowsWfpGuardFilterProjection(projected, [&](const FWPM_FILTER0& value) {
                guardFilters.push_back(std::make_unique<AwgNativeFilterSnapshot>(value));
                return true;
            }), "native guard filter projection");
        }
    }
    void crashRundown() { sessions.clear(); if (!persistentGuard) guardFilters.clear(); }
};

struct AwgSyntheticHelper {
    std::filesystem::path path;
    static constexpr std::string_view hash = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";
    static constexpr std::string_view operation = "01234567-89ab-cdef-0123-456789abcdef";
    AwgSyntheticHelper()
    {
        GUID id{};
        expect(CoCreateGuid(&id) == S_OK, "synthetic helper unique file identity");
        path = std::filesystem::temp_directory_path() /
            ("devour-awg-wfp-test-" + std::to_string(id.Data1) + ".bin");
        std::ofstream file(path, std::ios::binary | std::ios::trunc); file << "abc";
        expect(static_cast<bool>(file), "write synthetic helper fixture");
    }
    ~AwgSyntheticHelper() { std::error_code ignored; std::filesystem::remove(path, ignored); }
};

void managedAwgNativeEnsuresGuardMetadataInEveryProtectionMode()
{
    using devour::agent::WindowsManagedAwgEndpointPermit;
    AwgSyntheticHelper helper;
    for (const int mode : {0, 1, 2}) {
        const auto native = std::make_shared<FakeAwgEndpointNative>();
        if (mode != 0) {
            WindowsManagedAwgEndpointPermit provision(native);
            expect(provision.arm(helper.path, helper.hash, ipv4Endpoint(), 1U, helper.operation) && provision.remove(),
                "existing protected metadata fixture");
        }
        native->setGuardMode(mode);
        const auto guardFilterCount = native->guardFilters.size();
        const auto providerAdds = native->metadataProviderAdds;
        const auto subLayerAdds = native->metadataSubLayerAdds;
        WindowsManagedAwgEndpointPermit permit(native);
        expect(permit.arm(helper.path, helper.hash, ipv4Endpoint(), 2U, helper.operation) && permit.observe(),
            "NoBlocking/Normal/Strict must independently admit exact managed AWG endpoint");
        expect(native->guardProvider && native->guardSubLayer && native->metadataSessions.empty() &&
            native->guardProvider->value.flags == FWPM_PROVIDER_FLAG_PERSISTENT &&
            native->guardSubLayer->value.flags == FWPM_SUBLAYER_FLAG_PERSISTENT,
            "metadata must outlive the independent dynamic endpoint session");
        expect(native->metadataProviderAdds == providerAdds + (mode == 0 ? 1U : 0U) &&
            native->metadataSubLayerAdds == subLayerAdds + (mode == 0 ? 1U : 0U) &&
            native->guardFilters.size() == guardFilterCount,
            "NoBlocking creates only metadata; Normal/Strict must reuse it without replacing existing policy");
        const auto& endpoint = native->sessions.begin()->second.filter->value;
        expect(endpoint.flags == FWPM_FILTER_FLAG_NONE && endpoint.action.type == FWP_ACTION_PERMIT &&
            FakeAwgEndpointNative::same(endpoint.subLayerKey, native->guardSubLayer->value.subLayerKey),
            "endpoint remains a soft permit on the guard sublayer");
        for (const auto& block : native->guardFilters) {
            expect(block->value.action.type == FWP_ACTION_BLOCK &&
                FakeAwgEndpointNative::same(endpoint.subLayerKey, block->value.subLayerKey) &&
                endpoint.weight.type == FWP_UINT8 && block->value.weight.type == FWP_UINT8 &&
                endpoint.weight.uint8 > block->value.weight.uint8 &&
                ((block->value.flags & FWPM_FILTER_FLAG_PERSISTENT) != 0U) == (mode == 2),
                "AWG endpoint must retain same-sublayer priority and Normal/Strict block lifetimes");
        }
        native->crashRundown();
        expect(native->sessions.empty() && native->guardProvider && native->guardSubLayer &&
            (native->guardFilters.empty() == (mode != 2)),
            "RPC rundown removes every AWG permit/provider and Normal block, while preserving only Strict blocks");
        expect(!permit.observe() && permit.remove(), "rundown endpoint cannot retain a positive observation");
    }
}

void managedAwgNativeMetadataReferencesSurviveOpenCleanupAndIndependentRemoval()
{
    AwgSyntheticHelper helper;
    const auto native = std::make_shared<FakeAwgEndpointNative>();
    devour::agent::WindowsManagedAwgEndpointPermit primary(native), standby(native);
    expect(primary.arm(helper.path, helper.hash, ipv4Endpoint(), 1U, helper.operation) &&
        standby.arm(helper.path, helper.hash, ipv4Endpoint(10U), 2U, helper.operation), "metadata reference setup");
    native->setGuardMode(2);
    native->guardFilters.clear(); // Successful owned BLOCK-release transaction.
    expect(native->removeUnusedGuardMetadata() == static_cast<DWORD>(FWP_E_IN_USE) &&
        native->guardFilters.empty() && primary.observe() && standby.observe(),
        "best-effort metadata cleanup cannot undo BLOCK release or remove referenced AWG metadata");
    expect(primary.remove() && standby.observe() &&
        native->removeUnusedGuardMetadata() == static_cast<DWORD>(FWP_E_IN_USE),
        "one permit removal must not shorten the other dynamic session's metadata lifetime");
    expect(standby.remove() && native->removeUnusedGuardMetadata() == ERROR_SUCCESS &&
        !native->guardProvider && !native->guardSubLayer, "unreferenced empty metadata can be removed");
}

void managedAwgNativeMetadataReadbackAndOwnershipFailClosed()
{
    AwgSyntheticHelper helper;
    for (const bool providerMismatch : {false, true}) {
        const auto native = std::make_shared<FakeAwgEndpointNative>();
        devour::agent::WindowsManagedAwgEndpointPermit provision(native);
        expect(provision.arm(helper.path, helper.hash, ipv4Endpoint(), 1U, helper.operation) && provision.remove(),
            "metadata ownership fixture");
        native->mismatchGuardProvider = providerMismatch;
        native->mismatchGuardSubLayer = !providerMismatch;
        devour::agent::WindowsManagedAwgEndpointPermit permit(native);
        devour::agent::WindowsManagedAwgDiagnosticScope scope;
        expect(!permit.arm(helper.path, helper.hash, ipv4Endpoint(), 2U, helper.operation) && native->sessions.empty(),
            "disabled provider or mismatched sublayer cannot arm endpoint");
        const auto detail = devour::agent::windowsManagedAwgDiagnosticDetail();
        expect(static_cast<std::uint32_t>(detail.step) == (providerMismatch ? 1033U : 1036U) && detail.status == 0U,
            "container mismatch is a proof failure, not an invented native error");
    }
    {
        const auto native = std::make_shared<FakeAwgEndpointNative>(); native->skipSubLayerPublication = true;
        devour::agent::WindowsManagedAwgEndpointPermit permit(native);
        devour::agent::WindowsManagedAwgDiagnosticScope scope;
        expect(!permit.arm(helper.path, helper.hash, ipv4Endpoint(), 1U, helper.operation) && native->sessions.empty(),
            "successful add without committed sublayer readback must not arm endpoint");
        const auto detail = devour::agent::windowsManagedAwgDiagnosticDetail();
        expect(static_cast<std::uint32_t>(detail.step) == 1035U && detail.status == static_cast<DWORD>(FWP_E_SUBLAYER_NOT_FOUND),
            "missing committed sublayer preserves the real BFE failure code");
    }
    {
        const auto native = std::make_shared<FakeAwgEndpointNative>();
        native->onDynamicBegin = [&] { expect(native->removeUnusedGuardMetadata() == ERROR_SUCCESS, "metadata race fixture"); };
        devour::agent::WindowsManagedAwgEndpointPermit permit(native);
        devour::agent::WindowsManagedAwgDiagnosticScope scope;
        expect(!permit.arm(helper.path, helper.hash, ipv4Endpoint(), 1U, helper.operation) && native->sessions.empty(),
            "metadata deletion before dynamic transaction must fail before filter publication");
        const auto detail = devour::agent::windowsManagedAwgDiagnosticDetail();
        expect(static_cast<std::uint32_t>(detail.step) == 1032U && detail.status == static_cast<DWORD>(FWP_E_PROVIDER_NOT_FOUND),
            "in-transaction dependency readback preserves the real cleanup race error");
    }
    {
        const auto native = std::make_shared<FakeAwgEndpointNative>();
        devour::agent::WindowsManagedAwgEndpointPermit permit(native);
        expect(permit.arm(helper.path, helper.hash, ipv4Endpoint(), 1U, helper.operation), "live metadata observation fixture");
        native->mismatchGuardSubLayer = true;
        devour::agent::WindowsManagedAwgDiagnosticScope scope;
        expect(!permit.observe(), "filter readback alone cannot prove a changed sublayer");
        const auto detail = devour::agent::windowsManagedAwgDiagnosticDetail();
        expect(static_cast<std::uint32_t>(detail.step) == 1036U && detail.status == 0U,
            "live metadata proof remains separate from exact filter proof");
    }
    {
        // Another product's sublayer already held the requested weight, so BFE
        // stored a neighbouring one. Key, provider, flags and marker still prove
        // ownership; the stored weight must not make our sublayer foreign.
        const auto native = std::make_shared<FakeAwgEndpointNative>();
        devour::agent::WindowsManagedAwgEndpointPermit provision(native);
        expect(provision.arm(helper.path, helper.hash, ipv4Endpoint(), 1U, helper.operation) && provision.remove(),
            "shifted sublayer weight fixture");
        native->shiftGuardSubLayerWeight = true;
        devour::agent::WindowsManagedAwgEndpointPermit permit(native);
        expect(permit.arm(helper.path, helper.hash, ipv4Endpoint(), 2U, helper.operation) && permit.observe(),
            "a BFE-reassigned sublayer weight still arms and observes our own sublayer");
        expect(permit.remove(), "shifted sublayer weight permit removal");
    }
}

void managedAwgNativePermitsHaveIndependentDynamicProviders()
{
    using devour::agent::WindowsManagedAwgEndpointPermit;
    AwgSyntheticHelper helper;
    const auto native = std::make_shared<FakeAwgEndpointNative>();
    WindowsManagedAwgEndpointPermit primary(native), standby(native);
    expect(primary.arm(helper.path, helper.hash, ipv4Endpoint(), 1U, helper.operation), "primary native permit arm");
    expect(standby.arm(helper.path, helper.hash, ipv4Endpoint(10U), 2U, helper.operation), "second concurrent native permit arm");
    expect(native->sessions.size() == 2U && primary.observe() && standby.observe(), "both dynamic sessions observed");
    auto first = native->sessions.begin(), second = std::next(first);
    expect(first->second.provider && second->second.provider &&
        !FakeAwgEndpointNative::same(*first->second.provider, *second->second.provider), "permit providers must be unique");
    native->substituteReadSession = second->first;
    expect(!primary.observe(), "another live registered permit cannot satisfy this permit's exact readback");
    native->substituteReadSession = nullptr;
    expect(primary.remove() && native->sessions.size() == 1U && standby.observe(), "primary removal preserved standby");
    expect(primary.remove() && standby.remove() && native->sessions.empty(), "independent idempotent dynamic cleanup");
}

void managedAwgNativeCrashRecoveryAndProviderReadback()
{
    using devour::agent::WindowsManagedAwgEndpointPermit;
    using devour::agent::WindowsManagedAwgDiagnosticScope;
    AwgSyntheticHelper helper;
    const auto native = std::make_shared<FakeAwgEndpointNative>();
    WindowsManagedAwgEndpointPermit crashed(native);
    expect(crashed.arm(helper.path, helper.hash, ipv4Endpoint(), 1U, helper.operation), "pre-crash arm");
    native->crashRundown();
    {
        WindowsManagedAwgDiagnosticScope scope;
        expect(!crashed.observe(), "stale process registration cannot prove filter after RPC rundown");
        const auto error = devour::agent::windowsManagedAwgDiagnosticDetail();
        expect(static_cast<std::uint32_t>(error.step) == 1023U && error.status == static_cast<DWORD>(FWP_E_FILTER_NOT_FOUND),
            "rundown preserves real native filter-not-found");
    }
    WindowsManagedAwgEndpointPermit recovered(native);
    expect(recovered.arm(helper.path, helper.hash, ipv4Endpoint(), 2U, helper.operation) && recovered.observe(),
        "fresh registration/provider succeeds after crash rundown");
    native->mismatchProvider = true;
    {
        WindowsManagedAwgDiagnosticScope scope;
        expect(!recovered.observe(), "provider-key mismatch fails even with correct registered filter key/tag");
        const auto error = devour::agent::windowsManagedAwgDiagnosticDetail();
        expect(static_cast<std::uint32_t>(error.step) == 1024U && error.status == 0U, "provider mismatch is proof, no invented DWORD");
    }
    native->mismatchProvider = false;
    expect(crashed.remove() && recovered.observe(), "stale cleanup cannot remove recovered dynamic session");
}

void managedAwgNativeFailuresKeepExactStatusThroughCleanup()
{
    using devour::agent::WindowsManagedAwgEndpointPermit;
    using devour::agent::WindowsManagedAwgDiagnosticScope;
    AwgSyntheticHelper helper;
    for (const auto step : {1008U, 1011U, 1012U, 1013U, 1015U, 1016U, 1017U, 1018U, 1019U,
             1030U, 1031U, 1032U, 1034U, 1035U, 1037U, 1038U}) {
        const auto native = std::make_shared<FakeAwgEndpointNative>();
        native->failStep = step;
        native->failureStatus = step == 1016U ? static_cast<DWORD>(FWP_E_ALREADY_EXISTS) : ERROR_ACCESS_DENIED;
        WindowsManagedAwgEndpointPermit permit(native);
        WindowsManagedAwgDiagnosticScope scope;
        expect(!permit.arm(helper.path, helper.hash, ipv4Endpoint(), 1U, helper.operation), "injected native failure must reject arm");
        expect(permit.remove(), "failed permit cleanup");
        const auto error = devour::agent::windowsManagedAwgDiagnosticDetail();
        expect(static_cast<std::uint32_t>(error.step) == step && error.status == native->failureStatus,
            "exact failure step/DWORD survived abort, close and GetLastError changes");
        expect(native->sessions.empty() && native->metadataSessions.empty(), "failed native session leaked");
    }
    const auto native = std::make_shared<FakeAwgEndpointNative>(); native->mismatchProvider = true;
    WindowsManagedAwgEndpointPermit permit(native);
    WindowsManagedAwgDiagnosticScope scope;
    expect(!permit.arm(helper.path, helper.hash, ipv4Endpoint(), 1U, helper.operation), "initial mismatched provider proof rejected");
    const auto error = devour::agent::windowsManagedAwgDiagnosticDetail();
    expect(static_cast<std::uint32_t>(error.step) == 1020U && error.status == 0U, "initial mismatch separate from native read failure");
}

void managedAwgNativeProviderMutationReproducesTheOriginalConflict()
{
    using devour::agent::WindowsManagedAwgEndpointPermit;
    AwgSyntheticHelper helper;
    const auto native = std::make_shared<FakeAwgEndpointNative>(); native->duplicateProviderMutation = true;
    WindowsManagedAwgEndpointPermit primary(native), standby(native);
    expect(primary.arm(helper.path, helper.hash, ipv4Endpoint(), 1U, helper.operation), "mutation first provider");
    devour::agent::WindowsManagedAwgDiagnosticScope scope;
    expect(!standby.arm(helper.path, helper.hash, ipv4Endpoint(10U), 2U, helper.operation), "mutation must reproduce duplicate provider conflict");
    const auto error = devour::agent::windowsManagedAwgDiagnosticDetail();
    expect(static_cast<std::uint32_t>(error.step) == 1016U && error.status == static_cast<DWORD>(FWP_E_ALREADY_EXISTS),
        "mutation validates fake enforces BFE's cross-session provider uniqueness");
    expect(native->sessions.size() == 1U && primary.observe(), "failed mutated standby preserved primary session");
}

void managedAwgNativeHashAndPathPolicyRemainFailClosed()
{
    AwgSyntheticHelper helper;
    const auto native = std::make_shared<FakeAwgEndpointNative>();
    devour::agent::WindowsManagedAwgEndpointPermit permit(native);
    {
        devour::agent::WindowsManagedAwgDiagnosticScope scope;
        const std::string wrongHash(64U, '0');
        expect(!permit.arm(helper.path, wrongHash, ipv4Endpoint(), 1U, helper.operation), "wrong pinned SHA256 rejected");
        const auto error = devour::agent::windowsManagedAwgDiagnosticDetail();
        expect(static_cast<std::uint32_t>(error.step) == 1007U && error.status == 0U, "hash policy mismatch diagnostic");
        expect(native->sessions.empty() && native->nextGuid == 0U, "policy rejected before any BFE interaction");
    }
    {
        devour::agent::WindowsManagedAwgDiagnosticScope scope;
        const auto missing = helper.path.parent_path() / (helper.path.filename().string() + ".missing");
        expect(!permit.arm(missing, helper.hash, ipv4Endpoint(), 1U, helper.operation), "missing pinned helper rejected");
        const auto error = devour::agent::windowsManagedAwgDiagnosticDetail();
        expect(static_cast<std::uint32_t>(error.step) == 1002U && error.status == ERROR_FILE_NOT_FOUND,
            "path lookup captured immediate GetLastError");
    }
    {
        std::filesystem::resize_file(helper.path, 256ULL * 1024ULL * 1024ULL + 1ULL);
        devour::agent::WindowsManagedAwgDiagnosticScope scope;
        expect(!permit.arm(helper.path, helper.hash, ipv4Endpoint(), 1U, helper.operation), "oversized helper rejected before hashing");
        const auto error = devour::agent::windowsManagedAwgDiagnosticDetail();
        expect(static_cast<std::uint32_t>(error.step) == 1027U && error.status == 0U,
            "256 MiB image size policy remains enforced");
        expect(native->sessions.empty() && native->nextGuid == 0U, "oversized helper never reached BFE");
    }
}

void managedAwgGlobalGuardDiagnosticsSeparateReconcileAndProof()
{
    for (const auto step : {2706U, 2708U, 2709U}) {
        const auto native = std::make_shared<FakeWfpNativeApi>();
        WindowsWireGuardWfpLeakGuard guard(native);
        native->failRead = step == 2706U;
        native->failReconcile = step == 2708U;
        native->failObservation = step == 2709U;
        devour::agent::WindowsManagedAwgDiagnosticScope scope;
        expect(!guard.armAndObserveGlobalGuard(), "global guard injected failure");
        const auto error = devour::agent::windowsManagedAwgDiagnosticDetail();
        expect(static_cast<std::uint32_t>(error.step) == step && error.status == 0U,
            "retained routes, reconcile and exact proof have separate policy diagnostics");
    }
    {
        FakeWfpReconciliationTransaction transaction; transaction.failAddFilter = true;
        const auto desired = makeWindowsWfpGuardDesiredState({}, {}, true);
        devour::agent::WindowsManagedAwgDiagnosticScope scope;
        expect(desired && !reconcileWindowsWfpGuardPolicyTransaction(transaction, *desired), "transaction filter add rejected");
        expect(static_cast<std::uint32_t>(devour::agent::windowsManagedAwgDiagnosticDetail().step) == 2419U,
            "reconcile filter-add fallback remains distinct");
    }
    {
        FakeWfpReconciliationTransaction transaction; transaction.retainedGlobal = true; transaction.filtersMatch = false;
        devour::agent::WindowsManagedAwgDiagnosticScope scope;
        expect(devour::agent::observeWindowsWfpProtectionTransaction(transaction) ==
            devour::agent::WindowsWfpProtectionObservation::Unknown, "protection filter proof rejected");
        expect(static_cast<std::uint32_t>(devour::agent::windowsManagedAwgDiagnosticDetail().step) == 2509U,
            "protection filter readback mismatch has separate diagnostic");
    }
}

void managedAwgRegistryPublicationFencesCommitAndRollsBackFailure()
{
    AwgSyntheticHelper helper;
    for (const bool failCommit : {false, true}) {
        const auto native = std::make_shared<FakeAwgEndpointNative>();
        native->failStep = failCommit ? 1018U : 0U;
        devour::agent::WindowsManagedAwgEndpointPermit permit(native);
        std::future<bool> recognition;
        bool observerWasFenced = false;
        native->onCommit = [&] {
            const auto snapshot = std::make_shared<AwgNativeFilterSnapshot>(native->sessions.begin()->second.filter->value);
            std::promise<void> observerStarted;
            auto started = observerStarted.get_future();
            recognition = std::async(std::launch::async, [snapshot, ready = std::move(observerStarted)]() mutable {
                ready.set_value();
                return devour::agent::detail::windowsWfpManagedAwgFilterIsRegistered(snapshot->value);
            });
            started.wait();
            observerWasFenced = recognition.wait_for(std::chrono::milliseconds(20)) == std::future_status::timeout;
        };
        expect(permit.arm(helper.path, helper.hash, ipv4Endpoint(), 1U, helper.operation) == !failCommit,
            "registry publication commit fixture result");
        expect(observerWasFenced, "native enumerator must wait until commit result publishes or rolls back registry");
        expect(recognition.get() == !failCommit, "commit failure left a live registration or successful commit was invisible");
        expect(failCommit ? native->sessions.empty() : permit.observe(), "commit fence changed native session lifetime");
    }
}

void ownedBlockSweepFakePreservesSelectorsOnlyWhenExplicitlyRequested()
{
    using devour::agent::SplitTunnelMode;
    for (const auto appMode : {SplitTunnelMode::Off, SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        FakeWfpNativeApi native;
        const std::vector<WireGuardIpPrefix> prefixes{{ipv4(203U, 0U, 113U, 9U), 32U}, {ipv6(), 128U}};
        const std::vector<std::vector<std::uint8_t>> apps = appMode == SplitTunnelMode::Off
            ? std::vector<std::vector<std::uint8_t>>{} : std::vector<std::vector<std::uint8_t>>{{'s', 'e', 'l'}};
        native.state = makeWindowsWfpGuardDesiredState({}, {}, false, true, prefixes, appMode, apps);
        expect(native.state.has_value(), "scope-aware native fixture rejected selective policy");
        for (const auto role : {WindowsWfpGuardFilterRole::BlockIpv4, WindowsWfpGuardFilterRole::BlockIpv6,
                 WindowsWfpGuardFilterRole::LanBlockIpv4, WindowsWfpGuardFilterRole::BypassDnsBlockIpv4}) {
            native.state->filters.push_back({.role = role, .action = WindowsWfpGuardAction::Block});
        }
        expect(native.removeOwnedBlocksInScope(false) && native.observeOwnedBlocksAbsentInScope(false) &&
            !native.observeOwnedBlocksAbsent() &&
            std::ranges::all_of(native.state->filters, [](const auto& filter) {
                return filter.action != WindowsWfpGuardAction::Block ||
                    !devour::agent::detail::windowsWfpOwnedBlockSweepIncludesRole(filter.role, false);
            }), "selective-preserving fake sweep diverged from the production role scope");
        expect(native.removeOwnedBlocks() && native.observeOwnedBlocksAbsent(),
            "full-open fake sweep retained selected address/application BLOCKs");
    }
}

void lastSelectorRemovalAtomicallyRestoresRequestedGlobalMode()
{
    using namespace devour::agent;
    {
        auto native = std::make_shared<FakeWfpNativeApi>();
        WindowsWireGuardWfpLeakGuard guard(native);
        expect(guard.setApplicationPolicy(SplitTunnelMode::Off, {}) && guard.setInversePolicy(false, {}) &&
            native->observeOwnedBlocksAbsent() && native->blockPublications == 0U,
            "fresh wrapper Off/maintenance projection invented a global request from its default preference");
    }
    for (const int mode : {0, 1, 2}) {
        for (const auto appMode : {SplitTunnelMode::Off, SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
            auto native = std::make_shared<FakeWfpNativeApi>();
            WindowsWireGuardWfpLeakGuard guard(native);
            expect(guard.setBlockingEnabled(mode != 0), "last selector mode fixture");
            const std::vector<std::string> apps = appMode == SplitTunnelMode::Off
                ? std::vector<std::string>{} : std::vector<std::string>{"C:\\Apps\\Selected.exe"};
            const std::vector<WireGuardIpPrefix> prefixes{{ipv4(203U, 0U, 113U, 9U), 32U}};
            expect(guard.setApplicationPolicy(appMode, apps) && guard.setInversePolicy(true, prefixes) &&
                guard.setProtectionPersistence(mode == 2) && guard.armAndObserveGlobalGuard() &&
                guard.observeInverseProtection(), "last selector requested fixture");
            const auto publications = native->reconcileCalls;
            expect(guard.setApplicationPolicy(SplitTunnelMode::Off, {}) && guard.setInversePolicy(false, {}) &&
                native->reconcileCalls == publications + 1U && native->state && !native->state->inverseMode &&
                native->state->globalGuardEnabled == (mode != 0) &&
                native->observeOwnedBlocksAbsent() == (mode == 0),
                "removing last selected address/application BLOCK lost active global mode or blocked NoBlocking");
            native->endSessionWithoutGuardDestructor();
            expect((mode == 2) == native->state.has_value(),
                "last selector Off changed Normal/Strict crash lifetime preference");
        }
    }
}

void activeTunnelSelectorRetirementRespectsNoBlockingAndAtomicIncludeRemoval()
{
    using namespace devour::agent;
    for (const int mode : {0, 1, 2}) {
        auto native = std::make_shared<FakeWfpNativeApi>();
        WindowsWireGuardWfpLeakGuard guard(native);
        expect(guard.setBlockingEnabled(mode != 0) && guard.setProtectionPersistence(mode == 2) &&
            guard.install(7U, ipv4Endpoint()), "active ordinary tunnel retirement fixture");
        std::size_t inventories = 0U;
        native->publicationAdmission = [&](const auto& desired) {
            if (!windowsWfpGuardNeedsForeignVpnInventory(desired)) return true;
            ++inventories;
            // Model the exact live LAN neighbour that ordinary whole-PC
            // ProtectedTunnel observation refuses. NoBlocking must not ask.
            return mode != 0;
        };
        const auto before = native->reconcileCalls;
        const auto blocks = native->blockPublications;
        expect(guard.setApplicationPolicy(SplitTunnelMode::Off, {}) && guard.setInversePolicy(false, {}) &&
            guard.tunnelCount() == 1U,
            "Sites Exclude/Off maintenance forced protected inventory over an active NoBlocking tunnel");
        if (mode == 0) {
            expect(native->reconcileCalls == before && inventories == 0U && native->blockPublications == blocks &&
                native->observeOwnedBlocksAbsent(), "proved NoBlocking maintenance published a whole-PC guard or retried foreign inventory");
            expect(guard.setBypass(7U, {{ipv4(8U,6U,112U,0U),32U}}) &&
                guard.tunnels().front().bypassRoutes.size() == 1U &&
                guard.setInversePolicy(false, {}) && native->reconcileCalls == before && inventories == 0U,
                "selected DNS answer bypass acknowledgement lost active open tunnel state");
            // A real selected Include BLOCK must still be withdrawn using
            // one authorized atomic replacement, even with a live tunnel.
            expect(guard.setBypass(7U, {}) &&
                guard.setInversePolicy(true, {{ipv4(203U,0U,113U,9U),32U}}) && native->state && native->state->inverseMode,
                "NoBlocking active tunnel Include fixture did not publish independent selected protection");
            const auto selected = native->state;
            const auto selectedCalls = native->reconcileCalls;
            native->failReconcile = true;
            expect(!guard.setInversePolicy(false, {}) && native->state == selected,
                "failed authorized Include removal lost the old selected BLOCK");
            native->failReconcile = false;
            expect(guard.setInversePolicy(false, {}) && native->reconcileCalls == selectedCalls + 2U &&
                native->state && !native->state->inverseMode && !native->state->globalGuardEnabled &&
                native->observeOwnedBlocksAbsent() && guard.tunnelCount() == 1U && inventories == 0U,
                "Include removal invented ordinary global protection or dropped active tunnel metadata");
        } else {
            expect(native->reconcileCalls == before + 1U && inventories == 1U && native->state &&
                native->state->globalGuardEnabled && native->persistentLifetime == (mode == 2),
                "Normal/Strict selector maintenance changed ordinary protection or crash lifetime");
        }
    }
}

void ordinaryNativeRecoveryCannotForgetSelectorsButAuthorizedPublicationReplacesThemAtomically()
{
    using namespace devour::agent;
    const std::vector<WireGuardIpPrefix> prefixes{{ipv4(203U, 0U, 113U, 9U), 32U}};
    for (const bool persistent : {false, true}) {
        auto native = std::make_shared<FakeWfpNativeApi>();
        WindowsWireGuardWfpLeakGuard guard(native);
        expect(guard.setBlockingEnabled(true) && guard.setProtectionPersistence(persistent) &&
            guard.setInversePolicy(true, prefixes), "authorized selector removal fixture refused");
        const auto selected = native->state;
        const auto ordinary = makeWindowsWfpGuardDesiredState({}, {}, true);
        expect(ordinary && !native->reconcileAtomically(*ordinary) && native->state == selected,
            "ordinary recovery reconciler forgot retained selector authority");
        native->failRead = true;
        expect(!native->reconcileAuthorizedSelectorPolicyAtomically(*ordinary) && native->state == selected,
            "authorized selector publication treated a native read failure as absence");
        native->failRead = false;
        native->failReconcile = true;
        expect(!guard.setInversePolicy(false, {}) && native->state == selected,
            "failed atomic selector replacement erased the old selected policy");
        native->failReconcile = false;
        bool sawClosedOldPolicyAtCommit = false;
        native->beforeReconcileCommit = [&] {
            sawClosedOldPolicyAtCommit = native->state == selected && native->lastDesired &&
                native->lastDesired->globalGuardEnabled && !native->lastDesired->inverseMode;
        };
        expect(guard.setInversePolicy(false, {}) && sawClosedOldPolicyAtCommit && native->state &&
            native->state->globalGuardEnabled && !native->state->inverseMode && native->removalScopes.empty(),
            "authenticated last-selector Off failed or used a remove-then-arm gap");
    }
    auto inherited = std::make_shared<FakeWfpNativeApi>();
    inherited->state = makeWindowsWfpGuardDesiredState({}, {}, false, true, prefixes);
    inherited->persistentLifetime = true;
    const auto before = inherited->state;
    const auto ordinary = makeWindowsWfpGuardDesiredState({}, {}, true);
    inherited->failReconcile = true;
    expect(!inherited->reconcileAuthorizedSelectorPolicyAtomically(*ordinary) && inherited->state == before,
        "failed inherited selector replacement did not roll back exact Q");
    inherited->failReconcile = false;
    expect(inherited->reconcileAuthorizedSelectorPolicyAtomically(*ordinary) && inherited->state &&
        inherited->state->globalGuardEnabled && !inherited->state->inverseMode && !inherited->persistentLifetime,
        "authenticated inherited Q replacement could not publish dynamic Normal global policy");
    inherited->endSessionWithoutGuardDestructor();
    expect(!inherited->state, "hard crash after inherited Normal selector Off stranded a persistent global BLOCK");
}

void authenticatedBootstrapSelectorOffAtomicallyRestoresRequestedGlobalGuard()
{
    using namespace devour::agent;
    for (const auto appMode : {SplitTunnelMode::Off, SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        auto native = std::make_shared<FakeWfpNativeApi>();
        const std::vector<WireGuardIpPrefix> prefixes{{ipv4(203U, 0U, 113U, 9U), 32U}};
        const std::vector<std::vector<std::uint8_t>> apps = appMode == SplitTunnelMode::Off
            ? std::vector<std::vector<std::uint8_t>>{} : std::vector<std::vector<std::uint8_t>>{{'s', 'e', 'l'}};
        native->state = makeWindowsWfpGuardDesiredState({}, {}, false, true, prefixes, appMode, apps);
        // The old Q is durable, but the newly constructed native API has no
        // requested lifetime after the first bootstrap journal read failed.
        native->persistentLifetime = false;
        WindowsWireGuardWfpLeakGuard guard(native);
        beginWindowsBootstrapProtectionRestore(guard, false);
        bool sawRequestedGlobalAtOnlyCommit = false;
        native->beforeReconcileCommit = [&] {
            sawRequestedGlobalAtOnlyCommit = native->lastDesired && native->lastDesired->globalGuardEnabled &&
                !native->lastDesired->inverseMode && native->state && native->state->inverseMode &&
                native->persistentLifetime;
        };
        expect(restoreWindowsBootstrapSelectivePolicy(guard, true, true, [&] {
            return guard.setApplicationPolicy(SplitTunnelMode::Off, {}) && guard.setInversePolicy(false, {});
        }) && sawRequestedGlobalAtOnlyCommit && native->reconcileCalls == 1U && native->removalScopes.empty() &&
            native->state && native->state->globalGuardEnabled && !native->state->inverseMode &&
            !native->observeOwnedBlocksAbsent(),
            "fresh authenticated requested bootstrap Off restore opened Q without atomic global replacement");
        native->endSessionWithoutGuardDestructor();
        expect(native->state && native->state->globalGuardEnabled && !native->observeOwnedBlocksAbsent(),
            "crash immediately after authenticated Strict Q-to-global commit removed a dynamic global BLOCK");
    }
    auto native = std::make_shared<FakeWfpNativeApi>();
    native->state = makeWindowsWfpGuardDesiredState({}, {}, false, true,
        std::vector<WireGuardIpPrefix>{{ipv4(203U, 0U, 113U, 9U), 32U}});
    WindowsWireGuardWfpLeakGuard guard(native);
    beginWindowsBootstrapProtectionRestore(guard, false);
    native->failPersistence = true;
    bool attemptedSelectorPublication = false;
    expect(!restoreWindowsBootstrapSelectivePolicy(guard, true, true, [&] {
        attemptedSelectorPublication = true; return guard.setInversePolicy(false, {});
    }) && !attemptedSelectorPublication && native->reconcileCalls == 0U &&
        native->state && native->state->inverseMode && !native->observeOwnedBlocksAbsent(),
        "failed Strict lifetime intent replaced durable selected protection with a dynamic global BLOCK");
}

void admittedStartReadbackFailureKeepsSelectiveIntentThroughModeRecovery()
{
    using namespace devour::agent;
    for (const int mode : {0, 1, 2}) {
        auto native = std::make_shared<FakeWfpNativeApi>();
        WindowsWireGuardWfpLeakGuard guard(native);
        const std::vector<WireGuardIpPrefix> prefixes{{ipv4(203U, 0U, 113U, 9U), 32U}};
        expect(guard.setInversePolicy(true, prefixes), "admitted Start selector fixture");
        guard.interruptBlockingOpenOnly();
        expect(guard.setBlockingEnabled(false) && guard.resetBlockingInterruptionAfterCleanup(),
            "admitted Start previous Stop cleanup");
        native->failObservation = true;
        expect(!guard.beginConnectionProtection(), "unavailable selected readback was accepted");
        native->failObservation = false;
        native->removalScopes.clear();
        expect(guard.setBlockingEnabled(mode != 0) && guard.setProtectionPersistence(mode == 2) &&
            guard.armAndObserveGlobalGuard() && guard.releaseFailedNormalPolicy() &&
            guard.observeInverseProtection() && !native->observeOwnedBlocksAbsent() &&
            native->removalScopes.empty(),
            "failed admitted Start revived previous Stop authority and mode/recovery swept requested selectors");
    }
}

void bootstrapOpenPreservesInheritedSelectorsUntilAuthenticatedRestoreOrStop()
{
    using namespace devour::agent;
    for (const auto appMode : {SplitTunnelMode::Off, SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        auto native = std::make_shared<FakeWfpNativeApi>();
        const std::vector<WireGuardIpPrefix> prefixes{{ipv4(203U, 0U, 113U, 9U), 32U}, {ipv6(), 128U}};
        const std::vector<std::vector<std::uint8_t>> apps = appMode == SplitTunnelMode::Off
            ? std::vector<std::vector<std::uint8_t>>{} : std::vector<std::vector<std::uint8_t>>{{'s', 'e', 'l'}};
        native->state = makeWindowsWfpGuardDesiredState({}, {}, false, true, prefixes, appMode, apps);
        expect(native->state.has_value(), "bootstrap selected native fixture");
        native->state->filters.push_back({.role = WindowsWfpGuardFilterRole::BlockIpv4, .action = WindowsWfpGuardAction::Block});
        native->state->globalGuardEnabled = true;
        native->persistentLifetime = true;
        WindowsWireGuardWfpLeakGuard guard(native);
        beginWindowsBootstrapProtectionRestore(guard, false);
        expect(guard.setBlockingEnabled(false) && guard.setProtectionPersistence(false) && guard.releaseFailedNormalPolicy() &&
            guard.disableGlobalGuard() && guard.releaseLanPolicy(), "bootstrap global-only cleanup refused");
        expect(!restoreWindowsBootstrapSelectivePolicy(guard, [] { return false; }) &&
            !guard.beginConnectionProtection() && !guard.setBlockingEnabled(true) &&
            !guard.deferUnconfirmedOpenPolicyInspection(),
            "refused selector record permitted a replacement connection before authentication");
        expect(!native->observeOwnedBlocksAbsent() &&
            std::ranges::all_of(native->removalScopes, [](const bool full) { return !full; }) &&
            guard.observeProtectionPolicy() == WindowsWfpProtectionObservation::Protected,
            "bootstrap open or refused inverse restore released selected BLOCK or advertised Open");
        native->endSessionWithoutGuardDestructor();
        expect(native->state.has_value() && !native->observeOwnedBlocksAbsent(),
            "a second crash lost retained selective protection during refused restore");
        const std::vector<std::string> executables = appMode == SplitTunnelMode::Off
            ? std::vector<std::string>{} : std::vector<std::string>{"C:\\Apps\\Selected.exe"};
        expect(restoreWindowsBootstrapSelectivePolicy(guard, [&] {
            return guard.setApplicationPolicy(appMode, executables) && guard.setInversePolicy(true, prefixes);
        }) && guard.beginConnectionProtection() && guard.setBlockingEnabled(false) && guard.observeInverseProtection(),
            "recovered selector authority could not admit the next protected connection");
        guard.interruptBlockingOpenOnly();
        expect(guard.setBlockingEnabled(false) && native->observeOwnedBlocksAbsent(),
            "owner Stop did not override bootstrap selective retention");
    }
}

void committedSelectorsSurviveReadbackFailureAndOrdinaryOpenRecoveryUntilStop()
{
    using namespace devour::agent;
    const std::vector<WireGuardIpPrefix> prefixes{{ipv4(203U, 0U, 113U, 9U), 32U}};
    for (const auto appMode : {SplitTunnelMode::Off, SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        auto native = std::make_shared<FakeWfpNativeApi>();
        WindowsWireGuardWfpLeakGuard guard(native);
        const std::vector<std::string> apps = appMode == SplitTunnelMode::Off
            ? std::vector<std::string>{} : std::vector<std::string>{"C:\\Apps\\Selected.exe"};
        expect(guard.setBlockingEnabled(false) && guard.setApplicationPolicy(appMode, apps), "failed-selector readback fixture");
        native->failObservation = true;
        expect(!guard.setInversePolicy(appMode == SplitTunnelMode::Off,
            appMode == SplitTunnelMode::Off ? prefixes : std::vector<WireGuardIpPrefix>{}) &&
            native->state && std::ranges::any_of(native->state->filters, [](const auto& filter) {
                return filter.action == WindowsWfpGuardAction::Block;
            }), "selector transaction did not commit Q before unavailable readback");
        native->failObservation = false;
        native->removalScopes.clear();
        expect(guard.setBlockingEnabled(false) && guard.setProtectionPersistence(false) &&
            guard.releaseFailedNormalPolicy() && guard.disableGlobalGuard() && guard.releaseLanPolicy() &&
            guard.observeInverseProtection() && !native->observeOwnedBlocksAbsent() && native->removalScopes.empty(),
            "ordinary NoBlocking recovery erased committed Q after selector readback failure");
        guard.stopConnectionProtection();
        expect(guard.setBlockingEnabled(false) && native->observeOwnedBlocksAbsent(),
            "explicit Stop could not release selectors whose initial readback failed");
    }
    // A wrapper cache may also be missing after a native post-commit failure
    // or crash. Every ordinary open actuator still has global-only authority.
    auto inherited = std::make_shared<FakeWfpNativeApi>();
    inherited->state = makeWindowsWfpGuardDesiredState({}, {}, false, true, prefixes);
    inherited->persistentLifetime = true;
    WindowsWireGuardWfpLeakGuard unknown(inherited);
    expect(unknown.setBlockingEnabled(false) && unknown.releaseFailedNormalPolicy() &&
        unknown.disableGlobalGuard() && unknown.releaseLanPolicy() && !inherited->observeOwnedBlocksAbsent() &&
        inherited->removeOwnedPolicyCalls == 0U && inherited->disableCalls == 0U &&
        std::ranges::all_of(inherited->removalScopes, [](const bool full) { return !full; }),
        "ordinary open without selector cache removed inherited Q");
    const auto beforePrepare = inherited->state;
    const auto preparations = inherited->openPreparationCalls;
    expect(!unknown.installAgentManagedEndpointOnly(7U, ipv4Endpoint()) && inherited->state == beforePrepare &&
        inherited->openPreparationCalls == preparations + 1U && !inherited->observeOwnedBlocksAbsent(),
        "global-only metadata prepare erased unknown Q or falsely proved managed policy ready");
    unknown.stopConnectionProtection();
    expect(unknown.setBlockingEnabled(false) && inherited->observeOwnedBlocksAbsent(),
        "terminal Stop failed to authorize full inherited selector release");
}

void unreadableBootstrapAuthorityFreezesEveryNativePolicyEffectUntilAuthenticatedRecoveryOrStop()
{
    using namespace devour::agent;
    const std::vector<WireGuardIpPrefix> prefixes{{ipv4(203U, 0U, 113U, 9U), 32U}, {ipv6(), 128U}};
    for (const bool selected : {false, true}) {
        auto native = std::make_shared<FakeWfpNativeApi>();
        native->state = makeWindowsWfpGuardDesiredState({}, {}, !selected, selected, selected ? prefixes : std::vector<WireGuardIpPrefix>{});
        native->persistentLifetime = true;
        WindowsWireGuardWfpLeakGuard guard(native);
        beginWindowsBootstrapProtectionRestore(guard, false);
        guard.deferBootstrapAuthorityReconciliation(true);
        const auto before = native->state;
        const auto publications = native->reconcileCalls;
        const auto removals = native->removeOwnedBlocksCalls;
        const auto observations = native->policyObservationCalls;
        bool independentReleaseCalled = false;
        expect(!guard.setBlockingEnabled(false) && !guard.setBlockingEnabled(true) &&
            !guard.setProtectionPersistence(false) && !guard.setProtectionPersistence(true) &&
            !guard.setBootstrapGlobalProtectionRequested(false, false) &&
            !guard.setInversePolicy(false, {}) && !guard.setInversePolicy(true, prefixes) &&
            !guard.setApplicationPolicy(SplitTunnelMode::Off, {}) && !guard.beginConnectionProtection() &&
            !guard.remove(7U) && !guard.disableGlobalGuard() && !guard.releaseFailedNormalPolicy() &&
            !guard.releaseLanPolicy() && !guard.armAndObserveGlobalGuard() &&
            !guard.setDirectLanChoice(std::nullopt) && !guard.deferUnconfirmedOpenPolicyInspection() &&
            !guard.retryDeferredOpenPolicyInspection([&] { independentReleaseCalled = true; return true; }),
            "unreadable bootstrap authority authorized ordinary arm/release/cleanup");
        expect(guard.observeProtectionPolicy() == WindowsWfpProtectionObservation::Unknown &&
            native->authorityReconciliationDeferred && native->policyObservationCalls == observations &&
            native->state == before && native->persistentLifetime && native->reconcileCalls == publications &&
            native->removeOwnedBlocksCalls == removals && native->disableCalls == 0U &&
            native->directLanCalls == 0U && !independentReleaseCalled,
            "bootstrap runtime unwind changed native policy while authority was unreadable");
        guard.deferBootstrapAuthorityReconciliation(false);
        expect(!native->authorityReconciliationDeferred && restoreWindowsBootstrapSelectivePolicy(guard, [&] {
            return guard.setApplicationPolicy(SplitTunnelMode::Off, {}) && guard.setInversePolicy(selected, selected ? prefixes : std::vector<WireGuardIpPrefix>{});
        }), "authenticated bootstrap recovery did not clear policy suspension");
        guard.deferBootstrapAuthorityReconciliation(true);
        guard.stopConnectionProtection();
        expect(guard.setBlockingEnabled(false) && native->observeOwnedBlocksAbsent(),
            "explicit terminal Stop could not override unreadable bootstrap authority");
    }
}

void bootstrapPendingRestoreCannotOpenStrictGlobalProtection()
{
    using namespace devour::agent;
    auto native = std::make_shared<FakeWfpNativeApi>();
    native->state = makeWindowsWfpGuardDesiredState({}, {}, true);
    native->persistentLifetime = true;
    WindowsWireGuardWfpLeakGuard guard(native);
    beginWindowsBootstrapProtectionRestore(guard, false);
    expect(!guard.releaseFailedNormalPolicy() && !guard.disableGlobalGuard() && !guard.releaseLanPolicy() &&
        !guard.setProtectionPersistence(true) && !guard.setProtectionPersistence(false) &&
        native->removalScopes.empty() && native->state->globalGuardEnabled,
        "pending selector restore cleanup opened retained Strict global BLOCK");
    expect(restoreWindowsBootstrapSelectivePolicy(guard, [&] {
        return guard.setApplicationPolicy(SplitTunnelMode::Off, {}) && guard.setInversePolicy(false, {});
    }) && native->state && native->state->globalGuardEnabled,
        "authenticated Off selector restore dropped retained Strict global BLOCK");
    beginWindowsBootstrapProtectionRestore(guard, true);
    expect(guard.setBlockingEnabled(false) && native->observeOwnedBlocksAbsent(),
        "authenticated bootstrap Stop failed full native release");
}

void failedOwnerFullSweepRetriesAllSelectiveRolesBeforeOpenAndReset()
{
    using devour::agent::SplitTunnelMode;
    using Observation = devour::agent::WindowsWfpProtectionObservation;
    for (const int mode : {0, 1, 2}) { // NoBlocking, Normal, Strict lifetime.
        for (const auto appMode : {SplitTunnelMode::Off, SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
            auto native = std::make_shared<FakeWfpNativeApi>();
            WindowsWireGuardWfpLeakGuard guard(native);
            expect(guard.setBlockingEnabled(mode != 0) && guard.setProtectionPersistence(mode == 2),
                "failed full Stop sweep mode fixture");
            const std::vector<std::string> apps = appMode == SplitTunnelMode::Off
                ? std::vector<std::string>{} : std::vector<std::string>{"C:\\Apps\\Selected.exe"};
            const std::vector<WireGuardIpPrefix> prefixes{{ipv4(203U, 0U, 113U, 9U), 32U}, {ipv6(), 128U}};
            expect(guard.setApplicationPolicy(appMode, apps) && guard.setInversePolicy(true, prefixes) &&
                guard.releaseFailedNormalPolicy() && guard.observeProtectionPolicy() == Observation::Protected,
                "ordinary failure cleanup lost selective BLOCK before Stop");
            native->removalScopes.clear();
            native->observationScopes.clear();
            guard.interruptBlockingOpenOnly();
            native->ownerReleaseFailuresRemaining = 1U;
            expect(!native->removeOwnedBlocksForOwnerRelease() && native->ownerReleaseSweeps == 1U &&
                !native->observeOwnedBlocksAbsent() && guard.observeProtectionPolicy() == Observation::Protected &&
                !guard.resetBlockingInterruptionAfterCleanup(),
                "failed first full Stop sweep published Open or reset with retained selective BLOCKs");
            // The coordinator's background cleanup goes through the ordinary
            // wrapper entry points after an independent sweep failure. Their
            // full-open scope must match the independent owner-release sweep.
            expect(guard.setBlockingEnabled(false) && guard.releaseFailedNormalPolicy() &&
                !native->removalScopes.empty() &&
                std::ranges::all_of(native->removalScopes, [](const bool full) { return full; }) &&
                std::ranges::all_of(native->observationScopes, [](const bool full) { return full; }) &&
                native->observeOwnedBlocksAbsent() && guard.observeProtectionPolicy() == Observation::OwnedOpen &&
                guard.resetBlockingInterruptionAfterCleanup(),
                "Stop cleanup retry preserved selected BLOCK or accepted a partial open/reset proof");
            const auto publications = native->blockPublications;
            expect(guard.armAndObserveGlobalGuard() && guard.setInversePolicy(true, prefixes) &&
                native->blockPublications == publications && guard.observeProtectionPolicy() == Observation::OwnedOpen,
                "completed Stop rearmed the same connection after a failed full sweep");
            expect(guard.beginConnectionProtection() && guard.setBlockingEnabled(mode != 0) &&
                guard.observeProtectionPolicy() == Observation::Protected,
                "new accepted Start could not restore selective protection after full Stop retry");
        }
    }
}

void coexistencePublicationPreservesBlocksOnAtomicReplacementFailure()
{
    struct Publication final : devour::agent::IWindowsWfpCoexistencePublication {
        bool blocked{true};
        bool failRelease{false};
        bool failPublish{false};
        bool attemptedWhileBlocked{false};
        std::vector<std::string> calls;
        bool releaseOwnedBlocks() noexcept override
        {
            calls.push_back("release");
            if (failRelease) return false;
            blocked = false;
            return true;
        }
        bool publishPermits() noexcept override
        {
            calls.push_back("publish");
            attemptedWhileBlocked = blocked;
            return !failPublish;
        }
    } normal;
    expect(devour::agent::publishWindowsWfpCoexistencePermits(normal) &&
        normal.calls == std::vector<std::string>{"publish"} &&
        normal.blocked && normal.attemptedWhileBlocked,
        "verified coexistence replacement opened Normal/Strict blocking");

    Publication failedPublication;
    failedPublication.failPublish = true;
    expect(!devour::agent::publishWindowsWfpCoexistencePermits(failedPublication) &&
        failedPublication.calls == std::vector<std::string>{"publish"} &&
        failedPublication.blocked && failedPublication.attemptedWhileBlocked,
        "transient coexistence publication failure removed existing blocking");

    Publication failedRelease;
    failedRelease.failRelease = true;
    expect(devour::agent::publishWindowsWfpCoexistencePermits(failedRelease) &&
        failedRelease.calls == std::vector<std::string>{"publish"} && failedRelease.blocked,
        "ordinary permit publication attempted to remove BLOCKs");
    using Error = devour::agent::WindowsForeignVpnInventoryError;
    for (const auto error : {Error::None, Error::Unavailable, Error::OwnedIdentityUnavailable})
        expect(!devour::agent::windowsWfpCoexistenceFailureRequiresOpen(error),
            "transient inventory failure authorized an Internet-open policy");
    for (const auto error : {Error::ForeignFullTunnel, Error::UnsupportedTransport, Error::UntrustedTransport})
        expect(devour::agent::windowsWfpCoexistenceFailureRequiresOpen(error) &&
            !devour::agent::windowsWfpCoexistenceFailureRequiresOpen(error, true) &&
            !devour::agent::windowsWfpCoexistenceFailureRequiresOpen(error, false, true) &&
            !devour::agent::windowsWfpCoexistenceFailureRequiresOpen(error, true, true),
            "coexistence failure opened Strict/retained protection or changed ordinary Normal R2 behavior");
}

void normalProtectionRearmsAfterForeignTunnelFlaps()
{
    using namespace devour::agent;
    using Error = WindowsForeignVpnInventoryError;
    struct Native final : IWindowsWfpCoexistenceTestApi {
        Error inventory{Error::None};
        std::optional<Error> nextInventory;
        std::optional<WindowsWfpGuardDesiredState> installed;
        unsigned releaseCount{0U};
        unsigned publishCount{0U};
        bool failPublish{false};

        Error refreshCoexistence(const WindowsWfpGuardDesiredState&) noexcept override
        {
            const auto observed = inventory;
            if (nextInventory) { inventory = *nextInventory; nextInventory.reset(); }
            return observed;
        }
        bool releaseGlobalBlocks() noexcept override { ++releaseCount; installed.reset(); return true; }
        bool applyProjection(const WindowsWfpGuardDesiredState& desired) noexcept override
        {
            ++publishCount;
            if (failPublish) return false;
            installed = desired;
            return true;
        }
        WindowsWfpOwnedBlockObservation observeOwnedBlockDebt() noexcept override
        {
            return installed && windowsWfpGuardNeedsLifetimeBarrier(*installed)
                ? WindowsWfpOwnedBlockObservation::Present : WindowsWfpOwnedBlockObservation::Absent;
        }
    };
    const auto native = std::make_shared<Native>();
    WindowsSystemWfpNativeApi guard(native);
    const auto desired = *stateFor({{7U, ipv4Endpoint()}});
    expect(guard.reconcileAtomically(desired) && native->installed == desired,
        "owner's original Normal policy was not published");

    for (unsigned flap = 1U; flap <= 2U; ++flap) {
        native->inventory = Error::ForeignFullTunnel;
        guard.refreshIsolatedCoexistence();
        expect(!native->installed && guard.protectionConflictReason() == "foreign_vpn_full_tunnel",
            "Normal did not open for the confirmed foreign full tunnel");
        guard.refreshIsolatedCoexistence();
        expect(native->releaseCount == flap, "steady foreign tunnel repeated the verified BLOCK sweep");
        native->inventory = Error::Unavailable;
        expect(guard.observeExactlyState(desired) == WindowsWfpPolicyObservation::Mismatch && !native->installed,
            "an unavailable inventory rearmed Normal protection or allowed stale exact health proof");
        native->inventory = Error::None;
        guard.refreshIsolatedCoexistence();
        expect(native->installed == desired && guard.protectionConflictReason().empty(),
            "clear-route notification did not rearm the exact owner policy");
        guard.refreshIsolatedCoexistence();
        expect(native->releaseCount == flap && native->publishCount == 1U + flap,
            "stable notification repeated a Normal drop or rearm");
    }

    native->inventory = Error::ForeignFullTunnel;
    guard.refreshIsolatedCoexistence();
    native->inventory = Error::None;
    native->nextInventory = Error::ForeignFullTunnel;
    guard.refreshIsolatedCoexistence();
    expect(!native->installed && guard.protectionConflictReason() == "foreign_vpn_full_tunnel",
        "foreign route flapping between observation and publication rearmed Normal protection");
    native->inventory = Error::None;
    native->failPublish = true;
    expect(guard.observeExactlyState(desired) == WindowsWfpPolicyObservation::Mismatch && !native->installed,
        "failed Normal rearm looked protected");
    native->failPublish = false;
    guard.refreshIsolatedCoexistence();
    expect(native->installed == desired, "Normal did not retry an unsuccessful rearm");

    native->inventory = Error::ForeignFullTunnel;
    guard.refreshIsolatedCoexistence();
    guard.interruptBlockingOpenOnly();
    native->inventory = Error::None;
    const auto publicationsAtStop = native->publishCount;
    guard.refreshIsolatedCoexistence();
    expect(guard.retireAndResetStoppedOwnerReleaseAfterCleanup(), "Stop could not retire a suspended policy");
    guard.refreshIsolatedCoexistence();
    expect(!native->installed && native->publishCount == publicationsAtStop,
        "foreign route withdrawal resurrected a stopped owner policy");
    expect(guard.reconcileAtomically(desired) && native->installed == desired,
        "new owner authorization could not publish after Stop");

    native->inventory = Error::ForeignFullTunnel;
    guard.refreshIsolatedCoexistence();
    const auto publicationsAtOff = native->publishCount;
    expect(guard.setSessionOnlyPolicyLifetime(true), "could not switch a suspended Normal lifetime to NoBlocking");
    native->inventory = Error::None;
    guard.refreshIsolatedCoexistence();
    expect(!native->installed && native->publishCount == publicationsAtOff,
        "foreign route withdrawal resurrected Normal protection after NoBlocking");

    const auto strictNative = std::make_shared<Native>();
    WindowsSystemWfpNativeApi strictGuard(strictNative);
    expect(strictGuard.setProtectionPersistence(true) && strictGuard.reconcileAtomically(desired),
        "Strict did not publish its original policy");
    strictNative->inventory = Error::ForeignFullTunnel;
    strictGuard.refreshIsolatedCoexistence();
    expect(strictNative->installed == desired && strictNative->releaseCount == 0U,
        "Normal coexistence recovery opened Strict protection");
}

void coexistenceNativePublicationUsesValidWeightsAndExactFailureDetails()
{
    using namespace devour::agent;
    struct Bfe final : IWindowsWfpCoexistenceFilterApi {
        std::uint32_t calls{0U};
        std::uint32_t rejectOrdinal{UINT32_MAX};
        bool legacyProjection{false};
        bool throwAllocation{false};
        bool throwUnexpected{false};
        std::vector<std::uint8_t> expectedApp;
        DWORD addFilter(HANDLE, const FWPM_FILTER0& filter, PSECURITY_DESCRIPTOR) override
        {
            const auto ordinal = calls++;
            if (throwAllocation) throw std::bad_alloc();
            if (throwUnexpected) throw std::runtime_error("injected replace exception");
            // Reproduce the incoming production conversion, including the
            // exact native rejection, rather than accepting model weights.
            const auto weightType = legacyProjection && ordinal < 10U ? FWP_UINT8 : filter.weight.type;
            const auto byteWeight = legacyProjection && ordinal < 10U ? 16U
                : (filter.weight.type == FWP_UINT8 ? filter.weight.uint8 : 0U);
            if (weightType == FWP_UINT8 && byteWeight > 15U) return static_cast<DWORD>(FWP_E_INVALID_WEIGHT);
            expect(filter.flags == FWPM_FILTER_FLAG_NONE && filter.providerKey &&
                IsEqualGUID(filter.layerKey, FWPM_LAYER_ALE_AUTH_CONNECT_V4), "coexistence native lifetime or ALE layer changed");
            if (ordinal >= 10U) {
                expect(filter.weight.type == FWP_UINT8 && filter.weight.uint8 == 12U &&
                    filter.numFilterConditions == (ordinal == 10U ? 5U : 8U), "D-drive endpoint native condition shape changed");
                const auto conditions = std::span(filter.filterCondition, filter.numFilterConditions);
                const auto app = std::ranges::find_if(conditions,
                    [](const auto& condition) { return IsEqualGUID(condition.fieldKey, FWPM_CONDITION_ALE_APP_ID); });
                expect(app != conditions.end() &&
                    app->conditionValue.type == FWP_BYTE_BLOB_TYPE && app->conditionValue.byteBlob &&
                    std::ranges::equal(expectedApp, std::span(app->conditionValue.byteBlob->data,
                        app->conditionValue.byteBlob->size)), "D-drive ALE app-id did not reach production BFE wrapper exactly");
            }
            return ordinal == rejectOrdinal ? static_cast<DWORD>(FWP_E_TYPE_MISMATCH) : ERROR_SUCCESS;
        }
    } bfe;
    WindowsForeignVpnInventory inventory;
    WindowsForeignSplitVpn vpn;
    vpn.interfaceLuid = 8U;
    vpn.openVpn = true;
    vpn.lanOnly = true;
    for (std::uint8_t i = 0U; i < 5U; ++i) vpn.routes.push_back({ipv4(10U, i, 0U, 0U), 16U});
    const std::filesystem::path image = LR"(D:\Program Files\OpenVPN\bin\openvpn.exe)";
    vpn.outerTransports.push_back({1U, {ipv4(212U, 164U, 73U, 42U), 4000U}, 6U,
        WindowsForeignVpnTransportProof::SignedOpenVpnEndpoint, image});
    inventory.splitVpns.push_back(vpn);
    inventory.underlayLuids.push_back(1U);
    // A binary ALE identity is opaque to the wrapper, including a D: volume.
    const std::wstring appPath = LR"(\device\harddiskvolume4\program files\openvpn\bin\openvpn.exe)";
    const auto* appBytes = reinterpret_cast<const std::uint8_t*>(appPath.c_str());
    bfe.expectedApp.assign(appBytes, appBytes + (appPath.size() + 1U) * sizeof(wchar_t));
    const std::vector<WindowsWfpForeignApplication> applications{{image, bfe.expectedApp,
        WindowsOpenVpnImageProof::SignedEndpointPinned}};
    const std::vector<std::uint8_t> system{'s'};
    const auto permits = makeWindowsWfpForeignSplitPermits(inventory, system, applications);
    expect(permits && permits->size() == 12U, "live BFE regression must contain all ten LAN and two endpoint permits");
    struct Publication final : IWindowsWfpCoexistencePublication {
        Bfe& bfe;
        const std::vector<WindowsWfpGuardFilter>& filters;
        WindowsWfpCoexistencePublicationDetail detail;
        GUID provider{}, subLayer{}, key{};
        Publication(Bfe& native, const std::vector<WindowsWfpGuardFilter>& values) : bfe(native), filters(values) {}
        bool releaseOwnedBlocks() noexcept override { return false; }
        bool publishPermits() noexcept override
        {
            for (std::size_t i = 0U; i < filters.size(); ++i)
                if (!addWindowsWfpCoexistenceFilter(bfe, nullptr, nullptr, filters[i], provider, subLayer,
                        key, static_cast<std::uint32_t>(i), detail)) return false;
            return true;
        }
    } publication(bfe, *permits);
    windowsManagedAwgDiagnosticReset();
    bfe.legacyProjection = true;
    expect(!publishWindowsWfpCoexistencePermits(publication) && publication.detail.operation == 2102U &&
        publication.detail.status == static_cast<DWORD>(FWP_E_INVALID_WEIGHT) &&
        publication.detail.filterOrdinal == 0U && publication.detail.role == 0U && publication.detail.conditionCount == 2U,
        "incoming LAN16 BFE rejection lost its exact native status/ordinal/role/conditions");
    bfe.legacyProjection = false; bfe.calls = 0U;
    expect(publishWindowsWfpCoexistencePermits(publication) && bfe.calls == 12U,
        "production projection still fails BFE weight validation on the live signed D-drive OpenVPN fixture");
    bfe.calls = 0U; bfe.rejectOrdinal = 11U;
    const std::uint32_t responseMask = (1U << static_cast<unsigned>(WindowsWfpGuardConditionKind::NextHopInterfaceEmpty)) |
        (1U << static_cast<unsigned>(WindowsWfpGuardConditionKind::RemoteAddress)) |
        (1U << static_cast<unsigned>(WindowsWfpGuardConditionKind::IpProtocol)) |
        (1U << static_cast<unsigned>(WindowsWfpGuardConditionKind::RemotePort)) |
        (1U << static_cast<unsigned>(WindowsWfpGuardConditionKind::ApplicationId)) |
        (1U << static_cast<unsigned>(WindowsWfpGuardConditionKind::LocalInterface)) |
        (1U << static_cast<unsigned>(WindowsWfpGuardConditionKind::ArrivalInterface)) |
        (1U << static_cast<unsigned>(WindowsWfpGuardConditionKind::Flags));
    expect(!publishWindowsWfpCoexistencePermits(publication) && publication.detail.operation == 2102U &&
        publication.detail.status == static_cast<DWORD>(FWP_E_TYPE_MISMATCH) && publication.detail.filterOrdinal == 11U &&
        publication.detail.role == 2U && publication.detail.conditionKinds == responseMask && publication.detail.conditionCount == 8U,
        "endpoint BFE failure lost its complete response condition set outside a managed diagnostic scope");
    expect(publication.detail.applicationIdBytes == bfe.expectedApp.size() &&
        std::ranges::any_of(publication.detail.conditionDigest, [](const auto word) { return word != 0U; }),
        "failed endpoint lost its opaque ALE byte count or complete ordered condition fingerprint");
    const auto endpointDigest = publication.detail.conditionDigest;
    auto modified = permits->at(11U);
    const auto appCondition = std::ranges::find_if(modified.conditions,
        [](const auto& value) { return value.kind == WindowsWfpGuardConditionKind::ApplicationId; });
    appCondition->applicationId.front() ^= 1U;
    WindowsWfpCoexistencePublicationDetail modifiedDetail;
    bfe.throwUnexpected = true;
    expect(!addWindowsWfpCoexistenceFilter(bfe, nullptr, nullptr, modified, publication.provider,
        publication.subLayer, publication.key, 11U, modifiedDetail) && modifiedDetail.conditionDigest != endpointDigest,
        "condition fingerprint failed to identify a different same-sized ALE blob");
    bfe.throwUnexpected = false;
    expect(windowsManagedAwgDiagnosticDetail().step == WindowsManagedAwgDiagnosticStep::None,
        "regression accidentally relies on an active managed-start diagnostic scope");
    bfe.calls = 0U; bfe.rejectOrdinal = UINT32_MAX; bfe.throwAllocation = true;
    expect(!publishWindowsWfpCoexistencePermits(publication) && publication.detail.operation == 2098U &&
        publication.detail.status == ERROR_NOT_ENOUGH_MEMORY && publication.detail.filterOrdinal == 0U,
        "allocation exception escaped or lost its publication context");
    bfe.throwAllocation = false; bfe.throwUnexpected = true;
    expect(!publishWindowsWfpCoexistencePermits(publication) && publication.detail.operation == 2099U &&
        publication.detail.status == ERROR_UNHANDLED_EXCEPTION && publication.detail.conditionCount == 2U,
        "replace exception escaped or became a zero-detail native failure");
    std::uint64_t previous{};
    for (const auto priority : {13U, 14U, 15U, 16U, 17U}) {
        auto filter = permits->front(); filter.weight = static_cast<std::uint8_t>(priority);
        expect(detail::visitWindowsWfpGuardFilterProjection(filter, [&](const FWPM_FILTER0& native) {
            const auto minimum = native.weight.type == FWP_UINT64 ? *native.weight.uint64
                : (static_cast<std::uint64_t>(native.weight.uint8) << 60U);
            const auto maximum = native.weight.type == FWP_UINT64 ? minimum : minimum + ((UINT64{1U} << 60U) - 1U);
            expect(minimum > previous && maximum < UINT64_MAX,
                "explicit weight slots overlap an existing lower range or pinned-engine maximum");
            previous = maximum;
            return true;
        }), "native priority projection failed");
    }
}

void foreignSplitPermitsPreservePayloadAndTransportWithoutUserLeaks()
{
    using devour::agent::WindowsForeignSplitVpn;
    using devour::agent::WindowsForeignVpnInventory;
    using devour::agent::makeWindowsWfpForeignSplitPermits;
    const std::vector<std::uint8_t> system{
        0x53U,0U,0x79U,0U,0x73U,0U,0x74U,0U,0x65U,0U,0x6dU,0U,0U,0U};
    const std::vector<devour::agent::WindowsWfpForeignApplication> openVpnApps{
        {L"C:\\Program Files\\OpenVPN\\bin\\openvpn.exe", {'o','p','e','n','v','p','n'}},
        {L"C:\\Program Files (x86)\\OpenVPN\\bin\\openvpn.exe", {'o','t','h','e','r'}}};
    const std::vector<std::uint8_t> userApp{'u','s','e','r'}, dnsService{'s','v','c','h','o','s','t'};
    WindowsForeignVpnInventory inventory{
        .splitVpns = {{.interfaceLuid = 8U, .routes = {{ipv4(10U,40U,0U,0U),16U}}, .kernelWireGuard = true},
                     {.interfaceLuid = 9U, .routes = {{ipv4(172U,20U,0U,0U),16U}}, .openVpn = true}},
        .underlayLuids = {1U}};
    using Proof = devour::agent::WindowsForeignVpnTransportProof;
    inventory.splitVpns[0].outerTransports = {
        {1U,{ipv4(203U,0U,113U,8U),51820U},17U,Proof::WireGuardPeer},
        {1U,{ipv6(),51820U},17U,Proof::WireGuardPeer}};
    inventory.splitVpns[1].outerTransports = {
        {1U,{ipv4(203U,0U,113U,8U),1194U},6U,Proof::OpenVpnEstablishedTcp,openVpnApps.front().executablePath},
        {1U,{ipv6(),1194U},6U,Proof::OpenVpnEstablishedTcp,openVpnApps.front().executablePath}};
    const auto permits = makeWindowsWfpForeignSplitPermits(inventory, system, openVpnApps);
    expect(permits && permits->size() == 12U, "split VPN initial/response transport permits were incomplete");
    auto desired = *stateFor({{7U, ipv4Endpoint()}});
    const auto persistedBefore = desired;
    desired.filters.insert(desired.filters.end(), permits->begin(), permits->end());
    expect(classify(desired, 8U, ipv4(10U,40U,3U,4U)) == WindowsWfpGuardAction::Permit &&
        classify(desired, 9U, ipv4(172U,20U,3U,4U)) == WindowsWfpGuardAction::Permit &&
        classify(desired, 1U, ipv4(10U,40U,3U,4U)) == WindowsWfpGuardAction::Block &&
        classify(desired, 8U, ipv4(8U,8U,8U,8U)) == WindowsWfpGuardAction::Block &&
        classify(desired, 9U, ipv4(10U,40U,3U,4U)) == WindowsWfpGuardAction::Block,
        "foreign payload permit escaped its exact interface and split destination");
    for (const auto remote : {ipv4(203U,0U,113U,8U), ipv6()}) {
        expect(classify(desired, 1U, remote, 17U, 51820U, 45000U, system) == WindowsWfpGuardAction::Permit &&
            classify(desired, 1U, remote, 6U, 443U, 45000U, system) == WindowsWfpGuardAction::Block &&
            classify(desired, 3U, remote, 17U, 51820U, 45000U, system) == WindowsWfpGuardAction::Block &&
            classify(desired, 1U, remote, 17U, 51820U, 45000U, userApp) == WindowsWfpGuardAction::Block &&
            classify(desired, 1U, remote, 17U, 53U, 45000U, dnsService) == WindowsWfpGuardAction::Block &&
            classify(desired, 1U, remote, 6U, 1194U, 45000U, openVpnApps.front().applicationId) == WindowsWfpGuardAction::Permit &&
            classify(desired, 1U, remote, 17U, 1194U, 45000U, openVpnApps.front().applicationId) == WindowsWfpGuardAction::Block &&
            classify(desired, 1U, remote, 6U, 1195U, 45000U, openVpnApps.front().applicationId) == WindowsWfpGuardAction::Block &&
            classify(desired, 1U, remote, 6U, 1194U, 45000U, openVpnApps.back().applicationId) == WindowsWfpGuardAction::Block,
            "foreign transport exception widened application/protocol/underlay scope");
    }
    expect(classify(desired, 1U, ipv4(203U,0U,113U,9U), 17U,51820U,45000U,system) == WindowsWfpGuardAction::Block &&
        classify(desired, 1U, ipv4(203U,0U,113U,9U), 6U,1194U,45000U,openVpnApps.front().applicationId) == WindowsWfpGuardAction::Block,
        "exact application escaped to an unproved peer address");
    for (const auto& permit : *permits) {
        expect(permit.action == WindowsWfpGuardAction::Permit && !permit.persistent &&
            !devour::agent::windowsWfpGuardFilterForLifetime(permit, true).persistent,
            "foreign coexistence added a block or a Strict persistent exception");
    }
    // Model BFE rundown without a C++ guard destructor. Strict/retained BLOCKs
    // survive dynamic foreign permits; only explicit owner Stop opens them.
    FakeWfpNativeApi foreignCrash;
    foreignCrash.state = desired;
    foreignCrash.persistentLifetime = devour::agent::windowsWfpGuardPersistentLifetime(true, *permits);
    foreignCrash.endSessionWithoutGuardDestructor();
    expect(foreignCrash.state.has_value(), "foreign dynamic permit lifetime weakened Strict/retained blocking");
    FakeWfpNativeApi ordinaryStrictCrash;
    ordinaryStrictCrash.state = persistedBefore;
    ordinaryStrictCrash.persistentLifetime = devour::agent::windowsWfpGuardPersistentLifetime(true, {});
    ordinaryStrictCrash.endSessionWithoutGuardDestructor();
    expect(ordinaryStrictCrash.state.has_value(), "coexistence exception weakened ordinary Strict persistence");
    expect(stateFor({{7U, ipv4Endpoint()}}) == std::optional(persistedBefore),
        "supplemental policy changed the persisted legacy role/tag model");
    expect(!makeWindowsWfpForeignSplitPermits(inventory, {}, openVpnApps) &&
        !makeWindowsWfpForeignSplitPermits(inventory, system, {}) &&
        makeWindowsWfpForeignSplitPermits({}, {}, {})->empty(),
        "missing exact transport identity or inactive VPN authorized a transport hole");
    const auto proven = inventory;
    inventory.splitVpns.front().outerTransports.clear();
    expect(!makeWindowsWfpForeignSplitPermits(inventory, system, openVpnApps), "missing peer proof granted broad System UDP");
    inventory = proven;
    inventory.splitVpns.front().outerTransports.front().proof = Proof::Unverified;
    expect(!makeWindowsWfpForeignSplitPermits(inventory, system, openVpnApps), "unverified peer granted outer permission");
    inventory = proven;
    inventory.splitVpns.front().routes = {{ipv4(0U,0U,0U,0U),1U}, {ipv4(128U,0U,0U,0U),1U}};
    expect(!makeWindowsWfpForeignSplitPermits(inventory, system, openVpnApps),
        "foreign full tunnel was promoted to a split coexistence exception");
}

void foreignInventoryIsActiveExactOwnedAndFullCoverageAware()
{
    using devour::agent::makeWindowsForeignVpnInventory;
    using devour::agent::windowsForeignRoutesCoverFamily;
    using devour::agent::WindowsForeignVpnInventoryError;
    std::vector<MIB_IF_ROW2> interfaces(3U);
    for (auto& row : interfaces) row.OperStatus = IfOperStatusUp;
    interfaces[0].InterfaceLuid.Value = 1U;
    interfaces[0].InterfaceGuid.Data1 = 1U;
    interfaces[0].Type = IF_TYPE_ETHERNET_CSMACD;
    interfaces[0].InterfaceAndOperStatusFlags.HardwareInterface = TRUE;
    interfaces[1].InterfaceLuid.Value = 8U;
    interfaces[1].InterfaceGuid.Data1 = 8U;
    interfaces[1].Type = IF_TYPE_PROP_VIRTUAL;
    std::copy_n(L"WireGuard Tunnel", 17U, interfaces[1].Description);
    std::copy_n(L"MainPC", 7U, interfaces[1].Alias);
    interfaces[2] = interfaces[1];
    interfaces[2].InterfaceLuid.Value = 7U;
    interfaces[2].InterfaceGuid.Data1 = 7U;
    std::array<std::uint8_t,16U> ownGuid{};
    std::memcpy(ownGuid.data(), &interfaces[2].InterfaceGuid, ownGuid.size());
    const std::array<std::array<std::uint8_t, 16U>, 1U> owned{ownGuid};
    const auto route = [](const std::uint64_t luid, const WireGuardIpAddress& address, const std::uint8_t prefix) {
        MIB_IPFORWARD_ROW2 row{};
        row.InterfaceLuid.Value = luid;
        row.ValidLifetime = 0xffffffffU;
        row.DestinationPrefix.Prefix.si_family = AF_INET;
        std::memcpy(&row.DestinationPrefix.Prefix.Ipv4.sin_addr, address.bytes.data(), 4U);
        row.DestinationPrefix.PrefixLength = prefix;
        return row;
    };
    std::vector<MIB_IPFORWARD_ROW2> routes{
        route(1U, ipv4(0U,0U,0U,0U),0U), route(8U,ipv4(10U,40U,0U,0U),16U),
        route(7U,ipv4(0U,0U,0U,0U),0U)};
    const devour::agent::WindowsForeignVpnTransportSource provedWireGuard = [](const auto&, const auto underlays)
        -> std::optional<std::vector<devour::agent::WindowsForeignVpnOuterTransport>> {
        if (underlays.empty()) return std::nullopt;
        return std::vector<devour::agent::WindowsForeignVpnOuterTransport>{{
            .underlayLuid = underlays.front(), .endpoint = {ipv4(203U,0U,113U,8U), 51820U}, .ipProtocol = 17U,
            .proof = devour::agent::WindowsForeignVpnTransportProof::WireGuardPeer}};
    };
    const auto inventory = makeWindowsForeignVpnInventory(interfaces, routes, owned, {}, nullptr, provedWireGuard);
    expect(inventory && inventory->splitVpns.size() == 1U && inventory->splitVpns.front().interfaceLuid == 8U &&
        inventory->underlayLuids == std::vector<std::uint64_t>{1U},
        "active MainPC split was refused, owned GUID adopted, or foreign interface became an underlay");
    expect(!makeWindowsForeignVpnInventory(interfaces, routes, {}, {}),
        "missing exact own GUID inventory was accepted");
    interfaces[1].OperStatus = IfOperStatusDown;
    expect(makeWindowsForeignVpnInventory(interfaces, routes, owned, {})->splitVpns.empty(),
        "inactive foreign interface retained transport permission");
    interfaces[1].OperStatus = IfOperStatusUp;
    // Name alone cannot hide a foreign interface from exact GUID exclusion.
    std::copy_n(L"Devour", 7U, interfaces[1].Alias);
    expect(makeWindowsForeignVpnInventory(interfaces, routes, owned, {}, nullptr, provedWireGuard)->splitVpns.size() == 1U,
        "Devour-looking alias became ownership authority");
    std::fill(std::begin(interfaces[1].Description), std::end(interfaces[1].Description), L'\0');
    std::copy_n(L"OpenVPN Data Channel Offload", 29U, interfaces[1].Description);
    WindowsForeignVpnInventoryError error{WindowsForeignVpnInventoryError::None};
    expect(!makeWindowsForeignVpnInventory(interfaces, routes, owned, {}, &error, provedWireGuard) &&
        error == WindowsForeignVpnInventoryError::UnsupportedTransport,
        "unproved DCO outer application was silently allowed or lacked a useful reason");
    std::fill(std::begin(interfaces[1].Description), std::end(interfaces[1].Description), L'\0');
    std::copy_n(L"WireGuard Tunnel", 17U, interfaces[1].Description);
    routes.push_back(route(8U,ipv4(0U,0U,0U,0U),2U));
    routes.push_back(route(8U,ipv4(64U,0U,0U,0U),2U));
    routes.push_back(route(8U,ipv4(128U,0U,0U,0U),1U));
    expect(!makeWindowsForeignVpnInventory(interfaces, routes, owned, {}, &error) &&
        error == WindowsForeignVpnInventoryError::ForeignFullTunnel,
        "mixed-prefix full IPv4 coverage was accepted as split");
    const std::vector<WireGuardIpPrefix> v6Default{{{.family = WireGuardAddressFamily::Ipv6},0U}};
    expect(windowsForeignRoutesCoverFamily(v6Default, WireGuardAddressFamily::Ipv6) &&
        !windowsForeignRoutesCoverFamily(v6Default, WireGuardAddressFamily::Ipv4),
        "full IPv6 coverage was missed or confused with IPv4");

    // Exact same 63-row capture as the portable GUI classifier regression.
    routes = {route(1U, ipv4(0U,0U,0U,0U),0U)};
    for (const auto& claim : devour::test::corpVpnRouteClaims(8U)) {
        WireGuardIpAddress address{.family = WireGuardAddressFamily::Ipv4};
        for (unsigned i = 0U; i < 4U; ++i) address.bytes[i] = static_cast<std::uint8_t>(claim.network >> (24U - 8U*i));
        auto native = route(8U, address, claim.prefixLength);
        native.Metric = static_cast<ULONG>(claim.metric - 5U);
        routes.push_back(native);
    }
    std::copy_n(L"CorpVpn", 8U, interfaces[1].Alias);
    devour::agent::WindowsForeignVpnRoutePlan plan;
    plan.proposedRoutes = {{ipv4(0U,0U,0U,0U),1U}, {ipv4(128U,0U,0U,0U),1U}};
    std::array<MIB_IPINTERFACE_ROW, 2U> ipRows{};
    ipRows[0].InterfaceLuid.Value = 1U; ipRows[0].Family = AF_INET; ipRows[0].Connected = TRUE; ipRows[0].Metric = 10U;
    ipRows[1].InterfaceLuid.Value = 8U; ipRows[1].Family = AF_INET; ipRows[1].Connected = TRUE; ipRows[1].Metric = 5U;
    const auto assessed = devour::agent::assessWindowsForeignVpnRoutes(interfaces, routes, ipRows, owned, plan);
    expect(assessed.status == devour::agent::WindowsForeignVpnRouteStatus::ForeignFullTunnel &&
        assessed.interfaceName == L"CorpVpn" && assessed.interfaceLuid == 8U,
        "service LPM assessment missed the actual 63 CorpVpn routes or lost the adapter name");
    bool transportRead = false;
    const devour::agent::WindowsForeignVpnTransportSource mustNotRead = [&](const auto&, const auto&)
        -> std::optional<std::vector<devour::agent::WindowsForeignVpnOuterTransport>> { transportRead = true; return std::nullopt; };
    expect(!makeWindowsForeignVpnInventory(interfaces, routes, owned, {}, &error, mustNotRead, plan, ipRows) &&
        error == WindowsForeignVpnInventoryError::ForeignFullTunnel && !transportRead,
        "CorpVpn full tunnel reached transport exceptions instead of refusing before guard arm");

    // A Tailscale maintenance-only adapter does not need an outer permit.
    std::fill(std::begin(interfaces[1].Description), std::end(interfaces[1].Description), L'\0');
    std::copy_n(L"Tailscale", 10U, interfaces[1].Description);
    MIB_IPFORWARD_ROW2 linkLocal{};
    linkLocal.InterfaceLuid.Value = 8U; linkLocal.ValidLifetime = 0xffffffffU;
    linkLocal.DestinationPrefix.Prefix.si_family = AF_INET6;
    linkLocal.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte[0] = 0xfeU;
    linkLocal.DestinationPrefix.Prefix.Ipv6.sin6_addr.u.Byte[1] = 0x80U;
    linkLocal.DestinationPrefix.PrefixLength = 64U;
    routes = {route(1U, ipv4(0U,0U,0U,0U),0U), linkLocal};
    const auto maintenanceOnly = makeWindowsForeignVpnInventory(interfaces, routes, owned, {}, &error);
    expect(maintenanceOnly && maintenanceOnly->splitVpns.empty(),
        "Tailscale fe80-only maintenance routes caused UnsupportedTransport before filtering");

    interfaces[1].Type = IF_TYPE_TUNNEL;
    std::fill(std::begin(interfaces[1].Description), std::end(interfaces[1].Description), L'\0');
    std::copy_n(L"WAN Miniport (IKEv2)", 20U, interfaces[1].Description);
    routes = {route(1U, ipv4(0U,0U,0U,0U),0U), route(8U, ipv4(10U,10U,0U,0U),16U)};
    expect(devour::agent::isWindowsForeignVpnInterface(interfaces[1]) &&
        !makeWindowsForeignVpnInventory(interfaces, routes, owned, {}, &error) &&
        error == WindowsForeignVpnInventoryError::UnsupportedTransport,
        "native IKEv2 miniport bypassed the common classifier or gained an unproved outer permit");

    // IPv6-only global takeover must use the same common result in native
    // preflight and Strict inventory; it is not coverage of all 2^128 values.
    interfaces[1].Type = IF_TYPE_PROP_VIRTUAL;
    std::fill(std::begin(interfaces[1].Description), std::end(interfaces[1].Description), L'\0');
    std::copy_n(L"WireGuard Tunnel", 17U, interfaces[1].Description);
    const auto v6Route = [](const std::uint64_t luid, const devour::agent::foreignvpn::Ipv6Address& address,
        const std::uint8_t prefix) {
        MIB_IPFORWARD_ROW2 native{};
        native.InterfaceLuid.Value = luid; native.ValidLifetime = 0xffffffffU;
        native.DestinationPrefix.Prefix.si_family = AF_INET6;
        native.DestinationPrefix.PrefixLength = prefix;
        std::memcpy(&native.DestinationPrefix.Prefix.Ipv6.sin6_addr, address.data(), address.size());
        return native;
    };
    using devour::agent::foreignvpn::ipv6Address;
    const auto zeroV6 = ipv6Address({});
    const auto globalV6 = ipv6Address({0x2000U});
    std::vector<MIB_IPINTERFACE_ROW> dualIpRows(ipRows.begin(), ipRows.end());
    auto underlayV6 = ipRows[0]; underlayV6.Family = AF_INET6;
    auto foreignV6 = ipRows[1]; foreignV6.Family = AF_INET6;
    dualIpRows.push_back(underlayV6); dualIpRows.push_back(foreignV6);
    for (const auto prefix : {std::uint8_t{0U}, std::uint8_t{3U}}) {
        routes = {route(1U,ipv4(0U,0U,0U,0U),0U), v6Route(1U,zeroV6,0U),
            v6Route(8U,prefix == 0U ? zeroV6 : globalV6,prefix)};
        const auto v6Assessment = devour::agent::assessWindowsForeignVpnRoutes(interfaces, routes, dualIpRows, owned, {});
        expect(v6Assessment.status == devour::agent::WindowsForeignVpnRouteStatus::ForeignFullTunnel &&
            !makeWindowsForeignVpnInventory(interfaces, routes, owned, {}, &error, mustNotRead, {}, dualIpRows) &&
            error == WindowsForeignVpnInventoryError::ForeignFullTunnel,
            "IPv6-only ::/0 or 2000::/3 takeover bypassed native/Strict common result");
    }
    routes = {route(1U,ipv4(0U,0U,0U,0U),0U), v6Route(1U,zeroV6,0U),
        v6Route(8U,globalV6,4U), v6Route(8U,ipv6Address({0x3000U}),4U)};
    devour::agent::WindowsForeignVpnRoutePlan dualPlan;
    dualPlan.proposedRoutes = {{.address = {.family = WireGuardAddressFamily::Ipv6}, .prefixLength = 0U}};
    expect(devour::agent::assessWindowsForeignVpnRoutes(interfaces, routes, dualIpRows, owned, dualPlan).status ==
        devour::agent::WindowsForeignVpnRouteStatus::ForeignFullTunnel,
        "composite public IPv6 lost LPM against proposed own ::/0");
    routes = {route(1U,ipv4(0U,0U,0U,0U),0U), v6Route(1U,zeroV6,0U),
        v6Route(8U,ipv6Address({0x2001U,0x4860U}),32U)};
    expect(devour::agent::assessWindowsForeignVpnRoutes(interfaces, routes, dualIpRows, owned, dualPlan).status ==
        devour::agent::WindowsForeignVpnRouteStatus::Clear,
        "a narrow foreign IPv6 origin /32 became a global terminal refusal");
}

void lanTrafficCannotFallBackThroughPrimaryOrUnderlay()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.install(7U, ipv4Endpoint()) &&
        guard.installLan(8U, ipv4Endpoint(10U), lanRoutes(), true), "LAN install failed");
    const auto& state = *native->state;
    for (const auto address : {ipv4(10U, 40U, 3U, 4U), ipv4(172U, 20U, 8U, 5U),
                               ipv4(192U, 168U, 77U, 6U)}) {
        expect(classify(state, 8U, address) == WindowsWfpGuardAction::Permit &&
            classify(state, 7U, address) == WindowsWfpGuardAction::Block &&
            classify(state, 1U, address) == WindowsWfpGuardAction::Block,
            "LAN escaped its exact tunnel interface");
    }
    for (const auto address : {ipv4(8U, 8U, 8U, 8U), ipv4(10U, 41U, 3U, 4U), ipv6()}) {
        expect(classify(state, 7U, address) == WindowsWfpGuardAction::Permit &&
            classify(state, 8U, address) == WindowsWfpGuardAction::Block,
            "LAN gained Internet/IPv6/outside-prefix access or broke primary Internet");
    }
    expect(countRole(state, WindowsWfpGuardFilterRole::LanTunnelIpv4) == 3U &&
        countRole(state, WindowsWfpGuardFilterRole::LanBlockIpv4) == 3U &&
        !guard.observe(8U, ipv4Endpoint(10U)) &&
        guard.observeLan(8U, ipv4Endpoint(10U), lanRoutes(), true) &&
        !guard.observeLan(8U, ipv4Endpoint(10U), lanRoutes(), false),
        "LAN observation widened policy or lost transport identity");
    for (const auto& candidate : state.filters) {
        if (candidate.role == WindowsWfpGuardFilterRole::LanBlockIpv4) {
            expect(candidate.persistent && candidate.scopeLuid == 0U &&
                candidate.weight == 14U && candidate.lanPrefix &&
                windowsWfpGuardRoleScope(candidate.role) == WindowsWfpGuardFilterScope::LanPolicy,
                "LAN block persistence/priority/identity changed");
        }
    }
    expect(guard.remove(8U) && guard.observe(7U, ipv4Endpoint()), "LAN cleanup broke primary");
    expect(classify(*native->state, 7U, ipv4(10U, 40U, 3U, 4U)) == WindowsWfpGuardAction::Block &&
        classify(*native->state, 7U, ipv4(8U, 8U, 8U, 8U)) == WindowsWfpGuardAction::Permit,
        "LAN disconnect released its no-fallback block");
}

void splitModesRetainLanPriorityOverEveryPrimaryAndDirectPermit()
{
    using devour::agent::SplitTunnelMode;
    const auto protectedLan = lanRoutes();
    const auto privateDestination = ipv4(10U, 40U, 3U, 4U);
    const auto selectedPublic = ipv4(8U, 8U, 8U, 8U);
    const std::vector<std::uint8_t> selected{'s', 'e', 'l'}, other{'o', 't', 'h'}, engine{'x', 'r', 'a', 'y'};
    const std::vector<std::uint8_t> identity{1U, 2U, 3U};
    for (const auto mode : {SplitTunnelMode::Off, SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        const std::vector<WireGuardIpPrefix> sites = mode == SplitTunnelMode::Exclude
            ? std::vector<WireGuardIpPrefix>{}
            : std::vector<WireGuardIpPrefix>{{privateDestination, 32U}, {selectedPublic, 32U}};
        const std::vector<std::vector<std::uint8_t>> applications = mode == SplitTunnelMode::Off
            ? std::vector<std::vector<std::uint8_t>>{} : std::vector<std::vector<std::uint8_t>>{selected};
        const std::vector<WindowsWfpGuardTunnel> tunnels{{7U, ipv4Endpoint()},
            {8U, ipv4Endpoint(10U), protectedLan, true}};
        auto connected = makeWindowsWfpGuardDesiredState(tunnels, protectedLan, false, true, sites, mode, applications);
        const std::vector<WindowsWfpGuardTunnel> primary{{7U, ipv4Endpoint()}};
        auto retained = makeWindowsWfpGuardDesiredState(primary, protectedLan, false, true, sites, mode, applications);
        expect(connected && retained, "split LAN priority fixture rejected");
        for (const auto& application : {selected, other}) {
            expect(classify(*connected, 8U, privateDestination, 6U, 443U, 45000U, application, true) ==
                    WindowsWfpGuardAction::Permit &&
                classify(*connected, 7U, privateDestination, 6U, 443U, 45000U, application, true) ==
                    WindowsWfpGuardAction::Block &&
                classify(*retained, 7U, privateDestination, 6U, 443U, 45000U, application, true) ==
                    WindowsWfpGuardAction::Block &&
                classify(*retained, 1U, privateDestination, 6U, 443U, 45000U, application, true) ==
                    WindowsWfpGuardAction::Block,
                "site/application selection escaped retained LAN isolation or blocked its own LAN tunnel");
        }
        for (const auto& candidate : retained->filters)
            if (candidate.role == WindowsWfpGuardFilterRole::TunnelIpv4 ||
                candidate.role == WindowsWfpGuardFilterRole::TunnelIpv6 ||
                candidate.role == WindowsWfpGuardFilterRole::InverseTunnelIpv4 ||
                candidate.role == WindowsWfpGuardFilterRole::InverseTunnelIpv6 ||
                candidate.role == WindowsWfpGuardFilterRole::ApplicationTunnelIpv4 ||
                candidate.role == WindowsWfpGuardFilterRole::ApplicationTunnelIpv6)
                expect(candidate.weight < 14U, "primary tunnel permit outranked retained LAN block");
        expect(classify(*retained, 7U, selectedPublic, 6U, 443U, 45000U, selected, true) ==
            WindowsWfpGuardAction::Permit, "LAN isolation broke permitted public split traffic");
        if (mode == SplitTunnelMode::Off) continue;
        const auto direct = devour::agent::makeWindowsWfpXrayEndpointPermits(ipv4Endpoint(), 1U, engine, mode, identity);
        expect(direct.has_value(), "direct fallback fixture rejected");
        retained->filters.insert(retained->filters.end(), direct->begin(), direct->end());
        expect(classify(*retained, 1U, privateDestination, 6U, 443U, 45000U, engine, true, identity) ==
                WindowsWfpGuardAction::Block &&
            classify(*retained, 1U, ipv4(203U, 0U, 113U, 9U), 6U, 443U, 45000U, engine, true, identity) ==
                WindowsWfpGuardAction::Permit,
            "direct engine fallback bypassed retained LAN or lost unrelated egress");
    }
}

void inverseSelectionOutranksLanTransportEndpointHole()
{
    // A direct LAN server inside a selected prefix: its generic address/port
    // permit must not let any application leave directly to that address.
    const WireGuardEndpoint lanServer{.address = ipv4(203U, 0U, 113U, 10U), .port = 1194U};
    const std::vector<WireGuardIpPrefix> sites{{ipv4(203U, 0U, 113U, 0U), 24U}};
    const auto protectedLan = lanRoutes();
    const std::vector<WindowsWfpGuardTunnel> tunnels{{7U, ipv4Endpoint()},
        {8U, lanServer, protectedLan, false}};
    const auto inverse = makeWindowsWfpGuardDesiredState(tunnels, protectedLan, false, true, sites,
        devour::agent::SplitTunnelMode::Off, {});
    expect(inverse.has_value(), "inverse LAN endpoint fixture rejected");
    expect(classify(*inverse, 1U, lanServer.address, 17U, lanServer.port) == WindowsWfpGuardAction::Block,
        "LAN transport endpoint hole bypassed a selected destination");
    expect(classify(*inverse, 1U, ipv4Endpoint().address, 17U, ipv4Endpoint().port) ==
        WindowsWfpGuardAction::Permit, "primary endpoint outside the selection lost its exemption");
    const auto plain = makeWindowsWfpGuardDesiredState(tunnels, protectedLan, true, false, {},
        devour::agent::SplitTunnelMode::Off, {});
    expect(plain.has_value(), "plain LAN endpoint fixture rejected");
    for (const auto& candidate : plain->filters)
        if (candidate.role == WindowsWfpGuardFilterRole::LanEndpointIpv4 ||
            candidate.role == WindowsWfpGuardFilterRole::EndpointIpv4)
            expect(candidate.weight == 12U, "endpoint permit weight changed outside inverse mode");
}

void lanBootstrapHasOnlyExactTransportEndpointExemption()
{
    for (const bool tcp : {false, true}) {
        for (const auto endpoint : {ipv4Endpoint(10U), WireGuardEndpoint{ipv6(), 1194U}}) {
            const auto state = stateFor({{7U, ipv4Endpoint()},
                {99U, endpoint, lanRoutes(), tcp, true}});
            expect(state && !hasRole(*state, WindowsWfpGuardFilterRole::LanTunnelIpv4),
                "bootstrap acquired tunnel permits");
            const auto protocol = static_cast<std::uint8_t>(tcp ? 6U : 17U);
            expect(classify(*state, 1U, endpoint.address, protocol, endpoint.port) ==
                       WindowsWfpGuardAction::Permit &&
                   classify(*state, 1U, endpoint.address, tcp ? 17U : 6U, endpoint.port) ==
                       WindowsWfpGuardAction::Block &&
                   classify(*state, 1U, endpoint.address, protocol,
                       static_cast<std::uint16_t>(endpoint.port + 1U)) ==
                       WindowsWfpGuardAction::Block &&
                   classify(*state, 99U, ipv4(10U, 40U, 3U, 4U)) ==
                       WindowsWfpGuardAction::Block,
                "bootstrap endpoint address/port/protocol was widened");
        }
    }
}

void lanRouteValidationAndEndpointOverlapAreFailClosed()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    std::vector<std::vector<WireGuardIpPrefix>> invalid{
        {}, {{ipv4(0U, 0U, 0U, 0U), 0U}}, {{ipv4(8U, 8U, 8U, 0U), 24U}},
        {{ipv4(10U, 0U, 0U, 0U), 7U}}, {{ipv4(10U, 40U, 0U, 1U), 24U}},
        {{ipv4(172U, 15U, 0U, 0U), 16U}}, {{ipv4(172U, 32U, 0U, 0U), 16U}},
        {{ipv4(192U, 169U, 0U, 0U), 16U}}, {{ipv4(100U, 64U, 0U, 0U), 10U}},
        {{ipv4(127U, 0U, 0U, 0U), 8U}}, {{ipv4(169U, 254U, 0U, 0U), 16U}},
        {{ipv6(), 64U}}, {{ipv4(10U, 0U, 0U, 0U), 33U}},
        {{ipv4(10U, 0U, 0U, 0U), 8U}, {ipv4(10U, 40U, 0U, 0U), 16U}},
        {{ipv4(10U, 40U, 0U, 0U), 16U}, {ipv4(10U, 40U, 0U, 0U), 16U}}};
    auto badTail = lanRoutes();
    badTail[0].address.bytes[15] = 1U;
    invalid.push_back(badTail);
    std::vector<WireGuardIpPrefix> maximal;
    for (std::size_t index = 0U; index < devour::agent::MaximumOpenVpnLanRoutes; ++index) {
        maximal.push_back({ipv4(10U, static_cast<std::uint8_t>(index), 0U, 0U), 16U});
    }
    expect(devour::agent::isValidWindowsLanRoutes(maximal), "32-prefix policy rejected");
    maximal.push_back({ipv4(10U, 99U, 0U, 0U), 16U});
    invalid.push_back(maximal);
    for (const auto& routes : invalid) {
        expect(!guard.installLan(8U, ipv4Endpoint(10U), routes, false),
            "invalid LAN prefix set accepted");
    }
    expect(!guard.installLan(8U, {ipv4(10U, 40U, 0U, 9U), 1194U}, lanRoutes(), true) &&
        native->reconcileCalls == 0U, "endpoint/prefix overlap or invalid policy reached native API");
    const std::vector<WireGuardIpPrefix> boundaries{{ipv4(10U, 0U, 0U, 0U), 8U},
        {ipv4(172U, 16U, 0U, 0U), 12U}, {ipv4(192U, 168U, 0U, 0U), 16U}};
    expect(devour::agent::isValidWindowsLanRoutes(boundaries), "RFC1918 boundary rejected");
}

void lanNativeIdentitiesAreCollisionFreeAndCanonical()
{
    std::vector<WireGuardIpPrefix> routes;
    for (std::size_t index = 0U; index < devour::agent::MaximumOpenVpnLanRoutes; ++index) {
        routes.push_back({ipv4(10U, static_cast<std::uint8_t>(index), 0U, 0U), 16U});
    }
    const auto state = stateFor({{7U, ipv4Endpoint()},
        {8U, ipv4Endpoint(10U), routes, true, false},
        {99U, ipv4Endpoint(10U), routes, true, true}});
    expect(state.has_value(), "LAN identity fixture rejected");
    std::vector<std::array<std::uint8_t, 16>> identities;
    for (const auto& candidate : state->filters) {
        const auto identity = devour::agent::windowsWfpGuardFilterIdentity(candidate);
        expect(std::find(identities.begin(), identities.end(), identity) == identities.end(),
            "role/LUID/prefix native filter identity collision");
        identities.push_back(identity);
    }
    std::reverse(routes.begin(), routes.end());
    const auto reordered = stateFor({{99U, ipv4Endpoint(10U), routes, true, true},
        {8U, ipv4Endpoint(10U), routes, true, false}, {7U, ipv4Endpoint()}});
    expect(reordered == state, "route ordering changed durable policy identities");
    expect(!stateFor({{7U, ipv4Endpoint()}, {7U, ipv4Endpoint(10U), routes, true, false}}),
        "LAN and primary shared one LUID");
    auto shorterPrefix = filter(*state, WindowsWfpGuardFilterRole::LanBlockIpv4);
    shorterPrefix.lanPrefix->prefixLength = 15U;
    expect(devour::agent::windowsWfpGuardFilterIdentity(shorterPrefix) !=
        devour::agent::windowsWfpGuardFilterIdentity(
            filter(*state, WindowsWfpGuardFilterRole::LanBlockIpv4)),
        "native identity omitted prefix length");
}

void lanRestartRetentionAndExplicitScopedRelease()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard first(native);
    expect(first.install(7U, ipv4Endpoint()) &&
        first.installLan(99U, ipv4Endpoint(10U), lanRoutes(), true, true) &&
        first.installLan(8U, ipv4Endpoint(10U), lanRoutes(), true), "LAN setup failed");
    expect(!first.releaseLanPolicy(), "active LAN allowed release");
    WindowsWireGuardWfpLeakGuard restarted(native);
    expect(restarted.retainedLanRoutes() == std::optional(lanRoutes()) &&
        !restarted.releaseLanPolicy() && !restarted.disableGlobalGuard(),
        "restart lost durable policy or ignored orphaned permits");
    expect(restarted.remove(8U) && restarted.remove(99U) &&
        restarted.install(7U, ipv4Endpoint()) && restarted.observe(7U, ipv4Endpoint()),
        "restart recovery failed");
    expect(countRole(*native->state, WindowsWfpGuardFilterRole::LanBlockIpv4) == 3U &&
        !hasRole(*native->state, WindowsWfpGuardFilterRole::LanTunnelIpv4),
        "primary reconciliation discarded recovered CIDR protection");
    const auto before = native->state;
    auto different = lanRoutes();
    different[0] = {ipv4(10U, 41U, 0U, 0U), 16U};
    expect(!restarted.installLan(8U, ipv4Endpoint(10U), different, true) &&
        native->state == before, "new profile silently replaced retained LAN policy");
    native->failRead = true;
    expect(!restarted.retainedLanRoutes() && !restarted.releaseLanPolicy(),
        "failed durable read allowed release");
    native->failRead = false;
    native->failRelease = true;
    expect(!restarted.releaseLanPolicy() && native->state == before,
        "release failure changed enforced policy");
    native->failRelease = false;
    expect(restarted.releaseLanPolicy() && restarted.releaseLanPolicy() &&
        restarted.observe(7U, ipv4Endpoint()) &&
        restarted.retainedLanRoutes() == std::optional(std::vector<WireGuardIpPrefix>{}) &&
        hasRole(*native->state, WindowsWfpGuardFilterRole::BlockIpv4) &&
        !hasRole(*native->state, WindowsWfpGuardFilterRole::LanBlockIpv4),
        "LAN release was not idempotent or modified primary protection");
}

void failedLanCleanupRetainsPermitsAndBlocks()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.install(7U, ipv4Endpoint()) &&
        guard.installLan(8U, ipv4Endpoint(10U), lanRoutes(), false), "setup failed");
    const auto before = native->state;
    native->failReconcile = true;
    expect(!guard.remove(8U) && !guard.releaseLanPolicy() && native->state == before,
        "failed LAN cleanup released policy");
    native->failReconcile = false;
    expect(guard.remove(8U) && guard.releaseLanPolicy(), "LAN cleanup retry failed");
}

void nestedLanNeverPermitsOuterTrafficOnPhysicalInterface()
{
    for (const bool tcp : {false, true}) {
        for (const auto endpoint : {ipv4Endpoint(10U), WireGuardEndpoint{ipv6(), 1194U}}) {
            auto native = std::make_shared<FakeWfpNativeApi>();
            WindowsWireGuardWfpLeakGuard guard(native);
            const auto protocol = static_cast<std::uint8_t>(tcp ? 6U : 17U);
            expect(guard.install(7U, ipv4Endpoint()) &&
                guard.installLan(99U, endpoint, lanRoutes(), tcp, true, true),
                "nested bootstrap install failed");
            expect(!hasRole(*native->state, WindowsWfpGuardFilterRole::LanEndpointIpv4) &&
                !hasRole(*native->state, WindowsWfpGuardFilterRole::LanEndpointIpv6) &&
                !hasRole(*native->state, WindowsWfpGuardFilterRole::LanTunnelIpv4) &&
                countRole(*native->state, WindowsWfpGuardFilterRole::LanBlockIpv4) == 3U &&
                classify(*native->state, 7U, endpoint.address, protocol, endpoint.port) ==
                    WindowsWfpGuardAction::Permit &&
                classify(*native->state, 1U, endpoint.address, protocol, endpoint.port) ==
                    WindowsWfpGuardAction::Block &&
                !guard.releaseLanPolicy(),
                "nested bootstrap opened a physical endpoint exemption");
            expect(guard.installLan(8U, endpoint, lanRoutes(), tcp, false, true) &&
                guard.remove(99U) &&
                guard.observeLan(8U, endpoint, lanRoutes(), tcp, false, true) &&
                !guard.observeLan(8U, endpoint, lanRoutes(), tcp, false, false),
                "nested active policy or observation lost mode identity");
            expect(!hasRole(*native->state, WindowsWfpGuardFilterRole::LanEndpointIpv4) &&
                !hasRole(*native->state, WindowsWfpGuardFilterRole::LanEndpointIpv6) &&
                classify(*native->state, 8U, ipv4(10U, 40U, 2U, 3U)) ==
                    WindowsWfpGuardAction::Permit &&
                classify(*native->state, 7U, ipv4(8U, 8U, 8U, 8U)) ==
                    WindowsWfpGuardAction::Permit &&
                classify(*native->state, 1U, endpoint.address, protocol, endpoint.port) ==
                    WindowsWfpGuardAction::Block,
                "nested active LAN widened outer or inner traffic policy");
            expect(guard.remove(7U), "primary cleanup failed");
            for (const auto luid : {1U, 7U, 8U}) {
                expect(classify(*native->state, luid, endpoint.address, protocol, endpoint.port) ==
                    WindowsWfpGuardAction::Block, "primary loss allowed nested outer fallback");
            }
            expect(classify(*native->state, 1U, ipv4(10U, 40U, 2U, 3U)) ==
                       WindowsWfpGuardAction::Block &&
                   classify(*native->state, 7U, ipv4(10U, 40U, 2U, 3U)) ==
                       WindowsWfpGuardAction::Block &&
                   guard.remove(8U) &&
                   countRole(*native->state, WindowsWfpGuardFilterRole::LanBlockIpv4) == 3U,
                "nested cleanup discarded persistent no-fallback protection");
        }
    }
}

void nestedLanRejectsConflictingEndpointExemptions()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.install(7U, ipv4Endpoint()), "primary setup failed");
    const auto before = native->state;
    expect(!guard.installLan(99U, ipv4Endpoint(), lanRoutes(), false, true, true) &&
        native->state == before && native->reconcileCalls == 1U,
        "nested UDP reused the primary physical endpoint exemption");
    expect(guard.installLan(99U, ipv4Endpoint(10U), lanRoutes(), false, true),
        "direct bootstrap fixture failed");
    const auto direct = native->state;
    expect(!guard.installLan(8U, ipv4Endpoint(10U), lanRoutes(), false, false, true) &&
        native->state == direct, "direct bootstrap exemption leaked into nested active policy");
    expect(guard.remove(99U) &&
        guard.installLan(8U, ipv4Endpoint(10U), lanRoutes(), false, false, true),
        "nested setup after direct cleanup failed");
    const auto nested = native->state;
    expect(!guard.install(7U, ipv4Endpoint(10U)) && native->state == nested,
        "primary rotation introduced a colliding nested UDP exemption");
    expect(!stateFor({{7U, ipv4Endpoint(), {}, false, false, true}}),
        "non-LAN tunnel accepted nested-only flag");
    const auto tcp = stateFor({{7U, ipv4Endpoint()},
        {8U, ipv4Endpoint(), lanRoutes(), true, false, true}});
    expect(tcp && classify(*tcp, 1U, ipv4Endpoint().address, 6U, ipv4Endpoint().port) ==
        WindowsWfpGuardAction::Block, "TCP outer confused with primary UDP exemption");
}

void nestedLanTransitionRemovesOldEndpointPermitAtomically()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.install(7U, ipv4Endpoint()) &&
        guard.installLan(8U, ipv4Endpoint(10U), lanRoutes(), true), "direct setup failed");
    const auto before = native->state;
    native->failReconcile = true;
    expect(!guard.installLan(8U, ipv4Endpoint(10U), lanRoutes(), true, false, true) &&
        native->state == before &&
        !guard.observeLan(8U, ipv4Endpoint(10U), lanRoutes(), true, false, true),
        "failed nested transition was reported as enforcing");
    native->failReconcile = false;
    expect(guard.installLan(8U, ipv4Endpoint(10U), lanRoutes(), true, false, true) &&
        !hasRole(*native->state, WindowsWfpGuardFilterRole::LanEndpointIpv4) &&
        classify(*native->state, 1U, ipv4Endpoint(10U).address, 6U, ipv4Endpoint(10U).port) ==
            WindowsWfpGuardAction::Block &&
        guard.observe(7U, ipv4Endpoint()), "nested transition retained old endpoint exception");
    WindowsWireGuardWfpLeakGuard restarted(native);
    expect(restarted.remove(8U) && restarted.install(7U, ipv4Endpoint()) &&
        restarted.retainedLanRoutes() == std::optional(lanRoutes()) &&
        !hasRole(*native->state, WindowsWfpGuardFilterRole::LanEndpointIpv4),
        "nested restart recovery synthesized an endpoint exemption");
}

void directLanPolicyRequiresAssignedOnLinkIpv4AndIpv6OnCurrentUnderlay()
{
    using devour::agent::makeWindowsDirectLanPolicy;
    const std::array<std::array<std::uint8_t,16U>,1U> owned{{{0x7fU}}};
    std::vector<MIB_IF_ROW2> interfaces(2U);
    for (std::size_t index = 0U; index < interfaces.size(); ++index) {
        interfaces[index].InterfaceLuid.Value = index + 1U;
        interfaces[index].InterfaceGuid.Data1 = static_cast<ULONG>(index + 1U);
        interfaces[index].Type = IF_TYPE_ETHERNET_CSMACD;
        interfaces[index].OperStatus = IfOperStatusUp;
        interfaces[index].InterfaceAndOperStatusFlags.HardwareInterface = TRUE;
    }
    const auto nativeAddress = [](const WireGuardIpAddress& address) {
        SOCKADDR_INET value{};
        value.si_family = address.family == WireGuardAddressFamily::Ipv4 ? AF_INET : AF_INET6;
        if (value.si_family == AF_INET) std::memcpy(&value.Ipv4.sin_addr, address.bytes.data(),4U);
        else std::memcpy(&value.Ipv6.sin6_addr, address.bytes.data(),16U);
        return value;
    };
    auto local6 = ipv6(); local6.bytes = {0xfdU,0x12U,0x34U}; local6.bytes.back() = 7U;
    auto link6 = ipv6(); link6.bytes = {0xfeU,0x80U}; link6.bytes.back() = 8U;
    std::vector<MIB_UNICASTIPADDRESS_ROW> addresses;
    std::vector<MIB_IPFORWARD_ROW2> routes;
    const auto connected = [&](const std::uint64_t luid, const WireGuardIpAddress& address, const std::uint8_t length) {
        MIB_UNICASTIPADDRESS_ROW unicast{};
        unicast.InterfaceLuid.Value = luid; unicast.Address = nativeAddress(address);
        unicast.OnLinkPrefixLength = length; unicast.ValidLifetime = UINT32_MAX; unicast.DadState = IpDadStatePreferred;
        addresses.push_back(unicast);
        MIB_IPFORWARD_ROW2 route{};
        route.InterfaceLuid.Value = luid; route.ValidLifetime = UINT32_MAX;
        const auto network = devour::agent::direct_lan_detail::network(address,length);
        route.DestinationPrefix.Prefix = nativeAddress(network.address); route.DestinationPrefix.PrefixLength = length;
        route.NextHop.si_family = route.DestinationPrefix.Prefix.si_family;
        routes.push_back(route);
    };
    connected(1U,ipv4(192U,168U,77U,8U),24U);
    connected(1U,local6,64U);
    connected(1U,link6,64U);
    connected(2U,ipv4(10U,50U,0U,4U),16U);
    connected(1U,ipv4(203U,0U,113U,8U),24U);
    auto public6 = ipv6(); public6.bytes = {0x20U,1U,0xdU,0xb8U}; public6.bytes.back() = 9U;
    connected(1U,public6,64U);
    // A routed corporate prefix has no assigned on-link subnet witness.
    auto corporate = routes.front();
    corporate.DestinationPrefix.Prefix = nativeAddress(ipv4(10U,0U,0U,0U));
    corporate.DestinationPrefix.PrefixLength = 8U;
    corporate.NextHop = nativeAddress(ipv4(192U,168U,77U,1U)); routes.push_back(corporate);
    const auto first = makeWindowsDirectLanPolicy(interfaces,addresses,routes,1U,owned);
    expect(first && first->prefixes.size() == 3U && first->underlayLuid == 1U,
        "native-shaped LAN policy lost current directly assigned IPv4/ULA/link-local prefixes");
    const auto permits = devour::agent::makeWindowsWfpDirectLanPermits(*first);
    expect(permits && permits->size() == 12U, "current LAN permission and DNS blocks did not use the same snapshot");
    auto desired = *stateFor({{7U,ipv4Endpoint()}});
    desired.filters.insert(desired.filters.end(),permits->begin(),permits->end());
    for (const auto remote : {ipv4(192U,168U,77U,99U),local6,link6})
        expect(classify(desired,1U,remote) == WindowsWfpGuardAction::Permit &&
            classify(desired,2U,remote) == WindowsWfpGuardAction::Block,
            "LAN permit escaped its current interface or lost an address family");
    for (const auto remote : {ipv4(192U,168U,77U,99U),local6,link6})
        for (const auto protocol : {6U,17U})
            expect(classify(desired,1U,remote,static_cast<std::uint8_t>(protocol),53U) == WindowsWfpGuardAction::Block &&
                classify(desired,7U,remote,static_cast<std::uint8_t>(protocol),53U) == WindowsWfpGuardAction::Permit,
                "overlapping private resolver leaked physically or was blocked inside the tunnel");
    expect(classify(desired,1U,public6) == WindowsWfpGuardAction::Block &&
        classify(desired,1U,ipv4(203U,0U,113U,44U)) == WindowsWfpGuardAction::Block,
        "a physically assigned public subnet escaped with LAN policy");
    for (const auto remote : {ipv4(10U,7U,1U,2U),ipv4(192U,168U,78U,4U),ipv4(8U,8U,8U,8U)})
        expect(classify(desired,1U,remote) == WindowsWfpGuardAction::Block,
            "LAN policy permitted routed corporate/RFC1918 or Internet traffic");
    const auto switched = makeWindowsDirectLanPolicy(interfaces,addresses,routes,2U,owned);
    expect(switched && switched->prefixes.size() == 1U && *switched != *first,
        "underlay switch retained a previous network's LAN prefixes");
    auto nextDesired = *stateFor({{7U,ipv4Endpoint()}});
    const auto nextPermits = devour::agent::makeWindowsWfpDirectLanPermits(*switched);
    nextDesired.filters.insert(nextDesired.filters.end(),nextPermits->begin(),nextPermits->end());
    expect(classify(nextDesired,1U,ipv4(192U,168U,77U,99U)) == WindowsWfpGuardAction::Block &&
        classify(nextDesired,2U,ipv4(10U,50U,2U,3U)) == WindowsWfpGuardAction::Permit,
        "fresh LAN replacement retained stale permits");
    interfaces[0].InterfaceAndOperStatusFlags.HardwareInterface = FALSE;
    interfaces[0].Type = IF_TYPE_PROP_VIRTUAL;
    std::copy_n(L"WireGuard Tunnel",17U,interfaces[0].Description);
    expect(!makeWindowsDirectLanPolicy(interfaces,addresses,routes,1U,owned),
        "foreign VPN interface was accepted as a directly connected LAN underlay");
    interfaces[0] = interfaces[1]; interfaces[0].InterfaceLuid.Value = 1U;
    addresses[0].DadState = IpDadStateTentative;
    routes[1].NextHop = nativeAddress(local6);
    const auto narrowed = makeWindowsDirectLanPolicy(interfaces,addresses,routes,1U,owned);
    expect(narrowed && narrowed->prefixes.size() == 1U,
        "tentative address or non-on-link IPv6 gateway authorized a LAN exception");
    expect(!makeWindowsDirectLanPolicy(interfaces,addresses,routes,1U,{}),
        "missing exact owned adapter exclusions authorized a LAN snapshot");
    const auto openNative = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard openGuard(openNative);
    expect(openGuard.setBlockingEnabled(false) && openGuard.setDirectLanChoice(ipv4Endpoint()) &&
        openNative->directLanCalls == 0U && openNative->blockPublications == 0U,
        "NoBlocking performed a native LAN transaction or published a block");
}

void inverseGuardRetainsOnlySelectedDestinationsAcrossDisconnectAndNoBlocking()
{
    const auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    const std::vector<WireGuardIpPrefix> prefixes{{ipv4(8U, 8U, 8U, 0U), 24U}, {ipv6(), 128U}};
    expect(guard.setInversePolicy(true, prefixes) && native->state &&
        native->state->inverseMode && !native->state->globalGuardEnabled &&
        !hasRole(*native->state, WindowsWfpGuardFilterRole::BlockIpv4) &&
        !hasRole(*native->state, WindowsWfpGuardFilterRole::BlockIpv6),
        "inverse initial guard blocked unrelated traffic or failed to arm");
    expect(guard.setBlockingEnabled(false) && guard.install(7U, ipv4Endpoint()),
        "NoBlocking suppressed the independent inverse policy");
    expect(guard.observeInverseProtection(), "installed selected policy lacked exact scoped proof");
    expect(countRole(*native->state, WindowsWfpGuardFilterRole::InverseBlockIpv4) == 1U &&
        countRole(*native->state, WindowsWfpGuardFilterRole::InverseBlockIpv6) == 1U &&
        countRole(*native->state, WindowsWfpGuardFilterRole::InverseTunnelIpv4) == 1U &&
        countRole(*native->state, WindowsWfpGuardFilterRole::InverseTunnelIpv6) == 1U,
        "inverse did not install exact dual-stack prefix permits and blocks");
    const auto block = filter(*native->state, WindowsWfpGuardFilterRole::InverseBlockIpv6);
    const auto permit = filter(*native->state, WindowsWfpGuardFilterRole::InverseTunnelIpv6, 7U);
    expect(block.persistent && !permit.persistent && permit.weight > block.weight &&
        permit.conditions.size() == 3U && block.conditions.size() == 1U,
        "inverse permit is broad, persistent, or lower than selected-address block");
    const auto tag = devour::agent::windowsWfpGuardOwnershipTagBytes(block, {});
    expect(tag.size() == 52U && tag[4] == 4U && devour::agent::windowsWfpGuardOwnsTag(tag),
        "IPv6 inverse identity/tag could not be recovered");
    expect(guard.remove(7U) && guard.disableGlobalGuard() && guard.releaseLanPolicy() &&
        guard.releaseFailedNormalPolicy() && native->state &&
        hasRole(*native->state, WindowsWfpGuardFilterRole::InverseBlockIpv4) &&
        !hasRole(*native->state, WindowsWfpGuardFilterRole::InverseTunnelIpv4),
        "disconnect/global cleanup removed selected blocks or kept tunnel permit");
    expect(guard.observeProtectionPolicy() == devour::agent::WindowsWfpProtectionObservation::Protected,
        "selected owned BLOCK was falsely reported as OwnedOpen");
    expect(guard.setInversePolicy(false, {}) && native->state && native->state->filters.empty(),
        "explicit Off retained inverse blocking policy");
}

void applicationGuardRoutesBothModesAndSurvivesDisconnectWithoutWideningIdentity()
{
    using devour::agent::SplitTunnelMode;
    const std::string path = "C:\\Apps\\Selected.exe";
    const std::vector<std::uint8_t> application(path.begin(), path.end());
    const std::vector<std::uint8_t> other{'o', 't', 'h', 'e', 'r'};
    const auto remote = ipv4(203U, 0U, 113U, 9U);
    const auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.setBlockingEnabled(false), "NoBlocking fixture");
    const auto before = native->state;
    expect(guard.setApplicationPolicy(SplitTunnelMode::Include, {path}) && native->state == before,
        "executable staging mutated native selectors before the atomic combined projection");
    expect(guard.setInversePolicy(true, {}) && native->state && guard.observeInverseProtection(),
        "app-only Include lacks independent selective protection proof");
    for (const auto destination : {remote, ipv6()}) {
        expect(classify(*native->state, 1U, destination, 6U, 443U, 45000U, application, true) ==
                WindowsWfpGuardAction::Block &&
            classify(*native->state, 1U, destination, 6U, 443U, 45000U, other, true) ==
                WindowsWfpGuardAction::Permit,
            "Include blocked another executable or allowed the selected executable outside VPN");
    }
    NativeAuthorizationFrame localhost;
    localhost.remote = ipv4(127U, 0U, 0U, 1U);
    localhost.application = application;
    localhost.flags.type = FWP_UINT32;
    localhost.flags.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
    const WindowsWfpGuardFilter* localhostWinner = nullptr;
    for (const auto& candidate : native->state->filters)
        if (nativeProjectionMatchesFrame(candidate, localhost) &&
            (!localhostWinner || candidate.weight > localhostWinner->weight)) localhostWinner = &candidate;
    expect(localhostWinner && localhostWinner->action == WindowsWfpGuardAction::Permit &&
        localhostWinner->role == WindowsWfpGuardFilterRole::ApplicationLoopbackIpv4,
        "selected application lost kernel-proved local IPC while VPN was disconnected");
    expect(guard.install(7U, ipv4Endpoint()), "Include tunnel install");
    expect(classify(*native->state, 7U, remote, 17U, 443U, 45000U, application, true) ==
        WindowsWfpGuardAction::Permit, "selected application cannot use its exact TUN");
    const auto block = filter(*native->state, WindowsWfpGuardFilterRole::ApplicationBlockIpv4);
    const auto permit = filter(*native->state, WindowsWfpGuardFilterRole::ApplicationTunnelIpv4, 7U);
    const auto tag = devour::agent::windowsWfpGuardOwnershipTagBytes(block, {});
    expect(tag.size() == 52U && tag[4] == 5U && devour::agent::windowsWfpGuardOwnsTag(tag) &&
        block.persistent && !permit.persistent && permit.weight > block.weight && !native->persistentLifetime,
        "historical ownership tags changed or NoBlocking selected a durable WFP session");
    auto changed = block; changed.conditions.front().applicationId.push_back('x');
    expect(windowsWfpGuardFilterIdentity(changed) != windowsWfpGuardFilterIdentity(block) &&
        devour::agent::windowsWfpGuardOwnershipTagBytes(changed, {}) != tag,
        "application ownership collides for distinct full executable paths");
    expect(guard.remove(7U), "Include VPN disconnect cleanup");
    expect(native->state && hasRole(*native->state, WindowsWfpGuardFilterRole::ApplicationBlockIpv4) &&
        !hasRole(*native->state, WindowsWfpGuardFilterRole::ApplicationTunnelIpv4),
        "disconnect removed active-owner app protection or retained a detached tunnel permit");
    native->failApplicationId = true;
    expect(guard.setApplicationPolicy(SplitTunnelMode::Exclude, {path}) &&
        hasRole(*native->state, WindowsWfpGuardFilterRole::ApplicationBlockIpv4),
        "staging an unavailable executable changed protection before the combined commit");
    native->failApplicationId = false;
    expect(guard.setApplicationPolicy(SplitTunnelMode::Exclude, {path}) && guard.setInversePolicy(false, {}),
        "Exclude atomic activation");
    expect(classify(*native->state, 1U, remote, 6U, 443U, 45000U, application) == WindowsWfpGuardAction::Permit &&
        classify(*native->state, 1U, remote, 6U, 443U, 45000U, other) == WindowsWfpGuardAction::Block,
        "Exclude did not retain the selected direct exception and protect the complement while down");
    expect(guard.install(7U, ipv4Endpoint()) && guard.setBypass(7U, {{ipv4(8U, 8U, 4U, 0U), 24U}}),
        "Exclude application policy lost compatible site exclusions");
    expect(classify(*native->state, 7U, remote, 6U, 443U, 45000U, other) == WindowsWfpGuardAction::Permit &&
        classify(*native->state, 1U, ipv4(8U, 8U, 4U, 1U), 6U, 443U, 45000U, other) == WindowsWfpGuardAction::Permit &&
        classify(*native->state, 1U, ipv4(8U, 8U, 4U, 1U), 17U, 53U, 45000U, other) == WindowsWfpGuardAction::Block,
        "application complement altered existing tunnel/site/DNS arbitration");
    expect(guard.remove(7U) && guard.setApplicationPolicy(SplitTunnelMode::Off, {}) &&
        guard.setInversePolicy(false, {}) && native->state && native->state->filters.empty(),
        "explicit Off failed to remove every retained application filter");
}

void liveApplicationGuardKeepsTheVpnOnlyUnion()
{
    using devour::agent::LocalAgentError;
    using devour::agent::SplitTunnelMode;
    using devour::agent::SplitTunnelPolicy;
    const std::string first = "C:\\Apps\\First.exe";
    const std::string second = "C:\\Apps\\Second.exe";
    const std::vector<std::uint8_t> firstId(first.begin(), first.end());
    const std::vector<std::uint8_t> secondId(second.begin(), second.end());
    const std::vector<std::vector<std::uint8_t>> replacementIds{secondId};
    for (const auto mode : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
        const auto native = std::make_shared<FakeWfpNativeApi>();
        WindowsWireGuardWfpLeakGuard guard(native);
        const SplitTunnelPolicy old{.mode = mode, .applicationsMode = mode, .executables = {first}};
        auto next = old;
        next.executables = {second};
        expect(guard.setBlockingEnabled(false) && guard.setApplicationPolicy(mode, old.executables) &&
            guard.setInversePolicy(false, {}) && guard.install(7U, ipv4Endpoint()), "live WFP fixture");
        const auto previous = native->state;
        const auto protectedWhileSwapping = [&] {
            for (const auto destination : {ipv4(203U, 0U, 113U, 9U), ipv6()}) {
                for (const auto& app : {firstId, secondId}) {
                    if (classify(*native->state, 1U, destination, 6U, 443U, 45000U, app, true) !=
                        WindowsWfpGuardAction::Block) return false;
                }
            }
            return true;
        };
        bool rollbackStagingVerified = false;
        expect(guard.withLiveApplicationProtection(old, next, [&](const auto& installFinal, const auto& restoreUnion) {
            rollbackStagingVerified = protectedWhileSwapping() &&
                installFinal() && native->state->applications == replacementIds &&
                restoreUnion() && protectedWhileSwapping();
            return LocalAgentError::RoutingRulesApplyFailed;
        }) == LocalAgentError::RoutingRulesApplyFailed && rollbackStagingVerified && native->state == previous,
            "capture publication failure did not restore the original WFP image");
        expect(guard.withLiveApplicationProtection(old, next, [&](const auto& installFinal, const auto&) {
            expect(protectedWhileSwapping(), "a second mutation lost transition protection");
            return installFinal() ? LocalAgentError::None : LocalAgentError::RoutingRulesApplyFailed;
        }) == LocalAgentError::None && native->state->applications == replacementIds &&
            guard.remove(7U) && native->state->applications == replacementIds,
            "live application selector or its disconnected protection was lost");
    }
}

void missingApplicationLeavesTheOtherSelectorsArmed()
{
    using devour::agent::SplitTunnelMode;
    const std::string present = "C:\\Apps\\Selected.exe";
    const std::string missing = "C:\\Apps\\Moved.exe";
    const std::vector<std::uint8_t> selectedId(present.begin(), present.end());
    const std::vector<std::uint8_t> missingId(missing.begin(), missing.end());
    const auto native = std::make_shared<FakeWfpNativeApi>();
    native->missingApplicationPath = missing;
    WindowsWireGuardWfpLeakGuard guard(native);
    const devour::agent::SplitTunnelPolicy policy{.mode = SplitTunnelMode::Exclude,
        .applicationsMode = SplitTunnelMode::Exclude, .executables = {missing, present}};
    expect(guard.setBlockingEnabled(false) && guard.setApplicationPolicy(policy.applicationsMode, policy.executables) &&
            guard.setInversePolicy(false, {}) && guard.install(7U, ipv4Endpoint()) && native->state,
        "missing executable refused the active policy");
    const auto remote = ipv4(203U, 0U, 113U, 9U);
    expect(classify(*native->state, 1U, remote, 6U, 443U, 45000U, selectedId) == WindowsWfpGuardAction::Permit &&
            classify(*native->state, 1U, remote, 6U, 443U, 45000U, missingId) == WindowsWfpGuardAction::Block,
        "missing executable weakened the complement or removed another app's exception");
    guard.interruptBlockingOpenOnly();
    expect(guard.stageDormantPolicy(policy, {}), "missing executable refused to stage dormant preferences");
}

void combinedXrayLanBlockPermitsOnlyThePinnedServiceImage()
{
    using devour::agent::makeWindowsWfpXrayLanBlocks;
    using devour::agent::WindowsRoutingRuleBlock;
    const std::vector<std::uint8_t> engine{'x', 'r', 'a', 'y'}, user{'u'}, system{1U, 2U, 3U};
    for (const auto& address : {ipv4(192U, 168U, 77U, 66U), ipv6()}) {
        const auto length = address.family == WireGuardAddressFamily::Ipv4 ? 32U : 128U;
        const WindowsRoutingRuleBlock block{{address, static_cast<std::uint8_t>(length)}, RoutingRuleNetwork::Tcp};
        const auto plain = makeWindowsWfpXrayLanBlocks(7U, std::span(&block, 1));
        WindowsWfpGuardDesiredState combined;
        combined.filters = makeWindowsWfpXrayLanBlocks(7U, std::span(&block, 1), engine, system);
        expect(plain.size() == 1U && plain.front().action == WindowsWfpGuardAction::Block &&
            combined.filters.size() == 2U && combined.filters.back() == plain.front() &&
            classify(combined, 7U, address, 6U, 443U, 45000U, engine, false, system) == WindowsWfpGuardAction::Permit &&
            classify(combined, 7U, address, 6U, 443U, 45000U, engine, false) == WindowsWfpGuardAction::Block &&
            classify(combined, 7U, address, 6U, 443U, 45000U, user, false, system) == WindowsWfpGuardAction::Block,
            "combined LAN policy changed raw underlay protection or widened the app bypass");
    }
}

void directXrayPermitsRequireThePinnedEngineAndPhysicalSourceAndRespectInverseSites()
{
    using devour::agent::SplitTunnelMode;
    const std::vector<std::uint8_t> engine{'x', 'r', 'a', 'y'}, other{'a', 'p', 'p'};
    const std::vector<std::uint8_t> serviceIdentity{1U, 2U, 3U};
    const std::vector<WireGuardIpPrefix> selected{{ipv4(8U, 8U, 8U, 0U), 24U}};
    auto state = makeWindowsWfpGuardDesiredState({}, {}, false, true, selected);
    const auto permits = devour::agent::makeWindowsWfpXrayEndpointPermits(ipv4Endpoint(), 1U, engine,
        SplitTunnelMode::Include, serviceIdentity);
    expect(state && permits && permits->size() == 12U, "bounded direct engine permit projection");
    state->filters.insert(state->filters.end(), permits->begin(), permits->end());
    expect(classify(*state, 1U, ipv4(8U, 8U, 8U, 8U), 6U, 443U, 45000U, engine, true, serviceIdentity) ==
        WindowsWfpGuardAction::Block, "direct engine permit overrode a selected destination block");
    const auto direct = std::find_if(permits->begin(), permits->end(), [](const auto& filter) {
        return filter.family == WireGuardAddressFamily::Ipv4 && filter.conditions.size() == 4U;
    });
    expect(direct != permits->end() && direct->weight == 11U && !direct->persistent,
        "direct permit is not a dynamic underlay lease");
    expect(std::ranges::any_of(direct->conditions, [](const auto& condition) {
            return condition.kind == WindowsWfpGuardConditionKind::LocalInterface && condition.integerValue == 1U;
        }) && std::ranges::any_of(direct->conditions, [](const auto& condition) {
            return condition.kind == WindowsWfpGuardConditionKind::NextHopInterface && condition.integerValue == 1U;
        }), "direct permit did not require physical local and next-hop interface together");
    auto strict = makeWindowsWfpGuardDesiredState({}, {}, true);
    strict->filters.insert(strict->filters.end(), permits->begin(), permits->end());
    expect(classify(*strict, 1U, ipv4(203U, 0U, 113U, 9U), 6U, 443U, 45000U, engine, false, serviceIdentity) ==
            WindowsWfpGuardAction::Permit &&
        classify(*strict, 7U, ipv4(203U, 0U, 113U, 9U), 6U, 443U, 45000U, engine, false, serviceIdentity) ==
            WindowsWfpGuardAction::Block &&
        classify(*strict, 1U, ipv4(203U, 0U, 113U, 9U), 6U, 443U, 45000U, other) ==
            WindowsWfpGuardAction::Block,
        "direct permit widened the executable identity or escaped onto a TUN");
    expect(classify(*strict, 1U, ipv4(203U, 0U, 113U, 9U), 6U, 443U, 45000U, engine) ==
            WindowsWfpGuardAction::Block &&
        !devour::agent::makeWindowsWfpXrayEndpointPermits(ipv4Endpoint(), 1U, engine, SplitTunnelMode::Include),
        "ordinary user launching the same image borrowed the service's direct egress permit");
    UINT64 physical = 1U, tun = 7U;
    NativeAuthorizationFrame frame;
    frame.nextHop.type = FWP_UINT64; frame.nextHop.uint64 = &tun;
    frame.local.type = FWP_UINT64; frame.local.uint64 = &physical;
    frame.remote = ipv4(203U, 0U, 113U, 9U); frame.application = engine;
    frame.userIdentity = serviceIdentity;
    bool wrongNextHopBlocked = false;
    for (const auto& block : *permits) {
        if (!block.maximumWeight) continue;
        expect(devour::agent::detail::visitWindowsWfpGuardFilterProjection(block, [](const FWPM_FILTER0& filter) {
            return filter.action.type == FWP_ACTION_BLOCK && filter.weight.type == FWP_UINT64 &&
                filter.weight.uint64 && *filter.weight.uint64 == (std::numeric_limits<UINT64>::max)();
        }), "engine escape block did not outrank every ordinary permit range");
        if (nativeProjectionMatchesFrame(block, frame)) wrongNextHopBlocked = true;
    }
    expect(wrongNextHopBlocked, "a source-bound engine socket could still route into another TUN");
    frame.nextHop.type = FWP_EMPTY;
    for (const auto& block : *permits)
        if (block.maximumWeight) expect(!nativeProjectionMatchesFrame(block, frame),
            "numeric interface inequality blocked a response with absent next-hop evidence");
}

void connectedDnsGuardBlocksOnlyPhysicalPlaintextDnsAndRequiresActualTunnelEgress()
{
    const auto dns = devour::agent::makeWindowsWfpTunnelDnsProtection(
        std::vector<WindowsWfpGuardTunnel>{{7U, ipv4Endpoint()}});
    expect(dns && dns->size() == 16U, "dual-stack TCP/UDP DNS guard projection");
    WindowsWfpGuardDesiredState policy; policy.filters = *dns;
    for (const auto address : {ipv4(8U, 8U, 8U, 8U), ipv4(192U, 168U, 0U, 1U), ipv6()}) {
        for (const auto protocol : {6U, 17U}) {
            expect(classify(policy, 1U, address, protocol, 53U) == WindowsWfpGuardAction::Block &&
                classify(policy, 9U, address, protocol, 53U) == WindowsWfpGuardAction::Block &&
                classify(policy, 7U, address, protocol, 53U) == WindowsWfpGuardAction::Permit,
                "physical or foreign-LAN DNS escaped, or tunnel DNS was blocked");
            expect(classify(policy, 1U, address, protocol, 443U, 45000U, {}, true) == WindowsWfpGuardAction::Permit,
                "DNS guard introduced general traffic blocking");
        }
    }
    UINT64 tunnel = 7U, physical = 1U;
    NativeAuthorizationFrame frame;
    frame.local.type = FWP_UINT64; frame.local.uint64 = &tunnel;
    frame.nextHop.type = FWP_UINT64; frame.nextHop.uint64 = &physical;
    frame.flags.type = FWP_UINT32; frame.flags.uint32 = 0U;
    frame.remote = ipv4(1U, 1U, 1U, 1U); frame.port = 53U; frame.protocol = 17U;
    for (const auto& filter : *dns) if (filter.action == WindowsWfpGuardAction::Permit)
        expect(!nativeProjectionMatchesFrame(filter, frame), "tunnel source alone allowed physical DNS egress");
    frame.local.uint64 = &physical; frame.nextHop.uint64 = &tunnel;
    for (const auto& filter : *dns) if (filter.action == WindowsWfpGuardAction::Permit)
        expect(!nativeProjectionMatchesFrame(filter, frame), "physical source alone gained a tunnel DNS permit");
    frame.local.uint64 = &tunnel; frame.nextHop.type = FWP_EMPTY;
    frame.arrival.type = FWP_UINT64; frame.arrival.uint64 = &tunnel;
    frame.flags.uint32 = FWP_CONDITION_FLAG_IS_REAUTHORIZE;
    expect(std::ranges::any_of(*dns, [&](const auto& filter) {
        return filter.action == WindowsWfpGuardAction::Permit && nativeProjectionMatchesFrame(filter, frame);
    }), "tunnel DNS response reauthorization with absent next-hop evidence was blocked");
    frame.arrival.uint64 = &physical;
    for (const auto& filter : *dns) if (filter.action == WindowsWfpGuardAction::Permit)
        expect(!nativeProjectionMatchesFrame(filter, frame), "physical arrival gained DNS response authority");
    frame.flags.uint32 = 0U;
    frame.arrival.uint64 = &tunnel;
    for (const auto& filter : *dns) if (filter.action == WindowsWfpGuardAction::Permit)
        expect(!nativeProjectionMatchesFrame(filter, frame), "ordinary outbound empty next-hop gained DNS response authority");
    frame.flags.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
    expect(std::ranges::any_of(*dns, [&](const auto& filter) {
        return filter.action == WindowsWfpGuardAction::Permit && nativeProjectionMatchesFrame(filter, frame);
    }), "local port53 listener was not reachable");
    expect(std::ranges::all_of(*dns, [](const auto& filter) { return !filter.persistent; }),
        "DNS guard acquired crash-persistent blocking authority");
}

void corporateDnsNamespacesAndExactWfpExceptionsFollowPhysicalNetwork()
{
    using namespace devour::agent;
    const WireGuardIpAddress dc1 = ipv4(192U, 168U, 77U, 3U), dc2 = ipv4(192U, 168U, 77U, 8U);
    const std::array adapterSearch{std::wstring(L"Infra.Corp.Example.")};
    const std::array globalSearch{std::wstring(L"child.corp.example"), std::wstring(L"unrelated.example")};
    const std::array prefixes{WireGuardIpPrefix{ipv4(192U, 168U, 76U, 0U), 22U}};
    WindowsLanDnsBinding lan{.interfaceLuid = 1U, .interfaceIndex = 3U, .servers = {dc1, dc2},
        .sourceAddresses = {ipv4(192U, 168U, 77U, 2U)},
        .namespaces = makeWindowsLanDnsNamespaces(L"Site.Corp.Example", adapterSearch, L"corp.example",
            globalSearch, prefixes)};
    for (const std::string_view name : {"manager.site.corp.example", "_ldap._tcp.dc._msdcs.corp.example",
            "8.77.168.192.in-addr.arpa", "7.79.168.192.in-addr.arpa", "child.corp.example"})
        expect(windowsLanDnsMatches(name, lan.namespaces), "qualified corporate namespace was absent");
    for (const std::string_view name : {"api.other.example", "unrelated.example",
            "notcorp.example", "1.80.168.192.in-addr.arpa"})
        expect(!windowsLanDnsMatches(name, lan.namespaces), "unrelated namespace gained physical DNS");
    expect(!windowsLanDnsMatches("manager.corp.example",
        makeWindowsLanDnsNamespaces(L"hotel.example", {}, L"corp.example", globalSearch, prefixes)),
        "a joined computer sent its corporate namespace to an unrelated LAN");
    const WireGuardIpAddress ula{.family = WireGuardAddressFamily::Ipv6, .bytes = {0xfdU, 0x12U}};
    const std::array v6Prefix{WireGuardIpPrefix{ula, 15U}};
    const auto v6Zones = makeWindowsLanDnsNamespaces(L"", {}, L"", {}, v6Prefix);
    expect(v6Zones == std::vector<std::string>{"2.1.d.f.ip6.arpa", "3.1.d.f.ip6.arpa"},
        "non-nibble IPv6 prefix was not decomposed into exact reverse zones");

    auto rulesLan = lan;
    rulesLan.useRulesResolver = true;
    expect(!makeWindowsWfpLanDnsPermits(lan, {}) &&
        !makeWindowsWfpLanDnsPermits(rulesLan, std::span{lanDnsCallers}.first(1U)),
        "LAN DNS accepted missing identity proof");
    for (const bool strict : {false, true}) {
        auto native = std::make_shared<FakeWfpNativeApi>();
        WindowsWireGuardWfpLeakGuard guard(native);
        expect(guard.setBlockingEnabled(strict) && !guard.setLanDns(lan) && guard.install(7U, ipv4Endpoint()),
            "LAN DNS was granted before a payload or the fixture did not connect");
        expect(guard.setLanDns(lan) && native->lanDnsFilters.size() == 8U,
            "TCP/UDP DNS exceptions absent for the two controller IPs");
        expect(guard.setRoutingRules(7U, {}, {}, {}, 0U, true, strict) &&
            guard.setLanDns(rulesLan) && native->lanDnsFilters.size() == 16U,
            "rules mode refused effective LAN DNS in NoBlocking or signed LAN-enabled Strict");
        auto direct = makeWindowsWfpDirectLanPermits({.underlayLuid = 1U,
            .prefixes = {prefixes[0]}});
        expect(direct.has_value(), "existing LAN DNS block fixture invalid");
        const auto classifyLan = [&](const std::uint64_t luid, const WireGuardIpAddress& address,
                                     const std::uint8_t protocol, const WindowsWfpLanDnsCaller& caller) {
            // Blocks in each owned sublayer have to be resolved independently.
            const auto allows = [&](std::vector<WindowsWfpGuardFilter> filters) {
                filters.insert(filters.end(), native->lanDnsFilters.begin(), native->lanDnsFilters.end());
                return classify({.filters = std::move(filters)}, luid, address, protocol, 53U, 45000U,
                    caller.applicationId, true, caller.userSecurityDescriptor) == WindowsWfpGuardAction::Permit;
            };
            return allows(native->dnsFilters) && allows(*direct);
        };
        const auto& dnsCache = lanDnsCallers[0];
        const auto& agent = lanDnsCallers[1];
        for (const auto protocol : std::array<std::uint8_t, 2U>{6U, 17U}) {
            expect(!classifyLan(1U, dc1, protocol, {{0xffU}, {}}) &&
                !classifyLan(1U, dc1, protocol, {dnsCache.applicationId, {0xffU}}) &&
                !classifyLan(1U, dc1, protocol, {agent.applicationId, {0xffU}}) &&
                !classifyLan(1U, dc1, protocol, {{0xffU}, dnsCache.userSecurityDescriptor}),
                "an unrelated process reached the connected LAN resolver");
            expect(classifyLan(1U, dc1, protocol, dnsCache) && classifyLan(1U, dc2, protocol, dnsCache) &&
                classifyLan(1U, dc1, protocol, agent) && !classifyLan(2U, dc2, protocol, dnsCache) &&
                !classifyLan(1U, ipv4(192U, 168U, 77U, 9U), protocol, dnsCache) &&
                !classifyLan(1U, ipv4(8U, 8U, 8U, 8U), protocol, dnsCache),
                "exact LAN DNS exception widened its physical egress or did not resolve the own-sublayer block");
            UINT64 physical = 1U;
            NativeAuthorizationFrame frame{.nextHop = {.type = FWP_UINT64, .uint64 = &physical},
                .local = {.type = FWP_UINT64, .uint64 = &physical}, .remote = dc1, .protocol = protocol,
                .port = 53U, .application = dnsCache.applicationId, .userIdentity = dnsCache.userSecurityDescriptor};
            const auto nativePermit = [&] {
                return std::ranges::any_of(native->lanDnsFilters,
                    [&](const auto& filter) { return nativeProjectionMatchesFrame(filter, frame); });
            };
            expect(nativePermit(), "native authorization lost the Dnscache selectors");
            frame.userIdentity = agent.userSecurityDescriptor;
            expect(!nativePermit(), "native authorization admitted svchost with a different token");
            frame.application = agent.applicationId;
            expect(nativePermit(), "native authorization lost the rules resolver selectors");
            frame.userIdentity = {};
            expect(!nativePermit(), "native authorization admitted the agent image with a user token");
        }
        for (const auto& permit : native->lanDnsFilters)
            expect(detail::visitWindowsWfpGuardFilterProjection(permit, [](const auto& filter) {
                return filter.action.type == FWP_ACTION_PERMIT &&
                    !(filter.flags & FWPM_FILTER_FLAG_CLEAR_ACTION_RIGHT) &&
                    !(filter.flags & FWPM_FILTER_FLAG_PERSISTENT);
            }), "an unrelated provider could be overridden or a LAN DNS exception could survive process death");

        expect(guard.setRoutingRules(7U, {}, {}, {}, 0U, false) && guard.setLanDns(lan) &&
            !classifyLan(1U, dc1, 17U, agent) && classifyLan(1U, dc1, 17U, dnsCache),
            "leaving rules mode retained raw socket authority or revoked Dnscache");
        auto replacement = lan;
        replacement.interfaceLuid = 2U;
        replacement.interfaceIndex = 8U;
        replacement.namespaces = {"other.example"};
        replacement.servers = {ipv4(10U, 42U, 1U, 9U)};
        replacement.sourceAddresses = {ipv4(10U, 42U, 1U, 2U)};
        expect(guard.install(8U, ipv4Endpoint()) && guard.setLanDns(replacement) && guard.remove(7U) &&
            native->lanDnsFilters == *makeWindowsWfpLanDnsPermits(replacement, std::span{lanDnsCallers}.first(1U)),
            "underlay change and reserve promotion retained stale DNS exceptions");
        expect(guard.remove(8U) && native->lanDnsFilters.empty() && native->dnsFilters.empty(),
            "disconnect retained a scoped LAN DNS exception");
    }

    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    lan.requiresNoBlocking = true;
    expect(guard.setBlockingEnabled(false) && guard.install(7U, ipv4Endpoint()) &&
        guard.setRoutingRules(7U, {}, {}, {}, 0U, true, false) && guard.setLanDns(lan) &&
        guard.setBlockingEnabled(true) && native->lanDnsFilters.empty() && !guard.setLanDns(lan),
        "a NoBlocking DNS exception survived a switch to Strict");
}

void independentAleConnectFiltersAreOutsideDevourDnsOwnership()
{
    using namespace devour::agent;
    const auto ownership = ownedPolicySnapshot();
    constexpr std::uint64_t physical = 1U, tunnel = 7U;
    const WireGuardIpPrefix aiService{ipv4(203U, 0U, 113U, 80U), 32U};
    const WindowsWfpGuardFilter foreignBlock{.action = WindowsWfpGuardAction::Block, .weight = 1U,
        .conditions = {{.kind = WindowsWfpGuardConditionKind::RemoteAddress, .addressPrefix = aiService},
            {.kind = WindowsWfpGuardConditionKind::IpProtocol, .integerValue = 6U},
            {.kind = WindowsWfpGuardConditionKind::RemotePort, .integerValue = 443U}}};
    auto foreignPermit = foreignBlock;
    foreignPermit.action = WindowsWfpGuardAction::Permit;
    foreignPermit.weight = 2U;
    foreignPermit.conditions.push_back({.kind = WindowsWfpGuardConditionKind::LocalInterface, .integerValue = tunnel});
    WindowsWfpGuardDesiredState foreignPolicy;
    foreignPolicy.filters = {foreignBlock, foreignPermit};
    auto foreignObjects = ownership;
    foreignObjects.filters = {{.blockAction = true}, {.permitAction = true}};
    FakeOwnedPolicyRemovalTransaction foreignRemoval(foreignObjects);
    const auto checkForeignOwnership = [&] {
        expect(!windowsWfpOwnedBlockIsSafeToRemove(ownership, foreignObjects.filters[0], true) &&
            !windowsWfpOwnedPermitIsSafeToRemove(ownership, foreignObjects.filters[1], false) &&
            !removeWindowsWfpOwnedPolicyTransaction(foreignRemoval) && foreignRemoval.deleteFilterCalls == 0U &&
            foreignRemoval.state == foreignObjects,
            "exact-owned cleanup acquired authority over either action in the other provider and sublayer");
    };
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    native->publicationAdmission = [](const auto& desired) { return !desired.globalGuardEnabled; };
    expect(guard.setBlockingEnabled(false) && guard.install(tunnel, ipv4Endpoint()),
        "unrelated provider prevented a NoBlocking connection");
    const auto resolver = ipv4(8U, 8U, 8U, 8U);
    const auto checkEgress = [&](const bool connected) {
        // Sublayers classify independently. An ordinary Devour permit on an
        // unmatched flow cannot override the owner's terminating block.
        WindowsWfpGuardDesiredState dnsPolicy;
        dnsPolicy.filters = native->dnsFilters;
        const auto permitted = [&](const auto luid, const auto& address, const auto protocol, const auto port) {
            const auto permits = [&](const auto& sublayer) {
                return classify(sublayer, luid, address, protocol, port, 45000U, {}, true) ==
                    WindowsWfpGuardAction::Permit;
            };
            return permits(foreignPolicy) && permits(dnsPolicy) && (!native->state || permits(*native->state));
        };
        expect(!permitted(physical, aiService.address, 6U, 443U), "owner's physical AI egress block disappeared");
        if (connected) {
            expect(permitted(tunnel, aiService.address, 6U, 443U), "owner's exact tunnel AI egress permit was blocked");
            for (const auto protocol : {6U, 17U}) {
                expect(permitted(tunnel, resolver, protocol, 53U) && !permitted(physical, resolver, protocol, 53U),
                    "public DNS escaped the owned tunnel or stopped working there");
            }
        }
        checkForeignOwnership();
    };
    checkEgress(true);
    for (int cycle = 0; cycle < 2; ++cycle) {
        expect(guard.setRoutingRules(tunnel, {}, {aiService}, {}) && guard.observe(tunnel, ipv4Endpoint()),
            "independent ALE_AUTH_CONNECT provider prevented native rules admission");
        checkEgress(true);
        expect(guard.setRoutingRules(tunnel, {}, {}, {}, 0U, false) && guard.observe(tunnel, ipv4Endpoint()),
            "native rules retirement failed with the independent provider installed");
        checkEgress(true);
    }
    expect(guard.remove(tunnel) && native->dnsFilters.empty(), "Devour retained its connected DNS guard after disconnect");
    checkEgress(false);
}

void dnsGuardFollowsPayloadLifetimeInNoBlockingForEveryEnginePath()
{
    for (const bool managed : {false, true}) {
        auto native = std::make_shared<FakeWfpNativeApi>();
        WindowsWireGuardWfpLeakGuard guard(native);
        expect(guard.setBlockingEnabled(false), "NoBlocking DNS fixture");
        expect(managed ? guard.installAgentManagedEndpointOnly(7U, ipv4Endpoint())
            : guard.installEndpointOnly(7U, ipv4Endpoint()), "reserve endpoint admission");
        expect(native->dnsFilters.empty(), "reserve endpoint armed DNS without payload authority");
        expect(managed ? guard.installAgentManagedTunnel(7U, ipv4Endpoint()) : guard.install(7U, ipv4Endpoint()),
            "payload DNS admission");
        expect(native->dnsFilters.size() == 16U && native->blockPublications == 0U,
            "NoBlocking omitted narrow DNS guard or armed general blocking");
        const auto activeDns = native->dnsFilters;
        const auto dnsWrites = native->dnsReconcileCalls;
        expect(guard.setInversePolicy(false, {}) && native->dnsFilters == activeDns &&
            native->dnsReconcileCalls == dnsWrites,
            "Sites Exclude/Off maintenance removed active DNS protection");
        native->failDnsReadback = true;
        expect(!guard.setInversePolicy(false, {}) && native->dnsFilters == activeDns &&
            native->dnsReconcileCalls == dnsWrites,
            "Sites Exclude/Off maintenance accepted missing DNS protection or republished the live DNS policy");
        expect(!(managed ? guard.observeAgentManagedTunnel(7U, ipv4Endpoint()) : guard.observe(7U, ipv4Endpoint())),
            "lost DNS guard readback still reported a healthy tunnel");
        native->failDnsReadback = false;
        expect(guard.setInversePolicy(false, {}) && native->dnsFilters == activeDns &&
            native->dnsReconcileCalls == dnsWrites,
            "Sites Exclude/Off maintenance could not retry live DNS readback without policy churn");
        expect(guard.remove(7U) && native->dnsFilters.empty(), "last tunnel removal left physical DNS blocked");
        native->failDnsPublication = true;
        expect(!(managed ? guard.installAgentManagedTunnel(7U, ipv4Endpoint()) : guard.install(7U, ipv4Endpoint())) &&
            guard.tunnelCount() == 0U, "DNS publication failure admitted a new connected payload");
    }
}

void dnsGuardKeepsEveryLivePayloadAndExcludesLanAndStaleInterfaces()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(guard.setBlockingEnabled(false) && guard.install(7U, ipv4Endpoint()) && guard.install(8U, ipv4Endpoint()),
        "two live DNS payload fixtures");
    expect(native->dnsFilters.size() == 24U, "make-before-break lost a live DNS interface");
    expect(guard.remove(7U) && native->dnsFilters.size() == 16U, "retiring one payload removed all DNS protection");
    WindowsWfpGuardDesiredState dns; dns.filters = native->dnsFilters;
    expect(classify(dns, 7U, ipv4(8U, 8U, 8U, 8U), 17U, 53U) == WindowsWfpGuardAction::Block &&
        classify(dns, 8U, ipv4(8U, 8U, 8U, 8U), 17U, 53U) == WindowsWfpGuardAction::Permit,
        "retired interface retained DNS escape authority");
    const auto lan = devour::agent::makeWindowsWfpTunnelDnsProtection(std::vector<WindowsWfpGuardTunnel>{
        {.interfaceLuid = 9U, .endpoint = ipv4Endpoint(), .lanRoutes = {{ipv4(10U, 0U, 0U, 0U), 8U}}}});
    expect(lan && lan->empty() && !devour::agent::makeWindowsWfpTunnelDnsProtection(
        std::vector<WindowsWfpGuardTunnel>{{0U, ipv4Endpoint()}}), "LAN or invalid interface gained DNS tunnel authority");
}

void dnsGuardFollowsDefaultDnsPathForAllFiveModesAndEveryEnginePath()
{
    using devour::agent::SplitTunnelMode;
    struct Mode {
        const char* name;
        bool sitesInclude;
        bool sitesExclude;
        SplitTunnelMode applications;
        bool tunnelDnsDefault;
    };
    const std::vector<Mode> modes{
        {"Full", false, false, SplitTunnelMode::Off, true},
        {"Sites Exclude", false, true, SplitTunnelMode::Off, true},
        {"Apps Exclude", false, false, SplitTunnelMode::Exclude, true},
        {"Sites Include", true, false, SplitTunnelMode::Off, false},
        {"Apps Include", true, false, SplitTunnelMode::Include, false},
    };
    const std::string executable = "C:\\Apps\\Selected.exe";
    const std::vector<std::uint8_t> selectedApp(executable.begin(), executable.end()), otherApp{'o', 't', 'h', 'e', 'r'};
    const auto selected = ipv4(203U, 0U, 113U, 19U);
    for (const auto& mode : modes) {
        for (const bool managed : {false, true}) {
            for (const bool blocking : {false, true}) {
                auto native = std::make_shared<FakeWfpNativeApi>();
                WindowsWireGuardWfpLeakGuard guard(native);
                const std::string label = std::string(mode.name) + (managed ? " managed" : " native") +
                    (blocking ? " blocking" : " NoBlocking");
                expect(guard.setBlockingEnabled(blocking) &&
                    guard.setApplicationPolicy(mode.applications, mode.applications == SplitTunnelMode::Off
                        ? std::vector<std::string>{} : std::vector<std::string>{executable}) &&
                    guard.setInversePolicy(mode.sitesInclude,
                        mode.sitesInclude ? std::vector<WireGuardIpPrefix>{{selected, 32U}} : std::vector<WireGuardIpPrefix>{}) &&
                    (managed ? guard.installAgentManagedTunnel(7U, ipv4Endpoint()) : guard.install(7U, ipv4Endpoint())),
                    label + " payload admission");
                if (mode.sitesExclude)
                    expect(guard.setBypass(7U, {{selected, 32U}}), label + " site bypass publication");
                expect(native->dnsFilters.size() == (mode.tunnelDnsDefault ? 16U : 0U),
                    label + " selected the wrong default DNS path");
                WindowsWfpGuardDesiredState dns;
                dns.filters = native->dnsFilters;
                for (const auto address : {ipv4(1U, 1U, 1U, 1U), ipv4(8U, 8U, 8U, 8U), ipv6()}) {
                    for (const auto protocol : {6U, 17U}) {
                        expect(classify(dns, 1U, address, protocol, 53U, 45000U, otherApp, true) ==
                            (mode.tunnelDnsDefault ? WindowsWfpGuardAction::Block : WindowsWfpGuardAction::Permit) &&
                            classify(dns, 7U, address, protocol, 53U, 45000U, otherApp, true) == WindowsWfpGuardAction::Permit,
                            label + " physical/tunnel TCP or UDP DNS result");
                        if (!mode.tunnelDnsDefault)
                            expect(native->state && classify(*native->state, 1U, address, protocol, 53U,
                                45000U, otherApp, true) == WindowsWfpGuardAction::Permit,
                                label + " ordinary selector policy blocks unselected direct DNS");
                    }
                }
                if (mode.sitesInclude) {
                    expect(native->state &&
                        classify(*native->state, 1U, selected, 6U, 443U, 45000U, otherApp, true) == WindowsWfpGuardAction::Block &&
                        classify(*native->state, 7U, selected, 6U, 443U, 45000U, otherApp, true) == WindowsWfpGuardAction::Permit,
                        label + " selected destination lost tunnel-only protection");
                }
                if (mode.applications == SplitTunnelMode::Include)
                    expect(native->state && classify(*native->state, 1U, ipv4(198U, 51U, 100U, 40U),
                        6U, 443U, 45000U, selectedApp, true) == WindowsWfpGuardAction::Block,
                        label + " selected application gained direct egress");
                expect(managed ? guard.observeAgentManagedTunnel(7U, ipv4Endpoint()) : guard.observe(7U, ipv4Endpoint()),
                    label + " Online observation");
                native->failDnsReadback = true;
                expect(!(managed ? guard.observeAgentManagedTunnel(7U, ipv4Endpoint()) : guard.observe(7U, ipv4Endpoint())),
                    label + " accepted unavailable DNS presence/absence proof");
                native->failDnsReadback = false;
                expect(guard.remove(7U) && native->dnsFilters.empty(), label + " payload DNS retirement");
            }
        }
    }
}

void dnsGuardReconcilesLiveIncludeTransitionsAndRetriesNativeFailures()
{
    using devour::agent::SplitTunnelMode;
    const std::vector<WireGuardIpPrefix> selected{{ipv4(203U, 0U, 113U, 19U), 32U}};
    for (const bool managed : {false, true}) {
        auto native = std::make_shared<FakeWfpNativeApi>();
        WindowsWireGuardWfpLeakGuard guard(native);
        expect(guard.setBlockingEnabled(false) &&
            (managed ? guard.installAgentManagedTunnel(7U, ipv4Endpoint()) : guard.install(7U, ipv4Endpoint())) &&
            native->dnsFilters.size() == 16U, "live Full DNS transition fixture");
        const auto select = [&](const bool include, const SplitTunnelMode applications) {
            return guard.setApplicationPolicy(applications, applications == SplitTunnelMode::Off
                ? std::vector<std::string>{} : std::vector<std::string>{"C:\\Apps\\Selected.exe"}) &&
                guard.setInversePolicy(include, include ? selected : std::vector<WireGuardIpPrefix>{});
        };
        expect(select(true, SplitTunnelMode::Off) && native->dnsFilters.empty(), "Full to Sites Include retained physical DNS block");
        expect(select(false, SplitTunnelMode::Off) && native->dnsFilters.size() == 16U, "Sites Include to Sites Exclude omitted DNS guard");
        expect(select(true, SplitTunnelMode::Include) && native->dnsFilters.empty(), "Sites Exclude to Apps Include retained DNS block");
        expect(select(false, SplitTunnelMode::Exclude) && native->dnsFilters.size() == 16U, "Apps Include to Apps Exclude omitted DNS guard");
        const auto unchangedWrites = native->dnsReconcileCalls;
        expect(select(false, SplitTunnelMode::Off) && native->dnsFilters.size() == 16U &&
            native->dnsReconcileCalls == unchangedWrites, "Apps Exclude to Full rewrote unchanged tunnel-default DNS policy");

        native->failDnsPublication = true;
        expect(!select(true, SplitTunnelMode::Off) && native->state && native->state->inverseMode &&
            native->dnsFilters.size() == 16U, "failed Include DNS withdrawal hid committed selector authority");
        native->failDnsPublication = false;
        expect(select(true, SplitTunnelMode::Off) && native->dnsFilters.empty(), "same-mode Include retry failed to withdraw stale DNS block");
        const auto includeWrites = native->dnsReconcileCalls;
        native->failDnsReadback = true;
        expect(!select(true, SplitTunnelMode::Off) && native->dnsReconcileCalls == includeWrites,
            "Include maintenance accepted unknown DNS absence or needlessly republished it");
        native->failDnsReadback = false;
        const auto includeState = native->state;
        native->failDnsPublication = true;
        expect(!select(false, SplitTunnelMode::Off) && native->state == includeState && native->dnsFilters.empty(),
            "failed tunnel-default DNS admission committed an unguarded selector transition");
        native->failDnsPublication = false;
        native->failReconcile = true;
        expect(!select(false, SplitTunnelMode::Off) && native->state == includeState && native->dnsFilters.empty(),
            "failed selector commit left the previous Include DNS path blocked");
        native->failReconcile = false;
        expect(select(false, SplitTunnelMode::Off) && native->dnsFilters.size() == 16U,
            "tunnel-default DNS transition could not retry safely");
        guard.stopConnectionProtection();
        expect(guard.releaseFailedNormalPolicy() && native->dnsFilters.empty(), "terminal Stop retained transitioned DNS policy");
    }
}

void terminalBypassWithdrawalIsIdempotentOnlyAfterFreshOpenProof()
{
    auto native = std::make_shared<FakeWfpNativeApi>();
    WindowsWireGuardWfpLeakGuard guard(native);
    expect(!guard.setBypass(7U, {}) && !guard.setBypass(7U, {{ipv4(8U,8U,8U,8U),32U}}),
        "unowned or active missing payload accepted bypass publication");
    expect(guard.setBlockingEnabled(false) && guard.install(7U, ipv4Endpoint()) &&
        guard.setBypass(7U, {{ipv4(104U,26U,13U,205U),32U}}), "terminal bypass setup");
    guard.interruptBlockingOpenOnly(); guard.stopConnectionProtection();
    expect(guard.releaseFailedNormalPolicy() && guard.tunnelCount() == 0U,
        "terminal release did not retire payload before network rollback");
    const auto writes = native->reconcileCalls;
    native->failRead = true;
    expect(!guard.setBypass(7U, {}), "unavailable full-scope Open readback accepted bypass withdrawal");
    native->failRead = false; native->unknownOwnedBlock = true;
    expect(!guard.setBypass(7U, {}), "retained BLOCK accepted bypass withdrawal");
    native->unknownOwnedBlock = false; native->failDnsReadback = true;
    expect(!guard.setBypass(7U, {}), "unknown DNS guard absence accepted bypass withdrawal");
    native->failDnsReadback = false;
    expect(guard.setBypass(7U, {}) && guard.setBypass(7U, {}) && native->reconcileCalls == writes &&
        !guard.setBypass(7U, {{ipv4(8U,8U,8U,8U),32U}}),
        "proven repeated terminal withdrawal rebuilt policy or granted new bypass authority");
}

void terminalStopRequiresDnsGuardWithdrawalAndPositiveReadbackBeforeOpenCompletion()
{
    for (const bool disable : {false, true}) {
        auto native = std::make_shared<FakeWfpNativeApi>();
        WindowsWireGuardWfpLeakGuard guard(native);
        expect(guard.setBlockingEnabled(false) && guard.install(7U, ipv4Endpoint()) && !native->dnsFilters.empty(),
            "terminal DNS guard fixture");
        guard.stopConnectionProtection();
        native->failDnsPublication = true;
        expect(!(disable ? guard.disableGlobalGuard() : guard.releaseFailedNormalPolicy()) && !native->dnsFilters.empty(),
            "Stop claimed open completion after failed connected DNS withdrawal");
        native->failDnsPublication = false;
        native->failDnsReadback = true;
        expect(!(disable ? guard.disableGlobalGuard() : guard.releaseFailedNormalPolicy()),
            "Stop claimed open completion without positive DNS guard absence proof");
        native->failDnsReadback = false;
        expect((disable ? guard.disableGlobalGuard() : guard.releaseFailedNormalPolicy()) && native->dnsFilters.empty() &&
                guard.tunnelCount() == 0U,
            "Stop could not retry connected DNS withdrawal");
        expect(guard.beginConnectionProtection() && guard.install(8U, ipv4Endpoint()) && native->dnsFilters.size() == 16U,
            "new Connect restored a stale stopped payload DNS interface");
    }
}

void periodicObservationsShareOneRecentProofOnly()
{
    using namespace devour::agent;
    using Reuse = WindowsWfpObservationReuse;
    using Scope = WindowsPeriodicObservationScope;
    using namespace std::chrono_literals;
    expect(!Scope::active(), "commands inherited the status poll scope");
    {
        const Scope poll;
        bool worker = true;
        std::thread([&] { worker = Scope::active(); }).join();
        expect(Scope::active() && !worker, "status poll scope left its own thread");
        { const Scope command(false); expect(!Scope::active(), "a nested command kept reusing poll proofs"); }
        expect(Scope::active(), "status poll scope was not restored");
    }
    expect(!Scope::active(), "status poll scope outlived its poll");

    const auto state = [](const std::uint64_t luid) {
        return *makeWindowsWfpGuardDesiredState(std::vector<WindowsWfpGuardTunnel>{
            {.interfaceLuid = luid, .endpoint = ipv4Endpoint()}}, {}, true);
    };
    const auto desired = state(7U);
    const auto start = Reuse::Clock::now();
    Reuse reuse;
    expect(!reuse.matches(desired, 1U, start), "an empty cache proved a policy");
    reuse.rememberMatch(desired, 1U, start);
    expect(reuse.matches(desired, 1U, start) && reuse.matches(desired, 1U, start + 999ms) &&
        !reuse.matches(desired, 1U, start + 1s) && !reuse.matches(desired, 1U, start - 1ms),
        "a proof outlived one second from its own native read");
    expect(!reuse.matches(state(8U), 1U, start), "one policy proved another");
    expect(!reuse.matches(desired, 2U, start), "a proof survived a blocking interruption");
    reuse.clear();
    expect(!reuse.matches(desired, 1U, start), "a mutation kept the earlier proof");
    for (std::uint64_t luid = 1U; luid <= Reuse::MaximumEntries + 1U; ++luid) reuse.rememberMatch(state(luid), 1U, start);
    expect(!reuse.matches(state(1U), 1U, start) && reuse.matches(state(Reuse::MaximumEntries + 1U), 1U, start),
        "the proof cache is not bounded");

    expect(!reuse.policy(1U, start), "an exact proof answered the general policy question");
    reuse.rememberPolicy(WindowsWfpProtectionObservation::Protected, 1U, start);
    expect(reuse.policy(1U, start + 999ms) == WindowsWfpProtectionObservation::Protected &&
        !reuse.policy(1U, start + 1s) && !reuse.policy(2U, start), "the policy answer outlived its proof");
    reuse.clear();
    expect(!reuse.policy(1U, start), "a mutation kept the earlier policy answer");
}

} // namespace

int main()
{
    const std::vector<std::pair<
        std::string,
        std::function<void()>>> tests{
        {"WG routing rules arbitrate Direct, Proxy and absolute dual-stack Block", routingRuleFiltersEnforceEachForwardingAction},
        {"status polls share one recent firewall proof", periodicObservationsShareOneRecentProofOnly},
        {"WG routing blocks project exact native protocols and have distinct durable identities", routingRuleBlocksUseNativeProtocolAndDistinctIdentities},
        {"WG active and reserve routing rules respect NoBlocking and Strict", liveRoutingRulesKeepExplicitBlocksAndRespectKillSwitch},
        {"NoBlocking routing rules die with their owner", noBlockingRoutingRulesLeaveNoBlocksAfterOwnerLifetime},
        {"NoBlocking split selectors enforce in session and expire on rundown", noBlockingSelectiveRulesRetainEnforcementButExpireOnRundown},
        {"bootstrap split selectors only survive rundown with persistent protection", bootstrapSelectorsOnlySurviveRundownWithPersistentProtection},
        {"partial tunnel IPv6 protection is confined to public underlay egress", partialTunnelIpv6ProtectionMatchesOnlyPublicUnderlayEgress},
        {"session IPv6 protection follows owner and payload", sessionIpv6ProtectionFollowsOwnerAndPayload},
        {"owner Stop retires exact routing rules after verified native opening", stoppedRoutingRulesRequireFreshNativeOpeningBeforeExactRetirement},
        {"WG routing rules preserve LAN except explicit blocks", routingRulesKeepVerifiedLanAndDiscoveryReachable},
        {"terminal Stop requires DNS guard withdrawal/readback and retries failures", terminalStopRequiresDnsGuardWithdrawalAndPositiveReadbackBeforeOpenCompletion},
        {"terminal bypass withdrawal accepts retired metadata only after fresh Open and DNS proof", terminalBypassWithdrawalIsIdempotentOnlyAfterFreshOpenProof},
        {"connected DNS guard blocks physical TCP/UDP53 only and requires actual tunnel egress", connectedDnsGuardBlocksOnlyPhysicalPlaintextDnsAndRequiresActualTunnelEgress},
        {"corporate namespaces and exact DNS exceptions follow LAN, promotion and teardown", corporateDnsNamespacesAndExactWfpExceptionsFollowPhysicalNetwork},
        {"independent ALE_AUTH_CONNECT provider stays outside Devour DNS ownership", independentAleConnectFiltersAreOutsideDevourDnsOwnership},
        {"NoBlocking DNS guard follows every engine payload lifetime and fails admission on loss", dnsGuardFollowsPayloadLifetimeInNoBlockingForEveryEnginePath},
        {"DNS guard keeps every live payload and excludes stale LAN interfaces", dnsGuardKeepsEveryLivePayloadAndExcludesLanAndStaleInterfaces},
        {"DNS guard follows Full/Sites/Apps default DNS paths across every engine and protection mode", dnsGuardFollowsDefaultDnsPathForAllFiveModesAndEveryEnginePath},
        {"DNS guard reconciles live Include transitions and retries publication/readback failures", dnsGuardReconcilesLiveIncludeTransitionsAndRetriesNativeFailures},
        {"managed AWG metadata absent/Normal/Strict keeps exact soft permit and lifetimes", managedAwgNativeEnsuresGuardMetadataInEveryProtectionMode},
        {"managed AWG metadata refs preserve independent leases through open cleanup", managedAwgNativeMetadataReferencesSurviveOpenCleanupAndIndependentRemoval},
        {"managed AWG metadata ownership and committed readback fail closed", managedAwgNativeMetadataReadbackAndOwnershipFailClosed},
        {"managed AWG native two live dynamic providers and independent removal", managedAwgNativePermitsHaveIndependentDynamicProviders},
        {"managed AWG native crash recovery and exact provider readback", managedAwgNativeCrashRecoveryAndProviderReadback},
        {"managed AWG exact native failure diagnostics survive cleanup", managedAwgNativeFailuresKeepExactStatusThroughCleanup},
        {"managed AWG fixed-provider mutation reproduces native collision", managedAwgNativeProviderMutationReproducesTheOriginalConflict},
        {"managed AWG held-file SHA256 and path policy diagnostics", managedAwgNativeHashAndPathPolicyRemainFailClosed},
        {"managed AWG global reconcile and proof diagnostics", managedAwgGlobalGuardDiagnosticsSeparateReconcileAndProof},
        {"managed AWG registry publication fences commit and rolls back failure", managedAwgRegistryPublicationFencesCommitAndRollsBackFailure},
        {"coordinator block-first existing roles and readback", coordinatorBlockFirstUsesOnlyExistingRolesAndRequiresReadback},
        {"inverse dual-stack selected guard survives disconnect and NoBlocking", inverseGuardRetainsOnlySelectedDestinationsAcrossDisconnectAndNoBlocking},
        {"per-application modes atomic identity, disconnect protection and explicit release", applicationGuardRoutesBothModesAndSurvivesDisconnectWithoutWideningIdentity},
        {"live per-application VPN-only union and exact rollback", liveApplicationGuardKeepsTheVpnOnlyUnion},
        {"per-application unavailable executable preserves other selectors", missingApplicationLeavesTheOtherSelectorsArmed},
        {"direct Xray permits physical engine-only and inverse priority", directXrayPermitsRequireThePinnedEngineAndPhysicalSourceAndRespectInverseSites},
        {"combined Xray LAN bypass requires the pinned system engine", combinedXrayLanBlockPermitsOnlyThePinnedServiceImage},
        {"protection observation ownership and complete global policy", protectionObservationRejectsIncompleteDisabledOrForeignPolicy},
        {"invalid inputs", invalidInputsDoNotReachNativeBoundary},
        {"IPv4 matrix", ipv4StateHasExactArbitrationMatrix},
        {"IPv6 matrix", ipv6StateUsesExactAddressAndDualStackMaintenance},
        {"second tunnel adds its own filters",
         secondTunnelAddsItsOwnFiltersInsteadOfReplacing},
        {"blocks persistent, permits not",
         blocksArePersistentAndPermitsAreNot},
        {"Normal hard crash drops global and LAN blocks; Strict explicit",
         normalCrashLifetimeIncludesGlobalAndLanBlocksButStrictRemainsExplicit},
        {"failed Normal cleanup clears owned debt, refuses foreign",
         failedNormalCleanupIgnoresCacheDebtButRefusesForeignPolicy},
        {"NoBlocking suppresses every engine block path", noBlockingRemovesOldBlocksAndSuppressesEveryEngineGuardPath},
        {"NoBlocking foreign refusal never rearms", noBlockingRefusesForeignPolicyWithoutRearming},
        {"proven NoBlocking ticks leave WFP untouched", provenOpenModeTicksDoNotTouchBfeAndBlockingInvalidatesItsProof},
        {"working blocking policy survives unavailable health read only", unavailableHealthReadKeepsOnlyAnUnchangedPositivelyObservedPolicy},
        {"startup WFP unknown and confirmed debt stay distinct", unavailableStartupReadIsUnknownButConfirmedOwnedDebtSurvivesIt},
        {"bounded unknown startup does not gate NoBlocking engines", boundedUnknownStartupMayRunOpenWithoutFurtherWfpIo},
        {"deferred retry backoff clears historical BLOCK after BFE recovers", deferredOpenRetryBackoffClearsHistoricalBlocksAfterBfeRecovers},
        {"deferred retry keeps health free and fences a new blocking mode", deferredNativeRetryDoesNotHoldHealthMutexAndFencesNewBlockingMode},
        {"obsolete owned blocks released without retained-policy merge", openModeRecoversUnknownOwnedBlocksWithoutRetainedPolicyReconciliation},
        {"obsolete block removal exact container ownership", obsoleteOwnedBlockRemovalRequiresBothContainerKeysAndMarkers},
        {"direct action selectors retain every ownership predicate candidate", directActionEnumerationSelectorsPreserveEveryRemovalCandidate},
        {"obsolete direct actions read-only recognition and full cleanup", obsoleteDirectActionsRemainReadOnlyRecognisableAndFullyRemovable},
        {"foreign split payload and exact transport have no user leaks", foreignSplitPermitsPreservePayloadAndTransportWithoutUserLeaks},
        {"current direct LAN shares exact IPv4 IPv6 interface policy", directLanPolicyRequiresAssignedOnLinkIpv4AndIpv6OnCurrentUnderlay},
        {"native empty next-hop response reauthorization remains narrow", responseReauthorizationUsesNativeEmptyNextHopWithoutOpeningOutbound},
        {"SS TCP/UDP exact application interface and peer binding", shadowsocksTcpUdpPermitsAreBoundToPinnedApplicationPeerAndPhysicalInterface},
        {"coexistence verified atomic publication preserves blocking", coexistencePublicationPreservesBlocksOnAtomicReplacementFailure},
        {"Normal coexistence policy rearms through foreign tunnel flaps and respects Stop", normalProtectionRearmsAfterForeignTunnelFlaps},
        {"coexistence native BFE weights and failure context", coexistenceNativePublicationUsesValidWeightsAndExactFailureDetails},
        {"emergency open is lock-free and late native commits stay open", emergencyOpenDoesNotWaitForGuardAndFencesLateNativeCommit},
        {"network notifications never queue interrupted BFE sweeps", networkNotificationsCannotQueueInterruptedBfeSweeps},
        {"production stopped Connect waits for actual native State mutex", liveComposition::productionStoppedConnectWaitsForActualNativeStateMutex},
        {"production Connect bounds stalled State contention and safely retries", liveComposition::productionConnectReturnsPromptlyOnStalledNativeStateAndRetriesSafely},
        {"actual native State cleanup deadline retains Stop and retries", liveComposition::actualNativeStateCleanupDeadlineRetainsStopAndCanRetry},
        {"newer Stop preempts actual native State cleanup wait", liveComposition::newerStopPreemptsActualNativeStateCleanupWait},
        {"native stopped cleanup keeps both proofs and rejects Stop during either", liveComposition::nativeStoppedCleanupKeepsBothProofsAndRejectsStopDuringEither},
        {"wrapper Stop after capture keeps both fences and permits authorized retry", liveComposition::wrapperStopAfterCaptureCannotClearFenceOrPoisonRetry},
        {"owner Stop interrupts address and application selective protection", ownerStopInterruptsSelectivePoliciesAndForbidsLateRearm},
        {"NoBlocking retains address/application selectors through failure and reconnect until Stop", noBlockingRetainsAddressAndApplicationSelectorsUntilOwnerStop},
        {"stopped Exclude session admits dormant Include or Off before interruption reset", stoppedExcludeSessionAdmitsDormantIncludeBeforeInterruptionReset},
        {"inverse service stages Include after stopped Exclude and explicit Off admits sites Exclude", inverseServiceAdmitsAfterStoppedExcludeAndReconcilesExplicitOff},
        {"production coordinator Stop then fresh client dormant Off", productionStoppedSessionAdmitsOffFromFreshClient},
        {"production coordinator Stop then fresh client dormant Exclude", productionStoppedSessionAdmitsExcludeFromFreshClient},
        {"production coordinator Stop then fresh client dormant Include", productionStoppedSessionAdmitsIncludeFromFreshClient},
        {"production coordinator Stop then fresh client dormant sites Exclude", productionStoppedSessionAdmitsSiteExcludeFromFreshClient},
        {"production coordinator Stop then fresh client dormant sites Include", productionStoppedSessionAdmitsSiteIncludeFromFreshClient},
        {"production coordinator Full Stop then fresh client Apps Exclude admission and Connect", productionStoppedFullSessionAdmitsAppExcludeFromFreshClient},
        {"production coordinator Full Stop then fresh client Apps Include admission and Connect", productionStoppedFullSessionAdmitsAppIncludeFromFreshClient},
        {"production coordinator Full Stop then fresh client Sites Exclude admission and Connect", productionStoppedFullSessionAdmitsSiteExcludeFromFreshClient},
        {"production coordinator Full Stop then fresh client Sites Include admission and Connect", productionStoppedFullSessionAdmitsSiteIncludeFromFreshClient},
        {"production coordinator stopped Full refuses unproved neighbour and retains Apps Exclude authority", liveComposition::stoppedFullSessionRefusesUnprovedForeignTransportWithoutDroppingAppsPolicy},
        {"foreign inventory diagnostics distinguish exact unsupported transport producers", liveComposition::inventoryRefusalDiagnosticsDistinguishUnsupportedProducers},
        {"LAN-only TAP accepts Apps Exclude and Include across all protection modes", liveComposition::lanOnlyTapAcceptedForBothApplicationModes},
        {"signed writable TAP accepts Apps Exclude and Include across all protection modes", liveComposition::signedWritableTapAcceptedForBothApplicationModes},
        {"signed writable Apps uses exact authority through every Connect/session pass and nested reconnect", liveComposition::signedWritableTapEveryConnectAndSessionEvaluationUsesAppsAuthority},
        {"nested OpenVPN needs exact owned payload and publishes no physical permit", liveComposition::nestedOpenVpnProofNeedsExactOwnedPayloadAndAddsNoPhysicalPermit},
        {"signed writable TAP grants only the learned remote endpoint and no local port", liveComposition::signedWritableTapEndpointPermitCannotWidenOrPinLocalPort},
        {"dormant excluded DNS answers never become inverse selectors", dormantExcludedDnsAnswersNeverBecomeInverseSelectors},
        {"Apps refuse default split-default public and unavailable TAP inventory", liveComposition::applicationInventoryRejectsInternetAndUninventoriedTap},
        {"OpenVPN reconnect short and long gaps reach Online without broad permits", liveComposition::reconnectingOpenVpnShortAndLongGapsReachOnlineWithoutBroadPermits},
        {"OpenVPN reconnect retains LAN image and Include selection proof", liveComposition::reconnectEvidenceRequiresLanOnlyPinnedApplicationAndIncludeKeepsSelectionRule},
        {"Full Sites and Stop notifications do not add OpenVPN learning or reconnect work", liveComposition::fullAndSitesNeverOptIntoOpenVpnLearningOrReconnectWork},
        {"Apps reject nonlocal and broad IPv6 routes", liveComposition::applicationInventoryRejectsNonlocalIpv6},
        {"LAN TAP route notification rechecks without widening retained permits", liveComposition::lanTapRouteNotificationRechecksWithoutWideningOldPermits},
        {"LAN TAP UDP socket permission has no user or System wildcard", liveComposition::lanTapSocketPermitHasNoUserOrSystemWildcard},
        {"production durable Off retries DNS disarm before fresh client admission", productionAlreadyOffRetriesDnsDisarmBeforeFreshClientAdmission},
        {"selective release never reports Open with BLOCK and next protected Start works", selectiveReleaseCannotReportOpenWhileAnyOwnedBlockRemains},
        {"owned BLOCK fake honours full and selective-preserving sweep scope", ownedBlockSweepFakePreservesSelectorsOnlyWhenExplicitlyRequested},
        {"last selector removal atomically restores requested global mode in every mode", lastSelectorRemovalAtomicallyRestoresRequestedGlobalMode},
        {"active tunnel selector retirement respects NoBlocking and atomic Include removal", activeTunnelSelectorRetirementRespectsNoBlockingAndAtomicIncludeRemoval},
        {"authenticated bootstrap selector Off atomically restores requested global guard", authenticatedBootstrapSelectorOffAtomicallyRestoresRequestedGlobalGuard},
        {"ordinary recovery preserves selectors and authorized selector Off replaces atomically", ordinaryNativeRecoveryCannotForgetSelectorsButAuthorizedPublicationReplacesThemAtomically},
        {"admitted Start readback failure keeps selective intent through every mode recovery", admittedStartReadbackFailureKeepsSelectiveIntentThroughModeRecovery},
        {"bootstrap open and refused selector restore preserve inherited selected BLOCK until Stop", bootstrapOpenPreservesInheritedSelectorsUntilAuthenticatedRestoreOrStop},
        {"pending bootstrap selector restore cannot open retained Strict global protection", bootstrapPendingRestoreCannotOpenStrictGlobalProtection},
        {"unreadable bootstrap authority freezes native effects until authenticated recovery or Stop", unreadableBootstrapAuthorityFreezesEveryNativePolicyEffectUntilAuthenticatedRecoveryOrStop},
        {"committed selector readback failure and ordinary open recovery preserve Q until Stop", committedSelectorsSurviveReadbackFailureAndOrdinaryOpenRecoveryUntilStop},
        {"failed full owner Stop sweep retries every selective role before Open/reset", failedOwnerFullSweepRetriesAllSelectiveRolesBeforeOpenAndReset},
        {"foreign inventory active ownership and all-family coverage", foreignInventoryIsActiveExactOwnedAndFullCoverageAware},
        {"role scopes", roleScopesSeparateGlobalPolicyFromTunnelPolicy},
        {"duplicate and oversized sets rejected",
         duplicateAndOversizedTunnelSetsAreRejected},
        {"tunnel order is irrelevant",
         tunnelOrderDoesNotChangeTheDesiredState},
        {"endpoint-only exact permit", endpointOnlyStateHasOnlyExactEndpointPermit},
        {"native standby transport permit binds the agent and underlay", standbyTransportPermitBindsTheAgentAndUnderlay},
        {"managed endpoint-only has no generic endpoint or payload permit", managedEndpointOnlyStateHasNoGenericEndpointOrPayloadPermit},
        {"TCP endpoint lease exact permit", tcpEndpointLeaseHasOnlyExactTcpPermitAndKeepsGlobalBlock},
        {"managed mixed-leg promotion and suspension", managedPromotionAndSuspensionPreserveOtherLegsWithoutBroadEndpointPermit},
        {"managed readback failure and restart cleanup", managedReadbackFailureRetainsBlockAndRestartCleanupNeedsNoRegistration},
        {"ordinary standby promotion restores tunnel permits", ordinaryStandbyPromotionRestoresTunnelPermits},
        {"install reconciles", installationReconcilesTheWholeGuard},
        {"adding keeps previous", addingATunnelKeepsThePreviousOneInstalled},
        {"removing one keeps the other protected",
         removingOneTunnelLeavesTheOtherProtected},
        {"last removal keeps the block",
         removingTheLastTunnelKeepsTheBlockInstalled},
        {"explicit teardown only",
         explicitTeardownIsTheOnlyWayToStopBlocking},
        {"restart preserves protection intent",
         cleanupPreservesPersistedIntentAcrossWrapperRestart},
        {"failure recovery", failedReconciliationPreservesPreviousState},
        {"observation", observationIsFailClosedAndDoesNotMutate},
        {"removal", removalIsRetriableAndIdempotent},
        {"uninstall cleanup explicit and idempotent", uninstallCleanupIsExplicitAndIdempotent},
        {"uninstall cleanup failure preserves policy", uninstallCleanupFailurePreservesPolicy},
        {"owned policy transaction rejects foreign",
         ownedPolicyTransactionRejectsForeignWithoutMutation},
        {"owned policy transaction delete failure rolls back",
         ownedPolicyTransactionDeleteFailureRollsBack},
        {"owned policy transaction missing objects idempotent",
         ownedPolicyTransactionMissingObjectsIsIdempotent},
        {"owned policy transaction post-absence failure",
         ownedPolicyTransactionPostAbsenceFailureFails},
        {"owned policy transaction removes disabled",
         ownedPolicyTransactionRemovesDisabledOwnedFilters},
        {"dependency", nullNativeDependencyIsRejected},
        {"disabled owned recovery proof distinct from health", disabledOwnedRemovalProofIsReadOnlyAndDistinctFromHealth},
        {"owned policy snapshot rejects foreign ownership",
         ownedPolicySnapshotRejectsForeignOrMalformedObjects},
        {"native enumeration includes disabled remnants",
         nativeEnumerationIncludesDisabledAndBootTimeRemnants},
        {"disabled owned provider is recreated",
         disabledOwnedProviderIsRecreatedWithRetainedPolicy},
        {"upgrade replaces changed filters under the same keys",
         upgradeReplacesChangedFiltersUnderTheSameKeys},
        {"persisted policy stays readable by 0.3.43",
         persistedPolicyStaysReadableByPreviousRelease},
        {"active provider keeps strict retained LAN read",
         activeProviderDoesNotRelaxRetainedLanRead},
        {"foreign provider blocks reconciliation",
         foreignProviderStopsReconciliationBeforeMutation},
        {"LAN-only has no global kill switch", lanOnlyPolicyDoesNotInstallGlobalInternetKillSwitch},
        {"primary global guard survives restarted cleanup",
         primaryGlobalGuardSurvivesRestartedCleanup},
        {"LAN no fallback arbitration", lanTrafficCannotFallBackThroughPrimaryOrUnderlay},
        {"LAN priority across Include Exclude site app and direct fallback", splitModesRetainLanPriorityOverEveryPrimaryAndDirectPermit},
        {"inverse selection outranks a LAN transport endpoint hole", inverseSelectionOutranksLanTransportEndpointHole},
        {"LAN exact endpoint-only bootstrap", lanBootstrapHasOnlyExactTransportEndpointExemption},
        {"LAN strict route validation", lanRouteValidationAndEndpointOverlapAreFailClosed},
        {"LAN collision-free filter identities", lanNativeIdentitiesAreCollisionFreeAndCanonical},
        {"LAN restart and scoped release", lanRestartRetentionAndExplicitScopedRelease},
        {"LAN cleanup failure", failedLanCleanupRetainsPermitsAndBlocks},
        {"nested LAN blocks physical outer traffic", nestedLanNeverPermitsOuterTrafficOnPhysicalInterface},
        {"nested LAN conflicting exemptions", nestedLanRejectsConflictingEndpointExemptions},
        {"nested LAN atomic transition", nestedLanTransitionRemovesOldEndpointPermitAtomically},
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
