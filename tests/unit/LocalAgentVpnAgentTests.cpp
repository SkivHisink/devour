#include "agent/LocalAgentVpnAgent.h"
#include "failover/FailoverController.h"

#include <algorithm>
#include <deque>
#include <functional>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

using devour::agent::ILocalAgentClient;
using devour::agent::LocalAgentConnectionState;
using devour::agent::LocalAgentError;
using devour::agent::LocalAgentHealthResult;
using devour::agent::LocalAgentHealthSnapshot;
using devour::agent::LocalAgentSessionError;
using devour::agent::LocalAgentSessionResult;
using devour::agent::LocalAgentSessionSelection;
using devour::agent::LocalAgentStandbyCapabilities;
using devour::agent::LocalAgentStandbyHealthResult;
using devour::agent::LocalAgentStandbyResult;
using devour::agent::LocalAgentStandbyState;
using devour::agent::LocalAgentStandbyStatus;
using devour::agent::LocalAgentPromotionResult;
using devour::agent::LocalAgentTunnelIdentity;
using devour::agent::LocalAgentVpnAgent;
using devour::agent::LocalAgentVpnProfileBinding;
using devour::agent::ProtectionMutation;
using devour::agent::ProtectionObservation;
using devour::agent::ProtectionOperation;
using devour::agent::ProtectionSnapshot;
using devour::failover::Candidate;
using devour::failover::PathState;

void expect(const bool condition, const std::string& message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

class DeterministicIds final
    : public devour::client::IRequestIdGenerator {
public:
    [[nodiscard]] std::string nextUuid() override
    {
        const char marker =
            static_cast<char>('1' + next_++);
        return std::string(8U, marker) + "-" +
            std::string(4U, marker) + "-4" +
            std::string(3U, marker) + "-8" +
            std::string(3U, marker) + "-" +
            std::string(12U, marker);
    }

private:
    std::size_t next_{0U};
};

class RecordingClient final : public ILocalAgentClient {
public:
    [[nodiscard]] LocalAgentSessionResult connectSession(LocalAgentSessionSelection selection,
        std::string key, devour::agent::SplitTunnelPolicy policy,
        std::optional<devour::agent::protection::Generation> authority) override
    {
        connectAuthorities.push_back(std::move(authority));
        return connectSession(std::move(selection),std::move(key),std::move(policy));
    }
    [[nodiscard]] LocalAgentSessionResult connectSession(LocalAgentSessionSelection selection,
        std::string key, devour::agent::SplitTunnelPolicy policy) override
    {
        connectPolicies.push_back(std::move(policy));
        return connectSession(std::move(selection), std::move(key));
    }
    [[nodiscard]] LocalAgentStandbyResult prepareStandby(LocalAgentSessionSelection selection,
        std::string key, devour::agent::SplitTunnelPolicy policy) override
    {
        preparePolicies.push_back(std::move(policy));
        return prepareStandby(std::move(selection), std::move(key));
    }
    [[nodiscard]] devour::agent::LocalAgentCapabilities
    capabilities() override
    {
        ++capabilitiesCalls;
        return {.inverseSplitTunnelAvailable = inverseSplitAvailable,
            .applicationSplitTunnelAvailable = applicationSplitAvailable,
            .applicationSplitTunnelProtocols = applicationSplitProtocols};
    }
    bool inverseSplitAvailable{false};
    bool applicationSplitAvailable{false};
    std::optional<std::vector<std::string>> applicationSplitProtocols;

    [[nodiscard]] devour::agent::LocalAgentResult
    stageProfile(
        devour::agent::StageProfileRequest) override
    {
        ++stageCalls;
        return {.error = LocalAgentError::Unavailable};
    }

    [[nodiscard]] LocalAgentSessionResult connectSession(
        LocalAgentSessionSelection selection,
        std::string idempotencyKey) override
    {
        connectSelections.push_back(selection);
        connectKeys.push_back(std::move(idempotencyKey));
        if (!connectScript.empty()) {
            auto result = std::move(connectScript.front());
            connectScript.pop_front();
            if (result.error == LocalAgentError::None) {
                current = result;
            }
            return result;
        }
        current = {
            .state = LocalAgentConnectionState::Connected,
            .selection = std::move(selection),
        };
        return current;
    }

    [[nodiscard]] LocalAgentSessionResult
    disconnectSession(
        std::string idempotencyKey) override
    {
        disconnectKeys.push_back(
            std::move(idempotencyKey));
        if (!disconnectScript.empty()) {
            auto result =
                std::move(disconnectScript.front());
            disconnectScript.pop_front();
            if (result.error == LocalAgentError::None) {
                current = result;
            }
            if (result.succeeded() &&
                result.state == LocalAgentConnectionState::Disconnected) {
                standbyStatus = {.state = LocalAgentStandbyState::Empty};
            }
            return result;
        }
        current = {};
        standbyStatus = {.state = LocalAgentStandbyState::Empty};
        return current;
    }

    [[nodiscard]] LocalAgentSessionResult
    releaseProtection(std::string idempotencyKey) override
    {
        releaseKeys.push_back(std::move(idempotencyKey));
        if (!releaseScript.empty()) {
            auto result = std::move(releaseScript.front());
            releaseScript.pop_front();
            return result;
        }
        return {};
    }

    [[nodiscard]] LocalAgentSessionResult
    sessionStatus() override
    {
        ++statusCalls;
        if (!statusScript.empty()) {
            auto result = std::move(statusScript.front());
            statusScript.pop_front();
            return result;
        }
        return current;
    }

    [[nodiscard]] LocalAgentHealthResult
    sessionHealth() override
    {
        ++healthCalls;
        if (!healthScript.empty()) {
            auto result = std::move(healthScript.front());
            healthScript.pop_front();
            return result;
        }
        return {.error = LocalAgentError::Unavailable};
    }

    [[nodiscard]] LocalAgentHealthResult counterHealth() override
    {
        return sessionHealth(); // This fixture explicitly implements command 30.
    }

    [[nodiscard]] ProtectionSnapshot protectionStatus() override
    {
        return protection;
    }

    [[nodiscard]] ProtectionSnapshot mutateProtection(const ProtectionOperation operation,
        const ProtectionMutation mutation, std::string key) override
    {
        expect(operation == ProtectionOperation::DisconnectProtected, "unexpected protection operation");
        protectedDisconnects.emplace_back(mutation.expected, std::move(key));
        if (protectedDisconnectScript.empty()) return {};
        auto result = std::move(protectedDisconnectScript.front());
        protectedDisconnectScript.pop_front();
        if (result.available && result.error == devour::agent::protection::ProtectionError::None) {
            current = {};
            standbyStatus = {.state = LocalAgentStandbyState::Empty};
        }
        return result;
    }

    [[nodiscard]] LocalAgentStandbyCapabilities
    extensionCapabilities() override
    {
        ++extensionCalls;
        if (!extensionScript.empty()) {
            auto result = std::move(extensionScript.front());
            extensionScript.pop_front();
            return result;
        }
        return standbyCapabilities;
    }

    [[nodiscard]] LocalAgentStandbyResult prepareStandby(
        LocalAgentSessionSelection selection,
        std::string idempotencyKey) override
    {
        prepareStandbySelections.push_back(selection);
        prepareStandbyKeys.push_back(std::move(idempotencyKey));
        if (!prepareStandbyScript.empty()) {
            auto result = std::move(prepareStandbyScript.front());
            prepareStandbyScript.pop_front();
            standbyStatus = result.status;
            return result;
        }
        if (rejectPrepareWhenStandbyOccupied && standbyStatus.reserve) {
            if (standbyStatus.detailCode == devour::agent::StandbyProfileSuperseded) {
                return {.sessionError = LocalAgentSessionError::ProfileNotApplied, .status = standbyStatus};
            }
            return {.sessionError = LocalAgentSessionError::AdapterFailure,
                .adapterErrorCode = "already_active", .status = standbyStatus};
        }
        standbyStatus = {
            .state = LocalAgentStandbyState::Preparing,
            .active = activeIdentity(),
            .reserve = LocalAgentTunnelIdentity{
                .selection = selection,
                .generation = 2U,
                .interfaceId = 0U,
            },
        };
        return {.status = standbyStatus};
    }

    [[nodiscard]] LocalAgentStandbyHealthResult standbyHealth() override
    {
        ++standbyHealthCalls;
        if (!standbyHealthScript.empty()) {
            auto result = std::move(standbyHealthScript.front());
            standbyHealthScript.pop_front();
            standbyStatus = result.status;
            return result;
        }
        return {.status = standbyStatus, .reserveHealth = standbyHealthSnapshot};
    }

    [[nodiscard]] LocalAgentPromotionResult promoteStandby(
        LocalAgentTunnelIdentity expectedActive,
        LocalAgentTunnelIdentity expectedReserve,
        std::string idempotencyKey) override
    {
        promoteActive.push_back(expectedActive);
        promoteReserve.push_back(expectedReserve);
        promoteKeys.push_back(std::move(idempotencyKey));
        if (!promoteScript.empty()) {
            auto result = std::move(promoteScript.front());
            promoteScript.pop_front();
            standbyStatus = result.status;
            return result;
        }
        standbyStatus = {
            .state = LocalAgentStandbyState::Empty,
            .active = expectedReserve,
        };
        current = {
            .state = LocalAgentConnectionState::Connected,
            .selection = expectedReserve.selection,
        };
        return {
            .status = standbyStatus,
            .promoted = true,
            .oldActiveRetained = false,
        };
    }

    [[nodiscard]] LocalAgentStandbyResult dropStandby(
        LocalAgentTunnelIdentity expectedReserve,
        std::string idempotencyKey) override
    {
        dropReserve.push_back(expectedReserve);
        dropKeys.push_back(std::move(idempotencyKey));
        if (!dropScript.empty()) {
            auto result = std::move(dropScript.front());
            dropScript.pop_front();
            standbyStatus = result.status;
            return result;
        }
        standbyStatus = {.state = LocalAgentStandbyState::Empty};
        return {.status = standbyStatus};
    }

    [[nodiscard]] std::uint64_t serviceProcess() const override { return process; }

    std::uint64_t process{0U};
    LocalAgentSessionResult current;
    LocalAgentStandbyCapabilities standbyCapabilities;
    unsigned extensionCalls{0U};
    std::deque<LocalAgentStandbyCapabilities> extensionScript;
    LocalAgentStandbyStatus standbyStatus;
    std::optional<LocalAgentHealthSnapshot> standbyHealthSnapshot;
    bool rejectPrepareWhenStandbyOccupied{false};
    std::deque<LocalAgentSessionResult> connectScript;
    std::deque<LocalAgentSessionResult> disconnectScript;
    std::deque<LocalAgentSessionResult> releaseScript;
    std::deque<LocalAgentSessionResult> statusScript;
    std::deque<LocalAgentHealthResult> healthScript;
    ProtectionSnapshot protection;
    std::deque<ProtectionSnapshot> protectedDisconnectScript;
    std::vector<std::pair<devour::agent::protection::Generation, std::string>> protectedDisconnects;
    std::deque<LocalAgentStandbyResult> prepareStandbyScript;
    std::deque<LocalAgentStandbyHealthResult> standbyHealthScript;
    std::deque<LocalAgentPromotionResult> promoteScript;
    std::deque<LocalAgentStandbyResult> dropScript;
    std::vector<LocalAgentSessionSelection>
        connectSelections;
    std::vector<std::string> connectKeys;
    std::vector<devour::agent::SplitTunnelPolicy> connectPolicies;
    std::vector<std::optional<devour::agent::protection::Generation>> connectAuthorities;
    std::vector<devour::agent::SplitTunnelPolicy> preparePolicies;
    std::vector<std::string> disconnectKeys;
    std::vector<std::string> releaseKeys;
    std::vector<LocalAgentSessionSelection> prepareStandbySelections;
    std::vector<std::string> prepareStandbyKeys;
    std::vector<LocalAgentTunnelIdentity> promoteActive;
    std::vector<LocalAgentTunnelIdentity> promoteReserve;
    std::vector<std::string> promoteKeys;
    std::vector<LocalAgentTunnelIdentity> dropReserve;
    std::vector<std::string> dropKeys;
    int standbyHealthCalls{0};
    std::size_t statusCalls{0U};
    std::size_t healthCalls{0U};
    std::size_t capabilitiesCalls{0U},stageCalls{0U};

private:
    [[nodiscard]] LocalAgentTunnelIdentity activeIdentity() const
    {
        return {
            .selection = current.selection.value_or(
                LocalAgentSessionSelection{
                    .profileId =
                        "11111111-1111-4111-8111-111111111111",
                    .deviceId =
                        "22222222-2222-4222-8222-222222222222",
                    .manifestVersion = 42U,
                    .candidateId =
                        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa",
                }),
            .generation = 1U,
            .interfaceId = 1001U,
        };
    }
};

[[nodiscard]] LocalAgentVpnProfileBinding profile()
{
    return {
        .profileId =
            "11111111-1111-4111-8111-111111111111",
        .deviceId =
            "22222222-2222-4222-8222-222222222222",
        .manifestVersion = 42U,
    };
}

[[nodiscard]] Candidate candidate(
    const std::string& id =
        "aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa")
{
    return {
        .id = id,
        .entryCode = "enx_01",
        .protocol = "wg_adaptive",
        .priority = 0,
    };
}

[[nodiscard]] Candidate reserveCandidate()
{
    return {
        .id = "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        .entryCode = "enx_02",
        .protocol = "wg_adaptive",
        .priority = 1,
        .faultDomain = "enx_02",
    };
}

[[nodiscard]] LocalAgentStandbyCapabilities standbyCapabilities()
{
    return {
        .available = true,
        .extensionVersion = 1U,
        .prepareCommandAvailable = true,
        .healthCommandAvailable = true,
        .promoteCommandAvailable = true,
        .dropCommandAvailable = true,
        .asynchronousPrepare = true,
        .wireGuardReserveAvailable = true,
        .activeAwgWireGuardReserveAvailable = false,
        .maximumReserveTunnels = 1U,
    };
}

[[nodiscard]] LocalAgentTunnelIdentity activeIdentity()
{
    return {
        .selection = LocalAgentSessionSelection{
            .profileId = profile().profileId,
            .deviceId = profile().deviceId,
            .manifestVersion = profile().manifestVersion,
            .candidateId = candidate().id,
        },
        .generation = 1U,
        .interfaceId = 1001U,
    };
}

[[nodiscard]] LocalAgentSessionSelection reserveSelection()
{
    return {
        .profileId = profile().profileId,
        .deviceId = profile().deviceId,
        .manifestVersion = profile().manifestVersion,
        .candidateId = reserveCandidate().id,
    };
}

[[nodiscard]] LocalAgentTunnelIdentity reserveIdentity(
    const std::uint64_t interfaceId = 1002U)
{
    return {
        .selection = reserveSelection(),
        .generation = 2U,
        .interfaceId = interfaceId,
    };
}

[[nodiscard]] LocalAgentStandbyStatus readyStandbyStatus()
{
    return {
        .state = LocalAgentStandbyState::Ready,
        .active = activeIdentity(),
        .reserve = reserveIdentity(),
    };
}

[[nodiscard]] LocalAgentStandbyStatus promotedStandbyStatus()
{
    return {
        .state = LocalAgentStandbyState::Empty,
        .active = reserveIdentity(),
    };
}

void exactSelectionAndOperationIdsReachClient()
{
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    const auto connected = bridge.connect(candidate());
    expect(connected.connected, "connect failed");
    expect(
        client.connectSelections.size() == 1U &&
            client.connectSelections.front() ==
                LocalAgentSessionSelection{
                    .profileId = profile().profileId,
                    .deviceId = profile().deviceId,
                    .manifestVersion =
                        profile().manifestVersion,
                    .candidateId = candidate().id,
                },
        "profile binding changed");
    expect(
        client.connectKeys.front() ==
            "connect-session:"
            "11111111-1111-4111-8111-111111111111",
        "connect operation ID changed");

    bridge.disconnect();
    expect(bridge.isKillSwitchEnabled() && client.releaseKeys.empty(),
        "ordinary disconnect released physical protection");
    bridge.disableKillSwitch();
    expect(
        client.disconnectKeys ==
            std::vector<std::string>{
                "disconnect-session:"
                "22222222-2222-4222-8222-222222222222"} &&
            client.releaseKeys == std::vector<std::string>{
                "release-protection:"
                "33333333-3333-4333-8333-333333333333"} &&
            !bridge.isKillSwitchEnabled(),
        "confirmed disconnect did not release protection");
}

void localActivationRequiresPreparedHandleAndKeepsNativeProofSeparate()
{
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    expect(bridge.tryActivateLocally(1U) == std::optional<bool>{false},
        "local activation did not explicitly refuse an unknown handle");
    bridge.enableKillSwitch();
    const auto prepared = bridge.prepare(candidate());
    expect(prepared.prepared(), "local activation fixture failed to prepare");
    const auto nativeCalls = client.connectKeys.size();
    expect(bridge.tryActivateLocally(prepared.handle) == std::optional<bool>{true} &&
        client.connectKeys.size() == nativeCalls && client.statusCalls == 0U &&
        client.healthCalls == 0U && client.extensionCalls == 0U,
        "local activation performed native/capability IPC or refused a prepared handle");
    const auto unproven = bridge.health(prepared.handle);
    expect(!unproven.telemetryAvailable && !unproven.nativeAuthenticated && client.healthCalls == 1U,
        "local activation manufactured authenticated health when no proof was available");
    bridge.disconnect();
    expect(bridge.tryActivateLocally(prepared.handle) == std::optional<bool>{false} &&
        client.connectKeys.size() == nativeCalls && client.disconnectKeys.size() == 1U,
        "local activation resurrected an instance after Stop");
}

[[nodiscard]] LocalAgentSessionSelection selectedCandidate()
{
    return {
        .profileId = profile().profileId,
        .deviceId = profile().deviceId,
        .manifestVersion = profile().manifestVersion,
        .candidateId = candidate().id,
    };
}

void ambiguousConnectReusesExactOperation()
{
    // Connecting again to the same candidate is the one place a lost
    // connect is replayed, under its original operation ID.
    RecordingClient client;
    DeterministicIds ids;
    client.connectScript.push_back(
        {.error = LocalAgentError::Unavailable});
    LocalAgentVpnAgent bridge(profile(), client, ids);
    const devour::agent::SplitTunnelPolicy initialPolicy{.mode = devour::agent::SplitTunnelMode::Exclude,
        .prefixes = {{0x08080800U, 24U}}};
    expect(bridge.setConnectionSplitTunnelPolicy(initialPolicy), "valid connection policy refused");
    bridge.enableKillSwitch();
    expect(
        !bridge.connect(candidate()).connected,
        "ambiguous response was treated as connected");
    expect(bridge.setConnectionSplitTunnelPolicy({}), "local next-connection Off snapshot refused");
    expect(bridge.acceptedConnectSequence() == 0U, "ambiguous Connect advanced accepted native lifetime");
    expect(
        bridge.connect(candidate()).connected &&
            client.connectKeys.size() == 2U &&
            client.connectKeys[0] == client.connectKeys[1] &&
            client.connectPolicies == std::vector<devour::agent::SplitTunnelPolicy>{initialPolicy, initialPolicy},
        "reconnect did not reuse the lost connect operation");
    expect(bridge.acceptedConnectSequence() == 1U, "resolved Connect replay did not advance accepted native lifetime exactly once");
    expect(!bridge.lastAcceptedConnectUsedBoundPolicy(), "replay of the previous policy confirmed the new binding");
    const auto active = bridge.activeTunnel();
    expect(active && bridge.activeSplitPolicyMatches(*active, initialPolicy) &&
        !bridge.activeSplitPolicyMatches(*active, {}), "replayed Connect lost its original policy identity");

    RecordingClient resolvingClient;
    DeterministicIds resolvingIds;
    LocalAgentVpnAgent resolvingBridge(profile(), resolvingClient, resolvingIds);
    resolvingBridge.enableKillSwitch();
    resolvingClient.connectScript.push_back({.error = LocalAgentError::Unavailable});
    expect(!resolvingBridge.connect(candidate()).connected && resolvingBridge.acceptedConnectSequence() == 0U,
        "unresolved native Connect changed accepted lifetime");
    const auto other = resolvingBridge.connect(reserveCandidate());
    expect(!other.connected && other.errorCode == "already_active" && resolvingBridge.acceptedConnectSequence() == 1U &&
        resolvingBridge.lastAcceptedConnectUsedBoundPolicy() &&
        resolvingClient.connectKeys.size() == 2U && resolvingClient.connectKeys[0] == resolvingClient.connectKeys[1] &&
        resolvingClient.connectSelections[0] == resolvingClient.connectSelections[1],
        "accepting the pending A while requesting B failed to retire the old recovery lifetime");
}

void reconnectAuthorityRemainsBoundToAnAmbiguousOperation()
{
    using devour::agent::protection::Generation;
    for(const bool replaySameCandidate:{false,true}) {
        RecordingClient client;
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(),client,ids);
        devour::agent::ILocalAgentSessionControl& control=bridge;
        Generation original;
        original.machineSessionId.fill(0x31U);
        original.value=7U;
        auto fresh=original;
        fresh.value=11U;
        const auto calls=[&] {
            return std::vector<std::size_t>{client.connectKeys.size(),client.disconnectKeys.size(),
                client.releaseKeys.size(),client.prepareStandbyKeys.size(),client.promoteKeys.size(),
                client.dropKeys.size(),static_cast<std::size_t>(client.standbyHealthCalls),
                client.extensionCalls,client.statusCalls,client.healthCalls,client.capabilitiesCalls,client.stageCalls};
        };
        const auto initialCalls=calls();
        control.setReconnectAuthority(original);
        expect(calls()==initialCalls,"setting the original Start authority performed IPC");
        bridge.enableKillSwitch();
        client.connectScript.push_back({.error=LocalAgentError::Unavailable});
        expect(!bridge.connect(candidate()).connected,"lost Connect reply was accepted as success");
        expect(client.connectAuthorities==std::vector<std::optional<Generation>>{original},
            "initial Connect omitted the explicit Start authority");
        const auto beforeSetter=calls();
        control.setReconnectAuthority(fresh);
        expect(calls()==beforeSetter,"changing the next Start authority performed IPC or replayed a pending Connect");

        // Resolve the old operation with its original authority even after a
        // newer request baseline has been installed. Exercise both the exact
        // same-candidate replay and the different-candidate reconciliation.
        client.connectScript.push_back({.error=LocalAgentError::Rejected});
        if(replaySameCandidate) {
            expect(!bridge.connect(candidate()).connected,"rejected old Connect retry unexpectedly succeeded");
            expect(bridge.connect(reserveCandidate()).connected,"fresh operation after rejected replay failed");
        } else {
            expect(bridge.connect(reserveCandidate()).connected,"different-candidate reconciliation failed");
        }
        expect(client.connectKeys.size()==3U&&client.connectKeys[0]==client.connectKeys[1]&&
            client.connectKeys[2]!=client.connectKeys[0]&&
            client.connectAuthorities==std::vector<std::optional<Generation>>{original,original,fresh},
            "lost-reply resolution upgraded old authority or fresh Connect reused the old baseline/key");
        expect(bridge.acceptedConnectSequence() == 1U, "rejected replay counted as an accepted native lifetime");

        bridge.disconnect();
        expect(bridge.connect(candidate()).connected&&client.connectAuthorities.back()==fresh,
            "automatic disconnect/reconnect cleared the current Start authority");
        const auto beforeAdoption=calls();
        expect(bridge.adoptServiceOwnedCleanup(false,true)&&calls()==beforeAdoption,
            "service-owned cleanup adoption performed IPC or was refused");
        expect(bridge.connect(reserveCandidate()).connected&&client.connectAuthorities.back()==fresh,
            "service-owned cleanup adoption cleared or upgraded the current Start authority");
    }
}

void excludedPendingConnectIsRetiredWithoutReplay()
{
    using namespace devour::agent::protection;
    for (const bool committed : {false, true}) {
        RecordingClient client;
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids);
        const auto eligible = reserveCandidate();
        auto excluded = candidate();
        excluded.id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
        auto authority = Generation{.machineSessionId = {1U}, .value = 7U};
        bridge.setReconnectAuthority(authority);
        bridge.enableKillSwitch();
        client.connectScript.push_back({.error = LocalAgentError::Unavailable});
        expect(!bridge.prepareForRecovery(excluded).prepared(), "C did not leave an ambiguous cold Connect");
        if (committed) {
            auto selection = selectedCandidate();
            selection.candidateId = excluded.id;
            client.current = {.state = LocalAgentConnectionState::Connected, .selection = selection};
            ++authority.value;
            client.protection = {.available = true, .mode = ProtectionMode::Strict,
                .phase = ProtectionPhase::OnlineProtected, .generation = authority,
                .observed = ProtectionObservation::Protected, .error = ProtectionError::None};
            auto cleaned = client.protection;
            ++cleaned.generation.value;
            cleaned.reconnectEpoch = cleaned.generation;
            cleaned.phase = ProtectionPhase::DisconnectedProtected;
            client.protectedDisconnectScript.push_back({});
            client.protectedDisconnectScript.push_back(cleaned);
        }
        bridge.retireExcludedPendingConnect({eligible.id});
        client.statusScript.push_back({.error = LocalAgentError::Unavailable});
        bridge.retryRetiredConnectCleanup();
        expect(client.connectSelections.size() == 1U, "retirement replayed C while the service was unavailable");
        if (committed) {
            expect(!bridge.prepareForRecovery(eligible).prepared() && client.connectSelections.size() == 1U,
                "new Connect started before the cleanup receipt for C arrived");
        }
        expect(bridge.prepareForRecovery(eligible).prepared() && client.current.selection &&
                client.current.selection->candidateId == eligible.id && client.connectSelections.size() == 2U &&
                client.connectSelections[0].candidateId == excluded.id && client.connectSelections[1].candidateId == eligible.id &&
                client.connectKeys[0] != client.connectKeys[1] && client.releaseKeys.empty(),
            "obsolete C was replayed, was left running or prevented the eligible Connect");
        expect(committed ? client.protectedDisconnects.size() == 2U && client.disconnectKeys.empty() &&
                client.protectedDisconnects[0] == client.protectedDisconnects[1] &&
                client.protectedDisconnects[0].first == authority && client.healthCalls == 0U
            : client.protectedDisconnects.empty() && client.disconnectKeys.size() == 1U,
            "retirement did not settle the potential C session through recovery cleanup");
    }
}

void inversePolicyRequiresAgentCapabilityBeforeConnect()
{
    using namespace devour::agent;
    for (const auto mode : {SplitTunnelMode::Include, SplitTunnelMode::Exclude}) {
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    const SplitTunnelPolicy policy{.mode = mode, .domains = {"example.org"}};
    expect(!bridge.setConnectionSplitTunnelPolicy(policy) && client.connectPolicies.empty(),
        "old agent admitted inverse policy without capability");
    client.inverseSplitAvailable = true;
    expect(bridge.setConnectionSplitTunnelPolicy(policy), "capable agent refused inverse policy");
    bridge.enableKillSwitch();
    expect(bridge.connect(candidate()).connected && client.connectPolicies == std::vector<SplitTunnelPolicy>{policy},
        "capable inverse policy was not sent atomically with connect");
    }
}

void applicationPolicyRequiresCapabilityAndRefusesEveryUnsupportedCandidate()
{
    using namespace devour::agent;
    for (const auto mode : {SplitTunnelMode::Exclude, SplitTunnelMode::Include}) {
        RecordingClient client;
        client.inverseSplitAvailable = true;
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids);
        const SplitTunnelPolicy policy{.mode = mode, .applicationsMode = mode,
            .executables = {R"(C:\Browser\browser.exe)"}};
        expect(!bridge.setConnectionSplitTunnelPolicy(policy), "inverse capability silently granted process routing");
        client.applicationSplitAvailable = true;
        expect(bridge.setConnectionSplitTunnelPolicy(policy), "complete process capability refused");
        bridge.enableKillSwitch();
        for (const auto protocol : {"wg_adaptive", "amneziawg", "hysteria2", "hy2_adaptive", "hy2_xray", "hy2_xray_lan", "openvpn"}) {
            auto unsupported = candidate(); unsupported.protocol = protocol;
            expect(!bridge.connect(unsupported).connected && !bridge.prepare(unsupported).prepared() &&
                !bridge.prepareStandby(unsupported).prepared() && !bridge.standbySupport(unsupported).supported &&
                client.connectPolicies.empty() && client.preparePolicies.empty(),
                "automatic candidate path sent application policy to an unsupported engine");
        }
        auto supported = candidate(); supported.protocol = "xray_client";
        expect(bridge.connect(supported).connected && client.connectPolicies == std::vector<SplitTunnelPolicy>{policy},
            "Xray candidate did not receive exact application snapshot");

        RecordingClient modern;
        modern.applicationSplitAvailable = true;
        modern.inverseSplitAvailable = true;
        modern.applicationSplitProtocols = std::vector<std::string>{"wg_adaptive"};
        LocalAgentVpnAgent wireGuard(profile(), modern, ids);
        expect(wireGuard.setConnectionSplitTunnelPolicy(policy), "negotiated WG policy was refused");
        wireGuard.enableKillSwitch();
        auto awg = candidate(); awg.protocol = "amneziawg";
        expect(wireGuard.connect(awg).errorCode == "application_split_amneziawg_unsupported" && modern.connectPolicies.empty(),
            "AWG application policy lost its typed refusal or reached the wire");
        expect(wireGuard.connect(candidate()).connected && modern.connectPolicies == std::vector<SplitTunnelPolicy>{policy},
            "advertised WG candidate did not receive the exact application snapshot");
        for (const auto* protocol : {"amneziawg", "hy2_xray"}) {
            RecordingClient capture;
            capture.applicationSplitAvailable = capture.inverseSplitAvailable = true;
            capture.applicationSplitProtocols = std::vector<std::string>{"wg_adaptive", "amneziawg", "hy2_xray"};
            LocalAgentVpnAgent tunnel(profile(), capture, ids);
            auto selected = candidate();
            selected.protocol = protocol;
            expect(tunnel.setConnectionSplitTunnelPolicy(policy) &&
                tunnel.candidatePreference(selected) == devour::failover::CandidatePreference::Normal &&
                tunnel.candidatePreference(candidate()) == devour::failover::CandidatePreference::Normal,
                "capture grants did not restore signed candidate preference");
            tunnel.enableKillSwitch();
            expect(tunnel.connect(selected).connected && capture.connectPolicies == std::vector<SplitTunnelPolicy>{policy},
                "negotiated capture candidate did not receive the exact application snapshot");
        }
    }
}

void multiTunnelCapabilitiesRequireCompleteExtension()
{
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    expect(!bridge.capabilities().supportsWarmStandby,
        "empty extension capabilities enabled standby");

    client.standbyCapabilities = standbyCapabilities();
    LocalAgentVpnAgent enabled(profile(), client, ids);
    const auto capabilities = enabled.capabilities();
    expect(capabilities.supportsWarmStandby &&
            capabilities.maximumConcurrentTunnels == 2U &&
            !capabilities.supportsDrain &&
            !capabilities.supportsStableInnerIdentity &&
            !capabilities.supportsMakeBeforeBreak,
        "complete extension capabilities were not exposed exactly");
}

void prepareStandbyUsesExtensionWithoutGlobalReconnect()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();

    const auto active = bridge.prepare(candidate());
    expect(active.prepared() && active.handle == 1U,
        "initial active prepare did not use the legacy session");
    const auto reserve = bridge.prepareStandby(reserveCandidate());
    expect(reserve.prepared() && reserve.handle == 2U,
        "standby prepare did not return a reserve handle");
    expect(client.connectKeys.size() == 1U &&
            client.prepareStandbyKeys.size() == 1U &&
            client.prepareStandbyKeys.front() ==
                "prepare-standby:"
                "22222222-2222-4222-8222-222222222222" &&
            client.prepareStandbySelections.front().candidateId ==
                reserveCandidate().id,
        "standby prepare did not use the extension command");
    expect(bridge.pathState(active.handle) ==
            devour::failover::PathState::Active &&
            bridge.pathState(reserve.handle) ==
                devour::failover::PathState::Preparing,
        "standby prepare changed active assignment");
}

void restartedBridgeReusesHealthyStandbyWithoutNativePrepare()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    client.current = {.state = LocalAgentConnectionState::Connected,
        .selection = activeIdentity().selection};
    client.standbyStatus = readyStandbyStatus();
    client.standbyHealthSnapshot = LocalAgentHealthSnapshot{
        .selection = reserveSelection(), .engineHealthy = true,
        .nativeAuthenticated = true, .rxObserved = true, .rxBytes = 77U,
        .peerStatisticsAvailable = true, .handshakeAgeBucket = 2U};
    client.rejectPrepareWhenStandbyOccupied = true;

    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    expect(bridge.adoptServiceSession(client.current, {candidate(), reserveCandidate()}),
        "restarted bridge did not adopt the existing primary");
    const auto active = bridge.activeTunnel();
    const auto reserve = bridge.prepareStandby(reserveCandidate());
    expect(reserve.prepared() && client.prepareStandbyKeys.empty() && client.dropKeys.empty(),
        "restarted bridge attempted a second native prepare instead of adopting its healthy reserve");
    const auto health = bridge.health(reserve.handle);
    expect(health.isOnline() && health.rxBytes == 77U && bridge.activeTunnel() == active &&
            bridge.pathState(reserve.handle) == PathState::Ready &&
            client.connectKeys.empty() && client.disconnectKeys.empty(),
        "adopted standby did not retain its native proof beside the same primary");
}

void restartedBridgeDropsStaleStandbyBeforePreparingReplacement()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    client.current = {.state = LocalAgentConnectionState::Connected,
        .selection = activeIdentity().selection};
    client.standbyStatus = readyStandbyStatus();
    auto stale = reserveIdentity();
    stale.selection.candidateId = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
    client.standbyStatus.reserve = stale;
    client.standbyHealthSnapshot = LocalAgentHealthSnapshot{
        .selection = stale.selection, .engineHealthy = true,
        .nativeAuthenticated = true, .rxObserved = true, .rxBytes = 77U,
        .peerStatisticsAvailable = true, .handshakeAgeBucket = 2U};
    client.rejectPrepareWhenStandbyOccupied = true;
    client.dropScript.push_back({.status = {.state = LocalAgentStandbyState::Empty,
        .active = activeIdentity()}});

    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    expect(bridge.adoptServiceSession(client.current, {candidate(), reserveCandidate()}),
        "restarted bridge did not adopt the primary beside the stale reserve");
    const auto active = bridge.activeTunnel();
    const auto replacement = bridge.prepareStandby(reserveCandidate());
    expect(replacement.prepared() && client.dropReserve == std::vector{stale} &&
            client.prepareStandbySelections == std::vector{reserveSelection()},
        "restarted bridge did not drop the exact stale reserve before preparing its replacement");
    expect(bridge.activeTunnel() == active && bridge.tunnels().size() == 2U &&
            client.connectKeys.empty() && client.disconnectKeys.empty(),
        "replacing the stale standby disturbed the primary or retained an extra reserve");
}

void restartedControllerOwnsOrRetiresServiceStandby()
{
    for (const bool eligible : {true, false}) {
        class Clock final : public devour::failover::IClock {
        public:
            devour::failover::MonotonicTimePoint now() const override { return {}; }
        } clock;
        RecordingClient client;
        client.standbyCapabilities = standbyCapabilities();
        client.current = {.state = LocalAgentConnectionState::Connected,
            .selection = activeIdentity().selection};
        client.standbyStatus = readyStandbyStatus();
        client.standbyHealthSnapshot = LocalAgentHealthSnapshot{
            .selection = reserveSelection(), .engineHealthy = true, .nativeAuthenticated = true};
        client.rejectPrepareWhenStandbyOccupied = true;
        client.standbyHealthScript.push_back({.error = LocalAgentError::Unavailable,
            .status = client.standbyStatus});
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids);
        auto primary = candidate();
        primary.faultDomain = "rack-a";
        devour::failover::FailoverController controller({primary, reserveCandidate()}, {}, bridge, clock);
        if (!eligible)
            expect(controller.setStandbyEligibleCandidateIds({primary.id}), "cold scope was rejected");
        expect(bridge.adoptServiceSession(client.current, {primary, reserveCandidate()}) &&
                controller.adoptServiceOwnedSession(), "restarted controller did not adopt the primary");
        controller.onHealthSample(devour::failover::HealthSnapshot::online());
        expect(controller.state() == devour::failover::ConnectionState::Online &&
                client.prepareStandbyKeys.empty() && client.dropKeys.empty(),
            "uncertain standby discovery mutated the native slot");
        controller.onHealthSample(devour::failover::HealthSnapshot::online());
        if (eligible) {
            expect(controller.standbyState() == devour::failover::StandbyState::Ready &&
                    controller.standbyCandidate()->id == reserveCandidate().id && client.dropKeys.empty(),
                "restarted failover controller did not own the healthy service reserve");
        } else {
            expect(!controller.standbyTunnelHandle() && client.dropReserve == std::vector{reserveIdentity()},
                "cold failover scope retained the old native reserve");
        }
        expect(client.prepareStandbyKeys.empty() && client.disconnectKeys.empty(),
            "standby discovery replayed Prepare or disturbed the primary");
    }
}

void refreshedBridgeRetiresReserveFromSupersededManifest()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    auto binding = profile();
    LocalAgentVpnAgent bridge(binding, client, ids);
    bridge.enableKillSwitch();
    expect(bridge.connect(candidate()).connected, "initial primary was not connected");
    const auto active = bridge.activeTunnel();
    client.prepareStandbyScript.push_back({.status = readyStandbyStatus()});
    expect(bridge.prepareStandby(reserveCandidate()).prepared(), "initial reserve was not owned");

    ++binding.manifestVersion;
    expect(bridge.advanceProfile(binding), "signed manifest refresh did not advance the bridge");
    client.standbyStatus.state = LocalAgentStandbyState::Dropping;
    client.standbyStatus.detailCode = devour::agent::StandbyProfileSuperseded;
    client.rejectPrepareWhenStandbyOccupied = true;
    client.dropScript.push_back({.status = {.state = LocalAgentStandbyState::Empty,
        .active = activeIdentity()}});

    auto refreshedSelection = reserveSelection();
    refreshedSelection.manifestVersion = binding.manifestVersion;
    const auto replacement = bridge.prepareStandby(reserveCandidate());
    expect(replacement.prepared() && client.dropReserve == std::vector{reserveIdentity()} &&
            client.prepareStandbySelections == std::vector{reserveSelection(), refreshedSelection},
        "superseded reserve identity blocked preparation on the refreshed manifest");
    expect(bridge.activeTunnel() == active && bridge.tunnels().size() == 2U &&
            client.connectKeys.size() == 1U && client.disconnectKeys.empty(),
        "refreshing the reserve disturbed the primary or left a stale reserve");
}

void refreshedBridgeKeepsReserveReboundByTheService()
{
    enum class Order { ServiceFirst, BridgeFirst, OtherGeneration };
    for (const auto order : {Order::ServiceFirst, Order::BridgeFirst, Order::OtherGeneration}) {
        RecordingClient client;
        client.standbyCapabilities = standbyCapabilities();
        DeterministicIds ids;
        auto binding = profile();
        LocalAgentVpnAgent bridge(binding, client, ids);
        bridge.enableKillSwitch();
        expect(bridge.connect(candidate()).connected, "initial primary was not connected");
        const auto active = bridge.activeTunnel();
        client.prepareStandbyScript.push_back({.status = readyStandbyStatus()});
        const auto reserve = bridge.prepareStandby(reserveCandidate());
        expect(reserve.prepared() && active && bridge.activeSplitPolicyMatches(*active, {}),
            "initial reserve was not owned");

        ++binding.manifestVersion;
        auto rebound = readyStandbyStatus();
        rebound.active->selection.manifestVersion = binding.manifestVersion;
        rebound.reserve->selection.manifestVersion = binding.manifestVersion;
        if (order == Order::OtherGeneration) ++rebound.reserve->generation;
        client.standbyStatus = rebound;
        client.standbyHealthSnapshot = LocalAgentHealthSnapshot{.selection = rebound.reserve->selection,
            .engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true};
        if (order == Order::BridgeFirst) expect(bridge.advanceProfile(binding), "bridge refused the refresh");
        const auto health = bridge.health(reserve.handle);
        if (order == Order::OtherGeneration) {
            expect(health.hardFailure && health.errorCode == "standby_selection_mismatch",
                "another reserve generation was adopted as the retained tunnel");
            continue;
        }
        expect(health.telemetryAvailable && !health.hardFailure && health.engineHealthy &&
                bridge.pathState(reserve.handle) == devour::failover::PathState::Ready,
            "a reserve kept across refresh was reported as failed");
        if (order == Order::ServiceFirst) expect(bridge.advanceProfile(binding), "bridge refused the refresh");
        expect(bridge.activeSplitPolicyMatches(*active, {}),
            "refresh forgot the split policy of the unchanged primary");
        expect(!bridge.discoverServiceStandby().reserve && client.dropKeys.empty() &&
                client.prepareStandbyKeys.size() == 1U,
            "the retained reserve was rediscovered or replaced");
        expect(bridge.promoteStandby(*active, reserve.handle).promoted &&
                client.promoteActive.back() == *rebound.active && client.promoteReserve.back() == *rebound.reserve &&
                bridge.activeSplitPolicyMatches(reserve.handle, {}),
            "the retained reserve was not promoted under its current identity");
    }
}

void promotionFollowsARefreshThatCameJustBefore()
{
    enum class Answer { Rebound, ReboundTwice, OtherGeneration };
    for (const auto answer : {Answer::Rebound, Answer::ReboundTwice, Answer::OtherGeneration}) {
        RecordingClient client;
        client.standbyCapabilities = standbyCapabilities();
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids);
        bridge.enableKillSwitch();
        expect(bridge.connect(candidate()).connected, "initial primary was not connected");
        const auto active = bridge.activeTunnel();
        client.prepareStandbyScript.push_back({.status = readyStandbyStatus()});
        const auto reserve = bridge.prepareStandby(reserveCandidate());
        client.standbyStatus = readyStandbyStatus();
        expect(active && reserve.prepared(), "initial reserve was not owned");

        auto rebound = readyStandbyStatus();
        ++rebound.active->selection.manifestVersion;
        ++rebound.reserve->selection.manifestVersion;
        rebound.detailCode = std::string{devour::agent::StandbyProfileSuperseded};
        if (answer == Answer::OtherGeneration) ++rebound.reserve->generation;
        const devour::agent::LocalAgentPromotionResult superseded{.status = rebound, .oldActiveRetained = true};
        client.promoteScript.push_back(superseded);
        if (answer == Answer::ReboundTwice) client.promoteScript.push_back(superseded);
        const auto result = bridge.promoteStandby(*active, reserve.handle);
        if (answer == Answer::OtherGeneration) {
            expect(!result.promoted && client.promoteKeys.size() == 1U,
                "another reserve was promoted in place of the requested one");
            continue;
        }
        expect(client.promoteKeys.size() == 2U && client.promoteKeys.front() != client.promoteKeys.back() &&
                client.promoteActive.back() == *rebound.active && client.promoteReserve.back() == *rebound.reserve,
            "promotion was not repeated for the same tunnels under their new version");
        expect(result.promoted == (answer == Answer::Rebound) &&
                (result.promoted || (result.oldActiveRetained && bridge.activeTunnel() == active)),
            "a promotion after a refresh did not finish in one repeat");
    }
}

void droppedReserveEndsItsLostPromotion()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.connect(candidate()).connected, "initial primary was not connected");
    const auto active = bridge.activeTunnel();
    client.prepareStandbyScript.push_back({.status = readyStandbyStatus()});
    const auto reserve = bridge.prepareStandby(reserveCandidate());
    client.standbyStatus = readyStandbyStatus();
    client.promoteScript.push_back({.error = LocalAgentError::Unavailable, .status = readyStandbyStatus()});
    expect(!bridge.promoteStandby(*active, reserve.handle).promoted && client.promoteKeys.size() == 1U,
        "lost promotion request did not stay pending");

    client.dropScript.push_back({.status = {.state = LocalAgentStandbyState::Empty, .active = activeIdentity()}});
    expect(bridge.dropStandby(reserve.handle), "reserve with a lost promotion could not be dropped");
    client.prepareStandbyScript.push_back({.status = readyStandbyStatus()});
    expect(bridge.prepareStandby(reserveCandidate()).prepared() && client.promoteKeys.size() == 1U &&
            bridge.activeTunnel() == active,
        "the promotion of a dropped reserve blocked the next one");
}

void deadPrimaryIsReportedBeforeItsRefreshArrives()
{
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.connect(candidate()).connected, "initial primary was not connected");
    auto future = selectedCandidate();
    ++future.manifestVersion;
    client.healthScript.push_back({.snapshot = LocalAgentHealthSnapshot{.selection = future, .hardFailure = true}});
    expect(bridge.health().hardFailure, "a dead primary waited for the new profile to reach the client");
}

void refreshSettlesReservePrepareWithLostReceipt()
{
    for (const bool dropped : {false, true}) {
        RecordingClient client;
        client.standbyCapabilities = standbyCapabilities();
        DeterministicIds ids;
        auto binding = profile();
        LocalAgentVpnAgent bridge(binding, client, ids);
        bridge.enableKillSwitch();
        expect(bridge.connect(candidate()).connected, "initial primary was not connected");
        const auto active = bridge.activeTunnel();
        client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable});
        client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable});
        const auto reserve = bridge.prepareStandby(reserveCandidate());
        expect(active && reserve.handle != 0U &&
                bridge.pathState(reserve.handle) != devour::failover::PathState::Ready,
            "a reserve without its receipt was reported as ready");
        const auto prepares = client.prepareStandbyKeys.size();

        // The service completed the Prepare, then kept the reserve across a refresh.
        ++binding.manifestVersion;
        auto rebound = readyStandbyStatus();
        rebound.active->selection.manifestVersion = binding.manifestVersion;
        rebound.reserve->selection.manifestVersion = binding.manifestVersion;
        client.standbyStatus = rebound;
        client.standbyHealthSnapshot = LocalAgentHealthSnapshot{.selection = rebound.reserve->selection,
            .engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true};
        expect(bridge.advanceProfile(binding), "bridge refused the refresh");
        const auto health = bridge.health(reserve.handle);
        expect(health.telemetryAvailable && !health.hardFailure && health.engineHealthy &&
                bridge.pathState(reserve.handle) == devour::failover::PathState::Ready &&
                client.prepareStandbyKeys.size() == prepares,
            "a completed reserve kept waiting for the receipt of the previous version");
        if (dropped) {
            client.dropScript.push_back({.status = LocalAgentStandbyStatus{
                .state = LocalAgentStandbyState::Empty, .active = rebound.active}});
            expect(bridge.dropStandby(reserve.handle) && client.dropReserve.back() == *rebound.reserve,
                "a settled reserve could not be retired");
            continue;
        }
        expect(bridge.promoteStandby(*active, reserve.handle).promoted &&
                client.promoteReserve.back() == *rebound.reserve &&
                bridge.activeSplitPolicyMatches(reserve.handle, {}),
            "a settled reserve was not promoted with its split policy");
    }
}

void refreshedBridgeReadsLivePrimaryAndPromotesNewGeneration()
{
    for (const bool primaryRebound : {true, false}) {
        RecordingClient client;
        client.standbyCapabilities = standbyCapabilities();
        DeterministicIds ids;
        auto binding = profile();
        binding.manifestVersion = 24U;
        LocalAgentVpnAgent bridge(binding, client, ids);
        bridge.enableKillSwitch();
        const auto active = bridge.prepare(candidate());
        expect(active.prepared(), "generation 24 Connect was not prepared");
        expect(client.current.selection && client.current.selection->manifestVersion == 24U, "old primary receipt missing");
        LocalAgentTunnelIdentity activeIdentity{.selection = *client.current.selection,
            .generation = 1U, .interfaceId = 1001U};
        binding.manifestVersion = 25U;
        if (primaryRebound) {
            auto future = activeIdentity.selection;
            future.manifestVersion = 25U;
            client.healthScript.push_back({.snapshot = LocalAgentHealthSnapshot{
                .selection = future, .engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true,
            }});
            const auto premature = bridge.health();
            expect(!premature.hardFailure && !premature.telemetryAvailable && bridge.activeTunnel() == active.handle,
                "service publication raced the client into failover");
        }
        expect(bridge.advanceProfile(binding), "bridge refused the current staged generation");
        if (primaryRebound) activeIdentity.selection.manifestVersion = 25U;
        client.healthScript.push_back({.snapshot = LocalAgentHealthSnapshot{
            .selection = activeIdentity.selection, .engineHealthy = true,
            .nativeAuthenticated = true, .rxObserved = true,
        }});
        expect(bridge.health().isOnline() && bridge.activeTunnel() == active.handle,
            "refresh made the retained primary look unhealthy");

        auto reserveSelection = activeIdentity.selection;
        reserveSelection.candidateId = reserveCandidate().id;
        reserveSelection.manifestVersion = 25U;
        const LocalAgentTunnelIdentity reserveIdentity{.selection = reserveSelection,
            .generation = 2U, .interfaceId = 1002U};
        const LocalAgentStandbyStatus ready{.state = LocalAgentStandbyState::Ready,
            .active = activeIdentity, .reserve = reserveIdentity};
        client.prepareStandbyScript.push_back({.status = ready});
        const auto reserve = bridge.prepareStandby(reserveCandidate());
        expect(reserve.prepared() && client.prepareStandbySelections.back() == reserveSelection,
            "bridge sent a Prepare bound to the old generation");
        expect(bridge.promoteStandby(active.handle, reserve.handle).promoted &&
            client.promoteActive.back() == activeIdentity && client.promoteReserve.back() == reserveIdentity &&
            client.connectKeys.size() == 1U && client.disconnectKeys.empty(),
            "bridge failed to promote using the distinct current role bindings");
    }
}

void standbyHealthAndPromotionPreserveRelativeTraffic()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    const auto active = bridge.prepare(candidate());
    const auto reserve = bridge.prepareStandby(reserveCandidate());

    const LocalAgentTunnelIdentity activeIdentity{
        .selection = selectedCandidate(),
        .generation = 1U,
        .interfaceId = 1001U,
    };
    const LocalAgentTunnelIdentity reserveIdentity{
        .selection = LocalAgentSessionSelection{
            .profileId = profile().profileId,
            .deviceId = profile().deviceId,
            .manifestVersion = profile().manifestVersion,
            .candidateId = reserveCandidate().id,
        },
        .generation = 2U,
        .interfaceId = 1002U,
    };
    client.standbyHealthScript.push_back({
        .status = LocalAgentStandbyStatus{
            .state = LocalAgentStandbyState::Ready,
            .active = activeIdentity,
            .reserve = reserveIdentity,
        },
        .reserveHealth = LocalAgentHealthSnapshot{
            .selection = reserveIdentity.selection,
            .engineHealthy = true,
            .nativeAuthenticated = true,
            .rxObserved = true,
            .rxBytes = 77U,
            .txBytes = 88U,
        },
    });
    const auto reserveHealth = bridge.health(reserve.handle);
    expect(reserveHealth.isOnline() && reserveHealth.rxBytes == 77U &&
            reserveHealth.txBytes == 88U,
        "reserve health was not mapped without byte rebasing");

    const devour::agent::SplitTunnelPolicy updatedPolicy{.mode = devour::agent::SplitTunnelMode::Exclude,
        .prefixes = {{0x08080800U, 24U}}};
    expect(bridge.setConnectionSplitTunnelPolicy(updatedPolicy), "deferred policy was refused by the fixture");
    const auto promoted =
        bridge.promoteStandby(active.handle, reserve.handle);
    expect(promoted.promoted &&
            bridge.activeTunnel() ==
                std::optional<devour::failover::TunnelHandle>{reserve.handle} &&
            bridge.tunnels().size() == 2U &&
            client.promoteKeys.size() == 1U &&
            client.promoteKeys.front() ==
                "promote-standby:"
                "33333333-3333-4333-8333-333333333333",
        "promotion did not move the reserve into the active role");
    expect(bridge.activeConnectSequence(reserve.handle) == 0U && bridge.activeSplitPolicyMatches(reserve.handle, {}) &&
        !bridge.activeSplitPolicyMatches(reserve.handle, updatedPolicy), "promotion claimed the deferred policy or a new Connect");

    client.healthScript.push_back({
        .snapshot = LocalAgentHealthSnapshot{
            .selection = reserveIdentity.selection,
            .engineHealthy = true,
            .nativeAuthenticated = true,
            .rxObserved = true,
            .rxBytes = 7U,
            .txBytes = 8U,
        },
    });
    const auto activeHealth = bridge.health(reserve.handle);
    expect(activeHealth.rxBytes == 7U && activeHealth.txBytes == 8U,
        "promoted active traffic was double-subtracted");

    bridge.disconnect();
    const auto replacement = bridge.prepare(candidate());
    expect(replacement.prepared() && bridge.activeConnectSequence(replacement.handle) == 2U &&
        bridge.activeSplitPolicyMatches(replacement.handle, updatedPolicy), "fresh Connect did not prove the updated policy");
}

void preparingReserveHealthWaitsWithoutClaimingReady()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.prepare(candidate()).prepared(), "active fixture failed");
    const auto reserve = bridge.prepareStandby(reserveCandidate());
    expect(reserve.prepared(), "reserve fixture failed");
    const auto pending = bridge.health(reserve.handle);
    expect(!pending.hardFailure && !pending.isOnline() &&
            bridge.pathState(reserve.handle) == devour::failover::PathState::Preparing,
        "inflight worker without native health was treated as failed or ready");
    auto awaiting = readyStandbyStatus();
    awaiting.state = LocalAgentStandbyState::Preparing;
    client.standbyHealthScript.push_back({
        .sessionError = LocalAgentSessionError::HealthUnavailable,
        .status = awaiting,
        .reserveHealth = LocalAgentHealthSnapshot{
            .selection = reserveSelection(),
            .engineHealthy = true,
            .nativeAuthenticated = true,
            .rxObserved = true,
        },
    });
    const auto stale = bridge.health(reserve.handle);
    expect(!stale.hardFailure && !stale.isOnline(),
        "awaiting fresh handshake was dropped or promoted from stale counters");
    client.standbyHealthScript.push_back({
        .sessionError = LocalAgentSessionError::HealthUnavailable,
        .status = awaiting,
        .reserveHealth = LocalAgentHealthSnapshot{
            .selection = reserveSelection(),
            .hardFailure = true,
        },
    });
    expect(bridge.health(reserve.handle).hardFailure,
        "Preparing suppressed a real native hard failure");
    auto wrong = awaiting;
    wrong.reserve->generation += 1U;
    client.standbyHealthScript.push_back({.status = wrong});
    expect(bridge.health(reserve.handle).hardFailure,
        "Preparing accepted a different reserve generation");
    for (const int mismatch : {0, 1, 2}) {
        wrong = awaiting;
        if (mismatch == 0) {
            wrong.reserve->selection.profileId = candidate().id;
        } else if (mismatch == 1) {
            wrong.reserve->selection.candidateId = candidate().id;
        } else {
            wrong.reserve->interfaceId += 1U;
        }
        client.standbyHealthScript.push_back({.status = wrong});
        expect(bridge.health(reserve.handle).hardFailure &&
                bridge.tunnels().back().candidateId == reserveCandidate().id,
            "Preparing accepted or adopted a mismatched profile/candidate/LUID");
    }
    client.standbyHealthScript.push_back({
        .status = awaiting,
        .reserveHealth = LocalAgentHealthSnapshot{.selection = selectedCandidate()},
    });
    expect(bridge.health(reserve.handle).hardFailure,
        "Preparing accepted a mismatched snapshot selection");
    client.standbyHealthScript.push_back({.status = readyStandbyStatus()});
    expect(bridge.health(reserve.handle).hardFailure,
        "Ready without native health was accepted");
    client.standbyHealthScript.push_back({
        .status = LocalAgentStandbyStatus{
            .state = LocalAgentStandbyState::Preparing,
            .active = activeIdentity(),
        },
        .reserveHealth = LocalAgentHealthSnapshot{
            .selection = reserveSelection(),
            .engineHealthy = true,
            .nativeAuthenticated = true,
            .rxObserved = true,
        },
    });
    expect(bridge.health(reserve.handle).hardFailure,
        "Preparing without reserve identity fell through to Ready");
    wrong = readyStandbyStatus();
    wrong.reserve->generation = 0U;
    client.standbyHealthScript.push_back({
        .status = wrong,
        .reserveHealth = LocalAgentHealthSnapshot{
            .selection = reserveSelection(),
            .engineHealthy = true,
            .nativeAuthenticated = true,
            .rxObserved = true,
        },
    });
    expect(bridge.health(reserve.handle).hardFailure,
        "Ready accepted an invalid reserve identity");
    client.standbyHealthScript.push_back({
        .sessionError = LocalAgentSessionError::JournalFailure,
        .status = awaiting,
    });
    expect(bridge.health(reserve.handle).hardFailure,
        "Preparing suppressed a journal failure");
}

void lostStandbyPrepareResponseReconcilesBeforeReplay()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    const auto active = bridge.prepare(candidate());
    static_cast<void>(active);

    const auto reserveSelection = LocalAgentSessionSelection{
        .profileId = profile().profileId,
        .deviceId = profile().deviceId,
        .manifestVersion = profile().manifestVersion,
        .candidateId = reserveCandidate().id,
    };
    client.prepareStandbyScript.push_back({
        .error = LocalAgentError::Unavailable,
    });
    const auto first = bridge.prepareStandby(reserveCandidate());
    expect(!first.prepared() && first.awaitingConfirmation &&
            first.handle != devour::failover::InvalidTunnelHandle &&
            first.candidateId == reserveCandidate().id,
        "lost standby response did not retain its owned pending handle");

    client.standbyHealthScript.push_back({
        .status = LocalAgentStandbyStatus{
            .state = LocalAgentStandbyState::Preparing,
            .active = LocalAgentTunnelIdentity{
                .selection = selectedCandidate(),
                .generation = 1U,
                .interfaceId = 1001U,
            },
            .reserve = LocalAgentTunnelIdentity{
                .selection = reserveSelection,
                .generation = 2U,
                .interfaceId = 0U,
            },
        },
    });
    const auto second = bridge.prepareStandby(reserveCandidate());
    expect(second.prepared() &&
            second.handle == first.handle &&
            second.candidateId == reserveCandidate().id &&
            client.standbyHealthCalls == 1 &&
            client.prepareStandbyKeys.size() == 2U &&
            client.prepareStandbyKeys[0] == client.prepareStandbyKeys[1],
        "lost standby response was not reconciled before exact replay");
}

void lostStandbyPrepareReconcilesOriginalCandidateInsteadOfReplacement()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.prepare(candidate()).prepared(), "active fixture failed");
    const auto active = bridge.activeTunnel();
    const devour::agent::SplitTunnelPolicy originalPolicy{
        .mode = devour::agent::SplitTunnelMode::Exclude,
        .prefixes = {{0x08080800U, 24U}}};
    expect(bridge.setConnectionSplitTunnelPolicy(originalPolicy), "reserve policy refused");
    client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable});
    const auto original = bridge.prepareStandby(reserveCandidate());
    expect(original.awaitingConfirmation && !original.prepared(), "lost reply claimed success");
    const auto originalKey = client.prepareStandbyKeys.front();

    auto replacement = reserveCandidate();
    replacement.id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
    replacement.entryCode = "enx_03";
    replacement.faultDomain = "enx_03";
    expect(bridge.setConnectionSplitTunnelPolicy({}), "next policy refused");
    client.standbyHealthScript.push_back({.error = LocalAgentError::Unavailable});
    client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable});
    const auto uncertain = bridge.prepareStandby(replacement);
    const auto held = bridge.tunnels();
    expect(!uncertain.prepared() && uncertain.awaitingConfirmation &&
            uncertain.handle == original.handle && uncertain.candidateId == reserveCandidate().id &&
            client.prepareStandbyKeys.back() == originalKey && held.size() == 2U &&
            std::ranges::any_of(held, [&original](const auto& tunnel) {
                return tunnel.handle == original.handle &&
                    tunnel.candidateId == reserveCandidate().id && tunnel.state == PathState::Preparing;
            }),
        "ambiguous reconciliation lost the original role or adopted the replacement");

    client.standbyHealthScript.push_back({.status = readyStandbyStatus()});
    client.prepareStandbyScript.push_back({.status = readyStandbyStatus()});
    const auto adopted = bridge.prepareStandby(replacement);
    expect(adopted.prepared() && !adopted.awaitingConfirmation &&
            adopted.handle == original.handle && adopted.candidateId == reserveCandidate().id &&
            client.prepareStandbySelections == std::vector<LocalAgentSessionSelection>{
                reserveSelection(), reserveSelection(), reserveSelection()} &&
            client.prepareStandbyKeys == std::vector<std::string>{originalKey, originalKey, originalKey} &&
            client.preparePolicies == std::vector<devour::agent::SplitTunnelPolicy>{
                originalPolicy, originalPolicy, originalPolicy} &&
            bridge.activeTunnel() == active && client.disconnectKeys.empty() && client.dropKeys.empty(),
        "successful reconciliation failed to adopt the original operation with its exact policy/key");
    const auto intentionalReplacement = bridge.prepareStandby(replacement);
    expect(!intentionalReplacement.prepared() && !intentionalReplacement.awaitingConfirmation &&
            intentionalReplacement.errorCode == "standby_already_active" &&
            client.prepareStandbyKeys.size() == 3U,
        "a normal replacement silently reassigned an already adopted reserve");
}

void lostStandbyPrepareHealthCannotClaimFailureOrReadinessWithoutReceipt()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.prepare(candidate()).prepared(), "active fixture failed");
    const auto active = bridge.activeTunnel();
    client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable});
    const auto pending = bridge.prepareStandby(reserveCandidate());
    const auto key = client.prepareStandbyKeys.front();
    for (const auto state : {LocalAgentStandbyState::Unavailable, LocalAgentStandbyState::Empty}) {
        client.standbyHealthScript.push_back({.error = state == LocalAgentStandbyState::Unavailable
                ? LocalAgentError::Unavailable : LocalAgentError::None,
            .status = {.state = state, .active = activeIdentity()}});
        client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable});
        const auto unknown = bridge.health(pending.handle);
        expect(!unknown.telemetryAvailable && !unknown.hardFailure && !unknown.isOnline() &&
                bridge.pathState(pending.handle) == PathState::Preparing &&
                bridge.tunnels().size() == 2U && client.prepareStandbyKeys.back() == key &&
                bridge.activeTunnel() == active && client.disconnectKeys.empty() && client.dropKeys.empty(),
            "missing prepare receipt claimed absence, failure or readiness, or lost ownership");
    }
    const LocalAgentHealthSnapshot proof{.selection = reserveSelection(), .engineHealthy = true,
        .nativeAuthenticated = true, .rxObserved = true, .dnsHealthy = true, .egressProbeHealthy = true};
    client.standbyHealthScript.push_back({.status = {
        .state = LocalAgentStandbyState::Empty, .active = activeIdentity()}});
    client.standbyHealthScript.push_back({.status = readyStandbyStatus(), .reserveHealth = proof});
    client.prepareStandbyScript.push_back({.status = readyStandbyStatus()});
    expect(bridge.health(pending.handle).isOnline() && bridge.pathState(pending.handle) == PathState::Ready &&
            client.prepareStandbyKeys.size() == 4U && client.prepareStandbyKeys.back() == key &&
            bridge.activeTunnel() == active && client.disconnectKeys.empty(),
        "exact prepare confirmation did not expose the existing healthy reserve");
}

void lostSuccessfulReserveReplyPromotesOriginalWithoutCandidateCooldown()
{
    class Clock final : public devour::failover::IClock {
    public:
        devour::failover::MonotonicTimePoint value{};
        devour::failover::MonotonicTimePoint now() const override { return value; }
    } clock;
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    auto primary = candidate();
    primary.faultDomain = "enx_01";
    auto replacement = reserveCandidate();
    replacement.id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
    replacement.entryCode = "enx_03";
    replacement.faultDomain = "enx_03";
    replacement.priority += 10;
    devour::failover::FailoverPolicy policy;
    policy.failureThreshold = 1U;
    policy.minimumDwell = std::chrono::seconds{0};
    devour::failover::FailoverController controller(
        {primary, reserveCandidate(), replacement}, policy, bridge, clock);
    controller.connect();
    client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable});
    client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable});
    client.standbyHealthScript.push_back({.error = LocalAgentError::Unavailable});
    controller.onHealthSample(devour::failover::HealthSnapshot::online());
    const auto originalHandle = controller.standbyTunnelHandle();
    expect(originalHandle && controller.standbyCandidate() &&
            controller.standbyCandidate()->id == reserveCandidate().id &&
            controller.standbyState() == devour::failover::StandbyState::Preparing,
        "controller did not retain ownership after the lost successful reserve reply");
    const auto originalKey = client.prepareStandbyKeys.front();

    clock.value += std::chrono::seconds{31};
    client.standbyHealthScript.push_back({.error = LocalAgentError::Unavailable});
    client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable});
    controller.onHealthSample(devour::failover::HealthSnapshot::online());
    expect(controller.standbyTunnelHandle() == originalHandle &&
            controller.standbyState() == devour::failover::StandbyState::Preparing &&
            client.dropKeys.empty() && client.disconnectKeys.empty(),
        "ambiguous receipt consumed prepare timeout, cleanup or candidate cooldown");

    clock.value += std::chrono::seconds{1};
    const LocalAgentHealthSnapshot proof{.selection = reserveSelection(), .engineHealthy = true,
        .nativeAuthenticated = true, .rxObserved = true, .dnsHealthy = true, .egressProbeHealthy = true};
    client.standbyHealthScript.push_back({.status = readyStandbyStatus(), .reserveHealth = proof});
    client.standbyHealthScript.push_back({.status = readyStandbyStatus(), .reserveHealth = proof});
    client.prepareStandbyScript.push_back({.status = readyStandbyStatus()});
    controller.onHealthSample(devour::failover::HealthSnapshot::online());
    expect(controller.standbyState() == devour::failover::StandbyState::Ready &&
            controller.standbyTunnelHandle() == originalHandle && controller.standbyCandidate() &&
            controller.standbyCandidate()->id == reserveCandidate().id && client.dropKeys.empty() &&
            std::ranges::all_of(client.prepareStandbyKeys, [&originalKey](const auto& key) { return key == originalKey; }),
        "existing hot reserve was stranded behind cooldown or a replacement prepare");

    client.standbyHealthScript.push_back({.status = readyStandbyStatus(), .reserveHealth = proof});
    client.healthScript.push_back({.snapshot = proof});
    controller.onHealthSample(devour::failover::HealthSnapshot::hardFailureSample());
    expect(controller.activeCandidate() && controller.activeCandidate()->id == reserveCandidate().id &&
            controller.switchSequence() == 1U && client.promoteKeys.size() == 1U &&
            client.promoteReserve.front() == reserveIdentity() && client.promoteActive.front() == activeIdentity() &&
            client.connectSelections.size() == 1U && client.disconnectKeys.empty(),
        "lost-reply reserve did not perform a hot promotion before candidate cooldown elapsed");
}

void standbyPrepareReplayFailureKeepsPendingKey()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.prepare(candidate()).prepared(), "active fixture failed");
    const devour::agent::SplitTunnelPolicy initialPolicy{.mode = devour::agent::SplitTunnelMode::Exclude,
        .prefixes = {{0x08080800U, 24U}}};
    expect(bridge.setConnectionSplitTunnelPolicy(initialPolicy), "valid reserve policy refused");

    client.prepareStandbyScript.push_back({
        .error = LocalAgentError::Unavailable,
    });
    expect(!bridge.prepareStandby(reserveCandidate()).prepared(),
        "lost prepare response was accepted");
    expect(bridge.setConnectionSplitTunnelPolicy({}), "next reserve policy snapshot refused");

    client.standbyHealthScript.push_back({
        .status = LocalAgentStandbyStatus{
            .state = LocalAgentStandbyState::Preparing,
            .active = activeIdentity(),
            .reserve = reserveIdentity(0U),
        },
    });
    client.prepareStandbyScript.push_back({
        .error = LocalAgentError::Unavailable,
    });
    const auto second = bridge.prepareStandby(reserveCandidate());
    expect(!second.prepared() &&
            second.errorCode == "unavailable" &&
            client.prepareStandbyKeys.size() == 2U &&
            client.prepareStandbyKeys[0] == client.prepareStandbyKeys[1],
        "failed prepare replay cleared the pending key");

    client.standbyHealthScript.push_back({
        .status = LocalAgentStandbyStatus{
            .state = LocalAgentStandbyState::Preparing,
            .active = activeIdentity(),
            .reserve = reserveIdentity(0U),
        },
    });
    client.prepareStandbyScript.push_back({
        .status = LocalAgentStandbyStatus{
            .state = LocalAgentStandbyState::Preparing,
            .active = activeIdentity(),
            .reserve = reserveIdentity(0U),
        },
    });
    const auto third = bridge.prepareStandby(reserveCandidate());
    expect(third.prepared() &&
            client.prepareStandbyKeys.size() == 3U &&
            client.prepareStandbyKeys[0] == client.prepareStandbyKeys[2] &&
            client.preparePolicies == std::vector<devour::agent::SplitTunnelPolicy>{initialPolicy, initialPolicy, initialPolicy},
        "prepare retry did not reuse the original pending key");
}

void terminalPrepareReplayRetiresOnlyAfterExactDropReceipt()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.prepare(candidate()).prepared(), "active fixture failed");
    const auto active = bridge.activeTunnel();
    client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable});
    expect(!bridge.prepareStandby(reserveCandidate()).prepared(), "lost prepare was accepted");
    const auto originalKey = client.prepareStandbyKeys.front();
    LocalAgentStandbyStatus terminal{.state = LocalAgentStandbyState::ProtectedTerminal,
        .active = activeIdentity(), .reserve = reserveIdentity(0U)};
    auto foreign = terminal;
    foreign.reserve->selection.candidateId = candidate().id;
    client.standbyStatus = foreign;
    client.prepareStandbyScript.push_back({.sessionError = LocalAgentSessionError::AdapterFailure,
        .adapterErrorCode = "network_guard_failure", .status = foreign});
    expect(!bridge.prepareStandby(reserveCandidate()).prepared() && client.dropKeys.empty() &&
        client.prepareStandbyKeys.back() == originalKey,
        "pending prepare dropped a different reserve selection");
    client.standbyStatus = terminal;
    client.prepareStandbyScript.push_back({.sessionError = LocalAgentSessionError::AdapterFailure,
        .adapterErrorCode = "network_guard_failure", .status = terminal});
    client.dropScript.push_back({.error = LocalAgentError::Unavailable, .status = terminal});
    expect(!bridge.prepareStandby(reserveCandidate()).prepared() && client.dropKeys.size() == 1U &&
        client.dropReserve.back() == *terminal.reserve && client.prepareStandbyKeys.back() == originalKey,
        "terminal replay retired before exact cleanup was acknowledged");
    const auto dropKey = client.dropKeys.front();
    expect(bridge.prepareStandby(reserveCandidate()).prepared() &&
        client.dropKeys.size() == 2U && client.dropKeys.back() == dropKey &&
        client.prepareStandbyKeys.back() != originalKey && bridge.activeTunnel() == active &&
        client.disconnectKeys.empty(),
        "confirmed exact drop did not retire failed prepare or disturbed active");
}

void lostDropReplayRetiresMatchingAmbiguousPrepare()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.prepare(candidate()).prepared(), "active fixture failed");
    client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable});
    expect(!bridge.prepareStandby(reserveCandidate()).prepared(), "lost prepare was accepted");
    const auto oldKey = client.prepareStandbyKeys.front();
    const auto instances = bridge.tunnels();
    const auto reserve = std::ranges::find(instances, reserveCandidate().id,
        &devour::failover::TunnelDescriptor::candidateId);
    expect(reserve != instances.end(), "ambiguous prepare lost its owned role");
    client.standbyStatus = readyStandbyStatus();
    client.dropScript.push_back({.error = LocalAgentError::Unavailable,
        .status = {.state = LocalAgentStandbyState::Empty, .active = activeIdentity()}});
    expect(bridge.dropStandby(reserve->handle) && client.dropKeys.size() == 2U &&
        client.dropKeys.front() == client.dropKeys.back(), "lost drop did not replay its exact receipt");
    expect(bridge.prepareStandby(reserveCandidate()).prepared() && client.prepareStandbyKeys.size() == 2U &&
        client.prepareStandbyKeys.back() != oldKey && client.disconnectKeys.empty(),
        "successful drop replay retained or resurrected ambiguous prepare key");
}

void pendingPrepareDropEmptyReadKeepsDebtUntilExactDropReceipt()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.prepare(candidate()).prepared(), "active fixture failed");
    const auto active = bridge.activeTunnel();
    client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable});
    const auto pending = bridge.prepareStandby(reserveCandidate());
    expect(pending.awaitingConfirmation && !pending.prepared(), "lost prepare was accepted");
    const auto prepareKey = client.prepareStandbyKeys.front();
    const LocalAgentStandbyStatus empty{.state = LocalAgentStandbyState::Empty,
        .active = activeIdentity()};

    // The controller may remove this candidate from its reserve allowlist
    // while the original prepare worker has not published an identity yet.
    for (int attempt = 0; attempt < 2; ++attempt) {
        client.standbyHealthScript.push_back({.status = empty});
        client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable});
        expect(!bridge.dropStandby(pending.handle) &&
                bridge.pathState(pending.handle) == PathState::Preparing &&
                bridge.tunnels().size() == 2U && client.dropKeys.empty() &&
                client.prepareStandbyKeys.size() == static_cast<std::size_t>(attempt + 2) &&
                std::ranges::all_of(client.prepareStandbyKeys,
                    [&prepareKey](const auto& key) { return key == prepareKey; }) &&
                bridge.activeTunnel() == active && client.disconnectKeys.empty(),
            "an Empty read incorrectly settled an unresolved create or discarded its owned handle/key");
    }

    // Once the original identity appears, cleanup names that exact reserve.
    // A second lost reply still cannot retire either pending operation.
    client.standbyHealthScript.push_back({.status = readyStandbyStatus()});
    client.dropScript.push_back({.error = LocalAgentError::Unavailable, .status = empty});
    client.dropScript.push_back({.error = LocalAgentError::Unavailable, .status = empty});
    expect(!bridge.dropStandby(pending.handle) && client.dropKeys.size() == 2U &&
            client.dropKeys.front() == client.dropKeys.back() &&
            client.dropReserve.front() == reserveIdentity() &&
            client.dropReserve.back() == reserveIdentity() &&
            bridge.pathState(pending.handle) == PathState::Preparing && bridge.tunnels().size() == 2U &&
            client.prepareStandbyKeys == std::vector<std::string>{prepareKey, prepareKey, prepareKey},
        "lost exact drop receipt cleared create debt or replaced the original cleanup identity/key");
    const auto dropKey = client.dropKeys.front();

    expect(bridge.dropStandby(pending.handle) && client.dropKeys.size() == 3U &&
            client.dropKeys.back() == dropKey && client.dropReserve.back() == reserveIdentity() &&
            bridge.pathState(pending.handle) == PathState::Stopped && bridge.tunnels().size() == 1U &&
            client.prepareStandbyKeys == std::vector<std::string>{prepareKey, prepareKey, prepareKey} &&
            bridge.activeTunnel() == active && client.connectSelections.size() == 1U &&
            client.disconnectKeys.empty() && client.releaseKeys.empty(),
        "confirmed exact drop did not settle the original pending reserve without another prepare or active teardown");
}

void pendingPrepareDropPreservesHandleWhenReserveAppearsBetweenReads()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.prepare(candidate()).prepared(), "active fixture failed");
    const auto active = bridge.activeTunnel();
    client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable});
    const auto pending = bridge.prepareStandby(reserveCandidate());
    const auto prepareKey = client.prepareStandbyKeys.front();
    client.standbyHealthScript.push_back({.status = {
        .state = LocalAgentStandbyState::Empty, .active = activeIdentity()}});
    client.standbyHealthScript.push_back({.status = readyStandbyStatus()});
    client.prepareStandbyScript.push_back({.status = readyStandbyStatus()});
    expect(bridge.dropStandby(pending.handle) && client.dropReserve ==
            std::vector<LocalAgentTunnelIdentity>{reserveIdentity()} &&
            client.prepareStandbyKeys == std::vector<std::string>{prepareKey, prepareKey} &&
            bridge.pathState(pending.handle) == PathState::Stopped && bridge.tunnels().size() == 1U &&
            bridge.activeTunnel() == active && client.disconnectKeys.empty() && client.releaseKeys.empty(),
        "a reserve published between Empty and replay reads escaped cleanup under a new local handle");
}

void undispatchedPrepareDropReplaysOriginalAndReplenishesReserve()
{
    // IPC recovery may create the original reserve, reject it cleanly, or
    // return a terminal identity requiring scoped cleanup. None needs Stop.
    for (const int settlement : {0, 1, 2}) {
        class Clock final : public devour::failover::IClock {
        public:
            devour::failover::MonotonicTimePoint value{};
            devour::failover::MonotonicTimePoint now() const override { return value; }
        } clock;
        RecordingClient client;
        client.standbyCapabilities = standbyCapabilities();
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids);
        auto primary = candidate();
        primary.faultDomain = "enx_01";
        auto replacement = reserveCandidate();
        replacement.id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
        replacement.entryCode = "enx_03";
        replacement.faultDomain = "enx_03";
        replacement.priority += 10;
        const devour::agent::SplitTunnelPolicy originalPolicy{
            .mode = devour::agent::SplitTunnelMode::Exclude,
            .prefixes = {{0x08080800U, 24U}}};
        expect(bridge.setConnectionSplitTunnelPolicy(originalPolicy), "reserve policy refused");
        devour::failover::FailoverController controller(
            {primary, reserveCandidate(), replacement}, {}, bridge, clock);
        controller.connect();
        const auto active = bridge.activeTunnel();
        const auto generation = controller.activeGeneration();
        const LocalAgentStandbyStatus empty{.state = LocalAgentStandbyState::Empty,
            .active = activeIdentity()};
        // No service worker or reserve identity exists: both initial dispatch
        // and its immediate reconciliation/replay fail before reaching it.
        client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable, .status = empty});
        client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable, .status = empty});
        client.standbyHealthScript.push_back({.error = LocalAgentError::Unavailable, .status = empty});
        controller.onHealthSample(devour::failover::HealthSnapshot::online());
        const auto pending = controller.standbyTunnelHandle();
        expect(pending && controller.standbyCandidate()->id == reserveCandidate().id &&
                !client.standbyStatus.reserve, "undispatched prepare fixture acquired a service reserve");
        const auto originalKey = client.prepareStandbyKeys.front();

        client.standbyHealthScript.push_back({.error = LocalAgentError::Unavailable, .status = empty});
        client.standbyHealthScript.push_back({.error = LocalAgentError::Unavailable, .status = empty});
        client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable, .status = empty});
        expect(controller.setStandbyEligibleCandidateIds({primary.id}) &&
                controller.standbyTunnelHandle() == pending && client.dropKeys.empty(),
            "allowlist removal discarded an unsettled prepare before IPC recovery");
        expect(bridge.setConnectionSplitTunnelPolicy({}), "replacement policy refused");
        // A live allowlist update explicitly attempts cleanup again. Keep
        // IPC unavailable through that update, then recover for timer retry.
        client.standbyHealthScript.push_back({.error = LocalAgentError::Unavailable, .status = empty});
        client.standbyHealthScript.push_back({.error = LocalAgentError::Unavailable, .status = empty});
        client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable, .status = empty});
        expect(controller.setStandbyEligibleCandidateIds({primary.id, replacement.id}),
            "replacement allowlist refused");
        const auto attemptsBeforeRecovery = client.prepareStandbyKeys.size();
        client.standbyStatus = empty;
        clock.value += std::chrono::seconds{29};
        controller.onHealthSample(devour::failover::HealthSnapshot::online());
        expect(client.prepareStandbyKeys.size() == attemptsBeforeRecovery && client.dropKeys.empty() &&
                controller.standbyTunnelHandle() == pending,
            "cleanup debt bypassed its retry deadline or allowed another create: settlement=" +
                std::to_string(settlement) + " prepares=" + std::to_string(client.prepareStandbyKeys.size()) +
                " expected=" + std::to_string(attemptsBeforeRecovery) + " drops=" +
                std::to_string(client.dropKeys.size()) + " pending=" +
                std::to_string(controller.standbyTunnelHandle().value_or(0U)) + " original=" +
                std::to_string(pending.value_or(0U)));

        if (settlement != 0) {
            auto terminal = empty;
            if (settlement == 2) {
                terminal.state = LocalAgentStandbyState::ProtectedTerminal;
                terminal.reserve = reserveIdentity(0U);
            }
            client.prepareStandbyScript.push_back({.sessionError = LocalAgentSessionError::AdapterFailure,
                .adapterErrorCode = "network_guard_failure", .status = terminal});
        }
        clock.value += std::chrono::seconds{1};
        controller.onHealthSample(devour::failover::HealthSnapshot::online());
        expect(client.prepareStandbyKeys.size() == attemptsBeforeRecovery + 2U &&
                std::ranges::all_of(client.prepareStandbyKeys.begin(), client.prepareStandbyKeys.end() - 1,
                    [&originalKey](const auto& key) { return key == originalKey; }) &&
                client.prepareStandbyKeys.back() != originalKey &&
                client.prepareStandbySelections[attemptsBeforeRecovery] == reserveSelection() &&
                client.prepareStandbySelections.back().candidateId == replacement.id &&
                client.preparePolicies[attemptsBeforeRecovery] == originalPolicy &&
                client.preparePolicies.back() == devour::agent::SplitTunnelPolicy{} &&
                client.dropReserve == (settlement == 1 ? std::vector<LocalAgentTunnelIdentity>{} :
                    std::vector<LocalAgentTunnelIdentity>{reserveIdentity(0U)}) &&
                bridge.pathState(*pending) == PathState::Stopped &&
                controller.standbyCandidate() && controller.standbyCandidate()->id == replacement.id &&
                controller.standbyTunnelHandle() != pending,
            "exact replay failed to settle the absent-service prepare before replenishment, or recursed");
        auto ready = readyStandbyStatus();
        ready.reserve->selection = client.prepareStandbySelections.back();
        client.standbyHealthScript.push_back({.status = ready,
            .reserveHealth = LocalAgentHealthSnapshot{.selection = ready.reserve->selection,
                .engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true,
                .dnsHealthy = true, .egressProbeHealthy = true}});
        controller.onHealthSample(devour::failover::HealthSnapshot::online());
        expect(controller.standbyState() == devour::failover::StandbyState::Ready &&
                controller.state() == devour::failover::ConnectionState::Online &&
                bridge.activeTunnel() == active && controller.activeGeneration() == generation &&
                controller.switchSequence() == 0U && client.connectSelections.size() == 1U &&
                client.disconnectKeys.empty() && client.releaseKeys.empty(),
            "replacement reserve did not become Ready beside the untouched active tunnel");
    }
}

void failedReserveBridgeReplenishesAnotherEntryAfterBoundedBackoff()
{
    class Clock final : public devour::failover::IClock {
    public:
        devour::failover::MonotonicTimePoint value{};
        devour::failover::MonotonicTimePoint now() const override { return value; }
    } clock;
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    auto primary = candidate();
    primary.faultDomain = "rack-a";
    auto alternative = reserveCandidate();
    alternative.id = "cccccccc-cccc-4ccc-8ccc-cccccccccccc";
    alternative.entryCode = "enx_03";
    alternative.faultDomain = "rack-c";
    alternative.priority += 10;
    devour::failover::FailoverController controller(
        {primary, reserveCandidate(), alternative}, {}, bridge, clock);
    controller.connect();
    controller.onHealthSample(devour::failover::HealthSnapshot::online());
    expect(controller.standbyState() == devour::failover::StandbyState::Preparing &&
        client.prepareStandbySelections.size() == 1U,
        "bridge reserve did not start preparing");
    client.standbyHealthScript.push_back({.sessionError = LocalAgentSessionError::CleanupFailure,
        .status = {.state = LocalAgentStandbyState::ProtectedTerminal,
            .active = activeIdentity(), .reserve = reserveIdentity(0U)}});
    controller.onHealthSample(devour::failover::HealthSnapshot::online());
    expect(controller.standbyState() == devour::failover::StandbyState::Unavailable &&
        client.dropKeys.size() == 1U && client.disconnectKeys.empty(),
        "failed reserve did not finish exact drop beside active");
    clock.value += std::chrono::seconds{29};
    controller.onHealthSample(devour::failover::HealthSnapshot::online());
    expect(client.prepareStandbySelections.size() == 1U, "reserve ignored existing prepare backoff");
    clock.value += std::chrono::seconds{1};
    controller.onHealthSample(devour::failover::HealthSnapshot::online());
    expect(client.prepareStandbySelections.size() == 2U &&
        client.prepareStandbySelections.back().candidateId == alternative.id &&
        controller.standbyState() == devour::failover::StandbyState::Preparing,
        "bridge did not replenish another eligible entry at backoff expiry");
    auto ready = readyStandbyStatus();
    ready.reserve->selection.candidateId = alternative.id;
    client.standbyHealthScript.push_back({.status = ready,
        .reserveHealth = LocalAgentHealthSnapshot{.selection = ready.reserve->selection, .engineHealthy = true,
            .nativeAuthenticated = true, .rxObserved = true, .dnsHealthy = true,
            .egressProbeHealthy = true}});
    controller.onHealthSample(devour::failover::HealthSnapshot::online());
    expect(controller.standbyState() == devour::failover::StandbyState::Ready &&
        controller.activeCandidate()->id == primary.id && client.disconnectKeys.empty(),
        "replacement reserve did not become Ready beside original active");
}

void standbyDropReplayFailureKeepsPendingKey()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    const auto active = bridge.prepare(candidate());
    static_cast<void>(active);
    const auto reserve = bridge.prepareStandby(reserveCandidate());
    client.standbyHealthScript.push_back({
        .status = readyStandbyStatus(),
        .reserveHealth = LocalAgentHealthSnapshot{
            .selection = reserveSelection(),
            .engineHealthy = true,
            .nativeAuthenticated = true,
            .rxObserved = true,
        },
    });
    expect(bridge.health(reserve.handle).isOnline(),
        "reserve fixture did not become ready");

    client.dropScript.push_back({.error = LocalAgentError::Unavailable});
    client.standbyHealthScript.push_back({
        .status = LocalAgentStandbyStatus{
            .state = LocalAgentStandbyState::Empty,
        },
    });
    client.dropScript.push_back({.error = LocalAgentError::Unavailable});
    expect(!bridge.dropStandby(reserve.handle) &&
            client.dropKeys.size() == 2U &&
            client.dropKeys[0] == client.dropKeys[1],
        "failed drop replay cleared the pending key");

    client.standbyHealthScript.push_back({
        .status = LocalAgentStandbyStatus{
            .state = LocalAgentStandbyState::Empty,
        },
    });
    client.dropScript.push_back({
        .status = LocalAgentStandbyStatus{
            .state = LocalAgentStandbyState::Empty,
        },
    });
    expect(bridge.dropStandby(reserve.handle) &&
            client.dropKeys.size() == 3U &&
            client.dropKeys[0] == client.dropKeys[2],
        "drop retry did not reuse the original pending key");
}

void standbyPromoteReplayFailureKeepsPendingKey()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    const auto active = bridge.prepare(candidate());
    const auto reserve = bridge.prepareStandby(reserveCandidate());
    client.standbyHealthScript.push_back({
        .status = readyStandbyStatus(),
        .reserveHealth = LocalAgentHealthSnapshot{
            .selection = reserveSelection(),
            .engineHealthy = true,
            .nativeAuthenticated = true,
            .rxObserved = true,
        },
    });
    expect(bridge.health(reserve.handle).isOnline(),
        "reserve fixture did not become ready");

    client.standbyHealthScript.push_back({
        .status = readyStandbyStatus(),
        .reserveHealth = LocalAgentHealthSnapshot{
            .selection = reserveSelection(),
            .engineHealthy = true,
            .nativeAuthenticated = true,
            .rxObserved = true,
        },
    });
    client.promoteScript.push_back({.error = LocalAgentError::Unavailable});
    client.standbyHealthScript.push_back({
        .status = promotedStandbyStatus(),
    });
    client.promoteScript.push_back({.error = LocalAgentError::Unavailable});
    const auto first = bridge.promoteStandby(active.handle, reserve.handle);
    expect(!first.promoted &&
            first.errorCode == "unavailable" &&
            client.promoteKeys.size() == 2U &&
            client.promoteKeys[0] == client.promoteKeys[1],
        "failed promote replay cleared the pending key");

    client.standbyHealthScript.push_back({
        .status = promotedStandbyStatus(),
    });
    client.promoteScript.push_back({
        .status = promotedStandbyStatus(),
        .promoted = true,
    });
    const auto second = bridge.promoteStandby(active.handle, reserve.handle);
    expect(second.promoted &&
            client.promoteKeys.size() == 3U &&
            client.promoteKeys[0] == client.promoteKeys[2] &&
            bridge.activeTunnel() ==
                std::optional<devour::failover::TunnelHandle>{reserve.handle},
        "promote retry did not reuse the original pending key");
}

void activeAwgCannotAdvertiseWireGuardReserve()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    auto awg = candidate();
    awg.protocol = "amneziawg";
    expect(bridge.prepare(awg).prepared(), "AWG active fixture failed");

    const auto activeSupport = bridge.standbySupport(awg);
    expect(!activeSupport.supported &&
            activeSupport.reason == devour::failover::
                StandbyUnavailableReason::ActiveAwgStandbyUnsupported,
        "active AWG support check lost the specific unavailable reason");

    const auto support = bridge.standbySupport(reserveCandidate());
    expect(!support.supported &&
            support.reason == devour::failover::
                StandbyUnavailableReason::ActiveAwgStandbyUnsupported,
        "active AWG incorrectly advertised WG reserve support");
    const auto reserve = bridge.prepareStandby(reserveCandidate());
    expect(!reserve.prepared() &&
            reserve.errorCode == "active_awg_standby_unsupported" &&
            client.prepareStandbyKeys.empty(),
        "active AWG attempted an unsupported standby prepare");
}

void representativeWireGuardAwgPairsRequireAdvertisedCapabilities()
{
    const std::vector<devour::agent::LocalAgentStandbyProtocolPair> cases{
        {.activeProtocol = "wg_adaptive", .reserveProtocol = "wg_adaptive"},
        {.activeProtocol = "amneziawg", .reserveProtocol = "amneziawg"},
        {.activeProtocol = "wg_adaptive", .reserveProtocol = "amneziawg"},
        {.activeProtocol = "amneziawg", .reserveProtocol = "wg_adaptive"},
    };
    for (const auto& supported : cases) {
        RecordingClient client;
        client.standbyCapabilities = standbyCapabilities();
        client.standbyCapabilities.extensionVersion = 2U;
        client.standbyCapabilities.wireGuardReserveAvailable = false;
        client.standbyCapabilities.protocolPairs = {supported};
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids);
        expect(bridge.capabilities().supportsWarmStandby &&
                bridge.capabilities().maximumConcurrentTunnels == 2U,
            "v2 engine pair incorrectly requires the legacy WG capability");
        bridge.enableKillSwitch();
        auto active = candidate();
        active.protocol = supported.activeProtocol;
        expect(bridge.prepare(active).prepared(), "advertised pair active fixture failed");
        auto reserve = reserveCandidate();
        reserve.protocol = supported.reserveProtocol;
        expect(bridge.standbySupport(reserve).supported &&
                bridge.prepareStandby(reserve).prepared() &&
                client.prepareStandbySelections.size() == 1U &&
                client.connectSelections.size() == 1U &&
                client.disconnectKeys.empty(),
            "advertised active/reserve protocol pair was refused or reconnected active");
        auto unsupported = reserve;
        unsupported.protocol = "openvpn";
        const auto rejected = bridge.prepareStandby(unsupported);
        expect(!bridge.standbySupport(unsupported).supported &&
                !rejected.prepared() && rejected.errorCode == "standby_unsupported" &&
                client.prepareStandbySelections.size() == 1U,
            "unadvertised reserve protocol reached the agent");
    }
}

void protocolPairCapabilitiesFailClosedWithoutCompleteSupport()
{
    RecordingClient client;
    auto caps = standbyCapabilities();
    caps.extensionVersion = 2U;
    caps.protocolPairs = {{.activeProtocol = "wg_adaptive", .reserveProtocol = "amneziawg"}};
    caps.promoteCommandAvailable = false;
    client.standbyCapabilities = caps;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    expect(!bridge.capabilities().supportsWarmStandby &&
            bridge.capabilities().maximumConcurrentTunnels == 1U,
        "incomplete v2 extension advertised spare capacity");
    bridge.enableKillSwitch();
    expect(bridge.prepare(candidate()).prepared(), "v2 refusal active fixture failed");
    auto reserve = reserveCandidate();
    reserve.protocol = "amneziawg";
    expect(!bridge.standbySupport(reserve).supported &&
            !bridge.prepareStandby(reserve).prepared() &&
            client.prepareStandbySelections.empty(),
        "incomplete v2 extension sent a reserve mutation");
}

void productionColdCapabilitiesNeverDispatchStandbyPollsOrMutations()
{
    RecordingClient client;
    client.standbyCapabilities = {.extensionVersion = 2U};
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.prepare(candidate()).prepared(), "cold capability active fixture failed");
    for (unsigned poll = 0U; poll < 30U; ++poll) {
        expect(!bridge.capabilities().supportsWarmStandby &&
            bridge.capabilities().maximumConcurrentTunnels == 1U &&
            !bridge.standbySupport(reserveCandidate()).supported &&
            !bridge.prepareStandby(reserveCandidate()).prepared(),
            "production cold capabilities granted a reserve");
    }
    expect(client.extensionCalls == 1U && client.prepareStandbyKeys.empty() &&
        client.standbyHealthCalls == 0 && client.promoteKeys.empty() && client.dropKeys.empty(),
        "unsupported reserve maintenance sent no-op IPC or a native mutation");
    bridge.disconnect();
    expect(bridge.prepare(reserveCandidate()).prepared() && client.connectKeys.size() == 2U &&
        client.standbyHealthCalls == 0 && client.prepareStandbyKeys.empty(),
        "cold capabilities prevented the ordinary disconnect/connect fallback");
}

void legacyAwgReserveRequiresExplicitLegacyCapability()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    client.standbyCapabilities.activeAwgWireGuardReserveAvailable = true;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    auto active = candidate();
    active.protocol = "amneziawg";
    expect(bridge.prepare(active).prepared(), "legacy AWG active fixture failed");
    expect(bridge.standbySupport(reserveCandidate()).supported &&
            bridge.prepareStandby(reserveCandidate()).prepared(),
        "explicit legacy AWG/WG capability was ignored");
    auto unsupported = reserveCandidate();
    unsupported.protocol = "amneziawg";
    expect(!bridge.standbySupport(unsupported).supported,
        "legacy AWG/WG capability incorrectly enabled AWG reserve");
}

void stopPreparingReserveUsesAllRoleDisconnect()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.prepare(candidate()).prepared(), "active fixture failed");
    expect(bridge.prepareStandby(reserveCandidate()).prepared(),
        "preparing reserve fixture failed");

    bridge.disconnect();
    expect(client.disconnectKeys.size() == 1U && client.dropKeys.empty() &&
            client.prepareStandbyKeys.size() == 1U && client.promoteKeys.empty() &&
            client.current.state == LocalAgentConnectionState::Disconnected &&
            bridge.tunnels().empty(),
        "Stop blocked active teardown on preparing reserve or replayed a mutation");
    bridge.disableKillSwitch();
    expect(client.releaseKeys.size() == 1U && !bridge.isKillSwitchEnabled(),
        "confirmed all-role Stop did not permit protection release");
}

void stopBypassesFailedStandbyDropReplay()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.prepare(candidate()).prepared(), "active fixture failed");
    const auto reserve = bridge.prepareStandby(reserveCandidate());
    const auto preparing = client.standbyStatus;
    client.dropScript.push_back({
        .error = LocalAgentError::Unavailable,
        .status = preparing,
    });
    expect(!bridge.dropStandby(reserve.handle) && client.dropKeys.size() == 1U,
        "ambiguous drop fixture failed");

    bridge.disconnect();
    expect(client.disconnectKeys.size() == 1U && client.dropKeys.size() == 1U &&
            bridge.tunnels().empty(),
        "a failed drop replay prevented ordinary Stop");
    bridge.disableKillSwitch();
    expect(client.releaseKeys.size() == 1U && !bridge.isKillSwitchEnabled(),
        "ordinary Stop retained obsolete drop debt after proven cleanup");
}

void stopRetainsReserveCleanupDebtUntilProvenClean()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.prepare(candidate()).prepared(), "active fixture failed");
    expect(bridge.prepareStandby(reserveCandidate()).prepared(),
        "preparing reserve fixture failed");
    const LocalAgentSessionResult pendingCleanup{
        .sessionError = LocalAgentSessionError::CleanupFailure,
        .state = LocalAgentConnectionState::CleanupRequired,
    };
    client.disconnectScript.push_back(pendingCleanup);
    client.disconnectScript.push_back(pendingCleanup);
    bridge.disconnect();
    bridge.disableKillSwitch();
    expect(client.disconnectKeys.size() == 2U && client.releaseKeys.empty() &&
            bridge.isKillSwitchEnabled() && client.dropKeys.empty(),
        "reserve cleanup debt released protection or suppressed active teardown");

    bridge.disconnect();
    bridge.disableKillSwitch();
    expect(client.disconnectKeys.size() == 3U && client.releaseKeys.size() == 1U &&
            bridge.tunnels().empty() && !bridge.isKillSwitchEnabled(),
        "later ordinary Stop did not retire proven cleanup debt");
}

void automaticRecoveryCanSettleFailedDisconnectWithReserveDebt()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    const auto active = bridge.prepare(candidate());
    expect(active.prepared() && bridge.prepareStandby(reserveCandidate()).prepared(),
        "could not prepare active and reserve");
    const auto online = client.sessionStatus();
    const LocalAgentSessionResult cleanup{
        .sessionError = LocalAgentSessionError::CleanupFailure,
        .state = LocalAgentConnectionState::CleanupRequired,
        .selection = online.selection,
    };
    client.disconnectScript.push_back(cleanup);
    bridge.destroy(active.handle);
    expect(client.disconnectKeys.size() == 1U && client.connectKeys.size() == 1U,
        "automatic teardown did not leave the failed cleanup receipt");

    client.statusScript.push_back(online);
    expect(!bridge.prepareForRecovery(reserveCandidate()).prepared() && client.disconnectKeys.size() == 1U,
        "offline recovery disconnected an observed live session");

    const auto restored = bridge.prepareForRecovery(reserveCandidate());
    expect(restored.prepared() && client.connectKeys.size() == 2U && client.disconnectKeys.size() == 2U &&
        client.releaseKeys.empty() && client.dropKeys.empty() && bridge.isKillSwitchEnabled() &&
        bridge.tunnels().size() == 1U,
        "scheduled recovery failed to clean all roles and Connect without releasing protection");
}

void staleConnectedJournalDoesNotDeadlockFailedColdCleanup()
{
    using namespace devour::agent::protection;
    for (const bool ambiguousInitialReply : {false, true}) {
        RecordingClient client;
        client.standbyCapabilities = standbyCapabilities();
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids);
        Generation requested{.value = 7U};
        requested.machineSessionId[0] = 1U;
        auto recovery = requested;
        recovery.value = 10U;
        bridge.setReconnectAuthority(requested);
        bridge.enableKillSwitch();
        const auto active = bridge.prepare(candidate());
        expect(active.prepared() && bridge.prepareStandby(reserveCandidate()).prepared(),
            "failed to prepare both roles before cold cleanup");
        client.disconnectScript.push_back(ambiguousInitialReply
            ? LocalAgentSessionResult{.error = LocalAgentError::Unavailable}
            : LocalAgentSessionResult{.error = LocalAgentError::Rejected,
                .sessionError = LocalAgentSessionError::CleanupFailure,
                .adapterErrorCode = "protection_cleanup_required",
                .state = LocalAgentConnectionState::CleanupRequired});
        expect(bridge.destroyForRecovery(active.handle) && client.disconnectKeys.size() == 1U &&
                client.current.state == LocalAgentConnectionState::Connected,
            "the failed Disconnect did not reproduce stale Connected");
        if (ambiguousInitialReply) {
            auto refreshed = profile();
            ++refreshed.manifestVersion;
            expect(bridge.advanceProfile(refreshed), "failed to refresh the signed manifest during cleanup");
            client.current.selection->manifestVersion = refreshed.manifestVersion;
        }
        const auto staleJournal = client.current;
        client.protection = {.available = true, .mode = ProtectionMode::Strict,
            .phase = ProtectionPhase::RecoveryProtected, .generation = recovery,
            .observed = ProtectionObservation::Protected, .error = ProtectionError::CleanupRequired};
        client.statusScript.push_back({.state = LocalAgentConnectionState::Connected,
            .selection = reserveSelection()});
        expect(!bridge.prepareForRecovery(reserveCandidate()).prepared() && client.protectedDisconnects.empty(),
            "recovery tried to remove a different session selection");
        client.healthScript.push_back({.snapshot = LocalAgentHealthSnapshot{.selection = *staleJournal.selection,
            .engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true}});
        expect(!bridge.prepareForRecovery(reserveCandidate()).prepared() && client.protectedDisconnects.empty(),
            "recovery tried to remove a working exact session");
        client.protection.lastOwnerStop = recovery;
        expect(!bridge.prepareForRecovery(reserveCandidate()).prepared() && client.protectedDisconnects.empty(),
            "a later owner Stop did not fence stale cleanup");
        client.protection.lastOwnerStop.reset();

        client.healthScript.push_back({.snapshot = LocalAgentHealthSnapshot{
            .selection = *staleJournal.selection, .hardFailure = true}});
        client.protectedDisconnectScript.push_back({});
        ++recovery.value;
        client.protectedDisconnectScript.push_back({.available = true, .mode = ProtectionMode::Strict,
            .phase = ProtectionPhase::DisconnectedProtected, .generation = recovery,
            .observed = ProtectionObservation::Protected, .error = ProtectionError::None, .reconnectEpoch = recovery});
        expect(!bridge.prepareForRecovery(reserveCandidate()).prepared() && client.protectedDisconnects.size() == 1U,
            "lost exact cleanup reply was mistaken for confirmed teardown");
        const auto restored = bridge.prepareForRecovery(reserveCandidate());
        expect(restored.prepared() && client.connectKeys.size() == 2U && client.disconnectKeys.size() == 1U &&
                client.protectedDisconnects.size() == 2U &&
                client.protectedDisconnects[0] == client.protectedDisconnects[1] &&
                client.protectedDisconnects[0].first == client.protection.generation &&
                client.connectAuthorities.back() == requested && client.releaseKeys.empty() && client.dropKeys.empty() &&
                bridge.isKillSwitchEnabled() && bridge.tunnels().size() == 1U,
            "exact cleanup retry did not settle all roles and dispatch Connect with retained authority");
    }
}

void stopNeverReplaysAmbiguousStandbyPrepare()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.prepare(candidate()).prepared(), "active fixture failed");
    client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable});
    expect(!bridge.prepareStandby(reserveCandidate()).prepared(),
        "ambiguous prepare fixture failed");
    client.standbyHealthScript.push_back({.error = LocalAgentError::Unavailable});
    bridge.disconnect();
    expect(client.disconnectKeys.size() == 1U &&
            client.prepareStandbyKeys.size() == 1U && client.releaseKeys.empty() &&
            bridge.isKillSwitchEnabled(),
        "Stop replayed prepare or retired debt without extension proof");
    bridge.disableKillSwitch();
    expect(client.disconnectKeys.size() == 2U &&
            client.prepareStandbyKeys.size() == 1U && client.promoteKeys.empty() &&
            client.dropKeys.empty() && client.releaseKeys.size() == 1U &&
            !bridge.isKillSwitchEnabled(),
        "confirmed retry resurrected an ambiguous standby operation");
}

void genericFailoverWithoutReadyReserveUsesProductionBridge()
{
    class Clock final : public devour::failover::IClock {
    public:
        [[nodiscard]] devour::failover::MonotonicTimePoint now() const override
        {
            return {};
        }
    } clock;
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    Candidate primary = candidate();
    primary.faultDomain = "enx_01";
    devour::failover::FailoverPolicy policy;
    policy.failureThreshold = 1U;
    policy.minimumDwell = std::chrono::seconds{0};
    devour::failover::FailoverController controller(
        {primary, reserveCandidate()}, policy, bridge, clock);
    controller.connect();
    controller.onHealthSample(devour::failover::HealthSnapshot::online());
    expect(controller.standbyState() == devour::failover::StandbyState::Preparing,
        "production bridge did not keep reserve preparing");

    controller.onHealthSample(devour::failover::HealthSnapshot::hardFailureSample());
    expect(client.connectSelections.size() == 2U &&
            client.connectSelections.back().candidateId == reserveCandidate().id &&
            client.disconnectKeys.size() == 1U && client.promoteKeys.empty() &&
            controller.activeCandidate() != nullptr &&
            controller.activeCandidate()->id == reserveCandidate().id,
        "generic production failover tried to activate a non-ready reserve");
}

void independentStandbyProofReachesControllerForEveryEngine()
{
    class Clock final : public devour::failover::IClock {
    public:
        [[nodiscard]] devour::failover::MonotonicTimePoint now() const override
        {
            return {};
        }
    } clock;
    for (const auto* protocol : {"wg_adaptive", "amneziawg", "xray_client", "hysteria2"}) {
        RecordingClient client;
        client.standbyCapabilities = standbyCapabilities();
        client.standbyCapabilities.extensionVersion = 2U;
        client.standbyCapabilities.protocolPairs = {
            {.activeProtocol = protocol, .reserveProtocol = protocol}};
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids);
        auto primary = candidate();
        primary.protocol = protocol;
        primary.faultDomain = "enx_01";
        auto reserve = reserveCandidate();
        reserve.protocol = protocol;
        devour::failover::FailoverPolicy policy;
        policy.failureThreshold = 1U;
        policy.minimumDwell = std::chrono::seconds{0};
        devour::failover::FailoverController controller(
            {primary, reserve}, policy, bridge, clock);
        controller.connect();
        controller.onHealthSample(devour::failover::HealthSnapshot::online());
        expect(controller.standbyTunnelHandle().has_value(),
            std::string(protocol) + " did not prepare a reserve");
        auto outage = devour::failover::HealthSnapshot::online();
        outage.dnsHealthy = false;
        outage.egressProbeHealthy = false;
        outage.egressCheckFailed = true;
        LocalAgentHealthSnapshot proof{
            .selection = reserveSelection(),
            .engineHealthy = true,
            .nativeAuthenticated = true,
            .rxObserved = std::string_view(protocol) == "wg_adaptive" ||
                std::string_view(protocol) == "amneziawg",
            .dnsHealthy = true,
            .egressProbeHealthy = true,
        };
        for (const int failure : {0, 1, 2}) {
            auto unproven = proof;
            unproven.probeFresh = failure != 0;
            if (failure == 1) unproven.dnsHealthy = false;
            if (failure == 2) unproven.egressProbeHealthy = false;
            client.standbyHealthScript.push_back({
                .status = readyStandbyStatus(), .reserveHealth = unproven});
            controller.onHealthSample(outage);
            expect(controller.state() == devour::failover::ConnectionState::Online &&
                    controller.activeCandidate()->id == primary.id &&
                    controller.switchSequence() == 0U && client.promoteKeys.empty() &&
                    client.connectSelections.size() == 1U && client.disconnectKeys.empty() &&
                    client.dropKeys.empty(),
                std::string(protocol) + " promoted or reconnected without independent proof");
        }
        proof.probeFresh = true;
        proof.actualExitRegion = "dk";
        client.standbyHealthScript.push_back({
            .status = readyStandbyStatus(), .reserveHealth = proof});
        client.healthScript.push_back({.snapshot = proof});
        controller.onHealthSample(outage);
        expect(controller.state() == devour::failover::ConnectionState::Online &&
                controller.activeCandidate()->id == reserve.id &&
                controller.switchSequence() == 1U && client.promoteKeys.size() == 1U &&
                client.connectSelections.size() == 1U && client.disconnectKeys.empty() &&
                controller.lastHealthSample().actualExitRegion == "dk",
            std::string(protocol) + " did not promote the proven reserve through the production bridge");

        RecordingClient deadClient;
        deadClient.standbyCapabilities = client.standbyCapabilities;
        DeterministicIds deadIds;
        LocalAgentVpnAgent deadBridge(profile(), deadClient, deadIds);
        devour::failover::FailoverController deadController({primary, reserve}, policy, deadBridge, clock);
        deadController.connect();
        deadController.onHealthSample(devour::failover::HealthSnapshot::online());
        auto deadProof = proof;
        deadProof.engineHealthy = false;
        deadProof.nativeAuthenticated = false;
        deadProof.hardFailure = true;
        deadClient.standbyHealthScript.push_back({
            .status = readyStandbyStatus(), .reserveHealth = deadProof});
        deadController.onHealthSample(outage);
        expect(deadController.state() == devour::failover::ConnectionState::Online &&
            deadController.activeCandidate()->id == primary.id && deadClient.promoteKeys.empty() &&
            deadClient.dropKeys.size() == 1U && deadClient.disconnectKeys.empty(),
            std::string(protocol) + " ignored genuine reserve death or destroyed the live active entry");
    }
}

void stoppedAmbiguousStandbyOperationsCannotCrossGenerations()
{
    for (const int operation : {0, 1, 2}) {
        RecordingClient client;
        client.standbyCapabilities = standbyCapabilities();
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids);
        bridge.enableKillSwitch();
        const auto active = bridge.prepare(candidate());
        expect(active.prepared(), "active fixture failed");
        devour::failover::TunnelHandle reserveHandle{};
        if (operation == 0) {
            client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable});
            expect(!bridge.prepareStandby(reserveCandidate()).prepared(),
                "ambiguous prepare fixture failed");
            reserveHandle = bridge.tunnels().back().handle;
        } else {
            const auto reserve = bridge.prepareStandby(reserveCandidate());
            expect(reserve.prepared(), "reserve fixture failed");
            reserveHandle = reserve.handle;
            if (operation == 1) {
                client.standbyStatus = readyStandbyStatus();
                client.promoteScript.push_back({
                    .error = LocalAgentError::Unavailable,
                    .status = readyStandbyStatus(),
                });
                expect(!bridge.promoteStandby(active.handle, reserveHandle).promoted,
                    "ambiguous promotion fixture failed");
            } else {
                client.dropScript.push_back({
                    .error = LocalAgentError::Unavailable,
                    .status = client.standbyStatus,
                });
                expect(!bridge.dropStandby(reserveHandle),
                    "ambiguous drop fixture failed");
            }
        }
        const auto oldPrepareKey = client.prepareStandbyKeys.front();
        client.standbyHealthScript.push_back({.error = LocalAgentError::Unavailable});
        bridge.disconnect();
        const auto connects = client.connectKeys.size();
        const auto disconnects = client.disconnectKeys.size();
        const auto stopProofReads = client.standbyHealthCalls;
        const auto prepares = client.prepareStandbyKeys.size();
        const auto promotions = client.promoteKeys.size();
        const auto drops = client.dropKeys.size();
        expect(!bridge.connect(candidate()).connected &&
                !bridge.prepare(candidate()).prepared() &&
                !bridge.prepareStandby(reserveCandidate()).prepared() &&
                !bridge.promoteStandby(active.handle, reserveHandle).promoted &&
                !bridge.activate(active.handle) &&
                !bridge.health().isOnline() &&
                !bridge.health(active.handle).isOnline() &&
                client.connectKeys.size() == connects &&
                client.disconnectKeys.size() == disconnects &&
                client.standbyHealthCalls == stopProofReads &&
                client.prepareStandbyKeys.size() == prepares &&
                client.promoteKeys.size() == promotions &&
                client.dropKeys.size() == drops,
            "unproven Stop allowed an old mutation or a new connection generation");

        // Even an Empty state is insufficient if it still carries a role.
        client.standbyHealthScript.push_back({
            .status = LocalAgentStandbyStatus{
                .state = LocalAgentStandbyState::Empty,
                .active = activeIdentity(),
            },
        });
        expect(!bridge.dropStandby(reserveHandle) &&
                !bridge.connect(candidate()).connected && client.releaseKeys.empty(),
            "stale Empty observation with an active role cleared Stop debt");
        bridge.disableKillSwitch();
        expect(!bridge.isKillSwitchEnabled() && bridge.tunnels().empty() &&
                client.prepareStandbyKeys.size() == prepares &&
                client.promoteKeys.size() == promotions &&
                client.dropKeys.size() == drops && client.releaseKeys.size() == 1U,
            "proven Stop replayed an obsolete standby operation");
        bridge.enableKillSwitch();
        expect(bridge.prepare(candidate()).prepared() &&
                bridge.prepareStandby(reserveCandidate()).prepared() &&
                client.prepareStandbyKeys.back() != oldPrepareKey &&
                client.prepareStandbyKeys.size() == prepares + 1U,
            "fresh connection reused an obsolete standby idempotency key");
    }
}

void repeatedControllerStopCompletesAmbiguousReserveCleanup()
{
    class Clock final : public devour::failover::IClock {
    public:
        [[nodiscard]] devour::failover::MonotonicTimePoint now() const override
        {
            return {};
        }
    } clock;
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    Candidate primary = candidate();
    primary.faultDomain = "enx_01";
    devour::failover::FailoverController controller(
        {primary, reserveCandidate()}, {}, bridge, clock);
    controller.connect();
    controller.onHealthSample(devour::failover::HealthSnapshot::online());
    expect(controller.standbyState() == devour::failover::StandbyState::Preparing,
        "controller reserve fixture failed");
    client.dropScript.push_back({
        .error = LocalAgentError::Unavailable,
        .status = client.standbyStatus,
    });
    // Drop reconciliation and both bounded all-role Stop proofs are
    // unavailable. The controller now always asks for agent-authorized release;
    // that request may itself retry cleanup, but must not bypass its proof.
    client.standbyHealthScript.push_back({.error = LocalAgentError::Unavailable});
    client.standbyHealthScript.push_back({.error = LocalAgentError::Unavailable});
    client.standbyHealthScript.push_back({.error = LocalAgentError::Unavailable});
    controller.disconnect();
    expect(controller.state() == devour::failover::ConnectionState::OfflineProtected &&
            client.disconnectKeys.size() == 2U && client.dropKeys.size() == 1U &&
            client.releaseKeys.empty() && bridge.isKillSwitchEnabled(),
        "first Stop lost protection before reserve cleanup was proved");
    controller.disconnect();
    expect(controller.state() == devour::failover::ConnectionState::Disconnected &&
            client.disconnectKeys.size() == 3U && client.dropKeys.size() == 1U &&
            client.releaseKeys.size() == 1U && !bridge.isKillSwitchEnabled(),
        "repeated controller Stop could not finish cleanup after losing active handle");
}

void stopRetriesBackendDebtDespiteCleanLegacyStatus()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.prepare(candidate()).prepared(), "active fixture failed");
    client.disconnectScript.push_back({
        .sessionError = LocalAgentSessionError::JournalFailure,
        .state = LocalAgentConnectionState::Disconnected,
    });
    bridge.disconnect();
    expect(client.disconnectKeys.size() == 1U && bridge.tunnels().empty() &&
            bridge.isKillSwitchEnabled() && client.releaseKeys.empty(),
        "failed Stop fixture did not retain protection without cached roles");
    // The receipt is Applied/Disconnected, but its failed response left
    // backend WAL/terminal debt. Status alone does not prove that cleanup.
    client.current = {};
    client.standbyStatus = {.state = LocalAgentStandbyState::ProtectedTerminal};
    bridge.disconnect();
    expect(client.disconnectKeys.size() == 2U &&
            client.disconnectKeys[0] != client.disconnectKeys[1] &&
            client.standbyStatus.state == LocalAgentStandbyState::Empty,
        "clean legacy status bypassed the backend Stop retry");
    bridge.disableKillSwitch();
    expect(client.releaseKeys.size() == 1U && !bridge.isKillSwitchEnabled(),
        "reconciled backend cleanup did not permit protection release");
}

void stopNeverReplaysAmbiguousConnect()
{
    RecordingClient client;
    DeterministicIds ids;
    client.connectScript.push_back(
        {.error = LocalAgentError::Unavailable});
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(
        !bridge.connect(candidate()).connected,
        "ambiguous response was treated as connected");
    // The service applied the connect although its answer was lost.
    client.current = {
        .state = LocalAgentConnectionState::Connected,
        .selection = selectedCandidate(),
    };

    bridge.disconnect();
    expect(
        client.connectKeys.size() == 1U &&
            client.disconnectKeys.size() == 1U &&
            client.current.state ==
                LocalAgentConnectionState::Disconnected,
        "stop replayed the lost connect or left its session up");

    bridge.disableKillSwitch();
    expect(
        client.connectKeys.size() == 1U &&
            client.releaseKeys.size() == 1U &&
            !bridge.isKillSwitchEnabled(),
        "confirmed disconnect did not release protection");

    // The retired connect is not resurrected by the next connect either.
    bridge.enableKillSwitch();
    expect(
        bridge.connect(candidate()).connected &&
            client.connectKeys.size() == 2U &&
            client.connectKeys[0] != client.connectKeys[1],
        "retired connect operation was reused");
}

void releaseEndsSessionWithoutTunnelHandle()
{
    // A connect failed as far as the controller knows (no tunnel handle),
    // the clean-up disconnect after it could not reach the service, and the
    // service in fact holds the session. Stop must end it and then release,
    // without ever re-sending the connect.
    RecordingClient client;
    DeterministicIds ids;
    client.connectScript.push_back(
        {.error = LocalAgentError::Unavailable});
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(
        !bridge.connect(candidate()).connected,
        "ambiguous response was treated as connected");
    client.current = {
        .state = LocalAgentConnectionState::Connected,
        .selection = selectedCandidate(),
    };
    client.statusScript.push_back(
        {.error = LocalAgentError::Unavailable});
    bridge.disconnect();
    expect(
        client.disconnectKeys.empty() && client.connectKeys.size() == 1U,
        "unreachable service fixture changed");

    bridge.disableKillSwitch();
    expect(
        client.connectKeys.size() == 1U &&
            client.disconnectKeys.size() == 1U &&
            client.current.state ==
                LocalAgentConnectionState::Disconnected &&
            client.releaseKeys.size() == 1U &&
            !bridge.isKillSwitchEnabled(),
        "stop could not end a session it held no handle for");
}

void protectionCannotDisableWithoutDisconnectedStatus()
{
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    client.statusScript.push_back(
        {.error = LocalAgentError::Unavailable});
    bridge.disableKillSwitch();
    expect(
        bridge.isKillSwitchEnabled() && client.releaseKeys.empty(),
        "unavailable status disabled protection");

    // The service stays in CleanupRequired: the stop asks it to clean up
    // (DisconnectSession) but must keep protection while it cannot.
    const LocalAgentSessionResult cleanupRequired{
        .sessionError = LocalAgentSessionError::CleanupFailure,
        .state =
            LocalAgentConnectionState::CleanupRequired,
        .selection = LocalAgentSessionSelection{
            .profileId = profile().profileId,
            .deviceId = profile().deviceId,
            .manifestVersion = profile().manifestVersion,
            .candidateId = candidate().id,
        },
    };
    client.current = cleanupRequired;
    client.disconnectScript.push_back(cleanupRequired);
    bridge.disableKillSwitch();
    expect(
        bridge.isKillSwitchEnabled() && client.releaseKeys.empty() &&
            client.disconnectKeys.size() == 1U,
        "cleanup-required status disabled protection");
}

void laterStopRetriesCleanupRequiredAndReleases()
{
    // Cancel during prepare: the tunnel's teardown came back CleanupFailure
    // + CleanupRequired (no selection), and the caller has already dropped
    // its tunnel handle. Each later Stop must retry the cleanup itself and
    // release protection once the service is cleanly disconnected - never by
    // replaying the connect.
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.connect(candidate()).connected, "connect fixture failed");
    const LocalAgentSessionResult cleanupRequired{
        .sessionError = LocalAgentSessionError::CleanupFailure,
        .state = LocalAgentConnectionState::CleanupRequired,
    };
    client.disconnectScript.push_back(cleanupRequired);
    client.disconnectScript.push_back(cleanupRequired);

    bridge.disconnect(); // the adapter's destroy()
    expect(
        client.current.state == LocalAgentConnectionState::CleanupRequired &&
            client.disconnectKeys.size() == 1U,
        "cleanup failure fixture changed");

    bridge.disableKillSwitch(); // first Stop: cleanup still failing
    expect(
        bridge.isKillSwitchEnabled() && client.releaseKeys.empty() &&
            client.disconnectKeys.size() == 2U,
        "stop released protection over a failed cleanup");

    bridge.disableKillSwitch(); // a later Stop: cleanup succeeds
    expect(
        !bridge.isKillSwitchEnabled() && client.releaseKeys.size() == 1U &&
            client.disconnectKeys.size() == 3U &&
            client.connectKeys.size() == 1U &&
            client.current.state == LocalAgentConnectionState::Disconnected,
        "later stop could not recover a cleanup-required session");
}

void staleFailureStatusStillAllowsExplicitRelease()
{
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    client.connectScript.push_back({
        .sessionError =
            LocalAgentSessionError::ConnectDeadlineExceeded,
    });
    const auto connected = bridge.connect(candidate());
    expect(
        !connected.connected &&
            connected.errorCode == "connect_deadline_exceeded",
        "stale connect failure fixture unexpectedly connected");

    bridge.disableKillSwitch();
    expect(
        !bridge.isKillSwitchEnabled() &&
            client.releaseKeys == std::vector<std::string>{
                "release-protection:"
                "22222222-2222-4222-8222-222222222222"},
        "historical session error blocked explicit protection release");
}

void nonCleanReleaseResultPreservesProtectionUntilRetry()
{
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    client.releaseScript.push_back({
        .sessionError =
            LocalAgentSessionError::HealthUnavailable,
    });

    bridge.disableKillSwitch();
    expect(
        bridge.isKillSwitchEnabled() &&
            client.releaseKeys.size() == 1U &&
            bridge.lastSessionResult().sessionError ==
                LocalAgentSessionError::HealthUnavailable,
        "non-clean release result disabled protection");

    bridge.disableKillSwitch();
    expect(
        !bridge.isKillSwitchEnabled() &&
            client.releaseKeys.size() == 2U &&
            client.releaseKeys[0] != client.releaseKeys[1],
        "retry after non-clean release did not recover protection");
}

void rejectedReleasePreservesProtectionAndError()
{
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    client.releaseScript.push_back({.error = LocalAgentError::Rejected});
    bridge.disableKillSwitch();
    expect(bridge.isKillSwitchEnabled() && client.releaseKeys.size() == 1U &&
        bridge.lastSessionResult().error == LocalAgentError::Rejected,
        "failed physical guard release was reported as disabled");
    bridge.disableKillSwitch();
    expect(!bridge.isKillSwitchEnabled() && client.releaseKeys.size() == 2U &&
        client.releaseKeys[0] != client.releaseKeys[1],
        "new explicit release did not recover a definitive failure");
}

void ambiguousReleaseReusesExactOperation()
{
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    client.releaseScript.push_back({.error = LocalAgentError::Unavailable});
    bridge.disableKillSwitch();
    expect(bridge.isKillSwitchEnabled(),
        "lost guard-release response disabled protection");
    bridge.disconnect();
    expect(client.releaseKeys.size() == 1U,
        "ordinary disconnect retried a physical release");
    bridge.disableKillSwitch();
    expect(!bridge.isKillSwitchEnabled() && client.releaseKeys.size() == 2U &&
        client.releaseKeys[0] == client.releaseKeys[1],
        "ambiguous physical release did not reuse its operation ID");
}

void pendingReleaseMustResolveBeforeReconnect()
{
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    client.releaseScript.push_back({.error = LocalAgentError::Unavailable});
    client.releaseScript.push_back({.error = LocalAgentError::Unavailable});
    bridge.disableKillSwitch();
    bridge.enableKillSwitch();
    expect(!bridge.connect(candidate()).connected && client.connectKeys.empty(),
        "new connect raced an ambiguous physical release");
    expect(bridge.connect(candidate()).connected && bridge.isKillSwitchEnabled() &&
        client.releaseKeys.size() == 3U && client.releaseKeys[0] == client.releaseKeys[2],
        "reconnect did not resolve the exact pending physical release first");
}

void unsupportedClientCannotClaimReleasedProtection()
{
    devour::agent::UnavailableLocalAgentClient client;
    expect(client.releaseProtection("release-protection:11111111-1111-4111-8111-111111111111").error ==
        LocalAgentError::Unavailable, "legacy client claimed physical release support");
}

void healthRequiresExactActiveBinding()
{
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(
        bridge.connect(candidate()).connected,
        "test connect failed");
    devour::traffic::TrafficCounterIdentity counterIdentity{
        .provenance =
            devour::traffic::TrafficCounterProvenance::
                WireGuardPeer,
    };
    counterIdentity.epoch[0] = 0x11U;
    counterIdentity.epoch[31] = 0x99U;
    client.healthScript.push_back({
        .snapshot =
            LocalAgentHealthSnapshot{
                .selection =
                    LocalAgentSessionSelection{
                        .profileId = profile().profileId,
                        .deviceId = profile().deviceId,
                        .manifestVersion =
                            profile().manifestVersion,
                        .candidateId = candidate().id,
                    },
                .engineHealthy = true,
                .nativeAuthenticated = true,
                .rxObserved = true,
                .dnsHealthy = true,
                .egressProbeHealthy = true,
                .rxBytes = 10U,
                .counterIdentity = counterIdentity,
            },
    });
    const auto mapped = bridge.health();
    expect(
        mapped.isOnline() && mapped.rxBytes == 10U &&
            mapped.receiveRequired &&
            mapped.counterIdentity == counterIdentity &&
            mapped.counterIdentity.isPeer(),
        "exact agent counter health was not mapped");

    auto wrongSelection =
        LocalAgentSessionSelection{
            .profileId = profile().profileId,
            .deviceId = profile().deviceId,
            .manifestVersion =
                profile().manifestVersion,
            .candidateId =
                "bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",
        };
    client.healthScript.push_back({
        .snapshot =
            LocalAgentHealthSnapshot{
                .selection = std::move(wrongSelection),
                .engineHealthy = true,
                .nativeAuthenticated = true,
                .rxObserved = true,
                .dnsHealthy = true,
                .egressProbeHealthy = true,
                .rxBytes = 10U,
            },
    });
    expect(
        bridge.health().hardFailure,
        "cross-candidate health binding was trusted");
    const auto unknown = bridge.health();
    expect(!unknown.telemetryAvailable && !unknown.hardFailure && !unknown.isOnline(),
        "unavailable telemetry was turned into positive health or immediate engine death");
}

void unavailableHealthHasBoundedGraceWithoutInventingTunnelProof()
{
    using Clock = std::chrono::steady_clock;
    auto now = Clock::time_point{};
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids, [&] { return now; });
    bridge.enableKillSwitch();
    expect(bridge.connect(candidate()).connected, "health grace connect fixture failed");
    client.healthScript.push_back({.sessionError = LocalAgentSessionError::HealthUnavailable});
    const auto unknown = bridge.health();
    expect(!unknown.telemetryAvailable && !unknown.isOnline() && !unknown.hardFailure &&
        !unknown.engineHealthy && !unknown.nativeAuthenticated && !unknown.rxObserved &&
        unknown.rxBytes == 0U && unknown.txBytes == 0U,
        "missing telemetry invented positive tunnel proof or immediate death");
    now += std::chrono::seconds{9};
    client.healthScript.push_back({.sessionError = LocalAgentSessionError::HealthUnavailable});
    expect(!bridge.health().hardFailure, "transient unavailable telemetry ended the path before its grace");
    now += std::chrono::seconds{1};
    client.healthScript.push_back({.sessionError = LocalAgentSessionError::HealthUnavailable});
    const auto expired = bridge.health();
    expect(expired.hardFailure, "persistent unavailable telemetry outlived its bounded grace");
    expect(expired.errorCode == "native_health_unavailable_timeout",
        "expired native-health grace lost its distinct local provenance");
    client.healthScript.push_back({.snapshot = LocalAgentHealthSnapshot{.selection = selectedCandidate(),
        .engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true, .rxBytes = 1U}});
    expect(bridge.health().isOnline(), "fresh exact native proof did not recover health observation");
    client.healthScript.push_back({.sessionError = LocalAgentSessionError::HealthUnavailable});
    expect(!bridge.health().hardFailure, "successful native observation did not reset unavailable grace");
    client.healthScript.push_back({.snapshot = LocalAgentHealthSnapshot{.selection = selectedCandidate(),
        .hardFailure = true}});
    expect(bridge.health().hardFailure, "confirmed native failure was hidden behind telemetry grace");
    client.healthScript.push_back({.error = LocalAgentError::Rejected,
        .sessionError = LocalAgentSessionError::CleanupFailure});
    expect(bridge.health().hardFailure, "actual cleanup failure was mistaken for missing telemetry");
    client.healthScript.push_back({.error = LocalAgentError::Rejected});
    const auto refused = bridge.health();
    expect(!refused.telemetryAvailable && !refused.hardFailure,
        "a refused health read without a session error ended a live path at once");
    client.healthScript.push_back({.sessionError = LocalAgentSessionError::AdapterFailure,
        .adapterErrorCode = "engine_exited"});
    const auto exited = bridge.health();
    expect(exited.hardFailure && exited.errorCode == "engine_exited",
        "live native engine exit lost its fixed actionable health reason");
}

void busyServiceKeepsItsSessionLongerThanAMissingOne()
{
    using Clock = std::chrono::steady_clock;
    // 0: busy throughout. 1: the service disappears. 2 and 3: it answers
    // without a verdict. 4: another process took its place. 5: that process
    // answered for the reserve before it restored the primary. Only the first
    // may use the long grace.
    for (const unsigned scenario : {0U, 1U, 2U, 3U, 4U, 5U}) {
        auto now = Clock::time_point{};
        RecordingClient client;
        client.process = 7U;
        client.standbyCapabilities = standbyCapabilities();
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids, [&] { return now; });
        bridge.enableKillSwitch();
        expect(bridge.connect(candidate()).connected, "busy service connect fixture failed");
        const auto reserve = bridge.prepareStandby(reserveCandidate());
        expect(reserve.prepared(), "busy service reserve fixture failed");
        const auto active = bridge.activeTunnel();
        const LocalAgentHealthResult silent{.error = LocalAgentError::Unavailable, .unanswered = true};
        const LocalAgentHealthResult healthy{.snapshot = LocalAgentHealthSnapshot{
            .selection = selectedCandidate(), .engineHealthy = true, .nativeAuthenticated = true,
            .rxObserved = true, .rxBytes = 23U}};
        const auto sampleBoth = [&](const LocalAgentHealthResult& primary) {
            client.healthScript.push_back(primary);
            client.standbyHealthScript.push_back({.error = LocalAgentError::Unavailable, .unanswered = true});
            return std::pair{bridge.health(), bridge.health(reserve.handle)};
        };
        client.healthScript.push_back(healthy);
        expect(bridge.health().isOnline(), "busy service fixture was not online");
        const auto [first, firstReserve] = sampleBoth(silent);
        expect(first.serviceBusy && first.errorCode == "service_unavailable" && !first.telemetryAvailable &&
                firstReserve.serviceBusy && !firstReserve.hardFailure,
            "a slow answer was not told apart from a missing service");
        now += std::chrono::seconds{12};
        if (scenario == 1U) client.process = 0U;
        if (scenario == 4U || scenario == 5U) client.process = 8U;
        if (scenario == 5U) {
            client.standbyHealthScript.push_back({.status = {.state = LocalAgentStandbyState::Empty}});
            (void)bridge.health(reserve.handle);
            client.healthScript.push_back(silent);
            const auto restarted = bridge.health();
            expect(!restarted.serviceBusy && restarted.errorCode == "service_unavailable_timeout",
                "a restarted service borrowed the proof of the previous one");
            continue;
        }
        const auto [later, laterReserve] = sampleBoth(scenario == 2U
            ? LocalAgentHealthResult{.sessionError = LocalAgentSessionError::HealthUnavailable}
            : scenario == 3U ? LocalAgentHealthResult{.error = LocalAgentError::Unavailable} : silent);
        if (scenario != 0U) {
            expect(!later.serviceBusy && later.errorCode == "service_unavailable_timeout" && !later.hardFailure,
                "a missing or restarted service borrowed the grace of a busy one");
            client.process = 7U;
            expect(!sampleBoth(silent).first.serviceBusy,
                "a later slow answer reopened the grace of an outage");
            continue;
        }
        expect(later.serviceBusy && later.errorCode == "service_unavailable" && laterReserve.serviceBusy,
            "a service busy for 12 seconds was reported as lost");
        now += std::chrono::seconds{18};
        const auto [expired, expiredReserve] = sampleBoth(silent);
        expect(!expired.serviceBusy && expired.errorCode == "service_unavailable_timeout" && !expired.hardFailure &&
                expiredReserve.errorCode == "service_unavailable_timeout" && !expiredReserve.hardFailure,
            "a service silent for 30 seconds kept its session on screen");
        client.healthScript.push_back(healthy);
        expect(bridge.health().isOnline() && bridge.activeTunnel() == active && client.dropKeys.empty() &&
                client.disconnectKeys.empty() && client.releaseKeys.empty(),
            "the first answer after the silence did not restore the untouched session");
        expect(sampleBoth(silent).first.serviceBusy, "a new silence inherited the previous deadline");
    }
}

void refusedReserveReadIsNotAVerdictAboutTheReserve()
{
    using Clock = std::chrono::steady_clock;
    for (const auto error : {LocalAgentError::Rejected, LocalAgentError::AuthenticationRequired}) {
        auto now = Clock::time_point{};
        RecordingClient client;
        client.process = 7U;
        client.standbyCapabilities = standbyCapabilities();
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids, [&] { return now; });
        bridge.enableKillSwitch();
        expect(bridge.connect(candidate()).connected, "refused reserve read connect fixture failed");
        const auto reserve = bridge.prepareStandby(reserveCandidate());
        expect(reserve.prepared(), "refused reserve read fixture failed");
        client.standbyHealthScript.push_back({.error = error});
        const auto refused = bridge.health(reserve.handle);
        now += std::chrono::seconds{8};
        client.standbyHealthScript.push_back({.error = error});
        const auto repeated = bridge.health(reserve.handle);
        expect(!refused.hardFailure && !refused.telemetryAvailable && !refused.serviceBusy &&
                !repeated.hardFailure && client.dropKeys.empty(),
            "a refused read was presented as a failed reserve");
        // As for the primary, a refusal that lasts is not excused for ever.
        now += std::chrono::seconds{4};
        client.standbyHealthScript.push_back({.error = error});
        expect(bridge.health(reserve.handle).hardFailure, "a lasting refusal kept an unproven reserve");
        client.standbyHealthScript.push_back({.error = error, .adapterErrorCode = "engine_exited"});
        expect(bridge.health(reserve.handle).hardFailure, "a native reserve failure was hidden by the refusal");
    }
}

void outageTakesBackThePrimaryThatKeptItsOlderVersion()
{
    using Clock = std::chrono::steady_clock;
    auto now = Clock::time_point{};
    RecordingClient client;
    DeterministicIds ids;
    auto binding = profile();
    LocalAgentVpnAgent bridge(binding, client, ids, [&] { return now; });
    bridge.enableKillSwitch();
    expect(bridge.connect(candidate()).connected, "older primary connect fixture failed");
    const auto older = selectedCandidate();
    const auto healthy = [&] {
        client.healthScript.push_back({.snapshot = LocalAgentHealthSnapshot{.selection = older,
            .engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true, .rxBytes = 1U}});
        return bridge.health().isOnline();
    };
    expect(healthy(), "older primary health fixture failed");
    // The refresh rotates the credential of this server: the service leaves
    // the running primary on its version, the client moves on.
    ++binding.manifestVersion;
    expect(bridge.advanceProfile(binding) && healthy(), "a refresh lost the running primary");

    expect(bridge.health().errorCode == "service_unavailable", "older primary outage fixture failed");
    now += std::chrono::seconds{64};
    expect(bridge.health().errorCode == "service_unavailable_timeout" &&
            bridge.adoptServiceOwnedCleanup(false, false) && !bridge.activeTunnel(),
        "older primary outage was not presented");
    const LocalAgentSessionResult live{.state = LocalAgentConnectionState::Connected, .selection = older};
    for (const auto change : {0, 1, 2}) {
        auto foreign = live;
        if (change == 0) foreign.selection->candidateId = reserveCandidate().id;
        else if (change == 1) --foreign.selection->manifestVersion;
        else foreign.selection->manifestVersion = binding.manifestVersion + 1U;
        expect(!bridge.adoptServiceSession(foreign, {candidate(), reserveCandidate()}),
            "a session that this client never owned was adopted with another version");
    }
    expect(bridge.adoptServiceSession(live, {candidate()}) && bridge.activeTunnel(),
        "the window could not take back its own working connection");
    expect(bridge.adoptServiceSession(live, {candidate()}), "a repeated discovery lost the older primary");
    expect(healthy() && client.connectKeys.size() == 1U && client.disconnectKeys.empty(),
        "taking back the older primary changed the connection");
    LocalAgentVpnAgent stranger(binding, client, ids, [&] { return now; });
    expect(!stranger.adoptServiceSession(live, {candidate()}), "a new client adopted an older version");
}

void outageRetiresUnansweredReserveRequests()
{
    using Clock = std::chrono::steady_clock;
    for (const auto request : {0, 1, 2}) {
        auto now = Clock::time_point{};
        RecordingClient client;
        client.standbyCapabilities = standbyCapabilities();
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids, [&] { return now; });
        bridge.enableKillSwitch();
        expect(bridge.connect(candidate()).connected, "unanswered reserve connect fixture failed");
        const auto active = bridge.activeTunnel();
        if (request == 0) {
            client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable});
            expect(!bridge.prepareStandby(reserveCandidate()).prepared(), "unanswered Prepare fixture failed");
        } else {
            const auto reserve = bridge.prepareStandby(reserveCandidate());
            expect(active && reserve.prepared(), "unanswered reserve fixture failed");
            client.standbyStatus = readyStandbyStatus();
            if (request == 1) {
                client.dropScript.push_back({.error = LocalAgentError::Unavailable, .status = readyStandbyStatus()});
                expect(!bridge.dropStandby(reserve.handle), "unanswered Drop fixture failed");
            } else {
                client.promoteScript.push_back({.error = LocalAgentError::Unavailable, .status = readyStandbyStatus()});
                expect(!bridge.promoteStandby(*active, reserve.handle).promoted, "unanswered Promote fixture failed");
            }
        }
        expect(bridge.health().errorCode == "service_unavailable" && !bridge.adoptServiceOwnedCleanup(false, false),
            "a short silence discarded an unanswered reserve request");
        now += std::chrono::seconds{64};
        expect(bridge.health().errorCode == "service_unavailable_timeout" &&
                !bridge.adoptServiceOwnedCleanup(true, true) &&
                bridge.adoptServiceOwnedCleanup(false, false) && bridge.tunnels().empty(),
            "an unanswered reserve request held the lost connection on screen");
        const auto selection = selectedCandidate();
        const LocalAgentSessionResult restored{.state = LocalAgentConnectionState::Connected, .selection = selection};
        expect(bridge.adoptServiceSession(restored, {candidate(), reserveCandidate()}) && bridge.activeTunnel(),
            "an unanswered reserve request blocked the restored connection");
        expect(client.connectKeys.size() == 1U && client.disconnectKeys.empty() && client.releaseKeys.empty(),
            "retiring reserve requests changed the connection");
    }
}

void agentServiceOutageNeverSynthesizesStopAndFreshProofRestoresTheSession()
{
    using Clock = std::chrono::steady_clock;
    auto now = Clock::time_point{};
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids, [&] { return now; });
    bridge.enableKillSwitch();
    expect(bridge.connect(candidate()).connected, "service outage connect fixture failed");
    const auto reserve = bridge.prepareStandby(reserveCandidate());
    expect(reserve.prepared(), "service outage reserve fixture failed");
    const auto oldActive = bridge.activeTunnel();
    expect(bridge.health().errorCode == "service_unavailable", "IPC outage lacked its fixed recovery marker");
    client.standbyHealthScript.push_back({.error = LocalAgentError::Unavailable});
    expect(!bridge.health(reserve.handle).hardFailure, "IPC outage killed the reserve immediately");
    now += std::chrono::seconds{64};
    const auto expired = bridge.health();
    client.standbyHealthScript.push_back({.error = LocalAgentError::Unavailable});
    expect(!expired.hardFailure && !expired.telemetryAvailable && !expired.isOnline() &&
            expired.errorCode == "service_unavailable_timeout" && !bridge.health(reserve.handle).hardFailure,
        "SCM restart delay became a native tunnel failure or invented readiness");
    client.current = {}; // A failed restore has no bound Connected selection.
    client.healthScript.push_back({.sessionError = LocalAgentSessionError::AdapterFailure,
        .adapterErrorCode = "engine_start_failure"});
    const auto failedRestore = bridge.health();
    expect(!failedRestore.hardFailure && failedRestore.errorCode == "service_unavailable_timeout",
        "failed service restore entered generic GUI failover before authoritative status");
    expect(bridge.adoptServiceOwnedCleanup(false, false) && bridge.tunnels().empty(),
        "expired service observation could not retire local presentation");
    const LocalAgentSessionResult restored{.state = LocalAgentConnectionState::Connected,
        .selection = selectedCandidate()};
    expect(bridge.adoptServiceSession(restored, {candidate()}), "exact restored service session was not adopted");
    expect(bridge.activeTunnel() && bridge.activeTunnel() != oldActive && bridge.tunnels().size() == 1U,
        "service adoption retained a pre-crash active handle or reserve native owner");
    client.healthScript.push_back({.snapshot = LocalAgentHealthSnapshot{.selection = selectedCandidate(),
        .engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true, .rxBytes = 1U}});
    expect(bridge.health().isOnline(), "restored session lacked fresh native readiness");
    expect(client.connectKeys.size() == 1U && client.disconnectKeys.empty() && client.releaseKeys.empty() &&
            client.dropKeys.empty(), "read-only crash recovery synthesized a native lifecycle mutation");

    client.statusScript.push_back({.error = LocalAgentError::Unavailable});
    bridge.disconnect();
    expect(!bridge.adoptServiceSession(restored, {candidate()}), "lost explicit Stop was overwritten by restore");
    bridge.disconnect();
    expect(client.disconnectKeys.size() == 1U && !bridge.activeTunnel(),
        "explicit Stop during service outage was not completed when service returned");
}

void retainedSessionOutageReconcilesOutsideColdScope()
{
    using namespace devour::failover;
    class Clock final : public IClock {
    public:
        [[nodiscard]] MonotonicTimePoint now() const override { return {}; }
    } clock;
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    const auto a = candidate();
    const auto b = reserveCandidate();
    FailoverController controller({a, b}, {}, bridge, clock);
    expect(controller.setEligibleCandidateIds({b.id}), "could not select B in the original scope");
    controller.connect();
    controller.onHealthSample(HealthSnapshot::online());
    expect(controller.state() == ConnectionState::Online && controller.activeCandidate() &&
        controller.activeCandidate()->id == b.id, "B was not retained Online before the outage");

    controller.setRecoveryCandidateConstraint(std::unordered_set<std::string>{a.id});
    const auto handle = bridge.activeTunnel();
    const auto generation = controller.activeGeneration();
    const auto missing = bridge.health();
    expect(missing.errorCode == "service_unavailable" && controller.eligibleCandidateCount() == 1U,
        "fixture did not lose service while retaining the restricted cold scope");
    expect(controller.refreshServiceOwnedSession(b.id, true),
        "outage reconciliation refused the exact retained B owner");
    controller.onHealthSample(missing);
    expect(controller.state() == ConnectionState::Connecting && controller.activeGeneration() == generation &&
        bridge.activeTunnel() == handle && client.connectKeys.size() == 1U && client.disconnectKeys.empty(),
        "retained B stayed stale Online or reconciliation changed its ownership");
}

void repeatedReadOnlyAdoptionPreservesTheOriginalHealthDeadlineAndHandle()
{
    using Clock = std::chrono::steady_clock;
    for (const bool transportUnavailable : {false, true}) {
        auto now = Clock::time_point{};
        RecordingClient client;
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids, [&] { return now; });
        const LocalAgentSessionResult live{.state = LocalAgentConnectionState::Connected,
            .selection = selectedCandidate()};
        client.current = live;
        expect(bridge.adoptServiceSession(live, {candidate()}), "initial read-only adoption failed");
        const auto originalHandle = bridge.activeTunnel();
        const LocalAgentHealthResult missing = transportUnavailable
            ? LocalAgentHealthResult{.error = LocalAgentError::Unavailable}
            : LocalAgentHealthResult{.sessionError = LocalAgentSessionError::HealthUnavailable};
        client.healthScript.push_back(missing);
        expect(!bridge.health().hardFailure, "one lost health reply exceeded grace immediately");

        bool stableHandle = true;
        devour::failover::HealthSnapshot sample;
        for (unsigned discovery = 0U; discovery < 5U; ++discovery) {
            now += std::chrono::milliseconds{2500};
            (void)client.capabilities();
            expect(bridge.adoptServiceSession(client.sessionStatus(), {candidate()}),
                "successful Connected discovery refused its unchanged service selection");
            stableHandle = stableHandle && bridge.activeTunnel() == originalHandle;
            client.healthScript.push_back(missing);
            sample = bridge.health();
            if (discovery < 3U)
                expect(!sample.hardFailure && sample.errorCode != "service_unavailable_timeout",
                    "repeated discovery shortened the original health grace");
        }
        expect(sample.hardFailure || sample.errorCode == "service_unavailable_timeout",
            "repeated read-only adoption restarted unknown-health grace beyond 12.5 seconds");
        expect(stableHandle && bridge.tunnels().size() == 1U,
            "unchanged service lifetime replaced the active GUI handle on read-only discovery");
        expect(!sample.telemetryAvailable || sample.hardFailure,
            "health deadline fabricated fresh positive telemetry");
        expect(bridge.isKillSwitchEnabled() && bridge.activeTunnel() == originalHandle &&
                client.connectKeys.empty() && client.disconnectKeys.empty() && client.releaseKeys.empty() &&
                client.prepareStandbyKeys.empty() && client.promoteKeys.empty() && client.dropKeys.empty(),
            "health deadline or repeated adoption synthesized a native lifecycle mutation");
    }
}

void freshHealthAfterRepeatedAdoptionRecoversAndStartsANewGrace()
{
    using Clock = std::chrono::steady_clock;
    for (const bool transportUnavailable : {false, true}) {
        auto now = Clock::time_point{};
        RecordingClient client;
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids, [&] { return now; });
        const LocalAgentSessionResult live{.state = LocalAgentConnectionState::Connected,
            .selection = selectedCandidate()};
        expect(bridge.adoptServiceSession(live, {candidate()}), "fresh health adoption fixture failed");
        const auto originalHandle = bridge.activeTunnel();
        const LocalAgentHealthResult missing = transportUnavailable
            ? LocalAgentHealthResult{.error = LocalAgentError::Unavailable}
            : LocalAgentHealthResult{.sessionError = LocalAgentSessionError::HealthUnavailable};
        client.healthScript.push_back(missing);
        (void)bridge.health();
        now += std::chrono::seconds{11};
        client.healthScript.push_back(missing);
        (void)bridge.health();
        expect(bridge.adoptServiceSession(live, {candidate()}), "post-deadline discovery failed");
        client.healthScript.push_back({.snapshot = LocalAgentHealthSnapshot{
            .selection = selectedCandidate(), .engineHealthy = true, .nativeAuthenticated = true,
            .rxObserved = true, .rxBytes = 23U}});
        const auto recovered = bridge.health();
        expect(recovered.isOnline() && recovered.rxBytes == 23U && recovered.errorCode.empty(),
            "fresh exact positive health did not recover after the observation deadline");
        expect(bridge.activeTunnel() == originalHandle,
            "fresh health recovery replaced an unchanged service lifetime's active handle");
        client.healthScript.push_back(missing);
        expect(!bridge.health().hardFailure, "fresh positive health did not start a new bounded grace");
        now += std::chrono::seconds{9};
        expect(bridge.adoptServiceSession(live, {candidate()}), "new grace discovery failed");
        client.healthScript.push_back(missing);
        const auto withinNewGrace = bridge.health();
        expect(!withinNewGrace.hardFailure && withinNewGrace.errorCode != "service_unavailable_timeout",
            "new grace retained the previous expired deadline after fresh positive health");
        now += std::chrono::seconds{1};
        expect(bridge.adoptServiceSession(live, {candidate()}), "deadline discovery failed");
        client.healthScript.push_back(missing);
        const auto expiredAgain = bridge.health();
        expect(expiredAgain.hardFailure || expiredAgain.errorCode == "service_unavailable_timeout",
            "read-only discovery extended the new grace after fresh positive health");
        expect(client.connectKeys.empty() && client.disconnectKeys.empty() && client.releaseKeys.empty() &&
                client.prepareStandbyKeys.empty() && client.promoteKeys.empty() && client.dropKeys.empty(),
            "fresh-health recovery synthesized a native lifecycle mutation");
    }
}

void explicitStopWinsDuringRepeatedReadOnlyHealthRecovery()
{
    using Clock = std::chrono::steady_clock;
    for (const bool stopAfterDeadline : {false, true}) {
        auto now = Clock::time_point{};
        RecordingClient client;
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids, [&] { return now; });
        const LocalAgentSessionResult live{.state = LocalAgentConnectionState::Connected,
            .selection = selectedCandidate()};
        client.current = live;
        expect(bridge.adoptServiceSession(live, {candidate()}), "Stop recovery adoption fixture failed");
        (void)bridge.health();
        for (unsigned discovery = 0U; discovery < (stopAfterDeadline ? 5U : 2U); ++discovery) {
            now += std::chrono::milliseconds{2500};
            expect(bridge.adoptServiceSession(client.sessionStatus(), {candidate()}),
                "Stop fixture Connected discovery failed");
            (void)bridge.health();
        }
        expect(client.connectKeys.empty() && client.disconnectKeys.empty() && client.releaseKeys.empty(),
            "read-only recovery mutated the service before explicit Stop");
        client.statusScript.push_back({.error = LocalAgentError::Unavailable});
        bridge.disconnect();
        const auto healthReadsBeforeStop = client.healthCalls;
        expect(!bridge.adoptServiceSession(live, {candidate()}),
            "successful Connected discovery overrode a pending explicit Stop");
        client.healthScript.push_back({.snapshot = LocalAgentHealthSnapshot{
            .selection = selectedCandidate(), .engineHealthy = true, .nativeAuthenticated = true,
            .rxObserved = true}});
        expect(!bridge.health().isOnline() && client.healthCalls == healthReadsBeforeStop,
            "fresh health revived a session while explicit Stop was pending");
        bridge.disconnect();
        expect(!bridge.activeTunnel() && client.disconnectKeys.size() == 1U &&
                client.connectKeys.empty() && client.releaseKeys.empty(),
            "explicit Stop failed to clean the adopted service session exactly once");
    }
}

void onlyAnAuthenticatedGenerationChangeRenewsReadOnlyHealthRecovery()
{
    using Clock = std::chrono::steady_clock;
    using devour::agent::protection::Generation;
    auto now = Clock::time_point{};
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids, [&] { return now; });
    devour::agent::ILocalAgentSessionControl& control = bridge;
    const LocalAgentSessionResult live{.state = LocalAgentConnectionState::Connected,
        .selection = selectedCandidate()};
    Generation original;
    original.machineSessionId.fill(0x31U);
    original.value = 7U;
    expect(control.adoptServiceSession(live, {candidate()}), "generation fixture initial adoption failed");
    const auto firstHandle = bridge.activeTunnel();
    (void)bridge.health();
    now += std::chrono::seconds{5};
    expect(control.adoptServiceSession(live, {candidate()}, original) &&
            bridge.activeTunnel() == firstHandle,
        "first observed generation replaced an already observed service lifetime");
    expect(bridge.health().errorCode == "service_unavailable",
        "first observed generation ended health grace early");
    now += std::chrono::seconds{5};
    expect(control.adoptServiceSession(live, {candidate()}, original), "same generation discovery failed");
    expect(bridge.health().errorCode == "service_unavailable_timeout",
        "first or repeated observation of the same generation renewed the original deadline");

    auto changed = original;
    ++changed.value;
    expect(control.adoptServiceSession(live, {candidate()}, changed) &&
            bridge.activeTunnel() && bridge.activeTunnel() != firstHandle,
        "authenticated changed generation failed to create a new local service lifetime");
    const auto changedHandle = bridge.activeTunnel();
    expect(bridge.health().errorCode == "service_unavailable",
        "authenticated changed generation retained the previous expired deadline");
    now += std::chrono::seconds{9};
    expect(control.adoptServiceSession(live, {candidate()}, changed) &&
            bridge.activeTunnel() == changedHandle,
        "repeated changed-generation observation replaced its handle");
    expect(bridge.health().errorCode == "service_unavailable", "changed generation received no fresh grace");
    now += std::chrono::seconds{1};
    expect(control.adoptServiceSession(live, {candidate()}, std::nullopt) &&
            bridge.activeTunnel() == changedHandle,
        "missing generation replaced the last authenticated service lifetime");
    expect(bridge.health().errorCode == "service_unavailable_timeout",
        "missing generation renewed the authenticated generation's health deadline");

    auto restarted = changed;
    restarted.machineSessionId.fill(0x42U);
    expect(control.adoptServiceSession(live, {candidate()}, restarted) &&
            bridge.activeTunnel() && bridge.activeTunnel() != changedHandle,
        "changed service machine session did not replace the local lifetime");
    expect(bridge.health().errorCode == "service_unavailable",
        "changed service machine session retained the old expired health deadline");
    expect(client.connectKeys.empty() && client.disconnectKeys.empty() && client.releaseKeys.empty() &&
            client.prepareStandbyKeys.empty() && client.promoteKeys.empty() && client.dropKeys.empty(),
        "observed generation changes synthesized native lifecycle mutations");
}

void aDifferentServiceSelectionStartsItsOwnHealthDeadlineAndHandle()
{
    using Clock = std::chrono::steady_clock;
    auto now = Clock::time_point{};
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids, [&] { return now; });
    const LocalAgentSessionResult live{.state = LocalAgentConnectionState::Connected,
        .selection = selectedCandidate()};
    const std::vector<Candidate> candidates{candidate(), reserveCandidate()};
    expect(bridge.adoptServiceSession(live, candidates), "selection fixture initial adoption failed");
    const auto oldHandle = bridge.activeTunnel();
    (void)bridge.health();
    now += std::chrono::seconds{11};
    expect(bridge.health().errorCode == "service_unavailable_timeout", "selection fixture deadline did not expire");
    auto replacement = live;
    replacement.selection->candidateId = reserveCandidate().id;
    expect(bridge.adoptServiceSession(replacement, candidates) && bridge.activeTunnel() &&
            bridge.activeTunnel() != oldHandle && bridge.tunnels().size() == 1U &&
            bridge.tunnels().front().candidateId == reserveCandidate().id,
        "real selection change did not create a new active local lifetime");
    const auto replacementHandle = bridge.activeTunnel();
    expect(bridge.health().errorCode == "service_unavailable", "new selection retained the old expired deadline");
    now += std::chrono::seconds{9};
    expect(bridge.adoptServiceSession(replacement, candidates) && bridge.activeTunnel() == replacementHandle,
        "same replacement selection changed the active handle");
    expect(bridge.health().errorCode == "service_unavailable", "new selection received no fresh grace");
    now += std::chrono::seconds{1};
    expect(bridge.adoptServiceSession(replacement, candidates), "replacement deadline discovery failed");
    expect(bridge.health().errorCode == "service_unavailable_timeout",
        "repeated replacement selection extended its own health grace");
    expect(client.connectKeys.empty() && client.disconnectKeys.empty() && client.releaseKeys.empty() &&
            client.prepareStandbyKeys.empty() && client.promoteKeys.empty() && client.dropKeys.empty(),
        "observed selection change synthesized native lifecycle mutations");
}

void aFreshExplicitConnectStartsANewHealthGraceForTheSameSelection()
{
    using Clock = std::chrono::steady_clock;
    auto now = Clock::time_point{};
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids, [&] { return now; });
    const LocalAgentSessionResult live{.state = LocalAgentConnectionState::Connected,
        .selection = selectedCandidate()};
    expect(bridge.adoptServiceSession(live, {candidate()}), "explicit Connect recovery fixture failed");
    expect(bridge.acceptedConnectSequence() == 0U, "read-only adoption fabricated an accepted Connect lifetime");
    (void)bridge.health();
    now += std::chrono::seconds{11};
    expect(bridge.health().errorCode == "service_unavailable_timeout", "explicit Connect fixture did not expire");
    expect(bridge.connect(candidate()).connected && client.connectKeys.size() == 1U,
        "new explicit Connect failed for the unchanged service selection");
    expect(bridge.acceptedConnectSequence() == 1U, "accepted Connect did not end the restored session's lifetime binding");
    expect(bridge.health().errorCode == "service_unavailable", "new explicit Connect retained the old expired deadline");
    now += std::chrono::seconds{9};
    expect(bridge.adoptServiceSession(live, {candidate()}), "explicit Connect grace discovery failed");
    expect(bridge.health().errorCode == "service_unavailable", "new explicit Connect received no fresh grace");
    now += std::chrono::seconds{1};
    expect(bridge.adoptServiceSession(live, {candidate()}), "explicit Connect deadline discovery failed");
    expect(bridge.acceptedConnectSequence() == 1U, "repeated read-only adoption changed native Connect lifetime");
    expect(bridge.health().errorCode == "service_unavailable_timeout",
        "discovery renewed the new explicit Connect's grace");
    expect(client.connectKeys.size() == 1U && client.disconnectKeys.empty() && client.releaseKeys.empty(),
        "explicit recovery replayed Connect or synthesized Disconnect/Release");
}

void nonpositiveHealthCannotRenewOrEscalateReadOnlyServiceRecovery()
{
    using Clock = std::chrono::steady_clock;
    for (const bool throughHandle : {false, true}) {
        for (unsigned mutation = 0U; mutation < 4U; ++mutation) {
            auto now = Clock::time_point{};
            RecordingClient client;
            DeterministicIds ids;
            LocalAgentVpnAgent bridge(profile(), client, ids, [&] { return now; });
            const LocalAgentSessionResult live{.state = LocalAgentConnectionState::Connected,
                .selection = selectedCandidate()};
            expect(bridge.adoptServiceSession(live, {candidate()}), "negative health fixture adoption failed");
            const auto handle = *bridge.activeTunnel();
            const auto readHealth = [&] { return throughHandle ? bridge.health(handle) : bridge.health(); };
            expect(readHealth().errorCode == "service_unavailable", "negative health fixture did not start grace");
            now += std::chrono::seconds{9};
            LocalAgentHealthSnapshot unproven{.selection = selectedCandidate(),
                .engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true};
            switch (mutation) {
            case 0U: unproven.engineHealthy = false; break;
            case 1U: unproven.nativeAuthenticated = false; break;
            case 2U: unproven.rxObserved = false; break;
            case 3U:
                unproven.selection.candidateId = reserveCandidate().id;
                unproven.hardFailure = true;
                break;
            }
            client.healthScript.push_back({.snapshot = unproven});
            const auto negative = readHealth();
            expect(!negative.isOnline() && !negative.hardFailure && !negative.telemetryAvailable &&
                    negative.errorCode == "service_unavailable",
                "nonpositive or cross-selection health escaped read-only service recovery");
            now += std::chrono::seconds{1};
            const auto expired = readHealth();
            expect(!expired.hardFailure && !expired.isOnline() && !expired.telemetryAvailable &&
                    expired.errorCode == "service_unavailable_timeout",
                "nonpositive or cross-selection health renewed the original recovery deadline");
            expect(bridge.activeTunnel() == handle && bridge.isKillSwitchEnabled() &&
                    client.connectKeys.empty() && client.disconnectKeys.empty() && client.releaseKeys.empty() &&
                    client.prepareStandbyKeys.empty() && client.promoteKeys.empty() && client.dropKeys.empty(),
                "nonpositive recovery health mutated the service or discarded the stoppable handle");
        }
    }
}

void lostHealthReplyDoesNotMaskAuthenticatedNativeFailure()
{
    using Clock = std::chrono::steady_clock;
    for (const bool carriesSelection : {false, true}) {
        auto now = Clock::time_point{};
        RecordingClient client;
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids, [&] { return now; });
        bridge.enableKillSwitch();
        const auto active = bridge.prepare(candidate());
        expect(active.prepared() && bridge.health(active.handle).errorCode == "service_unavailable",
            "failed to reproduce the lost reply on a fresh Connect");
        now += std::chrono::seconds{11};
        expect(bridge.health(active.handle).errorCode == "service_unavailable_timeout",
            "missing replies did not exhaust the original grace");
        const auto serviceStatus = client.sessionStatus();
        devour::agent::protection::Generation generation{.value = 12U};
        generation.machineSessionId[0] = 1U;
        expect(bridge.adoptServiceSession(serviceStatus, {candidate()}, generation),
            "failed to observe the exact still-Connected journal");
        client.healthScript.push_back(carriesSelection
            ? LocalAgentHealthResult{.snapshot = LocalAgentHealthSnapshot{
                  .selection = selectedCandidate(), .hardFailure = true}}
            : LocalAgentHealthResult{.sessionError = LocalAgentSessionError::AdapterFailure,
                  .adapterErrorCode = "engine_exited"});
        const auto result = bridge.health(active.handle);
        expect(result.hardFailure && result.telemetryAvailable &&
                (carriesSelection || result.errorCode == "engine_exited"),
            "one lost reply hid an authenticated hard failure of the exact active session");
        expect(client.connectKeys.size() == 1U && client.disconnectKeys.empty() && client.releaseKeys.empty(),
            "the health observation mutated the service");
    }
}

void egressProbeFailurePassesThroughTheActualBridgeWithoutTelemetryGrace()
{
    using Clock = std::chrono::steady_clock;
    auto now = Clock::time_point{};
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids, [&] { return now; });
    bridge.enableKillSwitch();
    const auto active = bridge.prepare(candidate());
    const auto reserve = bridge.prepareStandby(reserveCandidate());
    expect(active.prepared() && reserve.prepared(), "bridge egress fixture did not prepare");
    const auto failed = LocalAgentHealthResult{
        .sessionError = LocalAgentSessionError::HealthUnavailable,
        .adapterErrorCode = "egress_probe_failed"};
    // Legacy replies omit native evidence. Neither API may turn this into
    // fresh authentication or a native failure deadline.
    for (const bool throughHandle : {false, true}) {
        now += std::chrono::seconds{90};
        client.healthScript.push_back(failed);
        const auto sample = throughHandle ? bridge.health(active.handle) : bridge.health();
        expect(!sample.hardFailure && !sample.telemetryAvailable && !sample.isOnline() &&
            !sample.nativeAuthenticated && sample.egressCheckFailed &&
            sample.errorCode == "egress_probe_failed",
            "legacy diagnostic invented native failure or authentication");
    }
    auto status = readyStandbyStatus();
    client.standbyHealthScript.push_back({
        .sessionError = LocalAgentSessionError::HealthUnavailable,
        .adapterErrorCode = "egress_probe_failed", .status = status});
    const auto sample = bridge.health(reserve.handle);
    expect(!sample.hardFailure && !sample.telemetryAvailable && !sample.isOnline() &&
        sample.egressCheckFailed && sample.errorCode == "egress_probe_failed",
        "legacy reserve diagnostic invented native failure or readiness");
    client.healthScript.push_back({.adapterErrorCode = "egress_probe_failed",
        .snapshot = LocalAgentHealthSnapshot{.selection = selectedCandidate(),
            .engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true,
            .rxBytes = 32U, .txBytes = 64U}});
    const auto diagnostic = bridge.health();
    expect(diagnostic.isOnline() && diagnostic.egressCheckFailed && !diagnostic.egressVerified() &&
        diagnostic.rxBytes == 32U && diagnostic.txBytes == 64U,
        "failed diagnostic discarded native evidence or counters");
    client.healthScript.push_back({.snapshot = LocalAgentHealthSnapshot{.selection = selectedCandidate(),
        .engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true,
        .dnsHealthy = true, .egressProbeHealthy = true, .rxBytes = 48U, .probeFresh = true,
        .nameRulesDnsState = devour::agent::LocalAgentNameRulesDnsState::PausedDnsUnavailable}});
    const auto profileDns = bridge.health();
    expect(!profileDns.egressCheckFailed && profileDns.isOnline() && profileDns.egressVerified(),
        "fresh profile DNS success did not preserve active health independent of the resolver");
    expect(profileDns.nameRulesDnsState == devour::agent::LocalAgentNameRulesDnsState::PausedDnsUnavailable,
        "the active health bridge lost the DNS pause state");
    client.healthScript.push_back({.sessionError = LocalAgentSessionError::AdapterFailure,
        .adapterErrorCode = "engine_exited"});
    expect(bridge.health().hardFailure, "real native death lost authority after diagnostic retention");
    client.healthScript.push_back({.sessionError = LocalAgentSessionError::HealthUnavailable,
        .adapterErrorCode = "untrusted_driver_text"});
    expect(!bridge.health().hardFailure, "untrusted text became a native failure authority");
}

void engineExitCategorySurvivesGenericSessionFailure()
{
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    client.connectScript.push_back({.sessionError = LocalAgentSessionError::AdapterFailure,
        .adapterErrorCode = "engine_exited"});
    const auto result = bridge.connect(candidate());
    expect(!result.connected && result.errorCode == "engine_exited",
        "fixed native engine exit was replaced by a generic session failure");
}

void reserveTelemetryLossDoesNotEraseItsOwnedInstance()
{
    using Clock = std::chrono::steady_clock;
    auto now = Clock::time_point{};
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids, [&] { return now; });
    bridge.enableKillSwitch();
    expect(bridge.connect(candidate()).connected, "reserve telemetry active fixture failed");
    const auto prepared = bridge.prepareStandby(reserveCandidate());
    expect(prepared.prepared(), "reserve telemetry reserve fixture failed");
    const auto count = bridge.tunnels().size();
    client.standbyHealthScript.push_back({.sessionError = LocalAgentSessionError::HealthUnavailable,
        .status = readyStandbyStatus()});
    const auto unknown = bridge.health(prepared.handle);
    expect(!unknown.telemetryAvailable && !unknown.hardFailure && !unknown.isOnline() &&
        bridge.tunnels().size() == count,
        "one missing reserve observation erased the instance or invented native proof");
    now += std::chrono::seconds{10};
    client.standbyHealthScript.push_back({.sessionError = LocalAgentSessionError::HealthUnavailable,
        .status = readyStandbyStatus()});
    expect(bridge.health(prepared.handle).hardFailure,
        "reserve telemetry remained uncertain beyond its bounded grace");
}

void serviceOwnedCleanupRetainsPrimaryAndClearsStandbyWithoutNativeCalls()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.connect(candidate()).connected, "connect fixture failed");
    const auto active = bridge.activeTunnel();
    expect(active.has_value(), "connect did not create active logical tunnel");
    expect(bridge.prepareStandby(reserveCandidate()).prepared(), "reserve fixture failed");
    expect(bridge.tunnels().size() == 2U, "reserve fixture did not publish two logical tunnels");

    const auto connectCalls = client.connectKeys.size();
    const auto disconnectCalls = client.disconnectKeys.size();
    const auto releaseCalls = client.releaseKeys.size();
    const auto prepareCalls = client.prepareStandbyKeys.size();
    const auto dropCalls = client.dropKeys.size();

    expect(bridge.adoptServiceOwnedCleanup(true, true), "service-owned cleanup adoption was rejected");
    const auto tunnels = bridge.tunnels();
    expect(bridge.isKillSwitchEnabled(), "protected service-owned cleanup cleared protection");
    expect(bridge.activeTunnel() == active && tunnels.size() == 1U &&
            tunnels.front().handle == *active && tunnels.front().candidateId == candidate().id &&
            tunnels.front().state == PathState::Active,
        "service-owned cleanup did not retain only the current primary");
    expect(client.connectKeys.size() == connectCalls && client.disconnectKeys.size() == disconnectCalls &&
            client.releaseKeys.size() == releaseCalls && client.prepareStandbyKeys.size() == prepareCalls &&
            client.dropKeys.size() == dropCalls,
        "service-owned cleanup adoption called client/native lifecycle operations");
}

void serviceOwnedReleaseClearsPrimaryAndAllowsFreshExplicitConnect()
{
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.connect(candidate()).connected, "connect fixture failed");
    const auto connectCalls = client.connectKeys.size();
    const auto disconnectCalls = client.disconnectKeys.size();
    const auto releaseCalls = client.releaseKeys.size();

    expect(bridge.adoptServiceOwnedCleanup(false, false), "service-owned release adoption was rejected");
    expect(!bridge.isKillSwitchEnabled() && !bridge.activeTunnel().has_value() && bridge.tunnels().empty(),
        "service-owned release did not clear logical primary");
    expect(client.connectKeys.size() == connectCalls && client.disconnectKeys.size() == disconnectCalls &&
            client.releaseKeys.size() == releaseCalls,
        "service-owned release adoption called client/native lifecycle operations");

    bridge.enableKillSwitch();
    expect(bridge.connect(candidate("cccccccc-cccc-4ccc-8ccc-cccccccccccc")).connected,
        "fresh explicit connect after service-owned release was rejected");
    expect(client.connectKeys.size() == connectCalls + 1U && bridge.activeTunnel().has_value(),
        "fresh explicit connect did not create a new logical primary");
}

void serviceOwnedCleanupRefusesUnresolvedGuiReceipts()
{
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    client.releaseScript.push_back({.error = LocalAgentError::Unavailable});
    bridge.disableKillSwitch();
    expect(bridge.isKillSwitchEnabled() && client.releaseKeys.size() == 1U,
        "release fixture did not leave an unresolved receipt");

    expect(!bridge.adoptServiceOwnedCleanup(false, false),
        "service-owned cleanup discarded an unresolved GUI release receipt");
    expect(bridge.isKillSwitchEnabled() && !bridge.activeTunnel().has_value() &&
            client.disconnectKeys.empty() && client.releaseKeys.size() == 1U,
        "rejected adoption changed local state or retried native operations");
}

void liveServiceSessionAdoptionRequiresExactBindingWithoutNativeCalls()
{
    RecordingClient client; DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    const LocalAgentSessionResult live{.state = LocalAgentConnectionState::Connected,
        .selection = LocalAgentSessionSelection{profile().profileId, profile().deviceId,
            profile().manifestVersion, candidate().id}};
    for (unsigned mutation = 0U; mutation < 6U; ++mutation) {
        auto bad = live;
        switch (mutation) {
        case 0U: bad.error = LocalAgentError::Unavailable; break;
        case 1U: bad.state = LocalAgentConnectionState::CleanupRequired; break;
        case 2U: bad.selection->profileId = candidate().id; break;
        case 3U: bad.selection->deviceId = candidate().id; break;
        case 4U: ++bad.selection->manifestVersion; break;
        case 5U: bad.selection->candidateId = reserveCandidate().id; break;
        }
        expect(!bridge.adoptServiceSession(bad, {candidate()}) && !bridge.activeTunnel(),
            "unavailable, mismatched or unproven session was adopted");
    }
    expect(bridge.adoptServiceSession(live, {candidate()}) && bridge.activeTunnel() &&
        bridge.tunnels().size() == 1U && bridge.tunnels().front().candidateId == candidate().id &&
        bridge.tunnels().front().state == PathState::Active && bridge.isKillSwitchEnabled(),
        "restarted client did not expose the live service session as a stoppable active handle");
    expect(client.connectKeys.empty() && client.disconnectKeys.empty() && client.releaseKeys.empty(),
        "read-only session adoption called native lifecycle operations");
    bridge.disconnect(); bridge.disableKillSwitch();
    expect(!bridge.activeTunnel() && !bridge.isKillSwitchEnabled() && client.disconnectKeys.size() == 1U,
        "adopted service session could not complete an explicit Stop/release");
}

void explicitConnectRetriesCleanupDebtAfterServiceReturns()
{
    RecordingClient client; DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    client.statusScript.push_back({.error = LocalAgentError::Unavailable});
    bridge.disconnect();
    expect(client.disconnectKeys.empty(), "unavailable Stop fixture unexpectedly reached service");
    expect(bridge.connect(candidate()).connected && client.disconnectKeys.size() == 1U && client.connectKeys.size() == 1U,
        "fresh explicit connect did not reconcile cleanup debt when service returned");
}

void hysteriaNeedsNoReceiveProof()
{
    // Hysteria2 is online on its authenticated connection: its TUN counters
    // say nothing about the server, so no received data is required.
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    auto hysteria = candidate();
    hysteria.protocol = "hy2_adaptive";
    expect(bridge.connect(hysteria).connected, "hysteria test connect failed");
    client.healthScript.push_back({
        .snapshot =
            LocalAgentHealthSnapshot{
                .selection =
                    LocalAgentSessionSelection{
                        .profileId = profile().profileId,
                        .deviceId = profile().deviceId,
                        .manifestVersion = profile().manifestVersion,
                        .candidateId = hysteria.id,
                    },
                .engineHealthy = true,
                .nativeAuthenticated = true,
                .rxObserved = false,
            },
    });
    const auto health = bridge.health();
    expect(!health.receiveRequired && !health.rxObserved && health.isOnline(),
        "an authenticated Hysteria2 path without TUN receive was not online");
}

void successfulBackgroundStopDoesNotAddCleanupBarrierToFastFailover()
{
    for (const bool fromXray : {false, true}) {
        RecordingClient client;
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids);
        bridge.enableKillSwitch();
        auto first = candidate();
        first.protocol = fromXray ? "xray_client" : "hy2_adaptive";
        auto next = candidate("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb");
        next.protocol = fromXray ? "hy2_adaptive" : "xray_client";
        expect(bridge.connect(first).connected, "fast failover fixture did not connect");
        bridge.disconnect();
        expect(client.disconnectKeys.size() == 1U && bridge.connect(next).connected &&
            client.disconnectKeys.size() == 1U && client.connectKeys.size() == 2U,
            "owned background release repeated Stop or left stop_cleanup_pending on cross-engine Connect");
    }
}

void baseCounterHealthFallbackClearsIdentityAndPreservesReadiness()
{
    RecordingClient client;
    devour::traffic::TrafficCounterIdentity identity;
    identity.provenance = devour::traffic::TrafficCounterProvenance::WireGuardPeer;
    identity.epoch.fill(1U);
    client.healthScript.push_back({.snapshot = LocalAgentHealthSnapshot{
        .engineHealthy = true, .nativeAuthenticated = true, .rxObserved = true,
        .rxBytes = 10U, .txBytes = 20U, .counterIdentity = identity}});
    const auto legacy = client.ILocalAgentClient::counterHealth();
    expect(legacy.succeeded() && legacy.snapshot->engineHealthy &&
        legacy.snapshot->nativeAuthenticated && legacy.snapshot->rxObserved &&
        legacy.snapshot->rxBytes == 10U && legacy.snapshot->txBytes == 20U &&
        legacy.snapshot->counterIdentity == devour::traffic::TrafficCounterIdentity{},
        "base legacy fallback forwarded peer metadata or lost readiness");
    const auto unavailable = client.ILocalAgentClient::counterHealth();
    expect(!unavailable.succeeded() && unavailable.error == LocalAgentError::Unavailable,
        "base legacy fallback fabricated unavailable readiness");
}

void retainedSplitRecoveryStaysTypedWithoutReplayOrCleanupDebt()
{
    for (const bool prepared : {false, true}) {
        RecordingClient client;
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids);
        bridge.enableKillSwitch();
        client.connectScript.push_back({.error = LocalAgentError::SplitPolicyRecoveryRequired});
        const auto code = prepared ? bridge.prepare(candidate()).errorCode : bridge.connect(candidate()).errorCode;
        expect(code == "split_policy_recovery_required" && client.connectKeys.size() == 1U &&
            !bridge.activeTunnel(), "typed pre-intent refusal was replayed or acquired a tunnel");
        // The wrapper owns the one explicit preference recovery. Once it has
        // succeeded a fresh request must not replay the refused operation.
        const auto retry = bridge.prepare(candidate());
        expect(retry.prepared() && client.connectKeys.size() == 2U &&
            client.connectKeys[0] != client.connectKeys[1],
            "read-only recovery refusal left pending mutation or cleanup debt");
    }
}

void fixedProtectionReasonSurvivesBroadSessionError()
{
    for (const auto& [wire, expected] : std::vector<std::pair<std::string, std::string>>{
        {"engine_start_failure", "engine_start_failure"},
        {"driver_upgrade_required", "driver_upgrade_required"},
        {"connect_deadline_exceeded", "connect_deadline_exceeded"},
        {"unauthorized", "unauthorized"},
        {"certificate_pin_failure", "certificate_pin_failure"},
        {"egress_probe_failed", "egress_probe_failed"},
        {"xray_probe_connect_failed", "xray_probe_connect_failed"},
        {"xray_probe_send_failed", "xray_probe_send_failed"},
        {"xray_probe_receive_failed", "xray_probe_receive_failed"},
        {"xray_probe_tls_failed", "xray_probe_tls_failed"},
        {"xray_probe_proxy_failed", "xray_probe_proxy_failed"},
        {"xray_probe_response_invalid", "xray_probe_response_invalid"},
        {"adapter_operation_timeout", "adapter_operation_timeout"},
        {"userspace_retirement_debt", "userspace_retirement_debt"},
        {"foreign_vpn_full_tunnel", "foreign_vpn_full_tunnel"},
        {"foreign_vpn_transport_unsupported", "foreign_vpn_transport_unsupported"},
        {"foreign_vpn_transport_untrusted", "foreign_vpn_transport_untrusted"},
        {"foreign_vpn_inventory_unavailable", "foreign_vpn_inventory_unavailable"},
        {"protection_machine_busy", "machine_busy"},
        {"protection_cleanup_required", "cleanup_required"},
        {"protection_clock_untrusted", "clock_untrusted"}}) {
        RecordingClient client;
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids);
        bridge.enableKillSwitch();
        client.connectScript.push_back({
            .error = LocalAgentError::Rejected,
            .sessionError = LocalAgentSessionError::RecoveryRequired,
            .adapterErrorCode = wire,
            .state = LocalAgentConnectionState::CleanupRequired});
        const auto result = bridge.connect(candidate());
        expect(!result.connected && result.errorCode == expected,
            "typed protection reason was lost behind broad session error");

        RecordingClient standbyClient;
        standbyClient.standbyCapabilities = standbyCapabilities();
        DeterministicIds standbyIds;
        LocalAgentVpnAgent standby(profile(), standbyClient, standbyIds);
        standby.enableKillSwitch();
        expect(standby.prepare(candidate()).prepared(), "active fixture failed");
        standbyClient.prepareStandbyScript.push_back({
            .error = LocalAgentError::Rejected,
            .sessionError = LocalAgentSessionError::RecoveryRequired,
            .adapterErrorCode = wire});
        const auto reserve = standby.prepareStandby(reserveCandidate());
        expect(!reserve.prepared() && reserve.errorCode == expected,
            "standby typed reason was lost: " + wire);

        RecordingClient promotionClient;
        promotionClient.standbyCapabilities = standbyCapabilities();
        DeterministicIds promotionIds;
        LocalAgentVpnAgent promotion(profile(), promotionClient, promotionIds);
        promotion.enableKillSwitch();
        const auto active = promotion.prepare(candidate());
        const auto prepared = promotion.prepareStandby(reserveCandidate());
        expect(active.prepared() && prepared.prepared(), "promotion fixture failed");
        promotionClient.standbyStatus = readyStandbyStatus();
        promotionClient.promoteScript.push_back({
            .error = LocalAgentError::Rejected,
            .sessionError = LocalAgentSessionError::RecoveryRequired,
            .adapterErrorCode = wire});
        const auto promoted = promotion.promoteStandby(active.handle, prepared.handle);
        expect(!promoted.promoted && promoted.errorCode == expected &&
            promotionClient.promoteKeys.size() == 1U,
            "promotion typed reason was lost: " + wire);
    }

    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    client.connectScript.push_back({.error = LocalAgentError::Rejected,
        .sessionError = LocalAgentSessionError::RecoveryRequired,
        .adapterErrorCode = "protection_unrecognized_detail",
        .state = LocalAgentConnectionState::CleanupRequired});
    bridge.enableKillSwitch();
    expect(bridge.connect(candidate()).errorCode == "rejected",
        "unrecognized free-form detail overrode typed error");
}

void transientCapabilitiesRetryAndServiceUpgradeRevalidate()
{
    using namespace std::chrono_literals;
    RecordingClient client;
    DeterministicIds ids;
    auto now = std::chrono::steady_clock::time_point{} + 1h;
    client.extensionScript.push_back({.admissionError=LocalAgentError::Unavailable});
    client.extensionScript.push_back(standbyCapabilities());
    LocalAgentVpnAgent bridge(profile(), client, ids, [&] { return now; });
    expect(!bridge.capabilities().supportsWarmStandby && client.extensionCalls==1U,
        "failed IPC granted a standby capability");
    expect(bridge.capabilities().unanswered,
        "failed IPC looked like a confirmed refusal");
    expect(!bridge.capabilities().supportsWarmStandby && client.extensionCalls==1U,
        "capability IPC failure started an immediate retry storm");
    now += 1s;
    expect(bridge.capabilities().supportsWarmStandby && client.extensionCalls==2U,
        "one IPC failure disabled standby for the whole GUI lifetime");
    // A busy service that misses the 30 s refresh keeps its confirmed answer.
    client.standbyCapabilities = standbyCapabilities();
    for (const auto error : {LocalAgentError::Unavailable, LocalAgentError::InvalidRequest,
             LocalAgentError::Rejected, LocalAgentError::AuthenticationRequired}) {
        now += 31s;
        const auto calls = client.extensionCalls;
        client.extensionScript.push_back({.admissionError = error});
        // It describes a reserve that exists; nothing new starts on it.
        expect(bridge.capabilities().supportsWarmStandby && bridge.capabilities().unanswered &&
                client.extensionCalls == calls + 1U,
            "a missed capability refresh turned a confirmed answer into a refusal or a retry storm");
        now += 5s;
        expect(bridge.capabilities().supportsWarmStandby && !bridge.capabilities().unanswered &&
                client.extensionCalls == calls + 2U,
            "a missed capability refresh was not asked again");
    }
    client.extensionCalls = 2U;
    now += 31s;
    client.standbyCapabilities = {};
    expect(!bridge.capabilities().supportsWarmStandby && client.extensionCalls==3U,
        "service generation refresh retained a stale positive capability");
    client.standbyCapabilities = standbyCapabilities();
    expect(!bridge.capabilities().supportsWarmStandby && client.extensionCalls==3U,
        "confirmed unsupported answer was not cached separately from IPC failure");
    now += 31s;
    expect(bridge.capabilities().supportsWarmStandby && client.extensionCalls==4U,
        "service upgrade could not recover a confirmed unsupported capability");
    now += 31s;
    client.extensionScript.push_back({.admissionError = LocalAgentError::CapabilityUnavailable});
    expect(!bridge.capabilities().supportsWarmStandby && !bridge.capabilities().unanswered,
        "an answered refusal was treated as silence");
}

void acknowledgedRollbackCompletesPendingPromotionWithoutReplayLoop()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    const auto active = bridge.prepare(candidate());
    const auto reserve = bridge.prepareStandby(reserveCandidate());
    client.standbyStatus = readyStandbyStatus();
    client.promoteScript.push_back({.error = LocalAgentError::Unavailable});
    expect(!bridge.promoteStandby(active.handle, reserve.handle).promoted && client.promoteKeys.size() == 1U,
        "lost promotion receipt did not leave one pending operation");
    const auto originalKey = client.promoteKeys.front();
    client.promoteScript.push_back({.error = LocalAgentError::Unavailable});
    expect(!bridge.prepareStandby(reserveCandidate()).prepared() && client.promoteKeys.size() == 2U &&
        client.promoteKeys.back() == originalKey,
        "unacknowledged rollback completed pending operation before receipt");
    client.promoteScript.push_back({
        .sessionError = LocalAgentSessionError::HealthUnavailable,
        .adapterErrorCode = "egress_probe_failed",
        .status = {.state = LocalAgentStandbyState::Empty, .active = activeIdentity()},
        .oldActiveRetained = true, .rollbackAttempted = true, .rollbackSucceeded = true,
    });
    const auto rollback = bridge.promoteStandby(active.handle, reserve.handle);
    expect(!rollback.promoted && rollback.errorCode == "egress_probe_failed" && rollback.oldActiveRetained &&
        client.promoteKeys.size() == 3U && client.promoteKeys.back() == originalKey,
        "completed pending promotion lost its semantic rollback failure");
    const auto prepared = bridge.prepareStandby(reserveCandidate());
    expect(prepared.prepared() && client.promoteKeys.size() == 3U && client.promoteKeys.back() == originalKey &&
        bridge.activeTunnel() == std::optional<devour::failover::TunnelHandle>{active.handle},
        "ACKed final rollback left its semantic failure pending or lost the old active path");
    const auto promotionCalls = client.promoteKeys.size();
    // These are the same repeated prepare attempts the 30-second maintenance
    // path issues after the final rollback. No clock is consulted by the bridge.
    for (unsigned tick = 0U; tick < 40U; ++tick) {
        expect(bridge.prepareStandby(reserveCandidate()).prepared(),
            "completed rollback blocked subsequent standby maintenance");
    }
    expect(client.promoteKeys.size() == promotionCalls,
        "completed rollback replayed command 17 during later maintenance");
}

void rollbackAfterRefreshEndsPendingPromotion()
{
    RecordingClient client;
    client.standbyCapabilities = standbyCapabilities();
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    const auto active = bridge.prepare(candidate());
    const auto reserve = bridge.prepareStandby(reserveCandidate());
    client.standbyStatus = readyStandbyStatus();
    client.promoteScript.push_back({.error = LocalAgentError::Unavailable});
    expect(!bridge.promoteStandby(active.handle, reserve.handle).promoted, "lost promotion did not stay pending");
    auto rebound = readyStandbyStatus();
    ++rebound.active->selection.manifestVersion;
    ++rebound.reserve->selection.manifestVersion;
    client.promoteScript.push_back({
        .sessionError = LocalAgentSessionError::HealthUnavailable,
        .adapterErrorCode = "egress_probe_failed",
        .status = {.state = LocalAgentStandbyState::Empty, .active = rebound.active},
        .oldActiveRetained = true, .rollbackAttempted = true, .rollbackSucceeded = true,
    });
    expect(!bridge.promoteStandby(active.handle, reserve.handle).promoted && client.promoteKeys.size() == 2U,
        "completed rollback was not read once");
    client.prepareStandbyScript.push_back({.status = rebound});
    (void)bridge.prepareStandby(reserveCandidate());
    expect(client.promoteKeys.size() == 2U && bridge.activeTunnel() == active.handle,
        "a rollback confirmed under the new version was replayed for ever");
}

[[nodiscard]] devour::agent::ProtectionSnapshot explicitOwnerReleaseSnapshot()
{
    devour::agent::ProtectionSnapshot snapshot{
        .available = true,
        .mode = devour::agent::protection::ProtectionMode::Strict,
        .phase = devour::agent::protection::ProtectionPhase::IdleOpen,
        .observed = devour::agent::ProtectionObservation::Open,
        .error = devour::agent::protection::ProtectionError::None,
    };
    snapshot.generation.machineSessionId.fill(0x31U);
    snapshot.generation.value = 9U;
    return snapshot;
}

void explicitOwnerReleaseRetiresEveryAmbiguousReceiptWithoutNativeReplay()
{
    using devour::agent::ProtectionObservation;
    using devour::agent::protection::ProtectionMode;
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
      for (const auto observed : {ProtectionObservation::Open, ProtectionObservation::Absent}) {
        for (unsigned debt = 0U; debt < 7U; ++debt) {
            RecordingClient client;
            client.standbyCapabilities = standbyCapabilities();
            DeterministicIds ids;
            LocalAgentVpnAgent bridge(profile(), client, ids);
            bridge.enableKillSwitch();
            if (debt == 0U) {
                client.connectScript.push_back({.error = LocalAgentError::Unavailable});
                expect(!bridge.connect(candidate()).connected, "ambiguous connect fixture failed");
            } else if (debt == 2U) {
                client.releaseScript.push_back({.error = LocalAgentError::Unavailable});
                bridge.disableKillSwitch();
            } else {
                expect(bridge.connect(candidate()).connected, "active receipt fixture failed");
                if (debt == 1U) {
                    client.disconnectScript.push_back({.error = LocalAgentError::Unavailable});
                    bridge.disconnect();
                } else if (debt == 3U || debt == 6U) {
                    client.prepareStandbyScript.push_back({.error = LocalAgentError::Unavailable});
                    expect(!bridge.prepareStandby(reserveCandidate()).prepared(),
                        "ambiguous standby prepare fixture failed");
                    if (debt == 6U) {
                        client.standbyHealthScript.push_back({.error = LocalAgentError::Unavailable});
                        bridge.disconnect();
                    }
                } else {
                    const auto active = bridge.activeTunnel();
                    const auto reserve = bridge.prepareStandby(reserveCandidate());
                    expect(active && reserve.prepared(), "reserve receipt fixture failed");
                    client.standbyStatus = readyStandbyStatus();
                    if (debt == 4U) {
                        client.dropScript.push_back({.error = LocalAgentError::Unavailable,
                            .status = readyStandbyStatus()});
                        expect(!bridge.dropStandby(reserve.handle), "ambiguous standby drop fixture failed");
                    } else {
                        client.promoteScript.push_back({.error = LocalAgentError::Unavailable,
                            .status = readyStandbyStatus()});
                        expect(!bridge.promoteStandby(*active, reserve.handle).promoted,
                            "ambiguous standby promotion fixture failed");
                    }
                }
            }
            const auto calls = [&] {
                return std::vector<std::size_t>{client.connectKeys.size(), client.disconnectKeys.size(),
                    client.releaseKeys.size(), client.prepareStandbyKeys.size(), client.promoteKeys.size(),
                    client.dropKeys.size(), static_cast<std::size_t>(client.standbyHealthCalls),
                    client.extensionCalls, client.statusCalls, client.healthCalls};
            };
            const auto before = calls();
            expect(!bridge.adoptServiceOwnedCleanup(false, false),
                "generic status adoption discarded an unresolved receipt");
            // The typed release has already completed in the service; its
            // authenticated response is the authority to retire old GUI debt.
            client.current = {};
            client.standbyStatus = {.state = LocalAgentStandbyState::Empty};
            auto released = explicitOwnerReleaseSnapshot();
            released.mode = mode;
            released.observed = observed;
            devour::agent::ILocalAgentSessionControl& control = bridge;
            expect(control.adoptExplicitOwnerRelease(released),
                "confirmed explicit owner release could not retire old GUI receipts");
            expect(calls() == before, "owner-release adoption replayed a native operation");
            expect(!bridge.isKillSwitchEnabled() && !bridge.activeTunnel() && bridge.tunnels().empty() &&
                    bridge.lastSessionResult().succeeded() &&
                    bridge.lastSessionResult().state == LocalAgentConnectionState::Disconnected &&
                    !bridge.lastSessionResult().selection,
                "confirmed owner release left protected, failed or active local state");
            expect(!bridge.connect(candidate()).connected && calls() == before,
                "owner release silently restarted without a new explicit protection intent");

            bridge.enableKillSwitch();
            expect(bridge.connect(candidate()).connected && client.connectKeys.size() == before[0] + 1U,
                "fresh explicit Start was blocked by a retired receipt");
            expect(client.disconnectKeys.size() == before[1] && client.releaseKeys.size() == before[2] &&
                    client.prepareStandbyKeys.size() == before[3] && client.promoteKeys.size() == before[4] &&
                    client.dropKeys.size() == before[5],
                "fresh Start replayed a retired stop, release or standby operation");
            if (debt == 0U) expect(client.connectKeys.front() != client.connectKeys.back(),
                "fresh Start reused the ambiguous old Connect key");
        }
      }
    }
}

void protectedDisconnectRetiresAmbiguousConnectWithoutReleaseAndAllowsReplacement()
{
    using devour::agent::ProtectionObservation;
    using devour::agent::protection::ProtectionMode;
    using devour::agent::protection::ProtectionPhase;
    for (const auto mode : {ProtectionMode::NoBlocking, ProtectionMode::Normal, ProtectionMode::Strict}) {
        RecordingClient client;
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids);
        bridge.enableKillSwitch();
        client.connectScript.push_back({.error = LocalAgentError::Unavailable});
        expect(!bridge.connect(candidate()).connected, "protected disconnect ambiguous-connect fixture failed");
        auto receipt = explicitOwnerReleaseSnapshot();
        receipt.mode = mode;
        receipt.phase = mode == ProtectionMode::NoBlocking ? ProtectionPhase::IdleOpen : ProtectionPhase::DisconnectedProtected;
        receipt.observed = mode == ProtectionMode::NoBlocking ? ProtectionObservation::Unknown : ProtectionObservation::Protected;
        const auto connectsBefore = client.connectKeys.size();
        const auto statusBefore = client.statusCalls;
        expect(bridge.adoptProtectedDisconnect(receipt) && bridge.isKillSwitchEnabled() && bridge.tunnels().empty(),
            "confirmed protected cleanup did not retire ambiguous old handles");
        expect(client.connectKeys.size() == connectsBefore && client.statusCalls == statusBefore && client.releaseKeys.empty() && client.disconnectKeys.empty(),
            "adopting protected cleanup replayed an old native or release operation");
        client.current = {};
        expect(bridge.connect(candidate()).connected && client.connectKeys.size() == connectsBefore + 1U &&
            client.connectKeys.front() != client.connectKeys.back() && client.releaseKeys.empty(),
            "replacement replayed old Connect or released the retained guard");
        auto invalid = receipt;
        invalid.phase = ProtectionPhase::RecoveryProtected;
        expect(!bridge.adoptProtectedDisconnect(invalid), "unconfirmed protected cleanup retired live handles");
    }
}

void explicitOwnerReleaseRejectsUnprovenOrMalformedSnapshots()
{
    RecordingClient client;
    DeterministicIds ids;
    LocalAgentVpnAgent bridge(profile(), client, ids);
    bridge.enableKillSwitch();
    expect(bridge.connect(candidate()).connected, "invalid-release active fixture failed");
    const auto active = bridge.activeTunnel();
    const auto initialCalls = client.connectKeys.size();
    for (unsigned mutation = 0U; mutation < 14U; ++mutation) {
        auto invalid = explicitOwnerReleaseSnapshot();
        switch (mutation) {
        case 0U: invalid.available = false; break;
        case 1U: invalid.error = devour::agent::protection::ProtectionError::CleanupRequired; break;
        case 2U: invalid.phase = devour::agent::protection::ProtectionPhase::DisconnectedProtected; break;
        case 3U: invalid.observed = devour::agent::ProtectionObservation::Unknown; break;
        case 4U: invalid.observed = devour::agent::ProtectionObservation::Protected; break;
        case 5U: invalid.lanRestoreRequired = true; break;
        case 6U: invalid.generation.value = 0U; break;
        case 7U: invalid.generation.machineSessionId.fill(0U); break;
        case 8U: invalid.capabilities.strictPause = true; break;
        case 9U: invalid.mode = static_cast<devour::agent::protection::ProtectionMode>(255U); break;
        case 10U: invalid.remainingPauseSeconds = 1U; break;
        case 11U: invalid.error = static_cast<devour::agent::protection::ProtectionError>(255U); break;
        case 12U: invalid.phase = static_cast<devour::agent::protection::ProtectionPhase>(0U); break;
        case 13U: invalid.observed = static_cast<devour::agent::ProtectionObservation>(255U); break;
        }
        expect(!bridge.adoptExplicitOwnerRelease(invalid) && bridge.isKillSwitchEnabled() &&
                bridge.activeTunnel() == active && client.connectKeys.size() == initialCalls &&
                client.disconnectKeys.empty() && client.releaseKeys.empty(),
            "unproven or malformed owner-release snapshot mutated live state");
    }
    expect(bridge.adoptExplicitOwnerRelease(explicitOwnerReleaseSnapshot()),
        "valid typed owner-release snapshot was rejected");
}

void noBlockingExplicitOwnerReleaseAllowsDeferredOptionalObservation()
{
    using devour::agent::ProtectionObservation;
    using devour::agent::protection::ProtectionMode;
    for (const auto mode : {ProtectionMode::Normal, ProtectionMode::Strict, ProtectionMode::NoBlocking}) {
        RecordingClient client;
        DeterministicIds ids;
        LocalAgentVpnAgent bridge(profile(), client, ids);
        bridge.enableKillSwitch();
        expect(bridge.connect(candidate()).connected, "deferred-observation active fixture failed");
        client.releaseScript.push_back({.error = LocalAgentError::Unavailable});
        bridge.disableKillSwitch();
        expect(bridge.isKillSwitchEnabled() && client.releaseKeys.size() == 1U,
            "deferred-observation fixture did not retain an ambiguous release receipt");
        auto released = explicitOwnerReleaseSnapshot();
        released.mode = mode;
        released.observed = ProtectionObservation::Unknown;
        const auto connects = client.connectKeys.size();
        const auto disconnects = client.disconnectKeys.size();
        const auto releases = client.releaseKeys.size();
        const auto reads = client.statusCalls;
        const bool accepted = bridge.adoptExplicitOwnerRelease(released);
        expect(accepted == (mode == ProtectionMode::NoBlocking),
            "unknown native observation was not limited to completed NoBlocking owner release");
        expect(released.observed == ProtectionObservation::Unknown &&
                client.connectKeys.size() == connects && client.disconnectKeys.size() == disconnects &&
                client.releaseKeys.size() == releases && client.statusCalls == reads,
            "owner release invented positive observation or replayed a native operation");
        if (mode != ProtectionMode::NoBlocking) {
            expect(bridge.isKillSwitchEnabled(),
                "unknown observation cleared user-chosen blocking state");
            continue;
        }
        expect(!bridge.isKillSwitchEnabled() && bridge.tunnels().empty() &&
                bridge.lastSessionResult().state == LocalAgentConnectionState::Disconnected,
            "completed NoBlocking Stop retained stale local protection");
        bridge.enableKillSwitch();
        expect(bridge.connect(candidate()).connected && client.connectKeys.size() == connects + 1U &&
                client.releaseKeys.size() == releases,
            "fresh Start replayed the retired release after deferred optional inspection");
    }
}

} // namespace

int main()
{
    const std::vector<std::pair<
        std::string,
        std::function<void()>>> tests{
        {"local activation requires prepared handle and separate native proof", localActivationRequiresPreparedHandleAndKeepsNativeProofSeparate},
        {"transient capability IPC failure and upgraded service recover", transientCapabilitiesRetryAndServiceUpgradeRevalidate},
        {"fixed protection reason survives broad errors", fixedProtectionReasonSurvivesBroadSessionError},
        {"typed retained policy recovery without replay or debt", retainedSplitRecoveryStaysTypedWithoutReplayOrCleanupDebt},
        {"legacy counter fallback clears identity", baseCounterHealthFallbackClearsIdentityAndPreservesReadiness},
        {
            "exact session binding",
            exactSelectionAndOperationIdsReachClient,
        },
        {"hysteria needs no receive proof", hysteriaNeedsNoReceiveProof},
        {
            "ambiguous response reconciliation",
            ambiguousConnectReusesExactOperation,
        },
        {"reconnect authority survives lost reply and local cleanup", reconnectAuthorityRemainsBoundToAnAmbiguousOperation},
        {
            "multi-tunnel capability discovery",
            multiTunnelCapabilitiesRequireCompleteExtension,
        },
        {
            "standby prepare extension path",
            prepareStandbyUsesExtensionWithoutGlobalReconnect,
        },
        {"GUI restart reuses the healthy service reserve", restartedBridgeReusesHealthyStandbyWithoutNativePrepare},
        {"GUI restart replaces stale service reserve", restartedBridgeDropsStaleStandbyBeforePreparingReplacement},
        {"GUI restart owns or retires the service reserve", restartedControllerOwnsOrRetiresServiceStandby},
        {"manifest refresh replaces a superseded reserve", refreshedBridgeRetiresReserveFromSupersededManifest},
        {"manifest refresh keeps a reserve rebound by the service", refreshedBridgeKeepsReserveReboundByTheService},
        {"manifest refresh settles a reserve prepare with a lost receipt", refreshSettlesReservePrepareWithLostReceipt},
        {"promotion follows a refresh that came just before", promotionFollowsARefreshThatCameJustBefore},
        {"dropped reserve ends its lost promotion", droppedReserveEndsItsLostPromotion},
        {"dead primary is reported before its refresh arrives", deadPrimaryIsReportedBeforeItsRefreshArrives},
        {"rollback after a refresh ends the pending promotion", rollbackAfterRefreshEndsPendingPromotion},
        {"bridge promotes a refreshed reserve beside either live primary binding",
            refreshedBridgeReadsLivePrimaryAndPromotesNewGeneration},
        {
            "standby promotion traffic mapping",
            standbyHealthAndPromotionPreserveRelativeTraffic,
        },
        {"preparing reserve health waits without claiming Ready", preparingReserveHealthWaitsWithoutClaimingReady},
        {"terminal prepare replay retires only after exact drop receipt", terminalPrepareReplayRetiresOnlyAfterExactDropReceipt},
        {"lost drop replay retires matching ambiguous prepare", lostDropReplayRetiresMatchingAmbiguousPrepare},
        {"pending prepare Empty drop keeps debt until exact drop receipt",
            pendingPrepareDropEmptyReadKeepsDebtUntilExactDropReceipt},
        {"pending prepare drop preserves handle across Empty to Ready reads",
            pendingPrepareDropPreservesHandleWhenReserveAppearsBetweenReads},
        {"undispatched prepare drop replays original and replenishes reserve",
            undispatchedPrepareDropReplaysOriginalAndReplenishesReserve},
        {"failed reserve bridge replenishes another entry after bounded backoff", failedReserveBridgeReplenishesAnotherEntryAfterBoundedBackoff},
        {
            "standby lost response reconciliation",
            lostStandbyPrepareResponseReconcilesBeforeReplay,
        },
        {"lost standby reply adopts original candidate instead of replacement",
            lostStandbyPrepareReconcilesOriginalCandidateInsteadOfReplacement},
        {"pending standby health retains ownership until exact receipt",
            lostStandbyPrepareHealthCannotClaimFailureOrReadinessWithoutReceipt},
        {"lost successful reserve reply promotes original before cooldown",
            lostSuccessfulReserveReplyPromotesOriginalWithoutCandidateCooldown},
        {
            "standby prepare replay keeps pending key",
            standbyPrepareReplayFailureKeepsPendingKey,
        },
        {
            "standby drop replay keeps pending key",
            standbyDropReplayFailureKeepsPendingKey,
        },
        {
            "standby promote replay keeps pending key",
            standbyPromoteReplayFailureKeepsPendingKey,
        },
        {"ACKed rollback completes pending promotion without repeat command 17",
            acknowledgedRollbackCompletesPendingPromotionWithoutReplayLoop},
        {
            "active AWG standby refusal",
            activeAwgCannotAdvertiseWireGuardReserve,
        },
        {"representative WG and AWG pairs require advertised support",
            representativeWireGuardAwgPairsRequireAdvertisedCapabilities},
        {"incomplete protocol pair capability fails closed",
            protocolPairCapabilitiesFailClosedWithoutCompleteSupport},
        {"production cold capabilities never dispatch standby polls or mutations",
            productionColdCapabilitiesNeverDispatchStandbyPollsOrMutations},
        {"legacy AWG reserve requires explicit capability",
            legacyAwgReserveRequiresExplicitLegacyCapability},
        {"stop never replays ambiguous connect", stopNeverReplaysAmbiguousConnect},
        {"stop preparing reserve uses all-role disconnect", stopPreparingReserveUsesAllRoleDisconnect},
        {"stop bypasses failed standby drop replay", stopBypassesFailedStandbyDropReplay},
        {"stop retains reserve cleanup debt", stopRetainsReserveCleanupDebtUntilProvenClean},
        {"automatic recovery settles failed disconnect with reserve debt", automaticRecoveryCanSettleFailedDisconnectWithReserveDebt},
        {"stale Connected journal does not deadlock failed cold cleanup", staleConnectedJournalDoesNotDeadlockFailedColdCleanup},
        {"stop never replays ambiguous standby prepare", stopNeverReplaysAmbiguousStandbyPrepare},
        {"generic failover without Ready uses production bridge", genericFailoverWithoutReadyReserveUsesProductionBridge},
        {"independent standby proof reaches controller for every engine", independentStandbyProofReachesControllerForEveryEngine},
        {"stopped ambiguous standby operations cannot cross generations", stoppedAmbiguousStandbyOperationsCannotCrossGenerations},
        {"repeated controller Stop completes ambiguous reserve cleanup", repeatedControllerStopCompletesAmbiguousReserveCleanup},
        {"Stop retries backend debt despite clean legacy status", stopRetriesBackendDebtDespiteCleanLegacyStatus},
        {"release ends a session without handle", releaseEndsSessionWithoutTunnelHandle},
        {"later stop retries cleanup-required", laterStopRetriesCleanupRequiredAndReleases},
        {
            "fail-closed protection state",
            protectionCannotDisableWithoutDisconnectedStatus,
        },
        {
            "stale failed connect still releases",
            staleFailureStatusStillAllowsExplicitRelease,
        },
        {
            "non-clean release is retryable",
            nonCleanReleaseResultPreservesProtectionUntilRetry,
        },
        {
            "exact health binding",
            healthRequiresExactActiveBinding,
        },
        {"unavailable health bounded grace without positive proof", unavailableHealthHasBoundedGraceWithoutInventingTunnelProof},
        {"busy service keeps its session longer than a missing one", busyServiceKeepsItsSessionLongerThanAMissingOne},
        {"refused reserve read is not a verdict about the reserve", refusedReserveReadIsNotAVerdictAboutTheReserve},
        {"agent outage stays read-only and explicit Stop wins", agentServiceOutageNeverSynthesizesStopAndFreshProofRestoresTheSession},
        {"an outage takes back the primary that kept its older version", outageTakesBackThePrimaryThatKeptItsOlderVersion},
        {"an outage retires unanswered reserve requests", outageRetiresUnansweredReserveRequests},
        {"retained session outage reconciles outside cold scope", retainedSessionOutageReconcilesOutsideColdScope},
        {"repeated read-only adoption preserves health deadline and handle",
            repeatedReadOnlyAdoptionPreservesTheOriginalHealthDeadlineAndHandle},
        {"fresh health after repeated adoption recovers and resets grace",
            freshHealthAfterRepeatedAdoptionRecoversAndStartsANewGrace},
        {"explicit Stop wins during and after repeated read-only health recovery",
            explicitStopWinsDuringRepeatedReadOnlyHealthRecovery},
        {"only authenticated generation change renews read-only health recovery",
            onlyAnAuthenticatedGenerationChangeRenewsReadOnlyHealthRecovery},
        {"different service selection has its own health deadline and handle",
            aDifferentServiceSelectionStartsItsOwnHealthDeadlineAndHandle},
        {"fresh explicit Connect starts a new health grace for the same selection",
            aFreshExplicitConnectStartsANewHealthGraceForTheSameSelection},
        {"nonpositive health cannot renew or escalate read-only service recovery",
            nonpositiveHealthCannotRenewOrEscalateReadOnlyServiceRecovery},
        {"lost health reply does not mask authenticated native failure",
            lostHealthReplyDoesNotMaskAuthenticatedNativeFailure},
        {"fixed native engine exit category", engineExitCategorySurvivesGenericSessionFailure},
        {"egress diagnostics preserve native evidence", egressProbeFailurePassesThroughTheActualBridgeWithoutTelemetryGrace},
        {"reserve missing telemetry preserves owned instance only within grace", reserveTelemetryLossDoesNotEraseItsOwnedInstance},
        {"physical release failure", rejectedReleasePreservesProtectionAndError},
        {"physical release ambiguity", ambiguousReleaseReusesExactOperation},
        {"pending release before reconnect", pendingReleaseMustResolveBeforeReconnect},
        {"service-owned cleanup retains primary", serviceOwnedCleanupRetainsPrimaryAndClearsStandbyWithoutNativeCalls},
        {"service-owned release enables fresh connect", serviceOwnedReleaseClearsPrimaryAndAllowsFreshExplicitConnect},
        {"service-owned cleanup refuses unresolved receipts", serviceOwnedCleanupRefusesUnresolvedGuiReceipts},
        {"explicit owner release retires every ambiguous receipt without native replay",
            explicitOwnerReleaseRetiresEveryAmbiguousReceiptWithoutNativeReplay},
        {"protected disconnect retires ambiguous Connect without release and permits replacement",
            protectedDisconnectRetiresAmbiguousConnectWithoutReleaseAndAllowsReplacement},
        {"excluded pending Connect is retired without replay", excludedPendingConnectIsRetiredWithoutReplay},
        {"explicit owner release rejects malformed or unproven snapshots",
            explicitOwnerReleaseRejectsUnprovenOrMalformedSnapshots},
        {"NoBlocking owner release permits deferred optional observation",
            noBlockingExplicitOwnerReleaseAllowsDeferredOptionalObservation},
        {"live service session adoption exact binding", liveServiceSessionAdoptionRequiresExactBindingWithoutNativeCalls},
        {"explicit connect retries returned service cleanup", explicitConnectRetriesCleanupDebtAfterServiceReturns},
        {"background Stop permits VLESS Hy2 fast failover", successfulBackgroundStopDoesNotAddCleanupBarrierToFastFailover},
        {"unsupported release fail closed", unsupportedClientCannotClaimReleasedProtection},
        {"inverse policy capability admission", inversePolicyRequiresAgentCapabilityBeforeConnect},
        {"application policy capability and candidate enforcement", applicationPolicyRequiresCapabilityAndRefusesEveryUnsupportedCandidate},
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
