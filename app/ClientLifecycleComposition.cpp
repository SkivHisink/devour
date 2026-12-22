#include "app/ClientLifecycleComposition.h"
#include "client_runtime/RuntimeOwnedStores.h"
#include "profile/ClientStoragePaths.h"

#include "app/ClientAccounts.h"
#include "app/KeyPoolController.h"
#include "client/WindowsDpapiSelfHostedKeyStore.h"
#include "app/SplitTunnelSettings.h"
#include "app/ClientBootstrapConfiguration.h"
#include "app/ConfiguredClientLifecycleRuntime.h"

#ifndef _WIN32
#error "ClientLifecycleComposition.cpp is the Windows platform composition"
#endif

#include "agent/Hysteria2ClientConfig.h"
#include "agent/XrayRealityClientConfig.h"
#include "agent/windows/WindowsAmneziaWireGuardRuntime.h"
#include "agent/windows/WindowsHysteria2Runtime.h"
#include "agent/windows/WindowsNamedPipeAgent.h"
#include "agent/windows/WindowsOpenVpnRuntime.h"
#include "agent/windows/WindowsPrivateReceipt.h"
#include "agent/windows/WindowsXrayRealityRuntime.h"
#include "agent/windows/WindowsUserspaceRuntimeSupport.h"
#include "client/AccessKey.h"
#include "diagnostics/DiagnosticLog.h"
#include "diagnostics/DiagnosticSpan.h"
#include "client/WindowsDpapiCatalogRefreshStateStore.h"
#include "client/WindowsDpapiClientControlOperationJournal.h"
#include "client/WindowsDpapiDeviceCredentialStore.h"
#include "client/WindowsDpapiPendingEnrollmentStore.h"
#include "client/WindowsDpapiPendingPairingStore.h"
#include "failover/WindowsDpapiFailoverStateStore.h"
#include "failover/IMultiTunnelAgent.h"
#include "failover/windows/WindowsFailoverControllerLease.h"
#include "failover/windows/WindowsFailoverSessionTime.h"
#include "failover/windows/WindowsNetworkScope.h"
#include "profile/WindowsDpapiManifestVersionStore.h"

#include <QDebug>

#include <algorithm>
#include <atomic>
#include <chrono>
#include <filesystem>
#include <memory>
#include <mutex>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace devour::app {

namespace {

[[nodiscard]] std::unique_ptr<agent::ILocalAgentClient>
makeAgentClient(const bool lanOnly = false, const bool liveRoutingRules = false,
    const bool liveApplicationPolicy = false)
{
    if constexpr (!bootstrap::WindowsAgentIpcConfigured) {
        return std::make_unique<agent::UnavailableLocalAgentClient>();
    }
    return std::make_unique<agent::WindowsNamedPipeAgentClient>(
        agent::WindowsNamedPipeClientConfiguration{
            .pipeName = std::wstring(
                bootstrap::WindowsAgentPipeName) + (lanOnly ? L"-lan" : L""),
            .expectedServerSid = std::wstring(
                bootstrap::WindowsAgentExpectedSid),
            .expectedServerImageSha256 = std::string(
                bootstrap::WindowsAgentExpectedSha256),
            .connectTimeout = std::chrono::seconds(5),
            .requestTimeout = std::chrono::seconds(10),
            .nativeConnectTimeout = agent::LocalAgentNativeConnectBudget,
            .nativeCleanupTimeout = agent::LocalAgentNativeCleanupBudget,
            .enableEgressProof = !lanOnly,
            .enableNameRulesDnsState = !lanOnly,
            .enableInverseSplitTunnel = !lanOnly,
            .enableApplicationSplitTunnel = !lanOnly,
            .enableLiveRoutingRulesNegotiation = !lanOnly && liveRoutingRules,
            .enableLiveApplicationPolicyNegotiation = !lanOnly && liveApplicationPolicy,
        });
}

// Full-tunnel intent is reconciled by an explicit authenticated preference
// update, never by relaxing Connect's retained-policy/idempotency binding.
agent::LocalAgentResult reconcileNoIntentSplitPolicy(agent::ILocalAgentClient& client,
    const std::uint64_t operation)
{
    diagnostics::DiagnosticSpan span(diagnostics::SpanPhase::NoIntentPreflight);
    diagnostics::record(diagnostics::Event::RecoveryStarted, {{diagnostics::Field::Operation, operation}});
    agent::LocalAgentResult result{agent::LocalAgentError::Unavailable};
    try { result = client.setSplitTunnelPolicy({}); } catch (...) { }
    diagnostics::record(diagnostics::Event::RecoveryResult, {
        {diagnostics::Field::Operation, operation},
        {diagnostics::Field::AgentError, static_cast<std::uint64_t>(result.error)},
        {diagnostics::Field::Success, result.succeeded()},
    });
    // CapabilityUnavailable can also wrap typed protection unavailability;
    // it is not proof of an old service without retained native protection.
    return result;
}

class OwnedLocalAgentVpnAgent final
    : public failover::IVpnAgent,
      public failover::IMultiTunnelAgent,
      public agent::ILocalAgentSessionControl {
public:
    OwnedLocalAgentVpnAgent(
        agent::LocalAgentVpnProfileBinding profile,
        std::unique_ptr<agent::ILocalAgentClient> client,
        std::shared_ptr<SplitTunnelSettings> splitTunnel)
        : client_(std::move(client))
        , bridge_(std::move(profile), *client_, operationIds_)
        , splitTunnel_(std::move(splitTunnel))
    {
    }

    void enableKillSwitch() override
    {
        bridge_.enableKillSwitch();
    }

    void disableKillSwitch() override
    {
        bridge_.disableKillSwitch();
    }

    [[nodiscard]] bool isKillSwitchEnabled() const override
    {
        return bridge_.isKillSwitchEnabled();
    }

    [[nodiscard]] failover::AgentConnectResult connect(
        const failover::Candidate& candidate) override
    {
        // Freeze this user's policy into the authenticated Connect mutation.
        // An old standalone SetPolicy ACK is not proof of session ownership.
        const auto cancellationEpoch = cancellationEpoch_.load(std::memory_order_acquire);
        const auto snapshot = splitPolicySnapshot();
        if (const auto error = bindSplitPolicy(snapshot, true); !error.empty())
            return failover::AgentConnectResult::failure(error);
        const auto connectSequence = bridge_.acceptedConnectSequence();
        auto result = bridge_.connect(candidate);
        if (result.errorCode == "split_policy_recovery_required" && noIntentReleaseAllowed(snapshot)) {
            if (const auto error = recoverNoIntentSplitPolicy(snapshot, cancellationEpoch); !error.empty())
                return failover::AgentConnectResult::failure(error);
            result = bridge_.connect(candidate);
        }
        if (result.connected && splitTunnel_ && bridge_.acceptedConnectSequence() != connectSequence &&
            bridge_.lastAcceptedConnectUsedBoundPolicy())
            splitTunnel_->noteConnectedPolicy(snapshot.policy);
        return result;
    }

    void disconnect() override
    {
        bridge_.disconnect();
    }

    [[nodiscard]] failover::HealthSnapshot health() override
    {
        return bridge_.health();
    }

    [[nodiscard]] bool adoptServiceOwnedCleanup(const bool retainPrimary, const bool protectedState) override
    { return bridge_.adoptServiceOwnedCleanup(retainPrimary, protectedState); }

    [[nodiscard]] bool adoptExplicitOwnerRelease(const agent::ProtectionSnapshot& released) override
    { return bridge_.adoptExplicitOwnerRelease(released); }
    [[nodiscard]] bool adoptProtectedDisconnect(const agent::ProtectionSnapshot& disconnected) override
    { return bridge_.adoptProtectedDisconnect(disconnected); }

    void setReconnectAuthority(std::optional<agent::protection::Generation> authority) noexcept override
    { bridge_.setReconnectAuthority(std::move(authority)); }
    void retireExcludedPendingConnect(const std::unordered_set<std::string>& eligible) override
    { bridge_.retireExcludedPendingConnect(eligible); }
    [[nodiscard]] std::uint64_t acceptedConnectSequence() const noexcept override
    { return bridge_.acceptedConnectSequence(); }
    [[nodiscard]] std::uint64_t activeConnectSequence(const failover::TunnelHandle handle) const noexcept override
    { return bridge_.activeConnectSequence(handle); }
    [[nodiscard]] bool activeSplitPolicyCurrent(const failover::TunnelHandle handle) const override
    {
        const auto snapshot = splitPolicySnapshot();
        return (snapshot.validationError.empty() || noIntentReleaseAllowed(snapshot)) &&
            bridge_.activeSplitPolicyMatches(handle, snapshot.policy);
    }
    void retryRetiredConnectCleanup() override { bridge_.retryRetiredConnectCleanup(); }

    [[nodiscard]] bool advanceProfile(const agent::LocalAgentVpnProfileBinding& profile) noexcept override
    { return bridge_.advanceProfile(profile); }

    void cancelPendingConnect() noexcept override
    {
        cancellationEpoch_.fetch_add(1U, std::memory_order_acq_rel);
        bridge_.cancelPendingConnect();
    }

    [[nodiscard]] bool adoptServiceSession(const agent::LocalAgentSessionResult& result,
        const std::vector<failover::Candidate>& candidates) override
    { return bridge_.adoptServiceSession(result, candidates); }

    [[nodiscard]] bool adoptServiceSession(const agent::LocalAgentSessionResult& result,
        const std::vector<failover::Candidate>& candidates,
        std::optional<agent::protection::Generation> generation) override
    { return bridge_.adoptServiceSession(result, candidates, std::move(generation)); }

    [[nodiscard]] failover::TunnelAgentCapabilities capabilities() const override
    {
        return bridge_.capabilities();
    }

    [[nodiscard]] failover::CandidatePreference candidatePreference(
        const failover::Candidate& candidate) const override
    {
        return bridge_.candidatePreference(candidate,
            splitPolicySnapshot().policy.applicationsMode != agent::SplitTunnelMode::Off);
    }

    [[nodiscard]] failover::TunnelPrepareResult prepare(
        const failover::Candidate& candidate) override
    {
        return prepareWithPolicy(candidate, false);
    }

    [[nodiscard]] failover::TunnelPrepareResult prepareForRecovery(
        const failover::Candidate& candidate) override
    {
        return prepareWithPolicy(candidate, true);
    }

    [[nodiscard]] failover::StandbySupportStatus standbySupport(
        const failover::Candidate& candidate) const override
    {
        return bridge_.standbySupport(candidate);
    }

    [[nodiscard]] failover::ServiceStandbyDiscovery discoverServiceStandby() override
    {
        return bridge_.discoverServiceStandby();
    }

    [[nodiscard]] failover::TunnelPrepareResult prepareStandby(
        const failover::Candidate& candidate) override
    {
        if (const auto error = bindSplitPolicy(splitPolicySnapshot(), false); !error.empty())
            return failover::TunnelPrepareResult::failure(error);
        return bridge_.prepareStandby(candidate);
    }

    [[nodiscard]] failover::TunnelPromotionResult promoteStandby(
        const failover::TunnelHandle expectedActiveHandle,
        const failover::TunnelHandle reserveHandle) override
    {
        return bridge_.promoteStandby(expectedActiveHandle, reserveHandle);
    }

    [[nodiscard]] bool activate(
        const failover::TunnelHandle handle) override
    {
        return bridge_.activate(handle);
    }

    [[nodiscard]] std::optional<bool> tryActivateLocally(
        const failover::TunnelHandle handle) override
    {
        return bridge_.tryActivateLocally(handle);
    }

    void drain(const failover::TunnelHandle handle) override
    {
        bridge_.drain(handle);
    }

    void destroy(const failover::TunnelHandle handle) override
    {
        bridge_.destroy(handle);
    }

    [[nodiscard]] bool destroyForRecovery(const failover::TunnelHandle handle) override
    {
        return bridge_.destroyForRecovery(handle);
    }

    [[nodiscard]] bool dropStandby(
        const failover::TunnelHandle handle) override
    {
        return bridge_.dropStandby(handle);
    }

    [[nodiscard]] failover::HealthSnapshot health(
        const failover::TunnelHandle handle) override
    {
        return bridge_.health(handle);
    }

    [[nodiscard]] failover::PathState pathState(
        const failover::TunnelHandle handle) const override
    {
        return bridge_.pathState(handle);
    }

    void requestStandbyEgressProof(const failover::TunnelHandle handle) override
    {
        bridge_.requestStandbyEgressProof(handle);
    }

    [[nodiscard]] std::vector<failover::TunnelDescriptor>
    tunnels() const override
    {
        return bridge_.tunnels();
    }

    [[nodiscard]] std::optional<failover::TunnelHandle>
    activeTunnel() const override
    {
        return bridge_.activeTunnel();
    }

private:
    [[nodiscard]] SplitTunnelSettings::Snapshot splitPolicySnapshot() const
    {
        return splitTunnel_ ? splitTunnel_->snapshot() : SplitTunnelSettings::Snapshot{};
    }

    [[nodiscard]] failover::TunnelPrepareResult prepareWithPolicy(
        const failover::Candidate& candidate, const bool recovery)
    {
        const bool primary = recovery || !bridge_.activeTunnel().has_value();
        const auto cancellationEpoch = cancellationEpoch_.load(std::memory_order_acquire);
        const auto snapshot = splitPolicySnapshot();
        if (const auto error = bindSplitPolicy(snapshot, primary); !error.empty())
            return failover::TunnelPrepareResult::failure(error);
        const auto connectSequence = bridge_.acceptedConnectSequence();
        const auto prepareCandidate = [&] {
            return recovery ? bridge_.prepareForRecovery(candidate) : bridge_.prepare(candidate);
        };
        auto result = prepareCandidate();
        if (primary && result.errorCode == "split_policy_recovery_required" && noIntentReleaseAllowed(snapshot)) {
            const auto limit = recovery ? diagnostics::SpanClock::now() + std::chrono::seconds(2)
                : (diagnostics::SpanClock::time_point::max)();
            const auto repair = [&] {
                const diagnostics::RequestDeadlineScope deadline(limit);
                return recoverNoIntentSplitPolicy(snapshot, cancellationEpoch);
            };
            if (auto error = repair(); !error.empty()) return failover::TunnelPrepareResult::failure(std::move(error));
            result = prepareCandidate();
        }
        if (primary && result.prepared() && splitTunnel_ && bridge_.acceptedConnectSequence() != connectSequence &&
            bridge_.lastAcceptedConnectUsedBoundPolicy())
            splitTunnel_->noteConnectedPolicy(snapshot.policy);
        return result;
    }

    [[nodiscard]] static bool noIntentReleaseAllowed(const SplitTunnelSettings::Snapshot& snapshot)
    {
        return snapshot.noIntentReleaseAllowed && snapshot.policy == agent::SplitTunnelPolicy{} &&
            (snapshot.validationError.empty() || snapshot.validationError == "admission" ||
                snapshot.validationError == "capability");
    }

    [[nodiscard]] std::string recoverNoIntentSplitPolicy(const SplitTunnelSettings::Snapshot& expected,
        const std::uint64_t cancellationEpoch)
    {
        const auto currentIntentMatches = [&] {
            const auto current = splitPolicySnapshot();
            return current.policy == expected.policy && current.validationError == expected.validationError &&
                current.noIntentReleaseAllowed == expected.noIntentReleaseAllowed && noIntentReleaseAllowed(current);
        };
        if (cancellationEpoch_.load(std::memory_order_acquire) != cancellationEpoch) return "cancelled";
        if (!currentIntentMatches()) return "split_policy_invalid";
        // Only the service's typed, current, exact-principal retained-policy
        // refusal authorizes one explicit Off and one primary retry. A restart
        // or concurrent edit is checked again by the next Connect; no cached
        // acknowledgement, generic Rejected or transport error authorizes it.
        if (!reconcileNoIntentSplitPolicy(*client_, 751U).succeeded()) return "split_policy_update_failed";
        // This RPC may pump GUI events too. A newly enabled/pending policy
        // must prevent the primary retry from connecting the old Off snapshot.
        if (cancellationEpoch_.load(std::memory_order_acquire) != cancellationEpoch) return "cancelled";
        return currentIntentMatches() ? std::string{} : "split_policy_invalid";
    }

    [[nodiscard]] std::string bindSplitPolicy(const SplitTunnelSettings::Snapshot& snapshot, const bool primary)
    {
        if (noIntentReleaseAllowed(snapshot)) {
            // The primary Connect validates its Off binding under the service
            // authority before effects. Reserve preparation keeps its strict
            // existing admission path and never enters typed recovery.
            if (!primary) {
                const auto result = reconcileNoIntentSplitPolicy(*client_, 751U);
                if (!result.succeeded()) return "split_policy_update_failed";
            }
        } else if (!snapshot.validationError.empty()) {
            return "split_policy_invalid";
        }
        return bridge_.setConnectionSplitTunnelPolicy(snapshot.policy) ? std::string{} : "split_policy_invalid";
    }

    std::unique_ptr<agent::ILocalAgentClient> client_;
    client::OpenSslRequestIdGenerator operationIds_;
    agent::LocalAgentVpnAgent bridge_;
    std::shared_ptr<SplitTunnelSettings> splitTunnel_;
    std::atomic<std::uint64_t> cancellationEpoch_{0U};
};

[[nodiscard]] std::filesystem::path clientRootDirectory()
{
    const auto status = windowsClientStorageRootStatus();
    if (status.rootDirectory.empty()) {
        diagnostics::record(diagnostics::Event::RuntimeFailure, {
            {diagnostics::Field::Operation, 730U},
            {diagnostics::Field::Error, static_cast<std::uint64_t>(status.refusalReason)},
            {diagnostics::Field::SystemError, static_cast<std::uint64_t>(status.nativeError)},
        });
        qWarning("client storage root refused: reason=%u native=%u",
            static_cast<unsigned>(status.refusalReason),
            static_cast<unsigned>(status.nativeError));
    }
    return status.rootDirectory;
}

[[nodiscard]] std::unique_ptr<IClientLifecycleRuntime> makeRuntime(
    const std::filesystem::path& rootDirectory, const std::string& accountScope = {},
    const std::shared_ptr<client_runtime::RuntimeStorageOwnership>& owner = {})
{
    auto profileVersionStore = std::make_shared<
        profile::WindowsDpapiManifestVersionStore>(
        rootDirectory / "versions");
    auto catalogVersionStore = std::make_shared<
        profile::WindowsDpapiManifestVersionStore>(
        rootDirectory / "catalog-versions");

    ConfiguredClientLifecycleDependencies dependencies;
    dependencies.rootDirectory = rootDirectory;
    dependencies.accountScope = accountScope;
    dependencies.agentClient = makeAgentClient();
    dependencies.requireAgentEncryptionIdentity =
        bootstrap::WindowsAgentIpcConfigured;
    dependencies.credentialStore = std::make_unique<
        client::WindowsDpapiDeviceCredentialStore>(
        rootDirectory / "credentials");
    dependencies.pendingEnrollmentStore = std::make_unique<
        client::WindowsDpapiPendingEnrollmentStore>(
        rootDirectory / "pending");
    dependencies.pendingPairingStore = std::make_unique<
        client::WindowsDpapiPendingPairingStore>(
        rootDirectory / "pairing-pending");
    dependencies.controlOperationJournal = std::make_unique<
        client::WindowsDpapiClientControlOperationJournal>(
        rootDirectory / "control-operations");
    dependencies.profileVersionStore = profileVersionStore;
    dependencies.profileVersionReset = profileVersionStore;
    dependencies.catalogVersionStore =
        std::move(catalogVersionStore);
    dependencies.policyVersionStore = std::make_shared<
        profile::WindowsDpapiManifestVersionStore>(rootDirectory / "policy-versions");
    dependencies.catalogRefreshStateStore = std::make_unique<
        client::WindowsDpapiCatalogRefreshStateStore>(
        rootDirectory / "catalog-schedule",
        std::string(bootstrap::CatalogStateId));
    if(owner) {
        using namespace client_runtime;
        auto profilePorts=runtimeOwnedVersionStore(owner,profileVersionStore,profileVersionStore);
        dependencies.profileVersionStore=std::move(profilePorts.store);
        dependencies.profileVersionReset=std::move(profilePorts.reset);
        dependencies.catalogVersionStore=runtimeOwnedVersionStore(owner,dependencies.catalogVersionStore).store;
        dependencies.policyVersionStore=runtimeOwnedVersionStore(owner,dependencies.policyVersionStore).store;
        dependencies.credentialStore=runtimeOwnedCredentialStore(owner,std::move(dependencies.credentialStore));
        dependencies.pendingEnrollmentStore=runtimeOwnedPendingEnrollmentStore(owner,std::move(dependencies.pendingEnrollmentStore));
        dependencies.pendingPairingStore=runtimeOwnedPendingPairingStore(owner,std::move(dependencies.pendingPairingStore));
        dependencies.controlOperationJournal=runtimeOwnedControlJournal(owner,std::move(dependencies.controlOperationJournal));
        dependencies.catalogRefreshStateStore=runtimeOwnedScheduleStore(owner,std::move(dependencies.catalogRefreshStateStore));
        dependencies.storageMutationAdmission=owner->admission(RuntimeStorageFamily::Stage);
        dependencies.diagnosticStorageMutationAdmission=owner->admission(RuntimeStorageFamily::Diagnostic);
    }
    return makeConfiguredClientLifecycleRuntime(
        std::move(dependencies));
}

} // namespace

WindowsClientStorageRootStatus windowsClientStorageRootStatus()
{
    static std::mutex mutex;
    static std::optional<WindowsClientStorageRootStatus> successful;
    const std::lock_guard lock(mutex);
    if(successful)return *successful;
    const auto status = [] {
        const auto local = agent::resolveWindowsLocalAppDataStorageRoot();
        if (!local.held) {
            return WindowsClientStorageRootStatus{
                .refusalReason = local.refusalReason,
                .nativeError = local.nativeError};
        }
        const auto root = profile::storage::clientRootFromAppLocalData(
            local.path / profile::storage::ClientOrganization /
            profile::storage::ClientApplication);
        const auto admitted = agent::admitWindowsStateStoragePath(root);
        if (admitted.route != agent::WindowsStateStorageRoute::CurrentUser) {
            return WindowsClientStorageRootStatus{
                .refusalReason = admitted.refusalReason ? admitted.refusalReason : 3U,
                .nativeError = admitted.nativeError ? admitted.nativeError : 5U}; // ERROR_ACCESS_DENIED
        }
        // Admission itself retains the exact canonical KnownFolder authority.
        return WindowsClientStorageRootStatus{root, admitted.held};
    }();
    if(!status.rootDirectory.empty()&&status.held)successful=status;
    return status;
}

ClientLifecycleRuntimeFactory makeClientLifecycleRuntimeFactory()
{
    if constexpr (!bootstrap::ClientLifecycleConfigured) {
        return {};
    }

    const std::filesystem::path rootDirectory =
        clientRootDirectory();
    return [rootDirectory]() -> std::unique_ptr<IClientLifecycleRuntime> {
        const auto root = rootDirectory.empty()
            ? windowsClientStorageRootStatus().rootDirectory : rootDirectory;
        if(root.empty())throw ClientStorageUnavailable();
        // A transient initial failure can recover before this factory is
        // created or on a later invocation. In both cases reopen the index,
        // so the saved UUID selection never falls back to the root slot.
        auto accounts=std::make_shared<ClientAccounts>(root);
        if(!accounts->indexReadable())throw ClientStorageUnavailable();
        return makeRuntime(accounts->activeDirectory(),accounts->activeId());
    };
}

std::shared_ptr<ClientAccounts> makeClientAccounts()
{
    if constexpr (!bootstrap::ClientLifecycleConfigured) {
        return {};
    }
    const std::filesystem::path rootDirectory = clientRootDirectory();
    if (rootDirectory.empty()) {
        return {};
    }
    return std::make_shared<ClientAccounts>(rootDirectory);
}

std::shared_ptr<ClientAccounts> makeClientAccounts(std::shared_ptr<client_runtime::RuntimeStorageOwnership> owner)
{
    if(!owner)return {};
    std::shared_ptr<ClientAccounts> accounts;
    if(!owner->runMutation(client_runtime::RuntimeStorageFamily::Account,[&] {
        accounts=std::make_shared<ClientAccounts>(owner->identity().rootDirectory,
            owner->admission(client_runtime::RuntimeStorageFamily::Account));
    }))return {};
    return accounts;
}

ClientLifecycleRuntimeFactory makeClientLifecycleRuntimeFactory(
    std::shared_ptr<ClientAccounts> accounts)
{
    if (!accounts) {
        return makeClientLifecycleRuntimeFactory();
    }
    if constexpr (!bootstrap::ClientLifecycleConfigured) {
        return {};
    }
    return [accounts = std::move(accounts)] {
        return makeRuntime(accounts->activeDirectory(), accounts->activeId());
    };
}

ClientLifecycleRuntimeFactory makeClientLifecycleRuntimeFactory(std::shared_ptr<ClientAccounts> accounts,
    std::shared_ptr<client_runtime::RuntimeStorageOwnership> owner)
{
    if constexpr(!bootstrap::ClientLifecycleConfigured)return {};
    if(!accounts || !owner)return {};
    return [accounts=std::move(accounts),owner=std::move(owner)] {
        if(!owner->runMutation(client_runtime::RuntimeStorageFamily::Stage,[] {}) || !accounts->indexReadable())
            throw ClientStorageUnavailable();
        // The concrete adapters guard later writes. Native capability/API
        // discovery is deliberately outside the short storage critical section.
        return makeRuntime(accounts->activeDirectory(),accounts->activeId(),owner);
    };
}

LocalAgentVpnAgentFactory makeLocalAgentVpnAgentFactory()
{
    return makeLocalAgentVpnAgentFactory(nullptr);
}

KeyPoolControllerOptions makeKeyPoolControllerOptions()
{ return makeKeyPoolControllerOptions(nullptr); }

KeyPoolControllerOptions makeKeyPoolControllerOptions(std::shared_ptr<client_runtime::RuntimeStorageOwnership> owner)
{
    const auto root = owner?WindowsClientStorageRootStatus{owner->identity().rootDirectory,owner->identity().held}:
        windowsClientStorageRootStatus();
    if (root.rootDirectory.empty() || !root.held) return {};
    auto store = std::make_shared<client::WindowsDpapiSelfHostedKeyStore>(
        root.rootDirectory / "key-pool", "06a18d46-345e-4513-8e8d-868460e9185c");
    return {
        .load = [store, owner, held = root.held]() {
            client::SelfHostedKeyStoreLoad result{.error=client::SelfHostedKeyStoreError::LockFailure};
            if(owner) {
                if(!owner->runMutation(client_runtime::RuntimeStorageFamily::KeyPool,[&]{result=store->load();}))
                    return KeyPoolStorageLoad{};
            } else result=store->load();
            if(owner && result.error==client::SelfHostedKeyStoreError::UnprotectFailure)owner->protectionUnavailable();
            return KeyPoolStorageLoad{std::move(result.catalog),
                result.error == client::SelfHostedKeyStoreError::NotFound};
        },
        .mutate = [store, owner, held = root.held](const KeyPoolMutation& operation) {
            client::SelfHostedKeyStoreLoad result{.error=client::SelfHostedKeyStoreError::LockFailure};
            if(owner) {
                if(!owner->runMutation(client_runtime::RuntimeStorageFamily::KeyPool,[&]{result=store->mutate(operation);}))
                    return KeyPoolStorageLoad{};
            } else result=store->mutate(operation);
            return KeyPoolStorageLoad{std::move(result.catalog), false,
                result.error == client::SelfHostedKeyStoreError::MutationRejected};
        },
        .clientFactory = [] { return makeAgentClient(); },
        .ownLocalNetworkStorageRoot = root.rootDirectory / "key-pool" / "own-lan",
        .ownLocalNetworkStorageMutationAdmission = owner?owner->admission(client_runtime::RuntimeStorageFamily::Room):
            client_runtime::RuntimeStorageAdmission{},
    };
}

LocalAgentVpnAgentFactory makeLocalAgentVpnAgentFactory(
    std::shared_ptr<SplitTunnelSettings> splitTunnel)
{
    if constexpr (!bootstrap::WindowsAgentIpcConfigured) {
        return {};
    }
    return [splitTunnel = std::move(splitTunnel)](agent::LocalAgentVpnProfileBinding profile) {
        return makeLocalAgentVpnAgentForClient(std::move(profile), makeAgentClient(), splitTunnel);
    };
}

std::unique_ptr<failover::IVpnAgent> makeLocalAgentVpnAgentForClient(
    agent::LocalAgentVpnProfileBinding profile, std::unique_ptr<agent::ILocalAgentClient> client,
    std::shared_ptr<SplitTunnelSettings> splitTunnel)
{
    if (!client) return {};
    return std::make_unique<OwnedLocalAgentVpnAgent>(std::move(profile), std::move(client), std::move(splitTunnel));
}

std::function<std::unique_ptr<agent::ILocalAgentClient>()>
makeOpenVpnLanClientFactory()
{
    if constexpr (!bootstrap::WindowsAgentIpcConfigured) {
        return {};
    }
    return [] { return makeAgentClient(true); };
}

std::function<std::unique_ptr<agent::ILocalAgentClient>()>
makeTrafficJournalClientFactory()
{
    if constexpr (!bootstrap::WindowsAgentIpcConfigured) {
        return {};
    }
    return [] { return makeAgentClient(false, true); };
}

std::function<agent::LocalAgentResult(const agent::SplitTunnelPolicy&)>
makeSplitTunnelPolicyAdmission(std::shared_ptr<agent::ILocalAgentClient> client)
{
    if (!client) client = makeAgentClient();
    return [client = std::move(client), guardedPolicyAdmitted = false, applicationsAdmitted = false](
               const agent::SplitTunnelPolicy& policy) mutable -> agent::LocalAgentResult {
        if (!agent::isValidSplitTunnelPolicy(policy))
            return {agent::LocalAgentError::InvalidRequest};
        const bool guardedPolicy = policy.mode == agent::SplitTunnelMode::Include ||
            policy.applicationsMode != agent::SplitTunnelMode::Off || policy.routingRulesEnabled;
        if (policy == agent::SplitTunnelPolicy{} && !guardedPolicyAdmitted)
            return reconcileNoIntentSplitPolicy(*client, 750U);
        if (!guardedPolicy && !guardedPolicyAdmitted)
            return client->setSplitTunnelPolicy(policy);
        if (policy.mode == agent::SplitTunnelMode::Exclude && policy.applicationsMode == agent::SplitTunnelMode::Off &&
            !applicationsAdmitted)
            return {agent::LocalAgentError::Rejected};
        const auto result = client->setSplitTunnelPolicy(policy);
        if (result.succeeded()) {
            guardedPolicyAdmitted = guardedPolicy;
            applicationsAdmitted = policy.applicationsMode != agent::SplitTunnelMode::Off;
        }
        else if (guardedPolicy &&
            result.error != agent::LocalAgentError::CapabilityUnavailable &&
            result.error != agent::LocalAgentError::ProtocolVersionMismatch &&
            result.error != agent::LocalAgentError::InvalidRequest &&
            result.error != agent::LocalAgentError::AuthenticationRequired)
            // A lost reply or failed native stage may follow durable protection.
            // Keep the explicit Off repair path available to this GUI process.
        {
            guardedPolicyAdmitted = true;
            applicationsAdmitted = applicationsAdmitted || policy.applicationsMode != agent::SplitTunnelMode::Off;
        }
        return result;
    };
}

agent::LocalAgentCapabilities readApplicationRoutingCapabilities()
{
    return makeAgentClient(false, false, true)->capabilities();
}

std::function<std::unique_ptr<agent::ILocalAgentClient>()>
makeSessionControlClientFactory()
{
    if constexpr (!bootstrap::WindowsAgentIpcConfigured) {
        return {};
    }
    return [] {
        // Three bounded requests: disconnect, release and final status. No
        // retry/ambiguous-success loop is admitted by this control transport.
        return std::make_unique<agent::WindowsNamedPipeAgentClient>(
            agent::WindowsNamedPipeClientConfiguration{
                .pipeName = std::wstring(bootstrap::WindowsAgentPipeName),
                .expectedServerSid = std::wstring(bootstrap::WindowsAgentExpectedSid),
                .expectedServerImageSha256 = std::string(bootstrap::WindowsAgentExpectedSha256),
                .connectTimeout = std::chrono::seconds(3),
                .requestTimeout = std::chrono::seconds(5),
                .nativeConnectTimeout = agent::LocalAgentNativeConnectBudget,
                .nativeCleanupTimeout = agent::LocalAgentDirectDisconnectBudget,
            });
    };
}

std::vector<std::array<std::uint8_t, 16>> windowsOwnedAdapterGuids()
{
    std::vector<std::array<std::uint8_t, 16>> owned;
    owned.reserve(agent::MaximumWireGuardAdapterSlots + 8U);
    // The pinned WireGuard identity is used byte for byte as the native GUID
    // the service hands WireGuardCreateAdapter.
    if (const auto adapterId = failover::parseCanonicalNetworkGuid(
            bootstrap::WindowsAgentAdapterGuid)) {
        for (std::size_t slot = 0U;
             slot < agent::MaximumWireGuardAdapterSlots;
             ++slot) {
            owned.push_back(agent::wireGuardTunnelSlotGuid(*adapterId, slot));
        }
    }
    // Fixed identities the service derives from its tunnel names, before the
    // first connection creates the adapter.
    for (const auto serviceName : {
             agent::WindowsAmneziaWireGuardServiceName,
             agent::WindowsAmneziaWireGuardReserveServiceName}) {
        if (const auto guid = agent::windowsAmneziaWireGuardAdapterGuid(
                serviceName)) {
            owned.push_back(*guid);
        }
    }
    for (const auto engine : {agent::ProtocolEngineKind::Hysteria2, agent::ProtocolEngineKind::XrayReality}) {
        for (const auto slot : {agent::WindowsUserspaceSlot::Primary, agent::WindowsUserspaceSlot::Reserve}) {
            owned.push_back(agent::windowsUserspaceSlotIdentity(engine, slot).adapterGuid);
        }
    }
    // Persistent OpenVPN interfaces are installer-assigned, not derived from
    // the WireGuard slot seed.
    for (const auto alias : {L"DevourOpenVPN", L"DevourOpenVPNLAN"}) {
        if (const auto guid = agent::windowsOpenVpnAdapterGuid(alias)) {
            owned.push_back(*guid);
        }
    }
    return owned;
}

FailoverPersistenceRuntimeFactory
makeFailoverPersistenceRuntimeFactory()
{ return makeFailoverPersistenceRuntimeFactory(nullptr); }

FailoverPersistenceRuntimeFactory makeFailoverPersistenceRuntimeFactory(
    std::shared_ptr<client_runtime::RuntimeStorageOwnership> owner)
{
    if constexpr (!bootstrap::WindowsAgentIpcConfigured) {
        return {};
    }

    const auto adapterId = failover::parseCanonicalNetworkGuid(
        bootstrap::WindowsAgentAdapterGuid);
    const std::filesystem::path clientDirectory = owner?owner->identity().rootDirectory:clientRootDirectory();
    if (!adapterId.has_value() || clientDirectory.empty()) {
        return {};
    }
    const std::filesystem::path rootDirectory =
        clientDirectory / "failover";

    // Every adapter of ours is excluded from the underlay scope: one of them
    // coming up or going away during an attempt is not a network change.
    // Resolved on every evaluation, so the OpenVPN adapters the in-app
    // component installer adds while the app runs are excluded from then on.
    const auto ownedAdapterIds = [] {
        std::vector<failover::NetworkGuid> owned;
        for (const auto& nativeAdapterId : windowsOwnedAdapterGuids()) {
            const auto canonical =
                failover::canonicalNetworkGuidFromWindowsNativeBytes(
                    nativeAdapterId);
            if (std::ranges::find(owned, canonical) == owned.end()) {
                owned.push_back(canonical);
            }
        }
        return owned;
    };
    return [rootDirectory, ownedAdapterIds, owner] {
        auto runtime = std::make_unique<FailoverPersistenceRuntime>();
        if(owner) {
            // This legacy lease acquires and creates its sidecar in the
            // constructor. Admission must enclose that construction too.
            if(!owner->runMutation(client_runtime::RuntimeStorageFamily::Failover,[&] {
                runtime->controllerLease=std::make_unique<failover::WindowsFailoverControllerLease>(rootDirectory);
            }))return std::unique_ptr<FailoverPersistenceRuntime>{};
            runtime->controllerLease=client_runtime::runtimeOwnedFailoverLease(owner,std::move(runtime->controllerLease));
        } else runtime->controllerLease=std::make_unique<failover::WindowsFailoverControllerLease>(rootDirectory);
        runtime->networkScopeProvider =
            std::make_unique<failover::NetworkScopeProvider>(
                std::make_unique<
                    failover::WindowsNlmNetworkSnapshotSource>(),
                failover::NetworkScopeProvider::ExcludedAdapterIdsSource{
                    ownedAdapterIds});
        runtime->networkChangeMonitor = std::make_unique<
            failover::WindowsNetworkChangeMonitor>();
        runtime->stateStore = std::make_unique<
            failover::WindowsDpapiFailoverStateStore>(rootDirectory);
        if(owner)runtime->stateStore=client_runtime::runtimeOwnedFailoverStore(owner,std::move(runtime->stateStore));
        runtime->sessionTimeSource = std::make_unique<
            failover::WindowsFailoverSessionTimeSource>();
        return runtime;
    };
}

} // namespace devour::app
