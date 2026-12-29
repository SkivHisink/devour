#include "app/ClientLifecycleComposition.h"

#include "app/ClientBootstrapConfiguration.h"
#include "app/ConfiguredClientLifecycleRuntime.h"
#include "app/SplitTunnelSettings.h"

#if !defined(__linux__) || defined(__ANDROID__)
#error "ClientLifecycleCompositionLinux.cpp is the Linux desktop composition"
#endif

#include "agent/LocalAgentVpnAgent.h"
#include "agent/linux/LinuxSystemBusAgentClient.h"
#include "client/ClientRuntime.h"
#include "client/linux/LinuxSecretServiceLifecycleStores.h"
#include "failover/linux/LinuxPlatformRuntime.h"

#include <QSettings>
#include <QStandardPaths>

#include <chrono>
#include <filesystem>
#include <memory>
#include <stdexcept>
#include <string>
#include <string_view>
#include <utility>

namespace devour::app {
namespace {

[[nodiscard]] std::unique_ptr<agent::ILocalAgentClient>
makeAgentClient()
{
    if constexpr (!bootstrap::LinuxAllProtocolRuntimeConfigured) {
        return std::make_unique<agent::UnavailableLocalAgentClient>();
    }
    return std::make_unique<agent::LinuxSystemBusAgentClient>(
        agent::LinuxSystemBusAgentClientConfiguration{
            .serviceName = std::string(bootstrap::LinuxAgentServiceName),
            .objectPath = std::string(bootstrap::LinuxAgentObjectPath),
            .interfaceName = std::string(
                bootstrap::LinuxAgentInterfaceName),
            .expectedServerExecutableSha256 = std::string(
                bootstrap::LinuxAgentExpectedSha256),
            .requestTimeout = agent::LinuxAgentRequestTimeout,
        },
        agent::makeQtLinuxSystemBusAgentTransport(
            std::string(bootstrap::LinuxAgentExpectedExecutablePath)));
}

class OwnedLinuxLocalAgentVpnAgent final
    : public failover::IVpnAgent,
      public failover::IMultiTunnelAgent,
      public agent::ILocalAgentSessionControl {
public:
    explicit OwnedLinuxLocalAgentVpnAgent(
        agent::LocalAgentVpnProfileBinding profile,
        std::unique_ptr<agent::ILocalAgentClient> client,
        std::shared_ptr<SplitTunnelSettings> splitTunnel = {})
        : client_(client ? std::move(client)
                         : throw std::invalid_argument("Linux agent client is required")),
          bridge_(std::move(profile), *client_, operationIds_),
          splitTunnel_(std::move(splitTunnel)),
          linuxClient_(dynamic_cast<agent::LinuxSystemBusAgentClient*>(client_.get()))
    {
    }

    void enableKillSwitch() override { bridge_.enableKillSwitch(); }
    void disableKillSwitch() override { bridge_.disableKillSwitch(); }
    [[nodiscard]] bool isKillSwitchEnabled() const override
    {
        return bridge_.isKillSwitchEnabled() && (!linuxClient_ || killSwitchRequested_);
    }
    [[nodiscard]] failover::AgentConnectResult connect(
        const failover::Candidate& candidate) override
    {
        if (!bindSplitPolicy())
            return failover::AgentConnectResult::failure("split_policy_invalid");
        return bridge_.connect(candidate);
    }
    void disconnect() override { bridge_.disconnect(); }
    [[nodiscard]] failover::HealthSnapshot health() override
    {
        return bridge_.health();
    }

    void cancelPendingConnect() noexcept override
    { bridge_.cancelPendingConnect(); }
    void setReconnectAuthority(std::optional<agent::protection::Generation> authority) noexcept override
    { bridge_.setReconnectAuthority(std::move(authority)); }
    void retireExcludedPendingConnect(const std::unordered_set<std::string>& eligible) override
    { bridge_.retireExcludedPendingConnect(eligible); }
    void retryRetiredConnectCleanup() override { bridge_.retryRetiredConnectCleanup(); }
    [[nodiscard]] std::uint64_t acceptedConnectSequence() const noexcept override
    { return bridge_.acceptedConnectSequence(); }
    [[nodiscard]] std::uint64_t activeConnectSequence(const failover::TunnelHandle handle) const noexcept override
    { return bridge_.activeConnectSequence(handle); }
    [[nodiscard]] bool activeSplitPolicyCurrent(const failover::TunnelHandle handle) const override
    {
        if (!splitTunnel_) return bridge_.activeSplitPolicyMatches(handle, {});
        const auto snapshot = splitTunnel_->snapshot();
        return snapshot.validationError.empty() && bridge_.activeSplitPolicyMatches(handle, snapshot.policy);
    }
    [[nodiscard]] bool adoptServiceSession(const agent::LocalAgentSessionResult& result,
        const std::vector<failover::Candidate>& candidates) override
    { return bridge_.adoptServiceSession(result, candidates); }
    [[nodiscard]] bool adoptServiceSession(const agent::LocalAgentSessionResult& result,
        const std::vector<failover::Candidate>& candidates,
        std::optional<agent::protection::Generation> generation) override
    { return bridge_.adoptServiceSession(result, candidates, std::move(generation)); }
    [[nodiscard]] bool adoptServiceOwnedCleanup(const bool retainPrimary, const bool protectedState) override
    { return bridge_.adoptServiceOwnedCleanup(retainPrimary, protectedState); }
    [[nodiscard]] bool adoptExplicitOwnerRelease(const agent::ProtectionSnapshot& released) override
    { return bridge_.adoptExplicitOwnerRelease(released); }
    [[nodiscard]] bool adoptProtectedDisconnect(const agent::ProtectionSnapshot& disconnected) override
    { return bridge_.adoptProtectedDisconnect(disconnected); }

    [[nodiscard]] bool advanceProfile(const agent::LocalAgentVpnProfileBinding& profile) noexcept override
    { return bridge_.advanceProfile(profile); }

    [[nodiscard]] failover::TunnelAgentCapabilities capabilities() const override
    { return bridge_.capabilities(); }
    [[nodiscard]] failover::TunnelPrepareResult prepare(const failover::Candidate& candidate) override
    {
        if (!bindSplitPolicy())
            return failover::TunnelPrepareResult::failure("split_policy_invalid");
        return bridge_.prepare(candidate);
    }
    [[nodiscard]] failover::TunnelPrepareResult prepareForRecovery(const failover::Candidate& candidate) override
    {
        if (!bindSplitPolicy())
            return failover::TunnelPrepareResult::failure("split_policy_invalid");
        return bridge_.prepareForRecovery(candidate);
    }
    [[nodiscard]] failover::StandbySupportStatus standbySupport(const failover::Candidate& candidate) const override
    { return bridge_.standbySupport(candidate); }
    [[nodiscard]] failover::TunnelPrepareResult prepareStandby(const failover::Candidate& candidate) override
    {
        if (!bindSplitPolicy())
            return failover::TunnelPrepareResult::failure("split_policy_invalid");
        return bridge_.prepareStandby(candidate);
    }
    [[nodiscard]] failover::TunnelPromotionResult promoteStandby(
        failover::TunnelHandle active, failover::TunnelHandle reserve) override
    { return bridge_.promoteStandby(active, reserve); }
    [[nodiscard]] bool activate(failover::TunnelHandle handle) override
    { return bridge_.activate(handle); }
    [[nodiscard]] std::optional<bool> tryActivateLocally(failover::TunnelHandle handle) override
    { return bridge_.tryActivateLocally(handle); }
    void drain(failover::TunnelHandle handle) override { bridge_.drain(handle); }
    void destroy(failover::TunnelHandle handle) override { bridge_.destroy(handle); }
    [[nodiscard]] bool dropStandby(failover::TunnelHandle handle) override
    { return bridge_.dropStandby(handle); }
    [[nodiscard]] failover::HealthSnapshot health(failover::TunnelHandle handle) override
    { return bridge_.health(handle); }
    [[nodiscard]] failover::PathState pathState(failover::TunnelHandle handle) const override
    { return bridge_.pathState(handle); }
    [[nodiscard]] std::vector<failover::TunnelDescriptor> tunnels() const override
    { return bridge_.tunnels(); }
    [[nodiscard]] std::optional<failover::TunnelHandle> activeTunnel() const override
    { return bridge_.activeTunnel(); }

private:
    [[nodiscard]] bool bindSplitPolicy()
    {
        if (linuxClient_) {
            killSwitchRequested_ = QSettings{}.value(QStringLiteral("network/linuxKillSwitch"), false).toBool();
            linuxClient_->setKillSwitchRequested(killSwitchRequested_);
        }
        if (!splitTunnel_) return true;
        // The agent renders the rules into the engine when it starts.
        auto snapshot = splitTunnel_->snapshot();
        return snapshot.validationError.empty() &&
            bridge_.setConnectionSplitTunnelPolicy(std::move(snapshot.policy));
    }

    std::unique_ptr<agent::ILocalAgentClient> client_;
    client::OpenSslRequestIdGenerator operationIds_;
    agent::LocalAgentVpnAgent bridge_;
    std::shared_ptr<SplitTunnelSettings> splitTunnel_;
    agent::LinuxSystemBusAgentClient* const linuxClient_;
    bool killSwitchRequested_{false};
};

[[nodiscard]] std::filesystem::path clientRootDirectory()
{
    const QString applicationData = QStandardPaths::writableLocation(
        QStandardPaths::AppLocalDataLocation);
    if (applicationData.isEmpty()) {
        return {};
    }
    return std::filesystem::path(applicationData.toStdString()) /
        "client";
}

[[nodiscard]] std::string secretServiceName(
    const std::string_view stateNamespace)
{
    std::string service(bootstrap::LinuxSecretServiceNamespace);
    service.push_back('.');
    service.append(stateNamespace);
    return service;
}

} // namespace

ClientLifecycleRuntimeFactory makeClientLifecycleRuntimeFactory()
{
    if constexpr (!bootstrap::ClientLifecycleConfigured) {
        return {};
    }
    const std::filesystem::path rootDirectory = clientRootDirectory();
    if (rootDirectory.empty()) {
        return {};
    }

    return [rootDirectory] {
        auto profileVersionStore = std::make_shared<
            profile::LinuxSecretServiceManifestVersionStore>(
            secretServiceName("profile-versions"));
        auto catalogVersionStore = std::make_shared<
            profile::LinuxSecretServiceManifestVersionStore>(
            secretServiceName("catalog-versions"));

        ConfiguredClientLifecycleDependencies dependencies;
        dependencies.rootDirectory = rootDirectory;
        // The root-owned D-Bus peer is accepted only after unique-owner,
        // uid/pid and executable-digest validation. Profile secrets are sealed
        // to its encryption identity before crossing the process boundary.
        dependencies.agentClient = makeAgentClient();
        dependencies.requireAgentEncryptionIdentity =
            bootstrap::LinuxAllProtocolRuntimeConfigured;
        dependencies.credentialStore = std::make_unique<
            client::LinuxSecretServiceDeviceCredentialStore>(
            secretServiceName("device-credentials"));
        dependencies.pendingEnrollmentStore = std::make_unique<
            client::LinuxSecretServicePendingEnrollmentStore>(
            secretServiceName("pending-enrollment"));
        dependencies.controlOperationJournal = std::make_unique<
            client::LinuxSecretServiceClientControlOperationJournal>(
            secretServiceName("control-operations"));
        dependencies.profileVersionStore = profileVersionStore;
        dependencies.profileVersionReset = profileVersionStore;
        dependencies.catalogVersionStore =
            std::move(catalogVersionStore);
        dependencies.policyVersionStore = std::make_shared<
            profile::LinuxSecretServiceManifestVersionStore>(
            secretServiceName("policy-versions"));
        dependencies.catalogRefreshStateStore = std::make_unique<
            client::LinuxSecretServiceCatalogRefreshStateStore>(
            secretServiceName("catalog-refresh"),
            std::string(bootstrap::CatalogStateId));
        return makeConfiguredClientLifecycleRuntime(
            std::move(dependencies));
    };
}

LocalAgentVpnAgentFactory makeLocalAgentVpnAgentFactory()
{
    return makeLocalAgentVpnAgentFactory(nullptr);
}

LocalAgentVpnAgentFactory makeLocalAgentVpnAgentFactory(
    std::shared_ptr<SplitTunnelSettings> splitTunnel)
{
    if constexpr (!bootstrap::ClientLifecycleConfigured ||
                  !bootstrap::LinuxAllProtocolRuntimeConfigured) {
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
    return std::make_unique<OwnedLinuxLocalAgentVpnAgent>(
        std::move(profile), std::move(client), std::move(splitTunnel));
}

std::function<std::unique_ptr<agent::ILocalAgentClient>()> makeTrafficJournalClientFactory()
{
    if constexpr (!bootstrap::ClientLifecycleConfigured || !bootstrap::LinuxAllProtocolRuntimeConfigured) {
        return {};
    }
    // Same pinned root-agent transport; a read never starts or stops a tunnel.
    return [] { return makeAgentClient(); };
}

std::function<std::unique_ptr<agent::ILocalAgentClient>()> makeSessionControlClientFactory()
{
    if constexpr (!bootstrap::ClientLifecycleConfigured || !bootstrap::LinuxAllProtocolRuntimeConfigured) {
        return {};
    }
    // Independent read-only discovery must use the same pinned root-agent
    // transport as session mutations. Construction never starts a tunnel.
    return [] { return makeAgentClient(); };
}

FailoverPersistenceRuntimeFactory
makeFailoverPersistenceRuntimeFactory()
{
    if constexpr (!bootstrap::ClientLifecycleConfigured ||
                  !bootstrap::LinuxAllProtocolRuntimeConfigured) {
        return {};
    }
    const std::filesystem::path clientDirectory = clientRootDirectory();
    if (clientDirectory.empty()) {
        return {};
    }
    const std::filesystem::path rootDirectory =
        clientDirectory / "failover";
    return [rootDirectory] {
        auto networkRuntime = std::make_shared<
            failover::linux_runtime::LinuxNetworkRuntime>();
        auto runtime = std::make_unique<FailoverPersistenceRuntime>();
        runtime->controllerLease = std::make_unique<
            failover::linux_runtime::LinuxFailoverControllerLease>(
            rootDirectory / "controller");
        runtime->networkScopeProvider = std::make_unique<
            failover::linux_runtime::LinuxNetworkScopeProvider>(
            networkRuntime);
        runtime->networkChangeMonitor = std::make_unique<
            failover::linux_runtime::LinuxNetworkChangeMonitor>(
            std::move(networkRuntime));
        runtime->stateStore = std::make_unique<
            failover::LinuxSecretServiceFailoverStateStore>(
            secretServiceName("failover-state"));
        runtime->sessionTimeSource = std::make_unique<
            failover::linux_runtime::LinuxFailoverSessionTimeSource>();
        return runtime;
    };
}

} // namespace devour::app
