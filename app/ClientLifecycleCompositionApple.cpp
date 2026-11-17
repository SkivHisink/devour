#include "app/ClientLifecycleComposition.h"

#include "app/ClientBootstrapConfiguration.h"
#include "app/ConfiguredClientLifecycleRuntime.h"

#if !defined(__APPLE__)
#error "ClientLifecycleCompositionApple.cpp is the Apple platform composition"
#endif

#include "agent/apple/AppleKeychainMobileStageProfileBackend.h"
#include "agent/apple/AppleMobileVpnPlatformRuntime.h"
#include "agent/mobile/MobileInProcessAgentClient.h"
#include "agent/mobile/MobileVpnAgent.h"
#include "agent/ProtocolDescriptor.h"
#include "client/AppleKeychainCatalogRefreshStateStore.h"
#include "client/AppleKeychainClientControlOperationJournal.h"
#include "client/AppleKeychainDeviceCredentialStore.h"
#include "client/AppleKeychainPendingEnrollmentStore.h"
#include "profile/AppleKeychainManifestVersionStore.h"
#include "failover/AppleKeychainFailoverStateStore.h"
#include "failover/apple/ApplePlatformRuntime.h"

#include <QStandardPaths>

#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::app {

namespace {

[[nodiscard]] std::filesystem::path clientRootDirectory()
{
    const QString applicationData =
        QStandardPaths::writableLocation(
            QStandardPaths::AppLocalDataLocation);
    if (applicationData.isEmpty()) {
        return {};
    }
    return std::filesystem::path(applicationData.toStdString()) /
        "client";
}

[[nodiscard]] std::string keychainService(
    const std::string_view stateNamespace)
{
    std::string service(bootstrap::AppleKeychainServiceNamespace);
    service.push_back('.');
    service.append(stateNamespace);
    return service;
}

[[nodiscard]] std::string packageService(const std::string_view suffix)
{
    std::string service(bootstrap::PackageIdentifier);
    service.push_back('.');
    service.append(suffix);
    return service;
}

[[nodiscard]] std::vector<std::string> mobileProtocolCodes()
{
    std::vector<std::string> protocols;
    protocols.reserve(agent::protocolDescriptors().size());
    for (const agent::ProtocolDescriptor& descriptor :
         agent::protocolDescriptors()) {
        // Native mobile handoffs still implement the version-one Xray codec.
        if (descriptor.code == "vmess" || descriptor.code == "trojan" ||
            descriptor.code == "shadowsocks" || descriptor.code == "vless_tls") continue;
        protocols.emplace_back(descriptor.code);
    }
    return protocols;
}

[[nodiscard]] std::unique_ptr<
    agent::mobile::MobileInProcessAgentClient>
makeMobileAgentClient(const bool sessionRuntimeAvailable)
{
    const std::string accessGroup(
        bootstrap::AppleKeychainAccessGroup);
    auto protocols = sessionRuntimeAvailable
        ? mobileProtocolCodes()
        : std::vector<std::string>{"wg_adaptive"};
    return std::make_unique<agent::mobile::MobileInProcessAgentClient>(
        std::make_unique<client::AppleKeychainDeviceCredentialStore>(
            keychainService("device-credentials"), accessGroup),
        std::make_unique<
            agent::mobile::AppleKeychainMobileStageProfileBackend>(
            keychainService("profile-stage"), accessGroup),
        std::move(protocols),
        sessionRuntimeAvailable,
        std::shared_ptr<agent::IProfileValidityClock>{},
        std::make_unique<agent::mobile::AppleKeychainMobileStageProfileBackend>(
            keychainService("agent-identity"), accessGroup));
}

class OwnedAppleMobileVpnAgent final : public failover::IVpnAgent {
public:
    explicit OwnedAppleMobileVpnAgent(
        agent::LocalAgentVpnProfileBinding profile)
        : bridge_(
              std::move(profile),
              makeMobileAgentClient(true),
              std::make_unique<
                  agent::apple_tunnel::AppleMobileEndpointPreparer>(),
              std::make_unique<
                  agent::apple_tunnel::AppleMobileVpnPlatformRuntime>(
                  packageService("packet-tunnel"),
                  "Devour",
                  packageService("tunnel-handoff.v1"),
                  std::string(bootstrap::AppleKeychainAccessGroup)))
    {
    }

    void enableKillSwitch() override { bridge_.enableKillSwitch(); }
    void disableKillSwitch() override { bridge_.disableKillSwitch(); }
    [[nodiscard]] bool isKillSwitchEnabled() const override
    {
        return bridge_.isKillSwitchEnabled();
    }
    [[nodiscard]] failover::AgentConnectResult connect(
        const failover::Candidate& candidate) override
    {
        return bridge_.connect(candidate);
    }
    void disconnect() override { bridge_.disconnect(); }
    [[nodiscard]] failover::HealthSnapshot health() override
    {
        return bridge_.health();
    }

private:
    agent::mobile::MobileVpnAgent bridge_;
};

} // namespace

ClientLifecycleRuntimeFactory makeClientLifecycleRuntimeFactory()
{
    if constexpr (!bootstrap::ClientLifecycleConfigured) {
        return {};
    }

    const std::filesystem::path rootDirectory =
        clientRootDirectory();
    if (rootDirectory.empty()) {
        return {};
    }
    const std::string accessGroup(
        bootstrap::AppleKeychainAccessGroup);

    return [rootDirectory, accessGroup] {
        auto profileVersionStore = std::make_shared<
            profile::AppleKeychainManifestVersionStore>(
            keychainService("profile-versions"), accessGroup);
        auto catalogVersionStore = std::make_shared<
            profile::AppleKeychainManifestVersionStore>(
            keychainService("catalog-versions"), accessGroup);

        ConfiguredClientLifecycleDependencies dependencies;
        dependencies.rootDirectory = rootDirectory;
        // Ciphertext remains in the data-protection Keychain. The lifecycle
        // exposes a connection profile only when the signed packet extension
        // and every reviewed native protocol engine are composed.
        dependencies.agentClient = makeMobileAgentClient(
            bootstrap::MobileAllProtocolRuntimeConfigured);
        dependencies.requireAgentEncryptionIdentity = true;
        dependencies.credentialStore = std::make_unique<
            client::AppleKeychainDeviceCredentialStore>(
            keychainService("device-credentials"), accessGroup);
        dependencies.pendingEnrollmentStore = std::make_unique<
            client::AppleKeychainPendingEnrollmentStore>(
            keychainService("pending-enrollment"), accessGroup);
        dependencies.controlOperationJournal = std::make_unique<
            client::AppleKeychainClientControlOperationJournal>(
            keychainService("control-operations"), accessGroup);
        dependencies.profileVersionStore = profileVersionStore;
        dependencies.profileVersionReset = profileVersionStore;
        dependencies.catalogVersionStore =
            std::move(catalogVersionStore);
        dependencies.policyVersionStore = std::make_shared<
            profile::AppleKeychainManifestVersionStore>(
            keychainService("policy-versions"), accessGroup);
        dependencies.catalogRefreshStateStore = std::make_unique<
            client::AppleKeychainCatalogRefreshStateStore>(
            keychainService("catalog-refresh"),
            std::string(bootstrap::CatalogStateId),
            accessGroup);
        return makeConfiguredClientLifecycleRuntime(
            std::move(dependencies));
    };
}

LocalAgentVpnAgentFactory makeLocalAgentVpnAgentFactory()
{
    if constexpr (!bootstrap::ClientLifecycleConfigured ||
                  !bootstrap::MobileAllProtocolRuntimeConfigured) {
        return {};
    }
    return [](agent::LocalAgentVpnProfileBinding profile) {
        return std::make_unique<OwnedAppleMobileVpnAgent>(
            std::move(profile));
    };
}

FailoverPersistenceRuntimeFactory
makeFailoverPersistenceRuntimeFactory()
{
    if constexpr (!bootstrap::ClientLifecycleConfigured ||
                  !bootstrap::MobileAllProtocolRuntimeConfigured) {
        return {};
    }
    const std::filesystem::path clientDirectory = clientRootDirectory();
    if (clientDirectory.empty()) {
        return {};
    }
    const std::filesystem::path rootDirectory =
        clientDirectory / "failover";
    const std::string stateService = keychainService("failover-state");
    const std::string accessGroup(
        bootstrap::AppleKeychainAccessGroup);
    return [rootDirectory, stateService, accessGroup] {
        auto networkRuntime = std::make_shared<
            failover::apple_runtime::AppleNetworkRuntime>();
        auto runtime = std::make_unique<FailoverPersistenceRuntime>();
        runtime->controllerLease = std::make_unique<
            failover::apple_runtime::AppleFailoverControllerLease>(
            rootDirectory / "controller");
        runtime->networkScopeProvider = std::make_unique<
            failover::apple_runtime::AppleNetworkScopeProvider>(
            networkRuntime);
        runtime->networkChangeMonitor = std::make_unique<
            failover::apple_runtime::AppleNetworkChangeMonitor>(
            std::move(networkRuntime));
        runtime->stateStore = std::make_unique<
            failover::AppleKeychainFailoverStateStore>(
            stateService, accessGroup);
        runtime->sessionTimeSource = std::make_unique<
            failover::apple_runtime::AppleFailoverSessionTimeSource>();
        return runtime;
    };
}

} // namespace devour::app
