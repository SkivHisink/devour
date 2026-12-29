#include "app/ClientLifecycleComposition.h"
#include "app/AndroidProfileRenewal.h"
#include "app/AndroidRoutingRules.h"

#include "app/ClientBootstrapConfiguration.h"
#include "app/ConfiguredClientLifecycleRuntime.h"
#include "app/KeyPoolController.h"

#if !defined(__ANDROID__)
#error "ClientLifecycleCompositionAndroid.cpp is the Android composition"
#endif

#include "client/android/AndroidKeystoreLifecycleStores.h"
#include "client/android/AndroidKeystoreSelfHostedKeyStore.h"
#include "agent/android/AndroidKeystoreMobileStageProfileBackend.h"
#include "agent/android/AndroidMobileVpnPlatformRuntime.h"
#include "agent/android/AndroidVpnServiceProtocol.h"
#include "agent/mobile/MobileInProcessAgentClient.h"
#include "agent/mobile/MobileProtocolHandoff.h"
#include "agent/mobile/MobileVpnAgent.h"
#include "agent/ProtocolDescriptor.h"
#include "failover/android/AndroidPlatformRuntime.h"
#include "profile/StorageSupport.h"
#include "profile/OpenSslCrypto.h"

#include <QCoreApplication>
#include <QJniEnvironment>
#include <QJniObject>
#include <QScopeGuard>
#include <QSettings>
#include <QStringList>
#include <android/log.h>

#include <algorithm>
#include <filesystem>
#include <memory>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace devour::app {
namespace {

// Routes the service may fail over to, when the user's choice left some out.
constexpr auto ServiceRoutesKey = "android/serviceRoutes";

[[nodiscard]] std::filesystem::path clientRootDirectory()
{
    // The framework owns the app sandbox. /data and /data/user/0 cannot be
    // traversed with the desktop POSIX ancestor policy (and may be aliases).
    // Resolve only the framework-provided filesDir, then pin its owned fd;
    // every client descendant still uses strict no-follow private storage.
    QJniEnvironment environment;
    const QJniObject context = QNativeInterface::QAndroidApplication::context();
    const auto directory = context.isValid()
        ? context.callObjectMethod("getFilesDir", "()Ljava/io/File;") : QJniObject{};
    const auto canonical = directory.isValid()
        ? directory.callObjectMethod("getCanonicalPath", "()Ljava/lang/String;") : QJniObject{};
    const bool exception = environment.checkAndClearExceptions(QJniEnvironment::OutputMode::Silent);
    if (exception || !canonical.isValid() || canonical.toString().isEmpty()) {
        __android_log_print(ANDROID_LOG_ERROR, "DevourClient", "code=102 event=storage_context_unavailable");
        return {};
    }
    const std::filesystem::path filesDirectory(canonical.toString().toStdString());
    const auto result = profile::storage::configureAndroidPrivateStorageRoot(filesDirectory);
    __android_log_print(result == profile::storage::PrivateDirectoryError::None ? ANDROID_LOG_INFO : ANDROID_LOG_ERROR,
        "DevourClient", "code=103 event=storage_anchor status=%u", static_cast<unsigned>(result));
    if (result != profile::storage::PrivateDirectoryError::None) return {};
    return filesDirectory / "client";
}

[[nodiscard]] std::string keystoreServiceName(
    const std::string_view stateNamespace)
{
    std::string service(bootstrap::AndroidKeystoreNamespace);
    service.push_back('.');
    service.append(stateNamespace);
    return service;
}

[[nodiscard]] std::vector<std::string> mobileProtocolCodes()
{
    return agent::mobile::mobileRuntimeProtocolCodes();
}

[[nodiscard]] std::unique_ptr<
    agent::mobile::MobileInProcessAgentClient>
makeMobileAgentClient(const bool sessionRuntimeAvailable)
{
    auto protocols = sessionRuntimeAvailable
        ? mobileProtocolCodes()
        : std::vector<std::string>{"wg_adaptive"};
    return std::make_unique<agent::mobile::MobileInProcessAgentClient>(
        std::make_unique<client::AndroidKeystoreDeviceCredentialStore>(
            keystoreServiceName("device-credentials")),
        std::make_unique<
            agent::mobile::AndroidKeystoreMobileStageProfileBackend>(
            keystoreServiceName("profile-stage")),
        std::move(protocols),
        sessionRuntimeAvailable,
        std::make_shared<agent::SessionTimeProfileValidityClock>(
            std::make_shared<failover::android_runtime::AndroidFailoverSessionTimeSource>()),
        std::make_unique<agent::mobile::AndroidKeystoreMobileStageProfileBackend>(
            keystoreServiceName("agent-identity")));
}

[[nodiscard]] bool routingRulesAllow(const failover::Candidate& candidate)
{
    return agent::routingRulesProtocolSupported(candidate.protocol) || !androidRoutingRulesActive();
}

class OwnedAndroidMobileVpnAgent final : public failover::IVpnAgent,
    public failover::IMultiTunnelAgent,
    public agent::mobile::IMobileVpnSessionControl {
public:
    explicit OwnedAndroidMobileVpnAgent(
        agent::LocalAgentVpnProfileBinding profile)
        : bridge_(
              std::move(profile),
              makeMobileAgentClient(true),
              std::make_unique<
                  failover::android_runtime::AndroidNetworkRuntime>(),
              std::make_unique<
                  agent::android_vpn::
                      AndroidMobileVpnPlatformRuntime>())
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
        if (!routingRulesAllow(candidate))
            return failover::AgentConnectResult::failure("routing_rules_protocol_unavailable");
        return bridge_.connect(candidate);
    }
    void disconnect() override
    { bridge_.disconnect(); if (!bridge_.ownedServiceSessionPresent()) instance_.reset(); }
    [[nodiscard]] failover::HealthSnapshot health() override
    {
        return bridge_.health();
    }

    [[nodiscard]] std::optional<failover::Candidate> serviceOwnedCandidate(
        const std::vector<failover::Candidate>& candidates) override
    {
        const auto candidate = bridge_.serviceOwnedCandidate(candidates);
        if (candidate) instance_ = failover::TunnelDescriptor{
            .handle = OwnedTunnelHandle, .candidateId = candidate->id,
            .state = failover::PathState::Active};
        return candidate;
    }
    void setServiceFailoverCandidates(std::vector<failover::Candidate> candidates, bool restricted) override
    {
        // The service fails over on its own; with device routing rules on it
        // may only reach engines that apply them (ROADMAP 19).
        if (androidRoutingRulesActive())
            restricted |= std::erase_if(candidates, [](const failover::Candidate& candidate) {
                return !agent::routingRulesProtocolSupported(candidate.protocol);
            }) > 0U;
        // The profile is renewed in another process while the app is closed;
        // the renewed plan must keep to the same routes.
        QSettings settings;
        if (restricted) {
            QStringList routes;
            for (const auto& candidate : candidates) routes.push_back(QString::fromStdString(candidate.id));
            settings.setValue(ServiceRoutesKey, routes);
        } else {
            settings.remove(ServiceRoutesKey);
        }
        settings.sync();
        bridge_.setServiceFailoverCandidates(std::move(candidates), restricted);
    }
    [[nodiscard]] agent::mobile::MobileVpnStandbyObservation serviceStandby(
        const std::vector<failover::Candidate>& candidates) const override
    { return bridge_.serviceStandby(candidates); }
    [[nodiscard]] bool serviceSessionStarting() const noexcept override
    { return bridge_.serviceSessionStarting(); }
    [[nodiscard]] bool serviceUserStopped() const noexcept override
    { return bridge_.serviceUserStopped(); }
    void clearServiceUserStop() override { bridge_.clearServiceUserStop(); }
    [[nodiscard]] bool adoptServiceOwnedCleanup(bool retainPrimary, bool protectedState) override
    {
        if (!bridge_.adoptServiceOwnedCleanup(retainPrimary, protectedState)) return false;
        instance_.reset();
        return true;
    }
    [[nodiscard]] failover::TunnelAgentCapabilities capabilities() const override { return {}; }
    [[nodiscard]] failover::TunnelPrepareResult prepare(const failover::Candidate& candidate) override
    {
        if (instance_) return failover::TunnelPrepareResult::failure("concurrent_tunnels_unsupported");
        if (!routingRulesAllow(candidate))
            return failover::TunnelPrepareResult::failure("routing_rules_protocol_unavailable");
        const auto result = bridge_.connect(candidate);
        if (!result.connected) return failover::TunnelPrepareResult::failure(result.errorCode);
        instance_ = failover::TunnelDescriptor{.handle = OwnedTunnelHandle,
            .candidateId = candidate.id, .state = failover::PathState::Active};
        return failover::TunnelPrepareResult::success(OwnedTunnelHandle);
    }
    [[nodiscard]] bool activate(const failover::TunnelHandle handle) override
    { return instance_ && instance_->handle == handle; }
    void drain(failover::TunnelHandle) override {}
    void destroy(const failover::TunnelHandle handle) override
    { if (instance_ && instance_->handle == handle) disconnect(); }
    [[nodiscard]] failover::HealthSnapshot health(const failover::TunnelHandle handle) override
    { return instance_ && instance_->handle == handle ? bridge_.health() : failover::HealthSnapshot::hardFailureSample(); }
    [[nodiscard]] failover::PathState pathState(const failover::TunnelHandle handle) const override
    { return instance_ && instance_->handle == handle ? instance_->state : failover::PathState::Stopped; }
    [[nodiscard]] std::vector<failover::TunnelDescriptor> tunnels() const override
    { return instance_ ? std::vector<failover::TunnelDescriptor>{*instance_} : std::vector<failover::TunnelDescriptor>{}; }
    [[nodiscard]] std::optional<failover::TunnelHandle> activeTunnel() const override
    { return instance_ ? std::optional<failover::TunnelHandle>(instance_->handle) : std::nullopt; }

private:
    static constexpr failover::TunnelHandle OwnedTunnelHandle = 1U;
    agent::mobile::MobileVpnAgent bridge_;
    std::optional<failover::TunnelDescriptor> instance_;
};

} // namespace

KeyPoolControllerOptions makeKeyPoolControllerOptions()
{
    auto store = std::make_shared<client::AndroidKeystoreSelfHostedKeyStore>(
        keystoreServiceName("saved-key-pool"));
    return {
        .load = [store] {
            auto loaded = store->load();
            return KeyPoolStorageLoad{std::move(loaded.catalog),
                loaded.error == client::AndroidSelfHostedKeyStoreError::NotFound};
        },
        .mutate = [store](const KeyPoolMutation& operation) {
            auto changed = store->mutate(operation);
            return KeyPoolStorageLoad{std::move(changed.catalog), false,
                changed.error == client::AndroidSelfHostedKeyStoreError::MutationRejected};
        },
        .wireGuardPoolConnectionsAvailable = false,
        // Local saved-key session staging is not implemented by the mobile
        // agent. The controller reports protocol_unavailable on this device;
        // imports still persist independently of subscription enrollment.
    };
}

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
            profile::AndroidKeystoreManifestVersionStore>(
            keystoreServiceName("profile-versions"));
        auto catalogVersionStore = std::make_shared<
            profile::AndroidKeystoreManifestVersionStore>(
            keystoreServiceName("catalog-versions"));

        ConfiguredClientLifecycleDependencies dependencies;
        dependencies.rootDirectory = rootDirectory;
        // Ciphertext is staged in Keystore. Session/health capabilities are
        // exposed only when all five reviewed engines are packaged and the
        // VpnService platform owner below is available.
        dependencies.agentClient = makeMobileAgentClient(
            bootstrap::MobileAllProtocolRuntimeConfigured);
        dependencies.requireAgentEncryptionIdentity = true;
        dependencies.credentialStore = std::make_unique<
            client::AndroidKeystoreDeviceCredentialStore>(
            keystoreServiceName("device-credentials"));
        dependencies.pendingEnrollmentStore = std::make_unique<
            client::AndroidKeystorePendingEnrollmentStore>(
            keystoreServiceName("pending-enrollment"));
        dependencies.controlOperationJournal = std::make_unique<
            client::AndroidKeystoreClientControlOperationJournal>(
            keystoreServiceName("control-operations"));
        dependencies.profileVersionStore = profileVersionStore;
        dependencies.profileVersionReset = profileVersionStore;
        dependencies.catalogVersionStore =
            std::move(catalogVersionStore);
        dependencies.policyVersionStore = std::make_shared<
            profile::AndroidKeystoreManifestVersionStore>(
            keystoreServiceName("policy-versions"));
        dependencies.catalogRefreshStateStore = std::make_unique<
            client::AndroidKeystoreCatalogRefreshStateStore>(
            keystoreServiceName("catalog-refresh"),
            std::string(bootstrap::CatalogStateId));
        return makeConfiguredClientLifecycleRuntime(
            std::move(dependencies));
    };
}

std::optional<AndroidProfileRenewalPlan> prepareAndroidProfileRenewal(
    const std::span<const std::uint8_t> request,
    const client::ClientApiRequestControl& control)
{
    constexpr std::string_view RequestMagic = "RBPR0001";
    constexpr std::size_t RequestBytes = 128U;
    if (request.size() != RequestBytes || control.stopToken.stop_requested() ||
        !std::ranges::equal(request.first(RequestMagic.size()), RequestMagic)) return {};
    const auto readU64 = [&request](const std::size_t offset) {
        std::uint64_t value{};
        for (unsigned index = 0U; index < 8U; ++index)
            value |= static_cast<std::uint64_t>(request[offset + index]) << (index * 8U);
        return value;
    };
    const auto attempt = readU64(8U);
    const auto digest = request.subspan(16U, 32U);
    const std::string binding(request.begin() + 48U, request.begin() + 112U);
    const auto manifestVersion = readU64(112U);
    const auto sessionEpoch = readU64(120U);
    if (attempt == 0U || sessionEpoch == 0U || manifestVersion == 0U ||
        std::ranges::all_of(digest, [](const auto value) { return value == 0U; }) ||
        !std::ranges::all_of(binding, [](const auto value) {
            return (value >= '0' && value <= '9') || (value >= 'a' && value <= 'f');
        })) return {};
    const auto factory = makeClientLifecycleRuntimeFactory();
    if (!factory) return {};
    auto runtime = factory();
    if (!runtime) return {};
    runtime->setOperationRequestControl(control);
    if (control.stopToken.stop_requested() ||
        (control.deadline && std::chrono::steady_clock::now() >= *control.deadline)) return {};
    // Restore authenticated current API doors from local policy exactly as
    // the UI does. This reads the trusted cache without optional network work.
    (void)runtime->loadCachedPolicy();
    if (control.stopToken.stop_requested() ||
        (control.deadline && std::chrono::steady_clock::now() >= *control.deadline)) return {};
    const auto refreshed = runtime->refreshProfile();
    if (!refreshed.profileReady || control.stopToken.stop_requested() ||
        (control.deadline && std::chrono::steady_clock::now() >= *control.deadline)) return {};

    // RefreshProfile uses the same signature/rollback, credential journal,
    // DPoP and HPKE staging path as the UI. Reopen that authenticated stage;
    // this helper never invents an expiry or starts a packet engine.
    auto agentClient = makeMobileAgentClient(true);
    auto staged = agentClient->recoverStagedProfile();
    if (!staged.recovered() || !staged.request->validity) return {};
    const auto candidate = std::ranges::find_if(staged.request->candidates, [&](const auto& value) {
        const auto candidateDigest = profile::sha256(value.id);
        return candidateDigest && std::ranges::equal(*candidateDigest, digest);
    });
    if (candidate == staged.request->candidates.end()) return {};
    if (staged.request->candidates.size() > agent::android_vpn::protocol::MaximumPreparedPlanCandidates) return {};
    auto endpointPreparer = std::make_shared<failover::android_runtime::AndroidNetworkRuntime>();
    const auto prepare = [&](const agent::AgentProfileCandidate& value) {
        return agentClient->activateStagedProfile({
            .profileId = staged.request->profileId,
            .deviceId = staged.request->deviceId,
            .manifestVersion = staged.request->manifestVersion,
            .candidateId = value.id,
        }, *endpointPreparer);
    };
    auto prepared = prepare(*candidate);
    if (!prepared.activated() || control.stopToken.stop_requested() ||
        (control.deadline && std::chrono::steady_clock::now() >= *control.deadline)) return {};
    const auto planDeadline = std::chrono::steady_clock::now() + std::chrono::seconds(20);
    const auto decoded = agent::mobile::decodeMobileProtocolHandoff(prepared.handoff->bytes());
    if (!decoded.decoded() || !decoded.handoff->validity ||
        decoded.handoff->profileBinding != binding ||
        decoded.handoff->manifestVersion <= manifestVersion) return {};
    std::vector<std::uint8_t> bytes{'R', 'B', 'P', 'L', '0', '0', '0', '2'};
    const auto wipeBytes = qScopeGuard([&bytes] { profile::secureWipe(bytes); });
    bytes.reserve(agent::android_vpn::protocol::MaximumPreparedPlanBytes);
    const auto appendU32 = [&bytes](const std::uint32_t value) {
        for (unsigned shift = 0U; shift < 32U; shift += 8U)
            bytes.push_back(static_cast<std::uint8_t>(value >> shift));
    };
    appendU32(0U);
    appendU32(0U);
    const auto append = [&](const agent::AgentProfileCandidate& value,
                            const agent::mobile::MobileStageProfileActivationResult& activation) {
        const auto candidateDigest = profile::sha256(value.id);
        const auto entryDigest = profile::sha256(value.entryCode);
        constexpr std::size_t MetadataBytes = 84U;
        if (!candidateDigest || !entryDigest || value.entryCode.empty() || !activation.activated() ||
            activation.handoff->size() < agent::mobile::MobileProtocolValidityHandoffHeaderSize ||
            activation.handoff->size() > agent::android_vpn::protocol::MaximumPreparedPlanBytes - MetadataBytes ||
            bytes.size() > agent::android_vpn::protocol::MaximumPreparedPlanBytes - MetadataBytes - activation.handoff->size())
            return false;
        bytes.insert(bytes.end(), candidateDigest->begin(), candidateDigest->end());
        bytes.insert(bytes.end(), entryDigest->begin(), entryDigest->end());
        appendU32(static_cast<std::uint32_t>(activation.handoff->size()));
        bytes.insert(bytes.end(), activation.routeToken.bytes().begin(), activation.routeToken.bytes().end());
        bytes.insert(bytes.end(), activation.handoff->bytes().begin(), activation.handoff->bytes().end());
        return true;
    };
    if (!append(*candidate, prepared)) return {};
    std::uint32_t keptCount = 1U;
    std::vector<const agent::AgentProfileCandidate*> backups;
    const QSettings settings;
    const bool restricted = settings.contains(ServiceRoutesKey);
    const auto routes = settings.value(ServiceRoutesKey).toStringList();
    for (const auto& value : staged.request->candidates)
        if (&value != &*candidate && (!restricted || routes.contains(QString::fromStdString(value.id))))
            backups.push_back(&value);
    std::stable_sort(backups.begin(), backups.end(), [](const auto* left, const auto* right) {
        return left->priority < right->priority;
    });
    // DevourAndroidPlatformRuntime owns at most 32 live one-use network
    // capabilities. Retain the active token and never overflow that registry.
    constexpr std::uint32_t MaximumPreparedRenewalCandidates = 32U;
    for (const auto* backup : backups) {
        if (keptCount >= MaximumPreparedRenewalCandidates) break;
        if (control.stopToken.stop_requested()) return {};
        if (std::chrono::steady_clock::now() >= planDeadline ||
            (control.deadline && std::chrono::steady_clock::now() >= *control.deadline)) break;
        auto activation = prepare(*backup);
        if (!activation.activated()) continue;
        if (std::chrono::steady_clock::now() >= planDeadline ||
            (control.deadline && std::chrono::steady_clock::now() >= *control.deadline)) break;
        if (!append(*backup, activation)) return {};
        ++keptCount;
    }
    for (unsigned index = 0U; index < 4U; ++index)
        bytes[8U + index] = static_cast<std::uint8_t>(keptCount >> (index * 8U));
    // Every retained failover handoff carries its own authenticated new lease.
    // The owner fences the active session and exact unchanged active payload
    // before atomically adopting the complete newly prepared plan.
    return AndroidProfileRenewalPlan{profile::SecretBytes(std::move(bytes)), std::move(endpointPreparer)};
}

LocalAgentVpnAgentFactory makeLocalAgentVpnAgentFactory()
{
    if constexpr (!bootstrap::ClientLifecycleConfigured ||
                  !bootstrap::MobileAllProtocolRuntimeConfigured) {
        return {};
    }
    return [](agent::LocalAgentVpnProfileBinding profile) {
        return std::make_unique<OwnedAndroidMobileVpnAgent>(
            std::move(profile));
    };
}

FailoverPersistenceRuntimeFactory
makeFailoverPersistenceRuntimeFactory()
{
    if constexpr (!bootstrap::ClientLifecycleConfigured) {
        return {};
    }

    const std::string controllerNamespace =
        keystoreServiceName("failover-controller");
    const std::string stateNamespace =
        keystoreServiceName("failover-state");
    return [controllerNamespace, stateNamespace] {
        auto networkRuntime = std::make_shared<
            failover::android_runtime::AndroidNetworkRuntime>();
        auto runtime = std::make_unique<FailoverPersistenceRuntime>();
        runtime->controllerLease = std::make_unique<
            failover::android_runtime::AndroidFailoverControllerLease>(
            controllerNamespace);
        runtime->networkScopeProvider = std::make_unique<
            failover::android_runtime::AndroidNetworkScopeProvider>(
            networkRuntime);
        runtime->networkChangeMonitor = std::make_unique<
            failover::android_runtime::AndroidNetworkChangeMonitor>(
            std::move(networkRuntime));
        runtime->stateStore = std::make_unique<
            failover::AndroidKeystoreFailoverStateStore>(
            stateNamespace);
        runtime->sessionTimeSource = std::make_unique<
            failover::android_runtime::
                AndroidFailoverSessionTimeSource>();
        return runtime;
    };
}

} // namespace devour::app
