#include "src/client_runtime/ClientOrchestrator.h"
#include "src/client_runtime/ClientKeyPool.h"
#ifdef DEVOUR_A2_GUI_ADAPTER
#include "app/ApplicationController.h"
#include <QMetaMethod>
#include <QMetaProperty>
#endif

#include <QCoreApplication>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QSettings>
#include <QTemporaryDir>
#include <QTimer>

#include <atomic>
#include <chrono>
#include <cstdlib>
#include <functional>
#include <iostream>
#include <iterator>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <thread>
#include <utility>
#include <vector>

#if !defined(DEVOUR_A2_GUI_ADAPTER) && (defined(QT_GUI_LIB) || defined(QT_QML_LIB) || defined(QT_QUICK_LIB) || defined(QT_WIDGETS_LIB))
#error "The A2 runtime consumer must compile with QtCore/Network only"
#endif

namespace {

using namespace devour;
using namespace std::chrono_literals;

void expect(const bool condition, const char* const message)
{
    if (!condition) throw std::runtime_error(message);
}

struct Observation final {
    const std::thread::id mainThread{std::this_thread::get_id()};
    std::atomic<unsigned> factories{0U};
    std::atomic<unsigned> bootstraps{0U};
    std::atomic<unsigned> destructions{0U};
    std::atomic<unsigned> optionalCalls{0U};
    std::atomic<unsigned> protectionReads{0U};
    std::mutex threadMutex;
    std::thread::id factoryThread;
    std::thread::id bootstrapThread;
    std::thread::id destructionThread;
};

// This is an in-memory dependency at the production lifecycle boundary. It
// never constructs a platform composition, transport, secure store or agent.
// Every optional effect is a counted trap, so an accidental call cannot reach
// the machine or be hidden by an unavailable/default virtual implementation.
class IdleRuntime final : public app::IClientLifecycleRuntime {
public:
    explicit IdleRuntime(std::shared_ptr<Observation> observation)
        : observation_(std::move(observation)) { }

    ~IdleRuntime() override
    {
        const std::lock_guard lock(observation_->threadMutex);
        observation_->destructionThread = std::this_thread::get_id();
        ++observation_->destructions;
    }

    app::ClientLifecycleSnapshot bootstrap() override
    {
        const std::lock_guard lock(observation_->threadMutex);
        observation_->bootstrapThread = std::this_thread::get_id();
        ++observation_->bootstraps;
        return {.state = client::EnrollmentState::Unenrolled};
    }

    bool policyRefreshEnabled() const noexcept override { return false; }
    bool metadataRefreshEnabled() const noexcept override { return false; }
    bool signedSubscriptionRefreshEnabled() const noexcept override { return false; }
    bool diagnosticsEnabled() const noexcept override { return false; }
    bool catalogRefreshEnabled() const noexcept override { return false; }
    bool profileRefreshEnabled() const noexcept override { return false; }
    bool exitsRefreshEnabled() const noexcept override { return false; }
    bool catalogRefreshStatePersistenceEnabled() const noexcept override { return false; }

    app::ClientLifecycleSnapshot observe() override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientLifecycleSnapshot restageCachedProfile() override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientLifecycleSnapshot abandonPendingEnrollment() override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientLifecycleSnapshot activate(const std::string&) override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientLifecycleSnapshot activateReplacement(const std::string&) override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientLifecycleSnapshot recover() override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientLifecycleSnapshot deactivate() override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientLifecycleSnapshot cancelDeactivation() override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientLifecycleSnapshot refreshProfile() override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientLifecycleSnapshot importProfile(const std::string&) override { return trap<app::ClientLifecycleSnapshot>(); }
    app::ClientPolicySnapshot loadCachedPolicy() override { return trap<app::ClientPolicySnapshot>(); }
    app::ClientPolicySnapshot refreshPolicy() override { return trap<app::ClientPolicySnapshot>(); }
    app::ClientMetadataSnapshot loadCachedMetadata(std::string_view) override { return trap<app::ClientMetadataSnapshot>(); }
    app::ClientMetadataSnapshot refreshMetadata(std::string_view) override { return trap<app::ClientMetadataSnapshot>(); }
    app::ClientSubscriptionResourceSnapshot loadCachedSubscriptionMetadata() override
    { return trap<app::ClientSubscriptionResourceSnapshot>(); }
    app::ClientSubscriptionResourceSnapshot refreshSubscriptionMetadata() override
    { return trap<app::ClientSubscriptionResourceSnapshot>(); }
    app::ClientSubscriptionResourceSnapshot revalidateSubscriptionMetadata() override
    { return trap<app::ClientSubscriptionResourceSnapshot>(); }
    app::ClientDevicesResourceSnapshot executeDevices(const app::ClientDeviceCommand&) override
    { return trap<app::ClientDevicesResourceSnapshot>(); }
    client::ClientApiResult<client::LocalNetworks> executeLocalNetworks(const client::LocalNetworkCommand&) override
    { return trap<client::ClientApiResult<client::LocalNetworks>>(); }
    app::ClientPairingResult executePairing(app::ClientPairingOperation, const std::string&) override
    { return trap<app::ClientPairingResult>(); }
    // Full orchestration has an ordinary read-only protection polling timer.
    // Its in-memory unavailable answer is safe even if a loaded test machine
    // admits a tick before bootstrap settles; it grants no mutation authority.
    agent::ProtectionSnapshot protectionStatus() override
    { ++observation_->protectionReads; return {}; }
    agent::ProtectionSnapshot mutateProtection(agent::ProtectionOperation, agent::ProtectionMutation,
        const std::string&) override { return trap<agent::ProtectionSnapshot>(); }
    void setDiagnosticsContext(const app::DiagnosticUiFence&, diagnostics::LocalDiagnosticProtocol) override
    { ++observation_->optionalCalls; }
    app::DiagnosticUiSnapshot loadSavedDiagnostics(const app::DiagnosticUiFence&) override
    { return trap<app::DiagnosticUiSnapshot>(); }
    app::DiagnosticUiSnapshot executeDiagnosticsCommand(const app::DiagnosticUiCommand&,
        const client::ClientApiRequestControl&) override { return trap<app::DiagnosticUiSnapshot>(); }
    bool recordConnectionProfileFailure(const agent::LocalAgentVpnProfileBinding&) override
    { return trap<bool>(); }
    std::optional<client::SubscriptionStatus> refreshSubscription() override
    { return trap<std::optional<client::SubscriptionStatus>>(); }
    std::optional<client::DeviceExits> refreshExits() override
    { return trap<std::optional<client::DeviceExits>>(); }
    client::ClientApiResult<client::DeviceExits> selectExit(const std::string&) override
    { return trap<client::ClientApiResult<client::DeviceExits>>(); }
    client::ClientApiResult<client::DeviceExits> selectExitThroughEntry(const std::string&) override
    { return trap<client::ClientApiResult<client::DeviceExits>>(); }
    client::SignedProfileImportDocument offlineProfileRequest() override
    { return trap<client::SignedProfileImportDocument>(); }
    app::CatalogRefreshSnapshot refreshCatalog() override { return trap<app::CatalogRefreshSnapshot>(); }
    app::CatalogRefreshSnapshot loadCachedCatalog() override { return trap<app::CatalogRefreshSnapshot>(); }
    client::CatalogRefreshStateLoad loadCatalogRefreshState() override
    { return trap<client::CatalogRefreshStateLoad>(); }
    client::CatalogRefreshStateStoreError saveCatalogRefreshState(const client::CatalogRefreshState&) override
    { return trap<client::CatalogRefreshStateStoreError>(); }

private:
    template <typename Value> Value trap()
    {
        ++observation_->optionalCalls;
        return {};
    }

    std::shared_ptr<Observation> observation_;
};

bool waitUntil(const std::function<bool()>& predicate)
{
    QElapsedTimer deadline;
    deadline.start();
    while (!predicate() && deadline.elapsed() < 5000) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
        std::this_thread::sleep_for(1ms);
    }
    return predicate();
}

template <typename Controller>
void checkIdleCycle(const unsigned cycle)
{
    const auto observed = std::make_shared<Observation>();
    {
        Controller controller(app::ClientLifecycleRuntimeFactory{[observed] {
            {
                const std::lock_guard lock(observed->threadMutex);
                observed->factoryThread = std::this_thread::get_id();
                ++observed->factories;
            }
            return std::make_unique<IdleRuntime>(observed);
        }});
        expect(controller.clientLifecycleConfigured(), "the injected orchestrator lifecycle must be configured");
        expect(controller.clientLifecycleState() == QStringLiteral("idle") && !controller.clientLifecycleBusy(),
            "construction must leave the full production orchestrator idle");
        expect(!controller.online() && !controller.canDisconnect() && !controller.connectionRequestedForTesting(),
            "construction published a connection or a connection request");
        expect(controller.metadataController() && controller.subscriptionController() &&
            controller.diagnosticsController() && controller.protectionController() &&
            controller.updateController() && controller.windowsUsersController(),
            "the full orchestrator omitted one of its Core service controllers");
        expect(observed->factories == 0U && observed->bootstraps == 0U,
            "construction must not invoke the lifecycle factory or bootstrap");
        unsigned lifecycleSignals = 0U;
        QObject::connect(&controller, &app::ClientOrchestrator::clientLifecycleChanged,
            &controller, [&lifecycleSignals] { ++lifecycleSignals; });
        controller.startClientLifecycle(false);
        expect(waitUntil([&] {
            return observed->bootstraps == 1U && lifecycleSignals > 0U && !controller.clientLifecycleBusy() &&
                controller.clientLifecycleState() == QStringLiteral("unenrolled");
        }), "the full production orchestrator did not finish inert bootstrap");
        expect(controller.clientNeedsAccessKey() && !controller.clientProfileReady() &&
            !controller.online() && !controller.canDisconnect() && !controller.connectionRequestedForTesting(),
            "empty-identity bootstrap unexpectedly admitted a connection");
        QEventLoop idle;
        QTimer::singleShot(50, &idle, &QEventLoop::quit);
        idle.exec();
        expect(observed->factories == 1U && observed->bootstraps == 1U &&
            observed->destructions == 0U && observed->optionalCalls == 0U,
            "idle orchestration performed extra composition/bootstrap or optional effects");
        {
            const std::lock_guard lock(observed->threadMutex);
            expect(observed->factoryThread != observed->mainThread &&
                observed->bootstrapThread == observed->factoryThread,
                "factory and bootstrap must run on the same non-main lifecycle worker");
        }
        controller.shutdownForTesting();
        controller.shutdownForTesting();
        expect(!controller.online() && !controller.connectionRequestedForTesting(),
            "repeated inert shutdown revived a connection request");
    }
    expect(observed->factories == 1U && observed->bootstraps == 1U &&
        observed->destructions == 1U && observed->optionalCalls == 0U,
        "shutdown must destroy exactly one inert runtime without extra effects");
    {
        const std::lock_guard lock(observed->threadMutex);
        expect(observed->destructionThread == observed->factoryThread,
            "the inert runtime was not destroyed on its original worker");
    }
    const auto protectionReadsAtShutdown = observed->protectionReads.load();
    QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
    expect(observed->optionalCalls == 0U && observed->bootstraps == 1U &&
        observed->protectionReads == protectionReadsAtShutdown,
        "a queued continuation survived orchestrator shutdown");
    std::cout << "PASS full orchestrator idle cycle " << cycle
              << ": factory=1 bootstrap=1 destruction=1 optional=0 worker-affinity=preserved protectionReads="
              << protectionReadsAtShutdown << '\n';
}

// Independent binding oracle: each authority dimension changes alone. No
// production factory, native agent, session transport, DPAPI store or Connect
// is invoked by this seam. The oracle does not call serviceRecoveryPending to
// compute its expected answer.
class RecoveryCounterAgent final : public failover::IVpnAgent, public agent::ILocalAgentSessionControl {
public:
    std::uint64_t sequence{7U};
    unsigned mutableCalls{0U};
    void enableKillSwitch() override { ++mutableCalls; }
    void disableKillSwitch() override { ++mutableCalls; }
    bool isKillSwitchEnabled() const override { return false; }
    failover::AgentConnectResult connect(const failover::Candidate&) override
    { ++mutableCalls; return failover::AgentConnectResult::failure("inert_test_trap"); }
    void disconnect() override { ++mutableCalls; }
    failover::HealthSnapshot health() override { ++mutableCalls; return {}; }
    void cancelPendingConnect() noexcept override { ++mutableCalls; }
    bool adoptServiceSession(const agent::LocalAgentSessionResult&, const std::vector<failover::Candidate>&) override
    { ++mutableCalls; return false; }
    std::uint64_t acceptedConnectSequence() const noexcept override { return sequence; }
};

class RecoveryHarness final : public app::ClientOrchestrator {
public:
    RecoveryHarness() : ClientOrchestrator(app::ClientLifecycleRuntimeFactory{}) {}
    void checkIndependentBindings()
    {
        const auto first = std::make_shared<RecoveryCounterAgent>();
        const auto second = std::make_shared<RecoveryCounterAgent>();
        configuredAgent_ = first;
        requestGeneration_ = 41U;
        expect(!serviceRecoveryPending(), "recovery exists before its explicit capture");
        beginServiceRecovery();
        expect(serviceRecoveryPending(), "exact request/agent/accepted-Connect binding was refused");
        ++requestGeneration_;
        expect(!serviceRecoveryPending(), "a different request inherited the old recovery allowance");
        --requestGeneration_;
        expect(serviceRecoveryPending(), "request-only oracle lost the exact saved binding");
        configuredAgent_ = second;
        expect(!serviceRecoveryPending(), "a different agent object inherited the old recovery allowance");
        configuredAgent_ = first;
        expect(serviceRecoveryPending(), "agent-only oracle lost the exact saved binding");
        ++first->sequence;
        expect(!serviceRecoveryPending(), "an accepted fallback Connect inherited the old native health budget");
        beginServiceRecovery();
        expect(serviceRecoveryPending(), "new explicit recovery capture did not bind accepted Connect");
        serviceRecoveryRequest_.reset();
        expect(!serviceRecoveryPending(), "retired recovery capture remained authoritative");
        expect(first->mutableCalls == 0U && second->mutableCalls == 0U,
            "recovery binding inspection issued a mutable agent/session/health call");
        configuredAgent_.reset();
        shutdownForTesting();
        std::cout << "PASS independent recovery oracle: request, agent instance and accepted Connect are all required; mutable calls=0\n";
    }
};

struct PoolObservation {
    unsigned stages{0U};
    unsigned catalogMutations{0U};
    std::atomic<unsigned> externalEffects{0U};
    bool connectionActive{false};
    bool tunnelUp{false};
    QString stagedKey;
};

class InertKeyPool final : public app::ClientKeyPool {
public:
    explicit InertKeyPool(std::shared_ptr<PoolObservation> observed) : observed_(std::move(observed)) {}
    QVariantList keys() const override { return {}; }
    bool busy() const noexcept override { return false; }
    bool available() const noexcept override { return true; }
    QString serverIdForKey(const QString& key) const override
    { return key == QStringLiteral("fixture-key") ? QStringLiteral("fixture-server") : QString{}; }
    QString protocolForKey(const QString&) const override { return QStringLiteral("wireguard"); }
    std::optional<client::SelfHostedKeyMetadata> metadataForKey(const QString&) const override { return {}; }
    client::OwnLocalNetworkOptions localNetworkOptions() const override
    {
        const auto observed = observed_;
        client::OwnLocalNetworkOptions options;
        // Supply every effect seam. Even a regression that creates a room
        // client cannot select a default production store or transport.
        options.agentFactory = [observed]() -> std::unique_ptr<agent::ILocalAgentClient> {
            ++observed->externalEffects; return {};
        };
        options.load = [observed](const auto&) { ++observed->externalEffects; return client::OwnLocalNetworkIdentityLoad{}; };
        options.save = [observed](const auto&, const auto&) { ++observed->externalEffects; return false; };
        options.routeProof = [observed](const auto&, const auto&) { ++observed->externalEffects; return false; };
        options.send = [observed](const auto&, const auto&, const auto&, std::stop_token) {
            ++observed->externalEffects; return client::OwnLocalNetworkHttpReply{};
        };
        return options;
    }
    bool updateLocalNetworkRoutes(const QString&, const QString&, const QStringList&, qint64, bool& changed) override
    { ++observed_->catalogMutations; changed = false; return false; }
    void setConnectionActive(const bool active) noexcept override { observed_->connectionActive = active; }
    void setTunnelUp(const bool up) noexcept override { observed_->tunnelUp = up; }
    bool removeKey(const QString&) override { ++observed_->catalogMutations; return false; }
    bool removeServer(const QString&) override { ++observed_->catalogMutations; return false; }
    bool clearCatalog() override { ++observed_->catalogMutations; return false; }
    void stageForConnection(const QString& key) override
    {
        ++observed_->stages;
        observed_->stagedKey = key;
        emit stageFailed(key); // deterministic refused stage, never a native admission
    }
    void renewLocalNetworkLease(const QString&, std::uint64_t) override { ++observed_->catalogMutations; }
    void invalidateLocalNetworkRouteLease(const QString&) override { ++observed_->catalogMutations; }
    void cancelInstaller() override { ++observed_->catalogMutations; }
    void resetInstaller() override { ++observed_->catalogMutations; }
    void publishChange() { emit changed(); }
    void publishStaleCallbacks()
    {
        emit connectionReady(QStringLiteral("stale-key"), {}, {}, {});
        emit stageFailed(QStringLiteral("stale-key"));
        emit localNetworkLeaseRenewed(QStringLiteral("stale-key"), 1U, false);
    }
private:
    std::shared_ptr<PoolObservation> observed_;
};

void checkKeyPoolPort()
{
    const auto observed = std::make_shared<PoolObservation>();
    QTemporaryDir intentSettings;
    expect(intentSettings.isValid(), "saved-key intent test directory unavailable");
    unsigned vpnFactories = 0U;
    app::ClientOrchestrator controller(app::ClientLifecycleRuntimeFactory{},
        app::LocalAgentVpnAgentFactory{[&vpnFactories](agent::LocalAgentVpnProfileBinding)
            -> std::unique_ptr<failover::IVpnAgent> { ++vpnFactories; return {}; }});
    controller.enableDesktopConnectionIntent(intentSettings.filePath(QStringLiteral("intent.ini")));
    auto pool = std::make_unique<InertKeyPool>(observed);
    InertKeyPool second(std::make_shared<PoolObservation>());
    unsigned poolSignals = 0U, routeSignals = 0U;
    QObject::connect(&controller, &app::ClientOrchestrator::keyPoolChanged, &controller, [&] { ++poolSignals; });
    QObject::connect(&controller, &app::ClientOrchestrator::routeDataChanged, &controller, [&] { ++routeSignals; });
    controller.setKeyPool(pool.get());
    expect(controller.keyPool() == pool.get() && poolSignals == 1U,
        "inert saved-key port was not installed and announced exactly once");
    controller.setKeyPool(&second);
    controller.setKeyPool(nullptr);
    expect(controller.keyPool() == pool.get() && poolSignals == 1U,
        "a second source replaced the installed saved-key port");
    const auto routesBefore = routeSignals;
    pool->publishChange();
    expect(poolSignals == 2U && routeSignals == routesBefore + 1U,
        "saved-key changed signal did not preserve the key/route notification pair");
    pool->publishStaleCallbacks();
    expect(observed->stages == 0U && !controller.poolConnectionPending() && vpnFactories == 0U,
        "a stale saved-key callback admitted or staged an unrelated connection");
    expect(controller.connectPoolKey(QStringLiteral("fixture-key")),
        "explicit saved-key selection never reached its injected staging port");
    expect(observed->stages == 1U && observed->stagedKey == QStringLiteral("fixture-key") &&
        !controller.poolConnectionPending() && !controller.poolSourceActive(),
        "refused stage left a pending or admitted binding");
    expect(!controller.connectionRequestedForTesting() && !controller.online() && !observed->tunnelUp,
        "refused stage retained Connect intent or invented an active tunnel");
    expect(!observed->connectionActive,
        "refused stage left the catalog marked as held by a tunnel attempt");
    expect(vpnFactories == 0U && observed->catalogMutations == 0U && observed->externalEffects == 0U,
        "saved-key callback touched catalog/installer/native/network/storage effects");
    const auto signalsBeforeDestruction = poolSignals;
    pool.reset();
    expect(controller.keyPool() == nullptr && poolSignals == signalsBeforeDestruction + 1U,
        "destroyed saved-key port retained a dangling controller binding or lost notification");
    controller.shutdownForTesting();
    QCoreApplication::processEvents(QEventLoop::AllEvents, 10);
    expect(vpnFactories == 0U && observed->catalogMutations == 0U && observed->externalEffects == 0U,
        "a saved-key continuation escaped the source destruction/shutdown barrier");
    std::cout << "PASS inert ClientKeyPool port: signals, single source, stale callbacks, refused stage and destruction; native/store/network calls=0\n";
}

#ifdef DEVOUR_A2_GUI_ADAPTER
struct ExpectedProperty {
    const char* type;
    const char* name;
    const char* notify;
    bool writable;
    bool constant;
};
struct ExpectedMethod { const char* signature; const char* result; bool signal; };

// Frozen from the original .42/A1 header before extraction, not generated
// from either current adapter or orchestrator when this test runs. Explicit
// additions record later presentation contract changes.
static const ExpectedProperty expectedProperties[] = {
    {"QObject*", "keyPool", "keyPoolChanged", false, false},
    {"bool", "poolSourceActive", "keyPoolChanged", false, false},
    {"bool", "poolConnectionPending", "keyPoolChanged", false, false},
    {"QString", "selectedPoolKeyId", "keyPoolChanged", false, false},
    {"QString", "selectedPoolProtocol", "keyPoolChanged", false, false},
    {"QString", "selectedPoolServerLabel", "keyPoolChanged", false, false},
    {"bool", "applicationResetBusy", "applicationResetChanged", false, false},
    {"QString", "applicationResetError", "applicationResetChanged", false, false},
    {"bool", "windowVisible", "windowVisibleChanged", true, false},
    {"QStringList", "unavailableProtocolMessages", "unavailableProtocolMessagesChanged", false, false},
    {"quint32", "translationRevision", "translationChanged", false, false},
    {"QString", "connectionState", "connectionChanged", false, false},
    {"QString", "activeCandidateId", "connectionChanged", false, false},
    {"QString", "activeEntryCode", "connectionChanged", false, false},
    {"QString", "activeProtocol", "connectionChanged", false, false},
    {"QString", "activePublicProtocol", "connectionChanged", false, false},
    {"QString", "activeRouteSummary", "presentationChanged", false, false},
    {"QString", "activeProtocolName", "connectionChanged", false, false},
    {"QString", "standbyState", "connectionChanged", false, false},
    {"QString", "standbyProofState", "connectionChanged", false, false},
    {"QString", "standbyProofKind", "connectionChanged", false, false},
    {"double", "standbyProofAgeMilliseconds", "connectionChanged", false, false},
    {"quint32", "standbyLastProofError", "connectionChanged", false, false},
    {"ClientOrchestrator::NameRulesDnsState", "nameRulesDnsState", "connectionChanged", false, false},
    {"QString", "standbyUnavailableReason", "connectionChanged", false, false},
    {"QString", "standbyErrorCode", "connectionChanged", false, false},
    {"QString", "standbyRouteSummary", "presentationChanged", false, false},
    {"int", "standbyEligibleCandidateCount", "connectionChanged", false, false},
    {"QString", "connectionProgress", "presentationChanged", false, false},
    {"bool", "online", "connectionChanged", false, false},
    {"double", "sessionReceivedBytes", "connectionChanged", false, false},
    {"double", "sessionSentBytes", "connectionChanged", false, false},
    {"bool", "trafficCountersAvailable", "connectionChanged", false, false},
    {"bool", "automaticBackupAvailable", "connectionChanged", false, false},
    {"bool", "egressCheckFailing", "connectionChanged", false, false},
    {"bool", "busy", "connectionChanged", false, false},
    {"bool", "stopping", "connectionChanged", false, false},
    {"bool", "stopRetryAvailable", "connectionChanged", false, false},
    {"int", "automaticReconnectSeconds", "connectionChanged", false, false},
    {"bool", "offlineProtected", "connectionChanged", false, false},
    {"bool", "prototypeProtectionEnabled", "connectionChanged", false, false},
    {"QString", "protectionState", "connectionChanged", false, false},
    {"bool", "trafficProtected", "connectionChanged", false, false},
    {"QVariantList", "tunnelPaths", "connectionChanged", false, false},
    {"bool", "canStart", "connectionChanged", false, false},
    {"QString", "startUnavailableReason", "presentationChanged", false, false},
    {"bool", "canDisconnect", "connectionChanged", false, false},
    {"bool", "desktopRestorePending", "connectionChanged", false, false},
    {"bool", "startupConnectBlocked", "connectionChanged", false, false},
    {"bool", "canRetry", "connectionChanged", false, false},
    {"bool", "demoMode", "", false, true},
    {"bool", "clientPolicyAvailable", "clientLifecycleChanged", false, false},
    {"bool", "clientPolicyBusy", "clientLifecycleChanged", false, false},
    {"bool", "clientPolicyFresh", "clientLifecycleChanged", false, false},
    {"bool", "clientPolicyRestricted", "clientLifecycleChanged", false, false},
    {"bool", "clientPolicyUpdateRecommended", "clientLifecycleChanged", false, false},
    {"QString", "clientPolicyMinimumVersion", "clientLifecycleChanged", false, false},
    {"QString", "clientPolicyRecommendedVersion", "clientLifecycleChanged", false, false},
    {"QString", "clientPolicyError", "clientLifecycleChanged", false, false},
    {"QObject*", "metadataController", "", false, true},
    {"QObject*", "devicesController", "", false, true},
    {"QObject*", "localNetworkController", "", false, true},
    {"QVariantMap", "devicePairing", "devicePairingChanged", false, false},
    {"QObject*", "subscriptionController", "", false, true},
    {"QObject*", "diagnosticsController", "", false, true},
    {"QObject*", "protectionController", "", false, true},
    {"QObject*", "updateController", "", false, true},
    {"QObject*", "updateDiscoveryController", "", false, true},
    {"QObject*", "windowsUsersController", "", false, true},
    {"QString", "protectionRecoveryMessage", "presentationChanged", false, false},
    {"bool", "protectionRecoveryBusy", "presentationChanged", false, false},
    {"QString", "diagnosticsState", "diagnosticsChanged", false, false},
    {"bool", "openVpnLanAvailable", "openVpnLanChanged", false, false},
    {"bool", "openVpnLanParentReady", "connectionChanged", false, false},
    {"bool", "openVpnLanBusy", "openVpnLanChanged", false, false},
    {"bool", "openVpnLanConnected", "openVpnLanChanged", false, false},
    {"bool", "openVpnLanCleanupRequired", "openVpnLanChanged", false, false},
    {"bool", "openVpnLanProtectionRetained", "openVpnLanChanged", false, false},
    {"QString", "openVpnLanState", "openVpnLanChanged", false, false},
    {"QString", "openVpnLanError", "openVpnLanChanged", false, false},
    {"QStringList", "openVpnLanRoutes", "openVpnLanChanged", false, false},
    {"bool", "openVpnLanProfileCaAndServerEkuOnly", "openVpnLanProfileInspectionChanged", false, false},
    {"bool", "openVpnLanProfileInspecting", "openVpnLanProfileInspectionChanged", false, false},
    {"QString", "openVpnComponentState", "openVpnLanChanged", false, false},
    {"QString", "openVpnLegacyVersion", "openVpnLanChanged", false, false},
    {"QString", "openVpnUnavailableReason", "openVpnLanChanged", false, false},
    {"bool", "clientLifecycleConfigured", "clientLifecycleChanged", false, false},
    {"bool", "clientLifecycleBusy", "clientLifecycleChanged", false, false},
    {"bool", "clientServiceStarting", "presentationChanged", false, false},
    {"QString", "clientLifecycleState", "clientLifecycleChanged", false, false},
    {"QString", "clientLifecycleError", "clientLifecycleChanged", false, false},
    {"QString", "homeActionError", "homeActionTextChanged", false, false},
    {"bool", "clientProfileReady", "clientProfileReadyChanged", false, false},
    {"bool", "clientCanImportProfile", "clientLifecycleChanged", false, false},
    {"QString", "clientProfileImportState", "clientLifecycleChanged", false, false},
    {"QString", "clientProfileImportError", "clientLifecycleChanged", false, false},
    {"QString", "clientProfileImportRequest", "clientLifecycleChanged", false, false},
    {"bool", "clientNeedsAccessKey", "clientLifecycleChanged", false, false},
    {"bool", "clientRecoverable", "clientLifecycleChanged", false, false},
    {"QVariantList", "clientAccounts", "clientAccountsChanged", false, false},
    {"bool", "friendInviteTrialStatusSupported", "", false, true},
    {"bool", "applicationInviteRedemptionSupported", "", false, true},
    {"bool", "clientCanSwitchAccount", "clientLifecycleChanged", false, false},
    {"QString", "clientAccountError", "clientLifecycleChanged", false, false},
    {"bool", "canResetLocalKeys", "clientLifecycleChanged", false, false},
    {"bool", "clientCanDeactivate", "clientLifecycleChanged", false, false},
    {"bool", "clientPendingDeactivation", "clientLifecycleChanged", false, false},
    {"bool", "clientCatalogBusy", "clientLifecycleChanged", false, false},
    {"bool", "clientCatalogReady", "clientLifecycleChanged", false, false},
    {"QString", "clientCatalogError", "clientLifecycleChanged", false, false},
    {"QString", "clientCatalogSource", "clientLifecycleChanged", false, false},
    {"QString", "clientCatalogScheduleError", "clientLifecycleChanged", false, false},
    {"QStringList", "clientCatalogProtocols", "clientLifecycleChanged", false, false},
    {"QString", "managedProtocolPin", "connectionChanged", false, false},
    {"QString", "routePreferenceError", "connectionChanged", false, false},
    {"QString", "routeValidationContext", "routeValidationContextChanged", false, false},
    {"QString", "otherVpnName", "connectionChanged", false, false},
    {"QString", "connectionFailure", "connectionChanged", false, false},
    {"int", "eligibleCandidateCount", "connectionChanged", false, false},
    {"QVariantList", "entryServers", "routeDataChanged", false, false},
    {"QString", "exitRegion", "routeDataChanged", false, false},
    {"QString", "temporaryExitRegion", "connectionChanged", false, false},
    {"QVariantMap", "subscription", "subscriptionDataChanged", false, false},
    {"QVariantMap", "exits", "clientLifecycleChanged", false, false},
    {"int", "exitSwitchElapsedSeconds", "exitSwitchProgressChanged", false, false},
};
static const ExpectedMethod expectedMethods[] = {
    {"resetApplicationData(QObject*,QObject*,QObject*)", "bool", false},
    {"connectPoolKey(const QString&)", "bool", false},
    {"useOperatorProfile()", "bool", false},
    {"removePoolKey(const QString&)", "bool", false},
    {"removePoolServer(const QString&)", "bool", false},
    {"setWindowVisible(bool)", "void", false},
    {"clientPolicyFlagEnabled(const QString&)", "bool", false},
    {"refreshClientPolicy()", "void", false},
    {"refreshOpenVpnLanStatus()", "void", false},
    {"installOpenVpnComponent()", "void", false},
    {"openInstalledApps()", "void", false},
    {"connectOpenVpnLanFile(const QUrl&,const QString&,const QString&)", "void", false},
    {"inspectOpenVpnLanFile(const QUrl&)", "void", false},
    {"disconnectOpenVpnLan()", "void", false},
    {"releaseOpenVpnLanProtection()", "void", false},
    {"resetLocalKeys()", "void", false},
    {"clearHomeActionError()", "void", false},
    {"reportConnectPreparationFailure()", "void", false},
    {"reportConnectionButtonPress()", "void", false},
    {"backgroundApplication()", "void", false},
    {"selectExit(const QString&)", "void", false},
    {"start()", "void", false},
    {"reconnectWithProtocol(const QString&)", "bool", false},
    {"setManagedProtocolPin(const QString&)", "bool", false},
    {"setEntryPool(const QStringList&)", "bool", false},
    {"reconnectWithEntryPool(const QStringList&)", "bool", false},
    {"stop()", "void", false},
    {"cancelConnection()", "void", false},
    {"cancelDesktopRestore()", "void", false},
    {"retry()", "void", false},
    {"formatAccessKeyInput(const QString&)", "QString", false},
    {"isCompleteAccessKey(const QString&)", "bool", false},
    {"isAccessKeyInputRejected(const QString&)", "bool", false},
    {"accessKeyInputGuidance(const QString&)", "QString", false},
    {"accessKeyInputLength()", "int", false},
    {"activateWithAccessKey(const QString&)", "void", false},
    {"beginNewAccessKey()", "void", false},
    {"recoverClient()", "void", false},
    {"deactivateClient()", "void", false},
    {"finishClientDeactivation()", "void", false},
    {"cancelClientDeactivation()", "void", false},
    {"replaceAccessKey(const QString&)", "void", false},
    {"switchClientAccount(const QString&)", "void", false},
    {"addAccessKey(const QString&)", "void", false},
    {"countryName(const QString&,bool)", "QString", false},
    {"flagSource(const QString&)", "QString", false},
    {"importSignedProfileText(const QString&)", "void", false},
    {"importSignedProfileFile(const QUrl&)", "void", false},
    {"prepareOfflineProfileRequest()", "void", false},
    {"beginDevicePairing(const QString&)", "bool", false},
    {"resumeDevicePairing()", "bool", false},
    {"pollDevicePairing()", "bool", false},
    {"completeDevicePairing()", "bool", false},
    {"requestMetadataReport(const QString&)", "void", false},
    {"refreshProtectionStatus()", "void", false},
    {"releaseOwnedProtection()", "bool", false},
    {"recoverOwnedProtection()", "bool", false},
    {"openConnectionDiagnostics()", "void", false},
    {"renewSubscription()", "bool", false},
    {"refreshSubscription()", "void", false},
    {"setSubscriptionNotificationAvailable(bool)", "void", false},
    {"subscriptionNotificationActivated()", "void", false},
    {"keyPoolChanged()", "void", true},
    {"presentationChanged()", "void", true},
    {"unavailableProtocolMessagesChanged()", "void", true},
    {"homeActionTextChanged()", "void", true},
    {"clientAccountsChanged()", "void", true},
    {"translationChanged()", "void", true},
    {"windowVisibleChanged()", "void", true},
    {"devicePairingChanged()", "void", true},
    {"connectionChanged()", "void", true},
    {"clientLifecycleChanged()", "void", true},
    {"exitSwitchProgressChanged()", "void", true},
    {"clientProfileReadyChanged()", "void", true},
    {"applicationResetChanged()", "void", true},
    {"homeActionErrorChanged()", "void", true},
    {"routeDataChanged()", "void", true},
    {"routeValidationContextChanged()", "void", true},
    {"diagnosticsChanged()", "void", true},
    {"openVpnLanChanged()", "void", true},
    {"openVpnLanProfileInspectionChanged()", "void", true},
    {"diagnosticReportRequested(const QString&)", "void", true},
    {"subscriptionDataChanged()", "void", true},
    {"subscriptionReminderMessage(const QString&,const QString&)", "void", true},
    {"focusSubscriptionRequested()", "void", true},
};

void checkGuiMetaobjectParity()
{
    const auto& meta = app::ApplicationController::staticMetaObject;
    expect(meta.superClass() == &app::ClientOrchestrator::staticMetaObject,
        "GUI adapter does not use the same in-process orchestrator object");
    expect(meta.propertyCount() == static_cast<int>(std::size(expectedProperties)) + QObject::staticMetaObject.propertyCount(),
        "the effective GUI Q_PROPERTY count changed across extraction");
    for (const auto& expected : expectedProperties) {
        const int index = meta.indexOfProperty(expected.name);
        expect(index >= 0, expected.name);
        const auto property = meta.property(index);
        const auto expectedType = QByteArray(expected.type) == "quint32"
            ? QMetaType::fromType<quint32>()
            : QByteArray(expected.type) == "ClientOrchestrator::NameRulesDnsState"
                ? QMetaType::fromType<app::ClientOrchestrator::NameRulesDnsState>() : QMetaType::fromName(expected.type);
        expect(property.metaType() == expectedType && property.isReadable() &&
            property.isWritable() == expected.writable && property.isConstant() == expected.constant,
            expected.name);
        expect(property.hasNotifySignal() == (expected.notify[0] != '\0'), expected.name);
        if (property.hasNotifySignal()) expect(property.notifySignal().name() == expected.notify, expected.name);
    }
    for (const auto& expected : expectedMethods) {
        const auto normalized = QMetaObject::normalizedSignature(expected.signature);
        const int index = meta.indexOfMethod(normalized.constData());
        expect(index >= 0, expected.signature);
        const auto method = meta.method(index);
        expect(method.returnMetaType() == QMetaType::fromName(expected.result) &&
            method.access() == QMetaMethod::Public &&
            (method.methodType() == QMetaMethod::Signal) == expected.signal,
            expected.signature);
    }
    std::cout << "PASS frozen effective GUI metaobject: properties=" << std::size(expectedProperties)
              << " invokables/signals=" << std::size(expectedMethods) << "; same in-process runtime base\n";
}
#endif

} // namespace

int main(int argc, char** argv)
{
    QCoreApplication application(argc, argv);
    QCoreApplication::setOrganizationName(QStringLiteral("DevourCliA2Tests"));
    QCoreApplication::setApplicationName(QStringLiteral("HeadlessClientOrchestrator"));
    try {
        QTemporaryDir sandbox(QDir::tempPath() + QStringLiteral("/devour-cli-a2-headless-XXXXXX"));
        expect(sandbox.isValid(), "cannot create the settings sandbox below TEMP");
        QSettings::setDefaultFormat(QSettings::IniFormat);
        QSettings::setPath(QSettings::IniFormat, QSettings::UserScope, sandbox.path());
        QSettings::setPath(QSettings::IniFormat, QSettings::SystemScope, sandbox.path());
        expect(QDir::fromNativeSeparators(QSettings().fileName()).startsWith(sandbox.path() + QLatin1Char('/')),
            "default QSettings escaped the temporary sandbox");
        checkIdleCycle<app::ClientOrchestrator>(1U);
        checkIdleCycle<app::ClientOrchestrator>(2U);
        RecoveryHarness{}.checkIndependentBindings();
        checkKeyPoolPort();
#ifdef DEVOUR_A2_GUI_ADAPTER
        checkGuiMetaobjectParity();
        checkIdleCycle<app::ApplicationController>(3U);
#endif
        QSettings settings;
        settings.sync();
        expect(settings.status() == QSettings::NoError, "sandboxed settings failed to synchronize");
        std::cout << "PASS QCoreApplication full orchestrator construction, production lifecycle worker, repeated shutdown; no platform factory or optional effects\n";
        return EXIT_SUCCESS;
    } catch (const std::exception& exception) {
        std::cerr << "FAIL headless client runtime: " << exception.what() << '\n';
        return EXIT_FAILURE;
    }
}
