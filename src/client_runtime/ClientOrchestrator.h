#pragma once

#include "app/ClientLifecycleController.h"
#include "app/ClientMetadataController.h"
#include "app/ClientSubscriptionController.h"
#include "app/ClientDevicesController.h"
#include "app/LocalNetworkController.h"
#include "app/DiagnosticsController.h"
#include "app/ProtectionController.h"
#include "app/ClientUpdateController.h"
#include "app/ClientUpdateDiscoveryController.h"
#include "app/WindowsUsersController.h"
#include "client_runtime/OperationAdmission.h"
#include "client_runtime/RuntimeIntentTunnelAgent.h"
#include "agent/OpenVpnLanContract.h"
#if defined(__linux__) && !defined(__ANDROID__)
#include "agent/linux/LinuxAgentIpcContract.h"
#endif
#include "agent/UnavailableVpnAgent.h"
#include "failover/Clock.h"
#include "failover/FailoverController.h"
#include "failover/FailoverTypes.h"
#include "failover/IVpnAgent.h"
#include "failover/SingleTunnelAgentAdapter.h"

#include <QObject>
#include <QPointer>
#include <QString>
#include <QStringList>
#include <QTimer>
#include <QThread>
#include <QVariantList>

#include <array>
#include <cstdint>
#include <memory>
#include <functional>
#include <chrono>
#include <optional>
#include <string>
#include <unordered_set>
#include <utility>
#include <vector>

#ifndef DEVOUR_ENABLE_DEMO_MODE
#define DEVOUR_ENABLE_DEMO_MODE 1
#endif

#if DEVOUR_ENABLE_DEMO_MODE
#include "agent/common/FakeVpnAgent.h"
#endif

namespace devour::agent::mobile { struct MobileVpnStandbyObservation; }
namespace devour::client_runtime { class RuntimeCommands; class RuntimeAccountCommands; }

namespace devour::app {

class ClientKeyPool;
class OwnLocalNetworkController;
class RuntimePresentationView;
#ifdef _WIN32
struct WindowsForeignVpnRouteSource;
#endif

// Runtime-only receipt projection. Status polls cannot complete an older
// mutation; only that mutation's captured worker callback publishes a result.
struct RuntimeAuxiliaryObservation {
    quint64 sourceEpoch{}, sequence{}, completedSequence{};
    QString operation;
    bool pending{};
    agent::OpenVpnLanStatus result;
};

// The Core/Network connection owner shared by the in-process GUI and inert
// runtime hosts. Presentation remains in the ApplicationController adapter.
class ClientOrchestrator : public QObject {
    Q_OBJECT

public:
    enum class NameRulesDnsState : std::uint8_t {
        Unavailable = static_cast<std::uint8_t>(agent::LocalAgentNameRulesDnsState::Unavailable),
        Active = static_cast<std::uint8_t>(agent::LocalAgentNameRulesDnsState::Active),
        PausedDnsUnavailable = static_cast<std::uint8_t>(agent::LocalAgentNameRulesDnsState::PausedDnsUnavailable),
        ProtectedDnsUnavailable = static_cast<std::uint8_t>(agent::LocalAgentNameRulesDnsState::ProtectedDnsUnavailable),
    };
    Q_ENUM(NameRulesDnsState)

    [[nodiscard]] quint32 translationRevision() const noexcept { return translationRevision_; }
    // Refresh display bindings without publishing lifecycle/connection events:
    // those events can trigger automatic connection or finish an activation.

    using SessionControlClientFactory =
        std::function<std::unique_ptr<agent::ILocalAgentClient>()>;
    using OpenVpnLanClientFactory =
        std::function<std::unique_ptr<agent::ILocalAgentClient>()>;
    [[nodiscard]] QObject* keyPool() const noexcept;
    [[nodiscard]] bool poolSourceActive() const noexcept { return poolSourceActive_; }
    [[nodiscard]] bool poolConnectionPending() const noexcept { return !pendingPoolKeyId_.isEmpty(); }
    [[nodiscard]] QString selectedPoolKeyId() const { return selectedPoolKeyId_; }
    [[nodiscard]] QString selectedPoolProtocol() const;
    [[nodiscard]] QString applicationRoutingProtocol() const;

    [[nodiscard]] bool applicationResetBusy() const noexcept { return applicationResetBusy_; }
    [[nodiscard]] QString applicationResetError() const { return applicationResetError_; }
    Q_INVOKABLE bool resetApplicationData(QObject* splitDrafts = nullptr, QObject* preferences = nullptr,
        QObject* routingRules = nullptr);
    // Deletes the platform's log files as the last step of the reset.
    void setDiagnosticsEraser(std::function<bool()> eraser) { diagnosticsEraser_ = std::move(eraser); }
    void setKeyPool(ClientKeyPool* pool);
    Q_INVOKABLE bool connectPoolKey(const QString& keyId);
    Q_INVOKABLE bool useOperatorProfile();
    Q_INVOKABLE bool removePoolKey(const QString& keyId);
    Q_INVOKABLE bool removePoolServer(const QString& serverId);
    ~ClientOrchestrator() override;
    explicit ClientOrchestrator(QObject* parent = nullptr);
    explicit ClientOrchestrator(
        ClientLifecycleRuntimeFactory lifecycleFactory,
        QObject* parent = nullptr);
    ClientOrchestrator(
        ClientLifecycleRuntimeFactory lifecycleFactory,
        LocalAgentVpnAgentFactory vpnAgentFactory,
        QObject* parent = nullptr);
    ClientOrchestrator(
        ClientLifecycleRuntimeFactory lifecycleFactory,
        LocalAgentVpnAgentFactory vpnAgentFactory,
        FailoverPersistenceRuntimeFactory
            failoverPersistenceFactory,
        QObject* parent = nullptr);
    ClientOrchestrator(
        ClientLifecycleRuntimeFactory lifecycleFactory,
        LocalAgentVpnAgentFactory vpnAgentFactory,
        FailoverPersistenceRuntimeFactory
            failoverPersistenceFactory,
        CatalogRefreshSchedule catalogSchedule,
        CatalogRefreshJitterSource catalogJitterSource,
        QObject* parent = nullptr);
    ClientOrchestrator(
        std::vector<failover::Candidate> candidates,
        failover::FailoverPolicy policy,
        QObject* parent = nullptr);
    ClientOrchestrator(
        std::vector<failover::Candidate> candidates,
        failover::FailoverPolicy policy,
        ClientLifecycleRuntimeFactory lifecycleFactory,
        LocalAgentVpnAgentFactory vpnAgentFactory,
        FailoverPersistenceRuntimeFactory
            failoverPersistenceFactory,
        QObject* parent = nullptr);
    ClientOrchestrator(
        std::vector<failover::Candidate> candidates,
        failover::FailoverPolicy policy,
        ClientLifecycleRuntimeFactory lifecycleFactory,
        LocalAgentVpnAgentFactory vpnAgentFactory,
        FailoverPersistenceRuntimeFactory
            failoverPersistenceFactory,
        CatalogRefreshSchedule catalogSchedule,
        CatalogRefreshJitterSource catalogJitterSource,
        QObject* parent = nullptr);

    [[nodiscard]] QString connectionState() const;
    [[nodiscard]] bool serviceStopCleanupPending() const noexcept { return desktopOwnerStopCleanupPending_; }
    [[nodiscard]] bool awaitingDesktopOwnerStop() const noexcept
    {
        return desktopOwnerStopPending_ && !desktopOwnerStopAcknowledged_;
    }
    [[nodiscard]] bool desktopInstallerExitReady() const noexcept { return !desktopOwnerStopPending_; }
    [[nodiscard]] QString activeCandidateId() const;
    [[nodiscard]] QString activeEntryCode() const;
    [[nodiscard]] QString activeProtocol() const;
    [[nodiscard]] QString activePublicProtocol() const;


    [[nodiscard]] QString standbyState() const;
    [[nodiscard]] double standbyProofAgeMilliseconds() const noexcept;
    [[nodiscard]] QString standbyProofState() const;
    [[nodiscard]] QString standbyProofKind() const;
    [[nodiscard]] quint32 standbyLastProofError() const noexcept;
    [[nodiscard]] QString standbyUnavailableReason() const;
    [[nodiscard]] QString standbyErrorCode() const;

    [[nodiscard]] int standbyEligibleCandidateCount() const noexcept;

    // Display names: "WireGuard", "AmneziaWG", ...; the operator's entry name
    // (or its code in capitals); and both together, "ENX-03 (WireGuard)".



    [[nodiscard]] bool online() const noexcept;
    [[nodiscard]] bool windowVisible() const noexcept { return windowVisible_; }
    // QML reports tray/minimized visibility; startup stays active until the
    // first explicit visibility observation.
    Q_INVOKABLE void setWindowVisible(bool visible);
    // Cached-profile Ready may precede discovery/adoption of a service tunnel.
    [[nodiscard]] bool serviceSessionDiscoveryPending() const noexcept;
#if defined(__linux__) && !defined(__ANDROID__)
    void requireNewLinuxCliSession() noexcept { requireNewLinuxCliSession_ = true; }
    [[nodiscard]] bool linuxCliObservedActiveSession() const noexcept { return serviceConnectionActive_; }
#endif
    // IPC loss keeps the existing requested connection while the service
    // reconciles its journal and publishes fresh native readiness.
    [[nodiscard]] bool serviceConnectionRecoveryPending() const noexcept
    { return serviceRecoveryPending() && connectionRequested_; }
    [[nodiscard]] bool egressCheckFailing() const noexcept;
    [[nodiscard]] NameRulesDnsState nameRulesDnsState() const noexcept;
    [[nodiscard]] double sessionReceivedBytes() const noexcept;
    [[nodiscard]] double sessionSentBytes() const noexcept;
    [[nodiscard]] bool trafficCountersAvailable() const noexcept;
    [[nodiscard]] bool automaticBackupAvailable() const noexcept;
    [[nodiscard]] bool busy() const noexcept;
    // A user Stop/Cancel is queued or running.
    [[nodiscard]] bool stopping() const noexcept;
    // Automatic Stop confirmation gave up: the main button offers Stop
    // (cleanup retry) again instead of a dead "Unavailable".
    [[nodiscard]] bool stopRetryAvailable() const noexcept;
    [[nodiscard]] int automaticReconnectSeconds() const noexcept;
    [[nodiscard]] bool hasConnectionIntent() const noexcept
    { return connectionRequested_ || poolConnectRequested_ || desktopConnectionIntentToRestore_.has_value(); }
    [[nodiscard]] bool offlineProtected() const noexcept;
    [[nodiscard]] bool prototypeProtectionEnabled() const;
    [[nodiscard]] QString protectionState() const;
    [[nodiscard]] bool trafficProtected() const;

    [[nodiscard]] bool canStart() const noexcept;

    [[nodiscard]] bool canDisconnect() const noexcept;
    [[nodiscard]] bool startupConnectBlocked() const noexcept;
    [[nodiscard]] bool canRetry() const noexcept;
    [[nodiscard]] bool demoMode() const noexcept;
    [[nodiscard]] bool clientPolicyAvailable() const noexcept;
    [[nodiscard]] bool clientPolicyBusy() const noexcept;
    [[nodiscard]] bool clientPolicyFresh() const noexcept;
    [[nodiscard]] bool clientPolicyRestricted() const noexcept;
    [[nodiscard]] bool clientPolicyUpdateRecommended() const noexcept;
    [[nodiscard]] QString clientPolicyMinimumVersion() const;
    [[nodiscard]] QString clientPolicyRecommendedVersion() const;
    [[nodiscard]] QString clientPolicyError() const;
    Q_INVOKABLE bool clientPolicyFlagEnabled(const QString& name) const;
    Q_INVOKABLE void refreshClientPolicy();
    void retryClientLifecycleInitialization();
    void setSplitTunnelRefreshCallback(std::function<void()> refresh);
    void refreshSplitTunnelPolicy();
    void splitTunnelPolicyUpdated();
    void applySplitTunnelPolicyUpdate();
    [[nodiscard]] QString diagnosticsState() const;
    [[nodiscard]] bool openVpnLanAvailable() const noexcept;
    [[nodiscard]] bool openVpnLanParentReady() const noexcept;
    [[nodiscard]] bool openVpnLanBusy() const noexcept;
    [[nodiscard]] bool openVpnLanConnected() const noexcept;
    [[nodiscard]] bool openVpnLanCleanupRequired() const noexcept;
    [[nodiscard]] bool openVpnLanProtectionRetained() const noexcept;
    [[nodiscard]] QString openVpnLanState() const;
    [[nodiscard]] QString openVpnLanError() const;
    [[nodiscard]] QStringList openVpnLanRoutes() const;
    [[nodiscard]] bool openVpnLanProfileCaAndServerEkuOnly() const noexcept
    { return openVpnLanProfileCaAndServerEkuOnly_; }
    [[nodiscard]] bool openVpnLanProfileInspecting() const noexcept
    { return openVpnLanProfileInspecting_; }
    [[nodiscard]] const RuntimeAuxiliaryObservation& runtimeAuxiliaryObservation() const noexcept
    { return runtimeAuxiliaryObservation_; }
    // Installed once by the platform composition. The factory and every LAN
    // command run on a separate serialized worker, never on the primary agent.
    void setOpenVpnLanClientFactory(OpenVpnLanClientFactory factory);
    Q_INVOKABLE void refreshOpenVpnLanStatus();
    Q_INVOKABLE void inspectOpenVpnLanFile(const QUrl& file);
    [[nodiscard]] QString openVpnComponentState() const;
    [[nodiscard]] QString openVpnLegacyVersion() const;
    [[nodiscard]] QString openVpnUnavailableReason() const;
    // Installs the OpenVPN component with administrator approval (UAC). The
    // VPN service restarts, so only while the VPN is disconnected.
    Q_INVOKABLE void installOpenVpnComponent();
    // Windows "Installed apps", where the old OpenVPN is removed.

    Q_INVOKABLE void connectOpenVpnLanFile(
        const QUrl& file, const QString& routes, const QString& serverNameOverride);
    Q_INVOKABLE void disconnectOpenVpnLan();
    Q_INVOKABLE void releaseOpenVpnLanProtection();
    [[nodiscard]] bool clientLifecycleConfigured() const noexcept;
    [[nodiscard]] bool clientLifecycleBusy() const noexcept;
    [[nodiscard]] int exitSwitchElapsedSeconds() const noexcept;
    [[nodiscard]] bool clientServiceStarting() const noexcept;
    [[nodiscard]] QString clientLifecycleState() const;
    [[nodiscard]] QString clientLifecycleError() const;
#if defined(__linux__) && !defined(__ANDROID__)
    [[nodiscard]] QString linuxStartupRecoveryStatus();
    [[nodiscard]] static QString linuxStartupRecoveryFailureMessage();
    [[nodiscard]] QString linuxNetworkRestoreStatusCode() const;
#endif
    [[nodiscard]] bool canResetLocalKeys() const noexcept;
    Q_INVOKABLE void resetLocalKeys();

    Q_INVOKABLE void clearHomeActionError();
    // Called only by an explicit Connect press whose route preparation was
    // refused before start(); background preference changes remain silent.
    Q_INVOKABLE void reportConnectPreparationFailure();
    Q_INVOKABLE void reportConnectionButtonPress();

    [[nodiscard]] bool clientProfileReady() const noexcept;
    // Command line: whether the device profile is still on its way, and a
    // one-shot foreground request for it (see ClientLifecycleController).
    [[nodiscard]] bool clientProfileAcquisitionPending() const noexcept;
    // 0 = requested or already on its way, 1 = deferred (other refresh work in
    // flight, ask again), 2 = nothing to request.
    [[nodiscard]] int expediteClientProfile();
    [[nodiscard]] bool clientCanImportProfile() const noexcept;
    [[nodiscard]] QString clientProfileImportState() const;
    [[nodiscard]] QString clientProfileImportError() const;
    [[nodiscard]] QString clientProfileImportRequest() const;
    [[nodiscard]] bool clientNeedsAccessKey() const noexcept;
    // An interrupted enrolment is on file and can still be finished. Drives the
    // one action offered in that state, and the wording that goes with it.
    [[nodiscard]] bool clientRecoverable() const noexcept;
    [[nodiscard]] bool clientCatalogBusy() const noexcept;
    [[nodiscard]] bool clientCatalogReady() const noexcept;
    [[nodiscard]] QString clientCatalogError() const;
    [[nodiscard]] QString clientCatalogSource() const;
    [[nodiscard]] QString clientCatalogScheduleError() const;
    [[nodiscard]] QStringList clientCatalogProtocols() const;
    [[nodiscard]] QString managedProtocolPin() const;
    [[nodiscard]] QString routePreferenceError() const;
    [[nodiscard]] QString routeValidationContext() const;
    [[nodiscard]] QString otherVpnName() const;
    [[nodiscard]] QString connectionFailure() const;
    [[nodiscard]] int eligibleCandidateCount() const noexcept;
    // The interface GUIDs (native byte order) of every adapter the VPN
    // service may own, so its own tunnels are never mistaken for another
    // VPN. Asked at each check, so adapters installed while the app runs
    // (the OpenVPN component) count at once. Names starting with "Devour"
    // are recognised without it. Installing the source is what enables the
    // other-VPN check: only the Windows platform composition does.
    using OwnedAdapterIdsSource =
        std::function<std::vector<std::array<std::uint8_t, 16>>()>;
    void setOwnedAdapterIdsSource(OwnedAdapterIdsSource source);

    [[nodiscard]] QString exitRegion() const;



    // Moves this device to another offered exit. Server-side and seamless:
    // allowed while connected.
    Q_INVOKABLE void selectExit(const QString& code);
    // "automatic", "preferred" or "required", for the exit in use now.
    Q_INVOKABLE bool setExitMode(const QString& mode);
    // The fastest exit is chosen once, when the user asks for Automatic, from
    // fresh round trips to the entries. Later measurements never move it.
    Q_INVOKABLE QStringList automaticExitHosts() const;
    Q_INVOKABLE void chooseAutomaticExit(const QVariantMap& entryRoundTrips);

    Q_INVOKABLE void start();
    Q_INVOKABLE void startOnApplicationStartup();
    // Applies a hard protocol pin to the immutable managed candidate plan.
    // The empty string restores automatic selection. This is accepted only
    // while disconnected and never mutates the signed profile itself.
    // The protocol pin, applied at once: while a connection is up or being
    // made it is stopped and started again through the chosen protocol.
    Q_INVOKABLE bool reconnectWithProtocol(const QString& publicCatalogCode);
    Q_INVOKABLE bool setManagedProtocolPin(
        const QString& publicCatalogCode);
    // Restricts automatic selection to these entry codes of the active signed
    // plan (combined with any protocol pin). An empty list restores automatic
    // entry selection. Accepted only while disconnected.
    Q_INVOKABLE bool setEntryPool(const QStringList& entryCodes);
    // The entry pool, applied at once: while a connection is up or being
    // made it is stopped and started again through the chosen entries.
    Q_INVOKABLE bool reconnectWithEntryPool(const QStringList& entryCodes);
    Q_INVOKABLE void stop();
    void quitDevour();
    void enableDesktopConnectionIntent(const QString& settingsFile = {});
    [[nodiscard]] bool hasSavedDesktopConnectionIntent() const noexcept
    {
        return desktopConnectionIntentToRestore_.has_value();
    }
    [[nodiscard]] bool desktopRestorePending() const noexcept;
    Q_INVOKABLE void cancelDesktopRestore();
    // Explicit process-independent Stop. A newly opened client has no local
    // tunnel handles, so Disconnected in its core is not service evidence.
    // The platform factory must use the primary authenticated agent endpoint;
    // this command does not bootstrap enrollment or contact an API.
    void setSessionControlClientFactory(SessionControlClientFactory factory);
    void cancelExitSwitch();
    void setOwnerStopDeadline(std::chrono::steady_clock::time_point deadline);
    [[nodiscard]] bool disconnectServiceAndConfirm(bool explicitStop = true);

    // Abandons a connection attempt in progress: what stop() does, offered
    // while the attempt is still running. Never ignored - a call that arrives
    // while a service call is in flight is applied as soon as it returns, and
    // no further attempt starts in between.
    Q_INVOKABLE void cancelConnection();
    Q_INVOKABLE void retry();
    // Local checks the activation form gates on, so QML never has to reimplement
    // the key grammar and drift away from the parser that actually decides.
    Q_INVOKABLE static QString formatAccessKeyInput(const QString& text);
    Q_INVOKABLE static bool isCompleteAccessKey(const QString& text);
    Q_INVOKABLE static bool isAccessKeyInputRejected(const QString& text);

    [[nodiscard]] bool friendInviteTrialStatusSupported() const noexcept;
    [[nodiscard]] bool applicationInviteRedemptionSupported() const noexcept;
    Q_INVOKABLE static int accessKeyInputLength();
    Q_INVOKABLE void activateWithAccessKey(const QString& accessKey);
    Q_INVOKABLE void beginNewAccessKey();
    // Completes an enrolment interrupted after the key was accepted.
    Q_INVOKABLE void recoverClient();
    // Signs this device out of its key (the plan's device slot is freed) so
    // another key can be entered; only while disconnected.
    [[nodiscard]] bool clientCanDeactivate() const noexcept;
    Q_INVOKABLE void deactivateClient();
    [[nodiscard]] bool clientPendingDeactivation() const noexcept;
    Q_INVOKABLE void finishClientDeactivation();
    Q_INVOKABLE void cancelClientDeactivation();
    // The same, followed at once by activation with another key - how a
    // device moves to another plan.
    Q_INVOKABLE void replaceAccessKey(const QString& accessKey);
    // The access keys this device holds, the active one marked. Empty where
    // the platform keeps a single key.

    [[nodiscard]] bool clientCanSwitchAccount() const noexcept;
    [[nodiscard]] QString clientAccountError() const;
    Q_INVOKABLE void switchClientAccount(const QString& id);
    bool removeClientAccount(const QString& id);
    [[nodiscard]] client_runtime::RuntimeOperationResult runtimeBeginWorkflow(const client_runtime::RuntimeMutationTicket&,const std::string&,std::uint64_t,const std::string&);
    [[nodiscard]] client_runtime::RuntimeOperationResult runtimeFinishWorkflow(const client_runtime::RuntimeMutationTicket&,const client_runtime::RuntimeOperationToken&,client_runtime::RuntimeOperationPhase);
    void setRuntimeCommandCallbacks(const void* owner,std::function<void()> pool,std::function<void()> stop) {
        runtimeCommandCallbackOwner_=owner;runtimePoolPreparedCallback_=std::move(pool);runtimeStopCallback_=std::move(stop);
    }
    void clearRuntimeCommandCallbacks(const void* owner) {
        if(runtimeCommandCallbackOwner_==owner) {runtimeCommandCallbackOwner_=nullptr;runtimePoolPreparedCallback_={};runtimeStopCallback_={};}
    }
    [[nodiscard]] bool runtimeWorkflowEffectCurrent(const client_runtime::RuntimeMutationTicket&) const;
    void setRuntimeWorkflowOrigin(std::optional<client_runtime::RuntimeOperationToken> token,std::optional<client_runtime::RuntimeMutationTicket> ticket = {}) { runtimeWorkflowOrigin_=std::move(token); runtimeWorkflowTicket_=std::move(ticket); }
    friend class client_runtime::RuntimeCommands;
    friend class client_runtime::RuntimeAccountCommands;
    Q_INVOKABLE void addAccessKey(const QString& accessKey);
    void setClientAccounts(std::shared_ptr<ClientAccounts> accounts);
    void setRuntimeStorageMutationAdmission(ClientLifecycleController::AccountMutationAdmission);
    // Country name for an ISO 3166 code in the interface language, and the
    // bundled flag image for it (empty when none). Display only.


    Q_INVOKABLE void importSignedProfileText(const QString& document);
    Q_INVOKABLE void importSignedProfileFile(const QUrl& file);
    Q_INVOKABLE void prepareOfflineProfileRequest();
    void startClientLifecycle(bool observational = false);
    // New admitted-runtime composition only. The shipped GUI never installs it.
    using RuntimeTicketSource = std::function<client_runtime::RuntimeMutationTicket()>;
    using RuntimeReceiptSource = std::function<std::optional<client_runtime::RuntimeConnectionReceipt>()>;
    void configureRuntimeIntent(std::shared_ptr<client_runtime::OperationAdmission>,
        RuntimeTicketSource, RuntimeReceiptSource = {});
    [[nodiscard]] client_runtime::RuntimeOperationResult runtimeStart(const client_runtime::RuntimeOperationRequest& request, std::optional<client_runtime::RuntimeMutationTicket> capturedTicket = {});
    [[nodiscard]] std::optional<client_runtime::RuntimeConnectionBinding> runtimeConnectionBinding() const;
    [[nodiscard]] client_runtime::RuntimeOperationResult runtimeStop(const client_runtime::RuntimeOperationRequest&,
        client_runtime::RuntimeOperationKind = client_runtime::RuntimeOperationKind::Stop,
        std::optional<client_runtime::RuntimeMutationTicket> capturedTicket = {});
    // Explicit owner safety action. Never use for captured legacy cleanup.
    [[nodiscard]] client_runtime::RuntimeOperationResult runtimeEmergencyStop(const std::string& operationId,std::optional<client_runtime::RuntimeMutationTicket> capturedTicket = {});
    [[nodiscard]] client_runtime::RuntimeOperationResult runtimeQuery(const std::string&);
    [[nodiscard]] client_runtime::RuntimeOperationResult runtimeAdoptReceipt(const client_runtime::RuntimeConnectionReceipt&);
    [[nodiscard]] std::uint64_t runtimeCoreGeneration() const noexcept { return diagnosticsCoreEpoch_; }
    [[nodiscard]] std::uint64_t runtimeNextRequestGeneration() const noexcept;
    void setMobileApplicationActive(bool active);
    void suspendBackgroundWorkForMemoryLimit();
    [[nodiscard]] QObject* metadataController() const noexcept;
    [[nodiscard]] QObject* devicesController() const noexcept;
    [[nodiscard]] QObject* localNetworkController() const noexcept;
    [[nodiscard]] QVariantMap devicePairing() const;
    Q_INVOKABLE bool beginDevicePairing(const QString& code);
    Q_INVOKABLE bool resumeDevicePairing();
    Q_INVOKABLE bool pollDevicePairing();
    Q_INVOKABLE bool completeDevicePairing();
    // Internal composition only: call before creating QML or starting the
    // lifecycle. Empty options keep dismissals in memory and refuse URL opens.
    void configureClientMetadata(ClientMetadataControllerOptions options = {});
    Q_INVOKABLE void requestMetadataReport(const QString& resource);
    [[nodiscard]] QObject* diagnosticsController() const noexcept;
    void configureDiagnosticsController(DiagnosticsControllerOptions options = {});
    [[nodiscard]] QObject* protectionController() const noexcept;
    [[nodiscard]] QObject* updateController() const noexcept { return updateController_.get(); }
    [[nodiscard]] QObject* updateDiscoveryController() const noexcept { return updateDiscovery_.get(); }
    void configureUpdateDiscovery(ClientUpdateDiscoveryOptions options = {});
    [[nodiscard]] QObject* windowsUsersController() const noexcept { return windowsUsersController_.get(); }
    void configureWindowsUsers(std::shared_ptr<IWindowsUsersRuntime> runtime = {});
    void configureProtectionController(ProtectionControllerOptions options = {});
    Q_INVOKABLE void refreshProtectionStatus();
    Q_INVOKABLE bool releaseOwnedProtection();
    Q_INVOKABLE bool recoverOwnedProtection();
    [[nodiscard]] bool protectionRecoveryBusy() const noexcept
    { return protectionRecoveryMessage_ == RecoveryMessage::Running; }

    Q_INVOKABLE void openConnectionDiagnostics();
    [[nodiscard]] QObject* subscriptionController() const noexcept;
    void configureClientSubscription(ClientSubscriptionControllerOptions options = {});
    Q_INVOKABLE bool renewSubscription();
    Q_INVOKABLE void refreshSubscription();
    Q_INVOKABLE void setSubscriptionNotificationAvailable(bool available);
    Q_INVOKABLE void subscriptionNotificationActivated();

    void resetPrototypeForTesting();
    void setPrototypeClockForTesting(const failover::IClock* clock);
    void setPrototypeAgentForTesting(failover::IVpnAgent& agent);
    void setPrototypeMultiTunnelAgentForTesting(
        failover::IMultiTunnelAgent& agent);
    void setOpenVpnLanStatusForTesting(agent::OpenVpnLanStatus status);
    void scriptConnectResultsForTesting(
        const std::string& candidateId,
        std::vector<failover::AgentConnectResult> results);
    void submitHealthSampleForTesting(
        const failover::HealthSnapshot& snapshot);
    void pollHealthForTesting();
    void setForeignVpnSourceForTesting(std::function<QString()> source)
    { foreignVpnSourceForTesting_ = std::move(source); }
#ifdef _WIN32
    void setWindowsForeignVpnRouteSourceForTesting(std::shared_ptr<const WindowsForeignVpnRouteSource> source)
    { windowsForeignVpnRouteSourceForTesting_ = std::move(source); }
#endif
    void waitForNetworkForTesting();
    [[nodiscard]] bool connectionRequestedForTesting() const noexcept;
    [[nodiscard]] std::uint64_t requestGenerationForTesting() const noexcept;
    void shutdownForTesting();
    void processNetworkChangeForTesting();
    [[nodiscard]] QVariantMap localPollingScheduleForTesting() const;
    [[nodiscard]] const std::vector<std::string>&
    fakeAgentEventsForTesting() const;

signals:
    void keyPoolChanged();

    void presentationChanged();
    void unavailableProtocolMessagesChanged();
    void homeActionTextChanged();
    void clientAccountsChanged();
    void translationChanged();
    void windowVisibleChanged();
    void devicePairingChanged();
    void connectionChanged();
    void clientLifecycleChanged();
    void exitSwitchProgressChanged();
    void clientProfileReadyChanged();
    void applicationResetChanged();
    void homeActionErrorChanged();
    void routeDataChanged();
    void routeValidationContextChanged();
    void diagnosticsChanged();
    void openVpnLanChanged();
    void openVpnLanProfileInspectionChanged();
    void diagnosticReportRequested(const QString& resource);
    void subscriptionDataChanged();
    void subscriptionReminderMessage(const QString& title, const QString& body);
    void focusSubscriptionRequested();

protected:
    friend class RuntimePresentationView;
    // Preserve the existing operator-display cache boundary for the GUI.
    // An inert/headless owner has no display cache.
    [[nodiscard]] virtual QVariantList operatorServerPresentation() const { return {}; }

    enum class RecoveryMessage {
        None, Unverified, ConfirmationDenied, Running, StillRunning,
        Restored, ServiceRunning, Failed, Unavailable
    };
    enum class DisconnectError { None, Unavailable, Busy, Unconfirmed, RetriesExhausted
#if defined(__linux__) && !defined(__ANDROID__)
        , LinuxStartupRecoveryFailed, LinuxRestore
#endif
    };
    class OpenVpnLanWorker;
    enum class OpenVpnLanOperation { Status, Connect, Disconnect, ReleaseProtection };
    void requestOpenVpnLanOperation(OpenVpnLanOperation operation,
        QUrl file = {}, QString routes = {}, QString serverNameOverride = {});
    void applyOpenVpnLanResult(agent::OpenVpnLanStatus result, bool statusOnly);
    [[nodiscard]] static std::vector<failover::Candidate>
    defaultPrototypeCandidates();
    [[nodiscard]] static failover::FailoverPolicy defaultPrototypePolicy();

    [[nodiscard]] failover::ConnectionState state() const noexcept;
    [[nodiscard]] const failover::Candidate* activeCandidate() const noexcept;
    void rebuildCore();
    [[nodiscard]] bool disconnectForReconnect();
    // What the exit leaves of the signed plan.
    struct ExitConstraint {
        // Entries that reach the exit in use, when only some do; empty when
        // every entry of the plan reaches it.
        std::unordered_set<std::string> entries;
        // The user accepts no other exit: only `protocols` (public codes) may
        // carry traffic, and with none of them nothing connects.
        bool required{false};
        std::unordered_set<std::string> protocols;

        bool operator==(const ExitConstraint&) const = default;
        [[nodiscard]] bool active() const noexcept { return required || !entries.empty(); }
        [[nodiscard]] bool blocked() const noexcept { return required && protocols.empty(); }
    };
    [[nodiscard]] bool matchesEntryPreferences(const failover::Candidate& candidate,
        const std::string& protocol, bool respectEntryPool = true) const;
    // `required`: also through a protocol that never leaves elsewhere.
    [[nodiscard]] bool exitMatchesRoute(const client::ExitOption& option, bool required = false) const;
    [[nodiscard]] bool exitAdmits(const failover::Candidate& candidate) const;
    // The tunnel in use leaves through an exit the user does not accept.
    [[nodiscard]] bool forbiddenExitActive() const;
    // Nothing may connect until the required exit is back.
    [[nodiscard]] bool waitingForRequiredExit() const;
    [[nodiscard]] std::vector<std::pair<QString, int>> exitPaths(const client::ExitOption& option) const;
    [[nodiscard]] ExitConstraint currentExitConstraint() const;
    [[nodiscard]] bool eligibleCandidateIdsForConstraints(
        const QString& publicCatalogCode,
        std::unordered_set<std::string>& candidateIds,
        QString& error, bool respectEntryPool = true) const;
    [[nodiscard]] std::unordered_set<std::string> candidateIdsForExitRecovery() const;
    [[nodiscard]] bool standbyCandidateIdsForConstraints(
        std::unordered_set<std::string>& candidateIds,
        QString& emptyReason) const;
    [[nodiscard]] bool hasRouteConstraints() const noexcept;
    [[nodiscard]] bool hasStandbyRouteConstraints() const noexcept;
    [[nodiscard]] bool applyManagedProtocolConstraint();
    [[nodiscard]] bool applyStandbyCandidateConstraint();
    [[nodiscard]] bool configureMobileServiceFailover();
    [[nodiscard]] agent::mobile::MobileVpnStandbyObservation mobileServiceStandby() const;
    [[nodiscard]] bool adoptMobileServiceSession();
    [[nodiscard]] bool reconcileMobileServiceUserStop();
    void handleClientLifecycleChange();
    void setHomeActionError(QString code);
    // The alias of another VPN's adapter when it carries the public internet
    // right now; empty for a physical network (or off Windows).
    [[nodiscard]] bool hasForeignVpnConflict() const;
    [[nodiscard]] bool refreshForeignVpnConflict();
    [[nodiscard]] std::optional<QString> foreignVpnCarryingInternet(bool useExistingRoutesOnly) const;
    // Whether the active agent is the real VPN service rather than the demo
    // or unavailable placeholder.
    [[nodiscard]] bool realTunnelAgent() const noexcept;
    // The FailoverController's attempt gate: false once a stop/cancel is
    // queued or another VPN carries the internet.
    [[nodiscard]] bool attemptAllowed();
    // Attempt gate, cancel probe and busy-state observer of a controller.
    void installCoreHooks(failover::FailoverController& core);
    void queueStandbyWork(failover::FailoverController* core, std::uint64_t generation,
        failover::TunnelHandle handle, bool requireEgressProof);
    // True while the controller must not be re-entered: a service call is in
    // flight (its nested event loop delivers user input and timers), or the
    // controller is publishing a state change from inside such a sequence.
    [[nodiscard]] bool reentryBlocked() const noexcept;
    [[nodiscard]] bool protectionBlocksConnectionWork() const;
    void updateConnectionIntentRetry();
    void retryConnectionIntent();
    [[nodiscard]] bool requestedPoolKeyNeedsStaging() const;
    void rememberDesktopConnectionIntent(const QString& pendingPoolKey = {});
    void clearDesktopConnectionIntent(bool includeDesktopSettings = false, const QString& externalStopSerial = {});
    bool discardPendingDesktopRestore();
    void setDesktopOwnerStopPending(bool pending, bool cleanupAccepted = false, bool acknowledged = false);
    void refreshPendingDesktopOwnerStop();
    void acceptPendingDesktopOwnerStop();
    // User connection commands. One that arrives while the controller cannot
    // be re-entered is queued (the latest wins) and applied as soon as it
    // can; a queued stop is also honoured inside the running sequence.
    enum class PendingCommand { None, Start, Stop, Retry };
    void queueCommand(PendingCommand command, bool requestOwnerStop = true);
    void runPendingCommand();
    // Runs a queued stop right now if one is waiting and re-entry is safe.
    [[nodiscard]] bool applyQueuedStop();
    void startConnection(bool explicitStart);
    void performStart(bool explicitStart = true);
    void performStop();
    [[nodiscard]] bool confirmServiceStop();
    void finishServiceStop();
    struct ServiceStopOutcome {
        unsigned stage{0U};
        agent::LocalAgentSessionResult session{.error = agent::LocalAgentError::Unavailable};
        bool confirmed{false};
        bool cleanupAccepted{false};
        std::optional<agent::ProtectionSnapshot> releasedProtection;
        agent::protection::ProtectionError protectionError{agent::protection::ProtectionError::None};
#if defined(__linux__) && !defined(__ANDROID__)
        std::optional<agent::LinuxNetworkRestoreResult> linuxRestore;
        bool linuxSuccessorSessionObserved{false};
#endif
    };
    [[nodiscard]] std::function<ServiceStopOutcome()> serviceOwnerStopWork(bool explicitRecoveryRetry,
        std::optional<std::chrono::steady_clock::time_point> waitDeadline);
    void rememberServiceOwnerStopOutcome(const ServiceStopOutcome&, quint64 context);
    [[nodiscard]] bool completeServiceStopConfirmation(ServiceStopOutcome);
    [[nodiscard]] ServiceStopOutcome requestServiceOwnerStop(bool explicitRecoveryRetry = false);
    [[nodiscard]] ServiceStopOutcome runRuntimeOwnerStop(std::function<ServiceStopOutcome()> work,
        std::optional<std::chrono::steady_clock::time_point> deadline = {});
    [[nodiscard]] bool adoptServiceReleaseSnapshot(const agent::ProtectionSnapshot&);
    [[nodiscard]] bool reconcileObservedServiceRelease(const agent::ProtectionSnapshot&, bool fromCore = false);
    [[nodiscard]] bool reconcileServiceReleaseBeforeRecovery(bool fromCore = false);
    void settleNormalReconnectRelease();
    [[nodiscard]] bool acceptNormalReconnectRelease(const agent::ProtectionSnapshot&);
    [[nodiscard]] bool observeNormalReconnectRelease(bool* retainedProtectionConfirmed = nullptr);
    [[nodiscard]] bool observeInitialNormalRelease();
    struct ReleaseObservationState;
    void queueReleaseObservation(bool reconnect);
    void consumeReleaseObservation();
    void invalidateReleaseObservation();
    void drainReleaseObservations();
    [[nodiscard]] bool applyReconnectObservation(const agent::ProtectionSnapshot&,
        const agent::protection::Generation&, const agent::protection::Generation&,
        quint64 context, std::uint64_t request, std::uint64_t splitGeneration,
        bool* retainedProtectionConfirmed);
    [[nodiscard]] bool captureInitialProtectionBaseline();
    void disconnectForForeignVpn();
    void handleUnconfirmedServiceStop();
    void performRetry();
    [[nodiscard]] bool runtimeIntentCurrent() const;
    [[nodiscard]] bool runtimeBindingMatches(const client_runtime::RuntimeConnectionBinding&) const;
    [[nodiscard]] bool revokeRuntimeIntent(client_runtime::RuntimeOperationKind);
    void rememberRuntimeOperationHistory(const client_runtime::RuntimeStateSnapshot&);
    [[nodiscard]] bool installRuntimeOwnerStopCleanup(const client_runtime::RuntimeMutationTicket&,
        const client_runtime::RuntimeOperationRequest&, client_runtime::RuntimeOperationKind,
        client_runtime::RuntimeStateError);
    [[nodiscard]] bool runtimeOwnerStopCleanupCurrent(std::uint64_t) const;
    [[nodiscard]] bool activateRuntimeOwnerStopCleanup(const client_runtime::RuntimeMutationTicket&,
        const std::string&, client_runtime::RuntimeStateError);
    [[nodiscard]] bool installAdmittedRuntimeOwnerStopCleanup(client_runtime::RuntimeStateError);
    [[nodiscard]] std::unique_ptr<failover::IMultiTunnelAgent> runtimeTunnelAdapter(failover::IVpnAgent&);
    [[nodiscard]] client_runtime::RuntimeIntentTunnelAgent::Permit beginRuntimeNative(
        std::string_view, const failover::Candidate*, bool);
    void checkpointRuntimeIntent();
    [[nodiscard]] bool prepareRuntimeStart();
    bool runtimeStartSelectionPending_{};
    bool runtimeSelectionMutation_{};
    [[nodiscard]] bool runRuntimeConnectionWork(const std::function<void()>&);
    [[nodiscard]] bool runRuntimeControlNative(std::string_view, bool, const std::function<bool()>&);
    std::shared_ptr<client_runtime::OperationAdmission> runtimeIntent_;
    std::function<void()> runtimePoolPreparedCallback_,runtimeStopCallback_;
    const void* runtimeCommandCallbackOwner_{};
    std::optional<client_runtime::RuntimeOperationToken> runtimeWorkflowOrigin_;
    std::optional<client_runtime::RuntimeMutationTicket> runtimeWorkflowTicket_;
    RuntimeTicketSource runtimeTickets_;
    RuntimeReceiptSource runtimeReceipts_;
    client_runtime::RuntimeMutationTicket runtimeIntentTicket_;
    std::optional<client_runtime::RuntimeOperationToken> runtimeIntentToken_;
    std::optional<client_runtime::RuntimeConnectionReceipt> runtimeAdoptionReceipt_;
    bool runtimeStopDispatch_{};
    // Replay history is observation only. A storage-refused explicit owner Stop
    // may retire this process's native work under its captured A3 lease, while
    // preserving the typed durable refusal and never granting Start authority.
    client_runtime::RuntimeStateSnapshot runtimeKnownOperationHistory_;
    client_runtime::RuntimeStateSnapshot runtimeUnknownOwnerStopHistory_;
    std::vector<std::string> runtimeUnknownOwnerStopIds_;
    bool runtimeOperationHistoryAvailable_{};
    std::optional<client_runtime::RuntimeMutationTicket> runtimeOwnerStopCleanupTicket_;
    std::uint64_t runtimeOwnerStopCleanupEpoch_{};
    std::string runtimeOwnerStopCleanupOperationId_;
    client_runtime::RuntimeStateError runtimeOwnerStopCleanupError_{client_runtime::RuntimeStateError::None};
    void cancelPendingServiceConnect();
    void startServiceSessionDiscovery();
    void refreshServiceSession();
    void reconcileServiceRecoveryObservation();
    // Keeps connections on the entries that reach the chosen exit.
    void updateExitConstraint();
    [[nodiscard]] bool applyPendingExitConstraint();
    void acceptPoolConnection(const QString& keyId,
        agent::LocalAgentVpnProfileBinding binding,
        std::vector<failover::Candidate> candidates, failover::FailoverPolicy policy);
    void failPoolConnection(const QString& keyId);
    void continueApplicationReset();
    void finishApplicationReset(QString error = {});
    void setAwaitingConfiguredAgent(bool awaiting);
    void setPoolSourceActive(bool active);
    void synchronizeOwnLocalNetwork();
    void applyOwnLocalNetworkRoster(QString keyId,QString deploymentId,QStringList addresses,qint64 expiresAt);
    void restageOwnLocalNetwork();
    void rejectOwnLocalNetworkRoutes();
    [[nodiscard]] bool ownLocalNetworkRouteBarrier() const noexcept
    {return poolSourceActive_ && (ownLocalNetworkRoutesRejected_ || ownLocalNetworkStagePending_ || !ownLocalNetworkRestageKey_.isEmpty());}
    [[nodiscard]] bool canChangeConnectionSource() const noexcept;
    void updateConfiguredProfile();
    void retireConfiguredProfile(bool releaseProtection = false);
    [[nodiscard]] bool activatePersistentCore(
        const std::string& networkScopeId);
    void pollNetworkChanges();
    void pollHealth();
    void updateHealthPolling();
    [[nodiscard]] bool connectionActivity() const noexcept;
    [[nodiscard]] bool localPollingDormant() const noexcept;
    void updateLocalPolling();
    void installNetworkEventCallback();
    void drainNetworkEvent();
    void refreshDisplayedTrafficSample() noexcept;
    void recordPrimaryReadyNotification();
    void publishConnectionChange();
    void reconcileDeferredRouteNotices(bool splitPolicyApplied);
    void updateProtectionContext();
    void applyProtectionStatus(agent::ProtectionSnapshot, quint64 context, quint64 sequence);

    std::vector<failover::Candidate> candidates_;
    failover::FailoverPolicy policy_;
    failover::SteadyClock clock_;
    const failover::IClock* testPrototypeClock_{nullptr};
    agent::UnavailableVpnAgent unavailableAgent_;
#if DEVOUR_ENABLE_DEMO_MODE
    agent::FakeVpnAgent fakeAgent_;
#endif
    failover::IVpnAgent* testPrototypeAgent_{nullptr};
    failover::IMultiTunnelAgent* testMultiTunnelAgent_{nullptr};
    // Cancellation owns a strong reference while its independent worker
    // runs through a nested UI event loop.
    std::shared_ptr<failover::IVpnAgent>
        configuredAgent_;
    failover::IVpnAgent* activeAgent_{nullptr};
    // Presents whichever single-tunnel agent is active through the
    // multi-tunnel contract the controller now takes. Rebuilt whenever the
    // active agent changes, and always outlives the controller that holds a
    // reference to it.
    // Every pipe-crossing call of it runs off the UI thread (see
    // ResponsiveTunnelAgent.h).
    std::unique_ptr<failover::IMultiTunnelAgent> agentAdapter_;
    ClientKeyPool* keyPool_{nullptr};
    bool poolSourceActive_{false};
    QString selectedPoolKeyId_;
    QString selectedPoolServerId_;
    QString pendingPoolKeyId_;
    bool poolConnectRequested_{false};
    QString requestedPoolKey_;
    bool applicationResetBusy_{false};
    bool applicationResetSignoutStarted_{false};
    bool applicationResetLocalDataCleared_{false};
    // Empty until the routing rules were told to reset.
    std::optional<QString> applicationResetRulesError_;
    QString applicationResetError_;
    QPointer<QObject> applicationResetDrafts_;
    QPointer<QObject> applicationResetPreferences_;
    QPointer<QObject> applicationResetRoutingRules_;
    std::function<bool()> diagnosticsEraser_;
    std::chrono::steady_clock::time_point applicationResetDeadline_{};
    std::unique_ptr<OwnLocalNetworkController> ownLocalNetworks_;
    QTimer ownLocalNetworkRestageTimer_;
    QString ownLocalNetworkRestageKey_;
    bool ownLocalNetworkRestartRequested_{false};
    bool ownLocalNetworkStagePending_{false};
    bool ownLocalNetworkRoutesRejected_{false};
    bool ownLocalNetworkBootstrapQueued_{false};
    std::uint64_t ownLocalNetworkRestageGeneration_{0U};
    std::optional<std::chrono::steady_clock::time_point> ownLocalNetworkRestageDeadline_;
    QVariantList retainedOperatorServers_;
    LocalAgentVpnAgentFactory vpnAgentFactory_;
    FailoverPersistenceRuntimeFactory
        failoverPersistenceFactory_;
    bool awaitingConfiguredAgent_{false};
    bool configuredPersistentCore_{false};
    bool connectionRequested_{false};
    struct DesktopConnectionIntent {
        QString profileId;
        QString deviceId;
        QString poolKey;
        std::optional<agent::protection::Generation> authority;
#if defined(__linux__) && !defined(__ANDROID__)
        QString protocolPin;
        QStringList entries;
        QString exitRegion;
        QString lastCandidate;
#endif
    };
    bool desktopConnectionIntentEnabled_{false};
    bool desktopIntentNeedsAuthority_{false};
    bool desktopOwnerStopPending_{false};
    bool desktopOwnerStopCleanupPending_{false};
    agent::OwnerStopCleanup desktopOwnerStopCleanup_{agent::OwnerStopCleanup::None};
    bool desktopOwnerStopAcknowledged_{false};
    bool desktopOwnerStopNeedsDispatch_{false};
    bool desktopOwnerStopStatusInFlight_{false};
    QString desktopConnectionIntentSettingsFile_;
    std::optional<DesktopConnectionIntent> desktopConnectionIntentToRestore_;
    std::optional<agent::protection::Generation> desktopValidityRefreshAuthority_;
    QTimer connectionIntentRetryTimer_;
    std::optional<agent::LocalAgentVpnProfileBinding> connectionValidityRenewalProfile_;
    std::uint64_t connectionValidityRenewalGeneration_{0U};
    bool mobileServiceAdoptionAllowed_{true};
    [[nodiscard]] unsigned startBlockers() const noexcept;
    [[nodiscard]] bool hasConnectionToStop() const noexcept;
    mutable std::optional<unsigned> lastStartBlockers_;
    bool windowVisible_{true};
    SessionControlClientFactory sessionControlClientFactory_;
    QTimer serviceDiscoveryTimer_;
    bool lifecycleBootstrapFinished_{false};
    bool initialServiceDiscoveryFinished_{false};
    bool startupProtectionObserved_{false};
    std::optional<std::uint64_t> pendingStartupConnect_;
    bool serviceSessionPresent_{false};
    bool serviceReconnectPending_{false};
    bool serviceConnectionActive_{false};
    bool serviceSessionUnadopted_{false};
#if defined(__linux__) && !defined(__ANDROID__)
    bool requireNewLinuxCliSession_{false};
    bool linuxDesktopRestageProfile_{false};
    bool linuxDesktopRestagePoolKey_{false};
    std::chrono::steady_clock::time_point linuxDesktopStopRetryNotBefore_{};
    QString linuxDesktopStopSerial_;
    bool linuxExternalStopObserved_{false};
    [[nodiscard]] QString currentLinuxDesktopStopSerial() const;
    [[nodiscard]] bool reconcileExternalLinuxDesktopStop();
    void restoreLinuxDesktopConnectionIntent();
#endif
    std::optional<std::uint64_t> serviceRecoveryRequest_;
    std::chrono::steady_clock::time_point serviceRecoveryStartedAt_{};
    const failover::IVpnAgent* serviceRecoveryAgent_{nullptr};
    std::uint64_t serviceRecoveryAcceptedConnect_{0U};
    void beginServiceRecovery() noexcept;
    [[nodiscard]] bool serviceRecoveryPending() const noexcept;
    std::vector<agent::LocalAgentUnavailableProtocol> unavailableProtocols_;
    quint32 translationRevision_{0U};
    bool cancellationInFlight_{false};
    bool ownerReleaseInFlight_{false};
    std::optional<std::chrono::steady_clock::time_point> ownerStopDeadline_;
    bool reconnectStatusInFlight_{false};
    std::shared_ptr<ReleaseObservationState> releaseObservation_;
    std::vector<std::shared_ptr<ReleaseObservationState>> retiredReleaseObservations_;
    QTimer releaseObservationTimer_;
    std::optional<agent::protection::Generation> protectedReconnectEpoch_;
    struct ProtectedReconnectRequest {
        agent::ProtectionMutation mutation;
        std::string idempotencyKey;
    };
    // An ambiguous reply still has one immutable mutation identity. Its
    // candidate epoch is accepted only by the service's exact-epoch lane.
    std::optional<ProtectedReconnectRequest> pendingProtectedReconnectRequest_;
    std::function<void()> pendingReconnectRouteChange_;
    std::optional<agent::protection::Generation> initialProtectionRequestBaseline_;
    // Immutable across automatic replacement and service rediscovery. Only an
    // explicit Start/Retry or initial saved-session adoption acquires this.
    std::optional<agent::protection::Generation> connectionAuthority_;
    bool releaseReconciliationInProgress_{false};
    std::optional<ServiceStopOutcome> pendingServiceStop_;
    std::optional<agent::ProtectionSnapshot> pendingNormalReconnectRelease_;
    QTimer cancellationRetryTimer_;
    DisconnectError serviceDisconnectError_{DisconnectError::None};
#if defined(__linux__) && !defined(__ANDROID__)
    bool linuxExplicitStopPending_{false};
    bool linuxAgentRecoveryAvailable_{false};
    bool linuxStartupConnectStopped_{false};
    std::optional<agent::LinuxNetworkRestoreResult> linuxNetworkRestoreResult_;
    [[nodiscard]] QString linuxNetworkRestoreFailureMessage() const;
#endif
    unsigned serviceStopConfirmationAttempts_{0U};
    bool serviceStopConfirmationExhausted_{false};
    bool serviceStopProtectionRetained_{false};
    bool homeConnectionActionPending_{false};
    QString homeActionErrorCode_;
    QString deferredSplitPolicyNotice_;
    std::optional<ExitIntentObservation> deferredExitNotice_;
    std::pair<const agent::ILocalAgentSessionControl*, std::uint64_t> homeErrorConnectReceipt_{};
    std::optional<std::pair<std::uint64_t, std::uint64_t>> homeReadyConnection_;
    std::optional<agent::LocalAgentVpnProfileBinding>
        configuredProfile_;
    std::string configuredExitRegion_;
    std::uint64_t configuredLocalNetworkRoutesRevision_{0U};
    std::optional<std::chrono::steady_clock::time_point> lastHealthObservationAt_;
    std::unique_ptr<FailoverPersistenceRuntime>
        failoverPersistenceRuntime_;
    std::unique_ptr<failover::FailoverController> core_;
    std::uint64_t diagnosticsCoreEpoch_{0U};
    std::unique_ptr<ClientLifecycleController> clientLifecycle_;
    std::unique_ptr<ClientMetadataController> clientMetadata_;
    std::unique_ptr<ClientDevicesController> clientDevices_;
    std::unique_ptr<LocalNetworkController> localNetworks_;
    std::unique_ptr<ClientSubscriptionController> clientSubscription_;
    std::unique_ptr<DiagnosticsController> diagnosticsController_;
    std::unique_ptr<ProtectionController> protectionController_;
    std::unique_ptr<ClientUpdateController> updateController_;
    std::unique_ptr<ClientUpdateDiscoveryController> updateDiscovery_;
    std::unique_ptr<WindowsUsersController> windowsUsersController_;
    QTimer protectionStatusTimer_;
    QTimer lifecycleChangeTimer_;
    std::function<void()> splitTunnelRefresh_;
    QTimer splitTunnelUpdateTimer_;
    bool splitTunnelRestartPending_{false};
    bool splitTunnelStopStarted_{false};
    bool splitTunnelExplicitStop_{false};
    std::uint64_t splitTunnelUpdateGeneration_{0U};
    std::optional<std::chrono::steady_clock::time_point> splitTunnelRestartDeadline_;
    bool backgroundWorkSuspended_{false};
    bool serviceProtectionTransition_{false};
    bool serviceProtectionSuspended_{false};
    bool servicePauseCacheAdopted_{false};
    RecoveryMessage protectionRecoveryMessage_{RecoveryMessage::None};
    bool subscriptionNotificationsAvailable_{false};
    QTimer healthTimer_;
    QTimer networkChangeTimer_;
    QTimer networkEventRetryTimer_;
    bool networkEventPending_{false};
    // Underlay the catalog was last judged against. Unknown until the first
    // usable scope; empty once the network went away, so its return counts as
    // a move. Notifications that leave it unchanged never reach the server.
    std::optional<std::string> catalogNetworkScope_;
    bool networkMonitorOutageReported_{false};
    std::optional<std::chrono::steady_clock::time_point> networkMonitorHealthySince_;
    QTimer diagnosticsTimer_;
    int activeDiagnosticsIntervalMs_{2000};
    QString lastDiagnosticsState_;
    QString managedProtocolPin_;
    std::unordered_set<std::string> entryPool_;
    ExitConstraint exitConstraint_;
    bool exitConstraintPending_{false};
    QString routePreferenceError_;
    QString standbyConstraintReason_;
    QString otherVpnName_;
    QString connectionFailure_;
    OwnedAdapterIdsSource ownedAdapterIdsSource_;
    std::function<QString()> foreignVpnSourceForTesting_;
#ifdef _WIN32
    std::shared_ptr<const WindowsForeignVpnRouteSource> windowsForeignVpnRouteSourceForTesting_;
#endif
    std::chrono::steady_clock::time_point nextForeignVpnCheck_{};
    PendingCommand pendingCommand_{PendingCommand::None};
    bool pendingStartExplicit_{false};
    bool stopInProgress_{false};
    bool reconnectTeardownInProgress_{false};
    bool protectedReconnectPending_{false};
    agent::protection::ProtectionMode protectedReconnectMode_{agent::protection::ProtectionMode::NoBlocking};
    std::pair<std::uint64_t, std::uint64_t> protectedReconnectOrigin_{};
    // Identifies the user's current request. It changes whenever a request
    // starts or ends, so a Start/Retry queued for one request is never
    // replayed as a fresh request after that one failed or was stopped.
    std::uint64_t requestGeneration_{0U};
    std::uint64_t pendingCommandGeneration_{0U};
    std::uint64_t displayedActiveGeneration_{0U};
    std::uint64_t displayedSessionReceivedBytes_{0U};
    std::uint64_t displayedSessionSentBytes_{0U};
    bool emittingFromCore_{false};
    std::function<bool()> standbyWorkStillCurrent_;
    QTimer pendingCommandTimer_;
    std::optional<std::pair<failover::ConnectionState, failover::ProtectionState>>
        lastDiagnosticConnectionState_;
    std::optional<std::pair<std::uint64_t, std::uint64_t>> lastPrimaryReadyNotification_;
    // An actual failed diagnostic belongs to one active path. Missing proof
    // does not set it; fresh success or the end of that path clears it.
    std::uint64_t egressCheckGeneration_{0U};
    bool egressCheckFailing_{false};
    std::uint64_t lastDiagnosticProtocol_{0};
    // Automatic switches already logged for the current core (route_switched).
    std::uint64_t loggedSwitchCoreEpoch_{0U};
    std::uint64_t loggedSwitchSequence_{0U};
    // Deliberately outside primary-profile retirement/rebind/reset ownership.
    QThread openVpnLanThread_;
    OpenVpnLanWorker* openVpnLanWorker_{nullptr};
    std::uint64_t openVpnLanInspectionGeneration_{0};
    bool openVpnLanProfileCaAndServerEkuOnly_{false};
    bool openVpnLanProfileInspecting_{false};
    QTimer openVpnLanTimer_;
    int activeOpenVpnLanIntervalMs_{2000};
    agent::OpenVpnLanStatus openVpnLanStatus_;
    RuntimeAuxiliaryObservation runtimeAuxiliaryObservation_;
    bool openVpnLanBusy_{false};
    bool openVpnLanStatusKnown_{false};
    bool openVpnLanStatusAttempted_{false};
    QString openVpnLanError_{QStringLiteral("unavailable")};
    bool openVpnComponentInstalling_{false};
    bool openVpnComponentProcessActive_{false};
    bool openVpnComponentFailed_{false};
    bool mobileApplicationActive_{true};
    std::array<bool, 6> mobilePausedPolling_{};
};

} // namespace devour::app
