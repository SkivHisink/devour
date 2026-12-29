#pragma once
#include "control/ClientControlClient.h"
#include "app/RemoteRuntimeModels.h"
#include "client_runtime/ClientOrchestrator.h"
#include "client_runtime/RuntimePresentationView.h"
#include <QObject>
#include <QUrl>
#include <functional>
#include <map>
#include <deque>
namespace devour::app {
// Off-package frontend adapter. It owns presentation and a validated A5 client,
// never a runtime, store, agent endpoint, launcher, or composition factory.
class RemoteRuntimeAdapter final : public QObject {
    Q_OBJECT
    Q_PROPERTY(QObject* keyPool READ keyPool NOTIFY keyPoolChanged)
    Q_PROPERTY(bool poolSourceActive READ poolSourceActive NOTIFY keyPoolChanged)
    Q_PROPERTY(bool poolConnectionPending READ poolConnectionPending NOTIFY keyPoolChanged)
    Q_PROPERTY(QString selectedPoolKeyId READ selectedPoolKeyId NOTIFY keyPoolChanged)
    Q_PROPERTY(QString selectedPoolProtocol READ selectedPoolProtocol NOTIFY keyPoolChanged)
    Q_PROPERTY(QString selectedPoolServerLabel READ selectedPoolServerLabel NOTIFY keyPoolChanged)
    Q_PROPERTY(bool applicationResetBusy READ applicationResetBusy NOTIFY applicationResetChanged)
    Q_PROPERTY(QString applicationResetError READ applicationResetError NOTIFY applicationResetChanged)
    Q_PROPERTY(bool windowVisible READ windowVisible WRITE setWindowVisible NOTIFY windowVisibleChanged)
    Q_PROPERTY(QStringList unavailableProtocolMessages READ unavailableProtocolMessages NOTIFY unavailableProtocolMessagesChanged)
    Q_PROPERTY(quint32 translationRevision READ translationRevision NOTIFY translationChanged)
    Q_PROPERTY(QString connectionState READ connectionState NOTIFY connectionChanged)
    Q_PROPERTY(QString activeCandidateId READ activeCandidateId NOTIFY connectionChanged)
    Q_PROPERTY(QString activeEntryCode READ activeEntryCode NOTIFY connectionChanged)
    Q_PROPERTY(QString activeProtocol READ activeProtocol NOTIFY connectionChanged)
    Q_PROPERTY(QString activePublicProtocol READ activePublicProtocol NOTIFY connectionChanged)
    Q_PROPERTY(QString activeRouteSummary READ activeRouteSummary NOTIFY presentationChanged)
    Q_PROPERTY(QString activeProtocolName READ activeProtocolName NOTIFY connectionChanged)
    Q_PROPERTY(QString standbyState READ standbyState NOTIFY connectionChanged)
    Q_PROPERTY(QString standbyProofState READ standbyProofState NOTIFY connectionChanged)
    Q_PROPERTY(QString standbyProofKind READ standbyProofKind NOTIFY connectionChanged)
    Q_PROPERTY(double standbyProofAgeMilliseconds READ standbyProofAgeMilliseconds NOTIFY connectionChanged)
    Q_PROPERTY(quint32 standbyLastProofError READ standbyLastProofError NOTIFY connectionChanged)
    Q_PROPERTY(ClientOrchestrator::NameRulesDnsState nameRulesDnsState READ nameRulesDnsState NOTIFY connectionChanged)
    Q_PROPERTY(QString standbyUnavailableReason READ standbyUnavailableReason NOTIFY connectionChanged)
    Q_PROPERTY(QString standbyErrorCode READ standbyErrorCode NOTIFY connectionChanged)
    Q_PROPERTY(QString standbyRouteSummary READ standbyRouteSummary NOTIFY presentationChanged)
    Q_PROPERTY(int standbyEligibleCandidateCount READ standbyEligibleCandidateCount NOTIFY connectionChanged)
    Q_PROPERTY(QString connectionProgress READ connectionProgress NOTIFY presentationChanged)
    Q_PROPERTY(bool online READ online NOTIFY connectionChanged)
    Q_PROPERTY(double sessionReceivedBytes READ sessionReceivedBytes NOTIFY connectionChanged)
    Q_PROPERTY(double sessionSentBytes READ sessionSentBytes NOTIFY connectionChanged)
    Q_PROPERTY(bool trafficCountersAvailable READ trafficCountersAvailable NOTIFY connectionChanged)
    Q_PROPERTY(bool automaticBackupAvailable READ automaticBackupAvailable NOTIFY connectionChanged)
    Q_PROPERTY(bool egressCheckFailing READ egressCheckFailing NOTIFY connectionChanged)
    Q_PROPERTY(bool busy READ busy NOTIFY connectionChanged)
    Q_PROPERTY(bool stopping READ stopping NOTIFY connectionChanged)
    Q_PROPERTY(bool stopRetryAvailable READ stopRetryAvailable NOTIFY connectionChanged)
    Q_PROPERTY(int automaticReconnectSeconds READ automaticReconnectSeconds NOTIFY connectionChanged)
    Q_PROPERTY(bool offlineProtected READ offlineProtected NOTIFY connectionChanged)
    Q_PROPERTY(bool prototypeProtectionEnabled READ prototypeProtectionEnabled NOTIFY connectionChanged)
    Q_PROPERTY(QString protectionState READ protectionState NOTIFY connectionChanged)
    Q_PROPERTY(bool trafficProtected READ trafficProtected NOTIFY connectionChanged)
    Q_PROPERTY(QVariantList tunnelPaths READ tunnelPaths NOTIFY connectionChanged)
    Q_PROPERTY(bool canStart READ canStart NOTIFY connectionChanged)
    Q_PROPERTY(QString startUnavailableReason READ startUnavailableReason NOTIFY presentationChanged)
    Q_PROPERTY(bool canDisconnect READ canDisconnect NOTIFY connectionChanged)
    Q_PROPERTY(bool desktopRestorePending READ desktopRestorePending NOTIFY connectionChanged)
    Q_PROPERTY(bool startupConnectBlocked READ startupConnectBlocked NOTIFY connectionChanged)
    Q_PROPERTY(bool canRetry READ canRetry NOTIFY connectionChanged)
    Q_PROPERTY(bool demoMode READ demoMode CONSTANT)
    Q_PROPERTY(bool clientPolicyAvailable READ clientPolicyAvailable NOTIFY clientLifecycleChanged)
    Q_PROPERTY(bool clientPolicyBusy READ clientPolicyBusy NOTIFY clientLifecycleChanged)
    Q_PROPERTY(bool clientPolicyFresh READ clientPolicyFresh NOTIFY clientLifecycleChanged)
    Q_PROPERTY(bool clientPolicyRestricted READ clientPolicyRestricted NOTIFY clientLifecycleChanged)
    Q_PROPERTY(bool clientPolicyUpdateRecommended READ clientPolicyUpdateRecommended NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QString clientPolicyMinimumVersion READ clientPolicyMinimumVersion NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QString clientPolicyRecommendedVersion READ clientPolicyRecommendedVersion NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QString clientPolicyError READ clientPolicyError NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QObject* metadataController READ metadataController CONSTANT)
    Q_PROPERTY(QObject* devicesController READ devicesController CONSTANT)
    Q_PROPERTY(QObject* localNetworkController READ localNetworkController CONSTANT)
    Q_PROPERTY(QVariantMap devicePairing READ devicePairing NOTIFY devicePairingChanged)
    Q_PROPERTY(QObject* subscriptionController READ subscriptionController CONSTANT)
    Q_PROPERTY(QObject* diagnosticsController READ diagnosticsController CONSTANT)
    Q_PROPERTY(QObject* protectionController READ protectionController CONSTANT)
    Q_PROPERTY(QObject* updateController READ updateController CONSTANT)
    Q_PROPERTY(QObject* updateDiscoveryController READ updateDiscoveryController CONSTANT)
    Q_PROPERTY(QObject* windowsUsersController READ windowsUsersController CONSTANT)
    Q_PROPERTY(QString protectionRecoveryMessage READ protectionRecoveryMessage NOTIFY presentationChanged)
    Q_PROPERTY(bool protectionRecoveryBusy READ protectionRecoveryBusy NOTIFY presentationChanged)
    Q_PROPERTY(QString diagnosticsState READ diagnosticsState NOTIFY diagnosticsChanged)
    Q_PROPERTY(bool openVpnLanAvailable READ openVpnLanAvailable NOTIFY openVpnLanChanged)
    Q_PROPERTY(bool openVpnLanParentReady READ openVpnLanParentReady NOTIFY connectionChanged)
    Q_PROPERTY(bool openVpnLanBusy READ openVpnLanBusy NOTIFY openVpnLanChanged)
    Q_PROPERTY(bool openVpnLanConnected READ openVpnLanConnected NOTIFY openVpnLanChanged)
    Q_PROPERTY(bool openVpnLanCleanupRequired READ openVpnLanCleanupRequired NOTIFY openVpnLanChanged)
    Q_PROPERTY(bool openVpnLanProtectionRetained READ openVpnLanProtectionRetained NOTIFY openVpnLanChanged)
    Q_PROPERTY(QString openVpnLanState READ openVpnLanState NOTIFY openVpnLanChanged)
    Q_PROPERTY(QString openVpnLanError READ openVpnLanError NOTIFY openVpnLanChanged)
    Q_PROPERTY(QStringList openVpnLanRoutes READ openVpnLanRoutes NOTIFY openVpnLanChanged)
    Q_PROPERTY(bool openVpnLanProfileCaAndServerEkuOnly READ openVpnLanProfileCaAndServerEkuOnly NOTIFY openVpnLanProfileInspectionChanged)
    Q_PROPERTY(bool openVpnLanProfileInspecting READ openVpnLanProfileInspecting NOTIFY openVpnLanProfileInspectionChanged)
    Q_PROPERTY(QString openVpnComponentState READ openVpnComponentState NOTIFY openVpnLanChanged)
    Q_PROPERTY(QString openVpnLegacyVersion READ openVpnLegacyVersion NOTIFY openVpnLanChanged)
    Q_PROPERTY(QString openVpnUnavailableReason READ openVpnUnavailableReason NOTIFY openVpnLanChanged)
    Q_PROPERTY(bool clientLifecycleConfigured READ clientLifecycleConfigured NOTIFY clientLifecycleChanged)
    Q_PROPERTY(bool clientLifecycleBusy READ clientLifecycleBusy NOTIFY clientLifecycleChanged)
    Q_PROPERTY(bool clientServiceStarting READ clientServiceStarting NOTIFY presentationChanged)
    Q_PROPERTY(QString clientLifecycleState READ clientLifecycleState NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QString clientLifecycleError READ clientLifecycleError NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QString homeActionError READ homeActionError NOTIFY homeActionTextChanged)
    Q_PROPERTY(bool clientProfileReady READ clientProfileReady NOTIFY clientProfileReadyChanged)
    Q_PROPERTY(bool clientCanImportProfile READ clientCanImportProfile NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QString clientProfileImportState READ clientProfileImportState NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QString clientProfileImportError READ clientProfileImportError NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QString clientProfileImportRequest READ clientProfileImportRequest NOTIFY clientLifecycleChanged)
    Q_PROPERTY(bool clientNeedsAccessKey READ clientNeedsAccessKey NOTIFY clientLifecycleChanged)
    Q_PROPERTY(bool clientRecoverable READ clientRecoverable NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QVariantList clientAccounts READ clientAccounts NOTIFY clientAccountsChanged)
    Q_PROPERTY(bool friendInviteTrialStatusSupported READ friendInviteTrialStatusSupported CONSTANT)
    Q_PROPERTY(bool applicationInviteRedemptionSupported READ applicationInviteRedemptionSupported CONSTANT)
    Q_PROPERTY(bool clientCanSwitchAccount READ clientCanSwitchAccount NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QString clientAccountError READ clientAccountError NOTIFY clientLifecycleChanged)
    Q_PROPERTY(bool canResetLocalKeys READ canResetLocalKeys NOTIFY clientLifecycleChanged)
    Q_PROPERTY(bool clientCanDeactivate READ clientCanDeactivate NOTIFY clientLifecycleChanged)
    Q_PROPERTY(bool clientPendingDeactivation READ clientPendingDeactivation NOTIFY clientLifecycleChanged)
    Q_PROPERTY(bool clientCatalogBusy READ clientCatalogBusy NOTIFY clientLifecycleChanged)
    Q_PROPERTY(bool clientCatalogReady READ clientCatalogReady NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QString clientCatalogError READ clientCatalogError NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QString clientCatalogSource READ clientCatalogSource NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QString clientCatalogScheduleError READ clientCatalogScheduleError NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QStringList clientCatalogProtocols READ clientCatalogProtocols NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QString managedProtocolPin READ managedProtocolPin NOTIFY connectionChanged)
    Q_PROPERTY(QString routePreferenceError READ routePreferenceError NOTIFY connectionChanged)
    Q_PROPERTY(QString routeValidationContext READ routeValidationContext NOTIFY routeValidationContextChanged)
    Q_PROPERTY(QString otherVpnName READ otherVpnName NOTIFY connectionChanged)
    Q_PROPERTY(QString connectionFailure READ connectionFailure NOTIFY connectionChanged)
    Q_PROPERTY(int eligibleCandidateCount READ eligibleCandidateCount NOTIFY connectionChanged)
    Q_PROPERTY(QVariantList entryServers READ entryServers NOTIFY routeDataChanged)
    Q_PROPERTY(QString exitRegion READ exitRegion NOTIFY routeDataChanged)
    Q_PROPERTY(QString temporaryExitRegion READ temporaryExitRegion NOTIFY connectionChanged)
    Q_PROPERTY(QVariantMap subscription READ subscription NOTIFY subscriptionDataChanged)
    Q_PROPERTY(QVariantMap exits READ exits NOTIFY clientLifecycleChanged)
    Q_PROPERTY(int exitSwitchElapsedSeconds READ exitSwitchElapsedSeconds NOTIFY exitSwitchProgressChanged)
public:
    using Send = std::function<bool(const QByteArray&)>;
    using Now = std::function<qint64()>;
    RemoteRuntimeAdapter(std::shared_ptr<const control::AuthenticatedRuntimePeer>, control::RuntimePrincipal,
        Send, Now, QObject* parent = nullptr);
    ~RemoteRuntimeAdapter() override;
    bool begin();
    bool attach(std::shared_ptr<const control::AuthenticatedRuntimePeer>,control::RuntimePrincipal,Send);
    bool requestStatus(bool watch = false);
    control::ControlError receive(const QByteArray&);
    void detach();
    bool submit(const QString& command, const QJsonObject& parameters = {}, const QString& operationId = {});
    bool replayOperation(const QString& operationId);
    bool queryOperation(const QString& operationId);
    bool cancelOperation(const QString& targetOperationId, const QString& operationId = {});
    QJsonObject lastResponse() const { return response_; }
    QString lastOperationId() const { return lastOperation_; }
    QString lastErrorCode() const { return error_; }
    bool propertyAvailable(const QString& name) const { return values_.contains(name); }
    QString metadataUnavailableReason(const QString&) const;
    void retranslate();
    Q_INVOKABLE void start();
    Q_INVOKABLE void stop();
    Q_INVOKABLE void cancelConnection();
    Q_INVOKABLE void cancelDesktopRestore() { refuse("capability_unavailable"); }
    Q_INVOKABLE void retry();
    Q_INVOKABLE void setWindowVisible(bool visible);
    QObject* keyPool() const { return keyPool_ .get(); }
    bool poolSourceActive() const { return values_.value("poolSourceActive").value<bool>(); }
    bool poolConnectionPending() const { return values_.value("poolConnectionPending").value<bool>(); }
    QString selectedPoolKeyId() const { return values_.value("selectedPoolKeyId").value<QString>(); }
    QString selectedPoolProtocol() const { return values_.value("selectedPoolProtocol").value<QString>(); }
    QString selectedPoolServerLabel() const { return values_.value("selectedPoolServerLabel").value<QString>(); }
    bool applicationResetBusy() const { return values_.value("applicationResetBusy").value<bool>(); }
    QString applicationResetError() const { return values_.value("applicationResetError").value<QString>(); }
    bool windowVisible() const { return windowVisible_; }
    QStringList unavailableProtocolMessages() const { return values_.value("unavailableProtocolMessages").value<QStringList>(); }
    quint32 translationRevision() const { return revision_; }
    QString connectionState() const { return values_.value("connectionState",QStringLiteral("Unknown")).toString(); }
    QString activeCandidateId() const { return values_.value("activeCandidateId").value<QString>(); }
    QString activeEntryCode() const { return values_.value("activeEntryCode").value<QString>(); }
    QString activeProtocol() const { return values_.value("activeProtocol").value<QString>(); }
    QString activePublicProtocol() const { return values_.value("activePublicProtocol").value<QString>(); }
    QString activeRouteSummary() const { return values_.value("activeRouteSummary").value<QString>(); }
    QString activeProtocolName() const { return values_.value("activeProtocolName").value<QString>(); }
    QString standbyState() const { return values_.value("standbyState").value<QString>(); }
    ClientOrchestrator::NameRulesDnsState nameRulesDnsState() const {
        return static_cast<ClientOrchestrator::NameRulesDnsState>(values_.value("nameRulesDnsState").toInt());
    }
    QString standbyUnavailableReason() const { return values_.value("standbyUnavailableReason").value<QString>(); }
    QString standbyErrorCode() const { return values_.value("standbyErrorCode").value<QString>(); }
    QString standbyProofState() const { return values_.value("standbyProofState").toString(); }
    QString standbyProofKind() const { return values_.value("standbyProofKind", QStringLiteral("none")).toString(); }
    double standbyProofAgeMilliseconds() const { return values_.value("standbyProofAgeMilliseconds", -1.0).toDouble(); }
    quint32 standbyLastProofError() const { return values_.value("standbyLastProofError").toUInt(); }
    QString standbyRouteSummary() const { return values_.value("standbyRouteSummary").value<QString>(); }
    int standbyEligibleCandidateCount() const { return values_.value("standbyEligibleCandidateCount").value<int>(); }
    QString connectionProgress() const { return values_.value("connectionProgress").value<QString>(); }
    bool online() const { return values_.value("online").value<bool>(); }
    double sessionReceivedBytes() const { return values_.value("sessionReceivedBytes").value<double>(); }
    double sessionSentBytes() const { return values_.value("sessionSentBytes").value<double>(); }
    bool trafficCountersAvailable() const { return values_.value("trafficCountersAvailable").value<bool>(); }
    bool automaticBackupAvailable() const { return values_.value("automaticBackupAvailable").value<bool>(); }
    bool egressCheckFailing() const { return values_.value("egressCheckFailing").value<bool>(); }
    bool busy() const { return localBusy_ || values_.value("busy").toBool(); }
    bool stopping() const { return localStopping_ || values_.value("stopping").toBool(); }
    bool stopRetryAvailable() const { return values_.value("stopRetryAvailable").value<bool>(); }
    int automaticReconnectSeconds() const { return values_.value("automaticReconnectSeconds", -1).toInt(); }
    bool offlineProtected() const { return values_.value("offlineProtected").value<bool>(); }
    bool prototypeProtectionEnabled() const { return values_.value("prototypeProtectionEnabled").value<bool>(); }
    QString protectionState() const { return values_.value("protectionState",QStringLiteral("Unknown")).toString(); }
    bool trafficProtected() const { return values_.value("trafficProtected").value<bool>(); }
    QVariantList tunnelPaths() const { return values_.value("tunnelPaths").value<QVariantList>(); }
    bool canStart() const { return !client_.needsResnapshot() && !localBusy_ && values_.value("canStart").toBool(); }
    QString startUnavailableReason() const { return values_.value("startUnavailableReason").value<QString>(); }
    bool canDisconnect() const { return localBusy_ || values_.value("canDisconnect").toBool(); }
    bool desktopRestorePending() const { return values_.value("desktopRestorePending").toBool(); }
    bool startupConnectBlocked() const { return values_.value("startupConnectBlocked").toBool(); }
    bool canRetry() const { return !client_.needsResnapshot() && !localBusy_ && values_.value("canRetry").toBool(); }
    bool demoMode() const { return values_.value("demoMode").value<bool>(); }
    bool clientPolicyAvailable() const { return values_.value("clientPolicyAvailable").value<bool>(); }
    bool clientPolicyBusy() const { return values_.value("clientPolicyBusy").value<bool>(); }
    bool clientPolicyFresh() const { return values_.value("clientPolicyFresh").value<bool>(); }
    bool clientPolicyRestricted() const { return values_.value("clientPolicyRestricted").value<bool>(); }
    bool clientPolicyUpdateRecommended() const { return values_.value("clientPolicyUpdateRecommended").value<bool>(); }
    QString clientPolicyMinimumVersion() const { return values_.value("clientPolicyMinimumVersion").value<QString>(); }
    QString clientPolicyRecommendedVersion() const { return values_.value("clientPolicyRecommendedVersion").value<QString>(); }
    QString clientPolicyError() const { return values_.value("clientPolicyError").value<QString>(); }
    QObject* metadataController() const { return metadataController_ .get(); }
    QObject* devicesController() const { return devicesController_ .get(); }
    QObject* localNetworkController() const { return localNetworkController_ .get(); }
    QVariantMap devicePairing() const { return values_.value("devicePairing").value<QVariantMap>(); }
    QObject* subscriptionController() const { return subscriptionController_ .get(); }
    QObject* diagnosticsController() const { return diagnosticsController_ .get(); }
    QObject* protectionController() const { return protectionController_ .get(); }
    QObject* updateController() const { return updateController_ .get(); }
    QObject* updateDiscoveryController() const { return updateDiscoveryController_ .get(); }
    QObject* windowsUsersController() const { return windowsUsersController_ .get(); }
    QString protectionRecoveryMessage() const { return values_.value("protectionRecoveryMessage").value<QString>(); }
    bool protectionRecoveryBusy() const { return values_.value("protectionRecoveryBusy").toBool(); }
    QString diagnosticsState() const { return values_.value("diagnosticsState").value<QString>(); }
    bool openVpnLanAvailable() const { return values_.value("openVpnLanAvailable").value<bool>(); }
    bool openVpnLanParentReady() const { return values_.value("openVpnLanParentReady").value<bool>(); }
    bool openVpnLanBusy() const { return values_.value("openVpnLanBusy").value<bool>(); }
    bool openVpnLanConnected() const { return values_.value("openVpnLanConnected").value<bool>(); }
    bool openVpnLanCleanupRequired() const { return values_.value("openVpnLanCleanupRequired").value<bool>(); }
    bool openVpnLanProtectionRetained() const { return values_.value("openVpnLanProtectionRetained").value<bool>(); }
    QString openVpnLanState() const { return values_.value("openVpnLanState").value<QString>(); }
    QString openVpnLanError() const { return values_.value("openVpnLanError").value<QString>(); }
    QStringList openVpnLanRoutes() const { return values_.value("openVpnLanRoutes").value<QStringList>(); }
    bool openVpnLanProfileCaAndServerEkuOnly() const { return false; }
    bool openVpnLanProfileInspecting() const { return false; }
    QString openVpnComponentState() const { return values_.value("openVpnComponentState").value<QString>(); }
    QString openVpnLegacyVersion() const { return values_.value("openVpnLegacyVersion").value<QString>(); }
    QString openVpnUnavailableReason() const { return values_.value("openVpnUnavailableReason").value<QString>(); }
    bool clientLifecycleConfigured() const { return values_.value("clientLifecycleConfigured").value<bool>(); }
    bool clientLifecycleBusy() const { return values_.value("clientLifecycleBusy").value<bool>(); }
    bool clientServiceStarting() const { return values_.value("clientServiceStarting").value<bool>(); }
    QString clientLifecycleState() const { return values_.value("clientLifecycleState",QStringLiteral("Unknown")).toString(); }
    QString clientLifecycleError() const { return values_.value("clientLifecycleError").value<QString>(); }
    QString homeActionError() const { return error_.isEmpty() ? values_.value("homeActionError").toString() : actionErrorText(); }
    bool clientProfileReady() const { return values_.value("clientProfileReady").value<bool>(); }
    bool clientCanImportProfile() const { return values_.value("clientCanImportProfile").value<bool>(); }
    QString clientProfileImportState() const { return values_.value("clientProfileImportState").value<QString>(); }
    QString clientProfileImportError() const { return values_.value("clientProfileImportError").value<QString>(); }
    QString clientProfileImportRequest() const { return values_.value("clientProfileImportRequest").value<QString>(); }
    bool clientNeedsAccessKey() const { return values_.value("clientNeedsAccessKey").value<bool>(); }
    bool clientRecoverable() const { return values_.value("clientRecoverable").value<bool>(); }
    QVariantList clientAccounts() const { return values_.value("clientAccounts").value<QVariantList>(); }
    bool friendInviteTrialStatusSupported() const { return values_.value("friendInviteTrialStatusSupported").value<bool>(); }
    bool applicationInviteRedemptionSupported() const { return values_.value("applicationInviteRedemptionSupported").value<bool>(); }
    bool clientCanSwitchAccount() const { return values_.value("clientCanSwitchAccount").value<bool>(); }
    QString clientAccountError() const { return values_.value("clientAccountError").value<QString>(); }
    bool canResetLocalKeys() const { return values_.value("canResetLocalKeys").value<bool>(); }
    bool clientCanDeactivate() const { return values_.value("clientCanDeactivate").value<bool>(); }
    bool clientPendingDeactivation() const { return values_.value("clientPendingDeactivation").value<bool>(); }
    bool clientCatalogBusy() const { return values_.value("clientCatalogBusy").value<bool>(); }
    bool clientCatalogReady() const { return values_.value("clientCatalogReady").value<bool>(); }
    QString clientCatalogError() const { return values_.value("clientCatalogError").value<QString>(); }
    QString clientCatalogSource() const { return values_.value("clientCatalogSource").value<QString>(); }
    QString clientCatalogScheduleError() const { return values_.value("clientCatalogScheduleError").value<QString>(); }
    QStringList clientCatalogProtocols() const { return values_.value("clientCatalogProtocols").value<QStringList>(); }
    QString managedProtocolPin() const { return values_.value("managedProtocolPin").value<QString>(); }
    QString routePreferenceError() const { return values_.value("routePreferenceError").value<QString>(); }
    QString routeValidationContext() const { return values_.value("routeValidationContext").value<QString>(); }
    QString otherVpnName() const { return values_.value("otherVpnName").value<QString>(); }
    QString connectionFailure() const { return values_.value("connectionFailure").value<QString>(); }
    int eligibleCandidateCount() const { return values_.value("eligibleCandidateCount").value<int>(); }
    QVariantList entryServers() const { return values_.value("entryServers").value<QVariantList>(); }
    QString exitRegion() const { return values_.value("exitRegion").value<QString>(); }
    QString temporaryExitRegion() const { return values_.value("temporaryExitRegion").value<QString>(); }
    QVariantMap subscription() const { return values_.value("subscription").value<QVariantMap>(); }
    QVariantMap exits() const { return values_.value("exits").value<QVariantMap>(); }
    int exitSwitchElapsedSeconds() const { return values_.value("exitSwitchElapsedSeconds").toInt(); }
    Q_INVOKABLE bool resetApplicationData(QObject* splitDrafts = nullptr, QObject* preferences = nullptr, QObject* routingRules = nullptr) { refuse("capability_unavailable"); return false; }
    Q_INVOKABLE bool connectPoolKey(const QString& keyId) { refuse("capability_unavailable"); return false; }
    Q_INVOKABLE bool useOperatorProfile() { refuse("capability_unavailable"); return false; }
    Q_INVOKABLE bool removePoolKey(const QString& keyId) { refuse("capability_unavailable"); return false; }
    Q_INVOKABLE bool removePoolServer(const QString& serverId) { refuse("capability_unavailable"); return false; }
    Q_INVOKABLE bool clientPolicyFlagEnabled(const QString& name) const { return false; }
    Q_INVOKABLE void refreshClientPolicy() { refuse("capability_unavailable"); }
    Q_INVOKABLE void refreshOpenVpnLanStatus() { refuse("capability_unavailable"); }
    Q_INVOKABLE void installOpenVpnComponent() { refuse("capability_unavailable"); }
    Q_INVOKABLE void connectOpenVpnLanFile( const QUrl& file, const QString& routes, const QString& serverNameOverride) { refuse("capability_unavailable"); }
    Q_INVOKABLE void inspectOpenVpnLanFile(const QUrl&) {}
    Q_INVOKABLE void disconnectOpenVpnLan() { refuse("capability_unavailable"); }
    Q_INVOKABLE void releaseOpenVpnLanProtection() { refuse("capability_unavailable"); }
    Q_INVOKABLE void resetLocalKeys() { refuse("capability_unavailable"); }
    Q_INVOKABLE void clearHomeActionError() { refuse("capability_unavailable"); }
    Q_INVOKABLE void reportConnectPreparationFailure() { refuse("capability_unavailable"); }
    Q_INVOKABLE void reportConnectionButtonPress() { refuse("capability_unavailable"); }
    Q_INVOKABLE void selectExit(const QString& code) { refuse("capability_unavailable"); }
    Q_INVOKABLE bool setExitMode(const QString& mode) { Q_UNUSED(mode) refuse("capability_unavailable"); return false; }
    Q_INVOKABLE QStringList automaticExitHosts() const { return {}; }
    Q_INVOKABLE void chooseAutomaticExit(const QVariantMap& entryRoundTrips) { Q_UNUSED(entryRoundTrips) refuse("capability_unavailable"); }
    Q_INVOKABLE bool reconnectWithProtocol(const QString& publicCatalogCode) { refuse("capability_unavailable"); return false; }
    Q_INVOKABLE bool setManagedProtocolPin( const QString& publicCatalogCode) { refuse("capability_unavailable"); return false; }
    Q_INVOKABLE bool setEntryPool(const QStringList& entryCodes) { refuse("capability_unavailable"); return false; }
    Q_INVOKABLE bool reconnectWithEntryPool(const QStringList& entryCodes) { refuse("capability_unavailable"); return false; }
    Q_INVOKABLE static QString formatAccessKeyInput(const QString& text) { return ClientOrchestrator::formatAccessKeyInput(text); }
    Q_INVOKABLE static bool isCompleteAccessKey(const QString& text) { return ClientOrchestrator::isCompleteAccessKey(text); }
    Q_INVOKABLE static bool isAccessKeyInputRejected(const QString& text) { return ClientOrchestrator::isAccessKeyInputRejected(text); }
    Q_INVOKABLE static int accessKeyInputLength() { return ClientOrchestrator::accessKeyInputLength(); }
    Q_INVOKABLE void activateWithAccessKey(const QString& accessKey) { refuse("capability_unavailable"); }
    Q_INVOKABLE void beginNewAccessKey() { refuse("capability_unavailable"); }
    Q_INVOKABLE void recoverClient() { refuse("capability_unavailable"); }
    Q_INVOKABLE void deactivateClient() { refuse("capability_unavailable"); }
    Q_INVOKABLE void finishClientDeactivation() { refuse("capability_unavailable"); }
    Q_INVOKABLE void cancelClientDeactivation() { refuse("capability_unavailable"); }
    Q_INVOKABLE void replaceAccessKey(const QString& accessKey) { refuse("capability_unavailable"); }
    Q_INVOKABLE void switchClientAccount(const QString& id) { refuse("capability_unavailable"); }
    Q_INVOKABLE void addAccessKey(const QString& accessKey) { refuse("capability_unavailable"); }
    Q_INVOKABLE void importSignedProfileText(const QString& document) { refuse("capability_unavailable"); }
    Q_INVOKABLE void importSignedProfileFile(const QUrl& file) { refuse("capability_unavailable"); }
    Q_INVOKABLE void prepareOfflineProfileRequest() { refuse("capability_unavailable"); }
    Q_INVOKABLE bool beginDevicePairing(const QString& code) { refuse("capability_unavailable"); return false; }
    Q_INVOKABLE bool resumeDevicePairing() { refuse("capability_unavailable"); return false; }
    Q_INVOKABLE bool pollDevicePairing() { refuse("capability_unavailable"); return false; }
    Q_INVOKABLE bool completeDevicePairing() { refuse("capability_unavailable"); return false; }
    Q_INVOKABLE void requestMetadataReport(const QString& resource) { refuse("capability_unavailable"); }
    Q_INVOKABLE void refreshProtectionStatus() { refuse("capability_unavailable"); }
    Q_INVOKABLE bool releaseOwnedProtection() { refuse("capability_unavailable"); return false; }
    Q_INVOKABLE bool recoverOwnedProtection() { refuse("capability_unavailable"); return false; }
    Q_INVOKABLE void openConnectionDiagnostics() { refuse("capability_unavailable"); }
    Q_INVOKABLE bool renewSubscription() { refuse("capability_unavailable"); return false; }
    Q_INVOKABLE void refreshSubscription() { refuse("capability_unavailable"); }
    Q_INVOKABLE void setSubscriptionNotificationAvailable(bool available) { refuse("capability_unavailable"); }
    Q_INVOKABLE void subscriptionNotificationActivated() { refuse("capability_unavailable"); }
    Q_INVOKABLE static void openInstalledApps() {}
    Q_INVOKABLE void backgroundApplication() { refuse("capability_unavailable"); }
    Q_INVOKABLE static QString accessKeyInputGuidance(const QString& text) { return RuntimePresentationView::accessKeyInputGuidance(text); }
    Q_INVOKABLE static QString countryName(const QString& code, bool translated = true) { return RuntimePresentationView::countryName(code, translated); }
    Q_INVOKABLE static QString flagSource(const QString& code) { return RuntimePresentationView::flagSource(code); }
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
    void subscriptionDataChanged();
    void actionFinished(const QString& operationId,const QString& state,const QString& errorCode);
private:
    bool refuse(const QString&);
    QString actionErrorText() const;
    bool sendRequest(QJsonObject,bool retain,bool stopBarrier=false);
    bool issueOwnerStop();
    bool requestStopSnapshot();
    QString nextId();
    void project();
    void publishChanges(const QVariantMap& before,bool languageChanged=false);
    void publishTranslationChange();
    void processResponse(const QJsonObject&);
    bool childAction(const QString&,const QVariantMap&);
    control::ClientControlClient client_;
    control::RuntimePrincipal principal_;
    Send send_;Now now_;
    QVariantMap values_;
    QJsonObject presentation_,response_;
    std::map<QString,QJsonObject> operations_;
    std::map<QString,QString> operationStates_;
    std::deque<QString> operationOrder_;
    QString lastOperation_,activeStart_,error_,ownerStopOperation_,stopSnapshotRequest_,validatedBoot_;
    std::deque<QString> retiredPriorityOperations_;
    quint64 nextRequest_{},validatedRevision_{},lastMutationRequestSerial_{};
    quint32 revision_{};
    bool pendingBusyNotification_{},windowVisible_{true},localBusy_{},localStopping_{},watch_{},detached_{},ownerStopPending_{},stopResnapshot_{};
    unsigned stopRetries_{};
    std::unique_ptr<RemoteKeyPoolModel> keyPool_;
    std::unique_ptr<RemoteClientMetadataModel> metadataController_;
    std::unique_ptr<RemoteDevicesModel> devicesController_;
    std::unique_ptr<RemoteLocalNetworkModel> localNetworkController_;
    std::unique_ptr<RemoteSubscriptionModel> subscriptionController_;
    std::unique_ptr<RemoteDiagnosticsModel> diagnosticsController_;
    std::unique_ptr<RemoteProtectionModel> protectionController_;
    std::unique_ptr<RemoteUpdateModel> updateController_;
    std::unique_ptr<RemoteUpdateDiscoveryModel> updateDiscoveryController_;
    std::unique_ptr<RemoteWindowsUsersModel> windowsUsersController_;
};
}
