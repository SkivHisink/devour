#pragma once

#include "src/client_runtime/ClientOrchestrator.h"

namespace devour::app {

class KeyPoolController;

// Desktop compatibility adapter: connection ownership is in ClientOrchestrator;
// translated text, route/account presentation and platform UI actions stay here.
class ApplicationController final : public ClientOrchestrator {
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

    Q_PROPERTY(
        QString connectionState
        READ connectionState
        NOTIFY connectionChanged)
    Q_PROPERTY(
        QString activeCandidateId
        READ activeCandidateId
        NOTIFY connectionChanged)
    Q_PROPERTY(
        QString activeEntryCode
        READ activeEntryCode
        NOTIFY connectionChanged)
    Q_PROPERTY(
        QString activeProtocol
        READ activeProtocol
        NOTIFY connectionChanged)
    // Public catalog code ("hysteria2", "vless_tls"...) of the live tunnel.
    Q_PROPERTY(
        QString activePublicProtocol
        READ activePublicProtocol
        NOTIFY connectionChanged)
    // Human text only: the entry's display name and the protocol's name,
    // e.g. "ENX-03 (WireGuard)". Never internal codes or candidate ids.
    Q_PROPERTY(
        QString activeRouteSummary
        READ activeRouteSummary
        NOTIFY presentationChanged)
    Q_PROPERTY(
        QString activeProtocolName
        READ activeProtocolName
        NOTIFY connectionChanged)
    Q_PROPERTY(QString standbyState READ standbyState NOTIFY connectionChanged)
    Q_PROPERTY(QString standbyProofState READ standbyProofState NOTIFY connectionChanged)
    Q_PROPERTY(QString standbyProofKind READ standbyProofKind NOTIFY connectionChanged)
    Q_PROPERTY(double standbyProofAgeMilliseconds READ standbyProofAgeMilliseconds NOTIFY connectionChanged)
    Q_PROPERTY(quint32 standbyLastProofError READ standbyLastProofError NOTIFY connectionChanged)
    Q_PROPERTY(ClientOrchestrator::NameRulesDnsState nameRulesDnsState READ nameRulesDnsState NOTIFY connectionChanged)
    Q_PROPERTY(
        QString standbyUnavailableReason
        READ standbyUnavailableReason
        NOTIFY connectionChanged)
    Q_PROPERTY(QString standbyErrorCode READ standbyErrorCode NOTIFY connectionChanged)
    Q_PROPERTY(
        QString standbyRouteSummary
        READ standbyRouteSummary
        NOTIFY presentationChanged)
    Q_PROPERTY(
        int standbyEligibleCandidateCount
        READ standbyEligibleCandidateCount
        NOTIFY connectionChanged)
    // While Selecting/Connecting/Switching: what is happening right now, e.g.
    // "Connecting to ENX-03 (WireGuard)... (attempt 2 of 3)" or
    // "ENX-03 (AmneziaWG) is not responding - trying ENX-03 (WireGuard)".
    // Empty otherwise.
    Q_PROPERTY(
        QString connectionProgress
        READ connectionProgress
        NOTIFY presentationChanged)
    Q_PROPERTY(bool online READ online NOTIFY connectionChanged)
    // Bytes received and sent through the active tunnel since it came up, as
    // the WireGuard client shows them; zero while not online.
    Q_PROPERTY(double sessionReceivedBytes READ sessionReceivedBytes NOTIFY connectionChanged)
    Q_PROPERTY(double sessionSentBytes READ sessionSentBytes NOTIFY connectionChanged)
    Q_PROPERTY(bool trafficCountersAvailable READ trafficCountersAvailable NOTIFY connectionChanged)
    Q_PROPERTY(bool automaticBackupAvailable READ automaticBackupAvailable NOTIFY connectionChanged)
    // Connected, but the diagnostic DNS/egress check has kept failing for a
    // while. A hint only: the connection state never depends on it.
    Q_PROPERTY(
        bool egressCheckFailing
        READ egressCheckFailing
        NOTIFY connectionChanged)
    Q_PROPERTY(bool busy READ busy NOTIFY connectionChanged)
    Q_PROPERTY(bool stopping READ stopping NOTIFY connectionChanged)
    Q_PROPERTY(bool stopRetryAvailable READ stopRetryAvailable NOTIFY connectionChanged)
    Q_PROPERTY(int automaticReconnectSeconds READ automaticReconnectSeconds NOTIFY connectionChanged)
    Q_PROPERTY(
        bool offlineProtected
        READ offlineProtected
        NOTIFY connectionChanged)
    Q_PROPERTY(
        bool prototypeProtectionEnabled
        READ prototypeProtectionEnabled
        NOTIFY connectionChanged)
    Q_PROPERTY(
        QString protectionState
        READ protectionState
        NOTIFY connectionChanged)
    Q_PROPERTY(
        bool trafficProtected
        READ trafficProtected
        NOTIFY connectionChanged)
    Q_PROPERTY(
        QVariantList tunnelPaths
        READ tunnelPaths
        NOTIFY connectionChanged)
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
    // The OpenVPN component behind the additional tunnels: "installed",
    // "missing", "legacy" (an old standalone OpenVPN is in the way),
    // "installing" or "install_failed"; "unsupported" off Windows.
    Q_PROPERTY(QString openVpnComponentState READ openVpnComponentState NOTIFY openVpnLanChanged)
    Q_PROPERTY(QString openVpnLegacyVersion READ openVpnLegacyVersion NOTIFY openVpnLanChanged)
    Q_PROPERTY(QString openVpnUnavailableReason READ openVpnUnavailableReason NOTIFY openVpnLanChanged)
    Q_PROPERTY(
        bool clientLifecycleConfigured
        READ clientLifecycleConfigured
        NOTIFY clientLifecycleChanged)
    Q_PROPERTY(
        bool clientLifecycleBusy
        READ clientLifecycleBusy
        NOTIFY clientLifecycleChanged)
    Q_PROPERTY(bool clientServiceStarting READ clientServiceStarting NOTIFY presentationChanged)
    Q_PROPERTY(
        QString clientLifecycleState
        READ clientLifecycleState
        NOTIFY clientLifecycleChanged)
    Q_PROPERTY(
        QString clientLifecycleError
        READ clientLifecycleError
        NOTIFY clientLifecycleChanged)
    // One short result of the user's own action; startup/background
    // diagnostics never enter this main-screen message.
    Q_PROPERTY(QString homeActionError READ homeActionError NOTIFY homeActionTextChanged)
    Q_PROPERTY(
        bool clientProfileReady
        READ clientProfileReady
        NOTIFY clientProfileReadyChanged)
    Q_PROPERTY(bool clientCanImportProfile READ clientCanImportProfile NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QString clientProfileImportState READ clientProfileImportState NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QString clientProfileImportError READ clientProfileImportError NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QString clientProfileImportRequest READ clientProfileImportRequest NOTIFY clientLifecycleChanged)
    Q_PROPERTY(
        bool clientNeedsAccessKey
        READ clientNeedsAccessKey
        NOTIFY clientLifecycleChanged)
    Q_PROPERTY(
        bool clientRecoverable
        READ clientRecoverable
        NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QVariantList clientAccounts READ clientAccounts NOTIFY clientAccountsChanged)
    Q_PROPERTY(bool friendInviteTrialStatusSupported READ friendInviteTrialStatusSupported CONSTANT)
    Q_PROPERTY(bool applicationInviteRedemptionSupported READ applicationInviteRedemptionSupported CONSTANT)
    Q_PROPERTY(bool clientCanSwitchAccount READ clientCanSwitchAccount NOTIFY clientLifecycleChanged)
    Q_PROPERTY(QString clientAccountError READ clientAccountError NOTIFY clientLifecycleChanged)
    Q_PROPERTY(bool canResetLocalKeys READ canResetLocalKeys NOTIFY clientLifecycleChanged)
    Q_PROPERTY(
        bool clientCanDeactivate
        READ clientCanDeactivate
        NOTIFY clientLifecycleChanged)
    Q_PROPERTY(bool clientPendingDeactivation READ clientPendingDeactivation NOTIFY clientLifecycleChanged)
    Q_PROPERTY(
        bool clientCatalogBusy
        READ clientCatalogBusy
        NOTIFY clientLifecycleChanged)
    Q_PROPERTY(
        bool clientCatalogReady
        READ clientCatalogReady
        NOTIFY clientLifecycleChanged)
    Q_PROPERTY(
        QString clientCatalogError
        READ clientCatalogError
        NOTIFY clientLifecycleChanged)
    Q_PROPERTY(
        QString clientCatalogSource
        READ clientCatalogSource
        NOTIFY clientLifecycleChanged)
    Q_PROPERTY(
        QString clientCatalogScheduleError
        READ clientCatalogScheduleError
        NOTIFY clientLifecycleChanged)
    Q_PROPERTY(
        QStringList clientCatalogProtocols
        READ clientCatalogProtocols
        NOTIFY clientLifecycleChanged)
    Q_PROPERTY(
        QString managedProtocolPin
        READ managedProtocolPin
        NOTIFY connectionChanged)
    Q_PROPERTY(
        QString routePreferenceError
        READ routePreferenceError
        NOTIFY connectionChanged)
    // Identity of the route a protocol choice is validated against: the
    // applied candidates, the entry and exit constraints and the source. A
    // refusal explained for one route is stale on another.
    Q_PROPERTY(
        QString routeValidationContext
        READ routeValidationContext
        NOTIFY routeValidationContextChanged)
    // Set when Start was refused because another VPN (its adapter name)
    // carries all traffic; empty otherwise.
    Q_PROPERTY(
        QString otherVpnName
        READ otherVpnName
        NOTIFY connectionChanged)
    // "connect_failed" once a requested connection gave up on its own (every
    // attempt the request allowed failed); empty otherwise. Cleared by the
    // next start, retry, stop or cancel.
    Q_PROPERTY(
        QString connectionFailure
        READ connectionFailure
        NOTIFY connectionChanged)
    Q_PROPERTY(
        int eligibleCandidateCount
        READ eligibleCandidateCount
        NOTIFY connectionChanged)
    // Entries of the active signed plan, one item per entry code:
    // {code, displayName, city, protocols}; displayName/city are optional
    // operator labels. Empty until a key has produced a signed profile; the
    // application ships no built-in servers of any operator.
    Q_PROPERTY(
        QVariantList entryServers
        READ entryServers
        NOTIFY routeDataChanged)
    // Exit region declared by the active signed profile, or empty.
    Q_PROPERTY(
        QString exitRegion
        READ exitRegion
        NOTIFY routeDataChanged)
    Q_PROPERTY(QString temporaryExitRegion READ temporaryExitRegion NOTIFY connectionChanged)
    // Plan and traffic status the operator publishes for this device, as
    // {available, title, expiresAt, autoRenew, usedBytes, limitBytes,
    // unlimited, deviceUsedBytes}. available is false when there is nothing to
    // show - another operator's API, or no data yet.
    Q_PROPERTY(
        QVariantMap subscription
        READ subscription
        NOTIFY subscriptionDataChanged)
    // Exits the operator offers this device, as {available, current, busy,
    // error, options: [{code, region, label}]}. available is false when it
    // offers no choice; the signed profile's single region is used then.
    Q_PROPERTY(
        QVariantMap exits
        READ exits
        NOTIFY clientLifecycleChanged)
    Q_PROPERTY(int exitSwitchElapsedSeconds READ exitSwitchElapsedSeconds NOTIFY exitSwitchProgressChanged)

public:
    using ClientOrchestrator::ClientOrchestrator;
    void setKeyPool(KeyPoolController* pool);

    [[nodiscard]] QStringList unavailableProtocolMessages() const;
    void retranslate();
    [[nodiscard]] QString selectedPoolServerLabel() const;
    [[nodiscard]] QString activeRouteSummary() const;
    [[nodiscard]] QString activeProtocolName() const;
    [[nodiscard]] QString standbyRouteSummary() const;
    [[nodiscard]] QString connectionProgress() const;
    [[nodiscard]] static QString protocolDisplayName(const std::string& protocol);
    [[nodiscard]] QString entryDisplayName(const std::string& entryCode) const;
    [[nodiscard]] QString routeLabel(const failover::Candidate& candidate) const;
    [[nodiscard]] QVariantList tunnelPaths() const;
    [[nodiscard]] QString startUnavailableReason() const;
    Q_INVOKABLE static void openInstalledApps();
    [[nodiscard]] QString homeActionError() const;
    Q_INVOKABLE void backgroundApplication();
    [[nodiscard]] QVariantList entryServers() const;
    [[nodiscard]] QString temporaryExitRegion() const;
    [[nodiscard]] QVariantMap subscription() const;
    [[nodiscard]] QVariantMap exits() const;
    [[nodiscard]] QString serviceDisconnectError() const;
    Q_INVOKABLE static QString accessKeyInputGuidance(const QString& text);
    [[nodiscard]] QVariantList clientAccounts() const;
    Q_INVOKABLE static QString countryName(const QString& code, bool translated = true);
    Q_INVOKABLE static QString flagSource(const QString& code);
    [[nodiscard]] QString protectionRecoveryMessage() const;

protected:
    [[nodiscard]] QVariantList operatorServerPresentation() const override { return entryServers(); }
};

} // namespace devour::app
