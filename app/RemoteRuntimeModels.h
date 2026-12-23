#pragma once

#include <QObject>
#include <QString>
#include <QUrl>
#include <QVariant>
#include <QVariantList>
#include <QVariantMap>

#include <functional>

namespace devour::app {

// Metadata-only mirrors of the existing GUI contract. These objects own no
// runtime, controller, store, filesystem, network or native dependency.
class RemoteObjectModel : public QObject {
    Q_OBJECT
public:
    using ActionSink = std::function<bool(const QString&, const QVariantMap&)>;

    explicit RemoteObjectModel(QObject* parent = nullptr);
    virtual void setActionSink(ActionSink sink);

    // The adapter stages every root/child map before it publishes any signal.
    // Only the validated control projection may call these C++ seams.
    bool stageMetadata(QVariantMap values);
    void publishMetadata();
    void suppressPendingMetadataNotifications() noexcept { pendingChanges_=false; }
    bool applyMetadata(QVariantMap values);
    [[nodiscard]] const QVariantMap& metadata() const noexcept { return metadata_; }

signals:
    // Observational only: the sink is the sole action admission path.
    void actionRequested(QString action, QVariantMap parameters);

protected:
    [[nodiscard]] QVariant value(const char* name) const;
    [[nodiscard]] QString textValue(const char* name, const QString& fallback = {}) const;
    bool requestAction(const QString& action, const QVariantMap& parameters = {});
    virtual void publishChanges() = 0;

private:
    QVariantMap metadata_;
    ActionSink actionSink_;
    bool pendingChanges_{false};
};

class RemoteInstallerModel;

class RemoteKeyPoolModel final : public RemoteObjectModel {
    Q_OBJECT
    Q_PROPERTY(QVariantList keys READ keys NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool available READ available NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)
    Q_PROPERTY(QObject* installer READ installer CONSTANT)
public:
    explicit RemoteKeyPoolModel(QObject* parent = nullptr);
    void setActionSink(ActionSink sink) override;
    [[nodiscard]] RemoteInstallerModel* installerModel() const noexcept { return installer_; }
    [[nodiscard]] QVariantList keys() const { return value("keys").toList(); }
    [[nodiscard]] bool busy() const { return value("busy").toBool(); }
    [[nodiscard]] bool available() const { return value("available").toBool(); }
    [[nodiscard]] QString error() const { return textValue("error", QStringLiteral("runtime_unavailable")); }
    [[nodiscard]] QObject* installer() const;
    Q_INVOKABLE bool importKey(const QString& text, const QString& serverId = {}, const QString& label = {});
    Q_INVOKABLE bool importWireGuardKey(const QString& configuration,const QString& metadataJson, const QString& serverId={},const QString& label={});
    Q_INVOKABLE bool importFile(const QUrl& file, const QString& serverId = {}, const QString& label = {});
    Q_INVOKABLE bool importQrImage(const QUrl& file, const QString& serverId = {}, const QString& label = {});
    Q_INVOKABLE bool renameKey(const QString& keyId, const QString& label);
    Q_INVOKABLE bool renameServer(const QString& serverId, const QString& label);
    Q_INVOKABLE bool removeKey(const QString& keyId);
    Q_INVOKABLE bool removeServer(const QString& serverId);
    Q_INVOKABLE bool clearCatalog();
signals:
    void changed();
protected:
    void publishChanges() override;
private:
    RemoteInstallerModel* installer_;
};

class RemoteInstallerModel final : public RemoteObjectModel {
    Q_OBJECT
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool awaitingHostKey READ awaitingHostKey NOTIFY changed)
    Q_PROPERTY(QString fingerprint READ fingerprint NOTIFY changed)
    Q_PROPERTY(QString target READ target NOTIFY changed)
    Q_PROPERTY(QString stage READ stage NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)
    Q_PROPERTY(bool remoteMayHaveChanged READ remoteMayHaveChanged NOTIFY changed)
    Q_PROPERTY(bool succeeded READ succeeded NOTIFY changed)
    Q_PROPERTY(int importedKeys READ importedKeys NOTIFY changed)
public:
    explicit RemoteInstallerModel(QObject* parent = nullptr);
    [[nodiscard]] bool busy() const { return value("busy").toBool(); }
    [[nodiscard]] bool awaitingHostKey() const { return value("awaitingHostKey").toBool(); }
    [[nodiscard]] QString fingerprint() const { return textValue("fingerprint", {}); }
    [[nodiscard]] QString target() const { return textValue("target", {}); }
    [[nodiscard]] QString stage() const { return textValue("stage", QStringLiteral("unknown")); }
    [[nodiscard]] QString error() const { return textValue("error", QStringLiteral("runtime_unavailable")); }
    [[nodiscard]] bool remoteMayHaveChanged() const { return value("remoteMayHaveChanged").toBool(); }
    [[nodiscard]] bool succeeded() const { return value("succeeded").toBool(); }
    [[nodiscard]] int importedKeys() const { return value("importedKeys").toInt(); }
    Q_INVOKABLE bool start(const QString& ip, int sshPort, const QString& login, QString password, const QString& domain, bool vless, bool shadowsocks, bool vmess, bool trojan);
    Q_INVOKABLE void confirmHostKey(bool accepted);
    Q_INVOKABLE void cancel();
    Q_INVOKABLE void reset();
signals:
    void changed();
protected:
    void publishChanges() override;
};

class RemoteClientMetadataModel final : public RemoteObjectModel {
    Q_OBJECT
    Q_PROPERTY(QVariantList notices READ notices NOTIFY changed)
    Q_PROPERTY(QVariantList services READ services NOTIFY changed)
    Q_PROPERTY(bool enabled READ enabled NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(QString locale READ locale WRITE setLocale NOTIFY changed)
    Q_PROPERTY(QString noticesError READ noticesError NOTIFY changed)
    Q_PROPERTY(QString statusError READ statusError NOTIFY changed)
    Q_PROPERTY(QString dismissalError READ dismissalError NOTIFY changed)
public:
    explicit RemoteClientMetadataModel(QObject* parent = nullptr);
    enum class Resource { Notices, Status };
    Q_ENUM(Resource)
    [[nodiscard]] QVariantList notices() const { return value("notices").toList(); }
    [[nodiscard]] QVariantList services() const { return value("services").toList(); }
    [[nodiscard]] bool enabled() const { return value("enabled").toBool(); }
    [[nodiscard]] bool busy() const { return value("busy").toBool(); }
    [[nodiscard]] QString locale() const { return textValue("locale", {}); }
    [[nodiscard]] QString noticesError() const { return textValue("noticesError", QStringLiteral("runtime_unavailable")); }
    [[nodiscard]] QString statusError() const { return textValue("statusError", QStringLiteral("runtime_unavailable")); }
    [[nodiscard]] QString dismissalError() const { return textValue("dismissalError", QStringLiteral("runtime_unavailable")); }
    Q_INVOKABLE void refresh();
    Q_INVOKABLE bool dismissNotice(const QString& id, const QString& revision);
    Q_INVOKABLE bool openNoticeAction(const QString& id, const QString& revision);
    Q_INVOKABLE void requestReport(Resource resource);
    void setLocale(const QString& locale);
signals:
    void changed();
protected:
    void publishChanges() override;
};

class RemoteDevicesModel final : public RemoteObjectModel {
    Q_OBJECT
    Q_PROPERTY(QVariantList devices READ devices NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool fresh READ fresh NOTIFY changed)
    Q_PROPERTY(bool pending READ pending NOTIFY changed)
    Q_PROPERTY(QString message READ message NOTIFY messageChanged)
    Q_PROPERTY(int deviceLimit READ deviceLimit NOTIFY changed)
    Q_PROPERTY(QString confirmationToken READ confirmationToken NOTIFY changed)
    Q_PROPERTY(QString pendingDiscardToken READ pendingDiscardToken NOTIFY changed)
    Q_PROPERTY(bool offered READ offered NOTIFY changed)
public:
    explicit RemoteDevicesModel(QObject* parent = nullptr);
    [[nodiscard]] QVariantList devices() const { return value("devices").toList(); }
    [[nodiscard]] bool busy() const { return value("busy").toBool(); }
    [[nodiscard]] bool fresh() const { return value("fresh").toBool(); }
    [[nodiscard]] bool pending() const { return value("pending").toBool(); }
    [[nodiscard]] QString message() const { return textValue("message", {}); }
    [[nodiscard]] int deviceLimit() const { return value("deviceLimit").toInt(); }
    [[nodiscard]] QString confirmationToken() const { return textValue("confirmationToken", {}); }
    [[nodiscard]] QString pendingDiscardToken() const { return textValue("pendingDiscardToken", {}); }
    [[nodiscard]] bool offered() const { return value("offered").toBool(); }
    void retranslate();
    Q_INVOKABLE bool refresh();
    Q_INVOKABLE bool refreshIfOlderThan(int seconds);
    Q_INVOKABLE bool rename(const QString& id,const QString& name);
    Q_INVOKABLE bool revoke(const QString& id,bool confirmed,const QString& expectedToken);
    Q_INVOKABLE bool retryPending();
    Q_INVOKABLE bool discardPending(bool acknowledged,const QString& expectedToken);
signals:
    void changed();
    void messageChanged();
protected:
    void publishChanges() override;
};

class RemoteLocalNetworkModel final : public RemoteObjectModel {
    Q_OBJECT
    Q_PROPERTY(QVariantList networks READ networks NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool enabled READ enabled NOTIFY changed)
    Q_PROPERTY(bool available READ available NOTIFY changed)
    Q_PROPERTY(bool offered READ offered NOTIFY changed)
    Q_PROPERTY(QString message READ message NOTIFY changed)
    Q_PROPERTY(QString invite READ invite NOTIFY changed)
    Q_PROPERTY(bool ownSource READ ownSource NOTIFY changed)
    Q_PROPERTY(QString sourceLabel READ sourceLabel NOTIFY changed)
    Q_PROPERTY(QString sourceBinding READ sourceBinding NOTIFY changed)
    Q_PROPERTY(QString ownEntryCode READ ownEntryCode NOTIFY changed)
    Q_PROPERTY(bool routeUpdatePending READ routeUpdatePending NOTIFY changed)
    Q_PROPERTY(bool routesExpired READ routesExpired NOTIFY changed)
    Q_PROPERTY(int ownedRoomLimit READ ownedRoomLimit NOTIFY changed)
    Q_PROPERTY(int savedMembershipLimit READ savedMembershipLimit NOTIFY changed)
    Q_PROPERTY(int ownedRooms READ ownedRooms NOTIFY changed)
    Q_PROPERTY(int savedMemberships READ savedMemberships NOTIFY changed)
    Q_PROPERTY(bool tariffExempt READ tariffExempt NOTIFY changed)
    Q_PROPERTY(bool limitsKnown READ limitsKnown NOTIFY changed)
    Q_PROPERTY(bool refreshRequired READ refreshRequired NOTIFY changed)
    Q_PROPERTY(bool activationSupported READ activationSupported NOTIFY changed)
    Q_PROPERTY(bool renameSupported READ renameSupported NOTIFY changed)
public:
    explicit RemoteLocalNetworkModel(QObject* parent = nullptr);
    [[nodiscard]] QVariantList networks() const { return value("networks").toList(); }
    [[nodiscard]] bool busy() const { return value("busy").toBool(); }
    [[nodiscard]] bool enabled() const { return value("enabled").toBool(); }
    [[nodiscard]] bool available() const { return value("available").toBool(); }
    [[nodiscard]] bool offered() const { return value("offered").toBool(); }
    [[nodiscard]] QString message() const { return textValue("message", {}); }
    [[nodiscard]] QString invite() const { return textValue("invite", {}); }
    [[nodiscard]] bool ownSource() const { return value("ownSource").toBool(); }
    [[nodiscard]] QString sourceLabel() const { return textValue("sourceLabel", {}); }
    [[nodiscard]] QString sourceBinding() const { return textValue("sourceBinding", {}); }
    [[nodiscard]] QString ownEntryCode() const { return textValue("ownEntryCode", {}); }
    [[nodiscard]] bool routeUpdatePending() const { return value("routeUpdatePending").toBool(); }
    [[nodiscard]] bool routesExpired() const { return value("routesExpired").toBool(); }
    [[nodiscard]] int ownedRoomLimit() const { return value("ownedRoomLimit").toInt(); }
    [[nodiscard]] int savedMembershipLimit() const { return value("savedMembershipLimit").toInt(); }
    [[nodiscard]] int ownedRooms() const { return value("ownedRooms").toInt(); }
    [[nodiscard]] int savedMemberships() const { return value("savedMemberships").toInt(); }
    [[nodiscard]] bool tariffExempt() const { return value("tariffExempt").toBool(); }
    [[nodiscard]] bool limitsKnown() const { return value("limitsKnown").toBool(); }
    [[nodiscard]] bool refreshRequired() const { return value("refreshRequired").toBool(); }
    [[nodiscard]] bool activationSupported() const { return value("activationSupported").toBool(); }
    [[nodiscard]] bool renameSupported() const { return value("renameSupported").toBool(); }
    void retranslate();
    Q_INVOKABLE bool refresh();
    Q_INVOKABLE bool createNetwork(const QString& entryCode,const QString& name);
    Q_INVOKABLE bool joinNetwork(const QString& invitation);
    Q_INVOKABLE bool leaveNetwork(const QString& id);
    Q_INVOKABLE bool kickMember(const QString& id,const QString& deviceId);
    Q_INVOKABLE bool rotateInvite(const QString& id);
    Q_INVOKABLE bool closeNetwork(const QString& id);
    Q_INVOKABLE bool setNetworkActive(const QString& id,bool active);
    Q_INVOKABLE bool renameNetwork(const QString& id,const QString& name);
signals:
    void changed();
protected:
    void publishChanges() override;
};

class RemoteSubscriptionModel final : public RemoteObjectModel {
    Q_OBJECT
    Q_PROPERTY(QVariantMap subscription READ subscription NOTIFY changed)
    Q_PROPERTY(bool enabled READ enabled NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(QString locale READ locale WRITE setLocale NOTIFY changed)
    Q_PROPERTY(bool renewAvailable READ renewAvailable NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)
    Q_PROPERTY(QString notificationError READ notificationError NOTIFY changed)
    Q_PROPERTY(QVariantMap reminder READ reminder NOTIFY changed)
public:
    explicit RemoteSubscriptionModel(QObject* parent = nullptr);
    [[nodiscard]] QVariantMap subscription() const { return value("subscription").toMap(); }
    [[nodiscard]] bool enabled() const { return value("enabled").toBool(); }
    [[nodiscard]] bool busy() const { return value("busy").toBool(); }
    [[nodiscard]] QString locale() const { return textValue("locale", {}); }
    [[nodiscard]] bool renewAvailable() const { return value("renewAvailable").toBool(); }
    [[nodiscard]] QString error() const { return textValue("error", QStringLiteral("runtime_unavailable")); }
    [[nodiscard]] QString notificationError() const { return textValue("notificationError", QStringLiteral("runtime_unavailable")); }
    [[nodiscard]] QVariantMap reminder() const { return value("reminder").toMap(); }
    Q_INVOKABLE void refresh();
    Q_INVOKABLE bool renewSubscription();
    Q_INVOKABLE void notificationActivated();
    Q_INVOKABLE void reevaluateNotifications();
    void setLocale(const QString& locale);
signals:
    void changed();
    void focusRenewalRequested();
protected:
    void publishChanges() override;
};

class RemoteDiagnosticsModel final : public RemoteObjectModel {
    Q_OBJECT
    Q_PROPERTY(QString state READ state NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool checking READ checking NOTIFY changed)
    Q_PROPERTY(bool sending READ sending NOTIFY changed)
    Q_PROPERTY(QVariantList stages READ stages NOTIFY changed)
    Q_PROPERTY(QString runningStage READ runningStage NOTIFY changed)
    Q_PROPERTY(QString preview READ preview NOTIFY changed)
    Q_PROPERTY(QString previewRevision READ previewRevision NOTIFY changed)
    Q_PROPERTY(bool previewAvailable READ previewAvailable NOTIFY changed)
    Q_PROPERTY(bool consent READ consent WRITE setConsent NOTIFY changed)
    Q_PROPERTY(bool includeCounters READ includeCounters WRITE setIncludeCounters NOTIFY changed)
    Q_PROPERTY(bool canCheck READ canCheck NOTIFY changed)
    Q_PROPERTY(bool canPreparePreview READ canPreparePreview NOTIFY changed)
    Q_PROPERTY(bool canSend READ canSend NOTIFY changed)
    Q_PROPERTY(bool canRetry READ canRetry NOTIFY changed)
    Q_PROPERTY(bool canCancel READ canCancel NOTIFY changed)
    Q_PROPERTY(bool canDiscardPending READ canDiscardPending NOTIFY changed)
    Q_PROPERTY(bool pending READ pending NOTIFY changed)
    Q_PROPERTY(QString ticket READ ticket NOTIFY changed)
    Q_PROPERTY(QVariant retentionUntil READ retentionUntil NOTIFY changed)
    Q_PROPERTY(bool receiptHistorical READ receiptHistorical NOTIFY changed)
    Q_PROPERTY(bool canCopyTicket READ canCopyTicket NOTIFY changed)
    Q_PROPERTY(QString error READ error NOTIFY changed)
public:
    explicit RemoteDiagnosticsModel(QObject* parent = nullptr);
    enum class Source { Connection, Notices, ServerStatus };
    Q_ENUM(Source)
    [[nodiscard]] QString state() const { return textValue("state", QStringLiteral("unknown")); }
    [[nodiscard]] bool busy() const { return value("busy").toBool(); }
    [[nodiscard]] bool checking() const { return value("checking").toBool(); }
    [[nodiscard]] bool sending() const { return value("sending").toBool(); }
    [[nodiscard]] QVariantList stages() const { return value("stages").toList(); }
    [[nodiscard]] QString runningStage() const { return textValue("runningStage", {}); }
    [[nodiscard]] QString preview() const { return textValue("preview", {}); }
    [[nodiscard]] QString previewRevision() const { return textValue("previewRevision", {}); }
    [[nodiscard]] bool previewAvailable() const { return value("previewAvailable").toBool(); }
    [[nodiscard]] bool consent() const { return value("consent").toBool(); }
    [[nodiscard]] bool includeCounters() const { return value("includeCounters").toBool(); }
    [[nodiscard]] bool canCheck() const { return value("canCheck").toBool(); }
    [[nodiscard]] bool canPreparePreview() const { return value("canPreparePreview").toBool(); }
    [[nodiscard]] bool canSend() const { return value("canSend").toBool(); }
    [[nodiscard]] bool canRetry() const { return value("canRetry").toBool(); }
    [[nodiscard]] bool canCancel() const { return value("canCancel").toBool(); }
    [[nodiscard]] bool canDiscardPending() const { return value("canDiscardPending").toBool(); }
    [[nodiscard]] bool pending() const { return value("pending").toBool(); }
    [[nodiscard]] QString ticket() const { return textValue("ticket", {}); }
    [[nodiscard]] QVariant retentionUntil() const { return value("retentionUntil"); }
    [[nodiscard]] bool receiptHistorical() const { return value("receiptHistorical").toBool(); }
    [[nodiscard]] bool canCopyTicket() const { return value("canCopyTicket").toBool(); }
    [[nodiscard]] QString error() const { return textValue("error", QStringLiteral("runtime_unavailable")); }
    Q_INVOKABLE void startCheck();
    Q_INVOKABLE void preparePreview();
    Q_INVOKABLE bool send();
    Q_INVOKABLE bool retry();
    Q_INVOKABLE void cancel();
    Q_INVOKABLE void close();
    Q_INVOKABLE bool discardPending(bool userConfirmedAmbiguousDelivery);
    Q_INVOKABLE bool copyTicket();
    void open(Source source);
    void setConsent(bool checked);
    void setIncludeCounters(bool included);
signals:
    void changed();
protected:
    void publishChanges() override;
};

class RemoteProtectionModel final : public RemoteObjectModel {
    Q_OBJECT
    Q_PROPERTY(bool available READ available NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool refreshing READ refreshing NOTIFY changed)
    Q_PROPERTY(QString mode READ mode NOTIFY changed)
    Q_PROPERTY(QString phase READ phase NOTIFY changed)
    Q_PROPERTY(bool protectedObserved READ protectedObserved NOTIFY changed)
    Q_PROPERTY(int remainingPauseSeconds READ remainingPauseSeconds NOTIFY changed)
    Q_PROPERTY(bool pauseAllowed READ pauseAllowed NOTIFY changed)
    Q_PROPERTY(bool modeChangeAllowed READ modeChangeAllowed NOTIFY changed)
    Q_PROPERTY(bool disableBlockingAllowed READ disableBlockingAllowed NOTIFY changed)
    Q_PROPERTY(bool strictModeAllowed READ strictModeAllowed NOTIFY changed)
    Q_PROPERTY(bool resumeAllowed READ resumeAllowed NOTIFY changed)
    Q_PROPERTY(bool releaseAllowed READ releaseAllowed NOTIFY changed)
    Q_PROPERTY(bool reattachAllowed READ reattachAllowed NOTIFY changed)
    Q_PROPERTY(bool safeMode READ safeMode NOTIFY changed)
    Q_PROPERTY(bool recoveryRequired READ recoveryRequired NOTIFY changed)
    Q_PROPERTY(bool lanRestoreRequired READ lanRestoreRequired NOTIFY changed)
    Q_PROPERTY(bool profileExpired READ profileExpired NOTIFY changed)
    Q_PROPERTY(QString errorMessage READ errorMessage NOTIFY errorMessageChanged)
    Q_PROPERTY(QVariant generationValue READ generationValue NOTIFY changed)
    Q_PROPERTY(QString consentRevision READ consentRevision NOTIFY changed)
public:
    explicit RemoteProtectionModel(QObject* parent = nullptr);
    [[nodiscard]] bool available() const { return value("available").toBool(); }
    [[nodiscard]] bool busy() const { return value("busy").toBool(); }
    [[nodiscard]] bool refreshing() const { return value("refreshing").toBool(); }
    [[nodiscard]] QString mode() const { return textValue("mode", QStringLiteral("unknown")); }
    [[nodiscard]] QString phase() const { return textValue("phase", QStringLiteral("unknown")); }
    [[nodiscard]] bool protectedObserved() const { return value("protectedObserved").toBool(); }
    [[nodiscard]] int remainingPauseSeconds() const { return value("remainingPauseSeconds").toInt(); }
    [[nodiscard]] bool pauseAllowed() const { return value("pauseAllowed").toBool(); }
    [[nodiscard]] bool modeChangeAllowed() const { return value("modeChangeAllowed").toBool(); }
    [[nodiscard]] bool disableBlockingAllowed() const { return value("disableBlockingAllowed").toBool(); }
    [[nodiscard]] bool strictModeAllowed() const { return value("strictModeAllowed").toBool(); }
    [[nodiscard]] bool resumeAllowed() const { return value("resumeAllowed").toBool(); }
    [[nodiscard]] bool releaseAllowed() const { return value("releaseAllowed").toBool(); }
    [[nodiscard]] bool reattachAllowed() const { return value("reattachAllowed").toBool(); }
    [[nodiscard]] bool safeMode() const { return value("safeMode").toBool(); }
    [[nodiscard]] bool recoveryRequired() const { return value("recoveryRequired").toBool(); }
    [[nodiscard]] bool lanRestoreRequired() const { return value("lanRestoreRequired").toBool(); }
    [[nodiscard]] bool profileExpired() const { return value("profileExpired").toBool(); }
    [[nodiscard]] QString errorMessage() const { return textValue("errorMessage", QStringLiteral("runtime_unavailable")); }
    [[nodiscard]] QVariant generationValue() const { return value("generationValue"); }
    [[nodiscard]] QString consentRevision() const { return textValue("consentRevision", {}); }
    void retranslate();
    Q_INVOKABLE bool refreshStatus();
    Q_INVOKABLE bool requestMode(bool strict);
    Q_INVOKABLE bool requestProtectionMode(const QString& mode);
    Q_INVOKABLE bool requestPause(int seconds, bool explicitConsent);
    Q_INVOKABLE bool requestResume();
    Q_INVOKABLE bool requestRelease();
    Q_INVOKABLE bool requestReattach();
    Q_INVOKABLE bool retryLastMutation();
signals:
    void changed();
    void errorMessageChanged();
protected:
    void publishChanges() override;
};

class RemoteUpdateModel final : public RemoteObjectModel {
    Q_OBJECT
    Q_PROPERTY(QString phase READ phase NOTIFY changed)
    Q_PROPERTY(QString version READ version NOTIFY changed)
    Q_PROPERTY(QString notes READ notes NOTIFY changed)
    Q_PROPERTY(QString errorMessage READ errorMessage NOTIFY changed)
    Q_PROPERTY(QString consentToken READ consentToken NOTIFY changed)
    Q_PROPERTY(QString signatureExplanation READ signatureExplanation CONSTANT)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool downloadAllowed READ downloadAllowed NOTIFY changed)
    Q_PROPERTY(bool installAllowed READ installAllowed NOTIFY changed)
    Q_PROPERTY(bool retryAllowed READ retryAllowed NOTIFY changed)
    Q_PROPERTY(bool productionInstallSupported READ productionInstallSupported NOTIFY changed)
    Q_PROPERTY(double progress READ progress NOTIFY changed)
public:
    explicit RemoteUpdateModel(QObject* parent = nullptr);
    [[nodiscard]] QString phase() const { return textValue("phase", QStringLiteral("unknown")); }
    [[nodiscard]] QString version() const { return textValue("version", {}); }
    [[nodiscard]] QString notes() const { return textValue("notes", {}); }
    [[nodiscard]] QString errorMessage() const { return textValue("errorMessage", QStringLiteral("runtime_unavailable")); }
    [[nodiscard]] QString consentToken() const { return textValue("consentToken", {}); }
    [[nodiscard]] QString signatureExplanation() const;
    [[nodiscard]] bool busy() const { return value("busy").toBool(); }
    [[nodiscard]] bool downloadAllowed() const { return value("downloadAllowed").toBool(); }
    [[nodiscard]] bool installAllowed() const { return value("installAllowed").toBool(); }
    [[nodiscard]] bool retryAllowed() const { return value("retryAllowed").toBool(); }
    [[nodiscard]] bool productionInstallSupported() const { return value("productionInstallSupported").toBool(); }
    [[nodiscard]] double progress() const { return value("progress").toDouble(); }
    Q_INVOKABLE bool refresh();
    Q_INVOKABLE bool download();
    Q_INVOKABLE bool confirmInstall(bool userConsent, const QString& expectedToken);
    Q_INVOKABLE bool cancel();
    Q_INVOKABLE bool retry();
signals:
    void changed();
protected:
    void publishChanges() override;
};

class RemoteUpdateDiscoveryModel final : public RemoteObjectModel {
    Q_OBJECT
    Q_PROPERTY(bool available READ available NOTIFY changed)
    Q_PROPERTY(QString version READ version NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(QString errorCode READ errorCode NOTIFY changed)
    Q_PROPERTY(bool canInstallMsi READ canInstallMsi NOTIFY changed)
    Q_PROPERTY(QString directDownloadName READ directDownloadName NOTIFY changed)
    Q_PROPERTY(QString installCommand READ installCommand NOTIFY changed)
    Q_PROPERTY(QString updateStatus READ updateStatus NOTIFY changed)
    Q_PROPERTY(int updatePercent READ updatePercent NOTIFY changed)
    Q_PROPERTY(bool canCheck READ canCheck NOTIFY changed)
    Q_PROPERTY(QString checkState READ checkState NOTIFY changed)
    Q_PROPERTY(QString installedVersion READ installedVersion CONSTANT)
public:
    explicit RemoteUpdateDiscoveryModel(QObject* parent = nullptr);
    [[nodiscard]] bool available() const { return value("available").toBool(); }
    [[nodiscard]] QString version() const { return textValue("version", {}); }
    [[nodiscard]] bool busy() const { return value("busy").toBool(); }
    [[nodiscard]] QString errorCode() const { return textValue("errorCode", QStringLiteral("runtime_unavailable")); }
    // The local GUI owns release checks and downloads. Remote presentation offers the page link.
    [[nodiscard]] bool canInstallMsi() const { return false; }
    [[nodiscard]] QString directDownloadName() const { return {}; }
    [[nodiscard]] QString installCommand() const { return {}; }
    [[nodiscard]] QString updateStatus() const { return {}; }
    [[nodiscard]] int updatePercent() const { return 0; }
    [[nodiscard]] bool canCheck() const { return false; }
    [[nodiscard]] QString checkState() const { return {}; }
    [[nodiscard]] QString installedVersion() const { return {}; }
    Q_INVOKABLE bool openReleasePage();
signals:
    void changed();
protected:
    void publishChanges() override;
};

class RemoteWindowsUsersModel final : public RemoteObjectModel {
    Q_OBJECT
    Q_PROPERTY(QVariantList users READ users NOTIFY changed)
    Q_PROPERTY(bool administrator READ administrator NOTIFY changed)
    Q_PROPERTY(bool capabilityAvailable READ capabilityAvailable NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool pendingConfirmation READ pendingConfirmation NOTIFY changed)
    Q_PROPERTY(QString pendingSid READ pendingSid NOTIFY changed)
    Q_PROPERTY(QString pendingDisplayName READ pendingDisplayName NOTIFY changed)
    Q_PROPERTY(bool pendingAllow READ pendingAllow NOTIFY changed)
    Q_PROPERTY(QString message READ message NOTIFY changed)
    Q_PROPERTY(QString confirmationToken READ confirmationToken NOTIFY changed)
public:
    explicit RemoteWindowsUsersModel(QObject* parent = nullptr);
    [[nodiscard]] QVariantList users() const { return value("users").toList(); }
    [[nodiscard]] bool administrator() const { return value("administrator").toBool(); }
    [[nodiscard]] bool capabilityAvailable() const { return value("capabilityAvailable").toBool(); }
    [[nodiscard]] bool busy() const { return value("busy").toBool(); }
    [[nodiscard]] bool pendingConfirmation() const { return value("pendingConfirmation").toBool(); }
    [[nodiscard]] QString pendingSid() const { return textValue("pendingSid", {}); }
    [[nodiscard]] QString pendingDisplayName() const { return textValue("pendingDisplayName", {}); }
    [[nodiscard]] bool pendingAllow() const { return value("pendingAllow").toBool(); }
    [[nodiscard]] QString message() const { return textValue("message", {}); }
    [[nodiscard]] QString confirmationToken() const { return textValue("confirmationToken", {}); }
    Q_INVOKABLE bool reload();
    Q_INVOKABLE bool requestChange(const QString& sid, bool allow);
    Q_INVOKABLE bool confirm(const QString& expectedToken);
    Q_INVOKABLE bool cancel();
signals:
    void changed();
protected:
    void publishChanges() override;
};

} // namespace devour::app
