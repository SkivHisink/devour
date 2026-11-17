#pragma once
#include "client/ClientApi.h"
#include <QObject>
#include <QPointer>
#include <QVariantList>
#include <QTimer>
#include <functional>
namespace devour::app {
class ClientLifecycleController;
class OwnLocalNetworkController;
class LocalNetworkController final : public QObject {
    Q_OBJECT
    Q_PROPERTY(QVariantList networks READ networks NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool enabled READ enabled NOTIFY changed)
    Q_PROPERTY(bool available READ available NOTIFY changed)
    // Confirmed by a received snapshot; "available" stays optimistic until then.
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
    explicit LocalNetworkController(ClientLifecycleController&,QObject* parent=nullptr);
    explicit LocalNetworkController(std::function<bool(client::LocalNetworkCommand)> submit,QObject* parent=nullptr);
    QVariantList networks() const;
    bool busy() const noexcept { return busy_; }
    bool enabled() const noexcept { return enabled_; }
    bool available() const noexcept { return !snapshot_.value || snapshot_.value->available; }
    bool offered() const noexcept { return enabled_ && snapshot_.value && snapshot_.value->available; }
    QString message() const;
    QString invite() const;
    bool ownSource() const noexcept {return ownSource_;}
    QString sourceLabel() const {return sourceLabel_;}
    QString sourceBinding() const {return sourceBinding_;}
    QString ownEntryCode() const {return ownEntryCode_;}
    bool routeUpdatePending() const noexcept;
    bool routesExpired() const noexcept;
    int ownedRoomLimit() const noexcept;
    int savedMembershipLimit() const noexcept;
    int ownedRooms() const noexcept;
    int savedMemberships() const noexcept;
    bool tariffExempt() const noexcept;
    bool limitsKnown() const noexcept;
    bool refreshRequired() const noexcept { return enabled_ && snapshot_.value && snapshot_.value->refreshRequired; }
    bool activationSupported() const noexcept { return offered() && snapshot_.value->activationSupported; }
    bool renameSupported() const noexcept { return offered() && snapshot_.value->renameSupported; }
    void setOwnSource(OwnLocalNetworkController* controller,bool own,QString label,QString keyId,QString entryCode);
    void retranslate() { emit changed(); }
    void setSnapshot(client::ClientApiResult<client::LocalNetworks>,std::string audience,bool busy,bool enabled);
    [[nodiscard]] const client::ClientApiResult<client::LocalNetworks>& runtimeSnapshot() const noexcept { return snapshot_; }
    [[nodiscard]] std::uint64_t runtimeSubmission() const noexcept { return runtimeSubmission_; }
    [[nodiscard]] std::uint64_t runtimeObservation() const noexcept { return runtimeObservation_; }
    [[nodiscard]] const std::string& runtimeAudience() const noexcept { return audience_; }
    [[nodiscard]] OwnLocalNetworkController* runtimeOwnSource() const noexcept;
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
private:
    std::uint64_t runtimeSubmission_{}, runtimeObservation_{};
    bool submit(client::LocalNetworkCommand);
    void synchronize();
    QPointer<ClientLifecycleController> lifecycle_;
    QPointer<OwnLocalNetworkController> own_;
    bool ownSource_{false};
    QString sourceLabel_,sourceBinding_,ownEntryCode_;
    std::function<bool(client::LocalNetworkCommand)> submit_;
    client::ClientApiResult<client::LocalNetworks> snapshot_;
    std::string audience_;
    bool busy_{false},enabled_{false};
    client::ClientApiError inputError_{client::ClientApiError::None};
    enum class LimitError { None, OwnedRooms, SavedMemberships };
    LimitError limitError_{LimitError::None};
    QTimer refreshTimer_;
};
}
