#pragma once
#include "app/SignedClientDevicesRuntime.h"
#include <QObject>
#include <QPointer>
#include <QTimer>
#include <QVariantList>
#include <chrono>
#include <optional>
namespace devour::app {
class ClientLifecycleController;
struct ClientDevicesControllerOptions {
    std::function<std::chrono::steady_clock::time_point()> steadyNow;
    std::function<std::chrono::system_clock::time_point()> wallNow;
    std::function<bool(ClientDeviceCommand)> submit;
};
class ClientDevicesController final:public QObject {
    Q_OBJECT
    Q_PROPERTY(QVariantList devices READ devices NOTIFY changed)
    Q_PROPERTY(bool busy READ busy NOTIFY changed)
    Q_PROPERTY(bool fresh READ fresh NOTIFY changed)
    Q_PROPERTY(bool pending READ pending NOTIFY changed)
    Q_PROPERTY(QString message READ message NOTIFY messageChanged)
    Q_PROPERTY(int deviceLimit READ deviceLimit NOTIFY changed)
    Q_PROPERTY(QString confirmationToken READ confirmationToken NOTIFY changed)
    Q_PROPERTY(QString pendingDiscardToken READ pendingDiscardToken NOTIFY changed)
    // The server has answered with a device list at least once (an operator
    // without device management never does); the view stays hidden until then.
    Q_PROPERTY(bool offered READ offered NOTIFY changed)
public:
    explicit ClientDevicesController(ClientDevicesControllerOptions={},QObject* parent=nullptr);
    explicit ClientDevicesController(ClientLifecycleController&,QObject* parent=nullptr);
    QVariantList devices()const;
    bool busy()const noexcept{return busy_;}
    bool fresh()const;
    bool pending()const noexcept{return snapshot_.pending;}
    bool offered()const noexcept{return snapshot_.value.has_value() || snapshot_.pending;}
    QString message()const;
    void retranslate();
    int deviceLimit()const noexcept;
    QString confirmationToken()const;
    QString pendingDiscardToken()const;
    Q_INVOKABLE bool refresh();
    // Opening the page again soon after asks the server nothing new: only
    // a list fetched longer than `seconds` ago (or never) is refreshed.
    Q_INVOKABLE bool refreshIfOlderThan(int seconds);
    Q_INVOKABLE bool rename(const QString& id,const QString& name);
    // Called only after the view's explicit confirmation dialog.
    Q_INVOKABLE bool revoke(const QString& id,bool confirmed,const QString& expectedToken);
    Q_INVOKABLE bool retryPending();
    Q_INVOKABLE bool discardPending(bool acknowledged,const QString& expectedToken);
    void setSnapshot(ClientDevicesResourceSnapshot,std::string audience,bool busy=false,bool policyAllows=true);
signals: void changed(); void messageChanged();
private:
    bool submit(ClientDeviceAction,const QString& id={},const QString& name={});
    void synchronize();
    ClientDevicesControllerOptions options_;QPointer<ClientLifecycleController> lifecycle_;
    ClientDevicesResourceSnapshot snapshot_;std::string audience_;bool busy_{false},policyAllows_{true};QTimer expiry_;
    std::optional<std::chrono::steady_clock::time_point> lastRefreshRequest_;
};
} // namespace devour::app
