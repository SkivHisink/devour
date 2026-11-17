#pragma once

#include "client/OwnLocalNetwork.h"
#include <QObject>
#include <QThread>
#include <QTimer>
#include <QStringList>
#include <chrono>
#include <stop_token>

namespace devour::app {

class OwnLocalNetworkController final : public QObject {
    Q_OBJECT
public:
    explicit OwnLocalNetworkController(client::OwnLocalNetworkOptions options,QObject* parent=nullptr);
    ~OwnLocalNetworkController() override;
    void setSource(std::optional<client::OwnLocalNetworkBinding> binding,bool connected);
    [[nodiscard]] bool submit(client::LocalNetworkCommand command);
    [[nodiscard]] const client::ClientApiResult<client::LocalNetworks>& snapshot() const noexcept {return snapshot_;}
    [[nodiscard]] const std::string& deviceId() const noexcept {return deviceId_;}
    [[nodiscard]] bool busy() const noexcept {return busy_;}
    [[nodiscard]] bool enabled() const noexcept {return binding_.has_value() && connected_ && !routesPending_;}
    [[nodiscard]] bool routesPending() const noexcept {return routesPending_;}
    [[nodiscard]] bool expired() const noexcept {return expired_;}
    [[nodiscard]] const std::optional<client::OwnLocalNetworkBinding>& binding() const noexcept {return binding_;}
    void routesApplied(bool success);
    void invalidateRoster();
signals:
    void changed();
    // Emitted only after the response, deployment and source-generation fence.
    // The receiver must persist/restage these exact routes before marking ready.
    void rosterAuthenticated(QString keyId,QString deploymentId,QStringList addresses,qint64 expiresAt);
private:
    struct Worker;
    void expireRoster();
    client::OwnLocalNetworkOptions options_;
    std::optional<client::OwnLocalNetworkBinding> binding_;
    client::ClientApiResult<client::LocalNetworks> snapshot_;
    std::string deviceId_;
    QThread thread_;
    Worker* worker_{nullptr};
    QTimer refreshTimer_,expiryTimer_;
    std::stop_source cancellation_;
    std::uint64_t generation_{0U};
    std::optional<std::chrono::steady_clock::time_point> rosterDeadline_;
    std::int64_t rosterExpiresAt_{0};
    bool connected_{false},busy_{false},routesPending_{false},expired_{false};
};
} // namespace devour::app
