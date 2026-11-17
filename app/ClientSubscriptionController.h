#pragma once

#include "app/SignedSubscriptionRuntime.h"
#include "app/SubscriptionNotificationLedger.h"

#include <QObject>
#include <QPointer>
#include <QString>
#include <QTimer>
#include <QUrl>
#include <QVariantMap>

#include <chrono>
#include <cstdint>
#include <functional>
#include <memory>
#include <string>

namespace devour::app {

class ClientLifecycleController;

struct SubscriptionControllerScope {
    std::string opaqueAccountScope;
    std::string canonicalAudience;
    std::uint64_t generation{0};
    [[nodiscard]] bool operator==(const SubscriptionControllerScope&) const = default;
};

struct SubscriptionNotification {
    client::SubscriptionReminderStage stage{client::SubscriptionReminderStage::T3};
    QString title;
    QString body;
};
enum class SubscriptionNotificationDelivery { Submitted, Unavailable, Failed };

struct ClientSubscriptionControllerOptions {
    std::function<std::chrono::system_clock::time_point()> wallNow;
    std::function<std::chrono::steady_clock::time_point()> steadyNow;
    std::function<bool(const QUrl&)> openUrl;
    std::function<bool()> notificationsAvailable;
    std::function<SubscriptionNotificationDelivery(const SubscriptionNotification&)> notify;
    std::function<std::shared_ptr<ISubscriptionNotificationLedger>(const SubscriptionControllerScope&)> ledgerForScope;
};

class ClientSubscriptionController final : public QObject {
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
    explicit ClientSubscriptionController(ClientSubscriptionControllerOptions options = {}, QObject* parent = nullptr);
    ClientSubscriptionController(ClientLifecycleController& lifecycle,
        ClientSubscriptionControllerOptions options = {}, QObject* parent = nullptr);
    [[nodiscard]] QVariantMap subscription() const;
    [[nodiscard]] bool enabled() const noexcept;
    [[nodiscard]] bool busy() const noexcept;
    [[nodiscard]] QString locale() const;
    [[nodiscard]] bool renewAvailable() const;
    [[nodiscard]] QString error() const;
    [[nodiscard]] QString notificationError() const;
    [[nodiscard]] QVariantMap reminder() const;
    void setLocale(const QString& locale);
    Q_INVOKABLE void refresh();
    Q_INVOKABLE bool renewSubscription();
    Q_INVOKABLE void notificationActivated();
    Q_INVOKABLE void reevaluateNotifications();
    // Typed bridge/offline driver seam, never a QML JSON/URL parser.
    void setSnapshot(ClientSubscriptionResourceSnapshot snapshot,
        SubscriptionControllerScope scope, bool enabled = true, bool busy = false);
signals:
    void changed();
    void focusRenewalRequested();
    void notificationPrepared(const SubscriptionNotification& notification);
private:
    [[nodiscard]] std::chrono::system_clock::time_point wallNow() const noexcept;
    [[nodiscard]] std::chrono::steady_clock::time_point steadyNow() const noexcept;
    [[nodiscard]] bool currentScope() const;
    [[nodiscard]] bool signedFresh() const;
    [[nodiscard]] bool actionable() const;
    [[nodiscard]] client::SubscriptionReminderEvaluation reminderEvaluation() const;
    [[nodiscard]] SubscriptionNotification notificationFor(const client::SubscriptionReminderCandidate&) const;
    void synchronizeLifecycle();
    void scheduleExpiry();
    ClientSubscriptionControllerOptions options_;
    QPointer<ClientLifecycleController> lifecycle_;
    ClientSubscriptionResourceSnapshot snapshot_;
    SubscriptionControllerScope scope_;
    bool enabled_{false};
    bool busy_{false};
    bool evaluating_{false};
    bool attached_{false};
    QString locale_{QStringLiteral("ru")};
    QString notificationError_{QStringLiteral("none")};
    QTimer expiryTimer_;
};

} // namespace devour::app
