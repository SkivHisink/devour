#pragma once

#include "agent/linux/LinuxPrivilegedAgentService.h"

#include <QByteArray>
#include <QDBusConnection>
#include <QDBusContext>
#include <QObject>
#include <QThreadPool>

#include <functional>
#include <memory>

namespace devour::agent {

class QtLinuxSystemBusAgentObject final
    : public QObject
    , protected QDBusContext {
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "app.devour.client.Agent1")

public:
    explicit QtLinuxSystemBusAgentObject(
        std::shared_ptr<LinuxPrivilegedAgentService> service,
        QObject* parent = nullptr,
        std::function<LinuxStartupRecoveryPhase()> startupRecoveryPhase = {},
        bool previousStartupFailure = false);

    void drain() noexcept;
    [[nodiscard]] bool watchSenderDepartures(QDBusConnection& bus);
    void stopWatchingSenderDepartures(QDBusConnection& bus) noexcept;

public slots:
    Q_SCRIPTABLE [[nodiscard]] QByteArray Exchange(const QByteArray& request);
    Q_SCRIPTABLE [[nodiscard]] QByteArray Acknowledge(
        const QByteArray& acknowledgement);
    Q_SCRIPTABLE [[nodiscard]] QByteArray ConnectAdmission(const QByteArray& requestId);
    Q_SCRIPTABLE [[nodiscard]] QByteArray RetryStartupRecovery(const QByteArray& request);

private slots:
    void nameOwnerChanged(const QString& name, const QString& oldOwner, const QString& newOwner);

private:
    [[nodiscard]] QByteArray dispatch(
        const QByteArray& frame,
        bool acknowledgement);

    std::shared_ptr<LinuxPrivilegedAgentService> service_;
    std::function<LinuxStartupRecoveryPhase()> startupRecoveryPhase_;
    bool previousStartupFailure_{false};
    bool recoveryRetirementQueued_{false};
    std::shared_ptr<LinuxPrivilegedAgentCall> activeCall_;
    QThreadPool requests_;
    QThreadPool ownerRelease_;
};

} // namespace devour::agent
