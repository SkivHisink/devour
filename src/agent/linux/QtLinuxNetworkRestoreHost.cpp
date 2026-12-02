#include "agent/linux/QtLinuxNetworkRestoreHost.h"

#include "agent/LocalAgentWire.h"
#include "agent/linux/LinuxAgentIpcContract.h"
#include "agent/linux/LinuxNetworkRestore.h"
#include "agent/linux/LinuxNetworkRestoreReceipt.h"
#include "agent/linux/LinuxPolkitAuthorizer.h"

#include <QByteArray>
#include <QCoreApplication>
#include <QDBusConnection>
#include <QDBusConnectionInterface>
#include <QDBusContext>
#include <QDBusMessage>
#include <QDBusReply>
#include <QDebug>

#include <algorithm>
#include <QMetaObject>
#include <QObject>
#include <QString>
#include <QThreadPool>
#include <QTimer>
#include <QVariant>

#include <chrono>
#include <string>

namespace devour::agent {
namespace {

constexpr std::chrono::seconds IdleTimeout{90};

class NetworkRestoreObject final : public QObject, protected QDBusContext {
    Q_OBJECT
    Q_CLASSINFO("D-Bus Interface", "app.devour.client.NetworkRestore1")

public:
    explicit NetworkRestoreObject(QCoreApplication& application)
        : authorizer_(makeQtLinuxPolkitAuthorityTransport())
    {
        requests_.setMaxThreadCount(1);
        idle_.setSingleShot(true);
        connect(&idle_, &QTimer::timeout, &application, &QCoreApplication::quit);
        idle_.start(IdleTimeout);
    }

public slots:
    Q_SCRIPTABLE QByteArray RestoreNetwork(const QByteArray& request)
    {
        if (!calledFromDBus() || request.size() != 36 || !isCanonicalRequestId(request.toStdString())) {
            return "denied";
        }
        const auto sender = message().service();
        if (!isCanonicalLinuxUniqueSender(sender.toStdString())) {
            return "denied";
        }
        if (sender == receiptSender_ && request == receiptRequest_ &&
            LinuxAgentClock::now() < receiptExpires_) {
            return receipt_;
        }
        if (busy_) {
            sendErrorReply(QString::fromLatin1(LinuxAgentBusyError), QString());
            return {};
        }

        const auto incoming = message();
        const auto bus = connection();
        setDelayedReply(true);
        busy_ = true;
        idle_.stop();
        requests_.start([this, incoming, bus, sender, request] {
            QByteArray response("unavailable");
            bool cleanupAttempted = false;
            try {
                auto result = restoreLinuxNetworkWithPolkit(authorizer_, sender.toStdString(),
                    incoming.isInteractiveAuthorizationAllowed(), [] {
                    return restoreLinuxNetwork();
                });
                cleanupAttempted = result.status == LinuxNetworkRestoreStatus::Restored ||
                    result.status == LinuxNetworkRestoreStatus::Incomplete;
                if (result.status == LinuxNetworkRestoreStatus::Incomplete &&
                    std::ranges::all_of(result.remaining, [](const auto& item) { return item.starts_with("preserved:"); })) {
                    qWarning("Devour network restore preserved foreign state");
                    result.status = LinuxNetworkRestoreStatus::Restored;
                }
                response = QByteArray::fromStdString(encodeLinuxNetworkRestoreReply(result));
            } catch (...) {
                qWarning("Devour network restore could not confirm native cleanup");
                response = "unavailable";
            }
            QMetaObject::invokeMethod(this, [this, cleanupAttempted, response, incoming, bus, sender, request] {
                if (cleanupAttempted) {
                    receiptSender_ = sender;
                    receiptRequest_ = request;
                    receipt_ = response;
                    receiptExpires_ = LinuxAgentClock::now() + IdleTimeout;
                }
                busy_ = false;
                idle_.start(IdleTimeout);
                bus.send(incoming.createReply(QVariant::fromValue(response)));
            }, Qt::QueuedConnection);
        });
        return {};
    }

private:
    LinuxPolkitAuthorizer authorizer_;
    QTimer idle_;
    QString receiptSender_;
    QByteArray receiptRequest_;
    QByteArray receipt_;
    LinuxAgentClock::time_point receiptExpires_{};
    bool busy_{false};
    QThreadPool requests_;
};

} // namespace

int runQtLinuxNetworkRestoreService(QCoreApplication& application)
{
    auto bus = QDBusConnection::systemBus();
    auto* const interface = bus.interface();
    if (!bus.isConnected() || !interface) {
        qCritical("Devour network restore system bus is unavailable");
        return 2;
    }
    NetworkRestoreObject object(application);
    const auto path = QString::fromLatin1(LinuxNetworkRestorePath);
    if (!bus.registerObject(path, &object, QDBusConnection::ExportScriptableSlots)) {
        qCritical("Devour network restore object registration failed");
        return 2;
    }
    const auto name = QString::fromLatin1(LinuxNetworkRestoreService);
    const QDBusReply<QDBusConnectionInterface::RegisterServiceReply> registered = interface->registerService(
        name, QDBusConnectionInterface::DontQueueService, QDBusConnectionInterface::DontAllowReplacement);
    if (!registered.isValid() || registered.value() != QDBusConnectionInterface::ServiceRegistered) {
        bus.unregisterObject(path);
        qCritical("Devour network restore name registration failed");
        return 2;
    }
    const int result = application.exec();
    bus.unregisterService(name);
    bus.unregisterObject(path);
    return result;
}

} // namespace devour::agent

#include "QtLinuxNetworkRestoreHost.moc"
