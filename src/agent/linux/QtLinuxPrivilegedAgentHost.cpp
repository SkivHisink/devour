#include "agent/linux/QtLinuxPrivilegedAgentHost.h"

#include <QDBusConnectionInterface>
#include <QDBusReply>
#include <QString>

#if defined(__linux__)
#include <unistd.h>
#endif

#include <utility>

namespace devour::agent {
namespace {

constexpr auto AgentServiceName = "app.devour.client.Agent1";
constexpr auto AgentObjectPath = "/app/devour/client/Agent1";

} // namespace

QtLinuxPrivilegedAgentHost::QtLinuxPrivilegedAgentHost(
    std::shared_ptr<LinuxPrivilegedAgentService> service)
    : bus_(QDBusConnection::systemBus())
    , object_(std::make_unique<QtLinuxSystemBusAgentObject>(
          std::move(service)))
{
}

QtLinuxPrivilegedAgentHost::~QtLinuxPrivilegedAgentHost()
{
    stop();
}

bool QtLinuxPrivilegedAgentHost::start()
{
    if (started()) {
        return true;
    }
#if defined(__linux__)
    if (::geteuid() != 0U) {
        return false;
    }
#endif
    QDBusConnectionInterface* const busInterface = bus_.interface();
    if (!bus_.isConnected() || busInterface == nullptr) {
        return false;
    }
    objectRegistered_ = bus_.registerObject(
        QString::fromLatin1(AgentObjectPath),
        object_.get(),
        QDBusConnection::ExportAllSlots);
    if (!objectRegistered_) {
        return false;
    }
    const QDBusReply<QDBusConnectionInterface::RegisterServiceReply> reply =
        busInterface->registerService(
            QString::fromLatin1(AgentServiceName),
            QDBusConnectionInterface::DontQueueService,
            QDBusConnectionInterface::DontAllowReplacement);
    serviceRegistered_ = reply.isValid() &&
        reply.value() == QDBusConnectionInterface::ServiceRegistered;
    if (!serviceRegistered_) {
        bus_.unregisterObject(QString::fromLatin1(AgentObjectPath));
        objectRegistered_ = false;
    }
    return serviceRegistered_;
}

void QtLinuxPrivilegedAgentHost::stop() noexcept
{
    if (serviceRegistered_) {
        bus_.unregisterService(QString::fromLatin1(AgentServiceName));
        serviceRegistered_ = false;
    }
    if (objectRegistered_) {
        bus_.unregisterObject(QString::fromLatin1(AgentObjectPath));
        objectRegistered_ = false;
    }
}

bool QtLinuxPrivilegedAgentHost::started() const noexcept
{
    return objectRegistered_ && serviceRegistered_;
}

} // namespace devour::agent
