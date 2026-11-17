#pragma once

#include "agent/linux/LinuxPrivilegedAgentService.h"

#include <QByteArray>
#include <QDBusContext>
#include <QObject>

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
        QObject* parent = nullptr);

public slots:
    [[nodiscard]] QByteArray Exchange(const QByteArray& request);
    [[nodiscard]] QByteArray Acknowledge(
        const QByteArray& acknowledgement);

private:
    [[nodiscard]] QByteArray dispatch(
        const QByteArray& frame,
        bool acknowledgement);

    std::shared_ptr<LinuxPrivilegedAgentService> service_;
};

} // namespace devour::agent
