#pragma once

#include "agent/linux/QtLinuxSystemBusAgentObject.h"

#include <QDBusConnection>

#include <memory>

namespace devour::agent {

class QtLinuxPrivilegedAgentHost final {
public:
    explicit QtLinuxPrivilegedAgentHost(
        std::shared_ptr<LinuxPrivilegedAgentService> service);
    ~QtLinuxPrivilegedAgentHost();

    QtLinuxPrivilegedAgentHost(const QtLinuxPrivilegedAgentHost&) = delete;
    QtLinuxPrivilegedAgentHost& operator=(
        const QtLinuxPrivilegedAgentHost&) = delete;

    [[nodiscard]] bool start();
    void stop() noexcept;
    [[nodiscard]] bool started() const noexcept;

private:
    QDBusConnection bus_;
    std::unique_ptr<QtLinuxSystemBusAgentObject> object_;
    bool objectRegistered_{false};
    bool serviceRegistered_{false};
};

} // namespace devour::agent
