#pragma once

#include <QDBusConnection>
#include <QString>

#include <chrono>
#include <mutex>
#include <optional>

namespace devour::agent {

// DNS probes may overlap deadline cleanup. Qt 6.11's sendWithReply updates
// connection-wide lastError after its wait (src/dbus/qdbusintegrator.cpp:1920).
// This is defensive isolation based on source inspection, not a reproduced
// upstream failure: https://github.com/qt/qtbase/blob/6.11/src/dbus/qdbusintegrator.cpp
// Keep those operations on a dedicated, serialized connection, separate from
// privileged-agent IPC/polkit. Never acquire this guard before engine revocation
// during cleanup. The recursive case is WG apply's final observe readback.
class QtLinuxResolvedConnection final {
public:
    QtLinuxResolvedConnection()
        : lock_(mutex(), std::defer_lock)
    {
        if (lock_.try_lock_for(std::chrono::seconds(1))) {
            connection_.emplace(QDBusConnection::connectToBus(
                QDBusConnection::SystemBus, QStringLiteral("devour-resolved-operations")));
        }
    }

    [[nodiscard]] bool connected() const noexcept
    {
        return connection_ && connection_->isConnected();
    }

    [[nodiscard]] const QDBusConnection& connection() const noexcept
    {
        return *connection_;
    }

private:
    [[nodiscard]] static std::recursive_timed_mutex& mutex()
    {
        static std::recursive_timed_mutex value;
        return value;
    }

    std::unique_lock<std::recursive_timed_mutex> lock_;
    std::optional<QDBusConnection> connection_;
};

} // namespace devour::agent
