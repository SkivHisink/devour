#pragma once

class QCoreApplication;

namespace devour::agent {

// Runs the separate, D-Bus-activated recovery service before VPN startup.
[[nodiscard]] int runQtLinuxNetworkRestoreService(QCoreApplication& application);

} // namespace devour::agent
