#pragma once

#include <QString>

#include <optional>

namespace devour::app {

[[nodiscard]] QString diagnosticsDirectoryPath();

// The user's switch for the local diagnostic log (on unless turned off).
inline constexpr auto DiagnosticsEnabledKey = "app/diagnosticsEnabled";

// The switch as the user set it; empty while it was never touched.
[[nodiscard]] std::optional<bool> diagnosticsChoiceByUser();
[[nodiscard]] bool diagnosticsEnabledByUser();
// Starts or stops this process's diagnostic log right away.
void setClientDiagnosticsRunning(bool running);
// Part of the reset: deletes this user's log files, then starts the log again
// if it is on. False if a file is left.
[[nodiscard]] bool eraseClientDiagnostics();

// The VPN service's log still has to be deleted. Kept in the settings, so the
// order also survives closing the window while the service is not reachable.
[[nodiscard]] bool agentLogErasePending();
void setAgentLogErasePending(bool pending);

// Construct before controllers, so queued diagnostic events are drained only
// after their workers have stopped. Desktop only; no command-line on mobile.
class DesktopDiagnostics final {
public:
    DesktopDiagnostics();
    ~DesktopDiagnostics();
    DesktopDiagnostics(const DesktopDiagnostics&) = delete;
    DesktopDiagnostics& operator=(const DesktopDiagnostics&) = delete;
};

} // namespace devour::app
