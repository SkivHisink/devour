#pragma once

#include <QString>

namespace devour::app {

[[nodiscard]] QString diagnosticsDirectoryPath();

// The user's switch for the local diagnostic log (on unless turned off).
inline constexpr auto DiagnosticsEnabledKey = "app/diagnosticsEnabled";
[[nodiscard]] bool diagnosticsEnabledByUser();
// Starts or stops this process's diagnostic log right away.
void setClientDiagnosticsRunning(bool running);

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
