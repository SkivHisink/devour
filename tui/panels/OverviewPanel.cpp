#include "tui/TuiTheme.h"
#include "tui/panels/Panels.h"
namespace devour::tui
{
QString stateLabel(control::ConnectionState s)
{
    using S = control::ConnectionState;
    switch (s)
    {
    case S::Online:
        return translated("ONLINE");
    case S::Disconnected:
        return translated("DISCONNECTED");
    case S::OfflineProtected:
        return translated("OFFLINE PROTECTED");
    case S::Connecting:
    case S::Selecting:
    case S::Switching:
        return translated("CONNECTING");
    case S::Degraded:
    case S::Cooldown:
        return translated("STALE");
    default:
        return translated("UNKNOWN");
    }
}
QString coverageLabel(const control::ClientSnapshot &s)
{
    return s.coverage == control::Coverage::Unknown ? translated("UNKNOWN") + " / " +
        translated(s.mode == control::ExecutionMode::Proxy ? "PROXY / PARTIAL COVERAGE" : "SYSTEM VPN") :
        translated(s.mode == control::ExecutionMode::Proxy ? "PROXY / PARTIAL COVERAGE" : "SYSTEM VPN");
}
QString measurement(std::optional<quint64> v, bool rate)
{
    if (!v)
        return "--";
    return QString::number(double(*v) / (1024 * 1024), 'f', 1) + (rate ? " MiB/s" : " MiB");
}
QStringList overviewLines(const control::ClientSnapshot &s)
{
    QStringList r{translated("Connection"),
                  "",
                  translated("Route") + "   " + terminalText(s.route.entryId) + " -> " + terminalText(s.route.exitId) +
                      " / " + terminalText(s.route.protocol),
                  translated("Profile") + "   " +
                      translated(s.profile.health == control::ProfileHealth::Valid ? "valid" : "unknown"),
                  translated("Reserve") + "   " +
                      translated(s.reserve.state == control::ReserveState::Ready ? "ready" : "unknown"),
                  translated("Traffic") + "   " + measurement(s.receivedBytes) + " / " + measurement(s.sentBytes),
                  translated("Duration") + "   " +
                      (s.connectedSeconds ? QString::number(*s.connectedSeconds) + " s" : "--"),
                  "",
                  s.mode == control::ExecutionMode::Proxy ? translated("Covers proxy-aware applications only.")
                                                          : translated("Guard is retained when leaving the console."),
                  translated("Unknown measurements are shown as --."),
                  "",
                  "/connect   /disconnect   /reconnect",
                  translated("Type /help for commands.")};
    return r;
}
} // namespace devour::tui
