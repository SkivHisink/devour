#include "tui/TuiTheme.h"
#include "tui/panels/Panels.h"
namespace devour::tui
{
QStringList routeLines(const control::ClientSnapshot &s, Panel p, QString search, int selected)
{
    const auto &values = p == Panel::Entries ? s.entries : p == Panel::Exits ? s.exits : s.protocols;
    QStringList r;
    int i = 0;
    for (const auto &v : values)
    {
        if (!v.label.contains(search, Qt::CaseInsensitive) && !v.id.contains(search, Qt::CaseInsensitive))
            continue;
        const auto prefix = QString(i == selected ? "> " : "  ") + QString::number(i + 1).rightJustified(2) + " ";
        ++i;
        const auto availability = v.selected    ? translated("Current")
                                  : v.available ? translated("Available")
                                                : "[!] " + control::capabilityReasonId(v.reason);
        // Keep admission status before the operator-controlled label so a long
        // label can never hide a disabled reason in the 80-column layout.
        r << prefix + fitTerminalText(v.id, 14).leftJustified(14) + availability + "  " +
                 fitTerminalText(v.label, 24);
    }
    r << "" << translated("Select a stable ID.") << translated("New route is applied only after confirmation.");
    return r;
}
} // namespace devour::tui
