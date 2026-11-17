#include "tui/TuiTheme.h"
#include "tui/panels/Panels.h"
namespace devour::tui {
QStringList logsLines(const QStringList& logs, bool paused, const QJsonObject& diagnostics) {
    QStringList rows{translated("Redacted events") + " / " + translated(paused ? "Paused" : "Follow")};
    rows << translated("Diagnostics") + ": " + terminalText(diagnostics.value("state").toString("unknown"))
         + (diagnostics.contains("job_id") ? " / " + terminalText(diagnostics.value("job_id").toString()) : QString{});
    rows << "/diagnostics check  /diagnostics cancel --job-id ID"
         << "/diagnostics export --output PATH  /logs export --output PATH";
    for(const auto& line : logs) rows << terminalText(line,2048);
    return rows;
}
}
