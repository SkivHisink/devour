#include "tui/TuiTheme.h"
#include "tui/panels/Panels.h"
namespace devour::tui {
QStringList keysLines(const control::ClientSnapshot& snapshot) {
    QStringList rows{translated("Account")};
    for (const auto& item : snapshot.accounts)
        rows << QString(item.selected ? "> " : "  ") + terminalText(item.label) + " [" + terminalText(item.id) + "]";
    rows << "" << translated("Keys & accounts");
    for (const auto& item : snapshot.keys)
        rows << QString(item.selected ? "> " : "  ") + terminalText(item.label) + " [" + terminalText(item.id) + "]";
    if (snapshot.accounts.isEmpty() && snapshot.keys.isEmpty()) rows << translated("No metadata available.");
    rows << "" << "/activate  /recover  /profile import"
         << "/account select ID  /account remove ID"
         << "/keys import  /keys select ID  /keys remove ID"
         << translated("Private values never enter history.");
    return rows;
}
}
