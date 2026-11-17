#include "control/CommandCatalog.h"
#include "tui/TuiTheme.h"
#include "tui/panels/Panels.h"
namespace devour::tui {
QStringList settingsLines(const control::ClientSnapshot& snapshot) {
    QStringList rows{translated("Settings & help"), "", translated("Use /language CODE to change language."),
        "ru en de fr hi zh es", "/plain  /theme dark|light|monochrome  /help  /quit"};
    if(snapshot.languageAvailable) rows << translated("Current") + ": " + snapshot.language + " / rev " + QString::number(snapshot.languageRevision);
    rows << "" << translated("These actions use the frozen command catalog.")
         << "/entry ID  /exit ID  /protocol CODE" << "/protection mode strict  /protection release"
         << "/keys import  /account  /logs" << "" << translated("Guard is retained when leaving the console.");
    return rows;
}
}
