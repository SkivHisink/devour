#pragma once
#include "control/ClientSnapshot.h"
#include "tui/PanelRouter.h"
#include <QStringList>
namespace devour::tui
{
QStringList routeLines(const control::ClientSnapshot &snapshot, Panel panel, QString search, int selected);
}
