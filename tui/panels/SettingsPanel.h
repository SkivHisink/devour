#pragma once
#include "control/ClientSnapshot.h"
#include <QStringList>
namespace devour::tui
{
QStringList settingsLines(const control::ClientSnapshot &snapshot);
}
