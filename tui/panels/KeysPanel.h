#pragma once
#include "control/ClientSnapshot.h"
#include <QStringList>
namespace devour::tui
{
QStringList keysLines(const control::ClientSnapshot &snapshot);
}
