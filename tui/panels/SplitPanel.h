#pragma once
#include "control/ClientSnapshot.h"
#include <QStringList>
namespace devour::tui { QStringList splitLines(const control::ClientSnapshot&, const QJsonObject& policy = {}); }
