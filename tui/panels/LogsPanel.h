#pragma once
#include <QStringList>
#include <QJsonObject>
namespace devour::tui { QStringList logsLines(const QStringList&, bool, const QJsonObject& diagnostics = {}); }
