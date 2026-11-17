#pragma once
#include "control/ClientSnapshot.h"
#include <QStringList>
namespace devour::tui
{
QStringList overviewLines(const control::ClientSnapshot &snapshot);
QString stateLabel(control::ConnectionState state);
QString coverageLabel(const control::ClientSnapshot &snapshot);
QString measurement(std::optional<quint64> bytes, bool rate = false);
} // namespace devour::tui
