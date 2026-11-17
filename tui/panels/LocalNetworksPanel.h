#pragma once
#include "control/ClientSnapshot.h"
#include <QStringList>
namespace devour::tui { QStringList localNetworksLines(const control::ClientSnapshot&, const QJsonObject& rooms = {}, const QJsonObject& lan = {}); }
