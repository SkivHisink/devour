#pragma once
#include "cli/CommandParser.h"
#include "cli/ControlClient.h"
namespace devour::cli {
bool interactiveTerminal();
int runConsole(const ParsedCommand&,ControlClientOptions options={});
// Explicit bounded diagnostic cleanup targets only the captured operation and
// owner. Ordinary frontend exit always detaches and never calls this function.
QJsonObject runLegacyDiagnosticHold(ControlClient&,const QJsonObject& parameters,
 int holdSeconds,const std::function<void(int)>& wait={},const QString& operationId={},
 std::optional<quint64> expectedRevision={});
}
