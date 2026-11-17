#pragma once
#include "control/ControlProtocol.h"
#include <QJsonObject>

namespace devour::cli {
// CLI uses the canonical v1 control envelope. Local help/version add only a
// presentation result; they never enter the control channel.
QJsonObject localEnvelope(const QString& command, const QJsonObject& result);
QJsonObject canonicalOutput(const QJsonObject& untrusted);
QByteArray jsonLine(const QJsonObject& envelope);
QString humanOutput(const QJsonObject& envelope);
int outputExitCode(const QJsonObject& envelope);
}
