#pragma once
#include <QJsonObject>
#include <QString>
namespace devour::cli {
// Materializes only a strict typed sanitized artifact returned by the owner.
// Existing destinations are never opened for writing or overwritten.
QJsonObject materializeSanitizedExport(const QString& command, const QJsonObject& parameters,
    const QJsonObject& workflowEnvelope);
}
