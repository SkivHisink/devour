#pragma once
#include <QJsonObject>
#include <QVariantMap>
namespace devour::app { class ClientOrchestrator; }
namespace devour::control {
// Explicit metadata schema shared by the owner projection and pure QtCore frontends.
QJsonObject captureRuntimePresentation(const app::ClientOrchestrator&);
bool redactRuntimePresentation(const QJsonObject&,QJsonObject* redacted);
QJsonObject localizeRuntimePresentation(const QJsonObject&);
QVariantMap runtimePresentationProperties(const QJsonObject&);
QVariantMap runtimePresentationModel(const QJsonObject&,const QString& model);
QString runtimePresentationUnavailableReason(const QJsonObject&,const QString& propertyPath);
}
