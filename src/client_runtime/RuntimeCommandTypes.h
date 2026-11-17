#pragma once
#include <QJsonObject>
#include <QString>
#include <QtGlobal>
namespace devour::client_runtime {
enum class RuntimeCommandStatus { Completed, Pending, Rejected, Unavailable, StaleRevision,
    NotFound, Busy, InvalidRequest, OutcomeUnknown, Superseded, ConfirmationRequired };
struct RuntimeCommandResult {
    RuntimeCommandStatus status{RuntimeCommandStatus::Unavailable};
    QString reason;
    QString source;
    quint64 revision{};
    QJsonObject payload;
    [[nodiscard]] bool accepted() const noexcept
    { return status==RuntimeCommandStatus::Completed || status==RuntimeCommandStatus::Pending; }
};
QString runtimeCommandStatusId(RuntimeCommandStatus);
QJsonObject runtimeCommandResultJson(const RuntimeCommandResult&);
} // namespace devour::client_runtime
