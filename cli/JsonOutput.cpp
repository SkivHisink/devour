#include "cli/JsonOutput.h"
#include <QJsonDocument>
#include <QRegularExpression>

namespace devour::cli {
using namespace control;
namespace {
std::optional<ControlError> parseError(const QString& code)
{
    for (int i = int(ControlError::None); i <= int(ControlError::InternalError); ++i)
        if (controlErrorCode(ControlError(i)) == code) return ControlError(i);
    return {};
}
bool decimal(const QJsonValue& value, quint64* output)
{
    static const QRegularExpression pattern(QStringLiteral("^(0|[1-9][0-9]{0,19})$"));
    bool ok = false;
    if (!value.isString() || !pattern.match(value.toString()).hasMatch()) return false;
    *output = value.toString().toULongLong(&ok);
    return ok;
}
}
QJsonObject localEnvelope(const QString& command, const QJsonObject& result)
{
    QJsonObject projected;
    if (command == "help" && result.value("text").isString()) projected.insert("text", result.value("text"));
    else if (command == "version" && result.value("version").isString()
        && result.value("protocol_schema") == QJsonValue(ControlSchemaVersion)) {
        projected.insert("version", result.value("version"));
        projected.insert("protocol_schema", ControlSchemaVersion);
    } else return errorEnvelope("cli-local", ControlError::InternalError);
    return {{"schema", ControlSchemaVersion}, {"type", "response"}, {"request_id", "cli-local"},
        {"ok", true}, {"error_code", "ok"}, {"exit_code", 0}, {"command", command}, {"result", projected}};
}
QJsonObject canonicalOutput(const QJsonObject& untrusted)
{
    auto fail = [] { return errorEnvelope("cli-output", ControlError::InternalError); };
    if (untrusted.value("schema") != QJsonValue(1) || untrusted.value("type") != QJsonValue("response")
        || !untrusted.value("ok").isBool()) return fail();
    const auto request = untrusted.value("request_id").toString();
    const auto error = parseError(untrusted.value("error_code").toString());
    if (!error || untrusted.value("exit_code") != QJsonValue(controlErrorExitCode(*error))
        || untrusted.value("ok").toBool() != (*error == ControlError::None)) return fail();
    const auto checkedId = errorEnvelope(request, ControlError::InternalError).value("request_id");
    if (checkedId != QJsonValue(request) || request.isEmpty()) return fail();
    if (!untrusted.value("ok").toBool()) {
        auto result = errorEnvelope(request, *error, untrusted.value("operation_id").toString());
        return result.isEmpty() ? fail() : result;
    }
    if (untrusted.contains("workflow"))
        return workflowResponseFromJson(untrusted) ? untrusted : fail();
    if (untrusted.contains("result") && !untrusted.contains("snapshot") && !untrusted.contains("operation"))
        return localEnvelope(untrusted.value("command").toString(), untrusted.value("result").toObject());
    if (untrusted.contains("snapshot") && !untrusted.contains("operation") && !untrusted.contains("result")) {
        ClientSnapshot snapshot;
        if (!snapshotFromJson(untrusted.value("snapshot").toObject(), &snapshot)) return fail();
        auto result = snapshotResponseEnvelope(request, snapshot);
        return result.isEmpty() ? fail() : result;
    }
    if (untrusted.contains("operation") && !untrusted.contains("snapshot") && !untrusted.contains("result")) {
        quint64 seq = 0, rev = 0, owner = 0;
        if (!decimal(untrusted.value("sequence"), &seq) || !decimal(untrusted.value("revision"), &rev)
            || !decimal(untrusted.value("owner_epoch"), &owner)) return fail();
        const auto object = untrusted.value("operation").toObject();
        if (object.value("operation_id") != untrusted.value("operation_id")) return fail();
        PendingOperationSnapshot op{object.value("operation_id").toString(), object.value("command").toString(), object.value("state").toString()};
        auto result = operationResponseEnvelope(request, untrusted.value("runtime_boot_id").toString(), seq, rev, owner, op);
        return result.isEmpty() ? fail() : result;
    }
    return fail();
}
QByteArray jsonLine(const QJsonObject& envelope)
{ return QJsonDocument(canonicalOutput(envelope)).toJson(QJsonDocument::Compact) + '\n'; }
int outputExitCode(const QJsonObject& envelope)
{
    if (envelope.contains("workflow")) {
        QJsonObject workflow;
        if (!workflowResponseFromJson(envelope,&workflow)) return 1;
        const auto status = workflow.value("status").toString();
        if (status == "completed") return 0;
        if (status == "pending" || status == "outcome_unknown") return controlErrorExitCode(ControlError::OutcomeUnknown);
        if (status == "unavailable") return controlErrorExitCode(ControlError::UnsupportedCapability);
        if (status == "rejected" || status == "confirmation_required") return controlErrorExitCode(ControlError::PolicyDenied);
        if (status == "stale_revision" || status == "superseded") return controlErrorExitCode(ControlError::RevisionConflict);
        if (status == "busy") return controlErrorExitCode(ControlError::Busy);
        if (status == "not_found") return controlErrorExitCode(ControlError::NotFound);
        return controlErrorExitCode(ControlError::InvalidRequest);
    }
    const int value = envelope.value("exit_code").toInt(1);
    return value >= 0 && value <= 11 ? value : 1;
}
QString humanOutput(const QJsonObject& untrusted)
{
    const auto envelope = canonicalOutput(untrusted);
    if (!envelope.value("ok").toBool()) {
        QString text = envelope.value("error_code").toString("internal_error");
        const auto op = envelope.value("operation_id").toString();
        if (!op.isEmpty()) text += " operation_id=" + op;
        return text + '\n';
    }
    if (envelope.contains("workflow")) {
        const auto workflow = envelope.value("workflow").toObject();
        return workflow.value("status").toString() + " reason=" + workflow.value("reason").toString()
            + " source=" + workflow.value("source").toString() + '\n'
            + QString::fromUtf8(QJsonDocument(workflow.value("payload").toObject()).toJson(QJsonDocument::Indented));
    }
    if (envelope.contains("snapshot")) {
        const auto snapshot = envelope.value("snapshot").toObject();
        return QStringLiteral("runtime_running=%1 connection_state=%2 revision=%3\n")
            .arg(snapshot.value("runtime_running").toBool() ? "true" : "false",
                snapshot.value("connection_state").toString(), snapshot.value("revision").toString())
            + QString::fromUtf8(QJsonDocument(snapshot).toJson(QJsonDocument::Indented));
    }
    const auto operation = envelope.value("operation").toObject();
    if (!operation.isEmpty()) return operation.value("state").toString() + " operation_id=" + operation.value("operation_id").toString() + '\n';
    return QString::fromUtf8(QJsonDocument(envelope.value("result").toObject()).toJson(QJsonDocument::Indented));
}
}
