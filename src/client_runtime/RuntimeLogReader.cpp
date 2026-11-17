#include "client_runtime/RuntimeLogReader.h"
#include "diagnostics/DiagnosticLog.h"
#include <QJsonArray>
#include <QJsonDocument>
namespace devour::client_runtime {
namespace {
bool exposedField(diagnostics::Field field)
{
    // The existing native diagnostic file can contain numeric listener/route
    // witnesses. Frontends do not need addresses, ports or process identities.
    switch (field) {
    case diagnostics::Field::ListenerLocalAddress0: case diagnostics::Field::ListenerLocalAddress1:
    case diagnostics::Field::ListenerLocalPort: case diagnostics::Field::ListenerProcessId:
    case diagnostics::Field::ListenerHeldProcessId: case diagnostics::Field::ListenerHeldProcessIdAfter:
    case diagnostics::Field::InterfaceLuid: case diagnostics::Field::OwnedInterfaceLuid:
    case diagnostics::Field::InterfaceIndex: return false;
    default: return true;
    }
}
}
RuntimeLogReadResult RuntimeLogReader::read(RuntimeLogCursor cursor, qsizetype maximum) const
{
    RuntimeLogReadResult out;
    out.result.source = QStringLiteral("src/diagnostics/DiagnosticLog.cpp:678");
    if (maximum <= 0 || maximum > MaximumRuntimeLogEvents) {
        out.result.status = RuntimeCommandStatus::InvalidRequest; out.result.reason = "log_page_limit"; return out;
    }
    const auto page = diagnostics::readRecent({cursor.generation, cursor.sequence}, static_cast<std::size_t>(maximum));
    if (page.invalidCursor) { out.result.status = RuntimeCommandStatus::InvalidRequest; out.result.reason = "invalid_log_cursor"; return out; }
    if (!page.available || page.role != diagnostics::Role::Client) {
        out.result.reason = page.role == diagnostics::Role::Client ? "diagnostic_sink_inactive" : "agent_log_scope_not_exposed";
        return out;
    }
    QJsonArray events;
    for (const auto& value : page.events) {
        const auto name = diagnostics::eventName(value.event);
        if (name.empty() || value.count > value.fields.size()) {
            out.result.status = RuntimeCommandStatus::OutcomeUnknown; out.result.reason = "invalid_typed_log_event";
            out.jsonl.clear(); return out;
        }
        QJsonObject fields;
        for (std::size_t index = 0U; index < value.count; ++index) {
            const auto& field = value.fields[index];
            if (!exposedField(field.field)) continue;
            const auto fieldName = diagnostics::fieldName(field.field);
            if (fieldName.empty()) continue;
            fields.insert(QString::fromLatin1(fieldName.data(), static_cast<qsizetype>(fieldName.size())), QString::number(field.value));
        }
        QJsonObject event{{"event", QString::fromLatin1(name.data(), static_cast<qsizetype>(name.size()))},
            {"sequence", QString::number(value.sequence)}, {"utc_ms", QString::number(value.utcMilliseconds)},
            {"monotonic_ms", QString::number(value.monotonicMilliseconds)}, {"fields", fields}};
        const auto line = QJsonDocument(event).toJson(QJsonDocument::Compact) + '\n';
        if (out.jsonl.size() + line.size() > MaximumRuntimeLogExportBytes) {
            out.result.status = RuntimeCommandStatus::OutcomeUnknown; out.result.reason = "log_export_bound";
            out.jsonl.clear(); return out;
        }
        out.jsonl += line; events.append(event);
    }
    out.next = {page.generation, page.nextSequence};
    out.result.status = RuntimeCommandStatus::Completed; out.result.reason = "sanitized_sink_events";
    out.result.payload = {{"events", events}, {"generation", QString::number(page.generation)},
        {"next_sequence", QString::number(page.nextSequence)}, {"gap", page.gap}, {"active", page.sink.active},
        {"write_failed", page.sink.writeFailed}, {"dropped", QString::number(page.sink.dropped)}};
    return out;
}
} // namespace devour::client_runtime
