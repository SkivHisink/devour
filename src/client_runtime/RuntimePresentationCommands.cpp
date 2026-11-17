#include "client_runtime/RuntimePresentationCommands.h"
#include "client_runtime/RuntimeLanguagePreferences.h"
#include "client_runtime/RuntimeLogReader.h"
#include "client_runtime/ClientOrchestrator.h"
#include "app/DiagnosticsController.h"
#include "app/LocalNetworkController.h"
#include "app/OwnLocalNetworkController.h"
#include "client/LocalNetworkApi.h"
#include "client/LocalNetworkInvite.h"
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QUrl>
#include <QUuid>
#include <QSet>
#include <algorithm>
#include <limits>

namespace devour::client_runtime {
namespace {
RuntimeCommandResult result(RuntimeCommandStatus status, const QString& reason, const QString& source,
    QJsonObject payload = {})
{ return {status, reason, source, 0U, std::move(payload)}; }
bool decimal(const QJsonValue& value, quint64& out)
{
    if (!value.isString()) return false;
    const auto text = value.toString(); bool ok = false;
    out = text.toULongLong(&ok); return ok && text == QString::number(out);
}
QString publicText(QString value)
{
    if (value.size() > 256) value.truncate(256);
    value.removeIf([](QChar c) { return c.unicode() < 32U || (c.unicode() >= 127U && c.unicode() <= 159U); });
    return value;
}
QString roomBinding(const app::LocalNetworkController& rooms)
{ return rooms.sourceBinding().isEmpty() ? QStringLiteral("operator") : rooms.sourceBinding(); }
RuntimeCommandResult admitted(const RuntimePresentationServices& services,
    const std::function<RuntimeCommandResult()>& action)
{
    auto out = result(RuntimeCommandStatus::Rejected, "runtime_owner_required", "src/client_runtime/RuntimeAdmission.h:20");
    try {
        if (!services.ticket || !services.ticket().run([&] { out = action(); })) {
            out.status = out.accepted() ? RuntimeCommandStatus::OutcomeUnknown : RuntimeCommandStatus::Rejected;
            out.reason = "runtime_owner_lost";
        }
    } catch (...) { out = result(RuntimeCommandStatus::OutcomeUnknown, "workflow_dispatch_unconfirmed", "src/client_runtime/RuntimeAdmission.h:20"); }
    return out;
}
QJsonObject diagnosticProjection(const app::DiagnosticsController* controller)
{
    if (!controller) return {{"available", false}, {"state", "unavailable"}};
    return {{"available", controller->runtimeSnapshot().checkAvailable}, {"state", controller->state()},
        {"busy", controller->busy()}, {"can_check", controller->canCheck()}, {"can_cancel", controller->canCancel()},
        {"preview_revision", QString::number(controller->runtimeSnapshot().model.previewRevision)},
        {"stages", QJsonArray::fromVariantList(controller->stages())}};
}
}
struct RuntimePresentationCommands::PendingRoom {
    QString proof, command, sourceBinding, audience, network, entry, name, device;
    quint64 submission{}, observation{};
    bool active{}, own{};
    QSet<QString> priorNetworks;
    std::optional<client::OwnLocalNetworkBinding> ownBinding;
    mutable std::optional<RuntimeCommandResult> terminal;
};
RuntimePresentationCommands::RuntimePresentationCommands(RuntimePresentationServices services)
    : services_(std::move(services))
{
    if (services_.runtime) {
        if (!services_.localNetworks) services_.localNetworks = qobject_cast<app::LocalNetworkController*>(services_.runtime->localNetworkController());
        if (!services_.diagnostics) services_.diagnostics = qobject_cast<app::DiagnosticsController*>(services_.runtime->diagnosticsController());
    }
}
RuntimePresentationCommands::~RuntimePresentationCommands() = default;
RuntimeCommandResult RuntimePresentationCommands::execute(const QString& command, const QJsonObject& parameters, QByteArray privateInput)
{
    struct Scrub { QByteArray& bytes; ~Scrub() { bytes.fill('\0'); } } scrub{privateInput};
    if (command == "logs" || command == "logs.export") {
        RuntimeLogCursor cursor;
        if ((parameters.contains("generation") && !decimal(parameters.value("generation"), cursor.generation)) ||
            (parameters.contains("sequence") && !decimal(parameters.value("sequence"), cursor.sequence)))
            return result(RuntimeCommandStatus::InvalidRequest, "invalid_log_cursor", "src/diagnostics/DiagnosticLog.h:155");
        qsizetype limit = MaximumRuntimeLogEvents;
        if (parameters.contains("limit")) {
            const auto value = parameters.value("limit");
            if (!value.isDouble() || value.toDouble() != value.toInt(-1))
                return result(RuntimeCommandStatus::InvalidRequest, "log_page_limit", "src/diagnostics/DiagnosticLog.h:155");
            limit = value.toInt(-1);
        }
        auto page = RuntimeLogReader{}.read(cursor, limit);
        if (command == "logs.export" && page.result.accepted()) page.result.payload.insert("text", QString::fromUtf8(page.jsonl));
        return page.result;
    }
    if (command == "lan.status" || command == "lan.allow" || command == "lan.deny")
        return result(RuntimeCommandStatus::Unavailable, "physical_lan_backend_absent", "src/client_runtime/ClientOrchestrator.h:198",
            {{"kind", "physical_lan"}});
    if (command == "local-networks.list") return result(RuntimeCommandStatus::Completed, "room_metadata", "app/LocalNetworkController.cpp:83", snapshot().value("rooms").toObject());
    if (command == "diagnostics") {
        auto payload = diagnosticProjection(services_.diagnostics);
        if (!diagnosticJob_.isEmpty()) payload.insert("job_id", diagnosticJob_);
        return result(services_.diagnostics ? RuntimeCommandStatus::Completed : RuntimeCommandStatus::Unavailable,
            services_.diagnostics ? "diagnostic_metadata" : "diagnostic_controller_absent", "app/DiagnosticsController.cpp:153", payload);
    }
    if (command == "language") return admitted(services_, [&] {
        if (!services_.language) return result(RuntimeCommandStatus::Unavailable, "shared_language_store_absent", "app/AppPreferences.cpp:160");
        if (!parameters.value("language").isString()) return result(RuntimeCommandStatus::InvalidRequest, "language_required", "app/AppPreferences.cpp:160");
        auto expected = services_.language->snapshot().revision;
        if (parameters.contains("language_revision") && !decimal(parameters.value("language_revision"), expected))
            return result(RuntimeCommandStatus::InvalidRequest, "language_revision_invalid", "app/AppPreferences.cpp:160");
        return services_.language->set(parameters.value("language").toString(), expected);
    });
    if (command.startsWith("diagnostics.")) return admitted(services_, [&] { return diagnostics(command, parameters); });
    if (command.startsWith("local-networks.aux-")) return admitted(services_, [&] {
        auto* runtime = services_.runtime;
        if (!runtime) return result(RuntimeCommandStatus::Unavailable, "auxiliary_tunnel_controller_absent", "src/client_runtime/ClientOrchestrator.cpp:1298");
        if (runtime->openVpnLanBusy()) return result(RuntimeCommandStatus::Busy, "auxiliary_operation_pending", "src/client_runtime/ClientOrchestrator.cpp:1352");
        const auto beforeSequence = runtime->runtimeAuxiliaryObservation().sequence;
        if (command == "local-networks.aux-connect") {
            if (!runtime->openVpnLanAvailable()) return result(RuntimeCommandStatus::Unavailable, "auxiliary_engine_unavailable", "src/client_runtime/ClientOrchestrator.cpp:1298");
            if (!parameters.value("profile_path").isString() || !QFileInfo(parameters.value("profile_path").toString()).isAbsolute() ||
                !parameters.value("routes").isString()) return result(RuntimeCommandStatus::InvalidRequest, "auxiliary_profile_and_routes_required", "src/client_runtime/ClientOrchestrator.cpp:1298");
            runtime->connectOpenVpnLanFile(QUrl::fromLocalFile(parameters.value("profile_path").toString()),
                parameters.value("routes").toString(), parameters.value("server_name").toString());
        } else if (command == "local-networks.aux-stop") runtime->disconnectOpenVpnLan();
        else if (command == "local-networks.aux-release") runtime->releaseOpenVpnLanProtection();
        else return result(RuntimeCommandStatus::Unavailable, "unknown_auxiliary_action", "src/client_runtime/ClientOrchestrator.h:219");
        const auto& observed = runtime->runtimeAuxiliaryObservation();
        if (observed.sequence == beforeSequence || !observed.pending)
            return result(RuntimeCommandStatus::Rejected, "auxiliary_current_admission_refused", "src/client_runtime/ClientOrchestrator.cpp:1298");
        return result(RuntimeCommandStatus::Pending, "await_auxiliary_backend", "src/client_runtime/ClientOrchestrator.cpp:1352",
            {{"kind", "auxiliary_tunnel"}, {"auxiliary_sequence", QString::number(observed.sequence)},
                {"auxiliary_epoch", QString::number(observed.sourceEpoch)}, {"auxiliary_action", observed.operation}});
    });
    if (command.startsWith("local-networks.")) return admitted(services_, [&] { return rooms(command, parameters, privateInput); });
    return result(RuntimeCommandStatus::Unavailable, "presentation_command_unavailable", "src/client_runtime/RuntimePresentationCommands.cpp:87");
}
RuntimeCommandResult RuntimePresentationCommands::rooms(const QString& command, const QJsonObject& parameters, QByteArray& privateInput)
{
    constexpr auto source = "app/LocalNetworkController.cpp:128";
    auto* controller = services_.localNetworks;
    if (!controller) return result(RuntimeCommandStatus::Unavailable, "room_controller_absent", source);
    if (parameters.contains("source_binding") && parameters.value("source_binding").toString() != roomBinding(*controller))
        return result(RuntimeCommandStatus::StaleRevision, "room_source_changed", source);
    if (controller->routesExpired()) return result(RuntimeCommandStatus::Unavailable, "own_roster_routes_expired", "app/OwnLocalNetworkController.cpp:97");
    if (controller->busy() || controller->routeUpdatePending()) return result(RuntimeCommandStatus::Busy, "room_roster_route_barrier", source);
    if (!controller->enabled()) return result(RuntimeCommandStatus::Unavailable, "room_source_not_connected", source);
    if (command != "local-networks.refresh" && !controller->offered()) return result(RuntimeCommandStatus::Unavailable, "room_capability_unconfirmed", source);
    if (command != "local-networks.refresh" && controller->refreshRequired()) return result(RuntimeCommandStatus::OutcomeUnknown, "room_mutation_saved_refresh_required", source);
    if (command == "local-networks.invite") return result(RuntimeCommandStatus::Unavailable,
        "protected_invitation_destination_unavailable", "app/LocalNetworkController.cpp:184");

    client::LocalNetworkCommand request;
    request.networkId = parameters.value("network_id").toString().toStdString();
    request.entryCode = parameters.value("entry").toString().toStdString();
    request.name = parameters.value("label").toString().trimmed().toStdString();
    request.targetDeviceId = parameters.value("device_id").toString().toStdString();
    if (command == "local-networks.refresh") request.action = client::LocalNetworkAction::Refresh;
    else if (command == "local-networks.create") {
        request.action = client::LocalNetworkAction::Create;
        if (request.entryCode.empty()) request.entryCode = controller->ownSource() ? controller->ownEntryCode().toStdString() :
            services_.runtime ? services_.runtime->activeEntryCode().toStdString() : std::string{};
    } else if (command == "local-networks.join") {
        request.action = client::LocalNetworkAction::Join;
        if (privateInput.size() > static_cast<qsizetype>(client::MaximumLocalNetworkInviteInputBytes))
            return result(RuntimeCommandStatus::InvalidRequest, "private_invitation_invalid", "src/client/LocalNetworkInvite.h:12");
        auto parsed = client::parseLocalNetworkInvite(std::string_view(privateInput.constData(), static_cast<std::size_t>(privateInput.size())));
        if (!parsed.parsed() || (!request.networkId.empty() && request.networkId != parsed.invite->networkId))
            return result(RuntimeCommandStatus::InvalidRequest, "private_invitation_invalid", "src/client/LocalNetworkInvite.h:12");
        request.networkId = parsed.invite->networkId;
        request.invite.assign(privateInput.constData(), static_cast<std::size_t>(privateInput.size()));
    } else if (command == "local-networks.leave") request.action = client::LocalNetworkAction::Leave;
    else if (command == "local-networks.remove") request.action = client::LocalNetworkAction::Close;
    else if (command == "local-networks.kick") request.action = client::LocalNetworkAction::Kick;
    else if (command == "local-networks.activate") {
        if (!parameters.value("active").isBool()) return result(RuntimeCommandStatus::InvalidRequest, "room_active_required", source);
        request.action = client::LocalNetworkAction::SetActive; request.active = parameters.value("active").toBool();
        if (!controller->activationSupported()) return result(RuntimeCommandStatus::Unavailable, "room_activation_not_offered", source);
    } else if (command == "local-networks.rename") {
        request.action = client::LocalNetworkAction::Rename;
        if (!controller->renameSupported()) return result(RuntimeCommandStatus::Unavailable, "room_rename_not_offered", source);
    } else return result(RuntimeCommandStatus::Unavailable, "room_action_unavailable", source);
    if (!client::localNetworkRequestBody(request)) {
        std::fill(request.invite.begin(), request.invite.end(), '\0');
        return result(RuntimeCommandStatus::InvalidRequest, "room_input_invalid", source);
    }
    auto pending = std::make_unique<PendingRoom>();
    pending->proof = QUuid::createUuid().toString(QUuid::WithoutBraces); pending->command = command;
    pending->sourceBinding = roomBinding(*controller); pending->audience = QString::fromStdString(controller->runtimeAudience());
    pending->network = QString::fromStdString(request.networkId); pending->entry = QString::fromStdString(request.entryCode);
    pending->name = QString::fromStdString(request.name); pending->device = QString::fromStdString(request.targetDeviceId);
    pending->active = request.active; pending->own = controller->ownSource(); pending->observation = controller->runtimeObservation();
    if (const auto& before = controller->runtimeSnapshot(); before.value)
        for (const auto& network : before.value->networks) pending->priorNetworks.insert(QString::fromStdString(network.id));
    if (pending->own && controller->runtimeOwnSource()) pending->ownBinding = controller->runtimeOwnSource()->binding();
    bool accepted = false;
    switch (request.action) {
    case client::LocalNetworkAction::Refresh: accepted = controller->refresh(); break;
    case client::LocalNetworkAction::Create: accepted = controller->createNetwork(pending->entry, pending->name); break;
    case client::LocalNetworkAction::Join: accepted = controller->joinNetwork(QString::fromUtf8(privateInput)); break;
    case client::LocalNetworkAction::Leave: accepted = controller->leaveNetwork(pending->network); break;
    case client::LocalNetworkAction::Close: accepted = controller->closeNetwork(pending->network); break;
    case client::LocalNetworkAction::Kick: accepted = controller->kickMember(pending->network, pending->device); break;
    case client::LocalNetworkAction::SetActive: accepted = controller->setNetworkActive(pending->network, pending->active); break;
    case client::LocalNetworkAction::Rename: accepted = controller->renameNetwork(pending->network, pending->name); break;
    case client::LocalNetworkAction::RotateInvite: break;
    }
    std::fill(request.invite.begin(), request.invite.end(), '\0');
    if (!accepted) return result(RuntimeCommandStatus::Rejected, "room_current_admission_refused", source);
    pending->submission = controller->runtimeSubmission();
    const auto proof = pending->proof; pendingRoom_ = std::move(pending);
    return result(RuntimeCommandStatus::Pending, "await_authenticated_roster_and_routes", source,
        {{"acceptance_id", proof}, {"source_binding", roomBinding(*controller)}});
}
bool RuntimePresentationCommands::jobCurrent() const
{
    if (!services_.diagnostics || !diagnosticFence_ || diagnosticCancelled_) return false;
    const auto current = services_.diagnostics->runtimeSnapshot().fence;
    const auto captured = *diagnosticFence_;
    return current.accountGeneration == captured.accountGeneration && current.deviceGeneration == captured.deviceGeneration &&
        current.routeGeneration == captured.routeGeneration && (current.operationGeneration == captured.operationGeneration ||
            (diagnosticMayAdvance_ && captured.operationGeneration < (std::numeric_limits<quint64>::max)() &&
                current.operationGeneration == captured.operationGeneration + 1U));
}
RuntimeCommandResult RuntimePresentationCommands::diagnostics(const QString& command, const QJsonObject& parameters)
{
    constexpr auto source = "app/DiagnosticsController.cpp:360";
    auto* controller = services_.diagnostics;
    if (!controller) return result(RuntimeCommandStatus::Unavailable, "diagnostic_controller_absent", source);
    if (command == "diagnostics.check") {
        if (controller->busy()) return result(RuntimeCommandStatus::Busy, "diagnostic_job_pending", source);
        if (!controller->canCheck()) return result(RuntimeCommandStatus::Unavailable, "diagnostic_check_not_admitted", source);
        diagnosticJob_ = QUuid::createUuid().toString(QUuid::WithoutBraces); diagnosticFence_ = controller->runtimeSnapshot().fence;
        diagnosticCancelled_ = false; diagnosticMayAdvance_ = true; controller->startCheck();
        if (!controller->checking() && controller->error() != "none") {
            diagnosticJob_.clear(); diagnosticFence_.reset(); return result(RuntimeCommandStatus::Rejected, "diagnostic_check_refused", source);
        }
        return result(RuntimeCommandStatus::Pending, "diagnostic_job_started", source, {{"job_id", diagnosticJob_}});
    }
    if (command == "diagnostics.cancel") {
        if (parameters.value("job_id").toString() != diagnosticJob_ || diagnosticJob_.isEmpty() || diagnosticCancelled_)
            return result(RuntimeCommandStatus::NotFound, "diagnostic_job_not_current", source);
        if (!jobCurrent()) return result(RuntimeCommandStatus::Superseded, "diagnostic_scope_changed", source);
        if (!controller->canCancel()) return result(RuntimeCommandStatus::Rejected, "diagnostic_job_not_running", source);
        controller->cancel(); diagnosticCancelled_ = true;
        if (controller->error() != "none" && controller->error() != "cancelled")
            return result(RuntimeCommandStatus::OutcomeUnknown, "diagnostic_cancel_unconfirmed", source, {{"job_id", diagnosticJob_}});
        return result(RuntimeCommandStatus::Completed, "diagnostic_cancel_dispatched", source, {{"job_id", diagnosticJob_}});
    }
    if (command == "diagnostics.export") {
        if (controller->previewAvailable()) {
            diagnosticJob_ = QUuid::createUuid().toString(QUuid::WithoutBraces); diagnosticFence_ = controller->runtimeSnapshot().fence;
            diagnosticMayAdvance_ = diagnosticCancelled_ = false;
            diagnosticPreviewRevision_ = controller->runtimeSnapshot().model.previewRevision;
            return result(RuntimeCommandStatus::Completed, "sanitized_diagnostic_preview", source,
                {{"job_id", diagnosticJob_}, {"preview_revision", QString::number(controller->runtimeSnapshot().model.previewRevision)},
                    {"text", controller->preview()}});
        }
        if (!controller->canPreparePreview()) return result(RuntimeCommandStatus::Unavailable, "diagnostic_preview_not_admitted", source);
        diagnosticJob_ = QUuid::createUuid().toString(QUuid::WithoutBraces); diagnosticFence_ = controller->runtimeSnapshot().fence;
        diagnosticMayAdvance_ = diagnosticCancelled_ = false;
        if (controller->runtimeSnapshot().model.previewRevision == (std::numeric_limits<quint64>::max)())
            return result(RuntimeCommandStatus::Unavailable, "diagnostic_preview_revision_exhausted", source);
        diagnosticPreviewRevision_ = controller->runtimeSnapshot().model.previewRevision + 1U; controller->preparePreview();
        return result(RuntimeCommandStatus::Pending, "diagnostic_preview_requested", source, {{"job_id", diagnosticJob_}});
    }
    if (command == "diagnostics.submit") {
        if (parameters.value("job_id").toString() != diagnosticJob_ || diagnosticJob_.isEmpty())
            return result(RuntimeCommandStatus::NotFound, "diagnostic_job_not_current", source);
        if (!jobCurrent()) return result(RuntimeCommandStatus::Superseded, "diagnostic_scope_changed", source);
        quint64 expected = controller->runtimeSnapshot().model.previewRevision;
        if ((parameters.contains("preview_revision") && !decimal(parameters.value("preview_revision"), expected)) ||
            expected == 0U || expected != controller->runtimeSnapshot().model.previewRevision || !controller->previewAvailable())
            return result(RuntimeCommandStatus::StaleRevision, "diagnostic_preview_changed", source);
        diagnosticFence_ = controller->runtimeSnapshot().fence; diagnosticMayAdvance_ = true;
        controller->setConsent(true);
        const auto accepted = controller->pending() ? controller->retry() : controller->send();
        if (!accepted) return result(RuntimeCommandStatus::Rejected, "diagnostic_submission_not_admitted", source);
        return result(RuntimeCommandStatus::Pending, "diagnostic_submission_dispatched", source, {{"job_id", diagnosticJob_}});
    }
    return result(RuntimeCommandStatus::Unavailable, "diagnostic_action_unavailable", source);
}
QJsonObject RuntimePresentationCommands::snapshot() const
{
    QJsonObject rooms{{"available", false}, {"source", "unavailable"}};
    if (const auto* controller = services_.localNetworks) {
        rooms = {{"available", controller->offered()}, {"enabled", controller->enabled()}, {"busy", controller->busy()},
            {"source", controller->ownSource() ? "own" : "operator"}, {"source_binding", roomBinding(*controller)},
            {"routes_pending", controller->routeUpdatePending()}, {"routes_expired", controller->routesExpired()},
            {"refresh_required", controller->refreshRequired()}};
        QJsonArray rows;
        if (const auto& typed = controller->runtimeSnapshot(); typed.value) {
            for (const auto& network : typed.value->networks) {
                if (rows.size() >= 512) break;
                rows.append(QJsonObject{{"id", QString::fromStdString(network.id)}, {"label", publicText(QString::fromStdString(network.name))},
                    {"entry", QString::fromStdString(network.entryCode)}, {"active", network.active},
                    {"members", static_cast<int>((std::min)(network.members.size(), std::size_t{4096}))}});
            }
        }
        rooms.insert("items", rows);
    }
    QJsonObject auxiliary{{"available", false}, {"kind", "auxiliary_tunnel"}};
    if (const auto* runtime = services_.runtime) auxiliary = {{"available", runtime->openVpnLanAvailable()}, {"kind", "auxiliary_tunnel"},
        {"busy", runtime->openVpnLanBusy()}, {"connected", runtime->openVpnLanConnected()}, {"cleanup_required", runtime->openVpnLanCleanupRequired()},
        {"protection_retained", runtime->openVpnLanProtectionRetained()}, {"state", runtime->openVpnLanState()}};
    QJsonObject out{{"rooms", rooms}, {"auxiliary", auxiliary}, {"physical_lan", QJsonObject{{"available", false}, {"reason", "physical_lan_backend_absent"}}},
        {"diagnostics", diagnosticProjection(services_.diagnostics)}};
    if (services_.language) {
        const auto language = services_.language->snapshot();
        out.insert("language", QJsonObject{{"available", language.available}, {"language", language.language}, {"revision", QString::number(language.revision)}});
    }
    return out;
}
RuntimeCommandResult RuntimePresentationCommands::completion(const QString& command, const QJsonObject&,
    const RuntimeCommandResult& pendingResult) const
{
    if (pendingResult.status != RuntimeCommandStatus::Pending) return pendingResult;
    auto terminal = [&](RuntimeCommandStatus status, const QString& reason) {
        auto out = pendingResult; out.status = status; out.reason = reason; return out;
    };
    if (command.startsWith("local-networks.aux-")) {
        quint64 sequence{}, sourceEpoch{};
        if (!services_.runtime || !decimal(pendingResult.payload.value("auxiliary_sequence"), sequence) ||
            !decimal(pendingResult.payload.value("auxiliary_epoch"), sourceEpoch))
            return terminal(RuntimeCommandStatus::OutcomeUnknown, "auxiliary_request_binding_missing");
        const auto& observed = services_.runtime->runtimeAuxiliaryObservation();
        if (observed.sequence != sequence || observed.sourceEpoch != sourceEpoch ||
            observed.operation != pendingResult.payload.value("auxiliary_action").toString())
            return terminal(RuntimeCommandStatus::Superseded, "auxiliary_request_or_source_changed");
        if (observed.pending) return pendingResult;
        if (observed.completedSequence != sequence) return terminal(RuntimeCommandStatus::OutcomeUnknown, "auxiliary_exact_response_missing");
        const auto& status = observed.result;
        if (status.error != agent::LocalAgentError::None) {
            if (status.error == agent::LocalAgentError::Unavailable)
                return terminal(RuntimeCommandStatus::OutcomeUnknown, "auxiliary_backend_unavailable");
            if (status.error == agent::LocalAgentError::CapabilityUnavailable || status.error == agent::LocalAgentError::ProtocolVersionMismatch)
                return terminal(RuntimeCommandStatus::Unavailable, "auxiliary_backend_capability_unavailable");
            if (status.error == agent::LocalAgentError::InvalidRequest)
                return terminal(RuntimeCommandStatus::InvalidRequest, "auxiliary_backend_input_refused");
            return terminal(RuntimeCommandStatus::Rejected, "auxiliary_backend_refused");
        }
        if (!status.available) return terminal(RuntimeCommandStatus::Unavailable, "auxiliary_backend_capability_unavailable");
        if (!agent::isValidOpenVpnLanStatus(status)) return terminal(RuntimeCommandStatus::OutcomeUnknown, "auxiliary_response_invalid");
        const bool matched = command == "local-networks.aux-connect" ? status.connected && services_.runtime->openVpnLanParentReady() :
            command == "local-networks.aux-stop" ? !status.connected && !status.cleanupRequired :
            command == "local-networks.aux-release" && !status.connected && !status.cleanupRequired && !status.protectionRetained;
        return terminal(matched ? RuntimeCommandStatus::Completed : RuntimeCommandStatus::Rejected,
            matched ? "exact_auxiliary_effect_observed" : "auxiliary_effect_not_observed");
    }
    if (command.startsWith("local-networks.")) {
        if (!pendingRoom_ || pendingRoom_->command != command || pendingResult.payload.value("acceptance_id").toString() != pendingRoom_->proof)
            return terminal(RuntimeCommandStatus::Superseded, "room_request_superseded");
        const auto& pending = *pendingRoom_;
        if (pending.terminal) return *pending.terminal;
        const auto* controller = services_.localNetworks;
        if (!controller || controller->runtimeSubmission() != pending.submission || roomBinding(*controller) != pending.sourceBinding ||
            controller->ownSource() != pending.own || QString::fromStdString(controller->runtimeAudience()) != pending.audience ||
            (pending.own && (!controller->runtimeOwnSource() || controller->runtimeOwnSource()->binding() != pending.ownBinding)))
            return terminal(RuntimeCommandStatus::Superseded, "room_source_or_request_changed");
        if (controller->busy() || controller->routeUpdatePending()) return pendingResult;
        if (controller->runtimeObservation() <= pending.observation) return pendingResult;
        const auto& observed = controller->runtimeSnapshot();
        if (controller->routesExpired() || !observed.succeeded() || !observed.value || observed.value->refreshRequired)
            return terminal(RuntimeCommandStatus::OutcomeUnknown, "room_result_or_routes_unconfirmed");
        const auto target = std::ranges::find(observed.value->networks, pending.network.toStdString(), &client::LocalNetwork::id);
        bool matched = command == "local-networks.refresh";
        if (command == "local-networks.remove" || command == "local-networks.leave") matched = target == observed.value->networks.end();
        else if (command == "local-networks.join") matched = target != observed.value->networks.end() &&
            std::ranges::any_of(target->members, [&](const auto& member) { return member.deviceId == pending.audience.toStdString(); });
        else if (command == "local-networks.create") matched = std::ranges::any_of(observed.value->networks, [&](const auto& network) {
            return !pending.priorNetworks.contains(QString::fromStdString(network.id)) && network.name == pending.name.toStdString() &&
                network.entryCode == pending.entry.toStdString() && network.ownerDeviceId == pending.audience.toStdString(); });
        else if (target != observed.value->networks.end()) {
            if (command == "local-networks.kick") matched = std::ranges::none_of(target->members, [&](const auto& member) { return member.deviceId == pending.device.toStdString(); });
            else if (command == "local-networks.rename") matched = target->name == pending.name.toStdString();
            else if (command == "local-networks.activate") matched = target->active == pending.active;
        }
        auto out = terminal(matched ? RuntimeCommandStatus::Completed : RuntimeCommandStatus::Rejected,
            matched ? "exact_room_effect_observed" : "room_effect_not_observed");
        pending.terminal = out; return out;
    }
    if (command.startsWith("diagnostics.")) {
        if (pendingResult.payload.value("job_id").toString() != diagnosticJob_ || !jobCurrent())
            return terminal(RuntimeCommandStatus::Superseded, "diagnostic_job_or_scope_changed");
        const auto* controller = services_.diagnostics;
        if (controller->busy()) return pendingResult;
        if (command == "diagnostics.check") {
            if (diagnosticFence_ && controller->runtimeSnapshot().fence.operationGeneration == diagnosticFence_->operationGeneration + 1U &&
                controller->runtimeSnapshot().model.state == devour::diagnostics::ConnectionDiagnosticState::Results)
                return terminal(RuntimeCommandStatus::Completed, "exact_diagnostic_results_observed");
        } else if (command == "diagnostics.export" && controller->previewAvailable()) {
            if (controller->runtimeSnapshot().model.previewRevision != diagnosticPreviewRevision_)
                return terminal(RuntimeCommandStatus::Superseded, "diagnostic_preview_revision_changed");
            auto out = terminal(RuntimeCommandStatus::Completed, "sanitized_diagnostic_preview");
            out.payload.insert("text", controller->preview()); return out;
        } else if (command == "diagnostics.submit" && diagnosticFence_ &&
            controller->runtimeSnapshot().fence.operationGeneration == diagnosticFence_->operationGeneration + 1U &&
            !controller->ticket().isEmpty() && !controller->receiptHistorical())
            return terminal(RuntimeCommandStatus::Completed, "exact_diagnostic_receipt_observed");
        return terminal(RuntimeCommandStatus::OutcomeUnknown, "diagnostic_terminal_proof_unavailable");
    }
    return terminal(RuntimeCommandStatus::OutcomeUnknown, "exact_workflow_completion_unavailable");
}
} // namespace devour::client_runtime
