#include "client_runtime/RuntimePolicyCommands.h"
#include "client_runtime/ClientOrchestrator.h"
#include <QCryptographicHash>
#include <QJsonArray>
#include <QJsonDocument>
#include <QScopeGuard>
#include <QThread>
#include <limits>
#include <utility>

namespace devour::client_runtime {
namespace {
using Status = RuntimeCommandStatus;
using Operation = agent::ProtectionOperation;
using Mode = agent::protection::ProtectionMode;
using Phase = agent::protection::ProtectionPhase;
using Error = agent::protection::ProtectionError;
QString itemId(const QString& kind, const QString& value)
{
    return kind + QLatin1Char('-') + QString::fromLatin1(QCryptographicHash::hash(
        kind.toUtf8() + '\0' + value.toUtf8(), QCryptographicHash::Sha256).toHex().left(24));
}
QJsonArray items(const QStringList& values, const QString& kind)
{
    QJsonArray out;
    for (const auto& value : values) out.append(QJsonObject{{"id", itemId(kind, value)}, {"value", value}});
    return out;
}
QString protectionError(Error value)
{
    switch (value) {
    case Error::None: return "ok";
    case Error::Unavailable: return "backend_unavailable";
    case Error::Unauthorized: return "authorization_required";
    case Error::MachineBusy: return "owner_conflict";
    case Error::StaleGeneration: return "stale_generation";
    case Error::IdempotencyConflict: return "idempotency_conflict";
    case Error::InvalidDuration: return "invalid_duration";
    case Error::StrictPauseUnavailable: return "strict_pause_unavailable";
    case Error::ClockUntrusted: return "clock_untrusted";
    case Error::ProfileExpired: return "profile_expired";
    case Error::CleanupRequired: return "cleanup_required";
    case Error::DurableWriteRequired: return "durable_write_required";
    case Error::NativeStageMismatch: return "native_stage_mismatch";
    case Error::RecoveryRequired: return "recovery_required";
    case Error::SafeModeActive: return "safe_mode_active";
    case Error::CodecInvalid: return "invalid_backend_snapshot";
    case Error::Overflow: return "overflow";
    }
    return "invalid_backend_snapshot";
}
Status splitStatus(const QString& error)
{
    if (error.isEmpty()) return Status::Completed;
    if (error == "stale_revision") return Status::StaleRevision;
    if (error == "busy") return Status::Busy;
    if (error == "revoked") return Status::Superseded;
    if (error == "unavailable" || error == "backend_unavailable" || error == "protocol" || error == "unsupported" || error == "capability")
        return Status::Unavailable;
    if (error == "admission" || error == "storage") return Status::OutcomeUnknown;
    return Status::Rejected;
}
}

RuntimePolicyCommands::RuntimePolicyCommands(app::ClientOrchestrator& runtime,
    app::SplitTunnelController* split, TicketSource tickets)
    : runtime_(runtime), protection_(qobject_cast<app::ProtectionController*>(runtime.protectionController())),
      split_(split), tickets_(std::move(tickets))
{
    if (protection_) connect(protection_, &app::ProtectionController::mutationRequested, this,
        [this](Operation operation, agent::ProtectionMutation mutation, QString key, quint64 context, quint64 sequence) {
            const auto previous = protection_->lastMutationOutcome();
            const bool renewedNoBlocking = !armingProtection_ && pendingProtection_ && previous &&
                key != pendingProtection_->key &&
                previous->idempotencyKey == pendingProtection_->key && previous->requestSequence == pendingProtection_->sequence &&
                previous->snapshot.error == Error::StaleGeneration && context == pendingProtection_->context &&
                pendingProtection_->operation == Operation::SetMode && operation == Operation::SetMode &&
                pendingProtection_->mutation.mode == Mode::NoBlocking && mutation.mode == Mode::NoBlocking;
            if (armingProtection_ || renewedNoBlocking) {
                if (pendingProtection_) {
                    const auto oldKey = pendingProtection_->key;
                    if (renewedNoBlocking) protectionAliases_[oldKey] = key;
                    else {
                        auto prior = completion(oldKey);
                        if (prior.status == Status::Pending)
                            prior = result(Status::Superseded, "new_protection_intent", "app/ProtectionController.h::mutationRequested");
                        protectionOutcomes_[oldKey] = std::move(prior);
                    }
                }
                if (!renewedNoBlocking) protectionRetentionRoots_.push_back(key);
                pendingProtection_ = PendingProtection{operation, mutation, std::move(key), context, sequence};
                trimProtectionHistory();
            }
        });
}

void RuntimePolicyCommands::trimProtectionHistory()
{
    // Retain logical intents together with their exact retry receipts. The
    // controller permits one NoBlocking retry, so a group holds at most two
    // outcomes plus one alias: 40 groups require at most 120 cache entries.
    constexpr std::size_t MaximumRetainedProtectionIntents = 40U;
    while (protectionRetentionRoots_.size() > MaximumRetainedProtectionIntents) {
        QString key = std::move(protectionRetentionRoots_.front());
        protectionRetentionRoots_.pop_front();
        // The current intent is always the newest root at the back. Aliases
        // are created only by its existing bounded retry, never across intents.
        for (unsigned depth = 0U; depth < 128U; ++depth) {
            protectionOutcomes_.erase(key);
            const auto alias = protectionAliases_.find(key);
            if (alias == protectionAliases_.end()) break;
            auto next = alias->second;
            protectionAliases_.erase(alias);
            key = std::move(next);
        }
    }
}

quint64 RuntimePolicyCommands::revision() const
{
    QByteArray state;
    if (protection_) state += protection_->consentRevision().toUtf8();
    state += '\0';
    if (split_) state += split_->runtimeDraftFingerprint();
    if (observedState_.isEmpty()) observedState_ = state;
    else if (observedState_ != state) {
        observedState_ = state;
        if (revision_ != (std::numeric_limits<quint64>::max)()) ++revision_;
    }
    return revision_;
}

RuntimeCommandResult RuntimePolicyCommands::result(Status status, QString reason, QString source, QJsonObject payload) const
{ return {status, std::move(reason), std::move(source), revision(), std::move(payload)}; }

QJsonObject RuntimePolicyCommands::splitSnapshot() const
{
    if (!split_) return {{"available", false}, {"reason", "split_controller_not_composed"},
        {"source", "app/SplitTunnelController.h::SplitTunnelController"}};
    const auto current = split_->runtimeDraftSnapshot();
    const auto project = [](const app::RuntimeSplitPolicyDraft& value) {
        return QJsonObject{{"sites_mode", value.inverseEnabled ? "inverse" : value.exclusionsEnabled ? "bypass" : "off"},
            {"bypass_sites", items(value.exclusionEntries, "site")}, {"inverse_sites", items(value.inverseEntries, "site")},
            {"apps_mode", !value.applicationsEnabled ? "off" : value.applicationMode == "include" ? "inverse" : "bypass"},
            {"applications", items(value.applicationEntries, "app")}};
    };
    QJsonObject out{{"available", split_->available()}, {"current", project(current)},
        {"base_revision", QString::fromLatin1(current.expectedFingerprint)},
        {"application_protocol", split_->applicationProtocol()}, {"application_routing_available", split_->applicationRoutingAvailable()},
        {"mutation_pending", split_->mutationPending()}};
    if (sitesDraft_) out.insert("sites_draft", project(sitesDraft_->candidate));
    if (appsDraft_) out.insert("apps_draft", project(appsDraft_->candidate));
    return out;
}

QJsonObject RuntimePolicyCommands::snapshot() const
{
    QJsonObject protection{{"available", false}, {"reason", "protection_controller_not_composed"},
        {"source", "app/ProtectionController.h::ProtectionController"}};
    if (protection_) {
        protection = {{"available", protection_->available()}, {"busy", protection_->busy()},
            {"mode", protection_->mode()}, {"phase", protection_->phase()}, {"protected_observed", protection_->protectedObserved()},
            {"observation", protection_->currentObservation() == agent::ProtectionObservation::Protected ? "protected" :
                protection_->currentObservation() == agent::ProtectionObservation::Open ? "open" :
                protection_->currentObservation() == agent::ProtectionObservation::Absent ? "absent" : "unknown"},
            {"consent_revision", protection_->consentRevision()}, {"pause_allowed", protection_->pauseAllowed()},
            {"resume_allowed", protection_->resumeAllowed()}, {"release_allowed", protection_->releaseAllowed()},
            {"strict_allowed", protection_->strictModeAllowed()}, {"no_blocking_allowed", protection_->disableBlockingAllowed()}};
        if (pendingProtection_) {
            const auto completed = completion();
            protection.insert("operation_status", runtimeCommandStatusId(completed.status));
            protection.insert("operation_reason", completed.reason);
            protection.insert("operation_id", pendingProtection_->key);
        }
    }
    return {{"revision", QString::number(revision())}, {"protection", protection}, {"split", splitSnapshot()}};
}

RuntimeCommandResult RuntimePolicyCommands::completion(const QString& policyOperationId) const
{
    const QString requested = !policyOperationId.isEmpty() ? policyOperationId : pendingProtection_ ? pendingProtection_->key : QString{};
    const auto identified = [&](RuntimeCommandResult value) {
        if (!requested.isEmpty()) value.payload.insert("policy_operation_id", requested);
        return value;
    };
    if (requested.isEmpty()) return result(Status::NotFound, "no_pending_protection_operation", "app/ProtectionController.h::lastMutationOutcome");
    QString key = requested;
    for (unsigned count = 0U; count < 128U; ++count) {
        const auto alias = protectionAliases_.find(key);
        if (alias == protectionAliases_.end()) break;
        key = alias->second;
        if (count == 127U) return identified(result(Status::OutcomeUnknown, "protection_receipt_alias_invalid", "app/ProtectionController.h::lastMutationOutcome"));
    }
    if (const auto saved = protectionOutcomes_.find(key); saved != protectionOutcomes_.end()) return identified(saved->second);
    if (!pendingProtection_ || pendingProtection_->key != key)
        return identified(result(Status::NotFound, "protection_receipt_not_retained", "app/ProtectionController.h::lastMutationOutcome"));
    if (!protection_) return identified(result(Status::OutcomeUnknown, "protection_controller_replaced", "app/ProtectionController.h::lastMutationOutcome"));
    const auto outcome = protection_->lastMutationOutcome();
    const auto& pending = *pendingProtection_;
    if (!outcome || outcome->contextGeneration != pending.context || outcome->requestSequence != pending.sequence ||
        outcome->idempotencyKey != pending.key || outcome->operation != pending.operation ||
        outcome->mutation.expected != pending.mutation.expected || outcome->mutation.mode != pending.mutation.mode ||
        outcome->mutation.pauseSeconds != pending.mutation.pauseSeconds)
        return identified(result(Status::Pending, "awaiting_exact_mutation_outcome", "app/ProtectionController.cpp::applyStatus"));
    const auto& observed = outcome->snapshot;
    RuntimeCommandResult completed;
    if (!observed.available || !agent::validProtectionSnapshot(observed))
        completed = result(Status::OutcomeUnknown, "protection_effect_unconfirmed", "app/ProtectionController.cpp::applyStatus");
    else if (observed.error != Error::None)
        completed = result(observed.error == Error::Unavailable ? Status::Unavailable : Status::Rejected,
            protectionError(observed.error), "app/ProtectionController.cpp::applyStatus");
    else {
        bool matched = false;
        if (pending.operation == Operation::SetMode) matched = observed.mode == pending.mutation.mode;
        else if (pending.operation == Operation::Pause) matched = observed.phase == Phase::PausedOpen && !observed.lanRestoreRequired &&
            (observed.observed == agent::ProtectionObservation::Open || observed.observed == agent::ProtectionObservation::Absent);
        else if (pending.operation == Operation::Resume) matched =
            (observed.phase == Phase::OnlineProtected || observed.phase == Phase::ConnectingProtected) &&
            observed.observed == agent::ProtectionObservation::Protected;
        else if (pending.operation == Operation::Release) matched = observed.phase == Phase::IdleOpen && !observed.lanRestoreRequired &&
            (observed.observed == agent::ProtectionObservation::Open || observed.observed == agent::ProtectionObservation::Absent ||
             (observed.mode == Mode::NoBlocking && observed.observed == agent::ProtectionObservation::Unknown));
        completed = result(matched ? Status::Completed : Status::Pending,
            matched ? "exact_mutation_completed" : "exact_mutation_stage_pending", "app/ProtectionController.cpp::applyStatus");
    }
    if (completed.status != Status::Pending) protectionOutcomes_[key] = completed;
    return identified(std::move(completed));
}

RuntimeCommandResult RuntimePolicyCommands::execute(const QString& command, const QJsonObject& parameters, QByteArray privateInput)
{
    const bool unexpectedPrivateInput = !privateInput.isEmpty();
    privateInput.fill('\0'); privateInput.clear();
    if (unexpectedPrivateInput) return result(Status::InvalidRequest, "policy_commands_accept_no_private_input", "src/control/CommandCatalog.cpp");
    return executeAvailable(command, parameters);
}

RuntimeCommandResult RuntimePolicyCommands::executeAvailable(const QString& command, const QJsonObject& parameters)
{
    if (QThread::currentThread() != runtime_.thread()) return result(Status::Rejected, "wrong_runtime_thread", "src/client_runtime/RuntimePolicyCommands.cpp::execute");
    if (command.startsWith("protection.")) return protectionCommand(command, parameters);
    if (command.startsWith("split.")) return splitCommand(command, parameters);
    return result(Status::Unavailable, "command_outside_policy_family", "src/client_runtime/RuntimePolicyCommands.cpp::execute");
}

RuntimeCommandResult RuntimePolicyCommands::protectionCommand(const QString& command, const QJsonObject& parameters)
{
    if (!protection_) return result(Status::Unavailable, "protection_controller_not_composed", "app/ProtectionController.h::ProtectionController");
    if (command == "protection.status") return result(Status::Completed, "snapshot", "app/ProtectionController.h", snapshot());
    if (protection_->busy()) return result(Status::Busy, "protection_mutation_pending", "app/ProtectionController.cpp::busy");
    const auto consent = protection_->consentRevision();
    const auto epoch = commandEpoch_;
    if (!tickets_) return result(Status::Unavailable, "runtime_admission_not_composed", "src/client_runtime/RuntimeAdmission.h");
    const auto ticket = tickets_();
    bool accepted = false;
    bool current = false;
    const bool owned = ticket.run([&] {
        current = epoch == commandEpoch_ && protection_ && consent == protection_->consentRevision();
        if (!current) return;
        armingProtection_ = true;
        const auto disarm = qScopeGuard([this] { armingProtection_ = false; });
        if (command == "protection.mode") {
            auto mode = parameters.value("mode").toString();
            if (mode == "no-blocking") mode = "no_blocking";
            accepted = protection_->requestProtectionMode(mode);
        } else if (command == "protection.pause") {
            accepted = protection_->requestPause(parameters.value("seconds").toInt(-1), true);
        } else if (command == "protection.resume") accepted = protection_->requestResume();
        else if (command == "protection.release") accepted = runtime_.releaseOwnedProtection();
    });
    if (!owned || !current) return result(Status::Superseded, "runtime_admission_revoked", "src/client_runtime/RuntimeAdmission.h");
    if (!accepted) {
        if (!protection_->generationValue().isValid())
            return result(Status::Unavailable, "protection_status_unavailable", "app/ProtectionController.cpp::currentGeneration");
        return result(Status::Rejected, "current_protection_admission_refused", "app/ProtectionController.cpp::requestProtectionMode/requestPause/requestResume/requestRelease");
    }
    if (!pendingProtection_) return result(Status::OutcomeUnknown, "mutation_identity_missing", "app/ProtectionController.h::mutationRequested");
    auto out = completion(); out.payload = snapshot();
    out.payload.insert("policy_operation_id", pendingProtection_->key);
    return out;
}

RuntimePolicyCommands::Draft RuntimePolicyCommands::currentDraft() const
{
    const auto value = split_->runtimeDraftSnapshot();
    return {value, value.inverseEnabled ? QStringLiteral("inverse") : value.exclusionsEnabled ? QStringLiteral("bypass") : QStringLiteral("off")};
}

RuntimeCommandResult RuntimePolicyCommands::splitCommand(const QString& command, const QJsonObject& parameters)
{
    if (!split_) return result(Status::Unavailable, "split_controller_not_composed", "app/SplitTunnelController.h::SplitTunnelController");
    if (command == "split.status" || command == "split.sites" || command == "split.apps")
        return result(Status::Completed, "snapshot", "app/SplitTunnelController.h", snapshot());
    if (applying_ || split_->mutationPending()) return result(Status::Busy, "split_mutation_pending", "app/SplitTunnelController.cpp::beginMutation");
    const bool apps = command.startsWith("split.apps.");
    if (!apps && !command.startsWith("split.sites.")) return result(Status::Unavailable, "unknown_split_command", "src/control/CommandCatalog.cpp");
    auto& draft = apps ? appsDraft_ : sitesDraft_;
    if (command.endsWith(".discard")) {
        draft.reset(); if (revision_ != (std::numeric_limits<quint64>::max)()) ++revision_;
        return result(Status::Completed, "draft_discarded", "src/client_runtime/RuntimePolicyCommands.cpp::splitCommand", snapshot());
    }
    if (command.endsWith(".apply")) {
        if (!draft) return result(Status::InvalidRequest, "no_split_draft", "src/client_runtime/RuntimePolicyCommands.cpp::splitCommand");
        if (!tickets_) return result(Status::Unavailable, "runtime_admission_not_composed", "src/client_runtime/RuntimeAdmission.h");
        const auto candidate = draft->candidate;
        const auto epoch = commandEpoch_;
        const auto ticket = tickets_();
        QString error = "revoked";
        applying_ = true;
        const auto finish = qScopeGuard([this] { applying_ = false; });
        const bool owned = ticket.run([&] {
            error = split_->applyRuntimeDraft(candidate, [&] {
                return commandEpoch_ == epoch && ticket.run([] {});
            });
        });
        if (!owned || commandEpoch_ != epoch) error = "revoked";
        if (error.isEmpty()) draft.reset();
        auto out = result(splitStatus(error), error.isEmpty() ? QStringLiteral("policy_applied") : error,
            "app/SplitTunnelController.cpp::applyRuntimeDraft");
        out.payload = snapshot(); return out;
    }
    if (!draft) draft = currentDraft();
    if (draft->candidate.expectedFingerprint != split_->runtimeDraftFingerprint())
        return result(Status::StaleRevision, "split_draft_base_changed", "app/SplitTunnelController.cpp::runtimeDraftFingerprint");
    if (command.endsWith(".mode")) {
        const auto mode = parameters.value("mode").toString();
        if (mode != "off" && mode != "bypass" && mode != "inverse") return result(Status::InvalidRequest, "invalid_split_mode", "src/control/CommandCatalog.cpp");
        if (apps) {
            draft->candidate.applicationsEnabled = mode != "off";
            if (mode != "off") draft->candidate.applicationMode = mode == "inverse" ? "include" : "exclude";
        } else {
            draft->siteMode = mode;
            draft->candidate.exclusionsEnabled = mode == "bypass";
            draft->candidate.inverseEnabled = mode == "inverse";
        }
    } else if (command.endsWith(".add")) {
        const auto input = parameters.value(apps ? "application" : "site").toString();
        auto& entries = apps ? draft->candidate.applicationEntries : draft->siteMode == "inverse" ?
            draft->candidate.inverseEntries : draft->candidate.exclusionEntries;
        const auto value = apps ? app::ApplicationSplitDraft::canonicalExecutable(input) : draft->siteMode == "inverse" ?
            app::InverseSplitDraft::canonicalEntry(input) : app::SplitTunnelController::canonicalExclusionEntry(input);
        if (value.isEmpty()) return result(Status::InvalidRequest, "invalid_split_entry", "app/ApplicationSplitDraft.cpp::canonicalExecutable/app/InverseSplitDraft.cpp::canonicalEntry");
        if (entries.contains(value, apps ? Qt::CaseInsensitive : Qt::CaseSensitive)) return result(Status::Rejected, "duplicate", "app/SplitTunnelController.h::MaximumEntries");
        if (entries.size() >= app::SplitTunnelController::MaximumEntries) return result(Status::Rejected, "limit", "app/SplitTunnelController.h::MaximumEntries");
        entries.append(value);
    } else if (command.endsWith(".remove")) {
        const auto id = parameters.value(apps ? "application_id" : "site_id").toString();
        auto& entries = apps ? draft->candidate.applicationEntries : draft->siteMode == "inverse" ?
            draft->candidate.inverseEntries : draft->candidate.exclusionEntries;
        bool removed = false;
        for (qsizetype index = 0; index < entries.size(); ++index) if (itemId(apps ? "app" : "site", entries[index]) == id) {
            entries.removeAt(index); removed = true; break;
        }
        if (!removed) return result(Status::NotFound, "split_entry_not_found", "src/client_runtime/RuntimePolicyCommands.cpp::splitCommand");
    } else return result(Status::Unavailable, "unknown_split_command", "src/control/CommandCatalog.cpp");
    if (revision_ != (std::numeric_limits<quint64>::max)()) ++revision_;
    return result(Status::Completed, "draft_staged", "src/client_runtime/RuntimePolicyCommands.cpp::splitCommand", snapshot());
}

void RuntimePolicyCommands::revokePending()
{
    if (commandEpoch_ != (std::numeric_limits<quint64>::max)()) ++commandEpoch_;
    if (pendingProtection_) {
        auto prior = completion(pendingProtection_->key);
        if (prior.status == Status::Pending || prior.status == Status::OutcomeUnknown)
            prior = result(Status::Superseded, "owner_stop_superseded_protection", "src/client_runtime/RuntimePolicyCommands.cpp::revokePending");
        protectionOutcomes_[pendingProtection_->key] = std::move(prior);
    }
    pendingProtection_.reset(); sitesDraft_.reset(); appsDraft_.reset();
    trimProtectionHistory();
    if (revision_ != (std::numeric_limits<quint64>::max)()) ++revision_;
}
} // namespace devour::client_runtime
