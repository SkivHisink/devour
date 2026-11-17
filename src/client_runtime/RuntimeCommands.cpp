#include "client_runtime/RuntimeCommands.h"
#include "client_runtime/RuntimeAccountCommands.h"
#include "client_runtime/RuntimePolicyCommands.h"
#include "client_runtime/RuntimePresentationCommands.h"
#include "client_runtime/RuntimeLogReader.h"
#include "client_runtime/RuntimeLanguagePreferences.h"
#include "client_runtime/ClientOrchestrator.h"
#include "client_runtime/RuntimePresentationView.h"
#include "agent/ProtocolDescriptor.h"
#include "control/CommandCatalog.h"
#include <QCryptographicHash>
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSettings>
#include <QSet>
#include <QThread>
#include <QUuid>
#include <algorithm>
#include <limits>
#include <stdexcept>
#include <vector>
namespace devour::client_runtime {
namespace {
using Status=RuntimeCommandStatus;
RuntimeCommandResult failure(Status status,const char* reason,const char* source="src/client_runtime/RuntimeCommands.cpp")
{ return {status,QString::fromLatin1(reason),QString::fromLatin1(source)}; }
RuntimeCommandResult stateFailure(RuntimeStateError error)
{
    switch(error) {
    case RuntimeStateError::StaleRevision:case RuntimeStateError::Conflict:return failure(Status::StaleRevision,"revision_conflict");
    case RuntimeStateError::NotFound:return failure(Status::NotFound,"operation_not_found");
    case RuntimeStateError::Revoked:return failure(Status::Superseded,"operation_revoked");
    case RuntimeStateError::ParameterMismatch:return failure(Status::Rejected,"parameter_mismatch");
    case RuntimeStateError::InvalidRequest:return failure(Status::InvalidRequest,"invalid_runtime_request");
    case RuntimeStateError::AdmissionDenied:return failure(Status::Rejected,"owner_admission_denied");
    case RuntimeStateError::LedgerFull:return failure(Status::Busy,"operation_ledger_full");
    case RuntimeStateError::InvalidTransition:return failure(Status::Rejected,"runtime_transition_refused");
    case RuntimeStateError::ReceiptMismatch:return failure(Status::OutcomeUnknown,"exact_receipt_mismatch");
    default:return failure(Status::OutcomeUnknown,"protected_state_unavailable");
    }
}
bool connectionCommand(const QString& command)
{ return command=="connect" || command=="reconnect" || command=="entry.select" || command=="protocol.select"; }
QByteArray commandBinding(const RuntimeCommandRequest& request)
{
    QCryptographicHash digest(QCryptographicHash::Sha256);
    const auto add=[&](const QByteArray& value) {digest.addData(QByteArray::number(value.size()));digest.addData(":");digest.addData(value);};
    add(request.command.toUtf8());add(QJsonDocument(request.parameters).toJson(QJsonDocument::Compact));
    add(request.privateInput);return digest.result().toHex();
}
}
struct RuntimeCommands::Preferences {
    QSettings settings;
    RuntimeLanguagePreferences language;
    explicit Preferences(TicketSource tickets):language(settings,[tickets](const auto& work) { return tickets && tickets().run(work); }) {}
};
RuntimeCommands::RuntimeCommands(app::ClientOrchestrator& runtime,TicketSource tickets,ReceiptSource receipts,RuntimeCommandServices services)
    :runtime_(runtime),tickets_(std::move(tickets)),receipts_(std::move(receipts)),services_(services)
{
    if(!tickets_ || QThread::currentThread()!=runtime_.thread() || !tickets_().run([]{}))
        throw std::logic_error("runtime_workflow_admission_required");
    const TicketSource effectiveTickets=[this] {return currentTicket();};
    accounts_=std::make_unique<RuntimeAccountCommands>(runtime_,effectiveTickets);
    policy_=std::make_unique<RuntimePolicyCommands>(runtime_,services_.split,effectiveTickets);
    if(!services_.language) {preferences_=std::make_unique<Preferences>(effectiveTickets);services_.language=&preferences_->language;}
    presentation_=std::make_unique<RuntimePresentationCommands>(RuntimePresentationServices{&runtime_,
        qobject_cast<app::LocalNetworkController*>(runtime_.localNetworkController()),
        qobject_cast<app::DiagnosticsController*>(runtime_.diagnosticsController()),services_.language,effectiveTickets});
    logs_=std::make_unique<RuntimeLogReader>();
    callbackContext_=std::make_unique<QObject>();
    const auto guarded=QPointer<QObject>(callbackContext_.get());
    runtime_.setRuntimeCommandCallbacks(this,[this,guarded] {if(guarded)QMetaObject::invokeMethod(guarded,[this] {advancePending();},Qt::QueuedConnection);},
        [this,guarded] {if(guarded)revokePending();});
    lifecycleChanged_=QObject::connect(&runtime_,&app::ClientOrchestrator::clientLifecycleChanged,callbackContext_.get(),[this] {advancePending();},Qt::QueuedConnection);
    const auto advance=[this] {advancePending();};
    QObject::connect(&runtime_,&app::ClientOrchestrator::connectionChanged,callbackContext_.get(),advance,Qt::QueuedConnection);
    QObject::connect(&runtime_,&app::ClientOrchestrator::openVpnLanChanged,callbackContext_.get(),advance,Qt::QueuedConnection);
    if(auto* protection=qobject_cast<app::ProtectionController*>(runtime_.protectionController()))
        QObject::connect(protection,&app::ProtectionController::changed,callbackContext_.get(),advance,Qt::QueuedConnection);
    if(auto* rooms=qobject_cast<app::LocalNetworkController*>(runtime_.localNetworkController()))
        QObject::connect(rooms,&app::LocalNetworkController::changed,callbackContext_.get(),advance,Qt::QueuedConnection);
    if(auto* diagnostics=qobject_cast<app::DiagnosticsController*>(runtime_.diagnosticsController()))
        QObject::connect(diagnostics,&app::DiagnosticsController::changed,callbackContext_.get(),advance,Qt::QueuedConnection);
}
RuntimeCommands::~RuntimeCommands()
{ stageEpoch_->fetch_add(1U);runtime_.clearRuntimeCommandCallbacks(this);callbackContext_.reset(); }
bool RuntimeCommands::supports(const QString& command)
{
    return command=="activate" || command=="recover" || (command=="profile.import" || command=="profile.operator") || command=="language" ||
        command.startsWith("account.") || command.startsWith("keys.") || connectionCommand(command) ||
        command=="entries" || command=="exits" || command=="protocols" || command=="exit.select" ||
        command.startsWith("protection.") || command.startsWith("split.") || command.startsWith("lan.") ||
        command.startsWith("local-networks.") || command=="local-networks.list" || command=="logs" || command=="logs.export" ||
        command=="diagnostics" || command.startsWith("diagnostics.");
}
QJsonObject RuntimeCommands::snapshot() const
{
    if(QThread::currentThread()!=runtime_.thread() || !tickets_().run([]{})) return {};
    return {{"accounts",accounts_->snapshot()},{"policy",policy_->snapshot()},{"presentation",presentation_->snapshot()}};
}
QByteArray RuntimeCommands::effectBinding(const RuntimeCommandRequest& request) const
{
    QJsonObject current;
    if(request.command.startsWith("account.") || request.command.startsWith("keys.") || request.command.startsWith("profile.") || request.command=="activate" || request.command=="recover") current=accounts_->snapshot();
    else if(request.command.startsWith("protection.") || request.command.startsWith("split.")) current=policy_->snapshot();
    else current=presentation_->snapshot();
    QJsonObject binding{{"command_digest",QString::fromLatin1(commandBinding(request))},{"operation_id",request.operationId},
        {"revision",QString::number(request.expectedRevision)},{"peer",request.peerBinding},
        {"owner",QString::number(activeTicket_?activeTicket_->epoch():tickets_().epoch())},{"epoch",QString::number(epoch_)},{"effect",current}};
    return QCryptographicHash::hash(QJsonDocument(binding).toJson(QJsonDocument::Compact),QCryptographicHash::Sha256);
}
RuntimeCommandResult RuntimeCommands::execute(RuntimeCommandRequest request)
{
    struct Clear {QByteArray& value;~Clear(){value.fill('\0');value.clear();}} clear{request.privateInput};
    if(QThread::currentThread()!=runtime_.thread())return failure(Status::Rejected,"wrong_runtime_thread");
    RuntimeCommandResult result=failure(Status::Rejected,"owner_admission_denied");
    const auto ticket=request.admissionTicket ? *request.admissionTicket : tickets_();
    const auto previousTicket=activeTicket_;activeTicket_=ticket;
    struct RestoreTicket {std::optional<RuntimeMutationTicket>& target;std::optional<RuntimeMutationTicket> previous;~RestoreTicket(){target=previous;}} restoreTicket{activeTicket_,previousTicket};
    const bool admitted=ticket.run([&] {
        const auto* descriptor=control::findCommand(request.command);
        if(!descriptor || !supports(request.command) || !control::validateCommandParameters(*descriptor,request.parameters)) {
            result=failure(Status::InvalidRequest,"invalid_workflow_request");return;
        }
        const auto state=runtime_.runtimeQuery({});
        if(state.error!=RuntimeStateError::None && state.error!=RuntimeStateError::NotFound) {result=stateFailure(state.error);return;}
        if(!ticket.run([]{})) {result=failure(Status::Rejected,"captured_owner_revoked");return;}
        // Retain only results still represented by the bounded durable ledger.
        std::erase_if(records_,[&](const auto& row) {return !findRuntimeOperation(state.state,row.first.toStdString());});
        const bool mutation=descriptor->effect==control::CommandEffect::Mutation;
        if(mutation && !descriptor->confirmationRequired) {
            const auto retained=records_.find(request.operationId);
            if(retained!=records_.end()) {
                if(retained->second.command!=request.command || retained->second.binding!=commandBinding(request))
                    result=failure(Status::Rejected,"parameter_mismatch");
                else result=query(request.operationId);
                return;
            }
        }
        if((mutation || descriptor->confirmationRequired) && request.expectedRevision!=state.state.revision) {
            result=failure(Status::StaleRevision,"revision_conflict");return;
        }
        std::optional<QByteArray> approvedEffect;
        const auto now=QDateTime::currentMSecsSinceEpoch();
        if(request.deadlineUnixMs && request.deadlineUnixMs<=now) {result=failure(Status::Rejected,"deadline_expired");return;}
        std::erase_if(confirmations_,[&](const auto& row){return row.second.expires<=now;});
        if(descriptor->confirmationRequired) {
            if(request.confirmationReview) {
                if(!request.confirmationToken.isEmpty() || request.peerBinding.isEmpty()) {result=failure(Status::Rejected,"invalid_confirmation_review");return;}
                if(confirmations_.size()>=64U) {result=failure(Status::Busy,"confirmation_budget_full");return;}
                const auto token=QUuid::createUuid().toString(QUuid::WithoutBraces);
                const auto binding=effectBinding(request);
                if(!ticket.run([]{})) {result=failure(Status::Rejected,"captured_owner_revoked");return;}
                confirmations_.emplace(token,Confirmation{binding,std::min(now+30000,request.deadlineUnixMs?request.deadlineUnixMs:now+30000)});
                result={Status::ConfirmationRequired,"review_exact_effect","src/client_runtime/RuntimeCommands.cpp::effectBinding",state.state.revision,
                    {{"confirmation_token",token},{"effect",request.command},{"target",request.parameters},{"expected_revision",QString::number(request.expectedRevision)}}};return;
            }
            if(request.confirmationToken.isEmpty()) {result=failure(Status::ConfirmationRequired,"explicit_confirmation_required");return;}
            const auto found=confirmations_.find(request.confirmationToken);
            if(found==confirmations_.end()) {result=failure(Status::Rejected,"confirmation_unknown_or_consumed");return;}
            const auto confirmation=found->second;confirmations_.erase(found);
            if(confirmation.expires<=now || confirmation.binding!=effectBinding(request)) {result=failure(Status::Rejected,"confirmation_effect_changed");return;}
            approvedEffect=confirmation.binding;
        } else if(request.confirmationReview || !request.confirmationToken.isEmpty()) {result=failure(Status::Rejected,"unexpected_confirmation");return;}
        const auto binding=commandBinding(request);
        if(mutation && request.operationId.isEmpty()) {result=failure(Status::InvalidRequest,"operation_id_required");return;}
        if(mutation) {
            const auto old=records_.find(request.operationId);
            if(old!=records_.end()) {
                if(old->second.binding!=binding || old->second.command!=request.command) {result=failure(Status::Rejected,"parameter_mismatch");return;}
                result=query(request.operationId);return;
            }
        }
        if(connectionCommand(request.command) && !request.parameters.contains("exit_id")) {
            result=route(request);
            if(result.accepted() || result.status==Status::OutcomeUnknown)
                records_.emplace(request.operationId,Record{request.command,binding,result,{},{},{},{},ticket});
            return;
        }
        std::optional<RuntimeOperationToken> token;
        if(mutation) {
            auto begun=runtime_.runtimeBeginWorkflow(ticket,request.operationId.toStdString(),request.expectedRevision,binding.toStdString());
            if(!begun.accepted()) {result=stateFailure(begun.error);return;}
            if(begun.replayed) {result=failure(Status::OutcomeUnknown,"retained_workflow_not_reexecuted","src/client_runtime/OperationAdmission.cpp::beginWorkflow");return;}
            token=begun.operation->token;
            records_.emplace(request.operationId,Record{request.command,binding,failure(Status::Pending,"backend_dispatch_pending"),token,{},{},{},ticket});
        }
        if(!ticket.run([]{})) {result=failure(Status::OutcomeUnknown,"captured_owner_revoked_before_effect");return;}
        if(approvedEffect && *approvedEffect!=effectBinding(request)) {
            result=failure(Status::Rejected,"confirmation_effect_changed_during_admission");
            if(token) {
                const auto settled=runtime_.runtimeFinishWorkflow(ticket,*token,RuntimeOperationPhase::Failed);
                if(!settled.accepted())result=stateFailure(settled.error);
                auto& record=records_.at(request.operationId);record.result=result;record.token.reset();
            }
            return;
        }
        if(!ticket.run([]{})) {result=failure(Status::OutcomeUnknown,"captured_owner_revoked_before_effect");return;}
        const auto capturedEpoch=epoch_;
        const auto previousOrigin=runtime_.runtimeWorkflowOrigin_;
        const auto previousWorkflowTicket=runtime_.runtimeWorkflowTicket_;
        runtime_.setRuntimeWorkflowOrigin(token,ticket);dispatchingOperation_=request.operationId;
        try {result=backend(request);}catch(...) {result=failure(Status::OutcomeUnknown,"backend_exception");}
        runtime_.setRuntimeWorkflowOrigin(previousOrigin,previousWorkflowTicket);dispatchingOperation_.clear();
        if(!ticket.run([]{}))result=failure(Status::OutcomeUnknown,"captured_owner_revoked_after_effect");
        if(capturedEpoch!=epoch_)result=failure(Status::Superseded,"stop_superseded_workflow");
        if(token && result.status!=Status::Pending) {
            const auto phase=result.status==Status::Completed?RuntimeOperationPhase::Succeeded:
                result.status==Status::OutcomeUnknown?RuntimeOperationPhase::OutcomeUnknown:RuntimeOperationPhase::Failed;
            const auto finished=runtime_.runtimeFinishWorkflow(ticket,*token,phase);
            if(!finished.accepted())result=stateFailure(finished.error);
            records_.at(request.operationId).token.reset();
        }
        if((request.command=="logs.export" || request.command=="diagnostics.export") && result.status==Status::Completed && result.payload.value("text").isString()) {
            result.status=Status::Pending;result.reason="frontend_export_destination_pending";
        }
        if(mutation) {auto& retained=records_.at(request.operationId);retained.result=result;retained.parameters=request.parameters;retained.completionPayload=result.payload;}
    });
    return admitted?result:failure(Status::Rejected,"owner_admission_denied");
}
RuntimeCommandResult RuntimeCommands::backend(RuntimeCommandRequest& request)
{
    const auto& command=request.command;
    if(command=="activate" || command=="recover" || (command=="profile.import" || command=="profile.operator") || command.startsWith("account.") || command.startsWith("keys.")) {
        if(command=="keys.select")if(auto* pool=qobject_cast<RuntimeKeyPool*>(runtime_.keyPool())) {
            const auto epoch=stageEpoch_->load();const auto ticket=currentTicket();const auto gate=stageEpoch_;
            pool->setRuntimeStageAdmission([gate,epoch,ticket](const auto& boundary) {
                if(gate->load()!=epoch)return false;
                return ticket.run([&] {if(gate->load()==epoch)boundary();}) && gate->load()==epoch;
            });
        }
        return accounts_->execute(command,request.parameters,request.privateInput);
    }
    if(command.startsWith("protection.") || command.startsWith("split."))return policy_->execute(command,request.parameters);
    if(command=="logs" || command=="logs.export")return presentation_->execute(command,request.parameters);
    if(command=="exit.select" || command=="entries" || command=="exits" || command=="protocols")return route(request);
    if(command=="connect" && request.parameters.contains("exit_id")) {
        auto exitRequest=request;exitRequest.command="exit.select";
        return route(exitRequest);
    }
    return presentation_->execute(command,request.parameters,request.privateInput);
}
RuntimeCommandResult RuntimeCommands::route(RuntimeCommandRequest& request)
{
    const app::RuntimePresentationView view(runtime_);
    if(request.command=="entries") {
        QJsonArray rows;
        const auto& choices=runtime_.poolSourceActive_?runtime_.candidates_:runtime_.clientLifecycle_->connectionCandidates();
        for(const auto& choice:choices) rows.append(QJsonObject{{"id",QString::fromStdString(choice.id)},
            {"entry_code",QString::fromStdString(choice.entryCode)},
            {"protocol",QString::fromStdString(choice.protocol)}});
        return {Status::Completed,"snapshot","app/ClientLifecycleController.h::connectionCandidates",0,{{"entries",rows}}};
    }
    if(request.command=="exits")return {Status::Completed,"snapshot","src/client_runtime/RuntimePresentationView.cpp::exits",0,QJsonObject::fromVariantMap(view.exits())};
    if(request.command=="protocols") {
        QJsonArray rows;QSet<QString> seen;
        const auto& choices=runtime_.poolSourceActive_?runtime_.candidates_:runtime_.clientLifecycle_->connectionCandidates();
        for(const auto& choice:choices) {
            const auto* descriptor=agent::findProtocolDescriptor(choice.protocol);
            const auto code=QString::fromStdString(descriptor?std::string(descriptor->publicCatalogCode):choice.protocol);
            if(!seen.contains(code)) {seen.insert(code);rows.append(code);}
        }
        return {Status::Completed,"snapshot","src/client_runtime/ClientOrchestrator.cpp::clientCatalogProtocols",0,{{"protocols",rows}}};
    }
    if(request.command=="exit.select") {
        const auto before=runtime_.clientLifecycle_->exitIntentObservation();
        runtime_.runtimeSelectionMutation_=true;runtime_.selectExit(request.parameters.value("exit_id").toString());
        runtime_.runtimeSelectionMutation_=false;
        const auto after=runtime_.clientLifecycle_->exitIntentObservation();
        if(after.sequence==before.sequence)return failure(Status::Rejected,"exit_selection_not_admitted","app/ClientLifecycleController.cpp::selectExit");
        return {Status::Pending,"awaiting_exact_exit_intent","app/ClientLifecycleController.cpp::selectExit",after.sequence,
            {{"intent_sequence",QString::number(after.sequence)},{"requested_exit",after.requestedCode},
             {"account_generation",QString::number(after.accountGeneration)}}};
    }
    const auto loaded=runtime_.runtimeQuery({});
    if(loaded.error!=RuntimeStateError::None && loaded.error!=RuntimeStateError::NotFound)return stateFailure(loaded.error);
    const auto currentBinding=runtime_.runtimeConnectionBinding();
    const auto& candidates=runtime_.poolSourceActive_?runtime_.candidates_:runtime_.clientLifecycle_->connectionCandidates();
    if(!currentBinding || candidates.empty())return failure(Status::Unavailable,"connection_profile_unavailable","app/ClientLifecycleController.h::connectionCandidates");
    auto binding=loaded.state.desired.connected && runtime_.runtimeBindingMatches(loaded.state.desired.binding)?loaded.state.desired.binding:*currentBinding;
    QString selected=request.parameters.value("entry_id").toString();
    if(!selected.isEmpty()) {
        const auto candidate=std::ranges::find_if(candidates,[&](const auto& item){return QString::fromStdString(item.id)==selected || QString::fromStdString(item.entryCode)==selected;});
        if(candidate==candidates.end())return failure(Status::NotFound,"entry_not_in_current_profile");
        binding.route=candidate->id;
    }
    if(request.parameters.contains("protocol")) {
        const auto protocol=request.parameters.value("protocol").toString().trimmed().toLower().toStdString();
        if(protocol=="auto")binding.protocol="auto";
        else {
            const auto candidate=std::ranges::find_if(candidates,[&](const auto& item){const auto* descriptor=agent::findProtocolDescriptor(item.protocol);return item.protocol==protocol || (descriptor && descriptor->publicCatalogCode==protocol);});
            if(candidate==candidates.end())return failure(Status::Rejected,"protocol_not_in_current_profile");
            binding.protocol=candidate->protocol;
        }
    }
    if(std::ranges::none_of(candidates,[&](const auto& item){return (binding.route=="auto" || item.id==binding.route) && (binding.protocol=="auto" || item.protocol==binding.protocol);}))
        return failure(Status::Rejected,"route_protocol_pair_unavailable");
    if(request.parameters.contains("exit_id"))return failure(Status::Unavailable,"combined_exit_connect_requires_separate_exact_exit_commit","app/ClientLifecycleController.cpp::selectExit");
    QJsonObject parameters{{"entry_id",QString::fromStdString(binding.route)},{"protocol",QString::fromStdString(binding.protocol)}};
    const auto receipt=receipts_?receipts_(request.operationId.toStdString(),parameters):std::nullopt;
    if(!receipt)return failure(Status::Unavailable,"authenticated_start_receipt_unavailable","runtime/main.cpp::prepareStartReceipt");
    if(receipt->binding.accountId!=binding.accountId || receipt->binding.profileId!=binding.profileId || receipt->binding.deviceId!=binding.deviceId ||
        receipt->binding.manifestVersion!=binding.manifestVersion ||
        (binding.route=="auto" ? receipt->binding.route!=receipt->selectionId : receipt->binding.route!=binding.route) ||
        (binding.protocol!="auto" && receipt->binding.protocol!=binding.protocol))
        return failure(Status::Rejected,"prepared_selection_mismatch");
    if(!currentTicket().run([]{}))return failure(Status::Rejected,"captured_owner_revoked_before_start");
    const auto accepted=runtime_.runtimeStart({request.operationId.toStdString(),request.expectedRevision,receipt->binding,receipt,{},request.parentWorkflow},currentTicket());
    if(!accepted.accepted())return stateFailure(accepted.error);
    const auto& operation=*accepted.operation;
    if(operation.phase==RuntimeOperationPhase::Succeeded && operation.receipt && operation.token.expectedReceipt==operation.receipt)
        return {Status::Completed,"exact_intent_receipt","src/client_runtime/ClientOrchestratorRuntimeIntent.cpp::runtimeStart",accepted.state.revision};
    return {operation.phase==RuntimeOperationPhase::OutcomeUnknown?Status::OutcomeUnknown:Status::Pending,
        "awaiting_exact_intent_receipt","src/client_runtime/ClientOrchestratorRuntimeIntent.cpp::runtimeStart",accepted.state.revision};
}
void RuntimeCommands::settleRecord(Record& record,const RuntimeMutationTicket&)
{
    if(!record.token || record.result.status==Status::Pending || record.result.status==Status::OutcomeUnknown)return;
    const auto settled=runtime_.runtimeFinishWorkflow(record.admissionTicket,*record.token,
        record.result.status==Status::Completed?RuntimeOperationPhase::Succeeded:RuntimeOperationPhase::Failed);
    if(!settled.accepted())record.result=stateFailure(settled.error);
    record.token.reset();
}
void RuntimeCommands::advancePending()
{
    if(advancing_ || QThread::currentThread()!=runtime_.thread())return;
    const auto ticket=tickets_();if(!ticket.run([]{}))return;
    const auto previous=activeTicket_;activeTicket_=ticket;advancing_=true;
    struct Reset {RuntimeCommands& self;std::optional<RuntimeMutationTicket> previous;~Reset(){self.activeTicket_=previous;self.advancing_=false;}} reset{*this,previous};
    (void)ticket.run([&] {
        std::vector<QString> ids;for(const auto& [id,row]:records_)if(row.result.status==Status::Pending)ids.push_back(id);
        for(const auto& id:ids) {
            auto& record=records_.at(id);
            const auto ticket=record.admissionTicket;
            if(!ticket.run([]{})) {record.result=failure(Status::Superseded,"captured_owner_revoked");continue;}
            const auto previousTicket=activeTicket_;activeTicket_=ticket;
            struct Restore {std::optional<RuntimeMutationTicket>& target;std::optional<RuntimeMutationTicket> previous;~Restore(){target=previous;}} restore{activeTicket_,previousTicket};
            struct Settle {RuntimeCommands& self;Record& record;const RuntimeMutationTicket& ticket;~Settle(){self.settleRecord(record,ticket);}} settle{*this,record,ticket};
            if(!ticket.run([]{}))continue;
            const bool pool=record.command=="keys.select";
            const bool exitConnect=record.command=="connect" && record.parameters.contains("exit_id");
            if(!record.childOperation.isEmpty() || (!pool && !exitConnect)) {record.result=query(id);continue;}
            if(!record.token)continue;
            auto ready=pool?accounts_->completion(record.completionPayload.value("completion_scope").toObject()):record.result;
            if(pool && (ready.status!=Status::Pending || ready.reason!="exact_connection_receipt_required")) {
                if(ready.status!=Status::Pending)record.result=ready;
                continue;
            }
            if(exitConnect) {
                const auto observed=runtime_.clientLifecycle_->exitIntentObservation();
                if(observed.sequence!=record.result.revision || observed.accountGeneration!=record.completionPayload.value("account_generation").toString().toULongLong())
                    ready=failure(Status::Superseded,"exit_intent_superseded");
                else if(observed.pending)continue;
                else if(!observed.succeeded)ready={Status::Rejected,observed.reason,"app/ClientLifecycleController.cpp::selectExit"};
                else ready={Status::Completed,"exact_exit_committed","app/ClientLifecycleController.cpp::selectExit"};
                if(ready.status!=Status::Completed) {record.result=ready;continue;}
            }
            const auto state=runtime_.runtimeQuery(id.toStdString());
            if(!state.accepted() || state.operation->phase!=RuntimeOperationPhase::Queued || state.operation->token!=*record.token) {
                record.result=failure(Status::Superseded,"parent_workflow_revoked");continue;
            }
            RuntimeCommandRequest child;
            child.command="connect";child.operationId="workflow-connect-"+QString::fromLatin1(QCryptographicHash::hash(id.toUtf8(),QCryptographicHash::Sha256).toHex().left(40));
            child.expectedRevision=state.state.revision;child.parentWorkflow=record.token;child.parameters=record.parameters;child.parameters.remove("exit_id");
            if(pool) {
                const auto binding=runtime_.runtimeConnectionBinding();
                if(!binding) {record.result=failure(Status::OutcomeUnknown,"staged_pool_binding_missing");continue;}
                child.parameters={{"entry_id",QString::fromStdString(binding->route)},{"protocol",QString::fromStdString(binding->protocol)}};
            }
            auto started=route(child);
            if(started.accepted() || started.status==Status::OutcomeUnknown)record.childOperation=child.operationId;
            record.result=std::move(started);
            if(record.result.status!=Status::Pending && record.result.status!=Status::OutcomeUnknown) {
                const auto settled=runtime_.runtimeFinishWorkflow(record.admissionTicket,*record.token,record.result.status==Status::Completed?RuntimeOperationPhase::Succeeded:RuntimeOperationPhase::Failed);
                if(!settled.accepted())record.result=stateFailure(settled.error);record.token.reset();
            }
        }
    });
}
RuntimeCommandResult RuntimeCommands::query(const QString& id)
{
    if(QThread::currentThread()!=runtime_.thread())return failure(Status::Rejected,"wrong_runtime_thread");
    const auto ticket=currentTicket();
    if(!ticket.run([]{}))return failure(Status::Rejected,"owner_admission_denied");
    const auto loaded=runtime_.runtimeQuery(id.toStdString());
    if(!ticket.run([]{}))return failure(Status::Rejected,"captured_owner_revoked");
    if(!loaded.accepted())return stateFailure(loaded.error);
    auto found=records_.find(id);
    if(found==records_.end())return failure(Status::OutcomeUnknown,"workflow_result_not_reconstructed","src/client_runtime/OperationAdmission.cpp::recover");
    auto& record=found->second;
    const auto& operation=*loaded.operation;
    if(operation.phase==RuntimeOperationPhase::Revoked)return failure(Status::Superseded,"exact_intent_revoked");
    // A failed or explicitly unknown publication cannot be upgraded by a later
    // service observation after its exact publication token has been retired.
    if(operation.token.kind==RuntimeOperationKind::Workflow && !record.token && record.result.status==Status::OutcomeUnknown)return record.result;
    if(record.command=="diagnostics.export" && record.result.payload.value("text").isString())return record.result;
    if(record.result.status!=Status::Pending && record.result.status!=Status::OutcomeUnknown) {settleRecord(record,ticket);return record.result;}
    if(!record.admissionTicket.run([]{}))return failure(Status::Superseded,"captured_owner_revoked");
    const auto previousTicket=activeTicket_;activeTicket_=record.admissionTicket;
    struct Restore {std::optional<RuntimeMutationTicket>& target;std::optional<RuntimeMutationTicket> previous;~Restore(){target=previous;}} restore{activeTicket_,previousTicket};
    std::optional<RuntimeOperationRecord> child;
    if(!record.childOperation.isEmpty()) {
        const auto observed=runtime_.runtimeQuery(record.childOperation.toStdString());
        if(!ticket.run([]{}))return failure(Status::Rejected,"captured_owner_revoked");
        if(!observed.accepted())return stateFailure(observed.error);child=observed.operation;
    }
    if(operation.token.kind==RuntimeOperationKind::Start || child) {
        const auto& exact=child?*child:operation;
        if(exact.phase==RuntimeOperationPhase::Succeeded && exact.receipt && exact.token.expectedReceipt==exact.receipt)
            record.result={Status::Completed,"exact_intent_receipt","src/client_runtime/ClientOrchestratorRuntimeIntent.cpp::nativeAfter",loaded.state.revision};
        else if(exact.phase==RuntimeOperationPhase::Revoked)record.result=failure(Status::Superseded,"exact_intent_revoked");
        else if(exact.phase==RuntimeOperationPhase::Failed)record.result=failure(Status::Rejected,"exact_intent_failed");
        else if(exact.phase==RuntimeOperationPhase::OutcomeUnknown)record.result=failure(Status::OutcomeUnknown,"exact_intent_outcome_unknown");
    } else if(record.command.startsWith("protection."))record.result=policy_->completion(record.completionPayload.value("policy_operation_id").toString());
    else if(record.command=="exit.select") {
        const auto observation=runtime_.clientLifecycle_->exitIntentObservation();
        if(observation.sequence!=record.result.revision || observation.accountGeneration!=record.completionPayload.value("account_generation").toString().toULongLong())
            record.result=failure(Status::Superseded,"exit_intent_superseded");
        else if(!observation.pending)record.result={observation.succeeded?Status::Completed:Status::Rejected,
            observation.succeeded?QStringLiteral("exact_exit_committed"):observation.reason,"app/ClientLifecycleController.cpp::selectExit",observation.sequence};
    } else if(record.command=="activate" || record.command=="recover" || record.command=="profile.import" ||
        record.command.startsWith("account.") || record.command=="keys.select")
        record.result=accounts_->completion(record.completionPayload.value("completion_scope").toObject());
    else if(record.command.startsWith("local-networks.") || record.command.startsWith("diagnostics")) {
        auto pending=record.result;pending.payload=record.completionPayload;
        record.result=presentation_->completion(record.command,record.parameters,pending);
    }
    const bool preparedExport=record.command=="diagnostics.export" && record.result.status==Status::Completed && record.result.payload.value("text").isString();
    if(!record.admissionTicket.run([]{}))return failure(Status::OutcomeUnknown,"captured_owner_revoked_before_publication");
    if(record.token && record.result.status!=Status::Pending && record.result.status!=Status::OutcomeUnknown) {
        const auto finished=runtime_.runtimeFinishWorkflow(record.admissionTicket,*record.token,record.result.status==Status::Completed?RuntimeOperationPhase::Succeeded:RuntimeOperationPhase::Failed);
        if(!finished.accepted())record.result=stateFailure(finished.error);record.token.reset();
    }
    if(preparedExport && record.result.status==Status::Completed) {record.result.status=Status::Pending;record.result.reason="frontend_export_destination_pending";}
    return record.result;
}
bool RuntimeCommands::handlesOperation(const QString& id) const
{
    if(records_.contains(id))return true;
    const auto loaded=runtime_.runtimeQuery(id.toStdString());
    return loaded.operation && loaded.operation->token.kind==RuntimeOperationKind::Workflow;
}
void RuntimeCommands::projectSnapshot(control::ClientSnapshot& out) const
{
    using namespace control;
    if(QThread::currentThread()!=runtime_.thread() || !tickets_().run([]{}))return;
    // Broker vocabulary remains dispatchable so callers receive the concrete
    // typed reason, while metadata truthfully marks absent current backends.
    for(auto& capability:out.capabilities) if(capability.capability==Capability::PhysicalLan || capability.capability==Capability::KeyExport) {
        capability.available=false;capability.reason=CapabilityReason::NotImplemented;
    }
    if (services_.language) {
        const auto language = services_.language->snapshot();
        out.languageAvailable = language.available;
        out.language = language.language;
        out.languageRevision = language.revision;
    }
    const auto metadata=accounts_->snapshot();
    for(const auto value:metadata.value("accounts").toArray()) {
        const auto row=value.toObject();out.accounts.append({row.value("account_id").toString(),row.value("title").toString(),row.value("active").toBool()});
    }
    for(const auto value:metadata.value("keys").toArray()) {
        const auto row=value.toObject();out.keys.append({row.value("key_id").toString(),row.value("label").toString(),row.value("selected").toBool()});
    }
    const auto loaded=runtime_.runtimeQuery({});
    const auto& choices=runtime_.poolSourceActive_?runtime_.candidates_:runtime_.clientLifecycle_->connectionCandidates();
    QSet<QString> seenProtocols;
    for(const auto& choice:choices) {
        const bool selected=loaded.state.desired.connected && loaded.state.desired.binding.route==choice.id;
        out.entries.append({QString::fromStdString(choice.id),QString::fromStdString(choice.entryCode),selected,!runtime_.stopping(),
            runtime_.stopping()?CapabilityReason::PolicyDenied:CapabilityReason::None});
        const auto* descriptor=agent::findProtocolDescriptor(choice.protocol);
        const auto protocol=QString::fromStdString(descriptor?std::string(descriptor->publicCatalogCode):choice.protocol);
        if(!seenProtocols.contains(protocol)) {
            seenProtocols.insert(protocol);
            out.protocols.append({protocol,protocol,loaded.state.desired.connected && loaded.state.desired.binding.protocol==choice.protocol,true,CapabilityReason::None});
        }
    }
    const auto exits=app::RuntimePresentationView(runtime_).exits();
    for(const auto value:exits.value("options").toList()) {
        const auto row=value.toMap();const auto id=row.value("code").toString();const bool available=!row.value("locked").toBool();
        out.exits.append({id,row.value("label").toString(),id==exits.value("current").toString(),available,
            available?CapabilityReason::None:CapabilityReason::PolicyDenied});
    }
    if(const auto* protection=qobject_cast<app::ProtectionController*>(runtime_.protectionController())) {
        const auto mode=protection->mode();
        out.protectionMode=mode=="normal"?ProtectionMode::Normal:mode=="strict"?ProtectionMode::Strict:
            (mode=="no_blocking" || mode=="no-blocking")?ProtectionMode::NoBlocking:ProtectionMode::Unknown;
        const auto observation=protection->currentObservation();
        if(observation==agent::ProtectionObservation::Protected)out.protectionActive=true;
        else if(observation==agent::ProtectionObservation::Open || observation==agent::ProtectionObservation::Absent)out.protectionActive=false;
    }
    for(const auto& [id,record]:records_)if(record.token) {
        const auto status=record.result.status;
        out.pendingOperations.append({id,record.command,status==Status::Completed?QStringLiteral("completed"):
            status==Status::Pending?QStringLiteral("running"):status==Status::OutcomeUnknown?QStringLiteral("outcome_unknown"):
            status==Status::Superseded?QStringLiteral("cancel_acknowledged"):QStringLiteral("failed")});
    }
}
void RuntimeCommands::revokePending()
{
    stageEpoch_->fetch_add(1U);++epoch_;confirmations_.clear();
    if(policy_)policy_->revokePending();
    for(auto& [id,record]:records_)if(record.result.status==Status::Pending)record.result=failure(Status::Superseded,"ordinary_stop_wins");
}
} // namespace devour::client_runtime
