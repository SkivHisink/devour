#include "tui/RuntimeBridge.h"
#include "cli/ExportOutput.h"
#include "cli/JsonOutput.h"
#include "control/CommandCatalog.h"
#include <QCoreApplication>
#include <QJsonDocument>
#include <QJsonArray>
#include <QMetaObject>
#include <QSet>
#include <QUuid>
#include <atomic>
#include <deque>
#include <limits>

namespace devour::tui {
using namespace control;
namespace {
QString newOperation() { return QUuid::createUuid().toString(QUuid::WithoutBraces); }
DispatchResult failure(const QString& code,const QString& operation={})
{ DispatchResult out;out.errorCode=code;out.operationId=operation;return out; }
DispatchResult resultFor(const QJsonObject& response)
{
    DispatchResult out;
    out.envelope=cli::canonicalOutput(response);
    out.operationId=out.envelope.value("operation_id").toString();
    out.ok=out.envelope.value("ok").toBool();
    if(!out.ok)out.errorCode=out.envelope.value("error_code").toString("invalid_envelope");
    if(out.envelope.contains("workflow")) {
        const auto flow=out.envelope.value("workflow").toObject();
        out.operationState=flow.value("status").toString();
        out.ok=out.operationState=="completed" || out.operationState=="pending";
        if(!out.ok)out.errorCode=out.operationState=="stale_revision"?QStringLiteral("revision_conflict"):
            out.operationState=="outcome_unknown"?QStringLiteral("outcome_unknown"):flow.value("reason").toString(out.operationState);
    } else out.operationState=out.envelope.value("operation").toObject().value("state").toString();
    out.outcomeUnknown=out.errorCode=="outcome_unknown" || out.operationState=="outcome_unknown";
    if(out.outcomeUnknown)out.ok=false;
    return out;
}
}

struct RuntimeBridge::PendingConfirmation {
    QString command,operationId,boot;
    QJsonObject parameters;
    SensitiveInput input;
    quint64 revision{},owner{},generation{};
};

struct RuntimeBridge::Lane {
    struct Job {
        quint64 generation{};
        std::function<QJsonObject(cli::ControlClient&)> operation;
        std::function<void(RuntimeBridge&,const QJsonObject&)> complete;
    };
    struct State {
        explicit State(cli::ControlClientOptions options):client(std::move(options)) {}
        cli::ControlClient client;
        std::atomic_bool stopped{false};
        std::atomic<quint64> generation{0};
        bool followingLogs{}; // worker thread only; original held A5 log session
        std::deque<Job> jobs; // worker owned, including nested Qt event delivery
        bool running{};
    };
    // The bridge pointer is accessed only by the main-thread delivery closure.
    // A retiring worker owns no pointer to the destroyed frontend or its input.
    struct Target { RuntimeBridge* bridge{}; };
    std::shared_ptr<State> state;
    std::shared_ptr<Target> target;
    QThread* thread{};
    QObject* worker{};
    int queued{}; // main thread only, each priority/ordinary lane is bounded
    Lane(cli::ControlClientOptions options,RuntimeBridge* bridge)
        :state(std::make_shared<State>(std::move(options))),target(std::make_shared<Target>(Target{bridge})),
         thread(new QThread),worker(new QObject)
    {
        worker->moveToThread(thread);
        QObject::connect(thread,&QThread::finished,worker,&QObject::deleteLater);
        QObject::connect(thread,&QThread::finished,thread,&QObject::deleteLater);
        thread->start();
    }
    ~Lane()
    {
        target->bridge=nullptr;state->stopped=true;
        // Native exchanges are deadline bounded. Retire asynchronously so exit
        // never blocks Qt or an independent in-flight owner Stop.
        thread->quit();
    }
    void run(quint64 generation,std::function<QJsonObject(cli::ControlClient&)> operation,
        std::function<void(RuntimeBridge&,const QJsonObject&)> complete)
    {
        const auto held=state;const auto destination=target;
        QMetaObject::invokeMethod(worker,[held,destination,generation,operation=std::move(operation),complete=std::move(complete)] {
            if(held->stopped || held->generation!=generation)return;
            held->jobs.push_back(Job{generation,std::move(operation),std::move(complete)});
            if(held->running)return;
            held->running=true;
            struct Running { bool& value;~Running() {value=false;} } running{held->running};
            while(!held->jobs.empty()) {
                auto job=std::move(held->jobs.front());held->jobs.pop_front();
                if(held->stopped || held->generation!=job.generation)continue;
                QJsonObject response;
                try { response=job.operation(held->client); }
                catch(...) { response=errorEnvelope("tui-worker",ControlError::OutcomeUnknown); }
                if(held->stopped)continue;
                QMetaObject::invokeMethod(QCoreApplication::instance(),[held,destination,generation=job.generation,
                    response=std::move(response),complete=std::move(job.complete)] {
                    if(destination->bridge && !held->stopped && held->generation==generation)
                        complete(*destination->bridge,response);
                },Qt::QueuedConnection);
            }
        },Qt::QueuedConnection);
    }
};

RuntimeBridge::RuntimeBridge(cli::ControlClientOptions options,QObject* parent)
    :QObject(parent),options_(std::move(options)),ordinary_(std::make_unique<Lane>(options_,this)),stop_(std::make_unique<Lane>(options_,this))
{
    pollTimer_.setInterval(750);
    connect(&pollTimer_,&QTimer::timeout,this,[this] { poll(); });
}
RuntimeBridge::~RuntimeBridge() { changed_={};detach(); }
bool RuntimeBridge::attach()
{
    if(attached_ || attaching_)return true;
    attaching_=true;++generation_;
    ordinary_->state->generation=generation_;stop_->state->generation=generation_;
    // Reattachment never revives a previous frontend's held log or cleanup
    // session, even when attach immediately supersedes a queued detach reset.
    const auto reset=[options=options_](cli::ControlClient& client) {client=cli::ControlClient(options);return QJsonObject{};};
    const auto held=ordinary_->state;
    ordinary_->run(generation_,[reset,held](auto& client) {held->followingLogs=false;return reset(client);},[](auto&,const auto&) {});
    stop_->run(generation_,reset,[](auto&,const auto&) {});
    pollTimer_.start();resnapshot();return true;
}
void RuntimeBridge::detach()
{
    if(!pollTimer_.isActive() && !attached_ && !attaching_ && !polling_ && queuedDispatches_==0)return;
    pollTimer_.stop();attached_=attaching_=polling_=false;
    ++generation_;ordinary_->state->generation=generation_;stop_->state->generation=generation_;
    pending_.reset();queuedDispatches_=0;
    ordinary_->queued=stop_->queued=0;
    // Destroy held follow/export/captured channels on their owning workers.
    const auto reset=[options=options_](cli::ControlClient& client) {client=cli::ControlClient(options);return QJsonObject{};};
    const auto held=ordinary_->state;
    ordinary_->run(generation_,[reset,held](auto& client) {held->followingLogs=false;return reset(client);},[](auto&,const auto&) {});
    stop_->run(generation_,reset,[](auto&,const auto&) {});
}
QString RuntimeBridge::pendingCommand() const { return pending_?pending_->command:QString{}; }
QJsonObject RuntimeBridge::pendingParameters() const { return pending_?pending_->parameters:QJsonObject{}; }
quint64 RuntimeBridge::pendingRevision() const { return pending_?pending_->revision:0U; }
quint64 RuntimeBridge::snapshotAgeMilliseconds() const
{
    if(!snapshotClock_.isValid())return (std::numeric_limits<quint64>::max)();
    const auto elapsed=quint64(snapshotClock_.elapsed());
    return ageAtReceipt_>(std::numeric_limits<quint64>::max)()-elapsed?(std::numeric_limits<quint64>::max)():ageAtReceipt_+elapsed;
}
void RuntimeBridge::notify() { if(changed_)changed_(); }
bool RuntimeBridge::mutationAvailable() const
{ return attached_ && snapshot_.runtimeRunning && snapshotAgeMilliseconds()<10000U; }
void RuntimeBridge::updateSnapshot(const ClientSnapshot& next)
{
    const bool ownerChanged=next.runtimeBootId!=snapshot_.runtimeBootId || next.ownerEpoch!=snapshot_.ownerEpoch;
    if(draft_.present && (ownerChanged || next.revision!=draft_.baseRevision))draft_.conflict=true;
    if(pending_ && ownerChanged) {pending_.reset();lastError_="review_conflict";}
    if(ownerChanged) {
        payloads_.clear();payloadOrder_.clear();lastResponse_={};
        const auto held=ordinary_->state;
        ordinary_->run(generation_,[held,options=options_](auto& client) {
            held->followingLogs=false;client=cli::ControlClient(options);return QJsonObject{};
        },[](auto&,const auto&) {});
    }
    snapshot_=next;ageAtReceipt_=next.lastUpdateAgeMilliseconds.value_or(0U);snapshotClock_.start();attached_=true;attaching_=false;
}
void RuntimeBridge::observe(const QJsonObject& response)
{
    lastResponse_=cli::canonicalOutput(response);
    ClientSnapshot next;
    if(lastResponse_.value("ok").toBool() && lastResponse_.contains("snapshot") &&
        snapshotFromJson(lastResponse_.value("snapshot").toObject(),&next)) {
        if(next.runtimeBootId==snapshot_.runtimeBootId && next.ownerEpoch==snapshot_.ownerEpoch &&
            (next.sequence<snapshot_.sequence || next.revision<snapshot_.revision)) {
            lastError_="resync_required";notify();return;
        }
        updateSnapshot(next);++resnapshotCount_;lastError_.clear();
    }
    if(lastResponse_.contains("workflow")) {
        if(lastResponse_.value("runtime_boot_id").toString()!=snapshot_.runtimeBootId ||
            lastResponse_.value("owner_epoch").toString()!=QString::number(snapshot_.ownerEpoch)) {lastResponse_={};notify();return;}
        const auto command=lastResponse_.value("command").toString();
        auto payload=lastResponse_.value("workflow").toObject().value("payload").toObject();
        payload.remove("confirmation_token");payload.remove("text");
        const auto limit=command=="logs"?256*1024:64*1024;
        if(command=="logs" && payload.contains("events")) {
            const auto previous=payloads_.value(command);
            auto events=previous.value("generation")==payload.value("generation")?previous.value("events").toArray():QJsonArray{};
            QSet<QString> seen;
            for(const auto& event:events)seen.insert(event.toObject().value("sequence").toString());
            for(const auto& event:payload.value("events").toArray()) {
                const auto sequence=event.toObject().value("sequence").toString();
                if(!seen.contains(sequence)) {events.append(event);seen.insert(sequence);}
            }
            while(events.size()>MaximumRedactedLogEvents)events.removeFirst();
            payload.insert("events",events);
            while(!events.isEmpty() && QJsonDocument(payload).toJson(QJsonDocument::Compact).size()>limit) {
                events.removeFirst();payload.insert("events",events);
            }
        }
        if(QJsonDocument(payload).toJson(QJsonDocument::Compact).size()<=limit) {
            payloadOrder_.removeAll(command);payloadOrder_.enqueue(command);payloads_.insert(command,payload);
            while(payloadOrder_.size()>12)payloads_.remove(payloadOrder_.dequeue());
        }
    }
    notify();
}
void RuntimeBridge::resnapshot()
{
    if((!attached_ && !attaching_) || polling_)return;
    polling_=true;
    const auto held=ordinary_->state;
    ordinary_->run(generation_,[held](cli::ControlClient& client) {
        QJsonObject result{{"snapshot_response",client.nextWatchSnapshot()}};
        if(held->followingLogs && result.value("snapshot_response").toObject().value("ok").toBool()) {
            const auto page=client.nextLogPage();result.insert("log_response",page);
            if(!page.value("ok").toBool())held->followingLogs=false;
        }
        return result;
    },[](auto& bridge,const auto& combined) {
        const auto response=combined.value("snapshot_response").toObject();
        bridge.polling_=false;
        if(!response.value("ok").toBool() || !response.value("snapshot").isObject()) {
            bridge.attached_=bridge.attaching_=false;bridge.lastError_=response.value("error_code").toString("invalid_envelope");bridge.notify();return;
        }
        ClientSnapshot checked;
        if(!snapshotFromJson(response.value("snapshot").toObject(),&checked)) {
            bridge.attached_=bridge.attaching_=false;bridge.lastError_="invalid_envelope";bridge.notify();return;
        }
        bridge.observe(response);
        if(combined.contains("log_response"))bridge.observe(combined.value("log_response").toObject());
    });
}
void RuntimeBridge::poll()
{
    if(!pollTimer_.isActive() || polling_ || queuedDispatches_)return;
    if(!attached_ && !attaching_)attaching_=true;
    resnapshot();
}
void RuntimeBridge::submit(std::shared_ptr<PendingConfirmation> request,Callback callback,bool ownerConfirmed)
{
    const auto* descriptor=findCommand(request->command);
    const bool priority=descriptor && descriptor->priorityStopLane;
    auto& lane=priority?stop_:ordinary_;
    if((!priority && lane->queued>=MaximumPendingOperations) || (priority && lane->queued>=8)) {
        request->input.clear();QTimer::singleShot(0,this,[callback] {if(callback)callback(failure("busy"));});return;
    }
    ++queuedDispatches_;++lane->queued;
    const auto held=lane->state;
    lane->run(request->generation,[request,ownerConfirmed,priority,held](cli::ControlClient& client) mutable {
        // Explicit modal approval is tied to the exact reviewed state/owner.
        // The owner repeats CAS and one-use effect validation after this check.
        if(ownerConfirmed) {
            const auto current=client.execute("status");ClientSnapshot state;
            if(!current.value("ok").toBool() || !snapshotFromJson(current.value("snapshot").toObject(),&state))return current;
            if(state.revision!=request->revision || state.runtimeBootId!=request->boot || state.ownerEpoch!=request->owner)
                return errorEnvelope("tui-review",ControlError::RevisionConflict,request->operationId);
        }
        auto result=request->command=="disconnect"?client.emergencyStop(request->operationId):
            client.execute(request->command,request->parameters,std::move(request->input),request->operationId,
                priority?std::optional<quint64>(request->revision):
                    (findCommand(request->command)->effect==CommandEffect::Mutation || findCommand(request->command)->confirmationRequired)?
                        std::optional<quint64>(request->revision):std::nullopt,ownerConfirmed);
        if(request->command=="diagnostics.export")result=client.awaitExportArtifact(result);
        if(request->command=="logs")held->followingLogs=request->parameters.value("follow").toBool() &&
            result.value("workflow").toObject().value("status")==QJsonValue("completed");
        return cli::materializeSanitizedExport(request->command,request->parameters,result);
    },[request,callback](auto& bridge,const auto& response) {
        --bridge.queuedDispatches_;
        const auto* descriptor=findCommand(request->command);
        --(descriptor && descriptor->priorityStopLane?bridge.stop_:bridge.ordinary_)->queued;
        auto result=resultFor(response);
        if(result.operationId.isEmpty())result.operationId=request->operationId;
        bridge.lastError_=result.errorCode;bridge.observe(response);
        if(result.ok && request->command=="connect" && bridge.draft_.present)bridge.draft_={};
        if(result.errorCode=="revision_conflict" && bridge.draft_.present)bridge.draft_.conflict=true;
        if(callback)callback(result);
        if(descriptor && (descriptor->effect==CommandEffect::Mutation || descriptor->confirmationRequired) && bridge.pollTimer_.isActive())bridge.resnapshot();
        bridge.notify();
    });
}
void RuntimeBridge::dispatch(const QString& commandId,QJsonObject parameters,Callback callback,
    bool confirmed,SensitiveInput sensitiveInput,QString operationId)
{
    auto refuse=[this,&sensitiveInput,callback](const QString& code) {sensitiveInput.clear();lastError_=code;QTimer::singleShot(0,this,[callback,code] {if(callback)callback(failure(code));});};
    const auto* descriptor=findCommand(commandId);
    if(!descriptor || descriptor->effect==CommandEffect::LocalPresentation || !validateCommandParameters(*descriptor,parameters)) {
        refuse("invalid_command_or_parameters");return;
    }
    if(!sensitiveInput.empty() && (descriptor->secretInput!=SecretInputPolicy::PrivateInput || sensitiveInput.bytes().size()>MaximumSecretInputBytes ||
        sensitiveInput.bytes().contains('\0') || QString::fromUtf8(sensitiveInput.bytes()).toUtf8()!=sensitiveInput.bytes())) {refuse("invalid_private_input");return;}
    const bool priority=descriptor->priorityStopLane;
    if(priority)pending_.reset();
    // Only confirmPending consumes a reviewed request. An arbitrary caller's
    // boolean cannot substitute new arguments for the visible modal effect.
    if(!priority && confirmed) {refuse("confirmation_required");return;}
    if(!priority && pending_ && descriptor->effect==CommandEffect::Mutation) {refuse("confirmation_pending");return;}
    if(!priority && descriptor->effect==CommandEffect::Mutation && !mutationAvailable()) {refuse("runtime_unreachable");return;}
    if(QStringList{"entry.select","exit.select","protocol.select"}.contains(commandId)) {
        stageRoute(commandId,parameters.value(descriptor->parameters.front().name).toString());
        DispatchResult result;result.ok=lastError_.isEmpty();result.draftStaged=result.ok;result.errorCode=lastError_;
        QTimer::singleShot(0,this,[callback,result] {if(callback)callback(result);});return;
    }
    auto request=std::make_shared<PendingConfirmation>();
    request->command=commandId;request->parameters=std::move(parameters);request->input=std::move(sensitiveInput);
    request->operationId=descriptor->effect==CommandEffect::Mutation?(operationId.isEmpty()?newOperation():operationId):QString{};
    request->revision=snapshot_.revision;request->boot=snapshot_.runtimeBootId;request->owner=snapshot_.ownerEpoch;request->generation=generation_;
    if(commandId=="language" && !request->parameters.contains("language_revision") && snapshot_.languageAvailable)
        request->parameters.insert("language_revision",QString::number(snapshot_.languageRevision));
    if(descriptor->confirmationRequired && !confirmed) {
        if(pending_) {refuse("confirmation_pending");return;}
        pending_=std::make_unique<PendingConfirmation>(std::move(*request));
        DispatchResult result;result.operationId=pending_->operationId;result.confirmationRequired=true;result.errorCode="confirmation_required";
        lastError_=result.errorCode;notify();QTimer::singleShot(0,this,[callback,result] {if(callback)callback(result);});return;
    }
    submit(std::move(request),std::move(callback),confirmed);
}
void RuntimeBridge::confirmPending(Callback callback)
{
    if(!pending_) {QTimer::singleShot(0,this,[callback] {if(callback)callback(failure("no_confirmation_pending"));});return;}
    if(!mutationAvailable()) {pending_.reset();QTimer::singleShot(0,this,[callback] {if(callback)callback(failure("runtime_unreachable"));});return;}
    auto request=std::shared_ptr<PendingConfirmation>(pending_.release());
    submit(std::move(request),std::move(callback),true);notify();
}
void RuntimeBridge::cancelPending() {pending_.reset();notify();}
void RuntimeBridge::stageRoute(const QString& commandId,const QString& stableId)
{
    const auto* choices=commandId=="entry.select"?&snapshot_.entries:commandId=="exit.select"?&snapshot_.exits:
        commandId=="protocol.select"?&snapshot_.protocols:nullptr;
    if(!choices || !mutationAvailable()) {lastError_="invalid_route_selection";return;}
    bool available=false;for(const auto& choice:*choices)if(choice.id==stableId)available=choice.available;
    if(!available) {lastError_="unsupported_choice";return;}
    if(!draft_.present)draft_={snapshot_.route,snapshot_.revision,true,false};
    if(commandId=="entry.select")draft_.route.entryId=stableId;
    else if(commandId=="exit.select")draft_.route.exitId=stableId;
    else draft_.route.protocol=stableId;
    lastError_.clear();notify();
}
void RuntimeBridge::applyDraft(Callback callback,bool reviewedConflict)
{
    auto fail=[this,callback](const QString& code) {lastError_=code;QTimer::singleShot(0,this,[callback,code] {if(callback)callback(failure(code));});};
    if(!mutationAvailable()) {fail("runtime_unreachable");return;}
    if(!draft_.present) {fail("no_draft");return;}
    if(pending_) {fail("confirmation_pending");return;}
    if(draft_.conflict && !reviewedConflict) {fail("draft_conflict_review_required");return;}
    if(reviewedConflict) {draft_.baseRevision=snapshot_.revision;draft_.conflict=false;}
    auto request=std::make_unique<PendingConfirmation>();request->command="connect";
    if(!draft_.route.entryId.isEmpty())request->parameters.insert("entry_id",draft_.route.entryId);
    if(!draft_.route.exitId.isEmpty())request->parameters.insert("exit_id",draft_.route.exitId);
    if(!draft_.route.protocol.isEmpty())request->parameters.insert("protocol",draft_.route.protocol);
    request->operationId=newOperation();request->revision=draft_.baseRevision;request->boot=snapshot_.runtimeBootId;
    request->owner=snapshot_.ownerEpoch;request->generation=generation_;pending_=std::move(request);
    DispatchResult result;result.operationId=pending_->operationId;result.confirmationRequired=true;result.errorCode="confirmation_required";
    QTimer::singleShot(0,this,[callback,result] {if(callback)callback(result);});notify();
}
void RuntimeBridge::discardDraft() {draft_={};notify();}
} // namespace devour::tui
