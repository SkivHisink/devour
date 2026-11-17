#include "control/ClientControlServer.h"
#include "client_runtime/ClientOrchestrator.h"
#include "control/CommandCatalog.h"
#include "agent/ProtocolDescriptor.h"
#include "control/RuntimePresentationSnapshot.h"
#include <QJsonArray>
#include <QThread>
#include <algorithm>
#include <limits>
#include <stdexcept>
#include <vector>
namespace devour::control {
using namespace client_runtime;
A4RuntimeControlAdapter::A4RuntimeControlAdapter(app::ClientOrchestrator& runtime,TicketSource tickets,StartReceiptSource receipts,RuntimeCommandServices services)
    :runtime_(runtime),tickets_(std::move(tickets)),receipts_(std::move(receipts))
{
    if(QThread::currentThread()!=runtime_.thread() || !tickets_ || !receipts_ || !ticket().run([]{}))
        throw std::invalid_argument("runtime_control_admission_required");
    workflows_=std::make_unique<RuntimeCommands>(runtime_,tickets_,receipts_,services);
}
RuntimeMutationTicket A4RuntimeControlAdapter::ticket() const { return tickets_?tickets_():RuntimeMutationTicket{}; }
RuntimeStateLoad A4RuntimeControlAdapter::state()
{
    RuntimeStateLoad out{RuntimeStateError::AdmissionDenied,{}};
    if(QThread::currentThread()!=runtime_.thread()) return out;
    const bool admitted=ticket().run([&] {
        auto result=runtime_.runtimeQuery({});
        out={result.error==RuntimeStateError::NotFound ? RuntimeStateError::None : result.error,std::move(result.state)};
    });
    return admitted?out:RuntimeStateLoad{RuntimeStateError::AdmissionDenied,{}};
}
RuntimeOperationResult A4RuntimeControlAdapter::dispatch(const ControlRequest& command,std::optional<RuntimeMutationTicket> capturedTicket)
{
    RuntimeOperationResult out{.error=RuntimeStateError::AdmissionDenied};
    if(QThread::currentThread()!=runtime_.thread()) return out;
    const auto captured=capturedTicket ? *capturedTicket : ticket();
    const bool admitted=captured.run([&] {
        RuntimeOperationRequest request{.operationId=command.operationId.toStdString(),
            .expectedRevision=command.expectedRevision};
        // Explicit owner Stop retains its independent release path if an
        // already-admitted host's protected ledger subsequently becomes locked.
        // The orchestrator preserves CAS/replay and the typed durable refusal.
        if(command.command=="disconnect") {
            out=command.parameters.value("emergency_owner_stop").toBool()?
                runtime_.runtimeEmergencyStop(request.operationId,captured):runtime_.runtimeStop(request,RuntimeOperationKind::Stop,captured);
            return;
        }
        const auto loaded=state();
        if(!loaded.loaded()) {out.error=loaded.error;return;}
        out.state=loaded.state;
        if(command.command=="operation.status") {
            const auto id=command.parameters.value("operation_id").toString().toStdString();
            out=runtime_.runtimeQuery(id);
            if(out.error==RuntimeStateError::NotFound && runtimeOperationWasUsed(loaded.state,id))
                out.error=RuntimeStateError::OutcomeUnknown;
            return;
        }
        if(command.command=="operation.cancel") {
            request.targetOperationId=command.parameters.value("operation_id").toString().toStdString();
            out=runtime_.runtimeStop(request,RuntimeOperationKind::Cancel,captured);return;
        }
        if(command.command!="connect") {out.error=RuntimeStateError::InvalidRequest;return;}
        const auto matchesSelection=[&](const RuntimeConnectionBinding& binding) {
            const auto protocol=command.parameters.value("protocol").toString().trimmed().toLower();
            const auto* descriptor=agent::findProtocolDescriptor(binding.protocol);
            const bool protocolMatches=!command.parameters.contains("protocol") || protocol=="auto" ||
                protocol.toStdString()==binding.protocol || (descriptor && protocol.toStdString()==descriptor->publicCatalogCode);
            return (!command.parameters.contains("entry_id") || command.parameters.value("entry_id").toString().toStdString()==binding.route) && protocolMatches;
        };
        if(const auto* retained=findRuntimeOperation(loaded.state,request.operationId)) {
            if(retained->token.kind!=RuntimeOperationKind::Start) {
                out.error=RuntimeStateError::ParameterMismatch;return;
            }
            // An old A4 record without immutable admission proof is queryable,
            // but replay may not guess original parameters from a renewed token.
            if(!retained->admittedParameters) {out.error=RuntimeStateError::OutcomeUnknown;return;}
            if(!matchesSelection(retained->admittedParameters->binding)) {out.error=RuntimeStateError::ParameterMismatch;return;}
            request.binding=retained->admittedParameters->binding;
            request.expectedReceipt=retained->admittedParameters->expectedReceipt;
        } else {
            // Check retired IDs before minting even a trusted preparation receipt.
            if(runtimeOperationWasUsed(loaded.state,request.operationId)) {out.error=RuntimeStateError::OutcomeUnknown;return;}
            if(command.expectedRevision!=loaded.state.revision) {out.error=RuntimeStateError::StaleRevision;return;}
            const auto prepared=receipts_(request.operationId,command.parameters);
            if(!prepared || !matchesSelection(prepared->binding)) {out.error=RuntimeStateError::InvalidRequest;return;}
            request.binding=prepared->binding;request.expectedReceipt=prepared;
        }
        if(!captured.run([]{})) {out.error=RuntimeStateError::AdmissionDenied;return;}
        out=runtime_.runtimeStart(request,captured);
    });
    return admitted?out:RuntimeOperationResult{.error=RuntimeStateError::AdmissionDenied};
}
quint64 A4RuntimeControlAdapter::ownerEpoch() const { return ticket().epoch(); }
ConnectionState A4RuntimeControlAdapter::connection() const
{
    if(QThread::currentThread()!=runtime_.thread() || !ticket().run([]{})) return ConnectionState::Unknown;
    if(runtime_.online()) return ConnectionState::Online;
    if(runtime_.offlineProtected()) return ConnectionState::OfflineProtected;
    if(runtime_.stopping()) return ConnectionState::Switching;
    if(runtime_.busy()) return ConnectionState::Connecting;
    return ConnectionState::Disconnected;
}
QJsonObject A4RuntimeControlAdapter::presentation() const
{
    QJsonObject out;
    if(QThread::currentThread()!=runtime_.thread()) return out;
    (void)ticket().run([&] { out=captureRuntimePresentation(runtime_); });
    return out;
}
ClientControlServer::ClientControlServer(A4RuntimeControlAdapter& runtime,RuntimePrincipal principal,QString bootId,ControlServerLimits limits)
    :runtime_(runtime),principal_(std::move(principal)),bootId_(std::move(bootId)),limits_(limits)
{
    if(!runtime_.ticket().run([]{}) || !canonicalRuntimeSid(principal_.sid) || !principal_.logonId ||
        bootId_.isEmpty() || bootId_.size()>MaximumControlIdentifierLength ||
        !limits_.peers || limits_.peers>16U || !limits_.commands || limits_.commands>64U ||
        !limits_.stopCommands || limits_.stopCommands>8U || !limits_.outputFrames || limits_.outputFrames>32U ||
        limits_.outputBytes<512 || limits_.outputBytes>2*1024*1024)
        throw std::invalid_argument("invalid_runtime_control_policy");
    ClientSnapshot probe;probe.runtimeBootId=bootId_;probe.runtimeRunning=true;
    if(snapshotToJson(probe).isEmpty()) throw std::invalid_argument("invalid_runtime_control_coordinates");
}
std::optional<ClientControlServer::PeerId> ClientControlServer::attach(std::shared_ptr<const AuthenticatedRuntimePeer> identity)
{
    if(std::this_thread::get_id()!=thread_ || !identity || !identity->current() ||
        identity->identity().role!=RuntimePeerRole::Frontend || identity->identity().principal()!=principal_ ||
        !runtime_.ticket().run([]{}) || peers_.size()>=limits_.peers || nextPeer_==std::numeric_limits<PeerId>::max()) return {};
    const auto id=nextPeer_++;
    auto [it,inserted]=peers_.try_emplace(id);
    if(!inserted) return {};
    it->second.identity=std::move(identity);return id;
}
namespace {
ControlError stateError(RuntimeStateError error)
{
    switch(error) {
    case RuntimeStateError::None:return ControlError::None;
    case RuntimeStateError::NotFound:return ControlError::NotFound;
    case RuntimeStateError::AdmissionDenied:return ControlError::AdmissionDenied;
    case RuntimeStateError::InvalidRequest:return ControlError::InvalidRequest;
    case RuntimeStateError::ParameterMismatch:return ControlError::ParameterMismatch;
    case RuntimeStateError::StaleRevision:case RuntimeStateError::Conflict:return ControlError::RevisionConflict;
    case RuntimeStateError::Revoked:return ControlError::Revoked;
    case RuntimeStateError::LedgerFull:return ControlError::LedgerFull;
    case RuntimeStateError::OutcomeUnknown:return ControlError::OutcomeUnknown;
    case RuntimeStateError::ReceiptMismatch:return ControlError::ReceiptMismatch;
    case RuntimeStateError::InvalidTransition:return ControlError::InvalidTransition;
    case RuntimeStateError::Corrupt:case RuntimeStateError::Unavailable:return ControlError::StoreLocked;
    }
    return ControlError::OperationalFailure;
}
bool implemented(const ControlRequest& request)
{
    if(request.command=="status" || request.command=="runtime.status" || request.command=="operation.status" ||
        request.command=="disconnect" || request.command=="operation.cancel") return true;
    return RuntimeCommands::supports(request.command);
}
bool mutationFrozen(const ControlRequest& request,bool frozen)
{
    return frozen && request.command!="status" && request.command!="runtime.status" &&
        request.command!="operation.status" && request.command!="disconnect" && request.command!="operation.cancel";
}
}
bool ClientControlServer::current(const Peer& peer) const
{
    return std::this_thread::get_id()==thread_ && peer.identity && peer.identity->current() &&
        peer.identity->identity().role==RuntimePeerRole::Frontend && peer.identity->identity().principal()==principal_;
}
void ClientControlServer::purge(PeerId id)
{
    std::erase_if(commands_,[&](const auto& q){return q.peer==id;});
    std::erase_if(stops_,[&](const auto& q){return q.peer==id;});
}
void ClientControlServer::detach(PeerId id)
{
    if(std::this_thread::get_id()!=thread_) return;
    purge(id);peers_.erase(id);
}
ControlError ClientControlServer::receive(PeerId id,const QByteArray& bytes,qint64 now)
{
    if(std::this_thread::get_id()!=thread_) return ControlError::AdmissionDenied;
    auto found=peers_.find(id);
    if(found==peers_.end() || !current(found->second)) {detach(id);return ControlError::AuthorizationRequired;}
    auto& peer=found->second;
    const auto objects=peer.decoder.append(bytes);
    if(peer.decoder.error()!=ControlError::None) {const auto error=peer.decoder.error();detach(id);return error;}
    std::vector<Queued> staged;
    std::vector<QJsonObject> refusals;
    std::size_t ordinary{},stop{};
    ControlError result=ControlError::None;
    const auto ticket=runtime_.ticket();
    const bool admitted=ticket.run([&] {
        for(const auto& object:objects) {
            if(!current(peer)) {result=ControlError::AuthorizationRequired;break;}
            if(object.value("type")==QJsonValue("hello")) {
                QJsonObject reply;result=peer.session.negotiate(object,&reply);
                if(result!=ControlError::None) break;
                enqueueOutput(peer,reply);continue;
            }
            ControlRequest request;
            result=peer.session.acceptRequest(object,0U,now,&request,RequestRevisionPolicy::AuthorityOwnsReplay);
            if(result!=ControlError::None) break;
            if(!implemented(request) || (request.parameters.value("watch").toBool() &&
                !peer.session.negotiatedCapabilities().contains(Capability::Events))) {
                result=ControlError::UnsupportedCapability;break;
            }
            const bool priority=request.command=="disconnect" || request.command=="operation.cancel";
            if(mutationFrozen(request,mutationsFrozen_)) {
                // The strict typed parser owns the request identity. A drain
                // refusal gets a correlated bounded reply and cannot swallow
                // a valid Stop in the same fully validated frame batch.
                refusals.push_back(errorEnvelope(request.requestId,ControlError::Busy,request.operationId));
                continue;
            }
            if(priority) ++stop; else ++ordinary;
            if(commands_.size()+ordinary>limits_.commands || stops_.size()+stop>limits_.stopCommands) {
                result=ControlError::Busy;break;
            }
            staged.push_back({id,std::move(request),ticket});
        }
        if(result==ControlError::None && current(peer)) {
            for(const auto& refusal:refusals) enqueueOutput(peer,refusal);
            for(auto& queued:staged) {
                if(queued.request.command=="disconnect" || queued.request.command=="operation.cancel") stops_.push_back(std::move(queued));
                else commands_.push_back(std::move(queued));
            }
        }
    });
    if(!admitted) {purge(id);return ControlError::AdmissionDenied;}
    if(result==ControlError::AuthorizationRequired) detach(id);
    return result;
}
ClientSnapshot ClientControlServer::snapshot()
{
    const auto loaded=runtime_.state();
    if(!loaded.loaded()) return {};
    auto result=RuntimeSnapshotBuilder::build(loaded.state,{bootId_,sequence_,runtime_.ownerEpoch(),runtime_.connection()});
    result.presentation=runtime_.presentation();
    runtime_.workflows().projectSnapshot(result);
    return result;
}
void ClientControlServer::enqueueOutput(Peer& peer,const QJsonObject& object,bool event)
{
    if(event && peer.resync) return;
    const auto frame=encodeControlFrame(object);
    if(!frame.isEmpty() && peer.output.size()<limits_.outputFrames && peer.bytes+frame.size()<=limits_.outputBytes) {
        peer.output.push_back({frame,event});peer.bytes+=frame.size();return;
    }
    // Drop only output with an explicit gap marker. Command admission is bounded
    // separately, and neither health work nor the priority Stop lane waits here.
    peer.output.clear();peer.bytes=0;peer.resync=true;
    const QJsonObject resync{{"schema",ControlSchemaVersion},{"type","event"},{"runtime_boot_id",bootId_},
        {"sequence",QString::number(sequence_)},{"revision",QString::number(runtime_.state().state.revision)},
        {"owner_epoch",QString::number(runtime_.ownerEpoch())},{"kind","resync_required"},{"payload",QJsonObject{}}};
    const auto marker=encodeControlFrame(resync);
    if(!marker.isEmpty() && marker.size()<=limits_.outputBytes) {peer.output.push_back({marker,true,true});peer.bytes=marker.size();}
}
bool ClientControlServer::dispatchOne(qint64 now)
{
    if(std::this_thread::get_id()!=thread_ || (commands_.empty() && stops_.empty())) return false;
    auto& queue=stops_.empty()?commands_:stops_;
    auto queued=std::move(queue.front());queue.pop_front();
    auto found=peers_.find(queued.peer);
    if(found==peers_.end() || !current(found->second)) {detach(queued.peer);return true;}
    QJsonObject response;
    bool subscription{};
    bool explicitSnapshot{};
    const bool admitted=queued.ticket.run([&] {
        if(queued.request.deadlineUnixMs<=now) {
            response=errorEnvelope(queued.request.requestId,ControlError::DeadlineExceeded,queued.request.operationId);return;
        }
        if(mutationFrozen(queued.request,mutationsFrozen_)) {
            response=errorEnvelope(queued.request.requestId,ControlError::Busy,queued.request.operationId);return;
        }
        if(queued.request.command=="status" || queued.request.command=="runtime.status") {
            const auto loaded=runtime_.state();
            if(!loaded.loaded()) {response=errorEnvelope(queued.request.requestId,stateError(loaded.error));return;}
            const auto projection=snapshot();
            if(!projection.runtimeRunning) {response=errorEnvelope(queued.request.requestId,ControlError::OperationalFailure);return;}
            response=snapshotResponseEnvelope(queued.request.requestId,projection);
            explicitSnapshot=true;subscription=queued.request.parameters.value("watch").toBool();return;
        }
        if(queued.request.command=="operation.status" && runtime_.workflows().handlesOperation(queued.request.parameters.value("operation_id").toString())) {
            const auto target=queued.request.parameters.value("operation_id").toString();
            auto result=runtime_.workflows().query(target);
            result.payload.insert("operation_id",target);
            response=workflowResponseEnvelope(queued.request.requestId,queued.request.command,bootId_,sequence_,
                runtime_.state().state.revision,runtime_.ownerEpoch(),runtimeCommandResultJson(result));
            return;
        }
        const bool a4=queued.request.command=="disconnect" || queued.request.command=="operation.cancel" ||
            queued.request.command=="operation.status" ||
            (queued.request.command=="connect" && !queued.request.parameters.contains("exit_id") && !queued.request.parameters.contains("wait_seconds"));
        if(!a4) {
            RuntimeCommandRequest request{queued.request.command,queued.request.operationId,
                queued.request.expectedRevision,queued.request.parameters,queued.request.sensitiveInput.bytes(),
                queued.request.confirmationToken,queued.request.confirmationReview,
                QString::number(queued.peer)+":"+bootId_+":"+QString::number(runtime_.ownerEpoch()),queued.request.deadlineUnixMs};
            request.admissionTicket=queued.ticket;
            queued.request.sensitiveInput.clear();
            RuntimeCommandResult result;
            try {result=runtime_.workflows().execute(std::move(request));}
            catch(...) {result={RuntimeCommandStatus::OutcomeUnknown,"backend_exception","src/control/ClientControlServer.cpp"};}
            response=workflowResponseEnvelope(queued.request.requestId,queued.request.command,bootId_,sequence_,
                runtime_.state().state.revision,runtime_.ownerEpoch(),runtimeCommandResultJson(result),queued.request.operationId);
            return;
        }
        RuntimeOperationResult result;
        try {result=runtime_.dispatch(queued.request,queued.ticket);}
        catch(...) {result.error=RuntimeStateError::OutcomeUnknown;}
        if(!result.accepted()) {response=errorEnvelope(queued.request.requestId,stateError(result.error),queued.request.operationId);return;}
        response=operationResponseEnvelope(queued.request.requestId,bootId_,sequence_,result.state.revision,
            runtime_.ownerEpoch(),RuntimeSnapshotBuilder::operation(*result.operation));
    });
    found=peers_.find(queued.peer);
    if(found==peers_.end() || !current(found->second)) {detach(queued.peer);return true;}
    if(!admitted) response=errorEnvelope(queued.request.requestId,ControlError::AdmissionDenied,queued.request.operationId);
    auto& peer=found->second;
    if(explicitSnapshot && admitted) {
        peer.resync=false;
        // A snapshot supersedes queued events, never correlated RPC/hello replies.
        // Explicit overflow is the only path that replaces all pending output.
        std::erase_if(peer.output,[&](const auto& output) {
            if(!output.event || output.resyncMarker) return false;
            peer.bytes-=output.frame.size();return true;
        });
        if(queued.request.command=="status") peer.subscribed=subscription;
    }
    if(response.isEmpty()) response=errorEnvelope(queued.request.requestId,ControlError::OperationalFailure,queued.request.operationId);
    enqueueOutput(peer,response);
    return true;
}
QByteArray ClientControlServer::takeOutput(PeerId id)
{
    if(std::this_thread::get_id()!=thread_) return {};
    const auto found=peers_.find(id);
    if(found==peers_.end() || !current(found->second)) {detach(id);return {};}
    auto& peer=found->second;
    if(peer.output.empty()) return {};
    auto frame=std::move(peer.output.front().frame);peer.output.pop_front();peer.bytes-=frame.size();return frame;
}
void ClientControlServer::publishSnapshot()
{
    if(std::this_thread::get_id()!=thread_) return;
    if(sequence_==std::numeric_limits<quint64>::max()) {peers_.clear();commands_.clear();stops_.clear();return;}
    ++sequence_;
    const auto projected=snapshot();const auto payload=projected.runtimeRunning?snapshotToJson(projected):QJsonObject{};
    const QJsonObject event{{"schema",ControlSchemaVersion},{"type","event"},{"runtime_boot_id",bootId_},
        {"sequence",QString::number(sequence_)},{"revision",QString::number(projected.revision)},
        {"owner_epoch",QString::number(projected.ownerEpoch)},{"kind","snapshot"},{"payload",payload}};
    std::vector<PeerId> dead;
    for(auto& [id,peer]:peers_) {
        if(!current(peer)) {dead.push_back(id);continue;}
        if(peer.subscribed) enqueueOutput(peer,payload.isEmpty()?QJsonObject{}:event,true);
    }
    for(const auto id:dead) detach(id);
}
std::size_t ClientControlServer::pendingCommands() const { return commands_.size()+stops_.size(); }
void ClientControlServer::freezeMutations()
{ if(std::this_thread::get_id()==thread_) mutationsFrozen_=true; }
std::size_t ClientControlServer::outputFrames(PeerId id) const
{ const auto p=peers_.find(id);return p==peers_.end()?0U:p->second.output.size(); }
qsizetype ClientControlServer::outputBytes(PeerId id) const
{ const auto p=peers_.find(id);return p==peers_.end()?0:p->second.bytes; }
bool ClientControlServer::attached(PeerId id) const { const auto p=peers_.find(id);return p!=peers_.end() && current(p->second); }
}
