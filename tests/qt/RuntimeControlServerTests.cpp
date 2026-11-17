#include "../helpers/RuntimeControlFixture.h"

#include <QJsonArray>
#include <QJsonDocument>
#include <QSettings>
#include <QTemporaryDir>
#include <QTimer>
#include <iostream>
#include <string>
#include <vector>

#if defined(QT_GUI_LIB) || defined(QT_QML_LIB) || defined(QT_QUICK_LIB) || defined(QT_WIDGETS_LIB)
#error "A5 server contracts require QtCore/Network and inert injected dependencies only"
#endif

namespace {
using namespace runtime_control_test;

void expectError(const QJsonObject& response,const QString& code,const char* message)
{ expect(!response.value("ok").toBool() && response.value("error_code")==QJsonValue(code),message); }
QString operationState(const QJsonObject& response)
{ return response.value("operation").toObject().value("state").toString(); }

void operationDispatch()
{
    std::cout<<"CHECK actual A3-owned orchestrator and A4 admission, CAS and retained replay\n";
    {
        SessionFixture f;
        const auto revision=f.runtime.snapshot().revision;
        const auto original=request("connect","start-exact",revision);
        const auto started=f.transact(original);
        expect(started.value("ok").toBool() && operationState(started)=="completed" &&
            f.runtime.native->connects==1U,"exact receipt Start did not complete through real A4/native boundary");
        const auto current=f.runtime.snapshot();
        expect(current.desired.connected && current.desired.operationId=="start-exact","Start intent not retained in A4");
        const auto replay=f.transact(original);
        expect(replay.value("ok").toBool() && operationState(replay)=="completed" &&
            f.runtime.native->connects==1U && f.runtime.snapshot().revision==current.revision,
            "stale-revision exact replay executed a second Connect or changed A4 revision");
        auto changed=original;
        changed.insert("parameters",QJsonObject{{"protocol","hysteria2"}});
        expectError(f.transact(changed),"parameter_mismatch","same operation ID accepted changed parameters");
        expectError(f.transact(request("connect","stale-new",revision)),"revision_conflict",
            "new operation bypassed stale expected revision");
        expect(f.runtime.native->connects==1U,"replay/mismatch/stale request reached a second native Connect");
        const auto query=f.call("operation.status",{},{{"operation_id","start-exact"}});
        expect(query.value("ok").toBool() && operationState(query)=="completed","retained operation query lost exact result");
        expectError(f.call("operation.status",{},{{"operation_id","never-used"}}),"not_found",
            "unknown operation query synthesized completion");
        f.server.detach(f.peer);f.client.detach();
        expect(f.runtime.snapshot().desired.connected && f.runtime.native->disconnects==0U,
            "frontend detach revoked retained intent or called native disconnect");
    }
    for (const auto proof : {NativeObservation::Proof::GenericOnline,NativeObservation::Proof::WrongOperation}) {
        SessionFixture f;
        f.runtime.native->proof=proof;
        const auto response=f.call("connect","unknown-proof");
        expect(f.runtime.native->connects==1U && operationState(response)!="completed",
            "generic Online or another intent receipt completed this operation");
        const auto query=f.call("operation.status",{},{{"operation_id","unknown-proof"}});
        expect(operationState(query)=="outcome_unknown","missing exact native proof was not retained as outcome_unknown");
        const auto before=f.runtime.snapshot().revision;
        const auto replay=f.transact(request("connect","unknown-proof",0U));
        expect(operationState(replay)=="outcome_unknown" && f.runtime.native->connects==1U &&
            f.runtime.snapshot().revision==before,"unknown outcome replay bypassed the A4 fence");
        RuntimeConnectionReceipt exact;
        { const std::lock_guard lock(f.runtime.native->mutex);exact=*f.runtime.native->expected;f.runtime.native->observed=exact; }
        expect(f.runtime.controller->runtimeAdoptReceipt(exact).accepted(),"exact observed receipt failed A4 rediscovery");
        expect(operationState(f.call("operation.status",{},{{"operation_id","unknown-proof"}}))=="completed" &&
            f.runtime.native->connects==1U,"exact rediscovery did not settle the same operation without another Connect");
    }
    const std::vector<std::pair<const char*,std::function<void(RuntimeConnectionReceipt&)>>> receiptNegatives{
        {"operation",[](auto& r) { r.operationId+="-foreign"; }},
        {"account",[](auto& r) { r.binding.accountId+="-foreign"; }},
        {"profile",[](auto& r) { r.binding.profileId+="-foreign"; }},
        {"device",[](auto& r) { r.binding.deviceId+="-foreign"; }},
        {"manifest",[](auto& r) { ++r.binding.manifestVersion; }},
        {"route",[](auto& r) { r.binding.route+="-foreign"; }},
        {"protocol",[](auto& r) { r.binding.protocol+="-foreign"; }},
        {"request-generation",[](auto& r) { ++r.requestGeneration; }},
        {"core-generation",[](auto& r) { ++r.coreGeneration; }},
        {"service-generation",[](auto& r) { ++r.serviceGeneration; }},
        {"principal",[](auto& r) { r.principalId+="-foreign"; }},
        {"machine",[](auto& r) { r.machineId+="-foreign"; }},
        {"selection",[](auto& r) { r.selectionId+="-foreign"; }},
        {"session",[](auto& r) { r.sessionId+="-foreign"; }},
        {"missing-principal",[](auto& r) { r.principalId.clear(); }},
    };
    for (const auto& [dimension,mutate]:receiptNegatives) {
        std::cout<<"CHECK independently observed receipt mismatch: "<<dimension<<'\n';
        SessionFixture f;
        f.runtime.native->mutateReceipt=mutate;
        const auto response=f.call("connect","identity-negative");
        expect(f.runtime.native->connects==1U && operationState(response)=="outcome_unknown",
            "successful native Connect with mismatched receipt completed the wrong intent");
        f.runtime.controller->submitHealthSampleForTesting(failover::HealthSnapshot::online());
        const auto query=f.call("operation.status",{},{{"operation_id","identity-negative"}});
        expect(query.value("ok").toBool() && operationState(query)=="outcome_unknown" &&
            f.runtime.native->connects==1U,"generic Online health replaced exact receipt identity proof");
    }
    {
        SessionFixture f;
        expect(f.call("connect","old-intent").value("ok").toBool(),"old intent Start refused");
        const auto stale=f.runtime.snapshot().revision;
        expect(f.call("disconnect","stop-old").value("ok").toBool(),"typed explicit Stop refused");
        expect(f.call("connect","new-intent").value("ok").toBool(),"new intent Start refused");
        const auto before=f.runtime.snapshot();
        const auto disconnects=f.runtime.native->disconnects.load();
        expectError(f.transact(request("disconnect","stale-stop",stale)),"revision_conflict",
            "stale Stop revoked a newer intent");
        expectError(f.call("operation.cancel","cancel-old",{{"operation_id","old-intent"}}),"revoked",
            "stale target cancellation did not preserve the newer desired intent");
        expect(f.runtime.snapshot().desired.connected && f.runtime.snapshot().desired.operationId=="new-intent" &&
            f.runtime.snapshot().revision==before.revision && f.runtime.native->disconnects==disconnects,
            "stale Stop/Cancel changed newer durable intent or native state");
    }
    {
        SessionFixture f;
        expect(f.call("connect","cancel-target").value("ok").toBool(),"target-bound Cancel fixture Start failed");
        const auto original=request("operation.cancel","cancel-exact",f.runtime.snapshot().revision,
            {{"operation_id","cancel-target"}});
        const auto cancelled=f.transact(original);
        const auto cancelledState=f.runtime.snapshot();
        const auto* cancelRecord=findRuntimeOperation(cancelledState,"cancel-exact");
        std::cout<<"DIAG target Cancel response="<<QJsonDocument(cancelled).toJson(QJsonDocument::Compact).constData()
            <<" desired="<<cancelledState.desired.connected<<" connects="<<f.runtime.native->connects
            <<" disconnects="<<f.runtime.native->disconnects<<" cancels="<<f.runtime.native->cancels
            <<" ledger_kind="<<(cancelRecord?static_cast<unsigned>(cancelRecord->token.kind):0U)
            <<" ledger_phase="<<(cancelRecord?static_cast<unsigned>(cancelRecord->phase):0U)
            <<" ledger_target="<<(cancelRecord && cancelRecord->admittedParameters ? cancelRecord->admittedParameters->targetOperationId : "missing")<<'\n';
        expect(cancelled.value("ok").toBool() && !cancelledState.desired.connected &&
            cancelRecord && cancelRecord->token.kind==RuntimeOperationKind::Cancel &&
            cancelRecord->phase==RuntimeOperationPhase::Succeeded && cancelRecord->admittedParameters &&
            cancelRecord->admittedParameters->targetOperationId=="cancel-target" && f.runtime.native->disconnects==1U,
            "exact target Cancel did not durably revoke its own desired intent with one native disconnect");
        const auto after=f.runtime.snapshot();
        const auto disconnects=f.runtime.native->disconnects.load();
        const auto replay=f.transact(original);
        expect(replay.value("ok").toBool() && operationState(replay)==operationState(cancelled) &&
            f.runtime.snapshot().revision==after.revision && f.runtime.native->disconnects==disconnects,
            "stale-revision exact Cancel replay performed a second revoke/native disconnect");
        auto changed=original;
        changed.insert("parameters",QJsonObject{{"operation_id","another-target"}});
        expectError(f.transact(changed),"parameter_mismatch","same Cancel operation ID accepted a changed target");
        expect(f.runtime.snapshot().revision==after.revision && f.runtime.native->disconnects==disconnects,
            "changed-target Cancel replay changed durable/native state");
    }
    {
        SessionFixture f;
        expect(f.call("connect","retired-start").value("ok").toBool(),"retired Start fixture failed");
        const auto first=f.call("disconnect","retired-stop-0");
        expect(first.value("ok").toBool(),"retired-ID fixture initial Stop failed");
        for (unsigned i=1U;i<RuntimeOperationRetention+3U;++i)
            expect(f.call("disconnect",QString("retired-stop-%1").arg(i)).value("ok").toBool(),
                "retired-ID fixture could not advance bounded ledger");
        const auto state=f.runtime.snapshot();
        expect(!findRuntimeOperation(state,"retired-stop-0") && runtimeOperationWasUsed(state,"retired-stop-0"),
            "retired-ID fixture did not reach eviction with retained fence");
        expectError(f.call("disconnect","retired-stop-0"),"outcome_unknown","retired operation ID was reused");
        expect(f.runtime.snapshot().revision==state.revision,"retired-ID rejection wrote a new intent");
        expect(!findRuntimeOperation(state,"retired-start") && runtimeOperationWasUsed(state,"retired-start"),
            "retired Start fixture did not retain the used-ID fence");
        const auto preparations=f.runtime.native->receiptPreparations.load();
        expectError(f.call("connect","retired-start"),"outcome_unknown","retired Start was granted new authority");
        expect(f.runtime.native->receiptPreparations==preparations && f.runtime.native->connects==1U &&
            f.runtime.snapshot().revision==state.revision,"retired Start minted a trusted receipt or a native/ledger effect");
    }
    {
        SessionFixture f;
        const auto revision=f.runtime.snapshot().revision;
        expect(f.server.receive(f.peer,f.client.request(request("connect","pipelined-start",revision,{},"pipeline-connect")),1000)==
            ControlError::None,"pipelined Start was not queued");
        expect(f.server.receive(f.peer,f.client.request(request("status",{},revision,{},"pipeline-status")),1000)==
            ControlError::None,"pipelined status was not queued");
        expect(f.server.dispatchOne(1000) && f.server.dispatchOne(1000),"pipelined commands did not both dispatch");
        const auto connectFrame=f.server.takeOutput(f.peer);
        const auto statusFrame=f.server.takeOutput(f.peer);
        expect(decode(connectFrame).value("request_id")==QJsonValue("pipeline-connect") &&
            decode(statusFrame).value("request_id")==QJsonValue("pipeline-status") && f.server.takeOutput(f.peer).isEmpty(),
            "status snapshot dropped or reordered an already queued correlated operation response");
        expect(f.client.receive(connectFrame)==ControlError::None && f.client.receive(statusFrame)==ControlError::None &&
            f.client.lastResponse().value("request_id")==QJsonValue("pipeline-status"),
            "client failed independent pending-ID correlation for pipelined responses");
    }
    {
        RuntimeFixture runtime;
        PeerFixture frontend;
        ClientControlServer server(*runtime.adapter,frontend.policy.principal,"boot-pipeline");
        const auto peer=server.attach(frontend.verify());
        expect(peer.has_value(),"coalesced hello/status peer refused");
        const QJsonObject hello{{"schema",ControlSchemaVersion},{"type","hello"},{"request_id","coalesced-hello"},
            {"versions",QJsonArray{ControlSchemaVersion}},{"capabilities",QJsonArray{"status"}}};
        const auto batch=encodeControlFrame(hello)+encodeControlFrame(request("status",{},runtime.snapshot().revision,{},"coalesced-status"));
        expect(server.receive(*peer,batch,1000)==ControlError::None && server.dispatchOne(1000),
            "coalesced hello/status batch did not negotiate and dispatch");
        expect(decode(server.takeOutput(*peer)).value("request_id")==QJsonValue("coalesced-hello") &&
            decode(server.takeOutput(*peer)).value("request_id")==QJsonValue("coalesced-status") &&
            server.takeOutput(*peer).isEmpty(),"status dropped a queued hello reply from the same bounded input batch");
    }
    {
        SessionFixture f;
        f.runtime.native->waitForStop=true;
        bool delivered=false,stopDispatched=false;
        ControlError received=ControlError::InternalError;
        QTimer timer;
        timer.setInterval(1);
        QObject::connect(&timer,&QTimer::timeout,[&] {
            if (!f.runtime.native->entered) return;
            timer.stop();
            received=f.server.receive(f.peer,f.client.request(request("disconnect","inflight-stop",
                f.runtime.snapshot().revision,{},"inflight-stop-request")),1000);
            stopDispatched=f.server.dispatchOne(1000);
            delivered=true;
        });
        timer.start();
        expect(f.server.receive(f.peer,f.client.request(request("connect","inflight-start",f.runtime.snapshot().revision,
            {},"inflight-start-request")),1000)==ControlError::None && f.server.dispatchOne(1000),
            "inflight Stop fixture did not dispatch Start");
        timer.stop();
        expect(delivered && received==ControlError::None && stopDispatched && f.runtime.native->cancels>0U &&
            f.runtime.native->connects==1U && !f.runtime.snapshot().desired.connected,
            "actual nested runtime event loop blocked the separate explicit Stop lane during Connect");
        f.runtime.controller->retry();f.runtime.controller->processNetworkChangeForTesting();
        expect(f.runtime.native->connects==1U,"late native callback revived Start after inflight typed Stop");
    }
    for (const bool reused : {false,true}) {
        SessionFixture f;
        const auto before=f.runtime.snapshot();
        expect(f.server.receive(f.peer,f.client.request(request("connect","queued-dead",before.revision)),1000)==
            ControlError::None,"queued peer test did not enqueue Start");
        if (reused) ++f.frontend.held->observed->creationTime;
        else f.frontend.held->observed.reset();
        (void)f.server.dispatchOne(1000);
        expect(f.runtime.native->connects==0U && f.runtime.snapshot().revision==before.revision &&
            f.server.pendingCommands()==0U,"dead/PID-reused queued frontend reached A4/native effect");
    }
    {
        SessionFixture f;
        const auto before=f.runtime.snapshot();
        const auto oldTicket=f.runtime.state.ticket();
        expect(f.server.receive(f.peer,f.client.request(request("connect","queued-owner-revoked",before.revision)),1000)==
            ControlError::None,"queued owner fixture did not enqueue Start");
        f.runtime.state.owner.host->revoke();
        expect(!oldTicket.run([] {}) && f.runtime.state.ticket().epoch()>oldTicket.epoch(),
            "queued owner fixture did not revoke old A3 epoch while exposing a fresh ticket");
        (void)f.server.dispatchOne(1000);
        expect(f.runtime.native->connects==0U && f.runtime.snapshot().revision==before.revision &&
            f.server.pendingCommands()==0U,"queued callback exchanged revoked A3 ticket for fresh Start authority");
    }
    {
        SessionFixture f;
        const auto before=f.runtime.snapshot();
        expect(f.server.receive(f.peer,f.client.request(request("connect","expired-queued",before.revision)),1000)==
            ControlError::None,"deadline fixture did not enqueue Start before expiry");
        (void)f.server.dispatchOne(2001);
        expect(f.runtime.native->connects==0U && f.runtime.snapshot().revision==before.revision &&
            f.server.pendingCommands()==0U,"queued Start crossed its expired deadline");
        expectError(decode(f.server.takeOutput(f.peer)),"deadline_exceeded","expired queued command lost typed deadline error");
    }
    {
        SessionFixture f;
        const auto before=f.runtime.snapshot();
        QByteArray batch;
        for (unsigned i=0;i<static_cast<unsigned>(MaximumControlFramesPerAppend)+1U;++i)
            batch+=encodeControlFrame(request("connect",QString("batch-%1").arg(i),before.revision,{},QString("batch-r-%1").arg(i)));
        expect(f.server.receive(f.peer,batch,1000)==ControlError::BatchLimitExceeded && f.server.pendingCommands()==0U &&
            f.runtime.native->connects==0U && f.runtime.snapshot().revision==before.revision,
            "oversized command batch partially enqueued before rejection");
    }
    {
        SessionFixture f;
        f.runtime.native->beforeConnect=[&] { f.frontend.held->observed.reset(); };
        const auto before=f.runtime.snapshot().revision;
        expect(f.server.receive(f.peer,f.client.request(request("connect","inflight-dead",before)),1000)==
            ControlError::None,"inflight peer fixture did not queue Start");
        expect(f.server.dispatchOne(1000),"inflight operation was not dispatched");
        const auto durable=f.runtime.snapshot();
        expect(f.runtime.native->connects==1U && durable.desired.connected,
            "peer death during admitted native work revoked retained intent");
        expect(f.server.receive(f.peer,encodeControlFrame(request("disconnect","after-death",durable.revision)),1000)==
            ControlError::AuthorizationRequired && f.server.pendingCommands()==0U,
            "dead inflight peer queued another command");
    }
    for (const unsigned malformed : {0U,1U,2U}) {
        SessionFixture f;
        const auto before=f.runtime.snapshot();
        QByteArray input;
        if (malformed==0U) input=QByteArray::fromHex("000000017b");
        if (malformed==1U) input=QByteArray::fromHex("00100001");
        if (malformed==2U) input=encodeControlFrame(request("agent.shutdown","privileged",before.revision));
        expect(f.server.receive(f.peer,input,1000)!=ControlError::None && f.server.pendingCommands()==0U &&
            f.runtime.native->connects==0U && f.runtime.snapshot().revision==before.revision,
            "malformed/oversized/arbitrary agent verb reached command enqueue or A4 effects");
    }
    std::cout<<"PASS actual orchestrator dispatch: replay/CAS/query/unknown/retired IDs/exact receipts/stale revoke/held peers/framing\n";
}

void eventResnapshot()
{
    SessionFixture f;
    f.status(true);
    expect(!f.client.needsResnapshot(),"initial status did not establish event coordinates");
    f.server.publishSnapshot();
    expect(f.client.receive(f.server.takeOutput(f.peer))==ControlError::None && !f.client.needsResnapshot(),
        "contiguous server event did not follow initial snapshot");
    f.server.publishSnapshot();
    expect(!f.server.takeOutput(f.peer).isEmpty(),"gap fixture could not discard a server event");
    f.server.publishSnapshot();
    expect(f.client.receive(f.server.takeOutput(f.peer))==ControlError::ResyncRequired && f.client.needsResnapshot(),
        "missing server event did not require explicit resnapshot");
    f.server.publishSnapshot();
    expect(f.client.receive(f.server.takeOutput(f.peer))==ControlError::ResyncRequired,
        "event cleared a detected gap without explicit snapshot");
    f.status(true);
    expect(!f.client.needsResnapshot(),"explicit snapshot did not recover the event cursor");
    f.server.publishSnapshot();
    expect(f.client.receive(f.server.takeOutput(f.peer))==ControlError::None,"event after resnapshot remained rejected");
    auto changed=f.client.snapshot();
    changed.runtimeBootId="boot-a5-new";++changed.sequence;
    const QJsonObject event{{"schema",ControlSchemaVersion},{"type","event"},{"runtime_boot_id",changed.runtimeBootId},
        {"sequence",QString::number(changed.sequence)},{"revision",QString::number(changed.revision)},
        {"owner_epoch",QString::number(changed.ownerEpoch)},{"kind","snapshot"},{"payload",snapshotToJson(changed)}};
    expect(f.client.receive(encodeControlFrame(event))==ControlError::ResyncRequired && f.client.needsResnapshot(),
        "runtime boot change was accepted as a contiguous event");
    f.status(true);f.server.publishSnapshot();
    expect(f.client.receive(f.server.takeOutput(f.peer))==ControlError::None && !f.client.needsResnapshot(),
        "explicit snapshot did not recover after boot change");
    f.runtimePeer.held->observed.reset();
    expect(f.client.snapshot().connectionState==ConnectionState::Unknown && f.client.lastResponse().isEmpty(),
        "dead held runtime remained known through cached frontend accessors");
    f.server.publishSnapshot();
    expect(f.client.receive(f.server.takeOutput(f.peer))==ControlError::AuthorizationRequired,
        "frontend accepted output from a dead held runtime identity");
    expect(f.client.snapshot().connectionState==ConnectionState::Unknown && f.client.needsResnapshot(),
        "runtime channel loss retained a known connection state");
    {
        PeerFixture frontend;
        ClientControlClient wrongRole(frontend.verify(),frontend.policy.principal);
        expect(wrongRole.hello("wrong-role").isEmpty() &&
            wrongRole.receive(QByteArray{})==ControlError::AuthorizationRequired,
            "frontend role was accepted as the authenticated runtime");
    }
    {
        SessionFixture correlated;
        correlated.status();
        expect(!correlated.client.request(request("status",{},correlated.runtime.snapshot().revision,{},"expected-reply")).isEmpty(),
            "response correlation fixture could not encode request");
        const auto foreign=snapshotResponseEnvelope("foreign-reply",correlated.client.snapshot());
        expect(correlated.client.receive(encodeControlFrame(foreign))==ControlError::InvalidEnvelope &&
            correlated.client.lastResponse().isEmpty() && correlated.client.snapshot().connectionState==ConnectionState::Unknown,
            "uncorrelated response changed projected frontend state");
    }
    {
        SessionFixture redacted;
        expect(!redacted.client.request(request("status",{},redacted.runtime.snapshot().revision,{},"redacted-reply")).isEmpty(),
            "response redaction fixture could not encode request");
        auto error=errorEnvelope("redacted-reply",ControlError::OperationalFailure);
        error.insert("raw_error","password=fixture-must-never-project");
        expect(redacted.client.receive(encodeControlFrame(error))==ControlError::InvalidEnvelope &&
            redacted.client.lastResponse().isEmpty(),"raw error/secret field was projected by frontend response handling");
    }
    std::cout<<"PASS actual server/client event flow: gap/boot resnapshot/contiguous resume/dead runtime unknown\n";
}

void slowConsumer()
{
    ControlServerLimits limits;
    limits.commands=2U;limits.stopCommands=1U;limits.outputFrames=3U;limits.outputBytes=64*1024;
    SessionFixture f(limits);
    expect(f.call("connect","slow-start").value("ok").toBool(),"slow consumer fixture Start failed");
    f.status(true);
    for (unsigned i=0;i<100U;++i) {
        f.server.publishSnapshot();
        expect(f.server.outputFrames(f.peer)<=limits.outputFrames && f.server.outputBytes(f.peer)<=limits.outputBytes,
            "slow output consumer exceeded bounded per-peer frame/byte queue");
    }
    unsigned resync=0U,outputs=0U;
    for (;;) {
        const auto output=f.server.takeOutput(f.peer);
        if (output.isEmpty()) break;
        ++outputs;
        if (decode(output).value("kind")==QJsonValue("resync_required")) ++resync;
    }
    expect(!f.server.attached(f.peer) || resync==1U,"overflow neither closed consumer nor emitted one resync_required");
    expect(outputs<=limits.outputFrames,"overflow retained unbounded output history");
    PeerFixture healthyFrontend;
    auto id=f.server.attach(healthyFrontend.verify());
    expect(id.has_value(),"overflow prevented an independent healthy frontend attaching");
    const auto healthy=*id;
    ClientControlClient client(f.runtimePeer.verify(),healthyFrontend.policy.principal);
    expect(f.server.receive(healthy,client.hello("healthy-hello"),1000)==ControlError::None &&
        client.receive(f.server.takeOutput(healthy))==ControlError::None,"healthy frontend negotiation failed");
    const auto revision=f.runtime.snapshot().revision;
    for (unsigned i=0U;i<limits.commands;++i)
        expect(f.server.receive(healthy,client.request(request("status",{},revision,{},QString("q-%1").arg(i))),1000)==
            ControlError::None,"normal command queue filled before configured bound");
    const auto full=f.server.receive(healthy,client.request(request("status",{},revision,{},"queue-full")),1000);
    expect(full==ControlError::Busy && f.server.pendingCommands()==limits.commands,"normal command queue exceeded bound");
    expect(f.server.receive(healthy,client.request(request("disconnect","priority-stop",revision,{},"stop-lane")),1000)==
        ControlError::None,"full normal/output queue blocked separate explicit Stop lane");
    expect(f.server.dispatchOne(1000),"separate Stop lane did not dispatch");
    expect(!f.runtime.snapshot().desired.connected && f.runtime.native->disconnects>0U,
        "slow output/normal backlog blocked durable/native Stop");
    expect(f.server.pendingCommands()==limits.commands,"Stop failed to outrank pending ordinary commands");
    f.runtime.controller->retry();f.runtime.controller->processNetworkChangeForTesting();
    expect(f.runtime.native->connects==1U,"slow consumer path revived Start after explicit Stop");
    {
        SessionFixture pending;
        pending.status(true);
        const auto pendingRevision=pending.runtime.snapshot().revision;
        for (unsigned i=0;i<64U;++i)
            expect(!pending.client.request(request("status",{},pendingRevision,{},QString("pending-normal-%1").arg(i))).isEmpty(),
                "frontend normal pending metadata filled before its bound");
        expect(pending.client.request(request("status",{},pendingRevision,{},"pending-normal-full")).isEmpty(),
            "frontend normal pending metadata exceeded its bound");
        for (unsigned i=0;i<8U;++i)
            expect(!pending.client.request(request("disconnect",QString("pending-stop-%1").arg(i),pendingRevision,{},
                QString("pending-stop-request-%1").arg(i))).isEmpty(),"full frontend normal pending metadata blocked Stop reserve");
        expect(pending.client.request(request("disconnect","pending-stop-overflow",pendingRevision,{},"pending-stop-full")).isEmpty(),
            "frontend Stop pending reserve exceeded its bound");
        const auto current=pending.client.snapshot();
        const QJsonObject overflow{{"schema",ControlSchemaVersion},{"type","event"},{"runtime_boot_id",current.runtimeBootId},
            {"sequence",QString::number(current.sequence+1U)},{"revision",QString::number(current.revision)},
            {"owner_epoch",QString::number(current.ownerEpoch)},{"kind","resync_required"},{"payload",QJsonObject{}}};
        expect(pending.client.receive(encodeControlFrame(overflow))==ControlError::ResyncRequired &&
            pending.client.needsResnapshot(),"overflow did not invalidate frontend event state");
        pending.status(true);
        pending.server.publishSnapshot();
        expect(pending.client.receive(pending.server.takeOutput(pending.peer))==ControlError::None &&
            !pending.client.needsResnapshot(),"overflow left normal pending metadata permanently blocking explicit resnapshot");
        expect(!pending.client.request(request("disconnect","post-barrier-stop",pendingRevision,{},"post-barrier-stop-request")).isEmpty(),
            "explicit snapshot barrier did not free interrupted priority Stop metadata");
    }
    for (const auto& queryCommand:{QString("operation.status"),QString("status")}) {
        SessionFixture backlog;
        backlog.status(true);
        const auto backlogRevision=backlog.runtime.snapshot().revision;
        for (unsigned i=0;i<64U;++i) {
            const auto parameters=queryCommand=="operation.status" ? QJsonObject{{"operation_id","not-recorded"}} : QJsonObject{};
            const auto frame=backlog.client.request(request(queryCommand,{},backlogRevision,parameters,
                QString("actual-backlog-%1").arg(i)));
            expect(!frame.isEmpty() && backlog.server.receive(backlog.peer,frame,1000)==ControlError::None,
                "actual output backlog did not admit all 64 bounded queries");
        }
        for (unsigned i=0;i<64U;++i) expect(backlog.server.dispatchOne(1000),"actual output backlog lost a queued query");
        unsigned markers=0U,late=0U;
        for (;;) {
            const auto frame=backlog.server.takeOutput(backlog.peer);
            if (frame.isEmpty()) break;
            if (decode(frame).value("kind")==QJsonValue("resync_required")) {
                ++markers;
                expect(backlog.client.receive(frame)==ControlError::ResyncRequired,
                    "actual output overflow marker did not require explicit snapshot");
            } else {
                ++late;
                expect(backlog.client.receive(frame)==ControlError::None,
                    "valid interrupted late query reply poisoned the frontend channel");
            }
        }
        expect(markers==1U && late>0U && backlog.client.needsResnapshot(),
            "actual overflow did not retain one marker followed by bounded late replies");
        expect(backlog.client.request(request("status",{},backlogRevision,{},"actual-backlog-63")).isEmpty(),
            "retired correlation identity was reused before explicit snapshot barrier");
        expect(backlog.transact(request("status",{},backlogRevision,{{"watch",true}},"actual-resnapshot-barrier")).value("ok").toBool(),
            "fresh explicit resnapshot barrier was not served");
        expect(!backlog.client.needsResnapshot(),"actual overflow could not recover by explicit status snapshot");
        expect(backlog.call("disconnect","actual-post-overflow-stop").value("ok").toBool(),
            "actual overflow recovery exhausted frontend priority Stop admission");
        const auto reused=backlog.client.request(request("status",{},backlog.runtime.snapshot().revision,{},"actual-backlog-63"));
        expect(!reused.isEmpty() && backlog.server.receive(backlog.peer,reused,1000)==ControlError::None &&
            backlog.server.dispatchOne(1000) && backlog.client.receive(backlog.server.takeOutput(backlog.peer))==ControlError::None,
            "snapshot barrier failed to retire interrupted request identities");
    }
    {
        SessionFixture bounded;
        bounded.status(true);
        const auto boundedRevision=bounded.runtime.snapshot().revision;
        const auto coordinates=bounded.client.snapshot();
        const QJsonObject marker{{"schema",ControlSchemaVersion},{"type","event"},{"runtime_boot_id",coordinates.runtimeBootId},
            {"sequence",QString::number(coordinates.sequence+1U)},{"revision",QString::number(coordinates.revision)},
            {"owner_epoch",QString::number(coordinates.ownerEpoch)},{"kind","resync_required"},{"payload",QJsonObject{}}};
        for (unsigned round=0;round<2U;++round) {
            for (unsigned i=0;i<64U;++i)
                expect(!bounded.client.request(request("status",{},boundedRevision,{},QString("bounded-%1-normal-%2").arg(round).arg(i))).isEmpty(),
                    "bounded retired-correlation fixture normal budget unavailable");
            for (unsigned i=0;i<8U;++i)
                expect(!bounded.client.request(request("disconnect",QString("bounded-%1-stop-%2").arg(round).arg(i),boundedRevision,{},
                    QString("bounded-%1-stop-request-%2").arg(round).arg(i))).isEmpty(),
                    "bounded retired-correlation fixture priority budget unavailable");
            const auto result=bounded.client.receive(encodeControlFrame(marker));
            expect(result==(round==0U ? ControlError::ResyncRequired : ControlError::BatchLimitExceeded),
                "repeated interrupted correlation exceeded its bounded capacity or failed to close");
        }
        expect(bounded.client.snapshot().connectionState==ConnectionState::Unknown &&
            bounded.client.request(request("disconnect","after-close",boundedRevision,{},"after-close-request")).isEmpty(),
            "correlation exhaustion left an authenticated-looking channel or unbounded Stop request path");
    }
    std::cout<<"PASS bounded output and command budgets: one resync/close, independent priority Stop, no runtime backpressure\n";
}
} // namespace

int main(int argc,char** argv)
{
    QCoreApplication application(argc,argv);
    QTemporaryDir settingsRoot;
    if (!settingsRoot.isValid()) { std::cerr<<"FAIL isolated QSettings root unavailable\n";return 1; }
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,settingsRoot.path());
    QCoreApplication::setOrganizationName("DevourA5Fixture");
    QCoreApplication::setApplicationName("RuntimeControlServer");
    try {
        expect(argc==2,"one exact A5 behavior selector required");
        const std::string mode=argv[1];
        if (mode=="operation-dispatch") operationDispatch();
        else if (mode=="event-resnapshot") eventResnapshot();
        else if (mode=="slow-consumer") slowConsumer();
        else throw std::runtime_error("unknown A5 behavior selector");
        return 0;
    } catch (const std::exception& error) {
        std::cerr<<"FAIL "<<error.what()<<'\n';return 1;
    }
}
