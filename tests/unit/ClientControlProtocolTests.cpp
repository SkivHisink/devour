#include "control/ClientSnapshot.h"
#include "control/CommandCatalog.h"
#include "control/ControlProtocol.h"

#include <QCoreApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QSet>
#include <functional>
#include <iostream>
#include <limits>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using namespace devour::control;
void expect(bool value, const char* message) { if (!value) throw std::runtime_error(message); }

QByteArray rawFrame(const QByteArray& body)
{
    const auto n=static_cast<quint32>(body.size());
    QByteArray frame(4, '\0');
    for(int i=0;i<4;++i) frame[i]=static_cast<char>((n>>(24-8*i))&255);
    return frame+body;
}
QJsonObject hello()
{
    QJsonArray caps;
    for(auto cap:capabilityVocabulary()) caps.append(capabilityId(cap));
    return {{"schema",1},{"type","hello"},{"request_id","a5-hello"},
        {"versions",QJsonArray{1}},{"capabilities",caps}};
}
ControlSession session()
{
    ControlSession value(capabilityVocabulary());
    expect(value.negotiate(hello())==ControlError::None,"handshake fixture refused");
    return value;
}
QJsonObject request(const QString& command="connect", bool mutation=true)
{
    QJsonObject result{{"schema",1},{"type","request"},{"request_id","a5-request"},
        {"command",command},{"expected_revision","5"},{"deadline_unix_ms",2000},
        {"parameters",QJsonObject{}}};
    if(mutation) result.insert("operation_id","a5-operation");
    return result;
}
ClientSnapshot snapshot()
{
    ClientSnapshot s;
    s.runtimeBootId="a5-boot"; s.runtimeRunning=true;
    s.sequence=10; s.revision=5; s.ownerEpoch=7;
    s.connectionState=ConnectionState::OfflineProtected;
    s.coverage=Coverage::FullDevice; s.protectionMode=ProtectionMode::Strict;
    s.protectionActive=true; s.desiredConnected=true;
    s.route={"entry-a","exit-b","xray"};
    s.accounts={{"account-a",QString::fromUtf8("Тестовый аккаунт"),true}};
    s.keys={{"key-a","Public metadata",true}};
    s.entries={{"entry-a","Entry A",true,true,CapabilityReason::None,0,LatencySource::RuntimeProbe}};
    s.exits={{"exit-b","Exit B",true,true,CapabilityReason::None,{},LatencySource::Unknown}};
    s.protocols={{"xray","Xray",true,true,CapabilityReason::None,{},LatencySource::Unknown}};
    s.capabilities={{Capability::Status,true,CapabilityReason::None},
        {Capability::Connect,false,CapabilityReason::AuthorizationRequired}};
    s.pendingOperations={{"a5-operation","connect","outcome_unknown"}};
    s.profile={ProfileHealth::Valid,RenewalState::RetryScheduled,2000000000000ULL};
    s.reserve={ReserveState::Ready,{"entry-c","exit-b","hysteria2"}};
    s.lifetime={RuntimeSupervisor::UserManager,false,true,false};
    return s;
}
QJsonObject event(quint64 sequence=11, quint64 revision=5)
{
    return {{"schema",1},{"type","event"},{"runtime_boot_id","a5-boot"},
        {"sequence",QString::number(sequence)},{"revision",QString::number(revision)},
        {"owner_epoch","7"},{"kind","operation"},{"payload",QJsonObject{
            {"operation_id","a5-operation"},{"command","connect"},{"state","outcome_unknown"}}}};
}

void frameRoundTrip()
{
    const QJsonObject original{{"schema",1},{"text",QString::fromUtf8("Привет, 世界")}};
    ControlError error=ControlError::InternalError;
    const auto frame=encodeControlFrame(original,&error);
    expect(error==ControlError::None && frame.size()>4,"UTF-8 encoder failed");
    quint32 size=0;
    for(int i=0;i<4;++i) size=(size<<8)|static_cast<unsigned char>(frame[i]);
    expect(size==static_cast<quint32>(frame.size()-4),"frame header is not network byte count");
    ControlFrameDecoder decoder;
    QVector<QJsonObject> objects;
    for(qsizetype i=0;i<frame.size();++i) objects.append(decoder.append(frame.mid(i,1)));
    expect(objects.size()==1 && objects.front()==original && decoder.finish()==ControlError::None,
        "fragmented UTF-8 round trip failed");
    decoder.reset();
    objects=decoder.append(frame+frame);
    expect(objects.size()==2 && objects[0]==original && objects[1]==original,
        "coalesced frame round trip failed");
}
void invalidFrames()
{
    for(const auto& body:std::vector<QByteArray>{"not-json","[]","{","{}{}",
        "{\"x\":1,\"x\":2}","{\"x\":1,\"\\u0078\":2}"}) {
        ControlFrameDecoder decoder;
        expect(decoder.append(rawFrame(body)).isEmpty() && decoder.error()==ControlError::InvalidJson,
            "malformed, duplicate or non-object JSON accepted");
        expect(decoder.append(rawFrame("{}")).isEmpty(),"terminal decoder resumed after error");
    }
    const std::vector<QByteArray> badUtf8{
        QByteArray("\xef\xbb\xbf{}"),
        QByteArray("{\"x\":\"")+QByteArray::fromHex("c0af")+"\"}",
        QByteArray("{\"x\":\"")+QByteArray::fromHex("eda080")+"\"}",
        QByteArray("{\"x\":\"")+QByteArray::fromHex("f4908080")+"\"}"};
    for(const auto& body:badUtf8) {
        ControlFrameDecoder decoder;
        expect(decoder.append(rawFrame(body)).isEmpty() && decoder.error()==ControlError::InvalidUtf8,
            "BOM, overlong, surrogate or oversized Unicode scalar accepted");
    }
    ControlFrameDecoder zero;
    expect(zero.append(QByteArray(4,'\0')).isEmpty() && zero.error()==ControlError::MalformedFrame,
        "zero-length frame accepted");
    ControlFrameDecoder header;
    header.append(QByteArray(3,'\0'));
    expect(header.finish()==ControlError::MalformedFrame,"partial header accepted at EOF");
    ControlFrameDecoder body;
    body.append(rawFrame("{}").chopped(1));
    expect(body.finish()==ControlError::MalformedFrame,"partial body accepted at EOF");
    QByteArray nested("{\"x\":");
    nested+=QByteArray(70,'['); nested+='0'; nested+=QByteArray(70,']'); nested+='}';
    ControlFrameDecoder depth;
    expect(depth.append(rawFrame(nested)).isEmpty() && depth.error()==ControlError::InvalidJson,
        "unbounded JSON depth accepted");
}
void atomicDecodeAndBounds()
{
    const auto good=rawFrame("{\"schema\":1}");
    for(const auto& bad:std::vector<QByteArray>{rawFrame("{"),QByteArray(4,'\0'),
        rawFrame("{\"x\":1,\"x\":2}")}) {
        ControlFrameDecoder decoder;
        expect(decoder.append(good+bad).isEmpty() && decoder.error()!=ControlError::None,
            "malformed append partially released earlier command frames");
    }
    QByteArray tooLarge(4,'\0');
    const quint32 length=MaximumControlFrameBytes+1;
    for(int i=0;i<4;++i) tooLarge[i]=static_cast<char>((length>>(24-8*i))&255);
    ControlFrameDecoder decoder;
    expect(decoder.append(tooLarge).isEmpty() && decoder.error()==ControlError::FrameTooLarge,
        "oversized length not refused before body allocation");
    const auto overhead=QJsonDocument(QJsonObject{{"padding",""}}).toJson(QJsonDocument::Compact).size();
    QJsonObject max{{"padding",QString(MaximumControlFrameBytes-overhead,QLatin1Char('x'))}};
    ControlError error;
    const auto exact=encodeControlFrame(max,&error);
    expect(error==ControlError::None && exact.size()==MaximumControlFrameBytes+4,
        "inclusive 1 MiB encode boundary failed");
    decoder.reset();
    expect(decoder.append(exact).size()==1,"maximum permitted frame refused");
    max.insert("extra",true);
    expect(encodeControlFrame(max,&error).isEmpty() && error==ControlError::FrameTooLarge,
        "oversized encode accepted");
    QByteArray batch;
    for(qsizetype i=0;i<MaximumControlFramesPerAppend;++i) batch+=good;
    decoder.reset();
    expect(decoder.append(batch).size()==MaximumControlFramesPerAppend,"bounded frame batch refused");
    decoder.reset();
    expect(decoder.append(batch+good).isEmpty() && decoder.error()==ControlError::BatchLimitExceeded,
        "frame count overflow was partially dispatched");
    decoder.reset();
    expect(decoder.append(QByteArray(MaximumControlFrameBytes+5,'x')).isEmpty()
        && decoder.error()==ControlError::BatchLimitExceeded,"unbounded append accepted");
}
void handshakeContract()
{
    ControlSession peer({Capability::Status,Capability::Connect});
    expect(peer.acceptRequest(request(),5,1000)==ControlError::HandshakeRequired,"pre-hello request accepted");
    auto malformed=hello(); malformed.insert("versions",QJsonArray{2});
    expect(peer.negotiate(malformed)==ControlError::VersionMismatch && !peer.negotiated(),
        "unsupported version selected");
    malformed=hello(); malformed.insert("versions",QJsonArray{1,1});
    expect(peer.negotiate(malformed)==ControlError::InvalidEnvelope,"duplicate version accepted");
    malformed=hello(); malformed.insert("versions",QJsonArray{1.5});
    expect(peer.negotiate(malformed)==ControlError::InvalidEnvelope,"fractional version accepted");
    malformed=hello(); malformed.insert("capabilities",QJsonArray{"status","status"});
    expect(peer.negotiate(malformed)==ControlError::InvalidEnvelope,"duplicate capability accepted");
    malformed=hello(); malformed.insert("token","SYNTHETIC_SECRET");
    expect(peer.negotiate(malformed)==ControlError::InvalidEnvelope,"unknown hello field accepted");
    auto offered=hello(); auto caps=offered.value("capabilities").toArray();
    caps.append("future_optional"); offered.insert("capabilities",caps);
    QJsonObject reply;
    expect(peer.negotiate(offered,&reply)==ControlError::None && peer.negotiatedCapabilities().size()==2
        && reply.value("selected_version")==QJsonValue(1),"capability intersection negotiation failed");
    expect(peer.negotiate(hello())==ControlError::HandshakeAlreadyComplete,"live session renegotiated");
    expect(peer.acceptRequest(request("reconnect"),5,1000)==ControlError::UnsupportedCapability,
        "unnegotiated capability accepted");
}
void requestValidationAndReplaySeam()
{
    auto peer=session();
    ControlRequest output;
    expect(peer.acceptRequest(request(),5,1000,&output)==ControlError::None
        && output.operationId=="a5-operation" && output.expectedRevision==5,"typed mutation refused");
    expect(peer.acceptRequest(request(),6,1000)==ControlError::RevisionConflict,
        "default standalone CAS policy lost");
    expect(peer.acceptRequest(request(),6,1000,&output,RequestRevisionPolicy::AuthorityOwnsReplay)
        ==ControlError::None && output.expectedRevision==5 && output.operationId=="a5-operation",
        "session bypassed A4 same-ID replay authority");
    expect(peer.acceptRequest(request(),5,2000)==ControlError::DeadlineExceeded,"expired deadline accepted");
    for(const auto& revision:QJsonArray{5,"05","-1","18446744073709551616","5.0"}) {
        auto bad=request(); bad.insert("expected_revision",revision);
        expect(peer.acceptRequest(bad,5,1000)==ControlError::InvalidRequest,"noncanonical revision accepted");
    }
    auto bad=request(); bad.remove("operation_id");
    expect(peer.acceptRequest(bad,5,1000)==ControlError::InvalidRequest,"mutation identity omitted");
    bad=request(); bad.insert("unexpected","SYNTHETIC_SECRET");
    expect(peer.acceptRequest(bad,5,1000)==ControlError::InvalidRequest,"unknown request field accepted");
    bad=request(); bad.insert("parameters",QJsonObject{{"password","SYNTHETIC_SECRET"}});
    expect(peer.acceptRequest(bad,5,1000)==ControlError::InvalidRequest,"untyped secret parameter accepted");
    bad=request(); bad.insert("deadline_unix_ms",1000.5);
    expect(peer.acceptRequest(bad,5,1000)==ControlError::InvalidRequest,"fractional deadline accepted");
    bad=request(); bad.insert("command","execute-agent-command");
    expect(peer.acceptRequest(bad,5,1000)==ControlError::UnsupportedCommand,"generic privileged verb accepted");
    expect(peer.acceptRequest(request("help",false),5,1000)==ControlError::UnsupportedCommand,
        "presentation command reached runtime");
    expect(peer.acceptRequest(request("status",false),9,1000)==ControlError::None,
        "query incorrectly required revision CAS");
    auto query=request("operation.status",false);
    query.insert("parameters",QJsonObject{{"operation_id","a5-operation"}});
    expect(peer.acceptRequest(query,9,1000)==ControlError::None,"same-ID operation query refused");
}
void sensitiveInputIsolation()
{
    auto peer=session(); auto privateRequest=request("activate");
    expect(peer.acceptRequest(privateRequest,5,1000)==ControlError::InvalidRequest,
        "daemon guessed absent private input");
    const QByteArray secret="SYNTHETIC_PRIVATE_INPUT_ONLY";
    privateRequest.insert("transient_secret",QString::fromUtf8(secret));
    ControlRequest parsed;
    expect(peer.acceptRequest(privateRequest,5,1000,&parsed)==ControlError::None
        && parsed.sensitiveInput.bytes()==secret,"private input lost");
    const auto metadata=QJsonDocument(safeRequestMetadata(parsed)).toJson();
    expect(!metadata.contains(secret) && !metadata.contains("parameters")
        && !metadata.contains("transient_secret"),"safe metadata projected private data");
    SensitiveInput moved(std::move(parsed.sensitiveInput));
    expect(parsed.sensitiveInput.empty() && moved.bytes()==secret,"move duplicated private buffer");
    moved.clear(); expect(moved.empty(),"private buffer clear failed");
    privateRequest.insert("transient_secret",QString(MaximumSecretInputBytes,QLatin1Char('x')));
    expect(peer.acceptRequest(privateRequest,5,1000)==ControlError::None,"64 KiB secret boundary refused");
    privateRequest.insert("transient_secret",QString::fromUtf8("я").repeated(MaximumSecretInputBytes/2+1));
    expect(peer.acceptRequest(privateRequest,5,1000)==ControlError::InvalidRequest,
        "secret bound counted characters instead of bytes");
    auto misplaced=request(); misplaced.insert("transient_secret",QString::fromUtf8(secret));
    expect(peer.acceptRequest(misplaced,5,1000)==ControlError::InvalidRequest,
        "private input accepted by unrelated command");
    const auto error=QJsonDocument(errorEnvelope("vless://SYNTHETIC_PRIVATE_INPUT_ONLY",
        ControlError::InvalidRequest,"password=SYNTHETIC_PRIVATE_INPUT_ONLY")).toJson();
    expect(!error.contains(secret),"error envelope echoed rejected identifiers");
}
void cursorRequiresResnapshot()
{
    ControlEventCursor cursor;
    expect(cursor.accept(event())==ControlError::ResyncRequired,"event accepted without snapshot");
    cursor.resnapshot(snapshot());
    expect(cursor.accept(event())==ControlError::None && cursor.sequence()==11,"contiguous event refused");
    expect(cursor.accept(event(13))==ControlError::ResyncRequired && cursor.needsResnapshot(),
        "event gap did not require snapshot");
    expect(cursor.accept(event(12))==ControlError::ResyncRequired,"later event healed gap without snapshot");
    for(const auto* field:{"runtime_boot_id","revision","owner_epoch"}) {
        cursor.resnapshot(snapshot()); auto bad=event();
        bad.insert(field,QString(field)=="runtime_boot_id" ? "other-boot" : "0");
        expect(cursor.accept(bad)==ControlError::ResyncRequired,"changed boot/regressed authority accepted");
    }
    cursor.resnapshot(snapshot()); auto bad=event(); auto payload=bad.value("payload").toObject();
    payload.insert("config","SYNTHETIC_SECRET"); bad.insert("payload",payload);
    expect(cursor.accept(bad)==ControlError::InvalidEnvelope,"operation event projected untyped payload");
    cursor.resnapshot(snapshot()); bad=event(); bad.insert("kind","resync_required");
    expect(cursor.accept(bad)==ControlError::ResyncRequired,"slow-consumer marker ignored");
    auto next=snapshot(); next.sequence=11; next.revision=6;
    auto nextEvent=event(11,6); nextEvent.insert("kind","snapshot");
    nextEvent.insert("payload",snapshotToJson(next));
    cursor.resnapshot(snapshot());
    expect(cursor.accept(nextEvent)==ControlError::None,"canonical snapshot event refused");
    cursor.resnapshot(snapshot()); payload=snapshotToJson(next);
    payload.insert("private_key","SYNTHETIC_SECRET"); nextEvent.insert("payload",payload);
    expect(cursor.accept(nextEvent)==ControlError::InvalidEnvelope,
        "wire snapshot event accepted unknown private field");
}
void errorAndSuccessEnvelopes()
{
    QSet<QString> codes;
    for(int i=0;i<=static_cast<int>(ControlError::InternalError);++i) {
        auto value=static_cast<ControlError>(i); const auto code=controlErrorCode(value);
        expect(!code.isEmpty() && !codes.contains(code),"error codes missing or ambiguous");
        for(const QChar c:code) expect((c>=QLatin1Char('a') && c<=QLatin1Char('z'))
            || c==QLatin1Char('_') || (c>=QLatin1Char('0') && c<=QLatin1Char('9')),
            "error code is not stable machine ASCII");
        codes.insert(code);
        const auto encoded=errorEnvelope("a5-request",value,"a5-operation");
        expect(encoded.value("error_code")==QJsonValue(code)
            && encoded.value("exit_code").toInt(-1)==controlErrorExitCode(value),
            "error envelope disagrees with typed code");
    }
    for(const auto& item:std::vector<std::pair<ControlError,QString>>{
        {ControlError::ParameterMismatch,"parameter_mismatch"},{ControlError::AdmissionDenied,"admission_denied"},
        {ControlError::ReceiptMismatch,"receipt_mismatch"},{ControlError::LedgerFull,"ledger_full"},
        {ControlError::Revoked,"revoked"},{ControlError::InvalidTransition,"invalid_transition"}})
        expect(controlErrorCode(item.first)==item.second,"A4 error meaning not preserved");
    expect(controlErrorExitCode(ControlError::OutcomeUnknown)==3
        && controlErrorExitCode(ControlError::UnsupportedCapability)==7,"public exit semantics changed");
    const auto response=snapshotResponseEnvelope("a5-request",snapshot());
    expect(!response.isEmpty() && response.value("ok")==QJsonValue(true)
        && response.value("snapshot").isObject() && !response.contains("operation"),
        "typed snapshot response missing");
    PendingOperationSnapshot op{"a5-operation","connect","outcome_unknown"};
    const auto receipt=operationResponseEnvelope("a5-request","a5-boot",11,6,7,op);
    expect(!receipt.isEmpty() && receipt.value("revision")==QJsonValue("6")
        && receipt.value("operation_id")==QJsonValue("a5-operation")
        && receipt.value("operation").toObject().value("state")==QJsonValue("outcome_unknown"),
        "queryable operation response lost unknown state");
    op.state="assume_rollback";
    expect(operationResponseEnvelope("a5-request","a5-boot",11,6,7,op).isEmpty(),
        "untyped guessed outcome accepted");
    expect(snapshotResponseEnvelope("bad/request",snapshot()).isEmpty(),"invalid response request ID accepted");
    for(auto reason:{FrontendExitReason::Quit,FrontendExitReason::WindowClosed,FrontendExitReason::CtrlC,
        FrontendExitReason::EndOfInput,FrontendExitReason::SshLoss,FrontendExitReason::StdoutClosed,
        FrontendExitReason::FrontendCrash,FrontendExitReason::ControlDisconnected})
        expect(frontendShutdownDisposition(reason)==FrontendShutdownDisposition::Detach,
            "frontend termination acquired Stop authority");
}

void redactionEveryNestedAllowlist()
{
    auto untrusted=snapshotToJson(snapshot());
    expect(!untrusted.isEmpty(),"valid snapshot projection absent");
    const QString secret="SYNTHETIC_SECRET_NEVER_PROJECT";
    untrusted.insert("private_key",secret); untrusted.insert("config",QJsonObject{{"password",secret}});
    for(const auto* field:{"route","traffic","protection","profile","reserve","lifetime"}) {
        auto object=untrusted.value(field).toObject(); object.insert("secret",secret);
        if(QString(field)=="reserve") { auto route=object.value("route").toObject();
            route.insert("configuration",secret); object.insert("route",route); }
        untrusted.insert(field,object);
    }
    for(const auto* field:{"accounts","keys","entries","exits","protocols","capabilities","pending_operations"}) {
        auto list=untrusted.value(field).toArray(); auto item=list[0].toObject();
        item.insert("encrypted_configuration",secret); item.insert("connection_url",secret);
        list[0]=item; untrusted.insert(field,list);
    }
    QJsonObject redacted;
    expect(redactSnapshot(untrusted,&redacted),"allowlist reconstruction refused unknown private fields");
    const auto bytes=QJsonDocument(redacted).toJson();
    expect(!bytes.contains(secret.toUtf8()) && !bytes.contains("private_key")
        && !bytes.contains("connection_url") && !bytes.contains("encrypted_configuration"),
        "private nested field survived redaction");
    ClientSnapshot parsed;
    expect(snapshotFromJson(redacted,&parsed) && parsed.desiredConnected
        && parsed.protectionActive.value_or(false) && parsed.route.exitId=="exit-b",
        "allowlist lost safety metadata");
}
void labelsAndPrecision()
{
    auto s=snapshot(); s.keys[0].label="vless://SYNTHETIC_SECRET";
    s.accounts[0].label=QString("safe")+QChar(0x1b)+"[31m";
    auto bytes=QJsonDocument(snapshotToJson(s)).toJson();
    expect(!bytes.contains("SYNTHETIC_SECRET") && !bytes.contains("\\u001b"),
        "credential-shaped label/control injection survived");
    s=snapshot(); s.revision=std::numeric_limits<quint64>::max();
    s.receivedBytes=std::numeric_limits<quint64>::max();
    const auto exact=snapshotToJson(s);
    expect(exact.value("revision")==QJsonValue("18446744073709551615"),"uint64 revision lost precision");
    ClientSnapshot parsed;
    expect(snapshotFromJson(exact,&parsed) && parsed.revision==s.revision
        && parsed.receivedBytes==s.receivedBytes,"uint64 projection failed round trip");
    for(const auto& invalid:QJsonArray{5,"05","18446744073709551616","-1"}) {
        auto bad=exact; bad.insert("revision",invalid);
        QJsonObject output{{"old",true}}; QString failure;
        expect(!redactSnapshot(bad,&output,&failure) && output.isEmpty()
            && failure=="invalid_snapshot","invalid snapshot returned partial projection");
    }
}
void unknownCoverageAndSemanticBounds()
{
    const auto unknown=snapshotToJson(ClientSnapshot{});
    expect(!unknown.isEmpty(),"unknown snapshot absent");
    for(const auto* field:{"received_bytes","sent_bytes","connected_seconds",
        "received_bytes_per_second","sent_bytes_per_second","last_update_age_ms"})
        expect(unknown.value("traffic").toObject().value(field).isNull(),"unknown measurement implied zero");
    expect(unknown.value("protection").toObject().value("active").isNull(),
        "unknown protection implied released guard");
    auto s=snapshot(); s.mode=ExecutionMode::Proxy;
    expect(snapshotToJson(s).isEmpty(),"proxy claimed full-device coverage");
    s.coverage=Coverage::ProxyApplicationsOnly;
    expect(snapshotToJson(s).isEmpty(),"proxy claimed active system guard");
    s.protectionActive=false; s.protectionMode=ProtectionMode::NoBlocking;
    expect(!snapshotToJson(s).isEmpty(),"honest proxy coverage refused");
    s=snapshot(); s.runtimeRunning=false;
    expect(snapshotToJson(s).isEmpty(),"missing runtime claimed known tunnel state");
    s.connectionState=ConnectionState::Unknown; s.cachedMetadataStale=true;
    expect(!snapshotToJson(s).isEmpty(),"honest absent-runtime metadata refused");
    s=snapshot(); s.capabilities[1].reason=CapabilityReason::None;
    expect(snapshotToJson(s).isEmpty(),"unavailable capability omitted refusal reason");
    s=snapshot(); s.pendingOperations[0].command="execute-agent-command";
    expect(snapshotToJson(s).isEmpty(),"arbitrary operation string projected");
    s=snapshot(); s.entries[0].latencySource=LatencySource::Unknown;
    expect(snapshotToJson(s).isEmpty(),"measured latency omitted provenance");
}
void snapshotSizeBounds()
{
    expect(MaximumSerializedSnapshotBytes+4096==MaximumControlFrameBytes,
        "snapshot lacks response envelope reserve");
    auto s=snapshot(); s.keys[0].label=QString(MaximumMetadataTextLength+1,QLatin1Char('x'));
    expect(snapshotToJson(s).isEmpty(),"oversized metadata label accepted");
    s=snapshot(); s.accounts.clear();
    for(qsizetype i=0;i<=MaximumSnapshotListItems;++i)
        s.accounts.append({QString("account-%1").arg(i),"label",false});
    expect(snapshotToJson(s).isEmpty(),"oversized list accepted");
    s=snapshot(); s.accounts.append(s.accounts.front());
    expect(snapshotToJson(s).isEmpty(),"duplicate metadata identity accepted");
    s=snapshot(); s.pendingOperations.clear();
    for(qsizetype i=0;i<=MaximumPendingOperations;++i)
        s.pendingOperations.append({QString("op-%1").arg(i),"connect","queued"});
    expect(snapshotToJson(s).isEmpty(),"unbounded operation projection accepted");
    s=snapshot(); s.accounts.clear(); s.keys.clear();
    for(qsizetype i=0;i<MaximumSnapshotListItems;++i) {
        MetadataItem item{QString("id-%1").arg(i),QString(MaximumMetadataTextLength,QLatin1Char('x')),false};
        s.accounts.append(item); s.keys.append(item);
    }
    expect(snapshotToJson(s).isEmpty(),"individually bounded lists exceeded total snapshot cap");
}
void catalogGrammarAndAuthority()
{
    QString failure;
    expect(validateCommandCatalog(&failure),"catalog validation failed");
    for(const auto* id:{"help","version","quit","status","runtime.status","runtime.start","connect",
        "disconnect","reconnect","operation.cancel","operation.status","activate","recover",
        "account.list","account.select","account.remove","keys.list","keys.show","keys.add",
        "keys.import","keys.export","keys.select","keys.remove","entries","exits","protocols",
        "entry.select","exit.select","protocol.select","protection.status","protection.pause",
        "protection.release","split.sites","split.apps","lan.status","local-networks.list",
        "profile.renew","logs","diagnostics","update.check","mode.system","mode.proxy",
        "proxy.env","install-server","language"})
        expect(findCommand(QLatin1String(id))!=nullptr,"agreed command grammar family absent");
    for(const auto* id:{"execute-agent-command","agent.dispatch","shell","exec","service.install"})
        expect(findCommand(QLatin1String(id))==nullptr,"generic privileged passthrough entered catalog");
    for(const auto& d:commandCatalog()) {
        expect(!(d.effect!=CommandEffect::Mutation && d.mayStartRuntime),"query may autostart runtime");
        expect(!d.priorityStopLane || d.id=="disconnect" || d.id=="operation.cancel",
            "unrelated command acquired priority Stop lane");
        expect(!d.messageKey.isEmpty() && !capabilityId(d.capability).isEmpty(),"untyped command metadata");
    }
    expect(findCommand("disconnect")->priorityStopLane && findCommand("operation.cancel")->priorityStopLane,
        "Stop/cancel priority lost");
    expect(findCommand("activate")->secretInput==SecretInputPolicy::PrivateInput
        && findCommand("keys.export")->secretInput==SecretInputPolicy::ProtectedDestination,
        "private input/export policy lost");
}
void catalogParameterValidation()
{
    const auto* connect=findCommand("connect");
    expect(connect!=nullptr,"connect descriptor absent");
    expect(validateCommandParameters(*connect,QJsonObject{{"entry_id","entry-a"},{"exit_id","exit-b"},
        {"protocol","xray"},{"wait_seconds",0}}),"typed connect parameters refused");
    for(const auto& invalid:std::vector<QJsonObject>{
        {{"password","SYNTHETIC_SECRET"}},{{"entry_id","vless://SYNTHETIC_SECRET"}},
        {{"wait_seconds",-1}},{{"wait_seconds",0.5}},{{"wait_seconds",2147483648.0}},
        {{"account_id","account-a"}}})
        expect(!validateCommandParameters(*connect,invalid),"unknown/invalid connect parameter accepted");
    const auto* query=findCommand("operation.status");
    expect(query && !validateCommandParameters(*query,{})
        && validateCommandParameters(*query,QJsonObject{{"operation_id","a5-operation"}}),
        "operation query identity contract lost");
    const auto* protection=findCommand("protection.mode");
    expect(protection && !validateCommandParameters(*protection,QJsonObject{{"mode","arbitrary"}}),
        "arbitrary protection mode accepted");
    const auto* exporter=findCommand("keys.export");
    expect(exporter && !validateCommandParameters(*exporter,QJsonObject{{"key_id","key-a"},{"output","safe.out"}})
        && validateCommandParameters(*exporter,QJsonObject{{"key_id","key-a"},{"output","safe.out"},
            {"include_secrets",true}}),"explicit private export consent lost");
}
void capabilityVocabularyAndNegativeAvailability()
{
    QSet<QString> ids;
    for(auto cap:capabilityVocabulary()) {
        const auto id=capabilityId(cap); Capability parsed;
        expect(!id.isEmpty() && !ids.contains(id) && parseCapabilityId(id,&parsed) && parsed==cap,
            "ambiguous capability vocabulary");
        ids.insert(id);
    }
    Capability unused;
    expect(!parseCapabilityId("execute-agent-command",&unused),"agent verb became product capability");
    for(auto reason:{CapabilityReason::NotImplemented,CapabilityReason::AuthorizationRequired,
        CapabilityReason::StoreLocked,CapabilityReason::OwnerConflict,CapabilityReason::RecipientRebindRequired,
        CapabilityReason::SupervisorUnavailable,CapabilityReason::CredentialSourceUnavailable}) {
        CapabilityReason parsed;
        expect(parseCapabilityReasonId(capabilityReasonId(reason),&parsed) && parsed==reason,
            "typed unavailable reason lost");
    }
    ControlSession peer({Capability::Status});
    expect(peer.negotiate(hello())==ControlError::None,"status-only session negotiation failed");
    for(const auto* command:{"connect","disconnect","reconnect","runtime.start","protection.release",
        "activate","install-server"}) {
        auto req=request(command);
        if(QString(command)=="activate") req.insert("transient_secret","SYNTHETIC_PRIVATE_INPUT");
        if(QString(command)=="install-server") {
            req.insert("transient_secret","SYNTHETIC_PRIVATE_INPUT");
            req.insert("parameters",QJsonObject{{"host","example.invalid"},{"user","operator"},
                {"host_key_fingerprint","SHA256:SYNTHETIC"}});
        }
        expect(peer.acceptRequest(req,5,1000)==ControlError::UnsupportedCapability,
            "catalog presence enabled unavailable mutation");
    }
}
struct Case { const char* group; const char* name; void(*run)(); };
const Case Cases[]={
    {"protocol","frame-round-trip",frameRoundTrip},
    {"protocol","invalid-frames",invalidFrames},
    {"protocol","atomic-append-and-bounds",atomicDecodeAndBounds},
    {"protocol","handshake",handshakeContract},
    {"protocol","request-validation-and-a4-replay",requestValidationAndReplaySeam},
    {"protocol","sensitive-input-isolation",sensitiveInputIsolation},
    {"protocol","event-cursor-resnapshot",cursorRequiresResnapshot},
    {"protocol","typed-envelopes-and-exits",errorAndSuccessEnvelopes},
    {"snapshot-redaction","nested-allowlist",redactionEveryNestedAllowlist},
    {"snapshot-redaction","labels-and-uint64-precision",labelsAndPrecision},
    {"snapshot-redaction","unknown-coverage-and-semantics",unknownCoverageAndSemanticBounds},
    {"snapshot-redaction","snapshot-bounds",snapshotSizeBounds},
    {"command-catalog","grammar-and-authority",catalogGrammarAndAuthority},
    {"command-catalog","parameter-validation",catalogParameterValidation},
    {"command-catalog","capability-negatives",capabilityVocabularyAndNegativeAvailability},
};
}
int main(int argc,char** argv)
{
    QCoreApplication application(argc,argv);
    std::string selected=argc>1 ? argv[1] : "";
    if(selected.rfind("cli-a5.",0)==0) selected.erase(0,7);
    unsigned count=0,failed=0;
    for(const auto& test:Cases) {
        if(!selected.empty() && selected!=test.group) continue;
        ++count;
        try { test.run(); std::cout<<"PASS "<<test.group<<'/'<<test.name<<'\n'; }
        catch(const std::exception& error) { ++failed; std::cerr<<"FAIL "<<test.group<<'/'
            <<test.name<<": "<<error.what()<<'\n'; }
    }
    if(!count) { std::cerr<<"Unknown A5 selector: "<<selected<<'\n'; return 2; }
    std::cout<<"A5 cases="<<count<<" failed="<<failed<<'\n';
    return failed ? 1 : 0;
}
