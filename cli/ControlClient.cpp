#include "cli/ControlClient.h"
#include "control/ClientControlClient.h"
#include "control/CommandCatalog.h"
#ifdef _WIN32
#include "control/windows/WindowsRuntimePipe.h"
#include "control/windows/WindowsRuntimePeerVerifier.h"
#include "runtime/windows/WindowsRuntimeSupervisor.h"
#endif
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QElapsedTimer>
#include <QEventLoop>
#include <QThread>
#include <QJsonArray>
#include <QUuid>
#include <algorithm>
#include <chrono>
#include <span>
#include <utility>

namespace devour::cli {
using namespace control;
namespace {
QString newId() { return QUuid::createUuid().toString(QUuid::WithoutBraces); }
int boundedTimeout(int value) { return std::clamp(value,1,5000); }
bool identifier(const QString& value)
{
    if(value.isEmpty() || value.size()>MaximumControlIdentifierLength)return false;
    for(const auto character:value) {
        const auto u=character.unicode();
        if(!((u>='a' && u<='z') || (u>='A' && u<='Z') || (u>='0' && u<='9') ||
            u=='-' || u=='_' || u=='.' || u==':'))return false;
    }
    return true;
}
bool decimal(const QJsonValue& value,quint64* result)
{
    if(!value.isString())return false;
    bool valid{};const auto text=value.toString();
    *result=text.toULongLong(&valid);
    return valid && QString::number(*result)==text;
}

// Native framing is payload-only. This adapter preserves exact A5 bytes and
// verifies the held runtime process before hello or any command is sent.
// Its native execution/console lifetime acceptance remains an A12 gate.
#ifdef _WIN32
class NativeChannel final:public ControlChannel {
public:
    NativeChannel(std::unique_ptr<WindowsRuntimePipe> pipe,
        std::shared_ptr<const AuthenticatedRuntimePeer> peer,RuntimePrincipal principal)
        :pipe_(std::move(pipe)),peer_(std::move(peer)),principal_(std::move(principal)) {}
    std::shared_ptr<const AuthenticatedRuntimePeer> runtimePeer() const override { return peer_; }
    RuntimePrincipal principal() const override { return principal_; }
    ChannelExchange exchange(const QByteArray& frame,int timeout) override
    {
        if(!pipe_ || !peer_ || !peer_->current())return {{},false,ControlError::AuthorizationRequired};
        QElapsedTimer budget;budget.start();
        auto remaining=[&] { return std::max(0,timeout-static_cast<int>(budget.elapsed())); };
        bool sent{};
        if(!frame.isEmpty()) {
            if(frame.size()<5 || frame.size()>static_cast<qsizetype>(MaximumControlFrameBytes)+4)
                return {{},false,ControlError::InvalidEnvelope};
            quint32 size{};for(qsizetype i=0;i<4;++i)size=(size<<8U)|static_cast<unsigned char>(frame[i]);
            if(size!=static_cast<quint32>(frame.size()-4))return {{},false,ControlError::InvalidEnvelope};
            // A failed native write can already have supplied bytes. Treat any
            // attempted write conservatively as possibly sent, never rollback.
            sent=true;
            if(!pipe_->writeFrame(std::span<const std::uint8_t>(
                reinterpret_cast<const std::uint8_t*>(frame.constData()+4),
                static_cast<std::size_t>(frame.size()-4)),std::chrono::milliseconds(remaining())))
                return {{},sent,ControlError::OperationalFailure};
        }
        if(remaining()==0)return {{},sent,ControlError::DeadlineExceeded};
        const auto payload=pipe_->readFrame(std::chrono::milliseconds(remaining()));
        if(!payload)return {{},sent,ControlError::OperationalFailure};
        QByteArray response(4,'\0');const auto size=static_cast<quint32>(payload->size());
        for(int i=0;i<4;++i)response[i]=static_cast<char>((size>>(24-8*i))&0xff);
        response.append(reinterpret_cast<const char*>(payload->data()),static_cast<qsizetype>(payload->size()));
        return {std::move(response),sent,ControlError::None};
    }
    void detach() noexcept override { if(pipe_)pipe_->close(); }
    ~NativeChannel() override { detach(); }
private:
    std::unique_ptr<WindowsRuntimePipe> pipe_;
    std::shared_ptr<const AuthenticatedRuntimePeer> peer_;
    RuntimePrincipal principal_;
};
#endif

std::unique_ptr<ControlChannel> openNative(int timeout)
{
#ifdef _WIN32
    const auto user=runtime::captureCurrentRuntimeInteractiveUser();
    if(!user || !user->primaryToken || !user->interactive || user->elevated ||
        user->systemAccount || !user->principal.sessionId)return {};
    WindowsRuntimePeerConfiguration configuration;
    configuration.endpoint.principal=user->principal;
    configuration.endpoint.pipeName=runtimePipeName(user->principal);
    const auto root=QDir::toNativeSeparators(QCoreApplication::applicationDirPath()).toUtf8().toStdString();
    configuration.installedRoot=root;
    configuration.runtimeReceiptPath=root+"\\devour-clientd.receipt";
    configuration.frontendReceiptPath=root+"\\devour-frontend.receipt";
    // No argv/environment endpoint, principal, receipt, root or trust override.
    auto pipe=WindowsRuntimePipe::connectClient(configuration.endpoint,std::chrono::milliseconds(timeout));
    if(!pipe)return {};
    const WindowsRuntimePeerVerifier verifier(configuration);
    auto peer=verifier.verify(pipe->nativeHandle(),RuntimePeerRole::Runtime);
    if(!peer || peer->contractOnly()) { pipe->close();return {}; }
    return std::make_unique<NativeChannel>(std::move(pipe),std::move(peer),user->principal);
#else
    (void)timeout;return {};
#endif
}

struct RpcResult { QJsonObject response;ControlError error{ControlError::None};bool sent{}; };
class Session final {
public:
    explicit Session(std::unique_ptr<ControlChannel> channel,int timeout)
        :channel_(std::move(channel)),peer_(channel_->runtimePeer()),principal_(channel_->principal()),
          protocol_(peer_,principal_),timeout_(timeout) {}
    ~Session() { channel_->detach(); }
    bool current() const
    {
        return peer_ && peer_->current() && peer_->identity().role==RuntimePeerRole::Runtime &&
            peer_->identity().principal()==principal_;
    }
    ControlError hello()
    {
        if(!current())return ControlError::AuthorizationRequired;
        auto frame=protocol_.hello(newId());
        if(frame.isEmpty())return ControlError::AuthorizationRequired;
        auto received=channel_->exchange(frame,timeout_);
        { SensitiveInput discarded(std::move(frame));discarded.clear(); }
        if(received.error!=ControlError::None)return received.error;
        if(received.framedReply.isEmpty())return ControlError::DeadlineExceeded;
        const auto accepted=protocol_.receive(received.framedReply);
        if(accepted!=ControlError::None)return accepted;
        // The canonical validator owns hello authentication/shape. Retain only
        // its typed advertised capabilities so absent A10 effects fail before
        // sending a mutation, rather than treating rejection as a lost outcome.
        ControlFrameDecoder decoder;
        const auto replies=decoder.append(received.framedReply);
        if(decoder.error()!=ControlError::None || decoder.finish()!=ControlError::None || replies.size()!=1 ||
            replies.front().value("type")!=QJsonValue("hello_reply"))return ControlError::InvalidEnvelope;
        for(const auto value:replies.front().value("capabilities").toArray()) {
            Capability capability;
            if(!parseCapabilityId(value.toString(),&capability))return ControlError::InvalidEnvelope;
            capabilities_.append(capability);
        }
        return ControlError::None;
    }
    RpcResult request(QJsonObject request,int timeoutMilliseconds=0)
    {
        RpcResult result;
        if(!current()) { result.error=ControlError::AuthorizationRequired;return result; }
        const auto* descriptor=findCommand(request.value("command").toString());
        if(!descriptor || !capabilities_.contains(descriptor->capability)) {
            result.error=ControlError::UnsupportedCapability;return result;
        }
        const auto id=request.value("request_id").toString();
        auto frame=protocol_.request(request);
        request.remove("transient_secret");
        if(frame.isEmpty()) { result.error=ControlError::InvalidRequest;return result; }
        QElapsedTimer budget;budget.start();
        const auto timeout=timeoutMilliseconds>0?std::min(timeout_,timeoutMilliseconds):timeout_;
        for(qsizetype count=0;count<MaximumControlFramesPerAppend;++count) {
            const auto remaining=timeout-static_cast<int>(budget.elapsed());
            if(remaining<=0) { result.error=ControlError::DeadlineExceeded;break; }
            auto received=channel_->exchange(frame,remaining);
            result.sent=result.sent || received.requestSent;
            { SensitiveInput discarded(std::move(frame));discarded.clear(); }
            if(received.error!=ControlError::None) { result.error=received.error;break; }
            if(received.framedReply.isEmpty()) { result.error=ControlError::DeadlineExceeded;break; }
            const auto error=protocol_.receive(received.framedReply);
            for(const auto& response:protocol_.lastReceivedResponses()) {
                if(response.value("request_id")==QJsonValue(id)) { result.response=response;return result; }
            }
            if(error!=ControlError::None && error!=ControlError::ResyncRequired) { result.error=error;break; }
        }
        if(result.error==ControlError::None)result.error=ControlError::BatchLimitExceeded;
        return result;
    }
private:
    std::unique_ptr<ControlChannel> channel_;
    std::shared_ptr<const AuthenticatedRuntimePeer> peer_;
    RuntimePrincipal principal_;
    ClientControlClient protocol_;
    QVector<Capability> capabilities_;
    int timeout_;
};
std::shared_ptr<Session> openSession(const ControlClientOptions& options,ControlError* error)
{
    *error=options.channelUnavailableError;
    if(!options.openChannel)return {};
    try {
        auto channel=options.openChannel();
        if(!channel)return {};
        auto session=std::make_shared<Session>(std::move(channel),boundedTimeout(options.timeoutMilliseconds));
        *error=session->hello();
        if(*error!=ControlError::None)return {};
        return session;
    }catch(...) { *error=ControlError::OperationalFailure;return {}; }
}
QJsonObject requestObject(const QString& command,const QJsonObject& parameters,
    const QString& operationId,quint64 revision,int timeout)
{
    QJsonObject request{{"schema",ControlSchemaVersion},{"type","request"},{"request_id",newId()},
        {"command",command},{"parameters",parameters},{"expected_revision",QString::number(revision)},
        {"deadline_unix_ms",static_cast<double>(QDateTime::currentMSecsSinceEpoch()+timeout)}};
    if(!operationId.isEmpty())request.insert("operation_id",operationId);
    return request;
}
QJsonObject rpcEnvelope(const std::shared_ptr<Session>& session,QJsonObject request,bool mutation,int timeoutMilliseconds=0)
{
    const auto id=request.value("request_id").toString(),operationId=request.value("operation_id").toString();
    try {
        const auto result=session->request(std::move(request),timeoutMilliseconds);
        if(!result.response.isEmpty())return result.response;
        // A sent mutation with a lost, malformed, uncorrelated or unauthorized
        // reply remains queryable by its original identity. There is no retry.
        return errorEnvelope(id,mutation && result.sent?ControlError::OutcomeUnknown:result.error,operationId);
    } catch (...) {
        // A transport exception may occur after dispatch. No exception text or
        // private payload is a diagnostic, and a mutation is never retried.
        return errorEnvelope(id,mutation?ControlError::OutcomeUnknown:ControlError::OperationalFailure,operationId);
    }
}
} // namespace

struct ControlClient::State {
    std::optional<CapturedOperation> captured;
    std::shared_ptr<Session> session;
    std::shared_ptr<const void> cleanupAuthority;
    bool diagnosticStartSealed{};
    std::shared_ptr<Session> logSession,exportSession;
    QJsonObject logCursor;
    QString exportOperation;
};
ControlClientOptions nativeControlClientOptions(int timeout)
{
    timeout=boundedTimeout(timeout);
#if defined(__linux__) && !defined(__ANDROID__)
    // Deliberately no SID/Windows-pipe, UID socket, grants or agent fallback.
    // The refusal is lazy: local help/version remain available without I/O.
    return {[timeout] { return openNative(timeout); },timeout,ControlError::UnsupportedCapability};
#else
    return {[timeout] { return openNative(timeout); },timeout};
#endif
}
ControlClient::ControlClient(ControlClientOptions options)
    :state_(std::make_shared<State>()),options_(std::move(options))
{
    options_.timeoutMilliseconds=boundedTimeout(options_.timeoutMilliseconds);
    if(!options_.openChannel)options_=nativeControlClientOptions(options_.timeoutMilliseconds);
}
std::optional<CapturedOperation> captureOperation(const QJsonObject& envelope)
{
    const auto operation=envelope.value("operation").toObject();
    if(envelope.value("ok")!=QJsonValue(true) || operation.value("command")!=QJsonValue("connect") ||
        envelope.value("operation_id")!=operation.value("operation_id"))return {};
    CapturedOperation captured;
    captured.operationId=operation.value("operation_id").toString();
    captured.runtimeBootId=envelope.value("runtime_boot_id").toString();
    quint64 sequence{};
    if(!decimal(envelope.value("sequence"),&sequence) || !decimal(envelope.value("owner_epoch"),&captured.ownerEpoch) ||
        !decimal(envelope.value("revision"),&captured.revision))return {};
    const auto canonical=operationResponseEnvelope(envelope.value("request_id").toString(),captured.runtimeBootId,
        sequence,captured.revision,captured.ownerEpoch,
        {captured.operationId,"connect",operation.value("state").toString()});
    return !canonical.isEmpty() && canonical==envelope?std::optional<CapturedOperation>(captured):std::nullopt;
}
QJsonObject ControlClient::execute(const QString& command,const QJsonObject& parameters,
    SensitiveInput input,const QString& suppliedOperationId,std::optional<quint64> expectedRevision,bool confirmed)
{
    const auto* descriptor=findCommand(command);
    if(!descriptor || descriptor->effect==CommandEffect::LocalPresentation ||
        !validateCommandParameters(*descriptor,parameters))return errorEnvelope("cli-input",ControlError::InvalidRequest);
    const bool mutation=descriptor->effect==CommandEffect::Mutation;
    if((!mutation && ((!descriptor->confirmationRequired && expectedRevision) || !suppliedOperationId.isEmpty())) ||
        (!suppliedOperationId.isEmpty() && !identifier(suppliedOperationId)) ||
        (descriptor->secretInput==SecretInputPolicy::PrivateInput && input.empty() &&
            !(command=="local-networks.join" && parameters.contains("network_id"))))
        return errorEnvelope("cli-input",ControlError::InvalidRequest);
    if(!input.empty() && (descriptor->secretInput!=SecretInputPolicy::PrivateInput ||
        input.bytes().size()>MaximumSecretInputBytes || input.bytes().contains('\0') ||
        QString::fromUtf8(input.bytes()).toUtf8()!=input.bytes()))return errorEnvelope("cli-input",ControlError::InvalidRequest);
    const auto operationId=mutation?(suppliedOperationId.isEmpty()?newId():suppliedOperationId):QString{};
    if(command=="connect") {
        state_->captured.reset();state_->session.reset();state_->cleanupAuthority.reset();state_->diagnosticStartSealed=false;
    }
    ControlError error;auto session=openSession(options_,&error);
    if(!session) {
#if defined(__linux__) && !defined(__ANDROID__)
        if(error==ControlError::UnsupportedCapability)
            return errorEnvelope("linux-unsupported-until-A17",error,operationId);
#endif
        return errorEnvelope("cli-connect",error,operationId);
    }
    const bool emergency=command=="disconnect" && (parameters.value("emergency_owner_stop")==QJsonValue(true) || !expectedRevision);
    quint64 revision=expectedRevision.value_or(0U);
    if((mutation || descriptor->confirmationRequired) && !expectedRevision && !emergency) {
        const auto snapshot=rpcEnvelope(session,requestObject("status",{}, {},0U,options_.timeoutMilliseconds),false);
        if(snapshot.value("ok")!=QJsonValue(true))return snapshot;
        if(!decimal(snapshot.value("snapshot").toObject().value("revision"),&revision))
            return errorEnvelope("cli-preflight",ControlError::InvalidEnvelope,operationId);
    }
    QString confirmationToken;
    if(descriptor->confirmationRequired && confirmed) {
        auto review=requestObject(command,parameters,operationId,revision,options_.timeoutMilliseconds);
        review.insert("confirmation_review",true);
        if(!input.empty())review.insert("transient_secret",QString::fromUtf8(input.bytes()));
        // Reviewing the exact request grants no backend mutation. A lost review
        // never causes an automatic effect, and a grant stays on this held peer.
        const auto reviewed=rpcEnvelope(session,std::move(review),false);
        QJsonObject workflow;
        if(!workflowResponseFromJson(reviewed,&workflow))return reviewed;
        if(workflow.value("status")!=QJsonValue("confirmation_required"))return reviewed;
        confirmationToken=workflow.value("payload").toObject().value("confirmation_token").toString();
        if(!identifier(confirmationToken))return errorEnvelope("cli-confirmation",ControlError::InvalidEnvelope,operationId);
        quint64 reviewRevision{};
        if(reviewed.value("command")!=QJsonValue(command) || reviewed.value("operation_id").toString()!=operationId ||
            !decimal(reviewed.value("revision"),&reviewRevision) || reviewRevision!=revision)
            return errorEnvelope("cli-confirmation",ControlError::RevisionConflict,operationId);
    }
    auto effectiveParameters=parameters;
    if(emergency)effectiveParameters.insert("emergency_owner_stop",true);
    auto request=requestObject(command,effectiveParameters,operationId,emergency?0U:revision,options_.timeoutMilliseconds);
    if(!confirmationToken.isEmpty())request.insert("confirmation_token",confirmationToken);
    if(!input.empty())request.insert("transient_secret",QString::fromUtf8(input.bytes()));
    input.clear();
    const auto response=rpcEnvelope(session,std::move(request),mutation);
    if(command=="connect") {
        if(const auto captured=captureOperation(response)) {
            state_->captured=captured;state_->session=std::move(session);
            state_->cleanupAuthority=std::make_shared<const unsigned char>(0U);
        }
    }
    if(command=="logs" && parameters.value("follow").toBool() && response.value("workflow").toObject().value("status")==QJsonValue("completed")) {
        state_->logSession=session;state_->logCursor=response.value("workflow").toObject().value("payload").toObject();
    }
    if(command=="diagnostics.export" && response.value("workflow").isObject()) {state_->exportSession=session;state_->exportOperation=operationId;}
    return response;
}
QJsonObject ControlClient::nextWatchSnapshot() { return execute("status"); }
QJsonObject ControlClient::nextLogPage()
{
    if(!state_->logSession)return errorEnvelope("cli-log-follow",ControlError::NotFound);
    const QJsonObject parameters{{"generation",state_->logCursor.value("generation")},{"sequence",state_->logCursor.value("next_sequence")},{"limit",128}};
    const auto reply=rpcEnvelope(state_->logSession,requestObject("logs",parameters,{},0U,options_.timeoutMilliseconds),false);
    if(reply.value("workflow").toObject().value("status")==QJsonValue("completed"))state_->logCursor=reply.value("workflow").toObject().value("payload").toObject();
    return reply;
}
QJsonObject ControlClient::awaitExportArtifact(const QJsonObject& initial)
{
    auto reply=initial;
    if(initial.value("command")!=QJsonValue("diagnostics.export") || !state_->exportSession || initial.value("operation_id").toString()!=state_->exportOperation)return initial;
    QElapsedTimer timer;timer.start();
    for(int count=0;count<64 && timer.elapsed()<options_.timeoutMilliseconds;++count) {
        const auto workflow=reply.value("workflow").toObject();
        if(workflow.value("status")!=QJsonValue("pending") || workflow.value("payload").toObject().contains("text"))return reply;
        QCoreApplication::processEvents(QEventLoop::AllEvents,5);QThread::msleep(25);
        const auto remaining=options_.timeoutMilliseconds-int(timer.elapsed());if(remaining<=0)break;
        const auto observed=rpcEnvelope(state_->exportSession,requestObject("operation.status",{{"operation_id",state_->exportOperation}}, {},0U,remaining),false,remaining);
        if(observed.value("command")!=QJsonValue("operation.status") || observed.value("workflow").toObject().value("payload").toObject().value("operation_id")!=QJsonValue(state_->exportOperation))return observed;
        quint64 sequence{},revision{},owner{};
        if(!decimal(observed.value("sequence"),&sequence) || !decimal(observed.value("revision"),&revision) || !decimal(observed.value("owner_epoch"),&owner))return errorEnvelope("cli-export-observe",ControlError::InvalidEnvelope,state_->exportOperation);
        reply=workflowResponseEnvelope(observed.value("request_id").toString(),"diagnostics.export",observed.value("runtime_boot_id").toString(),sequence,revision,owner,observed.value("workflow").toObject(),state_->exportOperation);
    }
    return reply;
}
QJsonObject ControlClient::awaitDiagnosticStart(const QJsonObject& acceptedStart)
{
    const auto initial=captureOperation(acceptedStart);
    if(!initial || !state_->captured || *initial!=*state_->captured || !state_->session || state_->diagnosticStartSealed)
        return errorEnvelope("cli-diagnostic-start",ControlError::Revoked,
            acceptedStart.value("operation_id").toString());
    // This is completion observation of our just-issued Start before the hold,
    // never an opportunity to renew a cleanup ticket during/after the hold.
    state_->diagnosticStartSealed=true;
    const auto session=state_->session;
    auto originalCleanup=*initial;
    originalCleanup.authority_=state_->cleanupAuthority;
    auto refuse=[&](ControlError error) {
        if(state_->session==session && state_->captured && *state_->captured==*initial)
            (void)cancelCaptured(originalCleanup);
        return errorEnvelope("cli-diagnostic-start",error,initial->operationId);
    };
    QElapsedTimer duration;duration.start();
    auto response=acceptedStart;
    for(;;) {
        const auto observed=captureOperation(response);
        if(state_->session!=session || !state_->captured || *state_->captured!=*initial ||
            !session->current() || !observed || observed->operationId!=initial->operationId ||
            observed->runtimeBootId!=initial->runtimeBootId || observed->ownerEpoch!=initial->ownerEpoch)
            return refuse(ControlError::OutcomeUnknown);
        const auto phase=response.value("operation").toObject().value("state").toString();
        if(phase=="completed") {
            // Bind exactly once to the terminal response on the original peer.
            // runLegacyDiagnosticHold starts its bounded wait only after this.
            state_->captured=*observed;
            return response;
        }
        if(phase=="failed")return refuse(ControlError::OperationalFailure);
        if(phase=="outcome_unknown")return refuse(ControlError::OutcomeUnknown);
        if(phase=="cancel_acknowledged")return refuse(ControlError::Revoked);
        if(phase!="queued" && phase!="running")return refuse(ControlError::OutcomeUnknown);
        QCoreApplication::processEvents(QEventLoop::AllEvents,5);
        auto remaining=options_.timeoutMilliseconds-static_cast<int>(duration.elapsed());
        if(remaining<=0)return refuse(ControlError::OutcomeUnknown);
        QThread::msleep(static_cast<unsigned long>(std::min(5,remaining)));
        remaining=options_.timeoutMilliseconds-static_cast<int>(duration.elapsed());
        if(remaining<=0)return refuse(ControlError::OutcomeUnknown);
        response=rpcEnvelope(session,requestObject("operation.status",{{"operation_id",initial->operationId}},
            {},0U,remaining),false,remaining);
        if(response.value("ok")!=QJsonValue(true))return refuse(ControlError::OutcomeUnknown);
    }
}
std::optional<CapturedOperation> ControlClient::captureForCleanup(const QJsonObject& response) const
{
    const auto metadata=captureOperation(response);
    if(!metadata || !state_->captured || *metadata!=*state_->captured || !state_->session ||
        !state_->session->current() || !state_->cleanupAuthority)return {};
    auto captured=*metadata;
    captured.authority_=state_->cleanupAuthority;
    return captured;
}
QJsonObject ControlClient::cancelCaptured(const CapturedOperation& captured)
{
    // JSON coordinates do not grant authority. Only the exact issued capture
    // with its original held peer/channel may issue this diagnostic cleanup.
    // There is no new discovery, status preflight, revision or authority refresh.
    if(!captured.authority_ || captured.authority_!=state_->cleanupAuthority || !state_->captured ||
        *state_->captured!=captured || !state_->session || !state_->session->current())
        return errorEnvelope("cli-cleanup",ControlError::Revoked,captured.operationId);
    const auto session=state_->session;
    state_->captured.reset();state_->session.reset();state_->cleanupAuthority.reset();
    return rpcEnvelope(session,requestObject("operation.cancel",{{"operation_id",captured.operationId}},
        newId(),captured.revision,options_.timeoutMilliseconds),true);
}
QJsonObject ControlClient::emergencyStop(const QString& operationId)
{
    return execute("disconnect",{{"emergency_owner_stop",true}}, {},operationId,0U);
}
} // namespace devour::cli

