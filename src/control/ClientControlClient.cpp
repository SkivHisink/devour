#include "control/ClientControlClient.h"
#include "control/CommandCatalog.h"

#include <QJsonArray>
#include <QSet>
#include <cmath>
#include <initializer_list>
#include <optional>
#include <utility>

namespace devour::control {
namespace {
constexpr std::size_t MaximumPendingRequests=64U;
constexpr std::size_t MaximumPendingStops=8U;
constexpr std::size_t MaximumCorrelationEntries=144U;

bool identifier(const QJsonValue& value)
{
    if (!value.isString()) return false;
    const auto text=value.toString();
    if (text.isEmpty() || text.size()>MaximumControlIdentifierLength) return false;
    for (const auto character:text) {
        const auto u=character.unicode();
        if (!((u>='a' && u<='z') || (u>='A' && u<='Z') || (u>='0' && u<='9') ||
            u=='-' || u=='_' || u=='.' || u==':')) return false;
    }
    return true;
}
bool unsignedValue(const QJsonValue& value,quint64* result)
{
    if (!value.isString()) return false;
    bool ok=false;
    const auto text=value.toString();
    const auto parsed=text.toULongLong(&ok,10);
    if (!ok || QString::number(parsed)!=text) return false;
    *result=parsed;
    return true;
}
bool onlyFields(const QJsonObject& object,std::initializer_list<const char*> allowed)
{
    for (auto i=object.begin();i!=object.end();++i) {
        bool found=false;
        for (const auto* field:allowed) if (i.key()==QLatin1String(field)) { found=true;break; }
        if (!found) return false;
    }
    return true;
}
std::optional<ControlError> parseError(const QJsonValue& value)
{
    if (!value.isString()) return {};
    for (int i=0;i<=static_cast<int>(ControlError::InternalError);++i) {
        const auto error=static_cast<ControlError>(i);
        if (controlErrorCode(error)==value.toString()) return error;
    }
    return {};
}
bool validRequest(const QJsonObject& object)
{
    if (!onlyFields(object,{"schema","type","request_id","operation_id","expected_revision","deadline_unix_ms",
            "command","parameters","transient_secret","confirmation_token","confirmation_review"}) || object.value("schema")!=QJsonValue(ControlSchemaVersion) ||
        object.value("type")!=QJsonValue("request") || !identifier(object.value("request_id")) ||
        !identifier(object.value("command")) || !object.value("parameters").isObject()) return false;
    quint64 revision=0;
    if (!unsignedValue(object.value("expected_revision"),&revision)) return false;
    const auto deadline=object.value("deadline_unix_ms");
    const auto milliseconds=deadline.toDouble(-1);
    if (!deadline.isDouble() || !std::isfinite(milliseconds) || milliseconds<=0 ||
        milliseconds>9007199254740991.0 || milliseconds!=std::floor(milliseconds)) return false;
    const auto* descriptor=findCommand(object.value("command").toString());
    if (!descriptor || descriptor->effect==CommandEffect::LocalPresentation ||
        !validateCommandParameters(*descriptor,object.value("parameters").toObject())) return false;
    if (object.contains("confirmation_review") &&
        (object.value("confirmation_review")!=QJsonValue(true) || !descriptor->confirmationRequired)) return false;
    if (object.contains("confirmation_token") &&
        (!descriptor->confirmationRequired || object.contains("confirmation_review") ||
            !identifier(object.value("confirmation_token")))) return false;
    if (descriptor->effect==CommandEffect::Mutation) {
        if (!identifier(object.value("operation_id"))) return false;
    } else if (object.contains("operation_id")) return false;
    if (object.contains("transient_secret")) {
        if (descriptor->secretInput!=SecretInputPolicy::PrivateInput || !object.value("transient_secret").isString()) return false;
        SensitiveInput secret(object.value("transient_secret").toString().toUtf8());
        if (secret.empty() || secret.bytes().size()>MaximumSecretInputBytes || secret.bytes().contains('\0')) return false;
    }
    return true;
}
bool resyncEvent(const QJsonObject& object)
{
    quint64 sequence=0,revision=0,ownerEpoch=0;
    return onlyFields(object,{"schema","type","runtime_boot_id","sequence","revision","owner_epoch","kind","payload"}) &&
        object.value("schema")==QJsonValue(ControlSchemaVersion) && object.value("type")==QJsonValue("event") &&
        identifier(object.value("runtime_boot_id")) && unsignedValue(object.value("sequence"),&sequence) &&
        unsignedValue(object.value("revision"),&revision) && unsignedValue(object.value("owner_epoch"),&ownerEpoch) &&
        object.value("kind")==QJsonValue("resync_required") && object.value("payload").isObject() &&
        object.value("payload").toObject().isEmpty();
}
} // namespace

ClientControlClient::ClientControlClient(std::shared_ptr<const AuthenticatedRuntimePeer> peer,RuntimePrincipal principal)
    :peer_(std::move(peer)),principal_(std::move(principal)) {}

bool ClientControlClient::current() const
{
    return peer_ && peer_->identity().role==RuntimePeerRole::Runtime &&
        peer_->identity().principal()==principal_ && peer_->current();
}
QByteArray ClientControlClient::hello(const QString& requestId)
{
    if (!current()) { detach();return {}; }
    if (negotiated_ || !helloRequest_.isEmpty() || !identifier(QJsonValue(requestId))) return {};
    QJsonArray capabilities;
    for (const auto capability:capabilityVocabulary()) capabilities.append(capabilityId(capability));
    const auto frame=encodeControlFrame({{"schema",ControlSchemaVersion},{"type","hello"},{"request_id",requestId},
        {"versions",QJsonArray{ControlSchemaVersion}},{"capabilities",capabilities}});
    if (!frame.isEmpty()) helloRequest_=requestId;
    return frame;
}
QByteArray ClientControlClient::request(const QJsonObject& object)
{
    if (!current()) { detach();return {}; }
    if (!negotiated_ || !validRequest(object)) return {};
    const auto command=object.value("command").toString();
    const bool priority=command=="disconnect" || command=="operation.cancel";
    std::size_t count=0U;
    for (const auto& [pendingId,pending]:pending_) {
        (void)pendingId;
        if (pending.priorityStop==priority) ++count;
    }
    if (count>=(priority ? MaximumPendingStops : MaximumPendingRequests) ||
        pending_.size()+retired_.size()>=MaximumCorrelationEntries) return {};
    const auto id=object.value("request_id").toString();
    if (pending_.contains(id) || retired_.contains(id)) return {};
    const auto frame=encodeControlFrame(object);
    if (frame.isEmpty()) return {};
    pending_.emplace(id,PendingRequest{command,object.value("operation_id").toString(),
        command=="operation.status" ? object.value("parameters").toObject().value("operation_id").toString() : QString{},priority});
    return frame;
}

void ClientControlClient::requireSnapshot()
{
    cursor_=ControlEventCursor{};
    snapshot_.connectionState=ConnectionState::Unknown;
}

ControlError ClientControlClient::accept(const QJsonObject& object)
{
    if (object.value("schema")!=QJsonValue(ControlSchemaVersion)) return ControlError::VersionMismatch;
    const auto type=object.value("type").toString();
    if (type=="hello_reply") {
        if (negotiated_ || helloRequest_.isEmpty()) return ControlError::HandshakeAlreadyComplete;
        if (!onlyFields(object,{"schema","type","request_id","selected_version","maximum_frame_bytes",
                "maximum_secret_input_bytes","capabilities"}) || object.value("request_id")!=QJsonValue(helloRequest_) ||
            object.value("selected_version")!=QJsonValue(ControlSchemaVersion) ||
            object.value("maximum_frame_bytes")!=QJsonValue(static_cast<int>(MaximumControlFrameBytes)) ||
            object.value("maximum_secret_input_bytes")!=QJsonValue(static_cast<int>(MaximumSecretInputBytes)) ||
            !object.value("capabilities").isArray() || object.value("capabilities").toArray().size()>MaximumSnapshotListItems)
            return ControlError::InvalidEnvelope;
        QSet<QString> seen;
        for (const auto value:object.value("capabilities").toArray()) {
            Capability capability;
            if (!identifier(value) || !parseCapabilityId(value.toString(),&capability) || seen.contains(value.toString()))
                return ControlError::InvalidEnvelope;
            seen.insert(value.toString());
        }
        negotiated_=true;helloRequest_.clear();
        return ControlError::None;
    }
    if (!negotiated_) return ControlError::HandshakeRequired;
    if (type=="event") {
        const bool overflow=object.value("kind")==QJsonValue("resync_required");
        if (overflow && !resyncEvent(object)) return ControlError::InvalidEnvelope;
        const auto result=cursor_.accept(object);
        if (result!=ControlError::None) {
            snapshot_.connectionState=ConnectionState::Unknown;
            if (overflow) {
                // The caller retains operation IDs for exact A4 query. Retired
                // metadata validates late replies without projecting them or
                // occupying either active budget. A new explicit snapshot is
                // the FIFO barrier that permits forgetting remaining entries.
                if (pending_.size()+retired_.size()>=MaximumCorrelationEntries) {
                    detach();return ControlError::BatchLimitExceeded;
                }
                for (auto& [id,pending]:pending_) retired_.emplace(id,RetiredRequest{std::move(pending),false});
                pending_.clear();
            }
            return result;
        }
        if (object.value("kind")==QJsonValue("snapshot")) {
            ClientSnapshot projected;
            if (!snapshotFromJson(object.value("payload").toObject(),&projected)) {
                requireSnapshot();return ControlError::InvalidEnvelope;
            }
            snapshot_=std::move(projected);
        } else {
            const auto payload=object.value("payload").toObject();
            const PendingOperationSnapshot operation{payload.value("operation_id").toString(),
                payload.value("command").toString(),payload.value("state").toString()};
            bool replaced=false;
            for (auto& item:snapshot_.pendingOperations) if (item.operationId==operation.operationId) {
                item=operation;replaced=true;break;
            }
            if (!replaced) {
                if (snapshot_.pendingOperations.size()>=MaximumPendingOperations) {
                    requireSnapshot();return ControlError::ResyncRequired;
                }
                snapshot_.pendingOperations.append(operation);
            }
            (void)unsignedValue(object.value("sequence"),&snapshot_.sequence);
            (void)unsignedValue(object.value("revision"),&snapshot_.revision);
            (void)unsignedValue(object.value("owner_epoch"),&snapshot_.ownerEpoch);
            if (snapshotToJson(snapshot_).isEmpty()) { requireSnapshot();return ControlError::ResyncRequired; }
        }
        return ControlError::None;
    }
    if (type!="response" || !identifier(object.value("request_id"))) return ControlError::InvalidEnvelope;
    const auto id=object.value("request_id").toString();
    const auto found=pending_.find(id);
    const auto late=retired_.find(id);
    const bool retired=found==pending_.end();
    if (retired && (late==retired_.end() || late->second.observed)) return ControlError::InvalidEnvelope;
    const auto pending=retired ? late->second.request : found->second;
    const auto consume=[&] {
        if (retired) late->second.observed=true;
        else pending_.erase(found);
    };
    const auto error=parseError(object.value("error_code"));
    if (!error) return ControlError::InvalidEnvelope;
    if (*error!=ControlError::None) {
        const auto operationId=object.value("operation_id").toString();
        if ((!operationId.isEmpty() && operationId!=pending.operationId) ||
            object!=errorEnvelope(id,*error,operationId)) return ControlError::InvalidEnvelope;
        consume();
        if (retired) return ControlError::None;
        response_=errorEnvelope(id,*error,operationId);
        if (*error==ControlError::ResyncRequired) requireSnapshot();
        return *error;
    }
    if (object.contains("workflow")) {
        if (object.value("command")!=QJsonValue(pending.command) ||
            object.value("operation_id").toString()!=pending.operationId || !workflowResponseFromJson(object) ||
            (pending.command=="operation.status" && object.value("workflow").toObject().value("payload").toObject().value("operation_id")!=QJsonValue(pending.queryTarget)))
            return ControlError::InvalidEnvelope;
        quint64 sequence{},revision{},ownerEpoch{};
        if (!unsignedValue(object.value("sequence"),&sequence) || !unsignedValue(object.value("revision"),&revision) ||
            !unsignedValue(object.value("owner_epoch"),&ownerEpoch)) return ControlError::InvalidEnvelope;
        const auto bootId=object.value("runtime_boot_id").toString();
        consume();
        if (retired) return ControlError::None;
        response_=object;
        if (snapshot_.runtimeRunning && (snapshot_.runtimeBootId!=bootId || sequence<snapshot_.sequence ||
            revision<snapshot_.revision || ownerEpoch<snapshot_.ownerEpoch)) {
            requireSnapshot();return ControlError::ResyncRequired;
        }
        return ControlError::None;
    }
    if (object.contains("snapshot")) {
        if ((pending.command!="status" && pending.command!="runtime.status") || !object.value("snapshot").isObject())
            return ControlError::InvalidEnvelope;
        ClientSnapshot projected;
        if (!snapshotFromJson(object.value("snapshot").toObject(),&projected) ||
            object!=snapshotResponseEnvelope(id,projected)) return ControlError::InvalidEnvelope;
        consume();
        if (retired) return ControlError::None;
        if (snapshot_.runtimeRunning && snapshot_.runtimeBootId==projected.runtimeBootId &&
            (projected.sequence<snapshot_.sequence || projected.revision<snapshot_.revision ||
                projected.ownerEpoch<snapshot_.ownerEpoch)) {
            requireSnapshot();return ControlError::ResyncRequired;
        }
        snapshot_=std::move(projected);
        cursor_.resnapshot(snapshot_);
        response_=snapshotResponseEnvelope(id,snapshot_);
        retired_.clear();
        return cursor_.needsResnapshot() ? ControlError::ResyncRequired : ControlError::None;
    }
    if (!object.value("operation").isObject()) return ControlError::InvalidEnvelope;
    const auto payload=object.value("operation").toObject();
    const PendingOperationSnapshot operation{payload.value("operation_id").toString(),payload.value("command").toString(),
        payload.value("state").toString()};
    if ((pending.command=="operation.status" && operation.operationId!=pending.queryTarget) ||
        (pending.command!="operation.status" && (operation.command!=pending.command || operation.operationId!=pending.operationId)))
        return ControlError::InvalidEnvelope;
    quint64 sequence=0,revision=0,ownerEpoch=0;
    const auto bootId=object.value("runtime_boot_id").toString();
    if (!unsignedValue(object.value("sequence"),&sequence) || !unsignedValue(object.value("revision"),&revision) ||
        !unsignedValue(object.value("owner_epoch"),&ownerEpoch) ||
        object!=operationResponseEnvelope(id,bootId,sequence,revision,ownerEpoch,operation)) return ControlError::InvalidEnvelope;
    consume();
    if (retired) return ControlError::None;
    response_=operationResponseEnvelope(id,bootId,sequence,revision,ownerEpoch,operation);
    if (snapshot_.runtimeRunning && (snapshot_.runtimeBootId!=bootId || sequence<snapshot_.sequence ||
        revision<snapshot_.revision || ownerEpoch<snapshot_.ownerEpoch)) {
        requireSnapshot();return ControlError::ResyncRequired;
    }
    return ControlError::None;
}

ControlError ClientControlClient::receive(const QByteArray& bytes)
{
    receivedResponses_.clear();
    if (!current()) { detach();return ControlError::AuthorizationRequired; }
    const auto objects=decoder_.append(bytes);
    if (decoder_.error()!=ControlError::None) {
        const auto error=decoder_.error();detach();return error;
    }
    ControlError result=ControlError::None;
    for (const auto& object:objects) {
        if (!current()) { detach();return ControlError::AuthorizationRequired; }
        const auto responseId=object.value("request_id").toString();
        const bool wasPending=object.value("type")==QJsonValue("response") && pending_.contains(responseId);
        const auto error=accept(object);
        if(wasPending && !pending_.contains(responseId) && object==response_) receivedResponses_.append(response_);
        if (error!=ControlError::None) {
            // A canonical error response is useful queryable protocol data. A
            // malformed reply has no projection and invalidates the channel.
            const bool canonicalError=wasPending && !pending_.contains(responseId) && object==response_ &&
                response_.value("ok")==QJsonValue(false);
            if (error!=ControlError::ResyncRequired && !canonicalError) { detach();return error; }
            if (result==ControlError::None) result=error;
        }
    }
    return result;
}
bool ClientControlClient::needsResnapshot() const { return !current() || cursor_.needsResnapshot(); }
const ClientSnapshot& ClientControlClient::snapshot() const
{
    static const ClientSnapshot unknown;
    return current() ? snapshot_ : unknown;
}
const QJsonObject& ClientControlClient::lastResponse() const
{
    static const QJsonObject empty;
    return current() ? response_ : empty;
}
void ClientControlClient::detach()
{
    peer_.reset();decoder_.reset();cursor_=ControlEventCursor{};snapshot_=ClientSnapshot{};response_={};receivedResponses_.clear();
    helloRequest_.clear();pending_.clear();retired_.clear();negotiated_=false;
}
} // namespace devour::control
