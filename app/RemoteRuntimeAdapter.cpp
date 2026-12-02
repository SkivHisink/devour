#include "app/RemoteRuntimeAdapter.h"
#include "control/CommandCatalog.h"
#include "control/RuntimePresentationSnapshot.h"
#include <QMetaMethod>
#include <QMetaProperty>
#include <QSet>
#include <QUuid>
#include <limits>
#include <algorithm>
#include <initializer_list>
namespace devour::app {
using namespace control;
RemoteRuntimeAdapter::RemoteRuntimeAdapter(std::shared_ptr<const AuthenticatedRuntimePeer> peer,
    RuntimePrincipal principal,Send send,Now now,QObject* parent)
    :QObject(parent),client_(std::move(peer),principal),principal_(std::move(principal)),send_(std::move(send)),now_(std::move(now))
{
    keyPool_=std::make_unique<RemoteKeyPoolModel>();
    metadataController_=std::make_unique<RemoteClientMetadataModel>();
    devicesController_=std::make_unique<RemoteDevicesModel>();
    localNetworkController_=std::make_unique<RemoteLocalNetworkModel>();
    subscriptionController_=std::make_unique<RemoteSubscriptionModel>();
    diagnosticsController_=std::make_unique<RemoteDiagnosticsModel>();
    protectionController_=std::make_unique<RemoteProtectionModel>();
    updateController_=std::make_unique<RemoteUpdateModel>();
    updateDiscoveryController_=std::make_unique<RemoteUpdateDiscoveryModel>();
    windowsUsersController_=std::make_unique<RemoteWindowsUsersModel>();
    const RemoteObjectModel::ActionSink sink=[this](const auto& action,const auto& parameters) {return childAction(action,parameters);};
    for(auto* model:std::initializer_list<RemoteObjectModel*>{static_cast<RemoteObjectModel*>(keyPool_.get()),metadataController_.get(),devicesController_.get(),
        localNetworkController_.get(),subscriptionController_.get(),diagnosticsController_.get(),protectionController_.get(),
        updateController_.get(),updateDiscoveryController_.get(),windowsUsersController_.get()}) model->setActionSink(sink);
    // These direct forwarding connections reproduce the existing observable order.
    connect(this,&RemoteRuntimeAdapter::connectionChanged,this,&RemoteRuntimeAdapter::presentationChanged);
    connect(this,&RemoteRuntimeAdapter::connectionChanged,this,&RemoteRuntimeAdapter::routeValidationContextChanged);
    connect(this,&RemoteRuntimeAdapter::clientLifecycleChanged,this,&RemoteRuntimeAdapter::clientAccountsChanged);
    connect(this,&RemoteRuntimeAdapter::clientLifecycleChanged,this,&RemoteRuntimeAdapter::clientProfileReadyChanged);
    connect(this,&RemoteRuntimeAdapter::homeActionErrorChanged,this,&RemoteRuntimeAdapter::homeActionTextChanged);
    connect(this,&RemoteRuntimeAdapter::routeDataChanged,this,&RemoteRuntimeAdapter::unavailableProtocolMessagesChanged);
    connect(this,&RemoteRuntimeAdapter::routeDataChanged,this,&RemoteRuntimeAdapter::routeValidationContextChanged);
    connect(this,&RemoteRuntimeAdapter::keyPoolChanged,this,&RemoteRuntimeAdapter::routeValidationContextChanged);
}
RemoteRuntimeAdapter::~RemoteRuntimeAdapter() {client_.detach();}
QString RemoteRuntimeAdapter::nextId()
{
    if(nextRequest_==std::numeric_limits<quint64>::max())return {};
    return QStringLiteral("a7-request-%1").arg(++nextRequest_);
}
bool RemoteRuntimeAdapter::refuse(const QString& error)
{
    if(error_!=error){error_=error;emit homeActionErrorChanged();}return false;
}
QString RemoteRuntimeAdapter::actionErrorText() const
{
    // Reuse shipped catalog entries. The exact protocol refusal remains available
    // through lastErrorCode(); presentation never substitutes a machine code.
    if(error_=="store_locked")return QCoreApplication::translate("ServersPage","Protected key storage is unavailable.");
    if(error_=="outcome_unknown")return QCoreApplication::translate("devour::app::ClientDevicesController","The result of the last change is unknown. You can retry the saved request.");
    if(error_=="busy")return QCoreApplication::translate("devour::app::ApplicationController","The VPN service is finishing another operation. Please wait and try again.");
    if(error_=="revision_conflict" || error_=="resync_required")return QCoreApplication::translate("Diagnostics","The connection settings have changed. Refresh them and try again.");
    if(error_=="capability_unavailable" || error_=="revoked" || error_=="parameter_mismatch" || error_=="invalid_request" || error_=="not_found")
        return QCoreApplication::translate("Diagnostics","Unavailable");
    return QCoreApplication::translate("devour::app::ApplicationController","The authenticated VPN service control is unavailable.");
}
bool RemoteRuntimeAdapter::begin()
{
    if(detached_ || !send_ || !now_)return refuse("runtime_unavailable");
    const auto bytes=client_.hello(nextId());
    if(bytes.isEmpty())return refuse("runtime_unavailable");
    if(!send_(bytes))return refuse("runtime_unavailable");
    return true;
}
bool RemoteRuntimeAdapter::attach(std::shared_ptr<const AuthenticatedRuntimePeer> peer,RuntimePrincipal principal,Send send)
{
    if(!peer || !peer->current() || peer->identity().role!=RuntimePeerRole::Runtime ||
        peer->identity().principal()!=principal_ || principal!=principal_ || !send || !now_)return refuse("authorization_required");
    client_=ClientControlClient(std::move(peer),std::move(principal));send_=std::move(send);detached_=false;
    localBusy_=localStopping_=ownerStopPending_=stopResnapshot_=false;
    ownerStopOperation_.clear();stopSnapshotRequest_.clear();validatedBoot_.clear();response_={};error_.clear();
    for(auto& [id,state]:operationStates_){(void)id;if(state=="queued" || state=="running")state="outcome_unknown";}
    project();return begin();
}
bool RemoteRuntimeAdapter::sendRequest(QJsonObject object,bool retain,bool stopBarrier)
{
    const auto retainedId=object.value("operation_id").toString();
    const auto command=object.value("command").toString();
    const bool priority=command=="disconnect" || command=="operation.cancel";
    if(retain && !operations_.contains(retainedId)) {
        const auto isPriority=[](const QJsonObject& request) {
            const auto verb=request.value("command").toString();return verb=="disconnect" || verb=="operation.cancel";
        };
        const auto count=[&] {std::size_t n=0;for(const auto& [id,request]:operations_){(void)id;if(isPriority(request)==priority)++n;}return n;};
        const auto capacity=priority?8U:128U;
        for(auto i=operationOrder_.begin();count()>=capacity && i!=operationOrder_.end();) {
            const auto state=operationStates_[*i];const auto found=operations_.find(*i);
            if(found!=operations_.end() && isPriority(found->second)==priority &&
                (state=="completed" || state=="failed" || state=="cancel_acknowledged")) {
                operations_.erase(*i);operationStates_.erase(*i);i=operationOrder_.erase(i);
            } else ++i;
        }
        if(count()>=capacity) {
            if(command!="disconnect")return refuse("busy");
            // Explicit owner Stop has a bounded reserved replay lane. Retire an
            // older ambiguous priority identity, always retaining the new Stop.
            const auto previous=std::find_if(operationOrder_.begin(),operationOrder_.end(),[&](const auto& id){
                return isPriority(operations_.at(id));
            });
            if(previous!=operationOrder_.end()) {
                retiredPriorityOperations_.push_back(*previous);
                if(retiredPriorityOperations_.size()>16U)retiredPriorityOperations_.pop_front();
                operations_.erase(*previous);operationStates_.erase(*previous);operationOrder_.erase(previous);
            }
        }
    }
    const auto requestId=nextId();object.insert("request_id",requestId);
    if(stopBarrier)stopSnapshotRequest_=requestId;
    const auto frame=client_.request(object);
    if(frame.isEmpty())return refuse(client_.needsResnapshot()?"resync_required":"invalid_request");
    const auto operationId=object.value("operation_id").toString();
    if(retain && !operationId.isEmpty()) {
        lastMutationRequestSerial_=nextRequest_;
        if(operations_.try_emplace(operationId,object).second)operationOrder_.push_back(operationId);
        operationStates_[operationId]="queued";
        lastOperation_=operationId;
        if(object.value("command")==QJsonValue("connect"))activeStart_=operationId;
        localBusy_=true;localStopping_=object.value("command")==QJsonValue("disconnect") || object.value("command")==QJsonValue("operation.cancel");
        emit connectionChanged();
    }
    if(!send_ || !send_(frame)) {
        if(operationStates_.contains(operationId))operationStates_[operationId]="outcome_unknown";
        return refuse(operationId.isEmpty()?"runtime_unavailable":"outcome_unknown");
    }
    return true;
}
bool RemoteRuntimeAdapter::submit(const QString& command,const QJsonObject& parameters,const QString& suppliedId)
{
    const auto* descriptor=findCommand(command);
    if(!descriptor || descriptor->effect==CommandEffect::LocalPresentation || !validateCommandParameters(*descriptor,parameters))return refuse("invalid_request");
    // Descriptor vocabulary is broader than the implemented A4 backend.
    if(command!="status" && command!="runtime.status" && command!="operation.status" && command!="connect" &&
        command!="disconnect" && command!="operation.cancel")return refuse("capability_unavailable");
    const bool mutation=descriptor->effect==CommandEffect::Mutation;
    if(mutation && command!="disconnect" && command!="operation.cancel" && client_.needsResnapshot())return refuse("resync_required");
    const auto operationId=mutation?(suppliedId.isEmpty()?QUuid::createUuid().toString(QUuid::WithoutBraces):suppliedId):QString{};
    if(!mutation && !suppliedId.isEmpty())return refuse("invalid_request");
    QJsonObject request{{"schema",ControlSchemaVersion},{"type","request"},{"command",command},
        {"expected_revision",QString::number(validatedRevision_)},{"deadline_unix_ms",double(now_?now_()+30000:0)}, {"parameters",parameters}};
    if(mutation)request.insert("operation_id",operationId);
    if(const auto found=operations_.find(operationId);found!=operations_.end()) {
        if(found->second.value("command")!=QJsonValue(command) || found->second.value("parameters")!=QJsonValue(parameters))return refuse("parameter_mismatch");
        return replayOperation(operationId);
    }
    if(!error_.isEmpty()){error_.clear();emit homeActionErrorChanged();}
    return sendRequest(std::move(request),mutation);
}
bool RemoteRuntimeAdapter::requestStatus(bool watch)
{watch_=watch;return submit("status",watch?QJsonObject{{"watch",true}}:QJsonObject{});}
bool RemoteRuntimeAdapter::replayOperation(const QString& operationId)
{
    const auto found=operations_.find(operationId);
    if(found==operations_.end())return refuse(std::find(retiredPriorityOperations_.begin(),retiredPriorityOperations_.end(),operationId)!=retiredPriorityOperations_.end()?"outcome_unknown":"not_found");
    auto request=found->second;
    // Deadline and transport correlation are fresh; admitted mutation identity,
    // parameters and original revision remain immutable across ambiguity.
    request.insert("deadline_unix_ms",double(now_?now_()+30000:0));
    return sendRequest(std::move(request),true);
}
bool RemoteRuntimeAdapter::queryOperation(const QString& operationId)
{return submit("operation.status",{{"operation_id",operationId}});}
bool RemoteRuntimeAdapter::cancelOperation(const QString& target,const QString& operationId)
{return submit("operation.cancel",{{"operation_id",target}},operationId);}
bool RemoteRuntimeAdapter::issueOwnerStop()
{
    ownerStopOperation_=QUuid::createUuid().toString(QUuid::WithoutBraces);
    return submit("disconnect",{},ownerStopOperation_);
}
bool RemoteRuntimeAdapter::requestStopSnapshot()
{
    QJsonObject request{{"schema",ControlSchemaVersion},{"type","request"},{"command","status"},
        {"expected_revision",QString::number(validatedRevision_)},{"deadline_unix_ms",double(now_?now_()+30000:0)},
        {"parameters",watch_?QJsonObject{{"watch",true}}:QJsonObject{}}};
    return sendRequest(std::move(request),false,true);
}
void RemoteRuntimeAdapter::processResponse(const QJsonObject& object)
{
    // A receive batch may finish with a fresh-boot snapshot after earlier
    // valid old-boot replies. They cannot restore CAS/completion authority.
    if(object.contains("operation") && object.value("runtime_boot_id").toString()!=validatedBoot_) {
        const auto id=object.value("operation").toObject().value("operation_id").toString();
        if(operationStates_.contains(id))operationStates_[id]="outcome_unknown";
        return;
    }
    response_=object;
    bool serialValid=false;
    const auto responseSerial=object.value("request_id").toString().mid(QStringLiteral("a7-request-").size()).toULongLong(&serialValid);
    const bool latestMutationReply=serialValid && responseSerial==lastMutationRequestSerial_;
    const auto operationId=object.value("operation_id").toString();
    const bool ownStop=ownerStopPending_ && !ownerStopOperation_.isEmpty() && operationId==ownerStopOperation_;
    const bool barrier=ownerStopPending_ && !stopSnapshotRequest_.isEmpty() && object.value("request_id")==QJsonValue(stopSnapshotRequest_);
    if(object.value("ok")==QJsonValue(false)) {
        const auto code=object.value("error_code").toString();
        if(operationStates_.contains(operationId))operationStates_[operationId]=code=="outcome_unknown"?"outcome_unknown":"failed";
        if(ownStop && code=="revision_conflict" && stopRetries_<3U) {
            ++stopRetries_;stopResnapshot_=true;(void)requestStopSnapshot();return;
        }
        if(barrier && code=="store_locked") {
            stopResnapshot_=false;stopSnapshotRequest_.clear();(void)issueOwnerStop();return;
        }
        if(ownStop || barrier) {ownerStopPending_=stopResnapshot_=false;ownerStopOperation_.clear();stopSnapshotRequest_.clear();}
        if(latestMutationReply || (barrier && serialValid && responseSerial>=lastMutationRequestSerial_))localBusy_=localStopping_=false;
        refuse(code);emit connectionChanged();emit actionFinished(operationId,"failed",code);return;
    }
    bool ok=false;const auto revision=object.value("revision").toString().toULongLong(&ok);
    if(ok && object.value("runtime_boot_id").toString()==validatedBoot_)validatedRevision_=(std::max)(validatedRevision_,revision);
    if(object.contains("snapshot")) {
        if(serialValid && responseSerial>=lastMutationRequestSerial_) {
            pendingBusyNotification_=pendingBusyNotification_ || localBusy_ || localStopping_;
            localBusy_=localStopping_=false;
        }
    }
    if(object.contains("snapshot") && barrier && stopResnapshot_) {
        stopResnapshot_=false;stopSnapshotRequest_.clear();(void)issueOwnerStop();
    }
    if(object.contains("operation")) {
        const auto operation=object.value("operation").toObject();const auto id=operation.value("operation_id").toString();
        if(operationStates_.contains(id))operationStates_[id]=operation.value("state").toString();
        const bool completedStop=ownerStopPending_ && id==ownerStopOperation_ && operation.value("command")==QJsonValue("disconnect");
        if(completedStop){ownerStopPending_=stopResnapshot_=false;ownerStopOperation_.clear();stopSnapshotRequest_.clear();}
        if(latestMutationReply && id==lastOperation_)localBusy_=localStopping_=false;
        if(!error_.isEmpty()){error_.clear();emit homeActionErrorChanged();}
        emit connectionChanged();emit actionFinished(id,operation.value("state").toString(),{});
    }
}
ControlError RemoteRuntimeAdapter::receive(const QByteArray& bytes)
{
    const auto result=client_.receive(bytes);
    const auto responses=client_.lastReceivedResponses();
    if(!client_.needsResnapshot()) {
        const auto& snapshot=client_.snapshot();
        if(snapshot.runtimeBootId!=validatedBoot_) {validatedBoot_=snapshot.runtimeBootId;validatedRevision_=snapshot.revision;}
        else validatedRevision_=(std::max)(validatedRevision_,snapshot.revision);
        for(const auto& response:responses)processResponse(response);
    } else {
        // The A5 correlation barrier owns late responses; unknown presentation
        // cannot be promoted by a generic/retired completion or stale snapshot.
        // Newly issued, currently correlated exact queries and priority Stop
        // replies remain useful while metadata awaits the snapshot barrier.
        // ClientControlClient excludes retired pre-gap responses from this list.
        for(const auto& response:responses)if(response.value("ok")==QJsonValue(false) ||
            (!validatedBoot_.isEmpty() && response.contains("operation") && response.value("runtime_boot_id")==QJsonValue(validatedBoot_)))processResponse(response);
        if(result!=ControlError::None)refuse(controlErrorCode(result));
    }
    project();
    if(pendingBusyNotification_){pendingBusyNotification_=false;emit connectionChanged();}
    bool refresh=false;for(const auto& response:responses)refresh=refresh ||
        (response.contains("operation") && response.value("runtime_boot_id")==QJsonValue(validatedBoot_));
    if(refresh && !client_.needsResnapshot())(void)requestStatus(watch_);
    return result;
}
void RemoteRuntimeAdapter::publishChanges(const QVariantMap& before,bool languageChanged)
{
    QSet<QByteArray> groups;
    const auto* meta=metaObject();
    for(int i=meta->propertyOffset();i<meta->propertyCount();++i) {
        const auto property=meta->property(i);const auto name=QString::fromLatin1(property.name());
        if(before.value(name)!=values_.value(name) && property.hasNotifySignal())groups.insert(property.notifySignal().name());
    }
    if(languageChanged)for(const auto* group:{"translationChanged","presentationChanged","unavailableProtocolMessagesChanged","homeActionTextChanged","clientAccountsChanged"})groups.remove(group);
    // Parent notifications cause their original forwarding groups exactly once.
    if(groups.contains("connectionChanged")){groups.remove("presentationChanged");groups.remove("routeValidationContextChanged");}
    if(groups.contains("clientLifecycleChanged")){groups.remove("clientAccountsChanged");groups.remove("clientProfileReadyChanged");}
    if(groups.contains("routeDataChanged")){groups.remove("unavailableProtocolMessagesChanged");groups.remove("routeValidationContextChanged");}
    if(groups.contains("keyPoolChanged"))groups.remove("routeValidationContextChanged");
    const QList<QByteArray> order{"keyPoolChanged","applicationResetChanged","devicePairingChanged","routeDataChanged",
        "clientLifecycleChanged","exitSwitchProgressChanged","connectionChanged","openVpnLanChanged","diagnosticsChanged","subscriptionDataChanged",
        "clientProfileReadyChanged","presentationChanged","unavailableProtocolMessagesChanged","homeActionTextChanged",
        "clientAccountsChanged","routeValidationContextChanged"};
    for(const auto& group:order)if(groups.contains(group))QMetaObject::invokeMethod(this,group.constData(),Qt::DirectConnection);
}
void RemoteRuntimeAdapter::project()
{
    const auto before=values_;
    presentation_=client_.needsResnapshot()?QJsonObject{}:client_.snapshot().presentation;
    const auto localized=localizeRuntimePresentation(presentation_);
    values_=runtimePresentationProperties(localized);
    const auto previousDevices=devicesController_->metadata(),previousProtection=protectionController_->metadata();
    const auto stage=[&](RemoteObjectModel* model,const QString& scope){model->stageMetadata(runtimePresentationModel(localized,scope));};
    stage(keyPool_.get(),"keyPool");stage(keyPool_->installerModel(),"keyPool.installer");
    stage(metadataController_.get(),"metadataController");stage(devicesController_.get(),"devicesController");
    stage(localNetworkController_.get(),"localNetworkController");stage(subscriptionController_.get(),"subscriptionController");
    stage(diagnosticsController_.get(),"diagnosticsController");stage(protectionController_.get(),"protectionController");
    stage(updateController_.get(),"updateController");stage(updateDiscoveryController_.get(),"updateDiscoveryController");
    stage(windowsUsersController_.get(),"windowsUsersController");
    const auto projectedRevision=values_.value("translationRevision").toUInt();
    const bool languageChanged=projectedRevision>revision_;
    if(languageChanged) {
        revision_=projectedRevision;
        // The explicit legacy retranslation signals cover these text groups.
        const auto onlyText=[](QVariantMap before,QVariantMap after,const QString& field) {
            before.remove(field);after.remove(field);return before==after;
        };
        if(onlyText(previousDevices,devicesController_->metadata(),"message"))devicesController_->suppressPendingMetadataNotifications();
        localNetworkController_->suppressPendingMetadataNotifications();
        if(onlyText(previousProtection,protectionController_->metadata(),"errorMessage"))protectionController_->suppressPendingMetadataNotifications();
        publishTranslationChange();
    }
    publishChanges(before,languageChanged);
    for(auto* model:std::initializer_list<RemoteObjectModel*>{static_cast<RemoteObjectModel*>(keyPool_.get()),keyPool_->installerModel(),metadataController_.get(),devicesController_.get(),
        localNetworkController_.get(),subscriptionController_.get(),diagnosticsController_.get(),protectionController_.get(),
        updateController_.get(),updateDiscoveryController_.get(),windowsUsersController_.get()})model->publishMetadata();
}
void RemoteRuntimeAdapter::detach()
{
    client_.detach();response_={};detached_=true;localBusy_=localStopping_=ownerStopPending_=stopResnapshot_=false;ownerStopOperation_.clear();stopSnapshotRequest_.clear();project();
}
QString RemoteRuntimeAdapter::metadataUnavailableReason(const QString& path) const
{
    if (path == QStringLiteral("openVpnLanProfileCaAndServerEkuOnly") ||
        path == QStringLiteral("openVpnLanProfileInspecting"))
        return QStringLiteral("local_file_inspection_required");
    const auto explicitReason=runtimePresentationUnavailableReason(presentation_,path);
    return !explicitReason.isEmpty()?explicitReason:(presentation_.isEmpty()?QStringLiteral("runtime_unavailable"):QString{});
}
void RemoteRuntimeAdapter::retranslate()
{
    const auto localized=localizeRuntimePresentation(presentation_);
    values_=runtimePresentationProperties(localized);
    const auto stage=[&](RemoteObjectModel* model,const QString& scope) {
        model->stageMetadata(runtimePresentationModel(localized,scope));model->suppressPendingMetadataNotifications();
    };
    stage(keyPool_.get(),"keyPool");stage(keyPool_->installerModel(),"keyPool.installer");
    stage(metadataController_.get(),"metadataController");stage(devicesController_.get(),"devicesController");
    stage(localNetworkController_.get(),"localNetworkController");stage(subscriptionController_.get(),"subscriptionController");
    stage(diagnosticsController_.get(),"diagnosticsController");stage(protectionController_.get(),"protectionController");
    stage(updateController_.get(),"updateController");stage(updateDiscoveryController_.get(),"updateDiscoveryController");
    stage(windowsUsersController_.get(),"windowsUsersController");
    ++revision_;publishTranslationChange();
}
void RemoteRuntimeAdapter::publishTranslationChange()
{
    emit translationChanged();emit presentationChanged();emit unavailableProtocolMessagesChanged();
    emit homeActionTextChanged();emit clientAccountsChanged();
    devicesController_->retranslate();localNetworkController_->retranslate();protectionController_->retranslate();
}
void RemoteRuntimeAdapter::setWindowVisible(bool visible)
{if(windowVisible_!=visible){windowVisible_=visible;emit windowVisibleChanged();}}
void RemoteRuntimeAdapter::start(){(void)submit("connect");}
void RemoteRuntimeAdapter::stop(){ownerStopPending_=true;stopResnapshot_=false;stopSnapshotRequest_.clear();stopRetries_=0U;(void)issueOwnerStop();}
void RemoteRuntimeAdapter::cancelConnection()
{if(activeStart_.isEmpty()){refuse("not_found");return;}(void)cancelOperation(activeStart_);}
void RemoteRuntimeAdapter::retry(){(void)submit("connect");}
bool RemoteRuntimeAdapter::childAction(const QString&,const QVariantMap&)
{return refuse("capability_unavailable");}
}
