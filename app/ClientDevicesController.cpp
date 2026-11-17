#include "app/ClientDevicesController.h"
#include "app/ClientLifecycleController.h"
#include <QDateTime>
#include <QVariantMap>
#include <algorithm>
namespace devour::app {
ClientDevicesController::ClientDevicesController(ClientDevicesControllerOptions options,QObject* parent)
    :QObject(parent),options_(std::move(options)) {
    connect(this,&ClientDevicesController::changed,this,&ClientDevicesController::messageChanged);
    if(!options_.steadyNow)options_.steadyNow=[]{return std::chrono::steady_clock::now();};
    if(!options_.wallNow)options_.wallNow=[]{return std::chrono::system_clock::now();};
    expiry_.setSingleShot(true);expiry_.setTimerType(Qt::PreciseTimer);
    connect(&expiry_,&QTimer::timeout,this,[this]{emit changed();});
}
ClientDevicesController::ClientDevicesController(ClientLifecycleController& lifecycle,QObject* parent)
    :ClientDevicesController(ClientDevicesControllerOptions{},parent) {
    lifecycle_=&lifecycle;options_.submit=[this](auto command){return lifecycle_ && lifecycle_->requestDevices(std::move(command));};
    connect(&lifecycle,&ClientLifecycleController::devicesChanged,this,&ClientDevicesController::synchronize);
    connect(&lifecycle,&ClientLifecycleController::changed,this,&ClientDevicesController::synchronize);synchronize();
}
void ClientDevicesController::synchronize() {
    if(!lifecycle_)return;
    // Lifecycle work only pauses the actions (busy); folding it into the
    // policy flag hid Rename/Sign out on every profile refresh.
    setSnapshot(lifecycle_->devicesSnapshot(),lifecycle_->subscriptionAudience(),
        lifecycle_->devicesBusy() || lifecycle_->busy(),
        lifecycle_->policyAllowsLegacyFeature(QStringLiteral("device_management")));
}
void ClientDevicesController::setSnapshot(ClientDevicesResourceSnapshot snapshot,std::string audience,bool busy,bool policy) {
    if(snapshot.value && snapshot.value->audience!=audience)snapshot={};
    snapshot_=std::move(snapshot);audience_=std::move(audience);busy_=busy;policyAllows_=policy;
    expiry_.stop();
    if(snapshot_.freshnessDeadline && options_.steadyNow()<*snapshot_.freshnessDeadline){
        const auto delay=std::chrono::duration_cast<std::chrono::milliseconds>(*snapshot_.freshnessDeadline-options_.steadyNow()).count();
        expiry_.start(static_cast<int>((std::clamp)(delay+1,std::chrono::milliseconds::rep(1),std::chrono::milliseconds::rep(60001))));
    }
    emit changed();
}
bool ClientDevicesController::fresh()const {
    return snapshot_.fresh && snapshot_.durable && snapshot_.value && snapshot_.value->audience==audience_ &&
        snapshot_.value->freshAt(options_.wallNow()) && snapshot_.freshnessDeadline && options_.steadyNow()<*snapshot_.freshnessDeadline;
}
int ClientDevicesController::deviceLimit()const noexcept{return snapshot_.value ? static_cast<int>(snapshot_.value->deviceLimit):0;}
QString ClientDevicesController::confirmationToken()const
{return snapshot_.value ? QString::fromStdString(audience_)+u':'+QString::number(snapshot_.value->version):QString{};}
QString ClientDevicesController::pendingDiscardToken()const
{return snapshot_.pending ? QString::fromStdString(audience_+":"+snapshot_.pendingOperationId):QString{};}
QVariantList ClientDevicesController::devices()const {
    QVariantList rows;if(!snapshot_.value)return rows;
    const bool allowed=fresh() && policyAllows_ && !busy_ && !snapshot_.pending &&
        (snapshot_.pendingError==DiagnosticsPendingStoreError::None || snapshot_.pendingError==DiagnosticsPendingStoreError::NotFound);
    for(const auto& row:snapshot_.value->devices){
        QVariantMap value{{"id",QString::fromStdString(row.id)},{"name",QString::fromUtf8(row.name.data(),static_cast<qsizetype>(row.name.size()))},
            {"platform",QString::fromStdString(row.platform)},{"thisDevice",row.id==audience_},
            {"subscriptionObservation",row.kind==ClientDeviceKind::SubscriptionObservation},
            {"state",row.state==ClientDeviceState::Revoked ? "revoked":row.state==ClientDeviceState::Observed ? "observed":"active"},
            {"canRename",allowed && row.canRename},{"canRevoke",allowed && row.canRevoke && row.id!=audience_},
            // What the server offers for this row at all, whatever the list's
            // age: the view keeps these buttons and refreshes on use.
            {"renameOffered",policyAllows_ && row.canRename},
            {"revokeOffered",policyAllows_ && row.canRevoke && row.id!=audience_}};
        const auto timestamp=[](const auto& time)->QString{
            return time ? QDateTime::fromSecsSinceEpoch(std::chrono::floor<std::chrono::seconds>(*time).time_since_epoch().count(),Qt::UTC).toString(Qt::ISODate):QString{};};
        value.insert("lastApiSeenAt",timestamp(row.lastApiSeenAt));value.insert("lastConnectedAt",timestamp(row.lastConnectedAt));
        value.insert("appVersion",row.appVersion ? QString::fromStdString(*row.appVersion):QString{});
        value.insert("trafficUsed",row.traffic ? QString::number(row.traffic->used):QString{});
        value.insert("trafficTotal",row.traffic && row.traffic->total ? QString::number(*row.traffic->total):QString{});
        rows.push_back(value);
    }return rows;
}
QString ClientDevicesController::message()const {
    if(snapshot_.pending)return tr("The result of the last change is unknown. You can retry the saved request.");
    if(snapshot_.operation)return snapshot_.operation->state==ClientDeviceOperationState::Completed
        ? tr("The server confirmed the sign-out."):tr("The server accepted the sign-out; removing VPN access is not confirmed yet.");
    if(snapshot_.pendingError!=DiagnosticsPendingStoreError::None && snapshot_.pendingError!=DiagnosticsPendingStoreError::NotFound)
        return tr("Secure change storage is unavailable, so device changes are turned off.");
    if(snapshot_.apiError==client::ClientApiError::CapabilityUnavailable)return tr("The server does not offer device management.");
    if(snapshot_.apiError!=client::ClientApiError::None || snapshot_.trustError!=client::SignedPolicyError::None)
        return tr("Could not load the device list. Try again.");
    // A stale list is refreshed by the view on its own; no message for it.
    return {};
}
void ClientDevicesController::retranslate() { emit messageChanged(); }
bool ClientDevicesController::submit(ClientDeviceAction action,const QString& id,const QString& name) {
    if(busy_ || !canonicalClientDeviceId(audience_) || !options_.submit)return false;
    ClientDeviceCommand command{.action=action,.audience=audience_,.target=id.toStdString()};
    if(action!=ClientDeviceAction::Refresh){
        if(action!=ClientDeviceAction::DiscardPending && !policyAllows_)return false;
        command.deadline=options_.steadyNow()+std::chrono::seconds(30);
        if(action==ClientDeviceAction::Retry || action==ClientDeviceAction::DiscardPending){if(!snapshot_.pending)return false;}
        else {
            if(!fresh() || snapshot_.pending || !snapshot_.value)return false;
            const auto row=std::ranges::find(snapshot_.value->devices,command.target,&ClientDeviceRow::id);
            if(row==snapshot_.value->devices.end() || (action==ClientDeviceAction::Rename && !row->canRename) ||
                (action==ClientDeviceAction::Revoke && (!row->canRevoke || row->id==audience_)))return false;
            command.expectedVersion=snapshot_.value->version;
            command.deadline=(std::min)(*command.deadline,*snapshot_.freshnessDeadline);
            if(action==ClientDeviceAction::Rename){const auto normalized=normalizeClientDeviceName(name);if(!normalized)return false;command.name=*normalized;}
        }
    }
    if(!options_.submit(std::move(command)))return false;busy_=true;emit changed();return true;
}
bool ClientDevicesController::refresh(){
    if(!submit(ClientDeviceAction::Refresh))return false;
    lastRefreshRequest_=options_.steadyNow();return true;
}
bool ClientDevicesController::refreshIfOlderThan(const int seconds){
    if(lastRefreshRequest_ && snapshot_.value &&
        options_.steadyNow()-*lastRefreshRequest_<std::chrono::seconds((std::max)(0,seconds)))return false;
    return refresh();
}
bool ClientDevicesController::rename(const QString& id,const QString& name){return submit(ClientDeviceAction::Rename,id,name);}
bool ClientDevicesController::revoke(const QString& id,bool confirmed,const QString& expectedToken)
{return confirmed && !expectedToken.isEmpty() && expectedToken==confirmationToken() && submit(ClientDeviceAction::Revoke,id);}
bool ClientDevicesController::retryPending(){return submit(ClientDeviceAction::Retry);}
bool ClientDevicesController::discardPending(bool acknowledged,const QString& expectedToken)
{return acknowledged && !expectedToken.isEmpty() && expectedToken==pendingDiscardToken()
    && submit(ClientDeviceAction::DiscardPending,QString::fromStdString(snapshot_.pendingOperationId));}
} // namespace devour::app
