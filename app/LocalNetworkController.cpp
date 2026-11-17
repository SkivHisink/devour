#include "app/LocalNetworkController.h"
#include "app/ClientLifecycleController.h"
#include "app/OwnLocalNetworkController.h"
#include "client/LocalNetworkApi.h"
#include "client/LocalNetworkInvite.h"
#include <QCoreApplication>
#include <QUuid>
#include <QVariantMap>
#include <algorithm>
namespace devour::app {
LocalNetworkController::LocalNetworkController(std::function<bool(client::LocalNetworkCommand)> submit,QObject* parent)
    :QObject(parent),submit_(std::move(submit))
{
    refreshTimer_.setInterval(60000);
    connect(&refreshTimer_,&QTimer::timeout,this,[this] { if (enabled_ && available() && !busy_) (void)refresh(); });
    refreshTimer_.start();
}
LocalNetworkController::LocalNetworkController(ClientLifecycleController& lifecycle,QObject* parent)
    :LocalNetworkController([&lifecycle](auto command) { return lifecycle.requestLocalNetworks(std::move(command)); },parent)
{
    lifecycle_=&lifecycle;
    connect(&lifecycle,&ClientLifecycleController::changed,this,&LocalNetworkController::synchronize);
    connect(&lifecycle,&ClientLifecycleController::localNetworksChanged,this,&LocalNetworkController::synchronize);
    synchronize();
}
void LocalNetworkController::synchronize()
{
    if (ownSource_) {
        if (own_) setSnapshot(own_->snapshot(),own_->deviceId(),own_->busy() || own_->routesPending(),own_->enabled());
        else setSnapshot({}, {},false,false);
        return;
    }
    if (!lifecycle_) return;
    const bool becameEnabled=!enabled_ && lifecycle_->localNetworksEnabled();
    setSnapshot(lifecycle_->localNetworksSnapshot(),lifecycle_->subscriptionAudience(),
        lifecycle_->localNetworksBusy() || lifecycle_->busy(),lifecycle_->localNetworksEnabled());
    if (becameEnabled) QTimer::singleShot(0,this,[this] { if (enabled_ && !busy_) (void)refresh(); });
}
void LocalNetworkController::setOwnSource(OwnLocalNetworkController* controller,bool own,QString label,QString keyId,QString entryCode)
{
    if (own_!=controller) {
        if (own_) disconnect(own_,nullptr,this,nullptr);
        own_=controller;
        if (own_) connect(own_,&OwnLocalNetworkController::changed,this,&LocalNetworkController::synchronize);
    }
    ownSource_=own;sourceLabel_=std::move(label);ownEntryCode_=std::move(entryCode);
    sourceBinding_=own ? QStringLiteral("own:")+keyId : QStringLiteral("operator");
    synchronize();
}
bool LocalNetworkController::routeUpdatePending() const noexcept {return ownSource_ && own_ && own_->routesPending();}
OwnLocalNetworkController* LocalNetworkController::runtimeOwnSource() const noexcept {return own_.data();}
bool LocalNetworkController::routesExpired() const noexcept {return ownSource_ && own_ && own_->expired();}
bool LocalNetworkController::tariffExempt() const noexcept
{ return ownSource_ || (enabled_ && snapshot_.value && snapshot_.value->tariffExempt); }
bool LocalNetworkController::limitsKnown() const noexcept
{ return enabled_ && snapshot_.value && (ownSource_ || snapshot_.value->limitsKnown); }
int LocalNetworkController::ownedRoomLimit() const noexcept
{ return enabled_ && snapshot_.value && !tariffExempt() ? snapshot_.value->ownedRoomLimit.value_or(-1) : -1; }
int LocalNetworkController::savedMembershipLimit() const noexcept
{ return enabled_ && snapshot_.value && !tariffExempt() ? snapshot_.value->savedMembershipLimit.value_or(-1) : -1; }
int LocalNetworkController::ownedRooms() const noexcept
{ return enabled_ && snapshot_.value ? (snapshot_.value->limitsKnown && !tariffExempt() ? snapshot_.value->ownedRooms :
    static_cast<int>(std::ranges::count(snapshot_.value->networks,audience_,&client::LocalNetwork::ownerDeviceId))) : 0; }
int LocalNetworkController::savedMemberships() const noexcept
{ return enabled_ && snapshot_.value ? (snapshot_.value->limitsKnown && !tariffExempt() ? snapshot_.value->savedMemberships :
    static_cast<int>(snapshot_.value->networks.size())) : 0; }
void LocalNetworkController::setSnapshot(client::ClientApiResult<client::LocalNetworks> snapshot,std::string audience,bool busy,bool enabled)
{
    ++runtimeObservation_;
    snapshot_=enabled ? std::move(snapshot) : client::ClientApiResult<client::LocalNetworks>{};
    audience_=std::move(audience); busy_=busy; enabled_=enabled; inputError_=client::ClientApiError::None; limitError_=LimitError::None;
    emit changed();
}
QVariantList LocalNetworkController::networks() const
{
    QVariantList result;
    if (!enabled_ || !snapshot_.value) return result;
    for (const auto& network:snapshot_.value->networks) {
        QVariantList members;
        int onlineMembers=0;
        bool onlineStatusKnown=true;
        for (const auto& member:network.members) {
            QStringList addresses;
            for (const auto& value:member.tunnelAddresses) addresses.push_back(QString::fromStdString(value));
            if (member.active && member.online) ++onlineMembers;
            if (member.active && !member.onlineKnown && !member.online) onlineStatusKnown=false;
            members.push_back(QVariantMap{{"id",QString::fromStdString(member.deviceId)},
                {"name",QString::fromStdString(member.name)},{"addresses",addresses},
                {"active",member.active},{"online",member.online},{"onlineKnown",member.onlineKnown || member.online},
                {"available",member.availableOnEntry},{"thisDevice",member.deviceId==audience_}});
        }
        result.push_back(QVariantMap{{"id",QString::fromStdString(network.id)},{"name",QString::fromStdString(network.name)},
            {"entryCode",QString::fromStdString(network.entryCode)},{"owner",network.ownerDeviceId==audience_},
            {"active",network.active},{"onlineMembers",onlineMembers},{"onlineStatusKnown",onlineStatusKnown},{"members",members}});
    }
    return result;
}
QString LocalNetworkController::invite() const
{ return enabled_ && snapshot_.value ? QString::fromStdString(snapshot_.value->invite) : QString{}; }
QString LocalNetworkController::message() const
{
    if (ownSource_ && routeUpdatePending()) return QCoreApplication::translate("LocalNetworkController","Applying local-network routes. The VPN will reconnect.");
    if (ownSource_ && routesExpired()) return QCoreApplication::translate("LocalNetworkController","Local-network access expired. Refresh to reconnect safely.");
    // The page states a missing source or capability itself; repeating it
    // here showed the same warning twice.
    if (!enabled_ || !available()) return {};
    if (refreshRequired()) return QCoreApplication::translate("LocalNetworkController","The change was saved, but the room list could not be refreshed. Refresh the list before making another change.");
    if (limitError_==LimitError::OwnedRooms) return QCoreApplication::translate("LocalNetworkController","Your plan's room ownership limit has been reached. Close a room to create another.");
    if (limitError_==LimitError::SavedMemberships) return QCoreApplication::translate("LocalNetworkController","Your plan's saved-room limit has been reached. Leave a room to save another.");
    const auto error=inputError_!=client::ClientApiError::None ? inputError_ : snapshot_.error;
    switch (error) {
    case client::ClientApiError::None: return {};
    case client::ClientApiError::CapabilityUnavailable: return QCoreApplication::translate("LocalNetworkController","This server has not confirmed support for this room action. Refresh the list or ask the operator to update it.");
    case client::ClientApiError::LocalNetworkPremiumRequired: return QCoreApplication::translate("LocalNetworkController","Your current access does not include local networks.");
    case client::ClientApiError::InvalidRequest: return QCoreApplication::translate("LocalNetworkController","Enter a valid network name and entry point.");
    case client::ClientApiError::LocalNetworkInviteInvalid: return QCoreApplication::translate("LocalNetworkController","The invitation is invalid or expired.");
    case client::ClientApiError::LocalNetworkOwnerRequired: return QCoreApplication::translate("LocalNetworkController","Only the owner can change this network.");
    case client::ClientApiError::LocalNetworkOwnerMustClose: return QCoreApplication::translate("LocalNetworkController","Close the network to remove its owner.");
    case client::ClientApiError::LocalNetworkMembershipExists: return QCoreApplication::translate("LocalNetworkController","This server supports one saved room per entry. Ask the operator to update it.");
    case client::ClientApiError::LocalNetworkFull: return QCoreApplication::translate("LocalNetworkController","The network is full.");
    case client::ClientApiError::LocalNetworkOwnedRoomLimit: return QCoreApplication::translate("LocalNetworkController","Your plan's room ownership limit has been reached. Close a room to create another.");
    case client::ClientApiError::LocalNetworkSavedMembershipLimit: return QCoreApplication::translate("LocalNetworkController","Your plan's saved-room limit has been reached. Leave a room to save another.");
    case client::ClientApiError::LocalNetworkRouteLimit: return QCoreApplication::translate("LocalNetworkController","The local-network route limit has been reached. Deactivate a room or remove members before trying again.");
    default: return QCoreApplication::translate("LocalNetworkController","Could not update the local network. Refresh and try again.");
    }
}
bool LocalNetworkController::submit(client::LocalNetworkCommand command)
{
    if (!enabled_ || busy_ || (!ownSource_ && !submit_) || (ownSource_ && !own_)) return false;
    inputError_=client::ClientApiError::None;
    limitError_=LimitError::None;
    if (!available() && command.action!=client::LocalNetworkAction::Refresh) return false;
    if (refreshRequired() && command.action!=client::LocalNetworkAction::Refresh) return false;
    if ((command.action==client::LocalNetworkAction::SetActive && !activationSupported()) ||
        (command.action==client::LocalNetworkAction::Rename && !renameSupported())) {
        inputError_=client::ClientApiError::CapabilityUnavailable;
        emit changed(); return false;
    }
    if (!client::localNetworkRequestBody(command)) {
        inputError_=command.action==client::LocalNetworkAction::Join ? client::ClientApiError::LocalNetworkInviteInvalid : client::ClientApiError::InvalidRequest;
        emit changed(); return false;
    }
    if (limitsKnown() && !tariffExempt()) {
        if (command.action==client::LocalNetworkAction::Create && ownedRoomLimit()>=0 && ownedRooms()>=ownedRoomLimit())
            limitError_=LimitError::OwnedRooms;
        bool newMembership=command.action==client::LocalNetworkAction::Create;
        if (command.action==client::LocalNetworkAction::Join) {
            const auto parsed=client::parseLocalNetworkInvite(command.invite);
            newMembership=parsed.parsed() && std::ranges::none_of(snapshot_.value->networks,
                [&](const auto& network) {return network.id==parsed.invite->networkId;});
        }
        if (limitError_==LimitError::None && newMembership && savedMembershipLimit()>=0 && savedMemberships()>=savedMembershipLimit())
            limitError_=LimitError::SavedMemberships;
        if (limitError_!=LimitError::None) {emit changed();return false;}
    }
    if (command.action!=client::LocalNetworkAction::Refresh && command.action!=client::LocalNetworkAction::Create && command.action!=client::LocalNetworkAction::Join) {
        if (!snapshot_.value) return false;
        const auto row=std::ranges::find(snapshot_.value->networks,command.networkId,&client::LocalNetwork::id);
        if (row==snapshot_.value->networks.end()) return false;
        const bool owner=row->ownerDeviceId==audience_;
        const bool memberAction=command.action==client::LocalNetworkAction::Leave || command.action==client::LocalNetworkAction::SetActive;
        if ((command.action==client::LocalNetworkAction::Leave && owner) || (!memberAction && !owner)) return false;
        if (command.action==client::LocalNetworkAction::SetActive && std::ranges::none_of(row->members,
            [&](const auto& member) {return member.deviceId==audience_;})) return false;
        if (command.action==client::LocalNetworkAction::Kick && (command.targetDeviceId==audience_ ||
            std::ranges::none_of(row->members,[&](const auto& member) { return member.deviceId==command.targetDeviceId; }))) return false;
    }
    command.audience=audience_;
    if (command.action!=client::LocalNetworkAction::Refresh) command.idempotencyKey=QUuid::createUuid().toString(QUuid::WithoutBraces).toStdString();
    if (ownSource_ ? !own_->submit(std::move(command)) : !submit_(std::move(command))) return false;
    ++runtimeSubmission_;
    busy_=true; emit changed(); return true;
}
bool LocalNetworkController::refresh() { return submit({}); }
bool LocalNetworkController::createNetwork(const QString& entryCode,const QString& name)
{ return submit({.action=client::LocalNetworkAction::Create,.entryCode=entryCode.toStdString(),.name=name.trimmed().toStdString()}); }
bool LocalNetworkController::joinNetwork(const QString& invitation)
{ return submit({.action=client::LocalNetworkAction::Join,.invite=invitation.trimmed().toStdString()}); }
bool LocalNetworkController::leaveNetwork(const QString& id)
{ return submit({.action=client::LocalNetworkAction::Leave,.networkId=id.toStdString()}); }
bool LocalNetworkController::kickMember(const QString& id,const QString& deviceId)
{ return submit({.action=client::LocalNetworkAction::Kick,.networkId=id.toStdString(),.targetDeviceId=deviceId.toStdString()}); }
bool LocalNetworkController::rotateInvite(const QString& id)
{ return submit({.action=client::LocalNetworkAction::RotateInvite,.networkId=id.toStdString()}); }
bool LocalNetworkController::closeNetwork(const QString& id)
{ return submit({.action=client::LocalNetworkAction::Close,.networkId=id.toStdString()}); }
bool LocalNetworkController::setNetworkActive(const QString& id,bool active)
{ return submit({.action=client::LocalNetworkAction::SetActive,.networkId=id.toStdString(),.active=active}); }
bool LocalNetworkController::renameNetwork(const QString& id,const QString& name)
{ return submit({.action=client::LocalNetworkAction::Rename,.networkId=id.toStdString(),.name=name.trimmed().toStdString()}); }
}
