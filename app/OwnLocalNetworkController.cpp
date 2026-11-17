#include "app/OwnLocalNetworkController.h"
#include <QDateTime>
#include <QPointer>
#include <QStringList>

namespace devour::app {
struct OwnLocalNetworkController::Worker : QObject {
    std::unique_ptr<client::OwnLocalNetworkClient> client;
    std::optional<client::OwnLocalNetworkBinding> binding;
};
OwnLocalNetworkController::OwnLocalNetworkController(client::OwnLocalNetworkOptions options,QObject* parent)
    :QObject(parent),options_(std::move(options))
{
    worker_=new Worker;worker_->moveToThread(&thread_);
    connect(&thread_,&QThread::finished,worker_,&QObject::deleteLater);thread_.start();
    refreshTimer_.setInterval(25000);
    connect(&refreshTimer_,&QTimer::timeout,this,[this] {if (enabled() && !busy_) (void)submit({});});refreshTimer_.start();
    expiryTimer_.setInterval(250);
    connect(&expiryTimer_,&QTimer::timeout,this,&OwnLocalNetworkController::expireRoster);expiryTimer_.start();
}
OwnLocalNetworkController::~OwnLocalNetworkController()
{cancellation_.request_stop();thread_.quit();thread_.wait();}
void OwnLocalNetworkController::setSource(std::optional<client::OwnLocalNetworkBinding> binding,bool connected)
{
    if (binding_==binding) {
        if (connected_==connected) return;
        connected_=connected;
        if (!connected) {cancellation_.request_stop();++generation_;busy_=false;}
        emit changed();
        if (connected && !routesPending_) QTimer::singleShot(0,this,[this] {if(enabled() && !busy_) (void)submit({});});
        return;
    }
    cancellation_.request_stop();++generation_;
    // Same peer after a controlled revision restage keeps only the authenticated
    // display/expiry lease. An entirely different source clears all invitations.
    const bool samePeer=binding_ && binding && binding_->metadata==binding->metadata &&
        binding_->selection.candidateId==binding->selection.candidateId;
    binding_=std::move(binding);connected_=connected;busy_=false;
    if (!samePeer) {
        snapshot_={};deviceId_.clear();rosterDeadline_.reset();rosterExpiresAt_=0;routesPending_=false;expired_=false;
        auto* worker=worker_;
        QMetaObject::invokeMethod(worker,[worker] {worker->client.reset();worker->binding.reset();},Qt::QueuedConnection);
    }
    else if (snapshot_.value && !routesPending_) snapshot_.value->invite.clear();
    emit changed();
    if (enabled()) QTimer::singleShot(0,this,[this] {if(enabled() && !busy_) (void)submit({});});
}
bool OwnLocalNetworkController::submit(client::LocalNetworkCommand command)
{
    if (!enabled() || busy_) return false;
    if (snapshot_.value && snapshot_.value->refreshRequired && command.action!=client::LocalNetworkAction::Refresh) return false;
    cancellation_=std::stop_source{};const auto stop=cancellation_.get_token();
    const auto generation=generation_;const auto binding=*binding_;const auto options=options_;
    busy_=true;emit changed();const QPointer<OwnLocalNetworkController> guard(this);auto* worker=worker_;
    QMetaObject::invokeMethod(worker,[guard,worker,binding,options,command=std::move(command),generation,stop]() mutable {
        if (stop.stop_requested()) return;
        if (!worker->binding || *worker->binding!=binding) {
            worker->client=std::make_unique<client::OwnLocalNetworkClient>(binding,options);worker->binding=binding;
        }
        auto result=std::make_shared<client::OwnLocalNetworkResult>(worker->client->execute(std::move(command),stop));
        if (!guard || stop.stop_requested()) return;
        QMetaObject::invokeMethod(guard,[guard,result,generation,binding] {
            if (!guard || guard->generation_!=generation || !guard->binding_ || *guard->binding_!=binding || !guard->connected_) return;
            guard->busy_=false;
            if (result->snapshot.succeeded()) {
                guard->deviceId_=result->deviceId;
                guard->rosterExpiresAt_=result->rosterExpiresAt;
                const auto now=guard->options_.now?guard->options_.now():QDateTime::currentSecsSinceEpoch();
                guard->rosterDeadline_=std::chrono::steady_clock::now()+std::chrono::seconds(result->rosterExpiresAt-now);
                guard->expired_=false;guard->routesPending_=true;
                guard->snapshot_=std::move(result->snapshot);
                QStringList addresses;for(const auto& address:result->memberAddresses) addresses.push_back(QString::fromStdString(address));
                emit guard->rosterAuthenticated(QString::fromStdString(binding.selection.candidateId),
                    QString::fromStdString(binding.metadata.deploymentId),addresses,result->rosterExpiresAt);
            } else {
                guard->snapshot_.error=result->snapshot.error;
                if (result->snapshot.value && result->snapshot.value->refreshRequired) {
                    if (!guard->snapshot_.value) guard->snapshot_.value=std::move(result->snapshot.value);
                    guard->snapshot_.value->refreshRequired=true;
                }
                if(guard->snapshot_.value) guard->snapshot_.value->invite.clear();
            }
            emit guard->changed();
        },Qt::QueuedConnection);
    },Qt::QueuedConnection);
    return true;
}
void OwnLocalNetworkController::routesApplied(bool success)
{
    routesPending_=false;
    if (!success) {snapshot_.error=client::ClientApiError::CapabilityUnavailable;expired_=true;}
    emit changed();
}
void OwnLocalNetworkController::invalidateRoster()
{
    cancellation_.request_stop();++generation_;busy_=false;routesPending_=false;expired_=true;
    rosterDeadline_.reset();rosterExpiresAt_=0;snapshot_={.error=client::ClientApiError::EnrollmentExpired};emit changed();
}
void OwnLocalNetworkController::expireRoster()
{
    if (!binding_ || !rosterDeadline_ || expired_) return;
    const auto now=options_.now?options_.now():QDateTime::currentSecsSinceEpoch();
    // Either clock expiring (including forward correction) or monotonic lease
    // expiry withdraws grants. A backward wall clock never extends the lease.
    if (now<rosterExpiresAt_ && std::chrono::steady_clock::now()<*rosterDeadline_) return;
    cancellation_.request_stop();++generation_;busy_=false;expired_=true;routesPending_=true;
    snapshot_={.error=client::ClientApiError::EnrollmentExpired};
    emit rosterAuthenticated(QString::fromStdString(binding_->selection.candidateId),
        QString::fromStdString(binding_->metadata.deploymentId),{},0);
    emit changed();
}
} // namespace devour::app
