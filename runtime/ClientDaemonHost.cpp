#include "runtime/ClientDaemonHost.h"

#include <algorithm>
#include <limits>
#include <stdexcept>
#include <vector>

namespace devour::runtime {
using namespace client_runtime;
using namespace control;

struct ClientDaemonHost::OwnedComposition final:RuntimeComposition {
    DaemonRuntimeServices services;
    RuntimeMutationTicket constructionTicket;
    std::shared_ptr<RuntimeStateTransaction> transaction;
    std::shared_ptr<OperationAdmission> admission;
    std::unique_ptr<A4RuntimeControlAdapter> adapter;
    std::unique_ptr<ClientControlServer> server;
    std::unique_ptr<WindowsRuntimeMaintenance> maintenance;
    bool snapshotDirty{true};

    OwnedComposition(DaemonRuntimeServices dependencies,const RuntimeMutationTicket& ticket,
        RuntimePrincipal principal,QString bootId)
        :services(std::move(dependencies)),constructionTicket(ticket)
    {
        if(!services.orchestrator || !services.storage || !services.prepareStartReceipt || !services.observeReceipt ||
            !constructionTicket.run([]{}))throw std::invalid_argument("daemon_runtime_dependencies_required");
        transaction=std::make_shared<RuntimeStateTransaction>(services.storage);
        admission=std::make_shared<OperationAdmission>(transaction);
        auto tickets=[ticket] { return ticket; };
        services.orchestrator->configureRuntimeIntent(admission,tickets,services.observeReceipt);
        adapter=std::make_unique<A4RuntimeControlAdapter>(*services.orchestrator,tickets,services.prepareStartReceipt,services.commands);
        server=std::make_unique<ClientControlServer>(*adapter,std::move(principal),std::move(bootId));
        QObject::connect(services.orchestrator.get(),&app::ClientOrchestrator::connectionChanged,
            services.orchestrator.get(),[this] { snapshotDirty=true; });
        QObject::connect(services.orchestrator.get(),&app::ClientOrchestrator::clientLifecycleChanged,
            services.orchestrator.get(),[this] { snapshotDirty=true; });
        QObject::connect(services.orchestrator.get(),&app::ClientOrchestrator::exitSwitchProgressChanged,
            services.orchestrator.get(),[this] { snapshotDirty=true; });
    }
    ~OwnedComposition() override
    {
        // Signals from controller teardown must not reference already-destroyed
        // server/admission members. Destruction remains inside the A3 lease.
        if(services.orchestrator)QObject::disconnect(services.orchestrator.get(),nullptr,services.orchestrator.get(),nullptr);
        maintenance.reset();server.reset();adapter.reset();services.orchestrator.reset();
    }
};

ClientDaemonHost::ClientDaemonHost(DaemonPumpLimits limits):limits_(limits) {}
ClientDaemonHost::~ClientDaemonHost()
{
    closeChannels();transport_.reset();owner_.reset();composition_=nullptr;
}
DaemonHostResult ClientDaemonHost::create(RuntimeOwnerLeaseProvider& provider,RuntimePrincipal principal,
    QString bootId,const Factory& factory,DaemonPumpLimits limits)
{
    if(!factory || !canonicalRuntimeSid(principal.sid) || !principal.logonId || bootId.isEmpty() ||
        bootId.size()>MaximumControlIdentifierLength || !limits.accepts || limits.accepts>16U ||
        !limits.reads || limits.reads>16U || !limits.dispatches || limits.dispatches>64U ||
        !limits.writes || limits.writes>32U)return {};
    auto host=std::unique_ptr<ClientDaemonHost>(new ClientDaemonHost(limits));
    OwnedComposition* composition{};
    try {
        // This is the only runtime factory invocation. A3 acquires the actual
        // principal owner before accounts, storage, workers or timers exist.
        auto owned=RuntimeFactoryHost::create(provider,[&](const RuntimeMutationTicket& ticket) {
            auto built=std::make_unique<OwnedComposition>(factory(ticket),ticket,std::move(principal),std::move(bootId));
            composition=built.get();return built;
        });
        if(!owned.host)return {owned.status,{}};
        host->owner_=std::move(owned.host);host->composition_=composition;
        const auto loaded=host->runtimeState();
        if(!loaded.loaded())return {};
        host->observedRevision_=loaded.state.revision;
        host->restoredOperationId_=loaded.state.desired.connected?loaded.state.desired.operationId:std::string{};
        auto* self=host.get();
        composition->maintenance=std::make_unique<WindowsRuntimeMaintenance>(MaintenanceHooks{
            [self] {
                auto& owned=*self->composition_;
                owned.server->freezeMutations();
                if(!owned.admission->freezeForMaintenance(self->ticket()))
                    throw std::runtime_error("daemon_maintenance_admission_lost");
                if(owned.services.quiesce)owned.services.quiesce();
            },
            [self] {
                const auto& owned=*self->composition_;
                auto count=owned.server->pendingCommands();
                if(owned.services.orchestrator->busy() || owned.services.orchestrator->stopping() ||
                    owned.services.orchestrator->clientLifecycleBusy())++count;
                if(owned.services.outstandingWork) {
                    const auto extra=owned.services.outstandingWork();
                    if(extra>std::numeric_limits<std::size_t>::max()-count)return std::numeric_limits<std::size_t>::max();
                    count+=extra;
                }
                return count;
            },
            [self] { return self->flushState(); }});
        // Observational reconstruction configures no live native Start token.
        // Bootstrap may discover the exact service receipt, never reconnect it.
        composition->services.orchestrator->startClientLifecycle(false);
        return {RuntimeOwnerStatus::Acquired,std::move(host)};
    } catch(...) { return {}; }
}
RuntimeMutationTicket ClientDaemonHost::ticket() const
{ return owner_?owner_->ticket():RuntimeMutationTicket{}; }
ClientControlServer& ClientDaemonHost::server() { return *composition_->server; }
app::ClientOrchestrator& ClientDaemonHost::controller() { return *composition_->services.orchestrator; }
OperationAdmission& ClientDaemonHost::operationAdmission() { return *composition_->admission; }
RuntimeStateLoad ClientDaemonHost::runtimeState()
{ return composition_?composition_->adapter->state():RuntimeStateLoad{}; }
std::optional<ClientControlServer::PeerId> ClientDaemonHost::attach(std::shared_ptr<const AuthenticatedRuntimePeer> peer)
{ return composition_?server().attach(std::move(peer)):std::nullopt; }
ControlError ClientDaemonHost::receive(ClientControlServer::PeerId peer,const QByteArray& bytes,qint64 now)
{
    if(!composition_)return ControlError::AdmissionDenied;
    const auto error=server().receive(peer,bytes,now);
    if(!server().attached(peer))detach(peer);
    return error;
}
QByteArray ClientDaemonHost::takeOutput(ClientControlServer::PeerId peer)
{ return composition_?server().takeOutput(peer):QByteArray{}; }
void ClientDaemonHost::detach(ClientControlServer::PeerId peer,FrontendExitReason reason)
{
    if(std::this_thread::get_id()!=thread_)return;
    // Every frontend exit reason has exactly this disposition. Neither transport
    // EOF nor peer death invokes runtimeStop, A3 revoke or protection release.
    (void)frontendShutdownDisposition(reason);
    if(composition_)server().detach(peer);
    const auto found=channels_.find(peer);
    if(found!=channels_.end()) { found->second->close();channels_.erase(found); }
}
bool ClientDaemonHost::setTransport(std::unique_ptr<DaemonTransport> transport)
{
    if(std::this_thread::get_id()!=thread_ || transport_ || !transport || !ticket().run([]{}))return false;
    transport_=std::move(transport);return true;
}
void ClientDaemonHost::closeChannels() noexcept
{
    for(auto& [peer,channel]:channels_) { if(composition_)server().detach(peer);channel->close(); }
    channels_.clear();
}
void ClientDaemonHost::discoverExact()
{
    if(!recoveryPending_)return;
    const auto current=runtimeState();
    if(!current.loaded()) { recovery_=DaemonRecovery::StoreUnavailable;return; }
    if(restoredOperationId_.empty() || !current.state.desired.connected ||
        current.state.desired.operationId!=restoredOperationId_) {
        recovery_=DaemonRecovery::NoRestoreIntent;recoveryPending_=false;return;
    }
    if(!controller().clientProfileReady() || controller().clientLifecycleBusy()) {
        recovery_=DaemonRecovery::AwaitingProfile;return;
    }
    recovery_=DaemonRecovery::AwaitingExactReceipt;
    const auto observed=composition_->services.observeReceipt();
    if(!observed)return;
    const auto adopted=controller().runtimeAdoptReceipt(*observed);
    if(adopted.accepted()) { recovery_=DaemonRecovery::Adopted;recoveryPending_=false; }
}
DaemonPumpResult ClientDaemonHost::pump(qint64 now,qint64 monotonic)
{
    DaemonPumpResult result;
    if(std::this_thread::get_id()!=thread_ || !composition_ || !ticket().run([]{})) {
        if(std::this_thread::get_id()==thread_)closeChannels();return result;
    }
    result.admitted=true;
    if(monotonic<0)monotonic=now;
    latestMonotonicMs_=std::max(latestMonotonicMs_,monotonic);
    // Reentrant owner-thread pumping is intentional: native A4 work may pump a
    // nested event loop, and its independent authenticated Stop must get in.
    discoverExact();
    if(transport_)for(std::size_t count=0;count<limits_.accepts;++count) {
        auto channel=transport_->accept();if(!channel)break;
        auto peer=server().attach(channel->peer());
        if(!peer) { channel->close();continue; }
        channels_.emplace(*peer,std::move(channel));++result.accepted;
    }
    std::vector<ClientControlServer::PeerId> peers;
    for(const auto& [peer,channel]:channels_) { (void)channel;peers.push_back(peer); }
    const auto rotateAfter=[](auto& ids,ClientControlServer::PeerId cursor) {
        const auto next=std::upper_bound(ids.begin(),ids.end(),cursor);
        std::rotate(ids.begin(),next,ids.end());
    };
    rotateAfter(peers,readCursor_);
    std::size_t readAttempts{};
    for(const auto peer:peers) {
        if(readAttempts>=limits_.reads)break;
        const auto found=channels_.find(peer);if(found==channels_.end())continue;
        ++readAttempts;readCursor_=peer;
        auto read=found->second->read();
        if(read.state==DaemonRead::State::Idle)continue;
        ++result.read;
        if(read.state!=DaemonRead::State::Data) { detach(peer);++result.detached;continue; }
        // No QJsonDocument/native JSON projection here. Even duplicate-key and
        // malformed batches reach the same strict bounded A5 decoder unchanged.
        const auto error=receive(peer,read.bytes,now);
        // Busy/unsupported/deadline refusals belong to this typed request, not
        // to the authenticated channel. Preserve previously queued Stop work.
        if(error!=ControlError::None && !server().attached(peer))++result.detached;
    }
    for(std::size_t count=0;count<limits_.dispatches && ticket().run([]{});++count) {
        if(!server().dispatchOne(now))break;++result.dispatched;
    }
    peers.clear();for(const auto& [peer,channel]:channels_) { (void)channel;peers.push_back(peer); }
    rotateAfter(peers,writeCursor_);
    std::size_t writeAttempts{};
    for(const auto peer:peers) {
        if(writeAttempts>=limits_.writes)break;
        const auto found=channels_.find(peer);if(found==channels_.end())continue;
        ++writeAttempts;writeCursor_=peer;
        const auto frame=server().takeOutput(peer);
        if(frame.isEmpty()) { if(!server().attached(peer)) { detach(peer);++result.detached; }continue; }
        if(!found->second->write(frame)) { detach(peer);++result.detached;continue; }
        ++result.written;
    }
    const auto state=runtimeState();
    if(state.loaded() && state.state.revision!=observedRevision_) {
        observedRevision_=state.state.revision;composition_->snapshotDirty=true;
        if(composition_->maintenance->frozen())composition_->maintenance->dirty();
    }
    if(composition_->snapshotDirty) { composition_->snapshotDirty=false;server().publishSnapshot(); }
    // A nested pump can advance the clock while dispatchOne is suspended in
    // native work. The resumed outer invocation must not replay its old sample.
    composition_->maintenance->pump(latestMonotonicMs_);
    return result;
}
DaemonRecovery ClientDaemonHost::recovery() const noexcept { return recovery_; }
bool ClientDaemonHost::beginDrain(qint64 now)
{
    if(std::this_thread::get_id()!=thread_ || !composition_ || !ticket().run([]{}))return false;
    latestMonotonicMs_=std::max(latestMonotonicMs_,now);
    composition_->maintenance->beginDrain(latestMonotonicMs_);return true;
}
DrainPhase ClientDaemonHost::drainPhase() const noexcept
{ return composition_ && composition_->maintenance?composition_->maintenance->phase():DrainPhase::Running; }
bool ClientDaemonHost::flushState()
{
    if(std::this_thread::get_id()!=thread_ || !composition_)return false;
    bool verified{};
    const auto currentTicket=ticket();
    const bool owned=currentTicket.run([&] {
        const auto state=composition_->admission->snapshot(currentTicket);
        if(!state.loaded())return;
        const auto bytes=encodeRuntimeState(state.state);if(bytes.empty())return;
        const auto before=composition_->services.storage->read();
        if(before.error==RuntimeStateError::None) {
            const auto decoded=decodeRuntimeState(before.bytes);
            if(!decoded.loaded() || decoded.state!=state.state)return;
        } else if(before.error!=RuntimeStateError::NotFound || state.state.revision!=0U)return;
        // A same-state atomic checkpoint does not advance/replace A4 intent.
        // Independently read back even an ambiguous write reply; exact bytes,
        // desired state, ledger and retired fence must all agree.
        const auto written=composition_->services.storage->compareExchange(before.bytes,bytes);
        if(written!=RuntimeStateError::None && written!=RuntimeStateError::OutcomeUnknown)return;
        const auto after=composition_->services.storage->read();
        if(after.error!=RuntimeStateError::None || after.bytes!=bytes)return;
        if(composition_->services.verifyFlushed && !composition_->services.verifyFlushed(state.state))return;
        // A provider verification hook may synchronously admit Stop. Its true
        // result cannot certify the captured pre-Stop revision as current.
        const auto finalState=composition_->admission->snapshot(currentTicket);
        if(!finalState.loaded() || finalState.state!=state.state)return;
        const auto finalBytes=composition_->services.storage->read();
        verified=finalBytes.error==RuntimeStateError::None && finalBytes.bytes==bytes;
    });
    return owned && verified;
}
} // namespace devour::runtime
