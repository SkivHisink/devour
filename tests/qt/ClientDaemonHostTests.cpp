#include "../helpers/RuntimeControlFixture.h"
#include "runtime/ClientDaemonHost.h"

#include <QFile>
#include <QJsonDocument>
#include <QProcess>
#include <QSaveFile>
#include <QSettings>
#include <QTemporaryDir>
#include <QTimer>
#include <atomic>
#include <deque>
#include <iostream>
#include <thread>

#if defined(QT_GUI_LIB) || defined(QT_QML_LIB) || defined(QT_QUICK_LIB) || defined(QT_WIDGETS_LIB)
#error "A6 host contracts require headless QtCore/Network only"
#endif

namespace {
using namespace runtime_control_test;
using namespace devour::runtime;

struct HostFixture {
    std::shared_ptr<runtime_test::Slot> slot=std::make_shared<runtime_test::Slot>();
    runtime_test::Provider provider{slot};
    std::shared_ptr<runtime_state_test::MemoryRuntimeStorage> storage=
        std::make_shared<runtime_state_test::MemoryRuntimeStorage>();
    std::shared_ptr<NativeObservation> native=std::make_shared<NativeObservation>();
    PeerFixture frontend,runtimePeer{RuntimePeerRole::Runtime};
    std::unique_ptr<ClientDaemonHost> host;
    unsigned factories{};
    std::function<bool(const RuntimeStateSnapshot&)> flushHook;
    explicit HostFixture(DaemonPumpLimits limits={}) { reconstruct(limits); }
    ClientDaemonHost::Factory factory()
    {
        return [this](const RuntimeMutationTicket& ticket) {
            expect(ticket.run([]{}),"host factory ran before actual A3 admission");
            ++factories;
            DaemonRuntimeServices services;
            services.orchestrator=std::make_unique<app::ClientOrchestrator>(
                [value=native] { return std::make_unique<FixtureLifecycle>(value); },
                [value=native](agent::LocalAgentVpnProfileBinding) { return std::make_unique<FixtureNative>(value); },
                persistence());
            auto* controller=services.orchestrator.get();
            controller->setForeignVpnSourceForTesting([] { return QString{}; });
            services.storage=storage;
            services.prepareStartReceipt=[this,controller](const std::string& id,const QJsonObject&)
                ->std::optional<RuntimeConnectionReceipt> {
                ++native->receiptPreparations;
                RuntimeConnectionReceipt receipt{id,selectedBinding(),controller->runtimeNextRequestGeneration(),
                    controller->runtimeCoreGeneration(),13U,"fixture-principal","fixture-machine",selectedBinding().route,
                    "fixture-session"};
                const std::lock_guard lock(native->mutex);native->expected=receipt;return receipt;
            };
            services.observeReceipt=[value=native] { return value->receipt(); };
            services.verifyFlushed=[this](const RuntimeStateSnapshot& state) { return !flushHook || flushHook(state); };
            return services;
        };
    }
    void reconstruct(DaemonPumpLimits limits={})
    {
        host.reset();
        auto result=ClientDaemonHost::create(provider,frontend.policy.principal,
            QString("boot-a6-%1").arg(factories+1U),factory(),limits);
        expect(result.status==RuntimeOwnerStatus::Acquired && result.host,
            "actual persistent A3-owned daemon host was not created");
        host=std::move(result.host);
        waitUntil([&] { (void)host->pump(1000);return host->controller().clientProfileReady() &&
            !host->controller().clientLifecycleBusy(); },"host-owned inert lifecycle did not become ready");
        (void)host->pump(1000);
    }
    RuntimeStateSnapshot state()
    { const auto loaded=host->runtimeState();expect(loaded.loaded(),"host A4 durable state unavailable");return loaded.state; }
};
struct Frontend {
    HostFixture& fixture;
    ClientControlClient client;
    ClientControlServer::PeerId peer{};
    explicit Frontend(HostFixture& value):fixture(value),client(value.runtimePeer.verify(),value.frontend.policy.principal)
    {
        const auto attached=value.host->attach(value.frontend.verify());
        expect(attached.has_value(),"host refused authenticated inert frontend");peer=*attached;
        expect(value.host->receive(peer,client.hello("hello-a6"),1000)==ControlError::None,
            "host did not pass hello bytes directly to actual A5 server");
        expect(client.receive(value.host->takeOutput(peer))==ControlError::None,"A5 frontend negotiation failed");
    }
    QJsonObject transact(const QJsonObject& requestObject,bool takeReply=true)
    {
        expect(fixture.host->receive(peer,client.request(requestObject),1000)==ControlError::None,
            "host typed request was not queued");
        expect(fixture.host->pump(1000).dispatched==1U,"host did not dispatch exactly one queued typed command");
        if(!takeReply) return {};
        const auto frame=fixture.host->takeOutput(peer);
        const auto response=decode(frame);(void)client.receive(frame);return response;
    }
    QJsonObject call(const QString& verb,const QString& id={},QJsonObject parameters={})
    { return transact(request(verb,id,fixture.state().revision,std::move(parameters))); }
};
QString phase(const QJsonObject& response) { return response.value("operation").toObject().value("state").toString(); }
QByteArray rawFrame(const QByteArray& payload)
{
    const auto size=static_cast<quint32>(payload.size());
    QByteArray frame;frame.append(static_cast<char>(size>>24U));frame.append(static_cast<char>(size>>16U));
    frame.append(static_cast<char>(size>>8U));frame.append(static_cast<char>(size));frame.append(payload);return frame;
}
struct ChannelState {
    std::shared_ptr<const AuthenticatedRuntimePeer> peer;
    std::deque<DaemonRead> input;
    std::vector<QByteArray> output;
    bool closed{},failWrite{};
};
class InertChannel final:public DaemonChannel {
public:
    explicit InertChannel(std::shared_ptr<ChannelState> state):state_(std::move(state)) {}
    std::shared_ptr<const AuthenticatedRuntimePeer> peer() const override { return state_->peer; }
    DaemonRead read() override {
        if(state_->input.empty()) return {};
        auto result=std::move(state_->input.front());state_->input.pop_front();return result;
    }
    bool write(const QByteArray& bytes) override {
        if(state_->failWrite)return false;state_->output.push_back(bytes);return true;
    }
    void close() noexcept override { state_->closed=true; }
private:std::shared_ptr<ChannelState> state_;
};
class InertTransport final:public DaemonTransport {
public:
    std::deque<std::unique_ptr<DaemonChannel>> pending;
    std::unique_ptr<DaemonChannel> accept() override {
        if(pending.empty())return {};auto result=std::move(pending.front());pending.pop_front();return result;
    }
};

void daemonHost()
{
    std::cout<<"CHECK real owner-before-factory A3 + A4 durable state + typed A5 server/client\n";
    HostFixture fixture({2U,2U,1U,2U});
    expect(fixture.factories==1U && fixture.native->bootstraps==1U,"host created duplicate lifecycle writers");
    auto conflict=ClientDaemonHost::create(fixture.provider,fixture.frontend.policy.principal,"duplicate",fixture.factory());
    expect(!conflict.host && conflict.status==RuntimeOwnerStatus::OwnerConflict && fixture.factories==1U,
        "duplicate daemon trigger invoked runtime factory or obtained another principal owner");
    Frontend frontend(fixture);
    const auto started=frontend.call("connect","host-start");
    expect(started.value("ok").toBool() && phase(started)=="completed" && fixture.native->connects==1U &&
        fixture.state().desired.operationId=="host-start","real host did not execute typed A4 Start exactly once");
    for(unsigned i=0;i<5U;++i)
        expect(fixture.host->receive(frontend.peer,frontend.client.request(request("status",{},fixture.state().revision,{},
            QString("bounded-%1").arg(i))),1000)==ControlError::None,"status backlog enqueue failed");
    const auto pumped=fixture.host->pump(1000);
    expect(pumped.admitted && pumped.dispatched==1U && fixture.host->server().pendingCommands()==4U,
        "host pump ignored its explicit dispatch bound");
    for(unsigned i=0;i<4U;++i)(void)fixture.host->pump(1000);
    for(unsigned i=0;i<5U;++i)expect(frontend.client.receive(fixture.host->takeOutput(frontend.peer))==ControlError::None,
        "bounded pump lost a correlated status response");
    const auto stopped=frontend.call("disconnect","host-stop");
    expect(stopped.value("ok").toBool() && !fixture.state().desired.connected && fixture.native->disconnects==1U,
        "actual typed Stop did not revoke host intent and disconnect once");
    auto malformed=fixture.host->attach(fixture.frontend.verify());expect(malformed.has_value(),"malformed fixture attach failed");
    const QByteArray duplicate=R"({"schema":1,"type":"hello","type":"request","request_id":"bad","versions":[1],"capabilities":["status"]})";
    expect(fixture.host->receive(*malformed,rawFrame(duplicate),1000)!=ControlError::None &&
        !fixture.host->server().attached(*malformed) && fixture.native->connects==1U,
        "host pre-parsed duplicate JSON keys with a weaker parser before A5 validation");
    {
        HostFixture transported({1U,1U,1U,1U});
        auto state=std::make_shared<ChannelState>();state->peer=transported.frontend.verify();
        ClientControlClient client(transported.runtimePeer.verify(),transported.frontend.policy.principal);
        state->input.push_back({DaemonRead::State::Data,client.hello("transport-hello")});
        auto transport=std::make_unique<InertTransport>();
        transport->pending.push_back(std::make_unique<InertChannel>(state));
        expect(transported.host->setTransport(std::move(transport)),"host refused injected inert transport");
        const auto hello=transported.host->pump(1000);
        expect(hello.accepted==1U && hello.read==1U && hello.written==1U && state->output.size()==1U &&
            client.receive(state->output.back())==ControlError::None,"actual bounded host transport pump did not negotiate A5");
        state->input.push_back({DaemonRead::State::Data,client.request(request("connect","transport-start",0U))});
        const auto start=transported.host->pump(1000);
        expect(start.dispatched==1U && transported.native->connects==1U && state->output.size()==2U &&
            client.receive(state->output.back())==ControlError::None,"injected channel bypassed or lost actual A4 dispatch");
        state->input.push_back({DaemonRead::State::Closed,{}});
        expect(transported.host->pump(1000).detached==1U && state->closed && transported.state().desired.connected &&
            transported.native->disconnects==0U,"transport EOF stopped runtime instead of detaching");
    }
    {
        HostFixture lost;
        Frontend frontendLost(lost);
        expect(lost.host->receive(frontendLost.peer,frontendLost.client.request(request("connect","lost-owner",0U)),1000)==
            ControlError::None,"owner-loss fixture enqueue failed");
        {const std::lock_guard lock(lost.slot->mutex);lost.slot->owner=0U;}
        expect(!lost.host->pump(1000).admitted && lost.native->connects==0U,
            "host dispatched delayed mutation after A3 owner loss");
    }
    {
        HostFixture draining;Frontend frontendDrain(draining);
        expect(frontendDrain.call("connect","drain-host-start").value("ok").toBool(),"host drain setup Start failed");
        const auto desired=draining.state();
        expect(draining.host->beginDrain(1000),"host did not enter upgrade drain");
        (void)draining.host->pump(1000);
        expect(draining.host->server().mutationsFrozen() && draining.host->drainPhase()==DrainPhase::Flushed &&
            decodeRuntimeState(draining.storage->bytes).state==desired && desired.desired.connected,
            "host drain did not freeze A4/A5 and checkpoint exact connected desired state plus ledger");
        expect(draining.host->receive(frontendDrain.peer,frontendDrain.client.request(request("connect","frozen-new",
            desired.revision,{},"frozen-request")),1000)==ControlError::None && draining.native->connects==1U,
            "host did not retain typed frozen mutation refusal");
        const auto frozenReply=draining.host->takeOutput(frontendDrain.peer);
        expect(decode(frozenReply).value("error_code")==QJsonValue("busy") &&
            frontendDrain.client.receive(frozenReply)==ControlError::Busy,
            "host frozen mutation did not produce correlated Busy through actual A5 client");
        const auto lateStop=frontendDrain.call("disconnect","stop-after-host-drain");
        const auto final=draining.state();
        expect(lateStop.value("ok").toBool() && !final.desired.connected && draining.native->disconnects==1U &&
            draining.host->drainPhase()==DrainPhase::Flushed && decodeRuntimeState(draining.storage->bytes).state==final &&
            draining.host->ticket().run([]{}),
            "host Stop after Flushed did not revoke restore, reflush exact ledger and retain reachable owner");
    }
    {
        HostFixture fair({2U,1U,1U,1U});
        auto noisy=std::make_shared<ChannelState>();noisy->peer=fair.frontend.verify();
        auto stopping=std::make_shared<ChannelState>();stopping->peer=fair.frontend.verify();
        ClientControlClient noisyClient(fair.runtimePeer.verify(),fair.frontend.policy.principal);
        ClientControlClient stopClient(fair.runtimePeer.verify(),fair.frontend.policy.principal);
        noisy->input.push_back({DaemonRead::State::Data,noisyClient.hello("noisy-hello")});
        stopping->input.push_back({DaemonRead::State::Data,stopClient.hello("stop-hello")});
        auto transport=std::make_unique<InertTransport>();
        transport->pending.push_back(std::make_unique<InertChannel>(noisy));
        transport->pending.push_back(std::make_unique<InertChannel>(stopping));
        expect(fair.host->setTransport(std::move(transport)),"fairness transport rejected");
        (void)fair.host->pump(1000);(void)fair.host->pump(1000);
        expect(noisy->output.size()==1U && stopping->output.size()==1U &&
            noisyClient.receive(noisy->output.back())==ControlError::None &&
            stopClient.receive(stopping->output.back())==ControlError::None,
            "small read/write budgets starved second authenticated peer handshake");
        noisy->input.push_back({DaemonRead::State::Data,noisyClient.request(request("connect","fair-start",0U))});
        (void)fair.host->pump(1000);(void)fair.host->pump(1000);
        expect(fair.native->connects==1U && noisyClient.receive(noisy->output.back())==ControlError::None,
            "fairness setup Start did not complete");
        stopping->input.push_back({DaemonRead::State::Data,stopClient.request(request("disconnect","fair-stop",fair.state().revision))});
        unsigned pumps{};
        for(;pumps<4U && fair.state().desired.connected;++pumps) {
            noisy->input.push_back({DaemonRead::State::Data,noisyClient.request(request("status",{},fair.state().revision,{},
                QString("noise-%1").arg(pumps)))});
            (void)fair.host->pump(1000);
        }
        expect(!fair.state().desired.connected && pumps<=2U && fair.native->disconnects==1U,
            "noisy low-ID frontend starved a second peer's independent Stop under reads=1");
        for(unsigned i=0;i<2U;++i)(void)fair.host->pump(1000);
        expect(stopping->output.size()==2U && stopClient.receive(stopping->output.back())==ControlError::None,
            "noisy low-ID frontend starved second peer Stop response under writes=1");
    }
    {
        HostFixture retained;
        auto channel=std::make_shared<ChannelState>();channel->peer=retained.frontend.verify();
        ClientControlClient client(retained.runtimePeer.verify(),retained.frontend.policy.principal);
        channel->input.push_back({DaemonRead::State::Data,client.hello("retained-hello")});
        auto transport=std::make_unique<InertTransport>();transport->pending.push_back(std::make_unique<InertChannel>(channel));
        expect(retained.host->setTransport(std::move(transport)),"recoverable-error transport rejected");
        (void)retained.host->pump(1000);expect(client.receive(channel->output.back())==ControlError::None,"retained negotiation failed");
        channel->input.push_back({DaemonRead::State::Data,client.request(request("connect","retained-start",0U))});
        (void)retained.host->pump(1000);expect(client.receive(channel->output.back())==ControlError::None,"retained setup Start failed");
        expect(retained.host->beginDrain(1000),"retained Stop drain failed");
        const auto revision=retained.state().revision;
        expect(retained.host->receive(1U,client.request(request("disconnect","retained-stop",revision,{},"queued-stop")),1000)==
            ControlError::None,"priority Stop did not queue before recoverable refusal");
        channel->input.push_back({DaemonRead::State::Data,client.request(request("connect","refused-during-drain",revision,{},"refused-start"))});
        (void)retained.host->pump(1000);
        expect(!channel->closed && retained.host->server().attached(1U) && !retained.state().desired.connected &&
            retained.native->disconnects==1U && retained.host->drainPhase()==DrainPhase::Flushed,
            "recoverable Busy refusal detached channel and purged its previously queued Stop");
        expect(decode(channel->output.back()).value("error_code")==QJsonValue("busy") &&
            client.receive(channel->output.back())==ControlError::Busy,
            "transport Busy refusal was not correlated by actual A5 frontend");
        (void)retained.host->pump(1000);
        expect(decode(channel->output.back()).value("operation_id")==QJsonValue("retained-stop") &&
            client.receive(channel->output.back())==ControlError::None,
            "queued Stop response was lost behind typed Busy refusal");
    }
    {
        HostFixture mixed;Frontend frontendMixed(mixed);
        expect(frontendMixed.call("connect","mixed-start").value("ok").toBool(),"mixed drain setup Start failed");
        expect(mixed.host->beginDrain(1000),"mixed drain freeze refused");
        const auto revision=mixed.state().revision;
        const auto batch=frontendMixed.client.request(request("connect","mixed-rejected",revision,{},"mixed-connect"))+
            frontendMixed.client.request(request("disconnect","mixed-stop",revision,{},"mixed-disconnect"));
        expect(mixed.host->receive(frontendMixed.peer,batch,1000)==ControlError::None &&
            mixed.host->pump(1000).dispatched==1U && !mixed.state().desired.connected && mixed.native->disconnects==1U,
            "frozen Connect refused the valid Stop in the same strict A5 transport batch");
        const auto refused=mixed.host->takeOutput(frontendMixed.peer);
        const auto stoppedFrame=mixed.host->takeOutput(frontendMixed.peer);
        expect(decode(refused).value("error_code")==QJsonValue("busy") &&
            decode(stoppedFrame).value("operation_id")==QJsonValue("mixed-stop") &&
            frontendMixed.client.receive(refused)==ControlError::Busy &&
            frontendMixed.client.receive(stoppedFrame)==ControlError::None && mixed.host->drainPhase()==DrainPhase::Flushed,
            "mixed frozen Connect/Stop batch lost independent correlated refusal or Stop proof");
    }
    {
        HostFixture nested;Frontend frontendNested(nested);nested.native->waitForStop=true;
        bool delivered{},drained{};
        ControlError received=ControlError::InternalError;
        QTimer stop;stop.setInterval(1);
        QObject::connect(&stop,&QTimer::timeout,[&] {
            if(!nested.native->entered)return;
            stop.stop();
            drained=nested.host->beginDrain(1020);
            received=nested.host->receive(frontendNested.peer,frontendNested.client.request(request("disconnect","nested-drain-stop",
                nested.state().revision,{},"nested-stop-request")),1000);
            delivered=nested.host->pump(1000,1020).dispatched==1U;
        });
        stop.start();
        expect(nested.host->receive(frontendNested.peer,frontendNested.client.request(request("connect","nested-drain-start",0U)),1000)==
            ControlError::None,"nested drain Start did not queue");
        (void)nested.host->pump(1000,1000);
        expect(delivered && drained && received==ControlError::None && !nested.state().desired.connected && nested.native->cancels>=1U &&
            nested.host->drainPhase()!=DrainPhase::TimedOut && nested.host->drainPhase()==DrainPhase::Flushed,
            "resumed outer pump replayed stale time or blocked nested drain Stop/checkpoint");
    }
    {
        HostFixture stale;Frontend frontendStale(stale);
        expect(frontendStale.call("connect","flush-reentry-start").value("ok").toBool(),"flush reentry setup Start failed");
        bool invoked{},accepted{};
        stale.flushHook=[&](const RuntimeStateSnapshot& state) {
            if(!invoked) {
                invoked=true;
                accepted=stale.host->controller().runtimeStop(RuntimeOperationRequest{.operationId="flush-hook-stop",
                    .expectedRevision=state.revision}).accepted();
            }
            return true;
        };
        expect(stale.host->beginDrain(1000) && invoked && accepted && !stale.state().desired.connected &&
            stale.host->drainPhase()!=DrainPhase::Flushed,
            "host advertised captured pre-Stop checkpoint as Flushed after synchronous verification-hook Stop");
        (void)stale.host->pump(1000);
        expect(stale.host->drainPhase()==DrainPhase::Flushed &&
            decodeRuntimeState(stale.storage->bytes).state==stale.state(),
            "host did not checkpoint current Stop state after refusing stale flush proof");
    }
}

void writeMarker(const QString& path,const QByteArray& bytes)
{
    QSaveFile file(path);expect(file.open(QIODevice::WriteOnly) && file.write(bytes)==bytes.size() && file.commit(),
        "test-owned child marker write failed");
}
QByteArray readMarker(const QString& path)
{ QFile file(path);return file.open(QIODevice::ReadOnly)?file.readAll():QByteArray{}; }

int inertChild(const QString& root,QCoreApplication& application)
{
    HostFixture fixture;
    Frontend frontend(fixture);
    expect(frontend.call("connect","child-start").value("ok").toBool(),"inert child Start failed");
    writeMarker(root+"/ready","connected");
    std::atomic<bool> eof{};
    std::thread input([&] { std::string line;while(std::getline(std::cin,line)){}eof=true; });
    bool detached{};
    QTimer timer;timer.setInterval(5);
    QObject::connect(&timer,&QTimer::timeout,[&] {
        (void)fixture.host->pump(1000);
        if(eof && !detached) {
            fixture.host->detach(frontend.peer,FrontendExitReason::EndOfInput);frontend.client.detach();detached=true;
            writeMarker(root+"/eof-observed","detached");
        }
        const auto state=fixture.state();
        if(!state.desired.connected || fixture.native->connects!=1U || fixture.native->disconnects!=0U) {
            writeMarker(root+"/failed","frontend EOF revoked daemon intent");application.exit(2);
        }
        if(QFile::exists(root+"/finish")) {
            writeMarker(root+"/result",detached?"connected;connects=1;disconnects=0":"eof-not-observed");application.quit();
        }
    });
    timer.start();const auto result=application.exec();input.join();return result;
}

void detachLifetime()
{
    std::cout<<"CHECK frontend quit/crash/EOF/detach cannot create Stop authority\n";
    for(const auto reason:{FrontendExitReason::Quit,FrontendExitReason::WindowClosed,FrontendExitReason::CtrlC,
            FrontendExitReason::EndOfInput,FrontendExitReason::SshLoss,FrontendExitReason::StdoutClosed,
            FrontendExitReason::FrontendCrash,FrontendExitReason::ControlDisconnected}) {
        HostFixture fixture;Frontend frontend(fixture);
        expect(frontend.call("connect","detach-start").value("ok").toBool(),"detach fixture Start failed");
        const auto before=fixture.state();
        fixture.host->detach(frontend.peer,reason);frontend.client.detach();(void)fixture.host->pump(1000);
        expect(fixture.state()==before && fixture.native->disconnects==0U && fixture.host->ticket().run([]{}),
            "frontend exit reason changed ledger, revoked intent or released owner");
        Frontend replacement(fixture);
        expect(replacement.call("status").value("ok").toBool() && fixture.native->connects==1U,
            "replacement frontend did not attach without a fresh Start");
    }
    {
        HostFixture fixture;Frontend frontend(fixture);
        expect(frontend.call("connect","dead-peer-start").value("ok").toBool(),"dead peer Start failed");
        fixture.frontend.held->observed.reset();
        expect(fixture.host->receive(frontend.peer,QByteArray{},1000)==ControlError::AuthorizationRequired,
            "host accepted dead held frontend");
        expect(fixture.state().desired.connected && fixture.native->disconnects==0U,
            "frontend process death caused native Stop");
    }
    {
        HostFixture fixture;Frontend frontend(fixture);
        std::atomic<bool> release{};
        fixture.native->beforeConnect=[&] {
            const auto deadline=std::chrono::steady_clock::now()+2s;
            while(!release && std::chrono::steady_clock::now()<deadline)QThread::msleep(1);
        };
        bool detached{};
        QTimer death;death.setInterval(1);
        QObject::connect(&death,&QTimer::timeout,[&] {
            if(!fixture.native->entered)return;
            fixture.host->detach(frontend.peer,FrontendExitReason::FrontendCrash);frontend.client.detach();
            detached=true;release=true;death.stop();
        });
        death.start();
        expect(fixture.host->receive(frontend.peer,frontend.client.request(request("connect","inflight-death",0U)),1000)==
            ControlError::None,"in-flight frontend-death fixture did not queue Start");
        expect(fixture.host->pump(1000).dispatched==1U && detached && fixture.state().desired.connected &&
            fixture.native->connects==1U && fixture.native->disconnects==0U && fixture.native->cancels==0U,
            "frontend death during admitted host native work canceled/stopped the independent operation");
    }
    QTemporaryDir root;expect(root.isValid(),"inert child root unavailable");
    QProcess child;child.setProgram(QCoreApplication::applicationFilePath());
    child.setArguments({"--inert-daemon-child",root.path()});child.start();
    expect(child.waitForStarted(5000),"test-owned inert daemon child failed to start");
    waitUntil([&]{return QFile::exists(root.path()+"/ready") || child.state()==QProcess::NotRunning;},
        "test-owned inert daemon child did not publish ready");
    expect(readMarker(root.path()+"/ready")=="connected",child.readAllStandardError().constData());
    child.closeWriteChannel();
    waitUntil([&]{return QFile::exists(root.path()+"/eof-observed") || child.state()==QProcess::NotRunning;},
        "test-owned inert daemon child did not observe frontend EOF");
    expect(child.state()==QProcess::Running && !QFile::exists(root.path()+"/failed"),
        "inert daemon stopped or revoked intent when frontend stdin closed");
    QElapsedTimer continuation;continuation.start();
    while(continuation.elapsed()<100) { QCoreApplication::processEvents(QEventLoop::AllEvents,10);QThread::msleep(1); }
    expect(child.state()==QProcess::Running,"inert daemon lifetime depended on frontend after EOF");
    writeMarker(root.path()+"/finish","finish test-owned child");
    expect(child.waitForFinished(5000) && child.exitCode()==0 &&
        readMarker(root.path()+"/result")=="connected;connects=1;disconnects=0", "inert child did not preserve independent daemon lifetime");
    std::cout<<"CONTRACT inert child EOF observed, native logon/logout/boot/task acceptance A12 NOT_EXECUTED\n";
}

void crashContinuation()
{
    std::cout<<"CHECK reconstructed A4 ledger grants discovery only; no fresh Start or retired fence reset\n";
    HostFixture fixture;fixture.native->proof=NativeObservation::Proof::GenericOnline;
    RuntimeOperationToken original;
    std::optional<RuntimeOperationParameters> parameters;
    {
        Frontend frontend(fixture);
        const auto response=frontend.call("connect","crash-start");
        expect(phase(response)=="outcome_unknown" && fixture.native->connects==1U,
            "generic Online completed an operation without exact receipt");
        const auto state=fixture.state();const auto* record=findRuntimeOperation(state,"crash-start");
        expect(record && record->admittedParameters,"crash record lost immutable A5 admission parameters");
        original=record->token;parameters=record->admittedParameters;
    }
    const auto preparations=fixture.native->receiptPreparations.load();
    fixture.reconstruct();
    expect(fixture.native->connects==1U && fixture.native->disconnects==0U &&
        fixture.native->receiptPreparations==preparations && fixture.state().desired.operationId=="crash-start",
        "daemon reconstruction minted a receipt or automatically started/stopped a connection");
    Frontend restored(fixture);
    expect(phase(restored.call("operation.status",{},{{"operation_id","crash-start"}}))=="outcome_unknown",
        "new daemon generic health turned reconstructed operation Online");
    RuntimeConnectionReceipt exact;
    {const std::lock_guard lock(fixture.native->mutex);exact=*fixture.native->expected;}
    for(unsigned dimension=0;dimension<5U;++dimension) {
        auto wrong=exact;
        if(dimension==0U)wrong.operationId="another-operation";
        if(dimension==1U)wrong.binding.accountId="foreign-account";
        if(dimension==2U)wrong.principalId="foreign-principal";
        if(dimension==3U)++wrong.serviceGeneration;
        if(dimension==4U)++wrong.coreGeneration;
        {const std::lock_guard lock(fixture.native->mutex);fixture.native->observed=wrong;}
        (void)fixture.host->pump(1000);
        const auto state=fixture.state();
        expect(findRuntimeOperation(state,"crash-start")->phase==RuntimeOperationPhase::OutcomeUnknown &&
            fixture.native->connects==1U,"foreign native receipt completed reconstructed operation or triggered Start");
    }
    {const std::lock_guard lock(fixture.native->mutex);fixture.native->observed=exact;}
    (void)fixture.host->pump(1000);
    const auto adopted=fixture.state();const auto* record=findRuntimeOperation(adopted,"crash-start");
    expect(record && record->phase==RuntimeOperationPhase::Succeeded && record->receipt==exact &&
        record->admittedParameters==parameters && fixture.host->recovery()==DaemonRecovery::Adopted &&
        !fixture.host->operationAdmission().canContinue(fixture.host->ticket(),record->token) && fixture.native->connects==1U,
        "exact own discovery did not settle same operation without recreating native Start authority");
    const auto revision=adopted.revision;
    const auto replay=restored.transact(request("connect","crash-start",0U));
    expect(phase(replay)=="completed" && fixture.state().revision==revision && fixture.native->connects==1U &&
        fixture.native->receiptPreparations==preparations,"lost Start reply replay granted a new Connect/preparation authority");
    expect(restored.call("disconnect","crash-stop").value("ok").toBool(),"explicit Stop after recovery failed");
    for(unsigned i=0;i<RuntimeOperationRetention+3U;++i)
        expect(restored.call("disconnect",QString("retire-%1").arg(i)).value("ok").toBool(),"retired fence setup failed");
    const auto retired=fixture.state();
    expect(!findRuntimeOperation(retired,"crash-start") && runtimeOperationWasUsed(retired,"crash-start"),
        "crash test did not exercise actual bounded ledger eviction");
    fixture.reconstruct();
    Frontend finalFrontend(fixture);
    const auto before=fixture.state();
    const auto denied=finalFrontend.call("connect","crash-start");
    expect(denied.value("error_code")==QJsonValue("outcome_unknown") && fixture.state().usedOperationIds==retired.usedOperationIds &&
        fixture.state().revision==before.revision && !fixture.state().desired.connected &&
        fixture.native->receiptPreparations==preparations && fixture.native->connects==1U,
        "daemon restart cleared retired fence or reused evicted Start identity");
    expect(!fixture.host->operationAdmission().nativeAfter(fixture.host->ticket(),original,exact,
        RuntimeOperationPhase::Succeeded,1U).accepted() && !fixture.state().desired.connected,
        "stale native callback resurrected restore intent after Stop/reconstruction");
}
}

int main(int argc,char** argv)
{
    QCoreApplication application(argc,argv);
    QTemporaryDir settings;QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,settings.path());
    QCoreApplication::setOrganizationName("DevourA6InertTests");QCoreApplication::setApplicationName("ClientDaemonHostTests");
    try {
        if(argc==3 && std::string(argv[1])=="--inert-daemon-child")return inertChild(QString::fromLocal8Bit(argv[2]),application);
        expect(argc==2,"exact selector required");const std::string mode=argv[1];
        if(mode=="daemon-host")daemonHost();else if(mode=="detach-lifetime")detachLifetime();
        else if(mode=="crash-continuation")crashContinuation();else throw std::runtime_error("unknown A6 host selector");
        std::cout<<"PASS "<<mode<<" (inert A3/A4/A5 host; native A12 NOT_EXECUTED)\n";return 0;
    } catch(const std::exception& error) { std::cerr<<"FAIL "<<error.what()<<'\n';return 1; }
}
