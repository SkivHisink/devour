#include "tests/qt/TuiRuntimeTests.h"
#include "tests/helpers/RuntimeControlFixture.h"
#include "tui/RuntimeBridge.h"
#include "tui/TuiApplication.h"
#include "tui/TuiTheme.h"
#include "tui/TuiEventLoop.h"
#include "app/SplitTunnelController.h"
#include "client_runtime/RuntimeLanguagePreferences.h"
#include "control/CommandCatalog.h"
#include "diagnostics/DiagnosticLog.h"
#include <QDateTime>
#include <QJsonArray>
#include <QJsonDocument>
#include <QMetaObject>
#include <QSettings>
#include <QTemporaryDir>
#include <QTimer>
#include <atomic>
#include <iostream>
#include <mutex>
#include <condition_variable>
#include <thread>
#include <utility>
#include <ftxui/screen/screen.hpp>

#if defined(QT_GUI_LIB) || defined(QT_QML_LIB) || defined(QT_QUICK_LIB) || defined(QT_WIDGETS_LIB)
#error "A11 runtime bridge tests require the actual headless A5 runtime"
#endif

namespace {
using namespace runtime_control_test;
namespace cli=devour::cli;
namespace tui=devour::tui;

struct Fixture;
class Channel final:public cli::ControlChannel {
public:
    explicit Channel(Fixture&);
    ~Channel() override { detach(); }
    std::shared_ptr<const AuthenticatedRuntimePeer> runtimePeer() const override;
    RuntimePrincipal principal() const override;
    cli::ChannelExchange exchange(const QByteArray&,int) override;
    void detach() noexcept override;
private:
    Fixture& fixture_;
    std::optional<ClientControlServer::PeerId> peer_;
    unsigned serverGeneration_{};
};

// The actual A3 owner, A4 journal, A5 server and A10 language/split services live
// on their normal Qt owner thread. Only transport/OS peer facts and lower native
// calls are test owned; worker calls marshal complete unchanged A5 frames here.
struct Fixture {
    QObject owner;
    QTemporaryDir directory;
    RuntimeFixture runtime;
    QSettings settings{directory.filePath("preferences.ini"),QSettings::IniFormat};
    RuntimeLanguagePreferences language{settings,[this](const auto& work) { return runtime.state.ticket().run(work); }};
    std::shared_ptr<app::SplitTunnelSettings> splitSettings=std::make_shared<app::SplitTunnelSettings>();
    std::unique_ptr<app::SplitTunnelController> split;
    PeerFixture frontend,runtimePeer{RuntimePeerRole::Runtime};
    std::unique_ptr<ClientControlServer> server;
    std::vector<QJsonObject> requests;
    std::vector<ClientControlServer::PeerId> logPeers;
    std::atomic<int> delayedReads{0};
    std::atomic<bool> delaying{false};
    std::atomic<int> nestedReads{0},exchangeDepth{0},maximumExchangeDepth{0};
    std::atomic<bool> nestedEntered{false},releaseNested{false};
    bool dropNextMutation{},corruptNextStatus{};
    unsigned opens{},detaches{},policyAdmissions{};
    unsigned serverGeneration{1};
    QString boot{"boot-a11"};
    Fixture()
    {
        expect(directory.isValid(),"A11 test-owned settings root unavailable");
        app::SplitTunnelControllerOptions options;
        options.settingsFile=directory.filePath("split.ini");
        options.lookupHost=[](const QString&,QObject*,app::SplitTunnelControllerOptions::LookupCallback)->int { throw std::runtime_error("A11 attempted DNS"); };
        options.abortLookup=[](int) {};
        split=std::make_unique<app::SplitTunnelController>(splitSettings,std::move(options));
        split->setPolicyAdmission([this](const agent::SplitTunnelPolicy&) { ++policyAdmissions;return QString{}; });
        policyAdmissions=0;
        runtime.adapter=std::make_unique<A4RuntimeControlAdapter>(*runtime.controller,[this] { return runtime.state.ticket(); },
            [this](const std::string& id,const QJsonObject&)->std::optional<RuntimeConnectionReceipt> {
                ++runtime.native->receiptPreparations;
                RuntimeConnectionReceipt receipt{id,selectedBinding(),runtime.controller->runtimeNextRequestGeneration(),
                    runtime.controller->runtimeCoreGeneration(),13U,"fixture-principal","fixture-machine",selectedBinding().route,"fixture-session"};
                const std::lock_guard lock(runtime.native->mutex);runtime.native->expected=receipt;return receipt;
            },RuntimeCommandServices{.split=split.get(),.language=&language});
        server=std::make_unique<ClientControlServer>(*runtime.adapter,frontend.policy.principal,boot);
    }
    template<class Fn> auto onOwner(Fn fn) const -> decltype(fn())
    {
        using Result=decltype(fn());
        if(QThread::currentThread()==owner.thread())return fn();
        std::optional<Result> value;
        const bool invoked=QMetaObject::invokeMethod(const_cast<QObject*>(&owner),[&] { value=fn(); },Qt::BlockingQueuedConnection);
        if(!invoked || !value)throw std::runtime_error("A11 owner transport delivery failed");
        return std::move(*value);
    }
    cli::ControlClientOptions options()
    { return {[this] { return std::make_unique<Channel>(*this); },500}; }
    unsigned count(const QString& command) const
    { unsigned out{};for(const auto& value:requests)if(value.value("command")==QJsonValue(command))++out;return out; }
    void restartBroker()
    {
        ++serverGeneration;boot="boot-a11-successor";
        ++runtimePeer.facts->evidence.identity.creationTime;
        runtimePeer.held->observed=runtimePeer.facts->evidence.identity;
        server=std::make_unique<ClientControlServer>(*runtime.adapter,frontend.policy.principal,boot);
    }
    void connected(const QString& id)
    {
        waitUntil([&] {const auto value=runtime.snapshot();const auto* op=findRuntimeOperation(value,id.toStdString());
            return op && op->phase==RuntimeOperationPhase::Succeeded && value.desired.connected;},"A11 real A4 Start did not complete");
    }
};

Channel::Channel(Fixture& fixture):fixture_(fixture)
{ peer_=fixture_.onOwner([&] { ++fixture_.opens;serverGeneration_=fixture_.serverGeneration;return fixture_.server->attach(fixture_.frontend.verify()); }); }
std::shared_ptr<const AuthenticatedRuntimePeer> Channel::runtimePeer() const
{ return fixture_.onOwner([&] { return fixture_.runtimePeer.verify(); }); }
RuntimePrincipal Channel::principal() const { return fixture_.frontend.policy.principal; }
cli::ChannelExchange Channel::exchange(const QByteArray& bytes,int timeout)
{
    const auto depth=++fixture_.exchangeDepth;
    auto maximum=fixture_.maximumExchangeDepth.load();
    while(maximum<depth && !fixture_.maximumExchangeDepth.compare_exchange_weak(maximum,depth)) {}
    struct Leave {std::atomic<int>& depth;~Leave() {--depth;}} leave{fixture_.exchangeDepth};
    expect(timeout>0 && timeout<=5000,"A11 unbounded channel exchange");
    if(!bytes.isEmpty()) {
        const auto value=decode(bytes);
        if(value.value("command")==QJsonValue("status") && fixture_.nestedReads.fetch_sub(1)>0) {
            fixture_.nestedEntered=true;
            QElapsedTimer deadline;deadline.start();
            // Actual ControlClient RPC with a lower test transport that pumps
            // Qt events, reproducing awaitExportArtifact's nested event shape.
            while(!fixture_.releaseNested && deadline.elapsed()<400) {
                QCoreApplication::processEvents(QEventLoop::AllEvents,5);QThread::msleep(1);
            }
            fixture_.nestedEntered=false;
        }
        if(value.value("command")==QJsonValue("status") && fixture_.delayedReads.fetch_sub(1)>0) {
            fixture_.delaying=true;QThread::msleep(200);fixture_.delaying=false;
        }
    }
    return fixture_.onOwner([&] {
        if(!peer_ || serverGeneration_!=fixture_.serverGeneration)return cli::ChannelExchange{{},false,ControlError::NotFound};
        QJsonObject value;
        if(!bytes.isEmpty()) {
            value=decode(bytes);fixture_.requests.push_back(value);
            if(value.value("command")==QJsonValue("logs"))fixture_.logPeers.push_back(*peer_);
            const auto accepted=fixture_.server->receive(*peer_,bytes,QDateTime::currentMSecsSinceEpoch());
            if(accepted!=ControlError::None)return cli::ChannelExchange{{},true,accepted};
        }
        while(fixture_.server->pendingCommands())(void)fixture_.server->dispatchOne(QDateTime::currentMSecsSinceEpoch());
        auto reply=fixture_.server->takeOutput(*peer_);
        const auto* descriptor=findCommand(value.value("command").toString());
        if(fixture_.dropNextMutation && descriptor && descriptor->effect==CommandEffect::Mutation && !value.value("confirmation_review").toBool()) {
            fixture_.dropNextMutation=false;return cli::ChannelExchange{{},true,ControlError::OutcomeUnknown};
        }
        if(fixture_.corruptNextStatus && value.value("command")==QJsonValue("status")) {
            fixture_.corruptNextStatus=false;auto changed=decode(reply);changed.insert("request_id","foreign-request");reply=encodeControlFrame(changed);
        }
        return cli::ChannelExchange{std::move(reply),!bytes.isEmpty(),ControlError::None};
    });
}
void Channel::detach() noexcept
{
    if(!peer_)return;
    try { (void)fixture_.onOwner([&] {if(peer_ && serverGeneration_==fixture_.serverGeneration)fixture_.server->detach(*peer_);peer_.reset();++fixture_.detaches;return true;}); }
    catch(...) { peer_.reset(); }
}

void attach(tui::RuntimeBridge& bridge)
{
    expect(bridge.attach(),"A11 bridge has no actual A5 attachment implementation");
    waitUntil([&] {return bridge.attached();},"A11 bridge did not obtain actual A5 status");
    expect(bridge.snapshot().runtimeRunning && bridge.snapshot().runtimeBootId=="boot-a11","A11 bridge invented runtime state");
}
tui::DispatchResult call(tui::RuntimeBridge& bridge,const QString& command,QJsonObject parameters={},bool confirmed=false,
    SensitiveInput input={},QString id={})
{
    bool completed=false;tui::DispatchResult result;
    bridge.dispatch(command,std::move(parameters),[&](const auto& value) {result=value;completed=true;},confirmed,std::move(input),std::move(id));
    waitUntil([&] {return completed;},"A11 asynchronous command callback absent");return result;
}
tui::DispatchResult confirm(tui::RuntimeBridge& bridge)
{
    bool done=false;tui::DispatchResult result;
    bridge.confirmPending([&](const auto& value) {result=value;done=true;});
    waitUntil([&] {return done;},"A11 confirmation callback absent");return result;
}
void refresh(tui::RuntimeBridge& bridge)
{const auto before=bridge.resnapshotCount();bridge.resnapshot();waitUntil([&] {return bridge.resnapshotCount()>before;},"A11 refresh did not resnapshot");}
void detachAndDrain(tui::RuntimeBridge& bridge,Fixture& fixture)
{bridge.detach();waitUntil([&] {return fixture.opens==fixture.detaches && !fixture.delaying.load();},"A11 frontend channels did not detach");}

void runtimeBridge()
{
    Fixture fixture;
    tui::RuntimeBridge first(fixture.options()),second(fixture.options());
    attach(first);attach(second);
    expect(first.snapshot().revision==second.snapshot().revision && first.snapshot().ownerEpoch==second.snapshot().ownerEpoch &&
        fixture.runtime.native->bootstraps==1U,"A11 second frontend composed another runtime");
    const auto connected=call(first,"connect",{},false,{},"a11-actual-start");
    expect(connected.ok && connected.operationId=="a11-actual-start","A11 bridge did not execute real catalog Connect");
    fixture.connected("a11-actual-start");refresh(second);
    expect(second.snapshot().desiredConnected && fixture.runtime.native->connects==1U,"A11 frontend states do not share actual A4 intent");
    first.detach();
    expect(fixture.runtime.snapshot().desired.connected && fixture.runtime.native->protection,"A11 detach stopped owner intent or protection");
    const auto query=call(second,"operation.status",{{"operation_id","a11-actual-start"}});
    expect(query.ok && !query.envelope.isEmpty(),"A11 retained Start is not queryable");
    const auto stops=fixture.count("disconnect");
    fixture.delayedReads=1;second.resnapshot();
    waitUntil([&] {return fixture.delaying.load();},"A11 delayed poll did not enter worker transport");
    bool heartbeat=false,stopDone=false;tui::DispatchResult stopped;
    QTimer::singleShot(5,&fixture.owner,[&] {heartbeat=true;});
    waitUntil([&] {return heartbeat;},"A11 ordinary transport blocked the Qt timer");
    second.dispatch("disconnect",{},[&](const auto& value) {stopped=value;stopDone=true;});
    QElapsedTimer elapsed;elapsed.start();
    waitUntil([&] {return stopDone;},"A11 Stop was blocked by ordinary RPC");
    expect(heartbeat && elapsed.elapsed()<180 && stopped.ok && fixture.count("disconnect")==stops+1,
        "A11 ordinary transport blocked Qt fairness or the independent Stop lane");
    waitUntil([&] {return !fixture.delaying.load() && !second.busy();},"A11 worker did not settle");
    refresh(second);
    expect(!fixture.runtime.snapshot().desired.connected,"A11 Stop did not clear actual A4 desired intent");
    const auto writes=fixture.runtime.state.storage->writes;
    call(second,"keys.list");call(second,"entries");call(second,"exits");call(second,"diagnostics");
    expect(fixture.runtime.state.storage->writes==writes,"A11 panel navigation mutated owner state");
    detachAndDrain(second,fixture);
    std::cout<<"PASS A11 runtime bridge: actual A3/A4/A5 state, detach, independent Stop and Qt fairness\n";
}

void nestedWorkerScheduling()
{
    Fixture fixture;tui::RuntimeBridge bridge(fixture.options());attach(bridge);
    fixture.nestedReads=1;bridge.resnapshot();
    waitUntil([&] {return fixture.nestedEntered.load();},"A11 nested worker event pump did not enter");
    bool completed=false;
    bridge.dispatch("keys.list",{},[&](const auto&) {completed=true;});
    QTimer::singleShot(20,&fixture.owner,[&] {fixture.releaseNested=true;});
    waitUntil([&] {return completed && !fixture.nestedEntered.load();},"A11 serialized queued RPC did not complete");
    expect(fixture.maximumExchangeDepth==1,"A11 nested Qt pump reentered the same ControlClient");
    fixture.releaseNested=false;fixture.nestedReads=1;bridge.resnapshot();
    waitUntil([&] {return fixture.nestedEntered.load();},"A11 detach scheduling pump absent");
    bridge.dispatch("language",{{"language","fr"}}, {},false,{},"a11-detached-queued-language");
    bridge.detach();expect(bridge.attach(),"A11 reattach after cancellation refused");
    fixture.releaseNested=true;
    waitUntil([&] {return bridge.attached() && !fixture.nestedEntered.load() && !bridge.busy();},"A11 reattach after nested pump did not settle");
    expect(fixture.count("language")==0 && fixture.settings.value("app/language").toString().isEmpty() &&
        fixture.maximumExchangeDepth==1,"A11 detached queued mutation executed or reset reentered active RPC");
    detachAndDrain(bridge,fixture);
    std::cout<<"PASS A11 supplemental scheduling: nested event pump serialized; detach/reattach revokes queued mutation\n";
}

void ownerScopedPanels()
{
    Fixture fixture;tui::RuntimeBridge bridge(fixture.options());attach(bridge);
    expect(call(bridge,"split.status").ok && !bridge.workflowPayload("split.status").isEmpty(),"A11 owner cache setup absent");
    diagnostics::stop();struct StopLog {~StopLog() {diagnostics::stop();}} stopLog;
    expect(diagnostics::start({std::filesystem::path(fixture.directory.path().toStdWString())/"restart-log",diagnostics::Role::Client,4096}),
        "A11 restart log fixture unavailable");
    diagnostics::record(diagnostics::Event::ProcessStarted);expect(diagnostics::flushForCrash(),"A11 restart event did not flush");
    expect(call(bridge,"logs",{{"follow",true}}).ok,"A11 restart log follow setup failed");
    expect(!bridge.snapshot().entries.isEmpty(),"A11 restart route fixture absent");
    bridge.stageRoute("entry.select",bridge.snapshot().entries.front().id);
    expect(bridge.draft().present,"A11 owner-scoped draft setup absent");
    expect(call(bridge,"split.sites.mode",{{"mode","bypass"}}).confirmationRequired,"A11 owner-scoped review setup absent");
    const auto logs=fixture.count("logs");fixture.restartBroker();bridge.resnapshot();
    waitUntil([&] {return bridge.snapshot().runtimeBootId=="boot-a11-successor";},"A11 new broker boot was not projected");
    expect(bridge.workflowPayload("split.status").isEmpty() && bridge.workflowPayload("logs").isEmpty() &&
        bridge.pendingCommand().isEmpty() && bridge.draft().conflict && bridge.lastResponse().value("runtime_boot_id")!=QJsonValue("boot-a11"),
        "A11 successor owner reused old panel/log payload, approval or route draft authority");
    refresh(bridge);
    expect(fixture.count("logs")==logs,"A11 successor snapshot continued old owner's held log subscription");
    detachAndDrain(bridge,fixture);
    std::cout<<"PASS A11 supplemental owner scope: successor boot clears panel/log cache, approval and held follow; draft conflicts\n";
}

QString capture(tui::TuiApplication& app)
{
    auto screen=ftxui::Screen::Create(ftxui::Dimension::Fixed(120),ftxui::Dimension::Fixed(36));
    ftxui::Render(screen,app.render(120,36));return tui::screenText(screen);
}

void applicationWorkflows()
{
    Fixture fixture;tui::TuiApplication app("en",false,false,fixture.options());
    waitUntil([&] {return app.bridge().attached();},"A11 actual product application did not attach A5");
    const auto original=fixture.split->runtimeDraftFingerprint();
    app.submit("/split sites mode bypass");
    waitUntil([&] {return app.bridge().pendingCommand()=="split.sites.mode" && !app.bridge().busy();},"A11 product Split command did not open review");
    expect(fixture.split->runtimeDraftFingerprint()==original && fixture.count("split.sites.mode")==0 &&
        capture(app).contains("split.sites.mode"),"A11 actual panel review executed early or omitted exact command");
    app.handleEvent(ftxui::Event::Return);
    waitUntil([&] {return !app.bridge().busy() &&
        app.bridge().workflowPayload("split.status").value("split").toObject().value("sites_draft").toObject().value("sites_mode")==QJsonValue("bypass");},
        "A11 product Split confirmation did not refresh actual draft panel");
    expect(fixture.split->runtimeDraftFingerprint()==original && !fixture.split->enabled() && capture(app).contains("bypass"),
        "A11 product Split draft was applied early or not rendered");
    waitUntil([&] {return app.bridge().snapshot().revision==fixture.runtime.snapshot().revision;},
        "A11 product snapshot did not catch staged workflow revision");
    app.submit("/split sites apply");
    waitUntil([&] {return app.bridge().pendingCommand()=="split.sites.apply" && !app.bridge().busy();},"A11 product Apply did not review");
    app.handleEvent(ftxui::Event::Return);
    waitUntil([&] {return fixture.split->runtimeDraftFingerprint()!=original && fixture.split->enabled() && fixture.policyAdmissions>0 &&
        !app.bridge().busy();},"A11 product Apply did not reach actual controller/settings");
    waitUntil([&] {return app.bridge().snapshot().revision==fixture.runtime.snapshot().revision;},"A11 product snapshot did not catch Apply revision");
    app.submit("/language ru");
    waitUntil([&] {return app.bridge().snapshot().languageAvailable && app.bridge().snapshot().language=="ru" && !app.bridge().busy();},
        "A11 product language did not reach shared settings/snapshot");
    expect(fixture.settings.value("app/language").toString()=="ru" && tui::translated("Runtime")!="Runtime" &&
        app.plainSnapshot().contains(tui::translated("Runtime")),"A11 product language setting/view did not share actual translator");
    app.submit("/keys import");
    expect(app.privateInputActive(),"A11 actual application private key import boundary unavailable");
    const QString canary="synthetic-A11-private-import-canary";
    app.appendPrivate(canary);app.submitPrivate();
    expect(app.privateInputActive() && fixture.count("keys.import")==0 && !capture(app).contains(canary) &&
        !app.plainSnapshot().contains(canary) && !app.prompt().history().join('\n').contains(canary),
        "A11 private review executed or leaked key input into product screen/history");
    app.handleEvent(ftxui::Event::Escape);
    expect(!app.privateInputActive() && fixture.count("keys.import")==0,"A11 private cancel executed import");
    app.submit("/keys import");expect(app.privateInputActive(),"A11 private overflow setup absent");
    app.appendPrivate("synthetic-private-prefix");
    tui::TuiInputQueue overflow;overflow.rejectBurst();tui::drainTuiInput(app,overflow);
    expect(!app.privateInputActive(),"A11 rejected paste kept an active private prefix");
    app.handleEvent(ftxui::Event::Return);QCoreApplication::processEvents(QEventLoop::AllEvents,10);
    expect(fixture.count("keys.import")==0 && !capture(app).contains("synthetic-private-prefix"),
        "A11 Return dispatched a private prefix retained after rejected paste");
    app.submit("/split sites mode inverse");
    waitUntil([&] {return !app.bridge().pendingCommand().isEmpty();},"A11 product modal Stop setup absent");
    app.handleEvent(ftxui::Event::CtrlX);
    waitUntil([&] {return app.bridge().pendingCommand().isEmpty() && fixture.count("disconnect")>0 && !app.bridge().busy();},
        "A11 product Ctrl+X Stop did not bypass modal");
    app.submit("/quit");
    waitUntil([&] {return fixture.opens==fixture.detaches;},"A11 actual application did not detach held channels");
    expect(app.detached(),"A11 product Quit did not detach");
    std::cout<<"PASS A11 supplemental product workflows: actual Split modal/Apply/panel, shared language, private review/cancel, modal Ctrl+X Stop\n";
}

void workflows()
{
    Fixture fixture;tui::RuntimeBridge bridge(fixture.options());attach(bridge);
    const auto language=call(bridge,"language",{{"language","ru"}},false,{},"a11-language");
    expect(language.ok && language.operationState=="completed","A11 language workflow did not complete");
    fixture.settings.sync();QSettings reloaded(fixture.directory.filePath("preferences.ini"),QSettings::IniFormat);
    expect(reloaded.value("app/language")==QVariant("ru") && reloaded.value("app/languageRevision").toString()=="1",
        "A11 language workflow did not use shared actual settings/CAS");
    expect(bridge.workflowPayload("language").value("language")==QJsonValue("ru"),"A11 real workflow payload not exposed to panels");
    refresh(bridge);
    expect(bridge.snapshot().languageAvailable && bridge.snapshot().language=="ru" && bridge.snapshot().languageRevision==1U,
        "A11 shared language/revision missing from actual A5 status");
    const auto list=call(bridge,"local-networks.list");
    expect(!list.envelope.isEmpty() && bridge.workflowPayload("local-networks.list").contains("available"),"A11 rooms panel is not real bounded metadata");
    const auto diagnostic=call(bridge,"diagnostics");
    expect(!diagnostic.envelope.isEmpty() && bridge.workflowPayload("diagnostics").contains("available"),"A11 diagnostic panel lacks typed backend availability");
    diagnostics::stop();
    struct StopLog { ~StopLog() { diagnostics::stop(); } } stopLog;
    const auto logRoot=std::filesystem::path(fixture.directory.path().toStdWString())/"diagnostics";
    expect(diagnostics::start({logRoot,diagnostics::Role::Client,4096}),"A11 test-owned real log sink unavailable");
    diagnostics::record(diagnostics::Event::ConnectionStateChanged,{{diagnostics::Field::Count,7U},
        {diagnostics::Field::ListenerLocalAddress0,0x7f000001U}});
    expect(diagnostics::flushForCrash(),"A11 typed diagnostic event did not flush");
    expect(call(bridge,"logs",{{"follow",true}}).ok,"A11 real log follow did not start");
    const auto initialLogs=bridge.workflowPayload("logs").value("events").toArray().size();
    diagnostics::record(diagnostics::Event::ConnectionCommand,{{diagnostics::Field::Count,8U}});
    expect(diagnostics::flushForCrash(),"A11 follow event did not reach actual sink");
    refresh(bridge);
    const auto events=bridge.workflowPayload("logs").value("events").toArray();
    expect(events.size()>initialLogs && fixture.logPeers.size()>=2U && fixture.logPeers.front()==fixture.logPeers.back() &&
        !QJsonDocument(events).toJson().contains("listener_local_address"),
        "A11 follow reopened its channel, lost prior events or exposed redacted native fields");
    fixture.dropNextMutation=true;
    const auto unknown=call(bridge,"connect",{},false,{},"a11-lost-start");
    expect(!unknown.ok && unknown.outcomeUnknown && unknown.operationId=="a11-lost-start" && fixture.count("connect")==1U,
        "A11 lost mutation reply was retried, reported completed or lost its operation identity");
    fixture.connected("a11-lost-start");
    const auto observed=call(bridge,"operation.status",{{"operation_id","a11-lost-start"}});
    expect(observed.ok && fixture.count("connect")==1U,"A11 unknown outcome cannot be observed without retry");
    const auto invalid=call(bridge,"unknown.backend.command");
    expect(!invalid.ok && fixture.count("unknown.backend.command")==0,"A11 bypassed shared catalog");
    call(bridge,"disconnect");waitUntil([&] {return !bridge.busy();},"A11 workflow lane did not settle");detachAndDrain(bridge,fixture);
    std::cout<<"PASS A11 workflows: shared language persistence, rooms/diagnostics metadata, unknown query, catalog bound\n";
}

void confirmations()
{
    Fixture fixture;tui::RuntimeBridge bridge(fixture.options());attach(bridge);
    const auto before=fixture.split->runtimeDraftFingerprint();
    const auto review=call(bridge,"split.sites.mode",{{"mode","bypass"}},false,{},"a11-reviewed-mode");
    expect(review.confirmationRequired && !review.ok && bridge.pendingCommand()=="split.sites.mode" &&
        fixture.split->runtimeDraftFingerprint()==before && fixture.count("split.sites.mode")==0,
        "A11 modal review executed effect before explicit confirmation");
    const auto blocked=call(bridge,"language",{{"language","en"}},false,{},"a11-modal-language-bypass");
    expect(!blocked.ok && fixture.count("language")==0 && bridge.pendingCommand()=="split.sites.mode" &&
        fixture.split->runtimeDraftFingerprint()==before,"A11 ordinary mutation bypassed an existing modal");
    const auto altered=call(bridge,"split.sites.mode",{{"mode","inverse"}},true,{},"a11-direct-confirmed-bypass");
    expect(!altered.ok && bridge.pendingParameters().value("mode")==QJsonValue("bypass") &&
        fixture.split->runtimeDraftFingerprint()==before,"A11 public confirmed boolean replaced reviewed parameters");
    const auto staged=confirm(bridge);
    std::cout<<"CHECK A11 confirmed split ok="<<staged.ok<<" error="<<staged.errorCode.toStdString()
        <<" state="<<staged.operationState.toStdString()<<" command="<<staged.envelope.value("command").toString().toStdString()
        <<" reason="<<staged.envelope.value("workflow").toObject().value("reason").toString().toStdString()
        <<" draft_changed="<<(fixture.split->runtimeDraftFingerprint()!=before)<<" enabled="<<fixture.split->enabled()
        <<" admissions="<<fixture.policyAdmissions<<std::endl;
    expect(staged.ok && staged.operationState=="completed" &&
        staged.envelope.value("workflow").toObject().value("payload").toObject().value("split").toObject()
            .value("sites_draft").toObject().value("sites_mode")==QJsonValue("bypass") && fixture.split->runtimeDraftFingerprint()==before &&
        !fixture.split->enabled() && fixture.policyAdmissions==0,"A11 confirmed split draft did not execute real staged workflow");
    unsigned reviews{},consumes{};
    for(const auto& value:fixture.requests)if(value.value("command")==QJsonValue("split.sites.mode")) {
        if(value.value("confirmation_review").toBool())++reviews;
        if(value.contains("confirmation_token"))++consumes;
    }
    expect(reviews==1 && consumes==1 && !staged.envelope.value("workflow").toObject().value("payload").toObject().contains("confirmation_token"),
        "A11 approval did not use real one-use same-channel owner grant or exposed it");
    const auto absent=confirm(bridge);expect(!absent.ok,"A11 modal approval replayed");
    const auto direct=call(bridge,"split.sites.mode",{{"mode","inverse"}},true,{},"a11-unreviewed-confirmed-bypass");
    expect(!direct.ok && bridge.pendingCommand().isEmpty(),"A11 public confirmed boolean bypassed new modal review");
    refresh(bridge);
    expect(call(bridge,"split.sites.apply",{},false,{},"a11-stale-apply").confirmationRequired,"A11 Apply review missing");
    cli::ControlClient external(fixture.options());
    const auto changed=external.execute("language",{{"language","de"}}, {},"a11-external-language");
    expect(changed.value("ok").toBool(),"A11 external same-owner mutation setup failed");
    const auto stale=confirm(bridge);
    expect(!stale.ok && (stale.errorCode=="revision_conflict" || stale.errorCode=="review_conflict") && !fixture.split->enabled(),
        "A11 stale modal applied effect after external A4 revision changed");
    refresh(bridge);
    expect(call(bridge,"split.sites.apply",{},false,{},"a11-apply").confirmationRequired,"A11 current Apply review absent");
    const auto applied=confirm(bridge);
    expect(applied.ok && fixture.split->runtimeDraftFingerprint()!=before && fixture.split->enabled() && fixture.policyAdmissions>0,
        "A11 exact current Apply did not reach actual controller");
    refresh(bridge);
    expect(call(bridge,"split.sites.mode",{{"mode","inverse"}}).confirmationRequired,"A11 final review absent");
    const auto stopped=call(bridge,"disconnect");
    expect(stopped.ok && bridge.pendingCommand().isEmpty(),"A11 Stop was hidden behind confirmation modal");
    waitUntil([&] {return !bridge.busy();},"A11 confirmation lane did not settle");detachAndDrain(bridge,fixture);
    std::cout<<"PASS A11 confirmations: no pre-review effect, owner grant/consume, replay, stale CAS, actual Apply, modal Stop\n";
}
} // namespace

int runTuiRuntimeTests(QString selector)
{
    try {
        if(selector=="runtime-bridge") {runtimeBridge();nestedWorkerScheduling();ownerScopedPanels();}
        else if(selector=="workflows") {workflows();std::cout.flush();applicationWorkflows();}
        else if(selector=="confirmations")confirmations();
        else throw std::runtime_error("unknown A11 runtime selector");
        return 0;
    } catch(const std::exception& error) { std::cerr<<"FAIL A11 "<<selector.toStdString()<<": "<<error.what()<<'\n';return 1; }
}
