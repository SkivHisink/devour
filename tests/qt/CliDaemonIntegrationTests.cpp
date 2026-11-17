#include "../helpers/RuntimeControlFixture.h"
#include "cli/CommandDispatcher.h"
#include "cli/CommandParser.h"
#include "cli/ControlClient.h"
#include "cli/PlainConsole.h"
#include "runtime/ClientDaemonHost.h"

#include <QDateTime>
#include <QSettings>
#include <QTemporaryDir>
#include <QTimer>
#include <iostream>
#include <utility>
#include <vector>

#if defined(QT_GUI_LIB) || defined(QT_QML_LIB) || defined(QT_QUICK_LIB) || defined(QT_WIDGETS_LIB)
#error "A9 console contracts require headless QtCore/Network only"
#endif

// Actual A3 owner, A4 durable operations, A5 byte protocol and A6 daemon host.
// Only held peer facts, the protected storage image and the lower agent/API are
// injected. No console window, native pipe, network, product process or native
// helper is started; actual OS process/session/console acceptance belongs to A12.
namespace {
using namespace runtime_control_test;
using namespace devour::runtime;
namespace cli=devour::cli;

void ok(const QJsonObject& response,const char* message)
{ expect(response.value("ok").toBool(),message); }
void errorIs(const QJsonObject& response,const char* code,const char* message)
{ expect(!response.value("ok").toBool() && response.value("error_code")==QJsonValue(code),message); }

struct HostFixture;
class HookedStorage final:public IRuntimeStateStorage {
public:
    RuntimeStateBytes read() override
    {
        const auto hook=std::exchange(beforeRead,{});if(hook)hook();
        return memory.read();
    }
    RuntimeStateError compareExchange(std::span<const std::uint8_t> expected,
        std::span<const std::uint8_t> replacement) override
    { return memory.compareExchange(expected,replacement); }
    runtime_state_test::MemoryRuntimeStorage memory;
    std::vector<std::uint8_t>& bytes{memory.bytes};
    bool& unavailable{memory.unavailable};
    bool& failWrite{memory.failWrite};
    std::size_t& writes{memory.writes};
    std::function<void()> beforeRead;
};
class InProcessChannel final:public cli::ControlChannel {
public:
    explicit InProcessChannel(HostFixture&);
    ~InProcessChannel() override { detach(); }
    std::shared_ptr<const AuthenticatedRuntimePeer> runtimePeer() const override;
    RuntimePrincipal principal() const override;
    cli::ChannelExchange exchange(const QByteArray&,int) override;
    void detach() noexcept override;
private:
    HostFixture& fixture_;
    std::optional<ClientControlServer::PeerId> peer_;
    unsigned generation_{};
};

struct HostFixture {
    std::shared_ptr<runtime_test::Slot> slot=std::make_shared<runtime_test::Slot>();
    runtime_test::Provider provider{slot};
    std::shared_ptr<HookedStorage> storage=std::make_shared<HookedStorage>();
    std::shared_ptr<NativeObservation> native=std::make_shared<NativeObservation>();
    PeerFixture frontend,runtimePeer{RuntimePeerRole::Runtime};
    std::unique_ptr<ClientDaemonHost> host;
    unsigned factories{},opens{},detaches{};
    bool loseNextMutationReply{},wrongRuntimeRole{},corruptNextReply{};
    std::function<void()> beforeNextEmergencyRead;
    QJsonObject discardedMutationReply;
    std::vector<QJsonObject> sent;

    HostFixture() { reconstruct(); }
    ClientDaemonHost::Factory factory()
    {
        return [this](const RuntimeMutationTicket& ticket) {
            expect(ticket.run([]{}),"console host factory ran before actual A3 admission");
            ++factories;
            DaemonRuntimeServices result;
            result.orchestrator=std::make_unique<app::ClientOrchestrator>(
                [value=native] { return std::make_unique<FixtureLifecycle>(value); },
                [value=native](agent::LocalAgentVpnProfileBinding) { return std::make_unique<FixtureNative>(value); },
                persistence());
            auto* controller=result.orchestrator.get();
            controller->setForeignVpnSourceForTesting([] { return QString{}; });
            result.storage=storage;
            result.prepareStartReceipt=[this,controller](const std::string& id,const QJsonObject&)
                ->std::optional<RuntimeConnectionReceipt> {
                ++native->receiptPreparations;
                RuntimeConnectionReceipt receipt{id,selectedBinding(),controller->runtimeNextRequestGeneration(),
                    controller->runtimeCoreGeneration(),13U,"fixture-principal","fixture-machine",selectedBinding().route,
                    "fixture-session"};
                const std::lock_guard lock(native->mutex);native->expected=receipt;return receipt;
            };
            result.observeReceipt=[value=native] { return value->receipt(); };
            return result;
        };
    }
    void reconstruct()
    {
        if(host)runtimePeer.held->observed.reset();
        host.reset();
        runtimePeer=PeerFixture(RuntimePeerRole::Runtime);
        runtimePeer.facts->evidence.identity.creationTime+=factories;
        runtimePeer.held->observed=runtimePeer.facts->evidence.identity;
        auto created=ClientDaemonHost::create(provider,frontend.policy.principal,
            QString("boot-a9-%1").arg(factories+1U),factory());
        expect(created.status==RuntimeOwnerStatus::Acquired && created.host,
            "actual A3-owned A6 daemon host was not created");
        host=std::move(created.host);
        waitUntil([&] { (void)host->pump(now());return host->controller().clientProfileReady() &&
            !host->controller().clientLifecycleBusy(); },"host-owned inert lifecycle did not become ready");
        (void)host->pump(now());
    }
    static qint64 now() { return QDateTime::currentMSecsSinceEpoch(); }
    RuntimeStateSnapshot state()
    { const auto value=host->runtimeState();expect(value.loaded(),"actual host A4 state unavailable");return value.state; }
    cli::ControlClientOptions options()
    {
        cli::ControlClientOptions result;
        result.timeoutMilliseconds=500;
        result.openChannel=[this] { ++opens;return std::make_unique<InProcessChannel>(*this); };
        return result;
    }
    unsigned commands(const QString& command) const
    {
        unsigned result{};for(const auto& object:sent)if(object.value("command")==QJsonValue(command))++result;
        return result;
    }
};

InProcessChannel::InProcessChannel(HostFixture& fixture):fixture_(fixture),generation_(fixture.factories)
{
    peer_=fixture_.host->attach(fixture_.frontend.verify());
    expect(peer_.has_value(),"actual A5 host refused inert frontend");
}
std::shared_ptr<const AuthenticatedRuntimePeer> InProcessChannel::runtimePeer() const
{ return fixture_.wrongRuntimeRole?fixture_.frontend.verify():fixture_.runtimePeer.verify(); }
RuntimePrincipal InProcessChannel::principal() const { return fixture_.frontend.policy.principal; }
cli::ChannelExchange InProcessChannel::exchange(const QByteArray& bytes,int timeoutMilliseconds)
{
    expect(timeoutMilliseconds>0 && timeoutMilliseconds<=5000,"console ignored its bounded transport budget");
    if(!peer_ || generation_!=fixture_.factories)return {{},false,ControlError::AuthorizationRequired};
    QJsonObject observed;
    if(!bytes.isEmpty()) {
        // Inspection is diagnostic only: the exact original framed bytes reach
        // the actual A5 decoder without JSON projection or reconstruction.
        observed=decode(bytes);fixture_.sent.push_back(observed);
        if(observed.value("command")==QJsonValue("disconnect") &&
            observed.value("parameters").toObject().value("emergency_owner_stop")==QJsonValue(true))
            fixture_.storage->beforeRead=std::exchange(fixture_.beforeNextEmergencyRead,{});
        const auto received=fixture_.host->receive(*peer_,bytes,HostFixture::now());
        if(received!=ControlError::None)return {{},true,received};
    }
    (void)fixture_.host->pump(HostFixture::now());
    auto reply=fixture_.host->takeOutput(*peer_);
    const auto command=observed.value("command").toString();
    if(fixture_.loseNextMutationReply && (command=="connect" || command=="disconnect" || command=="operation.cancel")) {
        fixture_.loseNextMutationReply=false;
        if(!reply.isEmpty())fixture_.discardedMutationReply=decode(reply);
        return {{},true,ControlError::OutcomeUnknown};
    }
    if(fixture_.corruptNextReply && !reply.isEmpty() && observed.value("type")==QJsonValue("request")) {
        fixture_.corruptNextReply=false;
        auto changed=decode(reply);changed.insert("request_id","foreign-correlation");reply=encodeControlFrame(changed);
    }
    return {std::move(reply),!bytes.isEmpty(),ControlError::None};
}
void InProcessChannel::detach() noexcept
{
    if(!peer_)return;
    if(generation_==fixture_.factories)fixture_.host->detach(*peer_);
    peer_.reset();++fixture_.detaches;
}

void awaitStarted(HostFixture& fixture,const std::string& id)
{
    const auto message="accepted exact A4 Start did not complete under its existing owner: "+id;
    waitUntil([&] {
        (void)fixture.host->pump(HostFixture::now());
        const auto state=fixture.state();const auto* operation=findRuntimeOperation(state,id);
        return operation && operation->phase==RuntimeOperationPhase::Succeeded && state.desired.connected &&
            state.desired.operationId==id && fixture.native->protection;
    },message.c_str());
}

void realDaemonBridge()
{
    {
        HostFixture fixture;
        cli::ControlClient first(fixture.options());
        const auto status=first.execute("status");
        ok(status,"console did not read actual A5/A6 host status");
        const auto snapshot=status.value("snapshot").toObject();
        expect(snapshot.value("runtime_running").toBool() && snapshot.value("revision").isString() &&
            snapshot.value("owner_epoch").isString(),"console replaced typed runtime state or rounded uint64 coordinates");
        const auto connected=first.execute("connect",{}, {},"bridge-start");
        ok(connected,"console failed actual A5-to-A4 Start");
        awaitStarted(fixture,"bridge-start");
        expect(connected.value("operation_id")==QJsonValue("bridge-start") && fixture.native->connects==1U &&
            fixture.native->receiptPreparations==1U && fixture.native->protection && fixture.state().desired.connected,
            "console success did not bind one actual A4 operation and inert native effect");
        const auto bytes=fixture.storage->bytes;
        cli::ControlClient second(fixture.options());
        ok(second.execute("connect",{}, {},"bridge-start",0U),"same-ID retry did not reach actual A4 replay before stale CAS");
        expect(fixture.native->connects==1U && fixture.native->receiptPreparations==1U && fixture.storage->bytes==bytes,
            "second frontend repeated Connect/preparation or rewrote retained same-ID operation");
        errorIs(second.execute("connect",{{"protocol","another-protocol"}}, {},"bridge-start"),"parameter_mismatch",
            "same-ID parameter mismatch acquired a new Start");
        ok(second.execute("operation.status",{{"operation_id","bridge-start"}}),"same-ID query did not return actual A4 record");
        const auto watch=first.nextWatchSnapshot();
        ok(watch,"watch did not obtain an explicit fresh actual A5 snapshot");
        expect(watch.value("snapshot").toObject().value("desired_connected").toBool(),
            "watch inferred disconnection instead of reading durable intent");
        expect(fixture.factories==1U && fixture.native->bootstraps==1U,
            "frontend bridge constructed a second owner or lifecycle/renewal runtime");
    }

    {
        HostFixture lost;
    {
            cli::ControlClient writer(lost.options());lost.loseNextMutationReply=true;
            const auto unknown=writer.execute("connect",{}, {},"lost-start");
            errorIs(unknown,"outcome_unknown","sent Start with lost reply was not reported unknown");
            const auto immediate=lost.state();const auto* retained=findRuntimeOperation(immediate,"lost-start");
            auto& controller=lost.host->controller();
            std::cout<<"CHECK lost-reply immediate operation_id="<<unknown.value("operation_id").toString().toStdString()
                <<" connects="<<lost.native->connects.load()<<" protection="<<lost.native->protection.load()
                <<" desired_connected="<<lost.state().desired.connected
                <<" desired_operation="<<lost.state().desired.operationId
                <<" discarded_error="<<lost.discardedMutationReply.value("error_code").toString().toStdString()
                <<" discarded_operation="<<lost.discardedMutationReply.value("operation_id").toString().toStdString()
                <<" discarded_state="<<lost.discardedMutationReply.value("operation").toObject().value("state").toString().toStdString()
                <<" controller_state="<<controller.connectionState().toStdString()<<" can_start="<<controller.canStart()
                <<" busy="<<controller.busy()<<" stopping="<<controller.stopping()
                <<" lifecycle_state="<<controller.clientLifecycleState().toStdString()<<" lifecycle_busy="<<controller.clientLifecycleBusy()
                <<" profile_ready="<<controller.clientProfileReady()<<" route_error="<<controller.routePreferenceError().toStdString()
                <<" connection_failure="<<controller.connectionFailure().toStdString()
                <<" requested="<<controller.connectionRequestedForTesting()<<" next_request_generation="<<controller.runtimeNextRequestGeneration()
                <<" retained_phase="<<(retained?static_cast<unsigned>(retained->phase):0U)
                <<" native_boundary="<<(retained?retained->lastNativeBoundary:std::string{})
                <<" native_sequence="<<(retained?retained->nativeSequence:0U)<<'\n';
            expect(unknown.value("operation_id")==QJsonValue("lost-start") && lost.state().desired.connected &&
                lost.state().desired.operationId=="lost-start","lost reply forgot the same queryable operation ID or rolled back intent");
    }
        // A5 can truthfully accept a queued A4 operation while an inert lower call
        // temporarily blocks reentry. The frontend is already gone: pump only the
        // existing owner, never retry Start, and require its exact native outcome.
        QElapsedTimer queuedCompletion;queuedCompletion.start();
        waitUntil([&] {
            (void)lost.host->pump(HostFixture::now());
            const auto state=lost.state();const auto* operation=findRuntimeOperation(state,"lost-start");
            return operation && operation->phase==RuntimeOperationPhase::Succeeded && state.desired.connected &&
                state.desired.operationId=="lost-start" && lost.native->connects==1U && lost.native->protection;
        },"detached queued same-ID Start did not complete once under its existing owner");
        std::cout<<"CHECK lost-reply completed_after_detach elapsed_ms="<<queuedCompletion.elapsed()
            <<" connects="<<lost.native->connects.load()<<" protection="<<lost.native->protection.load()<<'\n';
        cli::ControlClient reader(lost.options());
        const auto queried=reader.execute("operation.status",{{"operation_id","lost-start"}});
        ok(queried,"replacement frontend could not query lost reply using the original operation ID");
        ok(reader.execute("connect",{}, {},"lost-start",0U),"unknown same-ID retry was replaced with a new operation");
        expect(lost.native->connects==1U && lost.factories==1U && lost.native->receiptPreparations==1U,
            "lost reply/query/retry repeated lower Connect or composition");
    }
    {
        HostFixture diagnostic;cli::ControlClient diagnosticClient(diagnostic.options());
        const auto accepted=diagnosticClient.execute("connect",{}, {},"diagnostic-await-start");
        ok(accepted,"diagnostic completion observation did not admit Start");
        const auto initialState=accepted.value("operation").toObject().value("state").toString();
        const auto originalOpens=diagnostic.opens,originalStatus=diagnostic.commands("status");
        const auto completed=diagnosticClient.awaitDiagnosticStart(accepted);
        ok(completed,"original-session diagnostic Start completion observation failed");
        expect(completed.value("operation_id")==QJsonValue("diagnostic-await-start") &&
            completed.value("operation").toObject().value("state")==QJsonValue("completed") &&
            diagnostic.state().desired.operationId=="diagnostic-await-start" && diagnostic.native->connects==1U &&
            diagnostic.native->protection && diagnostic.opens==originalOpens && diagnostic.commands("status")==originalStatus &&
            diagnostic.commands("connect")==1U,"diagnostic completion observation retried/discovered or changed its original operation");
        std::cout<<"CHECK diagnostic-await initial_state="<<initialState.toStdString()
            <<" actual_queued_path="<<(initialState=="queued" || initialState=="running")
            <<" same_session_queries="<<diagnostic.commands("operation.status")<<'\n';
    }

    {
        HostFixture invalid;invalid.wrongRuntimeRole=true;
        cli::ControlClient unauthorized(invalid.options());
        expect(!unauthorized.execute("connect",{}, {},"spoofed-start").value("ok").toBool() &&
            invalid.native->connects==0U,"frontend accepted a peer whose held authenticated role was not runtime");
    }
    {
        HostFixture correlation;correlation.corruptNextReply=true;
        cli::ControlClient malformed(correlation.options());
        expect(!malformed.execute("connect",{}, {},"bad-reply-start").value("ok").toBool() &&
            correlation.native->connects==0U,"uncorrelated status preflight reply admitted a Start");
    }
    {
        HostFixture sentCorruption;sentCorruption.corruptNextReply=true;
        cli::ControlClient sentMutation(sentCorruption.options());
        const auto unknown=sentMutation.execute("connect",{}, {},"sent-corrupt-reply",sentCorruption.state().revision);
        errorIs(unknown,"outcome_unknown","malformed reply after sent mutation was falsely declared rolled back");
        awaitStarted(sentCorruption,"sent-corrupt-reply");
        expect(unknown.value("operation_id")==QJsonValue("sent-corrupt-reply") && sentCorruption.native->connects==1U &&
            sentCorruption.native->protection,"sent malformed reply lost original operation identity or retried Start");
        cli::ControlClient querying(sentCorruption.options());
        ok(querying.execute("operation.status",{{"operation_id","sent-corrupt-reply"}}),
            "sent malformed reply could not be resolved with the same operation ID");
        expect(sentCorruption.native->connects==1U,"sent malformed reply/query repeated lower Connect");
    }
    std::cout<<"CHECK actual A3/A4/A5/A6 bridge; same-ID replay/query; lost reply unknown; typed peer/correlation; watch\n";
}

void detachLifecycle()
{
    HostFixture fixture;
    {
        cli::ControlClient console(fixture.options());
        ok(console.execute("connect",{}, {},"detached-start"),"detach fixture Start failed");
    }
    awaitStarted(fixture,"detached-start");
    const auto connected=fixture.state();
    expect(connected.desired.connected && fixture.native->protection && fixture.native->disconnects==0U &&
        fixture.detaches>0U && fixture.host->ticket().run([]{}),"frontend destruction stopped connection or owner");
    for(const auto reason:{FrontendExitReason::Quit,FrontendExitReason::WindowClosed,FrontendExitReason::CtrlC,
            FrontendExitReason::EndOfInput,FrontendExitReason::SshLoss,FrontendExitReason::StdoutClosed,
            FrontendExitReason::FrontendCrash,FrontendExitReason::ControlDisconnected}) {
        expect(frontendShutdownDisposition(reason)==FrontendShutdownDisposition::Detach,
            "frontend exit reason acquired automatic Stop authority");
        const auto peer=fixture.host->attach(fixture.frontend.verify());
        expect(peer.has_value(),"frontend reconnect after detach was refused");
        fixture.host->detach(*peer,reason);
        (void)fixture.host->pump(HostFixture::now());
        expect(fixture.state()==connected && fixture.native->disconnects==0U && fixture.native->protection,
            "host frontend exit disposition mutated durable connection intent");
    }
    {
        cli::ControlClient anotherConsole(fixture.options());
        ok(anotherConsole.execute("connect",{}, {},"detached-start",0U),"second console did not attach/replay retained Start");
        ok(anotherConsole.execute("status"),"second console did not read retained runtime");
    }
    const auto conflicting=ClientDaemonHost::create(fixture.provider,fixture.frontend.policy.principal,
        "forbidden-second-owner",fixture.factory());
    expect(!conflicting.host && conflicting.status==RuntimeOwnerStatus::OwnerConflict && fixture.factories==1U &&
        fixture.native->bootstraps==1U && fixture.native->connects==1U && fixture.native->receiptPreparations==1U,
        "two frontend clients or losing principal owner duplicated lifecycle/renewal/Connect");
    std::cout<<"CHECK two inert frontend instances; one owner/factory/bootstrap/Connect; every exit reason detaches\n"
        <<"A12 NOT_EXECUTED: actual two CLI processes, native pipe, console close, logoff and OS session lifetime\n";
}

void readonlyNoLaunch()
{
    unsigned opens{};
    cli::ControlClientOptions absent;
    absent.timeoutMilliseconds=100;
    absent.openChannel=[&]() ->std::unique_ptr<cli::ControlChannel> { ++opens;return {}; };
    cli::CommandDispatcher dispatcher(absent);
    for(const auto& words:{QStringList{"help"},QStringList{"version"},QStringList{"--help"},QStringList{"--version"}}) {
        const auto parsed=cli::parseCommandLine(words);
        expect(parsed.accepted(),"read-only local command did not parse");
        ok(dispatcher.dispatch(parsed),"help/version did not complete locally");
        expect(opens==0U,"help/version opened runtime/secret dependencies");
    }
    for(const auto& words:{QStringList{"status"},QStringList{"--json"},QStringList{"runtime","status"}}) {
        const auto parsed=cli::parseCommandLine(words);
        expect(parsed.accepted(),"read-only status command did not parse");
        const auto response=dispatcher.dispatch(parsed);
        expect(!response.value("ok").toBool() && response.value("error_code")!=QJsonValue("ok"),
            "absent runtime was fabricated as a successful disconnected state");
    }
    expect(opens==3U,"absent status retried unboundedly or never inspected its existing-only endpoint");
    // These paths intentionally do not exist; parsing presentation/status must
    // never resolve/open a private input boundary as a side effect.
    expect(!cli::parseCommandLine({"status","--secret-file","absent-a9-private-input"}).accepted(),
        "status accepted a private-input selector");
    expect(!cli::parseCommandLine({"help","--stdin"}).accepted(),"help accepted a stdin private-input selector");
    expect(opens==3U,"metadata-only parsing opened a daemon endpoint");

    HostFixture fixture;
    const auto writes=fixture.storage->writes;
    const auto prepares=fixture.native->receiptPreparations.load();
    cli::CommandDispatcher live(fixture.options());
    ok(live.dispatch(cli::parseCommandLine({"status"})),"read-only live status did not bridge to existing owner");
    ok(live.dispatch(cli::parseCommandLine({"help"})),"live help failed locally");
    ok(live.dispatch(cli::parseCommandLine({"version"})),"live version failed locally");
    expect(fixture.factories==1U && fixture.native->bootstraps==1U && fixture.native->connects==0U &&
        fixture.storage->writes==writes && fixture.native->receiptPreparations==prepares,
        "read-only frontend created owner work, read lower secrets or mutated runtime state");
    std::cout<<"CHECK local help/version open zero channels; status absent is unknown; no launch/factory/native/store mutation\n";
}

// Frontend-only scripted frames verify the diagnostic await branch. They do
// not claim daemon, durable operation, lower agent or native acceptance proof.
struct ScriptedDiagnosticFrames {
    PeerFixture frontend,runtimePeer{RuntimePeerRole::Runtime};
    unsigned opens{},statuses{},starts{},queries{},cancels{};
    quint64 cleanupRevision{};
    QString operationId,cleanupTarget;
    bool unknown{};
};
class ScriptedDiagnosticChannel final:public cli::ControlChannel {
public:
    explicit ScriptedDiagnosticChannel(ScriptedDiagnosticFrames& frames):frames_(frames) {}
    std::shared_ptr<const AuthenticatedRuntimePeer> runtimePeer() const override { return frames_.runtimePeer.verify(); }
    RuntimePrincipal principal() const override { return frames_.frontend.policy.principal; }
    cli::ChannelExchange exchange(const QByteArray& bytes,int) override
    {
        const auto object=decode(bytes);QJsonObject response;
        if(object.value("type")==QJsonValue("hello")) {
            expect(session_.negotiate(object,&response)==ControlError::None,"scripted frontend hello negotiation failed");
        } else {
            ControlRequest request;
            expect(session_.acceptRequest(object,0U,HostFixture::now(),&request,
                RequestRevisionPolicy::AuthorityOwnsReplay)==ControlError::None,"scripted frontend request grammar failed");
            if(request.command=="status") {
                ++frames_.statuses;
                response=snapshotResponseEnvelope(request.requestId,RuntimeSnapshotBuilder::build({},
                    {"scripted-a9",0U,7U,ConnectionState::Disconnected}));
            } else if(request.command=="connect") {
                ++frames_.starts;frames_.operationId=request.operationId;
                response=operationResponseEnvelope(request.requestId,"scripted-a9",1U,1U,7U,
                    {request.operationId,"connect","queued"});
            } else if(request.command=="operation.status") {
                ++frames_.queries;
                expect(request.parameters.value("operation_id")==QJsonValue(frames_.operationId),
                    "scripted await changed the original operation ID");
                const auto phase=frames_.unknown?QString("outcome_unknown"):
                    frames_.queries==1U?QString("running"):QString("completed");
                response=operationResponseEnvelope(request.requestId,"scripted-a9",frames_.queries+1U,
                    frames_.queries+1U,7U,{frames_.operationId,"connect",phase});
            } else if(request.command=="operation.cancel") {
                ++frames_.cancels;frames_.cleanupRevision=request.expectedRevision;
                frames_.cleanupTarget=request.parameters.value("operation_id").toString();
                response=frames_.unknown?errorEnvelope(request.requestId,ControlError::RevisionConflict,request.operationId):
                    operationResponseEnvelope(request.requestId,"scripted-a9",4U,4U,7U,
                        {request.operationId,"operation.cancel","completed"});
            } else throw std::runtime_error("unexpected scripted frontend command");
        }
        const auto frame=encodeControlFrame(response);expect(!frame.isEmpty(),"scripted production envelope invalid");
        return {frame,true,ControlError::None};
    }
private:
    ScriptedDiagnosticFrames& frames_;
    ControlSession session_{RuntimeSnapshotBuilder::capabilities()};
};
void scriptedDiagnosticAwait()
{
    for(const bool unknown:{false,true}) {
        ScriptedDiagnosticFrames frames;frames.unknown=unknown;
        cli::ControlClientOptions options;
        options.timeoutMilliseconds=500;
        options.openChannel=[&] { ++frames.opens;return std::make_unique<ScriptedDiagnosticChannel>(frames); };
        cli::ControlClient client(options);unsigned waited{};
        const auto result=cli::runLegacyDiagnosticHold(client,{},0,[&](int) {
            ++waited;expect(frames.queries==2U,"scripted hold began before queued/running reached completed");
        },"scripted-diagnostic-start");
        if(unknown)errorIs(result,"outcome_unknown","scripted unknown Start was presented as held success");
        else ok(result,"scripted completed Start did not permit exact captured cleanup");
        expect(frames.opens==1U && frames.statuses==1U && frames.starts==1U && frames.cancels==1U &&
            frames.cleanupTarget=="scripted-diagnostic-start" && frames.cleanupRevision==(unknown?1U:3U) &&
            frames.queries==(unknown?1U:2U) && waited==(unknown?0U:1U),
            "scripted await reacquired authority, retried Start, refreshed after hold or used wrong cleanup revision");
    }
    std::cout<<"CHECK scripted A5 FRONTEND-ONLY: queued/running/completed exact-session await; unknown refuses hold; "
        <<"not daemon/native evidence\n";
}

void legacyHoldFence()
{
    scriptedDiagnosticAwait();
    {
        HostFixture fixture;
        cli::ControlClient client(fixture.options());
        unsigned waited{},capturedOpens{},capturedStatusRequests{};quint64 capturedRevision{};
        const auto held=cli::runLegacyDiagnosticHold(client,{},0,[&](int seconds) {
            expect(seconds==0,"hold changed bound");++waited;
            const auto state=fixture.state();const auto* operation=findRuntimeOperation(state,"legacy-start");
            expect(operation && operation->phase==RuntimeOperationPhase::Succeeded && fixture.native->connects==1U &&
                fixture.native->protection,"diagnostic hold began before its exact actual Start completed");
            capturedOpens=fixture.opens;capturedStatusRequests=fixture.commands("status");capturedRevision=state.revision;
        },"legacy-start");
        ok(held,"bounded legacy hold did not clean up its exact captured operation");
        expect(waited==1U && fixture.native->connects==1U && fixture.native->disconnects==1U && !fixture.native->protection &&
            !fixture.state().desired.connected && fixture.commands("operation.cancel")==1U && fixture.commands("disconnect")==0U &&
            fixture.opens==capturedOpens && fixture.commands("status")==capturedStatusRequests,
            "legacy hold used global Stop or failed target-bound cleanup");
        bool capturedCas{};
        for(const auto& sent:fixture.sent)if(sent.value("command")==QJsonValue("operation.cancel"))
            capturedCas=sent.value("expected_revision")==QJsonValue(QString::number(capturedRevision)) &&
                sent.value("parameters").toObject().value("operation_id")==QJsonValue("legacy-start");
        expect(capturedCas,"legacy cleanup refreshed its captured revision or changed its original target");
        const auto opens=fixture.opens;
        expect(!cli::runLegacyDiagnosticHold(client,{},-1,{},"negative-hold").value("ok").toBool() &&
            !cli::runLegacyDiagnosticHold(client,{},601,{},"excessive-hold").value("ok").toBool() && fixture.opens==opens,
            "out-of-range hold touched the transport or waited unboundedly");
        expect(cli::parseCommandLine({"--connect","--hold","600"}).accepted() &&
            !cli::parseCommandLine({"--connect","--hold","601"}).accepted(),"legacy adapter lost the finite hold parse boundary");
    }
    {
        HostFixture failedWait;cli::ControlClient interrupted(failedWait.options());
        errorIs(cli::runLegacyDiagnosticHold(interrupted,{},0,[](int) {throw std::runtime_error("inert wait refusal");},"wait-failed-start"),
            "outcome_unknown","failed legacy wait fabricated a settled hold result");
        expect(failedWait.native->connects==1U && failedWait.native->disconnects==1U && !failedWait.native->protection &&
            failedWait.commands("operation.cancel")==1U && failedWait.commands("disconnect")==0U,
            "failed legacy wait abandoned exact captured cleanup or substituted a fresh owner Stop");
    }

    {
        HostFixture replayed;cli::ControlClient sameClient(replayed.options());
        unsigned replayOpens{},replayStatus{},replayCancels{};
        const auto replayCleanup=cli::runLegacyDiagnosticHold(sameClient,{},0,[&](int) {
            ok(sameClient.execute("connect",{}, {},"same-client-held-start"),"same-client exact Start replay failed");
            replayOpens=replayed.opens;replayStatus=replayed.commands("status");replayCancels=replayed.commands("operation.cancel");
        },"same-client-held-start");
        errorIs(replayCleanup,"revoked","same-ID replay lent its replacement session to an older hold cleanup");
        expect(replayed.native->connects==1U && replayed.native->disconnects==0U && replayed.native->protection &&
            replayed.state().desired.connected && replayed.state().desired.operationId=="same-client-held-start" &&
            replayed.commands("connect")==2U && replayed.commands("operation.cancel")==replayCancels &&
            replayed.opens==replayOpens && replayed.commands("status")==replayStatus && replayed.factories==1U,
            "old same-ID hold refreshed local cleanup capability or performed cancellation/discovery after replay");
    }

    {
        HostFixture changed;
        cli::ControlClient old(changed.options());
        const auto cleanup=cli::runLegacyDiagnosticHold(old,{},1,[&](int seconds) {
            expect(seconds==1,"legacy hold callback received another bound");
            cli::ControlClient explicitOwner(changed.options());
            ok(explicitOwner.emergencyStop("old-explicit-stop"),"explicit owner Stop during diagnostic hold failed");
            ok(explicitOwner.execute("connect",{}, {},"new-live-start"),"new explicit session after hold Stop failed");
        },"old-held-start");
        awaitStarted(changed,"new-live-start");
        expect(!cleanup.value("ok").toBool() && changed.state().desired.connected &&
            changed.state().desired.operationId=="new-live-start" && changed.native->protection && changed.native->connects==2U &&
            changed.native->disconnects==1U,"old hold refreshed cleanup authority and stopped a newer session");
    }

    {
        HostFixture replacement;
        cli::ControlClient original(replacement.options());
        const auto start=original.execute("connect",{}, {},"retiring-start");ok(start,"retiring capture Start failed");
        const auto captured=original.captureForCleanup(start);
        expect(captured.has_value(),"accepted A5 operation had no locally issued cleanup authority");
        const auto metadata=cli::captureOperation(start);expect(metadata.has_value(),"accepted A5 response had no valid metadata projection");
        const auto beforeMetadata=replacement.storage->bytes;const auto metadataOpens=replacement.opens;
        errorIs(original.cancelCaptured(*metadata),"revoked","wire metadata alone recreated a private cleanup capability");
        expect(replacement.opens==metadataOpens && replacement.commands("operation.cancel")==0U &&
            replacement.native->disconnects==0U && replacement.storage->bytes==beforeMetadata,
            "metadata-only cleanup opened a channel or mutated the original operation");
        replacement.reconstruct();
        cli::ControlClient successor(replacement.options());
        ok(successor.execute("connect",{}, {},"successor-start"),"successor owner Start failed");
        awaitStarted(replacement,"successor-start");
        const auto before=replacement.state();const auto stops=replacement.native->disconnects.load();
        const auto opened=replacement.opens;const auto cancellations=replacement.commands("operation.cancel");
        expect(!original.cancelCaptured(*captured).value("ok").toBool() &&
            !successor.cancelCaptured(*captured).value("ok").toBool() && replacement.state()==before &&
            replacement.native->disconnects==stops && replacement.native->protection && replacement.opens==opened &&
            replacement.commands("operation.cancel")==cancellations,
            "captured dead held peer/old boot authority was rediscovered or refreshed against the successor owner");
    }
    std::cout<<"CHECK finite diagnostic hold; captured target Cancel only; newer session and successor authority fenced\n";
}

void emergencyStop()
{
    for(unsigned degraded=0U;degraded<3U;++degraded) {
        HostFixture fixture;
        cli::ControlClient normal(fixture.options());
        ok(normal.execute("connect",{}, {},"emergency-start"),"emergency fixture Start failed");
        awaitStarted(fixture,"emergency-start");
        const auto token=findRuntimeOperation(fixture.state(),"emergency-start")->token;
        const auto epoch=fixture.host->ticket().epoch();
        errorIs(normal.execute("disconnect",{}, {},"stale-normal-stop",0U),"revision_conflict",
            "ordinary Stop CAS guard was bypassed instead of using separate emergency authority");
        expect(fixture.native->disconnects==0U && fixture.native->protection,
            "stale ordinary Stop obtained fresh owner cleanup effects");
        expect(fixture.host->beginDrain(1000),"emergency fixture failed to enter actual A6 drain");
        (void)fixture.host->pump(HostFixture::now(),1000);
        fixture.storage->unavailable=degraded==1U;fixture.storage->failWrite=degraded==2U;
        const auto statusRequests=fixture.commands("status");
        cli::ControlClient emergency(fixture.options());
        const auto response=emergency.emergencyStop("explicit-owner-emergency");
        if(degraded==0U)ok(response,"explicit owner emergency Stop failed while draining");
        else errorIs(response,"store_locked","degraded owner Stop fabricated a durable success");
        expect(fixture.commands("status")==statusRequests && fixture.native->disconnects>=1U &&
            !fixture.native->protection && fixture.factories==1U && fixture.native->bootstraps==1U &&
            fixture.host->ticket().epoch()==epoch,"emergency Stop waited for status or created/refreshed owner composition");
        bool explicitMarker{};
        for(const auto& sent:fixture.sent)if(sent.value("operation_id")==QJsonValue("explicit-owner-emergency"))
            explicitMarker=sent.value("command")==QJsonValue("disconnect") &&
                sent.value("expected_revision")==QJsonValue("0") &&
                sent.value("parameters").toObject().value("emergency_owner_stop")==QJsonValue(true);
        expect(explicitMarker,"independent Stop did not use its explicit typed A5 safety request");
        const auto disconnects=fixture.native->disconnects.load();
        fixture.storage->unavailable=false;fixture.storage->failWrite=false;
        expect(!fixture.host->operationAdmission().canContinue(fixture.host->ticket(),token),
            "emergency Stop left old native Start authority live");
        fixture.host->controller().retry();fixture.host->controller().pollHealthForTesting();
        fixture.host->controller().processNetworkChangeForTesting();
        expect(fixture.native->connects==1U && !fixture.native->protection,
            "late retry/health/renewal closed the guard after explicit owner Stop");
        const auto replay=emergency.emergencyStop("explicit-owner-emergency");
        if(degraded==0U)ok(replay,"same-ID emergency Stop replay lost its durable record");
        else errorIs(replay,"outcome_unknown","unpublished degraded Stop replay minted a new durable operation");
        expect(fixture.native->disconnects==disconnects,"same-ID emergency retry repeated cleanup effects");
        if(degraded==0U)expect(!fixture.state().desired.connected && fixture.host->drainPhase()==DrainPhase::Flushed &&
            decodeRuntimeState(fixture.storage->bytes).state==fixture.state(),"drain flush retained pre-emergency connected intent");
    }
    {
        HostFixture fixture;fixture.native->waitForStop=true;
        cli::ControlClient starting(fixture.options());
        cli::ControlClient emergency(fixture.options());
        bool delivered{};QJsonObject stopped;
        QTimer timer;timer.setInterval(1);
        QObject::connect(&timer,&QTimer::timeout,[&] {
            if(!fixture.native->entered)return;
            timer.stop();
            expect(fixture.host->beginDrain(1020),"in-flight owner did not enter drain");
            stopped=emergency.emergencyStop("inflight-owner-emergency");delivered=true;
        });
        timer.start();
        (void)starting.execute("connect",{}, {},"inflight-start");
        expect(delivered && stopped.value("ok").toBool() && fixture.native->cancels>=1U &&
            fixture.native->connects==1U && !fixture.native->protection && !fixture.state().desired.connected &&
            fixture.factories==1U,"in-flight Start/drain blocked independent console Stop or late Start won");
    }
    {
        HostFixture fixture;
        cli::ControlClient owner(fixture.options());
        ok(owner.execute("connect",{}, {},"mid-query-owner-start"),"mid-query owner Start failed");
        awaitStarted(fixture,"mid-query-owner-start");
        const auto before=fixture.storage->bytes;const auto captured=fixture.host->ticket();bool revoked{};
        fixture.beforeNextEmergencyRead=[&] {
            const std::lock_guard lock(fixture.slot->mutex);fixture.slot->owner=0U;revoked=true;
        };
        cli::ControlClient emergency(fixture.options());
        const auto response=emergency.emergencyStop("mid-query-emergency");
        errorIs(response,"admission_denied","mid-query owner loss acquired fresh emergency cleanup authority");
        expect(revoked && !captured.run([]{}) && fixture.native->disconnects==0U && fixture.native->protection &&
            fixture.storage->bytes==before && fixture.factories==1U,
            "emergency query refreshed the revoked captured A3 lease or touched native/durable state after loss");
    }
    {
        // A6 deliberately captures one construction ticket. This supplemental
        // actual A3/A4 composition exercises the supported dynamic ticket source
        // as well: revoke advances epoch while retaining the same owner lease.
        runtime_state_test::StateFixture owner;
        const auto storage=std::make_shared<HookedStorage>();
        owner.transaction=std::make_shared<RuntimeStateTransaction>(storage);
        owner.admission=std::make_shared<OperationAdmission>(owner.transaction);
        const auto native=std::make_shared<NativeObservation>();
        std::unique_ptr<app::ClientOrchestrator> controller;
        expect(owner.ticket().run([&] {
            controller=std::make_unique<app::ClientOrchestrator>(
                [native] { return std::make_unique<FixtureLifecycle>(native); },
                [native](agent::LocalAgentVpnProfileBinding) { return std::make_unique<FixtureNative>(native); },persistence());
            controller->setForeignVpnSourceForTesting([] { return QString{}; });
            controller->configureRuntimeIntent(owner.admission,[&] { return owner.ticket(); },[native] { return native->receipt(); });
        }),"dynamic-ticket supplemental composed outside actual owner admission");
        controller->startClientLifecycle(false);
        waitUntil([&] { return controller->clientProfileReady() && !controller->clientLifecycleBusy(); },
            "dynamic-ticket supplemental lifecycle was not ready");
        A4RuntimeControlAdapter adapter(*controller,[&] { return owner.ticket(); },
            [&](const std::string& id,const QJsonObject&) ->std::optional<RuntimeConnectionReceipt> {
                RuntimeConnectionReceipt receipt{id,selectedBinding(),controller->runtimeNextRequestGeneration(),
                    controller->runtimeCoreGeneration(),13U,"fixture-principal","fixture-machine",selectedBinding().route,
                    "fixture-session"};
                const std::lock_guard lock(native->mutex);native->expected=receipt;return receipt;
            });
        ControlRequest start;start.command="connect";start.operationId="epoch-capture-start";
        expect(adapter.dispatch(start).accepted(),"dynamic-ticket supplemental Start failed");
        waitUntil([&] {
            const auto state=owner.admission->snapshot(owner.ticket());
            const auto* operation=state.loaded()?findRuntimeOperation(state.state,"epoch-capture-start"):nullptr;
            return operation && operation->phase==RuntimeOperationPhase::Succeeded && native->protection;
        },"dynamic-ticket accepted Start did not complete under its existing owner");
        const auto captured=owner.ticket();const auto bytes=storage->bytes;bool revoked{};
        storage->beforeRead=[&] { owner.owner.host->revoke();revoked=true; };
        const auto stopped=controller->runtimeEmergencyStop("epoch-capture-emergency");
        const auto fresh=owner.ticket();
        expect(revoked && stopped.error==RuntimeStateError::AdmissionDenied && !captured.run([]{}) &&
            fresh.epoch()>captured.epoch() && fresh.run([]{}) && native->disconnects==0U && native->protection &&
            storage->bytes==bytes,"emergency query refreshed its captured epoch and stopped under a newly issued ticket");
    }
    std::cout<<"CHECK stale ordinary CAS fenced; explicit Stop during drain/read+write degradation/in-flight Start; late work fenced\n"
        <<"A12 NOT_EXECUTED: native internet reachability/release latency, installed agent transport and console/logoff events\n";
}
}

int main(int argc,char** argv)
{
    QCoreApplication app(argc,argv);QTemporaryDir settings;
    if(!settings.isValid())return 2;
    QCoreApplication::setOrganizationName("DevourA9Inert");QCoreApplication::setApplicationName("CliDaemonIntegration");
    QSettings::setDefaultFormat(QSettings::IniFormat);
    QSettings::setPath(QSettings::IniFormat,QSettings::UserScope,settings.path());
    try {
        expect(argc==2,"exact A9 integration selector required");const std::string selector=argv[1];
        if(selector=="real-daemon-bridge")realDaemonBridge();
        else if(selector=="detach-lifecycle")detachLifecycle();
        else if(selector=="readonly-no-launch")readonlyNoLaunch();
        else if(selector=="legacy-hold-fence")legacyHoldFence();
        else if(selector=="emergency-stop")emergencyStop();
        else throw std::runtime_error("unknown A9 integration selector");
        std::cout<<"PASS "<<selector<<" (actual A3/A4/A5/A6; inert lower agent/API; native A12 NOT_EXECUTED)\n";return 0;
    }catch(const std::exception& error) {std::cerr<<"FAIL "<<error.what()<<'\n';return 1;}
}
