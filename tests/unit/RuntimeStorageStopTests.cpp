#include "../helpers/RuntimeControlFixture.h"

#include <QTimer>
#include <iostream>

// These tests execute the actual A5 queue and A4 orchestrator with injected
// process-local storage/native clients. They are neither DPAPI nor native proof.
namespace {
using namespace runtime_control_test;

void errorIs(const QJsonObject& response,const char* code,const char* message)
{
    expect(!response.value("ok").toBool() && response.value("error_code")==QJsonValue(code),message);
}

void start(SessionFixture& fixture,const char* id)
{
    const auto response=fixture.call("connect",QString::fromUtf8(id));
    expect(response.value("ok").toBool() && fixture.runtime.native->connects>0U &&
        fixture.runtime.native->protection,"owner Stop fixture did not start its inert tunnel");
}

QJsonObject stop(SessionFixture& fixture,const char* id,const std::uint64_t revision)
{
    return fixture.transact(request("disconnect",QString::fromUtf8(id),revision));
}

void remainsRetired(SessionFixture& fixture,const unsigned connects)
{
    fixture.runtime.controller->retry();
    fixture.runtime.controller->processNetworkChangeForTesting();
    fixture.runtime.controller->pollHealthForTesting();
    expect(!fixture.runtime.controller->reconnectWithProtocol(QStringLiteral("wireguard")),
        "raw protected reconnect acquired owner Stop cleanup authority");
    QCoreApplication::processEvents(QEventLoop::AllEvents,10);
    expect(!fixture.runtime.controller->connectionRequestedForTesting() &&
        fixture.runtime.native->connects==connects && !fixture.runtime.native->protection,
        "storage-refused Stop retained native Start/retry authority or re-enabled its guard");
}

void storageRefusalStillOpens()
{
    for (const bool unreadable:{false,true}) {
        SessionFixture fixture;
        start(fixture,"storage-start");
        const auto revision=fixture.runtime.snapshot().revision;
        const auto committed=fixture.runtime.state.storage->bytes;
        fixture.runtime.state.storage->unavailable=unreadable;
        fixture.runtime.state.storage->failWrite=!unreadable;
        const auto response=stop(fixture,"storage-stop",revision);
        errorIs(response,"store_locked","owner Stop hid its durable storage refusal");
        expect(fixture.runtime.native->disconnects>0U && !fixture.runtime.native->protection,
            "locked/write-refused storage blocked explicit owner teardown");
        expect(fixture.runtime.state.storage->bytes==committed,
            "storage-refused owner Stop changed the committed durable bytes");
        fixture.runtime.state.storage->unavailable=false;
        fixture.runtime.state.storage->failWrite=false;
        remainsRetired(fixture,1U);
        const auto queried=fixture.transact(request("operation.status",{},revision,
            {{"operation_id","storage-stop"}}));
        errorIs(queried,"outcome_unknown","unpublished owner Stop lost its query uncertainty");
        expect(fixture.runtime.snapshot().desired.connected,
            "failed durable Stop was presented as a committed disconnected intent");
        start(fixture,"newer-storage-start");
        const auto newerRevision=fixture.runtime.snapshot().revision;
        const auto disconnects=fixture.runtime.native->disconnects.load();
        fixture.runtime.state.storage->unavailable=true;
        errorIs(stop(fixture,"storage-stop",newerRevision),"outcome_unknown",
            "unpublished same-ID Stop was treated as a new explicit Stop");
        expect(fixture.runtime.native->disconnects==disconnects && fixture.runtime.native->protection,
            "same-ID refused Stop tore down a newer intent after storage locked");
        fixture.runtime.state.storage->unavailable=false;
    }
}

void replayAndTargetRemainBound()
{
    SessionFixture fixture;
    start(fixture,"first-owner-start");
    expect(stop(fixture,"retained-owner-stop",fixture.runtime.snapshot().revision).value("ok").toBool(),
        "retained Stop fixture failed its initial durable Stop");
    start(fixture,"newer-owner-start");
    const auto revision=fixture.runtime.snapshot().revision;
    const auto disconnects=fixture.runtime.native->disconnects.load();
    fixture.runtime.state.storage->unavailable=true;
    errorIs(stop(fixture,"retained-owner-stop",revision),"store_locked",
        "locked replay claimed a durable result it could not read");
    expect(fixture.runtime.native->disconnects==disconnects && fixture.runtime.native->protection,
        "known retained Stop ID bypassed replay and stopped a newer Start");
    const auto cancelled=fixture.transact(request("operation.cancel","stale-cancel",revision,
        {{"operation_id","first-owner-start"}}));
    errorIs(cancelled,"store_locked","locked target Cancel lost its typed refusal");
    expect(fixture.runtime.native->disconnects==disconnects && fixture.runtime.native->protection,
        "unprovable targeted Cancel acquired the independent owner Stop lane");
    fixture.runtime.state.storage->unavailable=false;
    const auto live=fixture.runtime.snapshot();
    const auto* newer=findRuntimeOperation(live,"newer-owner-start");
    expect(newer && fixture.runtime.state.admission->canContinue(fixture.runtime.state.ticket(),newer->token),
        "unreadable retained Stop replay revoked a newer live Start authority");
    fixture.runtime.state.storage->failWrite=true;
    errorIs(stop(fixture,"stale-revision-stop",revision-1U),"revision_conflict",
        "stale-revision Stop bypassed its actual A4 CAS gate");
    expect(fixture.runtime.native->disconnects==disconnects && fixture.runtime.native->protection,
        "stale-revision Stop acquired cleanup authority");
    fixture.runtime.state.storage->failWrite=false;
    const auto replay=stop(fixture,"retained-owner-stop",fixture.runtime.snapshot().revision);
    expect(replay.value("ok").toBool() && fixture.runtime.native->disconnects==disconnects,
        "retained same-ID Stop replay repeated native teardown");
}

void lostWriteReplyStaysUnknown()
{
    SessionFixture fixture;
    start(fixture,"lost-save-start");
    const auto revision=fixture.runtime.snapshot().revision;
    fixture.runtime.state.storage->loseWriteReply=true;
    errorIs(stop(fixture,"lost-save-stop",revision),"outcome_unknown",
        "lost Stop commit reply was reported as a durable success");
    expect(fixture.runtime.native->disconnects>0U && !fixture.runtime.native->protection,
        "lost Stop commit reply prevented owner teardown");
    fixture.runtime.state.storage->loseWriteReply=false;
    const auto observed=fixture.runtime.controller->runtimeQuery("lost-save-stop");
    expect(observed.accepted() && observed.operation->phase==RuntimeOperationPhase::OutcomeUnknown,
        "locally released Stop with lost durable reply fabricated a completed operation");
    const auto saved=decodeRuntimeState(fixture.runtime.state.storage->bytes);
    expect(saved.loaded() && findRuntimeOperation(saved.state,"lost-save-stop") &&
        findRuntimeOperation(saved.state,"lost-save-stop")->phase==RuntimeOperationPhase::Queued,
        "uncertainty projection rewrote the committed lost-reply ledger");
    remainsRetired(fixture,1U);
}

void retainedReplaySurvivesUnknownBloomCollision()
{
    SessionFixture fixture;
    start(fixture,"collision-start");
    expect(stop(fixture,"collision-retained-stop",fixture.runtime.snapshot().revision).value("ok").toBool(),
        "collision fixture failed its retained Stop");
    const auto before=fixture.runtime.controller->runtimeQuery("collision-retained-stop");
    expect(before.accepted(),"collision fixture cannot observe the retained exact Stop");
    RuntimeStateSnapshot failedIds;
    fixture.runtime.state.storage->failWrite=true;
    // These synthetic IDs collectively cover all four SHA-256 Bloom positions
    // of collision-retained-stop in the Devour namespace (62545,59495,64802,29941).
    // No exact ID matches.
    for (const char* id:{"collision-failed-stop-10452","collision-failed-stop-4565",
            "collision-failed-stop-1623","collision-failed-stop-95"}) {
        expect(rememberRuntimeOperation(failedIds,id),"cannot construct synthetic history collision");
        errorIs(stop(fixture,id,fixture.runtime.snapshot().revision),"store_locked",
            "collision fixture failed to retain a refused Stop ID");
    }
    expect(runtimeOperationWasUsed(failedIds,"collision-retained-stop"),
        "deterministic unknown-history Bloom collision no longer hits its target");
    fixture.runtime.state.storage->failWrite=false;
    const auto queried=fixture.runtime.controller->runtimeQuery("collision-retained-stop");
    expect(queried.accepted() && queried.operation==before.operation,
        "unknown-history Bloom collision changed a retained exact Stop outcome");
    const auto disconnects=fixture.runtime.native->disconnects.load();
    expect(stop(fixture,"collision-retained-stop",fixture.runtime.snapshot().revision).value("ok").toBool() &&
        fixture.runtime.native->disconnects==disconnects,"unknown-history collision rejected or repeated retained exact replay");
}

void storageLossAfterStopAdmission()
{
    for (unsigned scenario=0U;scenario<4U;++scenario) {
        bool armed=false;
        bool guardArmed=false;
        unsigned guardAttempts{};
        std::shared_ptr<runtime_state_test::MemoryRuntimeStorage> storage;
        runtime_state_test::StateFixture state([&](const RuntimeCrashBoundary boundary) {
            if (scenario==3U) {
                if (armed && boundary==RuntimeCrashBoundary::BeforeNative) {
                    armed=false;guardArmed=true;
                }
                return;
            }
            if (!armed || (scenario==2U ? boundary!=RuntimeCrashBoundary::BeforeNative :
                    boundary!=RuntimeCrashBoundary::AfterCommit)) return;
            armed=false;
            if (scenario==1U) storage->unavailable=true;
            else storage->failWrite=true;
        });
        storage=state.storage;
        if (scenario==3U) state.admission=std::make_shared<OperationAdmission>(state.transaction,[&] {
            // nativeBefore performs one fresh read after BeforeNative. Refuse
            // the next admission attempt at permit.current's final guard.
            if (guardArmed && ++guardAttempts==2U) storage->unavailable=true;
        });
        auto native=std::make_shared<NativeObservation>();
        std::unique_ptr<app::ClientOrchestrator> controller;
        expect(state.ticket().run([&] {
            controller=std::make_unique<app::ClientOrchestrator>(
                [native] { return std::make_unique<FixtureLifecycle>(native); },
                [native](agent::LocalAgentVpnProfileBinding) { return std::make_unique<FixtureNative>(native); },persistence());
            controller->setForeignVpnSourceForTesting([] { return QString{}; });
            controller->configureRuntimeIntent(state.admission,[&] { return state.ticket(); },
                [native] { return native->receipt(); });
        }),"A3 refused postcommit storage-loss fixture");
        controller->startClientLifecycle(false);
        waitUntil([&] { return controller->clientProfileReady() && !controller->clientLifecycleBusy(); },
            "postcommit storage-loss inert lifecycle did not become ready");
        A4RuntimeControlAdapter adapter(*controller,[&] { return state.ticket(); },
            [&](const std::string& id,const QJsonObject&) -> std::optional<RuntimeConnectionReceipt> {
                RuntimeConnectionReceipt receipt{id,selectedBinding(),controller->runtimeNextRequestGeneration(),
                    controller->runtimeCoreGeneration(),13U,"fixture-principal","fixture-machine",selectedBinding().route,
                    "fixture-session"};
                const std::lock_guard lock(native->mutex);native->expected=receipt;return receipt;
            });
        PeerFixture frontend,runtimePeer{RuntimePeerRole::Runtime};
        ClientControlServer server(adapter,frontend.policy.principal,"postcommit-boot");
        ClientControlClient client(runtimePeer.verify(),frontend.policy.principal);
        const auto peer=server.attach(frontend.verify());
        expect(peer.has_value() && server.receive(*peer,client.hello("postcommit-hello"),1000)==ControlError::None &&
            client.receive(server.takeOutput(*peer))==ControlError::None,"postcommit A5 negotiation failed");
        const auto transact=[&](const QJsonObject& command) {
            expect(server.receive(*peer,client.request(command),1000)==ControlError::None && server.dispatchOne(1000),
                "postcommit command did not traverse the A5 queue");
            const auto frame=server.takeOutput(*peer);const auto response=decode(frame);
            (void)client.receive(frame);return response;
        };
        expect(transact(request("connect","postcommit-start",0U)).value("ok").toBool() && native->protection,
            "postcommit storage-loss fixture failed its inert Start");
        const auto before=state.admission->snapshot(state.ticket());
        expect(before.loaded(),"postcommit fixture lost storage before Stop admission");
        armed=true;
        errorIs(transact(request("disconnect","postcommit-stop",before.state.revision)),"store_locked",
            "post-admission storage failure fabricated a fully checkpointed Stop result");
        expect(!armed && native->disconnects>0U && !native->protection,
            "storage loss after successful Stop admission blocked owner teardown");
        storage->unavailable=false;storage->failWrite=false;
        const auto stopState=controller->runtimeQuery("postcommit-stop");
        expect(stopState.accepted() && stopState.operation->phase==RuntimeOperationPhase::OutcomeUnknown &&
            !stopState.state.desired.connected,"postcommit loss erased durable Stop or manufactured native completion");
        controller->retry();controller->processNetworkChangeForTesting();controller->pollHealthForTesting();
        expect(native->connects==1U && !native->protection,
            "late protected reconnect/guard callback reused postcommit owner Stop cleanup authority");
    }
}

void inFlightStopKeepsIndependentCancellation()
{
    SessionFixture fixture;
    fixture.runtime.native->waitForStop=true;
    bool delivered=false;
    QJsonObject response;
    QTimer timer;
    timer.setInterval(1);
    QObject::connect(&timer,&QTimer::timeout,[&] {
        if (!fixture.runtime.native->entered) return;
        timer.stop();
        const auto revision=fixture.runtime.snapshot().revision;
        fixture.runtime.state.storage->failWrite=true;
        response=fixture.transact(request("disconnect","in-flight-locked-stop",revision,{},
            "in-flight-locked-stop-request"));
        delivered=true;
    });
    timer.start();
    (void)fixture.transact(request("connect","in-flight-storage-start",fixture.runtime.snapshot().revision,{},
        "in-flight-storage-start-request"));
    timer.stop();
    expect(delivered && fixture.runtime.native->cancels>0U,
        "storage refusal prevented independent cancellation of a pending native Connect");
    errorIs(response,"store_locked","in-flight Stop hid its durable storage refusal");
    fixture.runtime.state.storage->failWrite=false;
    waitUntil([&] { return !fixture.runtime.controller->stopping(); },
        "storage-refused queued Stop did not settle its inert cleanup");
    expect(!fixture.runtime.native->protection,"queued Stop lost cleanup authority after its initial dispatch returned");
    remainsRetired(fixture,1U);
}

void delayedCleanupKeepsCapturedTicket()
{
    SessionFixture fixture;
    fixture.runtime.native->waitForStop=true;
    bool delivered=false;
    unsigned disconnectsAtRevocation{};
    bool protectionAtRevocation{};
    RuntimeMutationTicket captured;
    QTimer timer;
    timer.setInterval(1);
    QObject::connect(&timer,&QTimer::timeout,[&] {
        if (!fixture.runtime.native->entered) return;
        timer.stop();
        const auto revision=fixture.runtime.snapshot().revision;
        fixture.runtime.state.storage->failWrite=true;
        errorIs(fixture.transact(request("disconnect","captured-stop",revision,{},"captured-stop-request")),
            "store_locked","captured-ticket Stop lost its typed durable refusal");
        // SingleTunnelAgentAdapter performs disconnect inside the original
        // admitted prepare when the injected Connect returns cancelled. Let
        // that already-running boundary finish before measuring later effects.
        waitUntil([&] { return !fixture.runtime.native->entered && fixture.runtime.native->disconnects>0U; },
            "captured-ticket fixture did not finish its original cancelled prepare cleanup");
        disconnectsAtRevocation=fixture.runtime.native->disconnects.load();
        protectionAtRevocation=fixture.runtime.native->protection.load();
        captured=fixture.runtime.state.ticket();
        fixture.runtime.state.owner.host->revoke();
        expect(!captured.run([] {}) && fixture.runtime.state.ticket().epoch()>captured.epoch() &&
            fixture.runtime.state.ticket().run([] {}),"captured-ticket fixture did not create a distinct owner epoch");
        delivered=true;
    });
    timer.start();
    (void)fixture.transact(request("connect","captured-start",fixture.runtime.snapshot().revision,{},"captured-start-request"));
    timer.stop();
    waitUntil([&] { return !fixture.runtime.controller->stopping(); },
        "queued captured-ticket cleanup did not settle its refused continuation");
    expect(delivered && fixture.runtime.native->cancels>0U &&
        fixture.runtime.native->disconnects==disconnectsAtRevocation && protectionAtRevocation &&
        fixture.runtime.native->protection==protectionAtRevocation,
        "queued cleanup refreshed a revoked Stop ticket into a newer owner epoch");
    fixture.runtime.state.storage->failWrite=false;
}

struct ReleaseObservation {
    std::shared_ptr<NativeObservation> native;
    std::atomic<unsigned> reads{},releases{},legacy{};
    std::mutex mutex;
    agent::ProtectionSnapshot protection{.available=true,.mode=agent::protection::ProtectionMode::Strict,
        .phase=agent::protection::ProtectionPhase::OnlineProtected,
        .generation={.machineSessionId={1U},.value=8U},
        .observed=agent::ProtectionObservation::Protected,.error=agent::protection::ProtectionError::None};
};

class ReleaseClient final:public agent::ILocalAgentClient {
public:
    explicit ReleaseClient(std::shared_ptr<ReleaseObservation> value):value_(std::move(value)) {}
    agent::LocalAgentCapabilities capabilities() override { return {.available=true}; }
    agent::LocalAgentResult stageProfile(agent::StageProfileRequest) override { return {}; }
    agent::LocalAgentSessionResult sessionStatus() override { return {}; }
    agent::ProtectionSnapshot protectionStatus() override
    { const std::lock_guard lock(value_->mutex);return value_->protection; }
    agent::ProtectionSnapshot protectionStatusForOwnerRelease() override
    { ++value_->reads;return protectionStatus(); }
    agent::ProtectionSnapshot mutateProtection(const agent::ProtectionOperation operation,
        const agent::ProtectionMutation mutation,std::string) override
    {
        const std::lock_guard lock(value_->mutex);
        expect(operation==agent::ProtectionOperation::Release && mutation.expected==value_->protection.generation,
            "storage-refused owner release bypassed the fresh authenticated native generation guard");
        ++value_->releases;
        ++value_->protection.generation.value;
        value_->protection.phase=agent::protection::ProtectionPhase::IdleOpen;
        value_->protection.observed=agent::ProtectionObservation::Open;
        value_->native->protection=false;
        return value_->protection;
    }
    agent::LocalAgentSessionResult disconnectSession(std::string) override { ++value_->legacy;return {}; }
    agent::LocalAgentSessionResult releaseProtection(std::string) override { ++value_->legacy;return {}; }
private:
    std::shared_ptr<ReleaseObservation> value_;
};

void nativeOwnerGuardAndA3TicketRemainRequired()
{
    SessionFixture fixture;
    start(fixture,"owner-lane-start");
    auto release=std::make_shared<ReleaseObservation>();
    release->native=fixture.runtime.native;
    fixture.runtime.controller->setSessionControlClientFactory([release] {
        return std::make_unique<ReleaseClient>(release);
    });
    const auto revision=fixture.runtime.snapshot().revision;
    fixture.runtime.state.storage->failWrite=true;
    errorIs(stop(fixture,"owner-lane-stop",revision),"store_locked",
        "independent owner release manufactured a durable Stop result");
    expect(release->reads>0U && release->releases==1U && release->legacy==0U &&
        !fixture.runtime.native->protection,"storage refusal blocked typed owner Release or selected the legacy lane");
    const auto releases=release->releases.load();
    // Queue under the old owner epoch, then revoke before dispatch. Calling
    // runtimeStop directly after revoke would be a new explicit operation:
    // this fixture's ticket source correctly issues the fresh current epoch.
    const auto queued=fixture.client.request(request("disconnect","revoked-owner-stop",revision,{},"revoked-owner-request"));
    expect(fixture.server.receive(fixture.peer,queued,1000)==ControlError::None,
        "revoked owner-release fixture did not capture its queued A5 ticket");
    const auto captured=fixture.runtime.state.ticket();
    fixture.runtime.state.owner.host->revoke();
    expect(!captured.run([] {}) && fixture.runtime.state.ticket().epoch()>captured.epoch() &&
        fixture.runtime.state.ticket().run([] {}),"owner-release fixture did not distinguish captured and fresh tickets");
    expect(fixture.server.dispatchOne(1000),"revoked queued owner release was not consumed");
    const auto frame=fixture.server.takeOutput(fixture.peer);
    const auto refused=decode(frame);
    const auto expected=errorEnvelope("revoked-owner-request",ControlError::AdmissionDenied,"revoked-owner-stop");
    expect(refused==expected && fixture.client.receive(frame)==ControlError::AdmissionDenied &&
        fixture.client.lastResponse()==expected && fixture.client.lastReceivedResponses().size()==1 &&
        fixture.client.lastReceivedResponses().front()==expected,
        "revoked owner release lost A5 response correlation");
    errorIs(refused,"admission_denied","queued owner release did not retain its captured A3 refusal");
    expect(release->releases==releases,
        "owner-release cleanup survived a revoked captured A3 ticket");
    fixture.runtime.state.storage->failWrite=false;
}
} // namespace

void runRuntimeStorageStopTests()
{
    storageRefusalStillOpens();
    replayAndTargetRemainBound();
    lostWriteReplyStaysUnknown();
    retainedReplaySurvivesUnknownBloomCollision();
    storageLossAfterStopAdmission();
    inFlightStopKeepsIndependentCancellation();
    delayedCleanupKeepsCapturedTicket();
    nativeOwnerGuardAndA3TicketRemainRequired();
    std::cout<<"CHECK A7 storage-refused owner Stop: A5/A4 CAS/replay/target/owner-generation guards preserved; inert cleanup only\n";
}
