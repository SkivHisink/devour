#include "client_runtime/RuntimePolicyCommands.h"
#include "client_runtime/ClientOrchestrator.h"
#include "app/ApplicationSplitDraft.h"
#include "app/InverseSplitDraft.h"
#include "../helpers/RuntimeControlFixture.h"
#include <QFile>
#include <QHostInfo>
#include <QJsonArray>
#include <QSettings>
#include <QTemporaryDir>
#include <QTimer>
#include <mutex>
#include <optional>
#include <stdexcept>

namespace {
using namespace runtime_control_test;
using devour::client_runtime::RuntimePolicyCommands;
using devour::client_runtime::RuntimeCommandStatus;
using PMode = agent::protection::ProtectionMode;
using PPhase = agent::protection::ProtectionPhase;
using PError = agent::protection::ProtectionError;

struct ProtectionBackend {
    std::mutex mutex;
    agent::ProtectionSnapshot state;
    unsigned calls{};
    std::vector<agent::ProtectionOperation> operations;
    std::optional<PError> nextError;
    std::optional<agent::ProtectionObservation> nextObservation;
    ProtectionBackend() {
        state.available = true;
        state.mode = PMode::Normal;
        state.phase = PPhase::OnlineProtected;
        state.generation.value = 11U;
        state.generation.machineSessionId.fill(31U);
        state.capabilities = {.status=true, .mode=true, .normalPause=true, .strictPause=false,
            .ownerReattach=true, .guardedEngineAvailable=true};
        state.observed = agent::ProtectionObservation::Protected;
        state.error = PError::None;
    }
    agent::ProtectionSnapshot status() {
        const std::lock_guard lock(mutex); return state;
    }
    agent::ProtectionSnapshot mutate(agent::ProtectionOperation operation, agent::ProtectionMutation mutation,
        const std::string& key) {
        const std::lock_guard lock(mutex);
        ++calls; operations.push_back(operation);
        if (key.empty() || !agent::validProtectionMutation(operation,mutation)) {
            auto refused=state; refused.error=PError::CodecInvalid; return refused;
        }
        if (mutation.expected != state.generation) { auto refused=state; refused.error=PError::StaleGeneration; return refused; }
        if (nextError) { auto refused=state; refused.error=*nextError; nextError.reset(); return refused; }
        ++state.generation.value;
        state.error=PError::None; state.remainingPauseSeconds=0U;
        if (operation==agent::ProtectionOperation::SetMode) {
            state.mode=mutation.mode;
            state.observed=mutation.mode==PMode::NoBlocking ? agent::ProtectionObservation::Open : agent::ProtectionObservation::Protected;
            state.phase=PPhase::OnlineProtected;
        } else if (operation==agent::ProtectionOperation::Pause) {
            state.phase=PPhase::PausedOpen; state.observed=agent::ProtectionObservation::Open;
            state.remainingPauseSeconds=mutation.pauseSeconds;
        } else if (operation==agent::ProtectionOperation::Resume) {
            state.phase=PPhase::OnlineProtected; state.observed=agent::ProtectionObservation::Protected;
        } else if (operation==agent::ProtectionOperation::Release) {
            state.phase=PPhase::IdleOpen; state.observed=agent::ProtectionObservation::Open;
        }
        if(nextObservation) {state.observed=*nextObservation;nextObservation.reset();}
        return state;
    }
    unsigned count() { const std::lock_guard lock(mutex); return calls; }
};
class PolicyLifecycle final : public app::IClientLifecycleRuntime {
public:
    explicit PolicyLifecycle(std::shared_ptr<ProtectionBackend> backend):backend_(std::move(backend)) {}
    app::ClientLifecycleSnapshot bootstrap() override {
        const auto b=selectedBinding();
        return {.state=client::EnrollmentState::EnrolledOnline,
            .connectionProfile=agent::LocalAgentVpnProfileBinding{b.profileId,b.deviceId,b.manifestVersion},
            .connectionCandidates={{.id=b.route,.entryCode="enx_01",.protocol=b.protocol,.priority=0}},
            .connectionPolicy=failover::FailoverPolicy{},
            .profileRefreshAfter=std::chrono::system_clock::now()+1h,.profileReady=true};
    }
    agent::ProtectionSnapshot protectionStatus() override { return backend_->status(); }
    agent::ProtectionSnapshot mutateProtection(agent::ProtectionOperation operation,
        agent::ProtectionMutation mutation,const std::string& key) override { return backend_->mutate(operation,mutation,key); }
private:
    std::shared_ptr<ProtectionBackend> backend_;
};
struct PolicyFixture {
    runtime_state_test::StateFixture state;
    std::shared_ptr<NativeObservation> native=std::make_shared<NativeObservation>();
    std::shared_ptr<ProtectionBackend> backend=std::make_shared<ProtectionBackend>();
    std::chrono::steady_clock::time_point now{1000s};
    std::unique_ptr<app::ClientOrchestrator> controller;
    PolicyFixture() {
        expect(state.ticket().run([&] {
            controller=std::make_unique<app::ClientOrchestrator>([value=backend] {return std::make_unique<PolicyLifecycle>(value);},
                [value=native](agent::LocalAgentVpnProfileBinding) {return std::make_unique<FixtureNative>(value);}, persistence());
            controller->setForeignVpnSourceForTesting([] {return QString{};});
            controller->configureRuntimeIntent(state.admission,[this] {return state.ticket();});
            controller->configureProtectionController({.steadyNow=[this] {return now;}});
        }),"policy runtime composition lacked A3 admission");
        controller->startClientLifecycle(false);
        waitUntil([&] {return controller->clientProfileReady() && !controller->clientLifecycleBusy();},"policy inert lifecycle not ready");
        controller->refreshProtectionStatus();
        waitUntil([&] {return protection()->available();},"real lifecycle protection status not delivered");
    }
    app::ProtectionController* protection() const {
        return qobject_cast<app::ProtectionController*>(controller->protectionController());
    }
    RuntimeCommandStatus settle(RuntimePolicyCommands& commands) {
        waitUntil([&] {return commands.completion().status!=RuntimeCommandStatus::Pending;},"exact protection mutation did not terminate");
        return commands.completion().status;
    }
};
QByteArray bytes(const QString& file) { QFile source(file);return source.open(QIODevice::ReadOnly)?source.readAll():QByteArray{}; }
app::SplitTunnelControllerOptions splitOptions(const QString& file) {
    return {.settingsFile=file,
        .lookupHost=[](const QString& name,QObject* context,app::SplitTunnelControllerOptions::LookupCallback callback) {
            QHostInfo answer;answer.setHostName(name);answer.setError(QHostInfo::HostNotFound);
            QTimer::singleShot(0,context,[callback=std::move(callback),answer] {callback(answer);}); return 1;
        }, .abortLookup=[](int) {}};
}
void expectCompleted(const devour::client_runtime::RuntimeCommandResult& result,const char* message) {
    if(result.status!=RuntimeCommandStatus::Completed) throw std::runtime_error(std::string(message)+": "+result.reason.toStdString());
}
}

void runProtectionWorkflows()
{
    PolicyFixture f;
    RuntimePolicyCommands commands(*f.controller,nullptr,[&] {return f.state.ticket();});
    const auto initial=f.backend->count();
    expect(commands.execute("protection.mode",{{"mode","strict"}}).accepted(),"Strict was not routed to the real protection controller");
    expect(f.settle(commands)==RuntimeCommandStatus::Completed,"Strict lacked exact backend completion");
    expect(f.backend->count()==initial+1U && f.backend->status().mode==PMode::Strict,"Strict did not apply the real available backend effect");
    const auto strictCount=f.backend->count();
    expect(!commands.execute("protection.pause",{{"seconds",900}}).accepted() && f.backend->count()==strictCount,"Strict accepted pause or bypassed current policy");
    expect(commands.execute("protection.mode",{{"mode","normal"}}).accepted(),"Normal was not admitted");
    expect(f.settle(commands)==RuntimeCommandStatus::Completed,"Normal lacked exact outcome");
    const auto beforeInvalid=f.backend->count();
    expect(!commands.execute("protection.pause",{{"seconds",17}}).accepted() && f.backend->count()==beforeInvalid,"invalid pause duration reached backend");
    expect(commands.execute("protection.pause",{{"seconds",900}}).accepted(),"valid current Normal pause was refused");
    expect(f.settle(commands)==RuntimeCommandStatus::Completed && f.backend->status().phase==PPhase::PausedOpen,"pause did not apply guarded backend effect");
    expect(commands.execute("protection.resume",{}).accepted(),"resume refused");
    expect(f.settle(commands)==RuntimeCommandStatus::Completed && f.backend->status().phase==PPhase::OnlineProtected,"resume lacked exact effect");
    f.now+=4s;
    const auto staleCount=f.backend->count();
    expect(!commands.execute("protection.pause",{{"seconds",300}}).accepted() && f.backend->count()==staleCount,"stale status admitted pause");
    { const std::lock_guard lock(f.backend->mutex);++f.backend->state.generation.value; }
    const auto noBlocking = commands.execute("protection.mode",{{"mode","no-blocking"}});
    expect(noBlocking.accepted(),"last authenticated generation could not remove blocking during stale connect observation");
    expect(f.settle(commands)==RuntimeCommandStatus::Completed && f.backend->status().mode==PMode::NoBlocking,"NoBlocking lacked exact outcome");
    expect(commands.completion(noBlocking.payload.value("policy_operation_id").toString()).status==RuntimeCommandStatus::Completed,
        "bounded NoBlocking generation retry lost its original exact receipt identity");
    { const std::lock_guard lock(f.backend->mutex);f.backend->nextError=PError::StaleGeneration; }
    const auto failedNormal = commands.execute("protection.mode",{{"mode","normal"}});
    expect(failedNormal.accepted(),"failed Normal switch was not enqueued for backend refusal");
    expect(f.settle(commands)==RuntimeCommandStatus::Rejected && f.backend->status().mode==PMode::NoBlocking,
        "old generic Online completed failed protection switch");
    (void)f.state.start("policy-release-desired");
    expect(commands.execute("protection.release",{}).accepted(),"guarded owner release refused");
    expect(f.settle(commands)==RuntimeCommandStatus::Completed,"release did not match its exact reply");
    expect(commands.completion(failedNormal.payload.value("policy_operation_id").toString()).status==RuntimeCommandStatus::Rejected,
        "a newer release receipt completed an older rejected protection intent");
    const auto released=f.state.admission->snapshot(f.state.ticket());
    expect(released.loaded() && !released.state.desired.connected && f.backend->status().phase==PPhase::IdleOpen,
        "protection release bypassed owner desired-intent revocation");
    expect(commands.execute("protection.mode",{{"mode","normal"}}).accepted(),"Normal after release was not admitted");
    expect(f.settle(commands)==RuntimeCommandStatus::Completed,"Normal after release lacked exact preference outcome");
    { const std::lock_guard lock(f.backend->mutex);f.backend->nextObservation=agent::ProtectionObservation::Unknown; }
    const auto unknownPause = commands.execute("protection.pause",{{"seconds",300}});
    expect(unknownPause.accepted(),"unknown-effect pause was not enqueued");
    waitUntil([&] {return !f.protection()->busy();},"unknown-effect exact reply was not delivered");
    expect(commands.completion().status==RuntimeCommandStatus::Pending &&
        commands.snapshot().value("protection").toObject().value("observation").toString()=="unknown",
        "unknown protection effect was promoted to completed or open");
    expect(commands.execute("protection.mode",{{"mode","normal"}}).accepted(),"new explicit preference after unknown pause refused");
    expect(f.settle(commands)==RuntimeCommandStatus::Completed,"new preference lacked its exact receipt");
    expect(commands.completion(unknownPause.payload.value("policy_operation_id").toString()).status==RuntimeCommandStatus::Superseded,
        "newer mode reply completed an old unknown pause intent");
    const auto beforeRevoke=f.backend->count();
    const auto capturedTicket=f.state.ticket();
    RuntimePolicyCommands capturedCommands(*f.controller,nullptr,[capturedTicket] {return capturedTicket;});
    f.state.owner.host->revoke();
    expect(!capturedTicket.run([] {}) && f.state.ticket().run([] {}),
        "revocation did not separate captured epoch from fresh explicit owner authority");
    const auto staleAction=capturedCommands.execute("protection.mode",{{"mode","strict"}});
    expect(staleAction.status==RuntimeCommandStatus::Superseded && f.backend->count()==beforeRevoke,
        "revoked captured runtime ticket emitted a protection mutation");
    expect(commands.execute("protection.mode",{{"mode","strict"}}).accepted(),
        "fresh explicit owner ticket was incorrectly treated as revoked captured work");
    expect(f.settle(commands)==RuntimeCommandStatus::Completed && f.backend->count()==beforeRevoke+1U,
        "fresh explicit owner operation did not use exactly one admitted backend mutation");

    // A long-lived owner must not exhaust safety commands on old receipts.
    // This exceeds the former 124-entry lifetime ceiling without changing
    // production or CTest timeouts, and crosses repeated owner Stop epochs.
    QString oldestReceipt, latestReceipt;
    const auto beforeRetention=f.backend->count();
    for(unsigned index=0U;index<160U;++index) {
        if(index%17U==0U) {f.state.owner.host->revoke();commands.revokePending();}
        const auto action=commands.execute("protection.mode",{{"mode",index%2U==0U?"normal":"strict"}});
        expect(action.accepted(),"terminal protection receipt history permanently blocked a new explicit operation");
        const auto key=action.payload.value("policy_operation_id").toString();
        expect(!key.isEmpty(),"long-session protection operation lost its exact identity");
        if(oldestReceipt.isEmpty())oldestReceipt=key;
        latestReceipt=key;
        expect(f.settle(commands)==RuntimeCommandStatus::Completed &&
            commands.completion(key).status==RuntimeCommandStatus::Completed,
            "long-session operation did not complete through its own exact receipt");
    }
    expect(f.backend->count()==beforeRetention+160U,"long-session operations duplicated or skipped backend mutations");
    expect(commands.completion(oldestReceipt).status==RuntimeCommandStatus::NotFound &&
        commands.completion(latestReceipt).status==RuntimeCommandStatus::Completed,
        "bounded retention did not expire an old key while preserving the latest exact receipt");

    // A terminal stale refusal with the same generation is not an automatic
    // controller retry. A later explicit request must preserve its old result.
    {const std::lock_guard lock(f.backend->mutex);f.backend->nextError=PError::StaleGeneration;}
    const auto rejectedNoBlocking=commands.execute("protection.mode",{{"mode","no-blocking"}});
    const auto rejectedKey=rejectedNoBlocking.payload.value("policy_operation_id").toString();
    expect(rejectedNoBlocking.accepted() && !rejectedKey.isEmpty() &&
        f.settle(commands)==RuntimeCommandStatus::Rejected,
        "terminal stale NoBlocking refusal unexpectedly retried or lost its exact key");
    const auto freshNoBlocking=commands.execute("protection.mode",{{"mode","no-blocking"}});
    const auto freshKey=freshNoBlocking.payload.value("policy_operation_id").toString();
    expect(freshNoBlocking.accepted() && !freshKey.isEmpty() && freshKey!=rejectedKey &&
        f.settle(commands)==RuntimeCommandStatus::Completed &&
        commands.completion(rejectedKey).status==RuntimeCommandStatus::Rejected,
        "fresh explicit NoBlocking was aliased to an older rejected intent");

    {const std::lock_guard lock(f.backend->mutex);++f.backend->state.generation.value;}
    const auto retainedRetry=commands.execute("protection.mode",{{"mode","no-blocking"}});
    const auto retryKey=retainedRetry.payload.value("policy_operation_id").toString();
    expect(retainedRetry.accepted() && !retryKey.isEmpty(),"history rotation blocked NoBlocking");
    expect(f.settle(commands)==RuntimeCommandStatus::Completed &&
        commands.completion(retryKey).status==RuntimeCommandStatus::Completed &&
        commands.completion(latestReceipt).status==RuntimeCommandStatus::Completed,
        "history rotation evicted a current retry alias or inherited a different receipt");
    commands.revokePending();
    expect(commands.execute("protection.release",{}).accepted(),"old terminal receipts permanently blocked owner release");
    expect(f.settle(commands)==RuntimeCommandStatus::Completed && f.backend->status().phase==PPhase::IdleOpen,
        "long-session owner release did not apply its exact backend effect");
}

void runSplitWorkflows()
{
    PolicyFixture f;
    QTemporaryDir root;
    expect(root.isValid(),"test-owned split settings root unavailable");
    const auto file=root.filePath("split.ini");
    auto shared=std::make_shared<app::SplitTunnelSettings>();
    app::SplitTunnelController split(shared,splitOptions(file));
    split.setApplicationProtocol("xray");
    unsigned admissions=0U;
    agent::SplitTunnelPolicy observed;
    const auto beforeBind=bytes(file);
    split.setRuntimePolicyAdmission([&](const agent::SplitTunnelPolicy& candidate) {++admissions;observed=candidate;return QString{};});
    QCoreApplication::processEvents();
    expect(admissions==0U && bytes(file)==beforeBind && !split.mutationPending(),
        "runtime admission binding reconciled startup policy or changed stored preferences");
    RuntimePolicyCommands commands(*f.controller,&split,[&] {return f.state.ticket();});
    const auto beforeBytes=bytes(file);const auto beforeAdmissions=admissions;
    expectCompleted(commands.execute("split.sites.mode",{{"mode","bypass"}}),"site mode did not stage");
    expectCompleted(commands.execute("split.sites.add",{{"site","8.8.8.8"}}),"site did not stage");
    expect(bytes(file)==beforeBytes && admissions==beforeAdmissions && !split.enabled(),"draft staging wrote settings or applied routing");
    expectCompleted(commands.execute("split.sites.discard",{}),"discard failed");
    expect(bytes(file)==beforeBytes && admissions==beforeAdmissions,"discard touched real backend");
    expectCompleted(commands.execute("split.sites.mode",{{"mode","bypass"}}),"bypass did not stage");
    expectCompleted(commands.execute("split.sites.add",{{"site","8.8.8.8"}}),"bypass selector did not stage");
    expectCompleted(commands.execute("split.sites.apply",{}),"bypass Apply failed");
    expect(admissions==1U,"runtime-bound callback did not wait for exactly one explicit Apply transaction");
    expect(split.enabled() && observed.mode==agent::SplitTunnelMode::Exclude && observed.prefixes.size()==1U &&
        observed.prefixes[0].address==0x08080808U,"Apply did not publish actual admitted policy");
    {QSettings stored(file,QSettings::IniFormat);expect(stored.value("splitTunnel/enabled").toBool() &&
        stored.value("splitTunnel/entries").toStringList()==QStringList{"8.8.8.8"},"Apply did not persist real canonical preferences");}
    expectCompleted(commands.execute("split.sites.mode",{{"mode","off"}}),"off stage failed");
    expectCompleted(commands.execute("split.sites.apply",{}),"off Apply failed");
    expect(observed.mode==agent::SplitTunnelMode::Off,"off failed to remove admitted split intent");
    expectCompleted(commands.execute("split.sites.mode",{{"mode","inverse"}}),"inverse stage failed");
    expectCompleted(commands.execute("split.sites.add",{{"site","10.0.0.0/8"}}),"inverse destination stage failed");
    expectCompleted(commands.execute("split.sites.apply",{}),"available inverse backend was blanket-refused");
    expect(split.inverseEnabled() && observed.mode==agent::SplitTunnelMode::Include && observed.prefixes[0].length==8U,
        "inverse Apply did not use real admission");
    expectCompleted(commands.execute("split.apps.mode",{{"mode","inverse"}}),"application mode stage failed");
    expectCompleted(commands.execute("split.apps.add",{{"application","C:\\Fixture\\one.exe"}}),"application selector stage failed");
    expectCompleted(commands.execute("split.apps.apply",{}),"supported Xray application Apply failed");
    expect(split.applicationsEnabled() && observed.executables.size()==1U && observed.applicationsMode==agent::SplitTunnelMode::Include,
        "application Apply did not use available real backend");
    expectCompleted(commands.execute("split.apps.add",{{"application","C:\\Fixture\\staged.exe"}}),"CAS draft stage failed");
    auto* guiDraft=qobject_cast<app::ApplicationSplitDraft*>(split.applicationDraft());
    expect(guiDraft && guiDraft->addExecutable("C:\\Fixture\\gui.exe").isEmpty(),"existing GUI active draft behavior changed");
    const auto beforeStale=admissions;
    expect(commands.execute("split.apps.apply",{}).status==RuntimeCommandStatus::StaleRevision && admissions==beforeStale &&
        !guiDraft->entries().contains("C:\\Fixture\\staged.exe"),"stale split Apply overwrote newer GUI preferences");
    expectCompleted(commands.execute("split.apps.discard",{}),"stale draft discard failed");
    split.setApplicationProtocol("wg_adaptive");
    expectCompleted(commands.execute("split.apps.mode",{{"mode","inverse"}}),"unsupported engine editor was blanket-refused");
    const auto unsupported=commands.execute("split.apps.apply",{});
    expect(unsupported.status==RuntimeCommandStatus::Unavailable && unsupported.reason=="protocol" && !unsupported.source.isEmpty(),
        "unsupported native application engine was reported as fake success");
    expectCompleted(commands.execute("split.apps.discard",{}),"unsupported draft discard failed");
    split.setApplicationProtocol("xray");
    bool revokeOnAdmission=false;
    split.setPolicyAdmission([&](const agent::SplitTunnelPolicy& candidate) {
        ++admissions;
        if(revokeOnAdmission) { commands.revokePending(); observed={}; }
        else observed=candidate;
        return QString{};
    });
    expectCompleted(commands.execute("split.apps.add",{{"application","C:\\Fixture\\stop-loser.exe"}}),"reentrant Apply stage failed");
    const auto beforeStop=bytes(file);
    revokeOnAdmission=true;
    const auto stopped=commands.execute("split.apps.apply",{});
    expect(stopped.status==RuntimeCommandStatus::Superseded && bytes(file)==beforeStop &&
        !guiDraft->entries().contains("C:\\Fixture\\stop-loser.exe"),"Stop did not revoke a reentered Apply before persistence");
    app::SplitTunnelController absent(std::make_shared<app::SplitTunnelSettings>(),splitOptions(root.filePath("absent.ini")));
    RuntimePolicyCommands noBackend(*f.controller,&absent,[&] {return f.state.ticket();});
    expectCompleted(noBackend.execute("split.sites.mode",{{"mode","inverse"}}),"missing backend blocked offline draft");
    const auto unavailable=noBackend.execute("split.sites.apply",{});
    expect(unavailable.status==RuntimeCommandStatus::Unavailable && unavailable.reason=="backend_unavailable" &&
        !absent.inverseEnabled(),"missing acknowledged backend was simulated by local enabled flag");
}
