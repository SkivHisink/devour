#include "../helpers/RuntimeControlFixture.h"
#include "client_runtime/RuntimeAccountCommands.h"
#include "client_runtime/RuntimeKeyPool.h"
#include "app/ClientAccounts.h"
#include "agent/AgentEncryptionIdentity.h"
#include "agent/CredentialEnvelope.h"
#include "client/AccessKey.h"
#include "client/SelfHostedKeyCatalogCodec.h"
#ifdef _WIN32
#include "agent/windows/WindowsPrivateReceipt.h"
#endif
#include <QDir>
#include <QJsonArray>
#include <QDateTime>
#include <QJsonDocument>
#include <QTemporaryDir>
#include <array>
#include <atomic>
#include <memory>
#include <mutex>
#include <vector>

namespace {
using namespace runtime_control_test;
using S=RuntimeCommandStatus;

QString accountFixtureTemplate(const QString& name)
{
#ifdef _WIN32
    // Match the existing ClientLifecycleControllerTests account fixtures: the
    // real current-user path guard cannot admit checkout-local TEMP aliases.
    // Only a unique synthetic child is created; production stores are absent.
    static const auto parent=agent::resolveWindowsLocalAppDataStorageRoot();
    expect(parent.held!=nullptr,"native account fixture KnownFolder proof unavailable");
    return QString::fromStdWString(parent.path.wstring())+QStringLiteral("/Devour-a10-")+name+QStringLiteral("-XXXXXX");
#else
    return QDir::tempPath()+QStringLiteral("/Devour-a10-")+name+QStringLiteral("-XXXXXX");
#endif
}
std::filesystem::path accountFixtureRoot(const QTemporaryDir& temporary)
{
    const auto root=std::filesystem::path(temporary.path().toStdWString()).make_preferred()/"client";
    std::error_code error;std::filesystem::create_directories(root,error);
    expect(!error,"cannot create owned synthetic account child");return root;
}

// Synthetic catalog bytes remain in this test-owned memory store. The actual
// catalog parser, mutation transaction and staging worker are production code.
struct CatalogStore {
    std::vector<std::uint8_t> bytes;
    unsigned writes{};
    bool failWrites{};
    app::KeyPoolStorageLoad load() const
    {
        if(bytes.empty()) return {.missing=true};
        auto decoded=client::SelfHostedKeyCatalogCodec::decode(profile::SecretBytes(bytes));
        return {.catalog=std::move(decoded.catalog)};
    }
    app::KeyPoolStorageLoad mutate(const app::KeyPoolMutation& mutation)
    {
        auto value=load();if(value.missing)value.catalog.emplace();
        if(!value.catalog || !mutation(*value.catalog))return {.rejected=true};
        if(failWrites)return {};
        auto encoded=client::SelfHostedKeyCatalogCodec::encode(*value.catalog);
        if(!encoded.encoded())return {};
        bytes.assign(encoded.bytes.bytes().begin(),encoded.bytes.bytes().end());++writes;
        return {.catalog=std::move(value.catalog)};
    }
};
struct PoolAgentObservation {
    std::mutex mutex;
    std::optional<agent::AgentEncryptionIdentityMaterial> identity;
    unsigned stages{};
    bool validated{},sealed{};
    std::atomic<bool> blockStage{},stageEntered{},releaseStage{};
    PoolAgentObservation()
    {
        auto result=agent::generateAgentEncryptionIdentity();
        if(result.loaded())identity=std::move(result.material);
    }
};
class PoolAgent final:public agent::ILocalAgentClient {
public:
    explicit PoolAgent(std::shared_ptr<PoolAgentObservation> value):value_(std::move(value)) {}
    agent::LocalAgentCapabilities capabilities() override
    {return {.available=true,.protocolVersion=agent::LocalAgentProtocolVersion,
        .maximumRequestBytes=agent::MaximumAgentRequestBytes,.supportedProtocols={"trojan"},.sessionCommandsAvailable=true};}
    agent::AgentEncryptionIdentityResult encryptionIdentity() override
    {const std::lock_guard lock(value_->mutex);return value_->identity?
        agent::AgentEncryptionIdentityResult{.identity=value_->identity->identity}:agent::AgentEncryptionIdentityResult{};}
    agent::LocalAgentResult stageProfile(agent::StageProfileRequest) override
    {throw std::runtime_error("pool workflow attempted operator profile staging");}
    agent::LocalAgentResult stageLocalKeys(agent::StageProfileRequest request) override
    {
        const std::lock_guard lock(value_->mutex);++value_->stages;
        value_->stageEntered=true;
        if(value_->blockStage) {
            const auto until=std::chrono::steady_clock::now()+std::chrono::seconds(3);
            while(!value_->releaseStage && std::chrono::steady_clock::now()<until)QThread::msleep(1);
        }
        value_->validated=agent::isValidLocalKeyStage(request);
        value_->sealed=!request.candidates.empty();
        for(const auto& candidate:request.candidates) {
            auto opened=agent::openCredentialEnvelope(*value_->identity,
                agent::credentialEnvelopeContext(request,candidate),candidate.encryptedConfiguration);
            value_->sealed=value_->sealed && opened.opened();
        }
        return {};
    }
private:std::shared_ptr<PoolAgentObservation> value_;
};
app::KeyPoolControllerOptions poolOptions(const std::shared_ptr<CatalogStore>& store,
    const std::shared_ptr<PoolAgentObservation>& agent)
{
    app::KeyPoolControllerOptions result;
    result.load=[store]{return store->load();};
    result.mutate=[store](const auto& operation){return store->mutate(operation);};
    result.clientFactory=[agent]{return std::make_unique<PoolAgent>(agent);};
    return result;
}
void waitForPoolSelection(RuntimeAccountCommands& commands,const char* message)
{
    waitUntil([&]{return commands.snapshot().value("pool_selection_available").toBool();},message);
}
void expectPoolSelectionPending(const RuntimeCommandResult& selected,const RuntimeAccountCommands& commands,
    const char* message)
{
    if(selected.status!=S::Pending)throw std::runtime_error(std::string(message)+" status="+
        runtimeCommandStatusId(selected.status).toStdString()+" reason="+selected.reason.toStdString()+
        " admission="+commands.snapshot().value("pool_selection_reason").toString().toStdString());
}
void poolWorkflows()
{
    auto store=std::make_shared<CatalogStore>();auto agent=std::make_shared<PoolAgentObservation>();
    RuntimeKeyPool pool(poolOptions(store,agent));
    RuntimeFixture fixture;fixture.controller->setKeyPool(&pool);
    RuntimeAccountCommands commands(*fixture.controller,[&]{return fixture.state.ticket();},&pool);
    const QByteArray secret="trojan://synthetic-a10-private-value@entry.example:443#Synthetic";
    auto imported=commands.execute("keys.import",{},secret);
    expect(imported.status==S::Completed && store->writes==1U && pool.keys().size()==1,
        "private saved-key import did not mutate the real catalog store");
    const auto id=pool.keys().front().toMap().value("keyId").toString();
    const auto projected=QJsonDocument(commands.snapshot()).toJson(QJsonDocument::Compact);
    expect(!projected.contains("synthetic-a10-private-value") && !projected.contains("entry.example") &&
        !projected.contains("configuration") && !projected.contains("privateKey"),
        "account/key metadata snapshot exposed private import content");
    expect(commands.execute("keys.show",{{"key_id",id}}).status==S::Completed,
        "saved-key metadata show is unavailable despite a real source");
    const auto before=store->writes;
    expect(commands.execute("keys.import",{},QByteArray("invalid-private-input")).status==S::Rejected &&
        store->writes==before,"invalid private import was accepted or persisted");
    store->failWrites=true;
    expect(commands.execute("keys.import",{},secret).status==S::OutcomeUnknown && pool.keys().size()==1,
        "failed durable catalog write was reported successful");store->failWrites=false;
    waitForPoolSelection(commands,"saved-key fixture did not reach the existing source-selection admission barrier");
    auto selected=commands.execute("keys.select",{{"key_id",id}});
    expectPoolSelectionPending(selected,commands,"saved-key selection did not retain a pending staging result:");
    waitUntil([&]{const std::lock_guard lock(agent->mutex);return agent->stages==1U;},
        "saved-key selection did not invoke actual local-source staging");
    waitUntil([&]{return !pool.busy() && !fixture.controller->poolConnectionPending();},
        "saved-key stage did not finish through the orchestrator source barrier");
    {const std::lock_guard lock(agent->mutex);expect(agent->validated && agent->sealed,
        "saved-key stage bypassed local-source validation or sealed credentials");}
    expect(fixture.controller->selectedPoolKeyId()==id,"saved-key target was not the staged source");
    expect(commands.completion(selected.payload.value("completion_scope").toObject()).status==S::Pending,
        "a staged profile was incorrectly promoted to exact connected completion");
    const auto exported=commands.execute("keys.export",{{"key_id",id}});
    expect(exported.status==S::Unavailable && exported.reason=="key_export_backend_missing" &&
        !exported.source.isEmpty(),"missing key export lacks a concrete typed backend reason");
    // Explicit Stop remains the owner's separate action; selection completion
    // is never inferred here from a generic online flag.
    fixture.controller->stop();
    waitUntil([&]{return !fixture.controller->stopping() && !pool.busy();},"explicit Stop did not settle");
    const auto operatorSource=commands.execute("profile.operator");
    expect(operatorSource.status==S::Completed && !fixture.controller->poolSourceActive() && pool.keys().size()==1,
        "explicit operator profile selection lost a saved key or bypassed the source transition");
    waitUntil([&]{return !fixture.controller->clientLifecycleBusy();},"operator profile restoration did not settle");
    waitForPoolSelection(commands,"operator restoration did not reach the existing source-selection admission barrier");
    const auto reselected=commands.execute("keys.select",{{"key_id",id}});
    expectPoolSelectionPending(reselected,commands,
        "pool key could not be selected again after explicit operator source selection:");
    waitUntil([&]{return !pool.busy() && !fixture.controller->poolConnectionPending();},"second pool stage did not settle");
    fixture.controller->stop();
    waitUntil([&]{return !fixture.controller->stopping() && !pool.busy();},"second explicit Stop did not settle");
    expect(commands.execute("keys.remove",{{"key_id",id}}).status==S::Completed && pool.keys().empty(),
        "saved-key removal did not cross the existing selected-source policy");
    expect(commands.execute("keys.remove",{{"key_id",id}}).status==S::NotFound,
        "absent key removal was reported successful");
    const auto stale=fixture.state.ticket();fixture.state.owner.host->revoke();
    RuntimeAccountCommands revoked(*fixture.controller,[stale]{return stale;},&pool);
    const auto writes=store->writes;
    expect(!revoked.execute("keys.import",{},secret).accepted() && store->writes==writes,
        "revoked owner ticket admitted a catalog writer");
}
QByteArray accessKey()
{
    std::array<std::uint8_t,client::AccessKeySecretBytes> secret{};
    for(std::size_t i=0;i<secret.size();++i)secret[i]=static_cast<std::uint8_t>(0x30U+i*5U);
    constexpr std::array endpoints{client::AccessKeyEndpoint{{203,0,113,7},8443}};
    return QByteArray::fromStdString(client::formatAccessKey(secret,endpoints));
}
struct LifecycleObservation {
    std::atomic<unsigned> activations{},recoveries{},imports{};
    bool pending{};
    std::atomic<bool> activated{},failNewActivation{},failImport{};
};
class AccountLifecycle final:public app::IClientLifecycleRuntime {
public:
    explicit AccountLifecycle(std::shared_ptr<LifecycleObservation> value,bool newAccount=false)
        :value_(std::move(value)),newAccount_(newAccount) {}
    app::ClientLifecycleSnapshot bootstrap() override
    {
        if(value_->activated && !newAccount_)return ready();
        if(value_->pending)return {.state=client::EnrollmentState::RecoveryRequired,
            .error=client::EnrollmentLifecycleError::ApiFailure,.apiError=client::ClientApiError::ProvisioningFailed,
            .pendingEnrollment=true};
        return {.state=client::EnrollmentState::Unenrolled};
    }
    app::ClientLifecycleSnapshot observe() override {return bootstrap();}
    app::ClientLifecycleSnapshot activate(const std::string& key) override
    {expect(client::isCompleteAccessKeyInput(key),"activation adapter changed private access-key bytes");
        ++value_->activations;
        if(newAccount_ && value_->failNewActivation)return {.state=client::EnrollmentState::Unenrolled,
            .error=client::EnrollmentLifecycleError::ApiFailure,.apiError=client::ClientApiError::TransportFailure};
        value_->activated=true;newAccount_=false;return ready();}
    app::ClientLifecycleSnapshot recover() override
    {++value_->recoveries;value_->activated=true;return ready();}
    app::ClientLifecycleSnapshot importProfile(const std::string& document) override
    {expect(document=="synthetic-a10-signed-profile","signed profile adapter changed private document");
        ++value_->imports;
        if(value_->failImport) {auto rejected=ready();rejected.activationError=client::ProfileActivationError::AgentRejected;return rejected;}
        return ready();}
private:
    static app::ClientLifecycleSnapshot ready()
    {
        const auto binding=selectedBinding();
        return {.state=client::EnrollmentState::EnrolledOffline,
            .connectionProfile=agent::LocalAgentVpnProfileBinding{binding.profileId,binding.deviceId,binding.manifestVersion},
            .connectionCandidates={{.id=binding.route,.entryCode="enx_01",.protocol=binding.protocol,.priority=0}},
            .connectionPolicy=failover::FailoverPolicy{},
            .profileRefreshAfter=std::chrono::system_clock::now()+std::chrono::hours(1),.profileReady=true};
    }
    std::shared_ptr<LifecycleObservation> value_;
    bool newAccount_{};
};
void lifecycleWorkflows(bool recovery)
{
    runtime_state_test::StateFixture state;
    QTemporaryDir accountRoot(accountFixtureTemplate("lifecycle"));expect(accountRoot.isValid(),"lifecycle account root unavailable");
    auto accounts=std::make_shared<app::ClientAccounts>(accountFixtureRoot(accountRoot),
        [&](const auto& mutation){return state.ticket().run(mutation);});
    if(!accounts->indexReadable() || accounts->size()!=1U)
        throw std::runtime_error("synthetic lifecycle account index not admitted: "+accounts->storageError());
    auto observation=std::make_shared<LifecycleObservation>();observation->pending=recovery;
    auto native=std::make_shared<NativeObservation>();
    app::ClientOrchestrator runtime([observation,accounts]{return std::make_unique<AccountLifecycle>(observation,!accounts->activeId().empty());},
        [native](agent::LocalAgentVpnProfileBinding){return std::make_unique<FixtureNative>(native);},persistence());
    runtime.setForeignVpnSourceForTesting([]{return QString{};});
    runtime.setClientAccounts(accounts);
    runtime.configureRuntimeIntent(state.admission,[&]{return state.ticket();});
    runtime.startClientLifecycle(false);
    waitUntil([&]{return !runtime.clientLifecycleBusy() &&
        (recovery?runtime.clientRecoverable():runtime.clientNeedsAccessKey());},
        "account lifecycle fixture did not reach its exact activation/recovery admission");
    RuntimeAccountCommands commands(runtime,[&]{return state.ticket();});
    const auto result=recovery?commands.execute("recover"):commands.execute("activate",{},accessKey());
    if(result.status!=S::Pending)throw std::runtime_error(std::string(recovery?"private recovery":"private activation")+
        " did not retain queued backend work: status="+runtimeCommandStatusId(result.status).toStdString()+
        " reason="+result.reason.toStdString()+" state="+runtime.clientLifecycleState().toStdString()+
        " lifecycle_error="+runtime.clientLifecycleError().toStdString());
    waitUntil([&]{return !runtime.clientLifecycleBusy() && runtime.clientProfileReady();},
        "actual lifecycle activation/recovery did not finish");
    expect(recovery?observation->recoveries==1U:observation->activations==1U,
        "activation/recovery did not execute the actual lifecycle service");
    const auto activationScope=result.payload.value("completion_scope").toObject();
    expect(commands.completion(activationScope).status==S::Completed,
        "exact activation/recovery callback was not observable as its own completion");
    const auto imported=commands.execute("profile.import",{},QByteArray("synthetic-a10-signed-profile"));
    expect(imported.status==S::Pending,"explicit private signed-profile import was refused");
    waitUntil([&]{return !runtime.clientLifecycleBusy() && observation->imports==1U;},
        "private signed-profile import never reached its lifecycle backend");
    expect(commands.completion(imported.payload.value("completion_scope").toObject()).status==S::Completed,
        "exact signed-profile import callback did not complete its own attempt");
    expect(commands.completion(activationScope).status==S::Superseded,
        "a later import attempt completed an older activation scope");
    observation->failImport=true;
    const auto refusedImport=commands.execute("profile.import",{},QByteArray("synthetic-a10-signed-profile"));
    waitUntil([&]{return !runtime.clientLifecycleBusy() && observation->imports==2U;},
        "rejected signed-profile import did not finish");
    expect(runtime.clientProfileReady() && commands.completion(refusedImport.payload.value("completion_scope").toObject()).status==S::Rejected,
        "old Ready profile completed an explicitly rejected import attempt");
    observation->failImport=false;
    if(!recovery) {
        observation->failNewActivation=true;
        const auto refusedAccount=commands.execute("account.add",{},accessKey());
        waitUntil([&]{return !runtime.clientLifecycleBusy() && observation->activations==2U;},
            "failed private new-account activation did not settle");
        expect(runtime.clientProfileReady() && accounts->size()==1U && accounts->activeId().empty() &&
            commands.completion(refusedAccount.payload.value("completion_scope").toObject()).status==S::Rejected,
            "rollback to old Ready account completed a failed new-account activation");
        observation->failNewActivation=false;
        const auto added=commands.execute("account.add",{},accessKey());
        expect(added.status==S::Pending,"private new-account activation did not enter lifecycle work");
        waitUntil([&]{return !runtime.clientLifecycleBusy() && observation->activations==3U;},
            "private account add did not invoke activation in the new account scope");
        expect(accounts->size()==2U && !accounts->activeId().empty(),
            "private account add did not preserve the original account and select the new one");
        expect(commands.completion(added.payload.value("completion_scope").toObject()).status==S::Completed,
            "exact new-account activation result did not complete its captured attempt");
    }
}
void accountTransitions()
{
    QTemporaryDir root(accountFixtureTemplate("transitions"));expect(root.isValid(),"account workflow temp root unavailable");
    RuntimeFixture fixture;
    auto accounts=std::make_shared<app::ClientAccounts>(accountFixtureRoot(root),
        [&](const auto& mutation){return fixture.state.ticket().run(mutation);});
    if(!accounts->indexReadable() || accounts->size()!=1U)
        throw std::runtime_error("synthetic transition account index not admitted: "+accounts->storageError());
    const auto second=accounts->create();expect(!second.empty(),"synthetic secondary account creation failed");
    fixture.controller->setClientAccounts(accounts);
    RuntimeAccountCommands commands(*fixture.controller,[&]{return fixture.state.ticket();});
    expect(commands.execute("account.select",{{"account_id","missing"}}).status==S::NotFound,
        "unknown account selector was not refused before mutation");
    const auto selected=commands.execute("account.select",{{"account_id",QString::fromStdString(second)}});
    expect(selected.status==S::Pending && accounts->activeId()==second,
        "account selection did not use the current lifecycle transaction");
    waitUntil([&]{return !fixture.controller->clientLifecycleBusy();},"account selection did not settle");
    expect(commands.completion(selected.payload.value("completion_scope").toObject()).status==S::Completed,
        "selected account bootstrap did not acknowledge its exact account attempt");
    expect(commands.execute("account.remove",{{"account_id",QString::fromStdString(second)}}).status==S::Rejected &&
        accounts->size()==2U,"active account removal bypassed the safe transition policy");
    expect(commands.execute("account.select",{{"account_id","default"}}).status==S::Pending,
        "original account alias could not be selected");
    waitUntil([&]{return !fixture.controller->clientLifecycleBusy();},"original account selection did not settle");
    ControlRequest start;start.command="connect";start.operationId="a10-account-connected";
    start.expectedRevision=fixture.snapshot().revision;
    expect(fixture.adapter->dispatch(start).accepted(),"inert connection did not enter the protected A4 transaction");
    waitUntil([&]{return fixture.controller->online();},"inert account connection did not become online");
    const auto connections=fixture.native->connects.load();
    expect(commands.execute("account.select",{{"account_id",QString::fromStdString(second)}}).status==S::Busy &&
        accounts->activeId().empty() && fixture.native->connects==connections,
        "connected account transition bypassed current admission or manually restarted the tunnel");
    auto stop=fixture.controller->runtimeStop({.operationId="a10-account-stop",.expectedRevision=fixture.snapshot().revision});
    expect(stop.accepted(),"account transition explicit Stop was not accepted");
    expect(commands.execute("account.remove",{{"account_id",QString::fromStdString(second)}}).status==S::Completed &&
        accounts->size()==1U,"inactive account removal did not use admitted lifecycle backend");
}
void centralPoolWorkflows()
{
    auto store=std::make_shared<CatalogStore>();auto agent=std::make_shared<PoolAgentObservation>();
    RuntimeKeyPool pool(poolOptions(store,agent));RuntimeFixture fixture;fixture.controller->setKeyPool(&pool);
    bool trustedReceipt=false;
    // Replace the fixture's default adapter before effects, so only one live
    // runtime command owner installs completion/Stop callbacks in this scope.
    fixture.adapter.reset();
    A4RuntimeControlAdapter central(*fixture.controller,[&]{return fixture.state.ticket();},
        [&](const std::string& id,const QJsonObject&)->std::optional<RuntimeConnectionReceipt> {
            if(!trustedReceipt)return {};
            const auto binding=fixture.controller->runtimeConnectionBinding();
            if(!binding)return {};
            RuntimeConnectionReceipt receipt{id,*binding,fixture.controller->runtimeNextRequestGeneration(),
                fixture.controller->runtimeCoreGeneration(),13U,"fixture-principal","fixture-machine",binding->route,"fixture-session"};
            const std::lock_guard lock(fixture.native->mutex);fixture.native->expected=receipt;return receipt;
        });
    auto& workflows=central.workflows();
    RuntimeAccountCommands selectionAdmission(*fixture.controller,[&]{return fixture.state.ticket();},&pool);
    const auto request=[&](QString command,QString id,QJsonObject parameters={},QByteArray secret={}) {
        RuntimeCommandRequest value;value.command=std::move(command);value.operationId=std::move(id);
        value.expectedRevision=fixture.snapshot().revision;value.parameters=std::move(parameters);
        value.privateInput=std::move(secret);value.peerBinding="a10-account-workflow-peer";
        value.deadlineUnixMs=QDateTime::currentMSecsSinceEpoch()+5000;return value;
    };
    const auto confirmed=[&](RuntimeCommandRequest value) {
        auto review=value;review.confirmationReview=true;
        const auto reviewed=workflows.execute(std::move(review));
        expect(reviewed.status==S::ConfirmationRequired,"central pool effect had no concrete confirmation review");
        value.confirmationToken=reviewed.payload.value("confirmation_token").toString();
        expect(!value.confirmationToken.isEmpty(),"central pool review had no effect-bound token");
        return workflows.execute(std::move(value));
    };
    const QByteArray privateKey="trojan://synthetic-a10-central@entry.example:443#Central";
    const auto imported=workflows.execute(request("keys.import","a10-central-import",{},privateKey));
    expect(imported.status==S::Completed && pool.keys().size()==1 && store->writes==1U,
        "central protected workflow did not perform the actual private import");
    expect(!QJsonDocument(runtimeCommandResultJson(imported)).toJson().contains("synthetic-a10-central"),
        "central result projected private import bytes");
    const auto id=pool.keys().front().toMap().value("keyId").toString();
    waitForPoolSelection(selectionAdmission,
        "central missing-receipt fixture did not reach the existing source-selection admission barrier");
    auto missing=confirmed(request("keys.select","a10-central-missing-receipt",{{"key_id",id}}));
    expectPoolSelectionPending(missing,selectionAdmission,"central saved-key selection did not queue real preparation:");
    waitUntil([&]{missing=workflows.query("a10-central-missing-receipt");return missing.status!=S::Pending;},
        "missing trusted receipt never produced a terminal typed refusal");
    expect(missing.status==S::Unavailable && missing.reason=="authenticated_start_receipt_unavailable" &&
        !missing.source.isEmpty() && fixture.native->connects==0U && !fixture.snapshot().desired.connected,
        "missing pool Start receipt was guessed or replaced with a blanket placeholder success");
    expect(confirmed(request("profile.operator","a10-central-operator")).status==S::Completed,
        "central explicit operator source transition was unavailable");
    waitUntil([&]{return !fixture.controller->clientLifecycleBusy();},"central operator restoration did not settle");
    expect(pool.keys().size()==1 && !fixture.controller->poolSourceActive(),
        "central operator transition discarded saved keys or retained the wrong source");
    trustedReceipt=true;
    waitForPoolSelection(selectionAdmission,
        "central operator restoration did not reach the existing source-selection admission barrier");
    auto selected=confirmed(request("keys.select","a10-central-pool-connect",{{"key_id",id}}));
    expectPoolSelectionPending(selected,selectionAdmission,"central trusted pool selection did not enter exact staged work:");
    waitUntil([&]{selected=workflows.query("a10-central-pool-connect");return selected.status!=S::Pending;},
        "central pool child never produced its exact connection completion");
    expect(selected.status==S::Completed && fixture.native->connects==1U && fixture.snapshot().desired.connected &&
        fixture.controller->selectedPoolKeyId()==id,
        "central pool selection did not produce one receipt-matched inert Connect");
    ControlRequest stop;stop.command="disconnect";stop.operationId="a10-central-pool-stop";
    stop.expectedRevision=fixture.snapshot().revision;
    expect(central.dispatch(stop).accepted() && !fixture.snapshot().desired.connected,
        "central ordinary Stop failed to revoke the selected pool intent");
}
void blockedStageStop()
{
    auto store=std::make_shared<CatalogStore>();auto agent=std::make_shared<PoolAgentObservation>();
    RuntimeKeyPool pool(poolOptions(store,agent));RuntimeFixture fixture;fixture.controller->setKeyPool(&pool);
    RuntimeAccountCommands commands(*fixture.controller,[&]{return fixture.state.ticket();},&pool);
    expect(commands.execute("keys.import",{},QByteArray("trojan://synthetic-a10-blocked@entry.example:443")).status==S::Completed,
        "blocked-stage fixture import failed");
    const auto id=pool.keys().front().toMap().value("keyId").toString();
    waitForPoolSelection(commands,"blocked-stage fixture did not reach the existing source-selection admission barrier");
    std::atomic<quint64> epoch{1U};const auto captured=epoch.load();const auto ticket=fixture.state.ticket();
    pool.setRuntimeStageAdmission([&epoch,captured,ticket](const auto& mutation) {
        if(epoch.load()!=captured || !ticket.run([]{}))return false;
        mutation();return epoch.load()==captured && ticket.run([]{});
    });
    agent->blockStage=true;
    const auto selected=commands.execute("keys.select",{{"key_id",id}});
    if(selected.status!=S::Pending)throw std::runtime_error("blocked-stage selection was not queued: status="+
        runtimeCommandStatusId(selected.status).toStdString()+" reason="+selected.reason.toStdString()+
        " admission="+commands.snapshot().value("pool_selection_reason").toString().toStdString()+
        " stage_error="+pool.error().toStdString());
    waitUntil([&]{return agent->stageEntered.load();},"blocked stage never entered its injected native boundary");
    ++epoch;QElapsedTimer stopTime;stopTime.start();
    const auto stopped=fixture.controller->runtimeStop({.operationId="a10-blocked-stage-stop",
        .expectedRevision=fixture.snapshot().revision});
    const auto elapsed=stopTime.elapsed();agent->releaseStage=true;
    expect(stopped.accepted() && elapsed<500,"ordinary Stop waited for a blocked profile preparation");
    waitUntil([&]{return !pool.busy();},"superseded stage retained its busy metadata");
    expect(commands.completion(selected.payload.value("completion_scope").toObject()).status==S::Superseded &&
        fixture.native->connects==0U && !fixture.snapshot().desired.connected,
        "late prepared profile revived connection or exact success after Stop");
}
} // namespace
void runAccountWorkflows()
{
    poolWorkflows();lifecycleWorkflows(false);lifecycleWorkflows(true);accountTransitions();blockedStageStop();centralPoolWorkflows();
}
