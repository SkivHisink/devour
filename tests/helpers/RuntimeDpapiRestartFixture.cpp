// LAB-ONLY native helper. Never run this target on the host PC.
#include "client_runtime/RuntimeOwnedStores.h"
#include "client_runtime/windows/WindowsRuntimeOwnerLease.h"
#include "client_runtime/windows/WindowsDpapiRuntimeStateStore.h"
#include "client/WindowsDpapiDeviceCredentialStore.h"
#include "client/WindowsDpapiPendingEnrollmentStore.h"
#include "client/WindowsDpapiCatalogRefreshStateStore.h"
#include "client/WindowsDpapiSelfHostedKeyStore.h"
#include "client/OwnLocalNetwork.h"
#include "profile/WindowsDpapiManifestVersionStore.h"
#include "profile/ManifestCache.h"
#include "profile/StorageSupport.h"
#include "app/DiagnosticsPendingStore.h"
#include <QCoreApplication>
#include <QDateTime>
#include <QDir>
#include <QDirIterator>
#include <QCryptographicHash>
#include <QFile>
#include <QFileInfo>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QProcess>
#include <QSaveFile>
#include <QTemporaryDir>
#include <array>
#include <algorithm>
#include <cstdio>
#include <stdexcept>
#include <string>

namespace {
using namespace devour;
using namespace client_runtime;
constexpr auto Device="22222222-2222-4222-8222-222222222222";
constexpr auto Profile="33333333-3333-4333-8333-333333333333";
constexpr auto Family="44444444-4444-4444-8444-444444444444";
constexpr auto Operation="55555555-5555-4555-8555-555555555555";
constexpr auto Challenge="66666666-6666-4666-8666-666666666666";
constexpr auto Catalog="06a18d46-345e-5513-8e8d-868460e9185c";
constexpr auto Marker="A7 synthetic DPAPI root only\n";
void require(bool value,const char* code){if(!value)throw std::runtime_error(code);}
std::filesystem::path nativePath(const QString& path){return std::filesystem::path(path.toStdWString()).make_preferred();}
bool markerRoot(const QString& root)
{
    const QFileInfo info(root);
    if(!info.isDir() || !info.fileName().startsWith("devour-cli-a7-dpapi-") ||
        info.canonicalFilePath()!=info.absoluteFilePath())return false;
    QFile marker(QDir(root).filePath(".a7-synthetic-root"));
    return marker.open(QIODevice::ReadOnly) && marker.readAll()==QByteArray(Marker);
}
QJsonObject ciphertextManifest(const QString& root)
{
    QJsonObject result;
    QDirIterator files(root,{"*.dpapi"},QDir::Files|QDir::Hidden,QDirIterator::Subdirectories);
    while(files.hasNext()) {
        const auto path=files.next();QFile file(path);
        require(file.open(QIODevice::ReadOnly),"synthetic_ciphertext_read_failed");
        const auto bytes=file.readAll();require(!bytes.isEmpty(),"synthetic_ciphertext_empty");
        result.insert(QDir(root).relativeFilePath(path),QString::fromLatin1(
            QCryptographicHash::hash(bytes,QCryptographicHash::Sha256).toHex()));
    }
    require(result.size()>=8,"synthetic_family_ciphertext_missing");return result;
}
void verifyCiphertexts(const QString& root)
{
    QFile manifest(QDir(root).filePath(".a7-ciphertext-manifest.json"));
    require(manifest.open(QIODevice::ReadOnly),"synthetic_ciphertext_manifest_missing");
    const auto expected=QJsonDocument::fromJson(manifest.readAll());
    require(expected.isObject() && expected.object()==ciphertextManifest(root),"synthetic_ciphertext_replaced_or_missing");
}
void recordCiphertexts(const QString& root,const std::shared_ptr<RuntimeStorageOwnership>& owner)
{
    bool saved=false;
    require(owner->runMutation(RuntimeStorageFamily::Stage,[&] {
        QSaveFile manifest(QDir(root).filePath(".a7-ciphertext-manifest.json"));
        const auto bytes=QJsonDocument(ciphertextManifest(root)).toJson(QJsonDocument::Compact);
        saved=manifest.open(QIODevice::WriteOnly) && manifest.write(bytes)==bytes.size() && manifest.commit();
    }) && saved,"synthetic_ciphertext_manifest_write_failed");
}
client::EnrolledDeviceCredentials credentials()
{
    auto generated=client::generateDeviceIdentity();require(generated.generated(),"synthetic_identity_generation_failed");
    return {.identity=std::move(*generated.identity),.deviceId=Device,.profileId=Profile,.refreshFamilyId=Family,
        .refreshCredential=profile::SecretBytes(std::vector<std::uint8_t>(64U,0xa7U))};
}
client::PendingEnrollmentCompletion pending()
{
    auto generated=client::generateDeviceIdentity();require(generated.generated(),"synthetic_pending_generation_failed");
    return {.identity=std::move(*generated.identity),.idempotencyKey=Operation,.challengeId=Challenge,
        .challengeNonce=std::string(43U,'a'),.retryUntilUnixSeconds=2000000000};
}
client::PreparedDiagnosticsRequest diagnosticRequest()
{
    client::DiagnosticsPackage package;
    package.platform=client::DiagnosticPlatform::Windows;package.appVersion={0,3,47};
    package.protocol=client::DiagnosticUploadProtocol::WireGuard;
    package.checks={{client::DiagnosticStage::Dns,client::DiagnosticResult::Ok,client::DiagnosticError::None,5U}};
    const auto key=client::DiagnosticsIdempotencyKey::parse("a7-synthetic-diagnostic-0001");
    require(key.has_value(),"synthetic_diagnostic_key_invalid");
    const auto prepared=client::prepareDiagnosticsRequest(package,*key);
    require(prepared.accepted(),"synthetic_diagnostic_request_invalid");return *prepared.request;
}
client::OwnLocalNetworkBinding roomBinding()
{
    client::OwnLocalNetworkBinding value;
    value.metadata={.deploymentId=Profile,.entryCode="own",.controlIpv4="10.90.0.1",
        .endpointIpv4="192.0.2.20",.endpointPort=51820,.sourceIpv4="10.90.0.2"};
    value.metadata.serverPublicKey.fill(7U);value.metadata.peerPublicKey.fill(9U);
    value.selection={Profile,Catalog,1U,Family};value.label="Synthetic A7";return value;
}
class RoomAgent final:public agent::ILocalAgentClient {
public:
    agent::LocalAgentCapabilities capabilities() override{return {};}
    agent::LocalAgentResult stageProfile(agent::StageProfileRequest) override{return {.error=agent::LocalAgentError::Rejected};}
    agent::LocalAgentTunnelRouteResult tunnelRoute() override
    {return {.route=agent::LocalAgentTunnelRoute{roomBinding().selection,123U,{"10.90.0.2"},{}}};}
};
void roomRoundtrip(const std::filesystem::path& root,const std::shared_ptr<RuntimeStorageOwnership>& owner,bool seed)
{
    // Only DPAPI file operations are native here. Every HTTP-shaped hop and
    // route proof is an in-process lambda; no socket/DNS/agent is constructed.
    client::OwnLocalNetworkOptions options;
    options.storageRoot=root/"key-pool"/"own-lan";
    options.storageMutationAdmission=owner->admission(RuntimeStorageFamily::Room);
    options.agentFactory=[] {return std::make_unique<RoomAgent>();};
    options.routeProof=[](const auto&,const auto&){return true;};
    const auto publicPath=QString::fromStdWString((root/".a7-room-signing-public").wstring());
    QByteArray expectedPublic,observedPublic;
    if(!seed) {
        QFile expected(publicPath);require(expected.open(QIODevice::ReadOnly),"synthetic_room_public_binding_missing");
        expectedPublic=expected.readAll();require(expectedPublic.size()==43,"synthetic_room_public_binding_invalid");
    }
    const auto now=QDateTime::currentSecsSinceEpoch();options.now=[now]{return now;};
    options.send=[now,seed,&observedPublic,&expectedPublic](const auto&,const auto&,const client::OwnLocalNetworkHttpRequest& request,std::stop_token) {
        QJsonObject value{{"schema",1},{"deployment_id",Profile},{"entry_code","own"},{"control_ipv4","10.90.0.1"},
            {"control_port",8462},{"server_public_key",QString::fromLatin1(QByteArray(32,'\7').toBase64())}};
        if(request.path=="/v1/self-hosted/challenge") {
            observedPublic=QJsonDocument::fromJson(QByteArray::fromStdString(request.body)).object().value("signing_jwk_x").toString().toLatin1();
            if(observedPublic.size()!=43 || (!seed && observedPublic!=expectedPublic))
                return client::OwnLocalNetworkHttpReply{409,"{}"};
            value.insert("challenge_id",Challenge);value.insert("nonce",QString(43,'a'));value.insert("expires_at",now+60);
        } else if(request.path=="/v1/self-hosted/enroll") {
            value.insert("device_id",Device);value.insert("access_token",QString(48,'s'));
            value.insert("access_expires_at",now+300);value.insert("credential_generation",1);
        } else {
            value.insert("device_id",Device);value.insert("roster_expires_at",now+60);value.insert("networks",QJsonArray{});
        }
        return client::OwnLocalNetworkHttpReply{200,QJsonDocument(value).toJson(QJsonDocument::Compact).toStdString()};
    };
    client::OwnLocalNetworkClient room(roomBinding(),std::move(options));
    const auto result=room.execute({});
    require(result.snapshot.succeeded() && result.deviceId==Device,"synthetic_room_native_dpapi_roundtrip_failed");
    if(seed) {
        bool saved=false;
        require(owner->runMutation(RuntimeStorageFamily::Room,[&] {
            QSaveFile expected(publicPath);saved=expected.open(QIODevice::WriteOnly) &&
                expected.write(observedPublic)==observedPublic.size() && expected.commit();
        }) && saved,"synthetic_room_public_binding_write_failed");
    } else require(observedPublic==expectedPublic,"synthetic_room_identity_regenerated_after_restart");
}
class Stores final:public RuntimeComposition {
public:
    std::shared_ptr<RuntimeStorageOwnership> owner;
    explicit Stores(std::shared_ptr<RuntimeStorageOwnership> value):owner(std::move(value)){}
};
void child(const QString& mode,const QString& root)
{
    require(markerRoot(root),"task_owned_synthetic_root_required");
    WindowsRuntimeOwnerLeaseProvider provider;std::shared_ptr<RuntimeStorageOwnership> owner;
    auto admitted=RuntimeFactoryHost::create(provider,[&](const RuntimeMutationTicket& ticket) {
        auto result=RuntimeStorageOwnership::createForCurrentWindowsUser(ticket,nativePath(root));
        require(result.ownership!=nullptr,runtimeStorageErrorCode(result.error));owner=std::move(result.ownership);
        return std::make_unique<Stores>(owner);
    });
    require(admitted.host && owner,"native_owner_refused");
    const auto directory=nativePath(root);const bool seed=mode=="--seed";
    // Verify original ciphertext presence and bytes before any load can repair
    // a missing slot. In particular a deleted room identity must fail here.
    if(!seed)verifyCiphertexts(root);
    auto credentialStore=runtimeOwnedCredentialStore(owner,std::make_unique<client::WindowsDpapiDeviceCredentialStore>(directory/"credentials"));
    auto pendingStore=runtimeOwnedPendingEnrollmentStore(owner,std::make_unique<client::WindowsDpapiPendingEnrollmentStore>(directory/"pending"));
    auto schedule=runtimeOwnedScheduleStore(owner,std::make_unique<client::WindowsDpapiCatalogRefreshStateStore>(directory/"catalog-schedule",Family));
    auto concreteFloor=std::make_shared<profile::WindowsDpapiManifestVersionStore>(directory/"versions");
    auto floor=runtimeOwnedVersionStore(owner,concreteFloor,concreteFloor);
    auto state=runtimeOwnedStateStore(owner,std::make_shared<WindowsDpapiRuntimeStateStore>(directory));
    RuntimeStateTransaction transaction(state);
    profile::FileManifestCache stage(directory/"profiles",1024U,owner->admission(RuntimeStorageFamily::Stage));
    client::WindowsDpapiSelfHostedKeyStore pool(directory/"key-pool",Catalog);
    app::DiagnosticsPendingStore diagnostic({.rootDirectory=directory/"diagnostics-pending",
        .storageMutationAdmission=owner->admission(RuntimeStorageFamily::Diagnostic)});
    std::array<std::uint8_t,32> digest{};digest.fill(0xa7U);
    if(seed) {
        require(credentialStore->save(credentials())==client::DeviceCredentialStoreError::None,"synthetic_credential_seed_failed");
        require(pendingStore->save(pending())==client::PendingEnrollmentStoreError::None,"synthetic_pending_seed_failed");
        require(schedule->save({1234567890000LL,3U})==client::CatalogRefreshStateStoreError::None,"synthetic_schedule_seed_failed");
        require(floor.store->checkAndAdvanceEpoch(Profile,7U,3U,digest)==profile::VersionDecision::Advanced,"synthetic_floor_seed_failed");
        const auto initial=transaction.load(admitted.host->ticket());require(initial.loaded(),"synthetic_state_initial_failed");
        require(transaction.update(admitted.host->ticket(),initial.state.revision,[](auto&){return RuntimeStateError::None;}).loaded(),"synthetic_state_seed_failed");
        require(stage.store(Profile,"{\"synthetic\":\"A7-stage\"}")==profile::ManifestCacheError::None,"synthetic_stage_seed_failed");
        bool stored=false;require(owner->runMutation(RuntimeStorageFamily::KeyPool,[&]{stored=pool.mutate([](auto&){return true;}).loaded();}) && stored,"synthetic_key_pool_seed_failed");
        const auto request=diagnosticRequest();
        require(diagnostic.savePending({{},Device},{request,Operation,1U,std::chrono::system_clock::time_point(std::chrono::seconds(1791460800)),{}})==
            app::DiagnosticsPendingStoreError::None,"synthetic_diagnostic_seed_failed");
    } else {
        const auto loaded=credentialStore->load();
        require(loaded.loaded() && loaded.credentials->deviceId==Device && loaded.credentials->profileId==Profile &&
            loaded.credentials->refreshFamilyId==Family && loaded.credentials->refreshCredential.size()==64U &&
            std::ranges::all_of(loaded.credentials->refreshCredential.bytes(),[](auto byte){return byte==0xa7U;}),"synthetic_credential_restart_failed");
        const auto enrolled=pendingStore->load();require(enrolled.loaded() && enrolled.pending->idempotencyKey==Operation &&
            enrolled.pending->challengeId==Challenge && enrolled.pending->challengeNonce==std::string(43U,'a'),"synthetic_pending_restart_failed");
        const auto saved=schedule->load();require(saved.loaded() && saved.state.nextAttemptUnixMilliseconds==1234567890000LL && saved.state.retryAttempt==3U,"synthetic_schedule_restart_failed");
        require(floor.store->checkExisting(Profile,7U,digest)==profile::VersionDecision::Idempotent,"synthetic_floor_restart_failed");
        const auto runtime=transaction.load(admitted.host->ticket());require(runtime.loaded() && runtime.state.revision==1U && !runtime.state.desired.connected,"synthetic_state_restart_failed");
        const auto cached=stage.load(Profile);require(cached.loaded() && cached.document=="{\"synthetic\":\"A7-stage\"}","synthetic_stage_restart_failed");
        bool loadedPool=false;require(owner->runMutation(RuntimeStorageFamily::KeyPool,[&]{loadedPool=pool.load().loaded();}) && loadedPool,"synthetic_key_pool_restart_failed");
        const auto savedDiagnostic=diagnostic.load({{},Device});require(savedDiagnostic.loaded() && savedDiagnostic.operation->operationId==Operation &&
            savedDiagnostic.operation->request.canonicalBody()==diagnosticRequest().canonicalBody(),"synthetic_diagnostic_restart_failed");
    }
    roomRoundtrip(directory,owner,seed);
    if(seed)recordCiphertexts(root,owner);
}
int roundtrip()
{
    QTemporaryDir root(QDir::tempPath()+"/devour-cli-a7-dpapi-XXXXXX");require(root.isValid(),"synthetic_root_creation_failed");
    QSaveFile marker(QDir(root.path()).filePath(".a7-synthetic-root"));
    require(marker.open(QIODevice::WriteOnly) && marker.write(Marker)==static_cast<qint64>(std::char_traits<char>::length(Marker)) && marker.commit(),"synthetic_root_marker_failed");
    for(const auto mode:{"--seed","--verify"}) {
        QProcess process;process.setProcessChannelMode(QProcess::ForwardedChannels);
        process.start(QCoreApplication::applicationFilePath(),{mode,root.path()});
        require(process.waitForStarted(5000) && process.waitForFinished(30000) && process.exitStatus()==QProcess::NormalExit && process.exitCode()==0,
            "synthetic_native_restart_child_failed");
    }
    std::fputs("PASS synthetic native DPAPI restart; lab helper only, no production acceptance\n",stdout);return 0;
}
}
int main(int argc,char** argv)
{
    QCoreApplication application(argc,argv);
    try {
        if(argc==2 && std::string(argv[1])=="--lab-roundtrip")return roundtrip();
        if(argc==3 && (std::string(argv[1])=="--seed" || std::string(argv[1])=="--verify")) {
            child(QString::fromLocal8Bit(argv[1]),QString::fromLocal8Bit(argv[2]));return 0;
        }
        throw std::runtime_error("explicit_lab_roundtrip_required");
    } catch(const std::exception& error){std::fputs(error.what(),stderr);std::fputc('\n',stderr);return 1;}
}
