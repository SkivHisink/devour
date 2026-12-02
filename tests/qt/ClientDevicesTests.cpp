#include "app/ClientDevicesContract.h"
#include "app/ClientDevicesController.h"
#include "app/SignedClientDevicesRuntime.h"
#include "profile/OpenSslCrypto.h"
#include <QCoreApplication>
#include <QTemporaryDir>
#include <openssl/evp.h>
#include <nlohmann/json.hpp>
#include <array>
#include <algorithm>
#include <iostream>
#include <map>
#include <stdexcept>
namespace {
using namespace devour::app;
using namespace devour::client;
using namespace devour::profile;
using namespace std::chrono_literals;
using Json=nlohmann::json;
constexpr std::string_view Actor="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
constexpr std::string_view Target="bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb";
constexpr std::string_view Operation="cccccccc-cccc-4ccc-8ccc-cccccccccccc";
// Synthetic RFC8032 TEST1 fixture seed, never a production signer.
constexpr std::array<std::uint8_t,32> Seed{0x9d,0x61,0xb1,0x9d,0xef,0xfd,0x5a,0x60,0xba,0x84,0x4a,0xf4,0x92,0xec,0x2c,0xc4,
    0x44,0x49,0xc5,0x69,0x7b,0x32,0x69,0x19,0x70,0x3b,0xac,0x03,0x1c,0xae,0x7f,0x60};
constexpr Ed25519PublicKey Public{0xd7,0x5a,0x98,0x01,0x82,0xb1,0x0a,0xb7,0xd5,0x4b,0xfe,0xd3,0xc9,0x64,0x07,0x3a,
    0x0e,0xe1,0x72,0xf3,0xda,0xa6,0x23,0x25,0xaf,0x02,0x1a,0x68,0xf7,0x07,0x51,0x1a};
void expect(bool condition,const char* message){if(!condition)throw std::runtime_error(message);}
std::string sign(Json value){
    value.erase("signature");const auto body=value.dump();
    auto key=std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)>(EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519,nullptr,Seed.data(),32U),EVP_PKEY_free);
    auto context=std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)>(EVP_MD_CTX_new(),EVP_MD_CTX_free);
    expect(key && context && EVP_DigestSignInit(context.get(),nullptr,nullptr,nullptr,key.get())==1,"fixture signer");
    std::array<unsigned char,64> signature{};std::size_t count=64U;
    expect(EVP_DigestSign(context.get(),signature.data(),&count,reinterpret_cast<const unsigned char*>(body.data()),body.size())==1,"fixture signature");
    std::string encoded(88U,'\0');EVP_EncodeBlock(reinterpret_cast<unsigned char*>(encoded.data()),signature.data(),64);
    value["signature"]={{"alg","ed25519"},{"canonicalization","devour-json-v1"},{"key_id","devices-fixture"},{"value",encoded}};
    return value.dump();
}
Json row(std::string_view id){return {{"id",id},{"kind","devour"},{"name_b64","RGV2aWNl"},{"platform","windows"},
    {"app_version",nullptr},{"os_version",nullptr},{"last_api_seen_at",nullptr},{"last_connected_at",nullptr},
    {"traffic",nullptr},{"can_rename",true},{"can_revoke",true},{"state","active"}};}
Json inventory(std::uint64_t version=1U){return {{"kind","devour-devices"},{"schema",1},{"audience",Actor},{"version",version},
    {"source_revision",0},{"source_publication_version",0},{"issued_at","2026-10-09T05:00:00Z"},{"expires_at","2026-10-09T05:01:00Z"},
    {"devices",{{"as_of","2026-10-09T05:00:00Z"},{"device_limit",3},{"devices",Json::array({row(Actor),row(Target)})}}}};}
Json operation(){return {{"kind","devour-device-operation"},{"schema",1},{"audience",Actor},{"version",1},
    {"source_revision",0},{"source_publication_version",0},{"issued_at","2026-10-09T05:00:00Z"},{"expires_at","2026-10-09T05:01:00Z"},
    {"operation",{{"operation_id",Operation},{"device_id",Target},{"state","accepted"}}}};}
class Clock:public IWallClock {public:
    std::chrono::system_clock::time_point time=std::chrono::sys_seconds(std::chrono::sys_days(std::chrono::year{2026}/10/9))+5h+1s;
    auto now()const->std::chrono::system_clock::time_point override{return time;}};
class Floor:public IManifestVersionStore {public:
    struct Record{std::uint64_t version;std::array<std::uint8_t,32> digest;};std::map<std::string,Record> records;
    int advances=0;
    VersionDecision checkAndAdvance(std::string_view id,std::uint64_t version,std::span<const std::uint8_t,32> digest)override{
        ++advances;auto found=records.find(std::string(id));
        if(found!=records.end()){
            if(version<found->second.version)return VersionDecision::Rollback;
            if(version==found->second.version)return std::ranges::equal(digest,found->second.digest) ? VersionDecision::Idempotent:VersionDecision::Conflict;
        }
        Record record{version,{}};std::ranges::copy(digest,record.digest.begin());records[std::string(id)]=record;return VersionDecision::Advanced;
    }
    VersionDecision checkExisting(std::string_view id,std::uint64_t version,std::span<const std::uint8_t,32> digest)override{
        auto found=records.find(std::string(id));if(found==records.end())return VersionDecision::Failure;
        if(version<found->second.version)return VersionDecision::Rollback;
        return version==found->second.version && std::ranges::equal(digest,found->second.digest) ? VersionDecision::Idempotent:VersionDecision::Conflict;
    }
};
class Storage:public IDiagnosticsPendingStorage {public:
    std::vector<std::uint8_t> data;bool failSave=false;int saves=0;
    DiagnosticsPendingStoreError lock()override{return DiagnosticsPendingStoreError::None;}
    void unlock()noexcept override{}
    DiagnosticsProtectedRead read(std::size_t maximum)override{
        if(data.empty())return {.error=DiagnosticsPendingStoreError::NotFound};
        if(data.size()>maximum)return {.error=DiagnosticsPendingStoreError::InvalidRecord};return {.bytes=data};}
    bool storeAtomically(std::span<const std::uint8_t> value)override{++saves;if(failSave)return false;data.assign(value.begin(),value.end());return true;}
    bool remove()override{data.clear();return true;}
};
class Protector:public IDiagnosticsPendingProtector {public:
    // Authenticated binding simulation, deliberately not native DPAPI.
    std::optional<SecretBytes> protect(std::span<const std::uint8_t> input,std::string_view entropy)override{
        std::vector<std::uint8_t> value(entropy.begin(),entropy.end());value.push_back(0U);value.insert(value.end(),input.begin(),input.end());return SecretBytes(std::move(value));}
    std::optional<SecretBytes> unprotect(std::span<const std::uint8_t> input,std::string_view entropy)override{
        if(input.size()<=entropy.size() || !std::ranges::equal(input.first(entropy.size()),entropy) || input[entropy.size()]!=0U)return {};
        return SecretBytes(std::vector<std::uint8_t>(input.begin()+static_cast<std::ptrdiff_t>(entropy.size()+1U),input.end()));}
};
SignedPolicyTrustService verifier(Floor& floor,const Clock& clock){return SignedPolicyTrustService(
    {.maxDocumentBytes=256U*1024U,.currentClientVersion={0,3,47},.deviceId=std::string(Actor)},{{"devices-fixture",Public}},floor,clock);}
void contractTests(){
    Floor floor;Clock clock;auto trust=verifier(floor,clock);
    expect(acceptClientDevices(sign(inventory()),trust,Actor).accepted(),"valid signed inventory");
    const auto before=floor.advances;
    auto wrong=inventory(2U);wrong["devices"]["devices"][1]["name_b64"]="77u/RA==";
    expect(!acceptClientDevices(sign(wrong),trust,Actor).accepted() && floor.advances==before,"BOM rejected before floor");
    wrong=inventory(2U);wrong["devices"]["devices"].push_back(row(Target));
    expect(!acceptClientDevices(sign(wrong),trust,Actor).accepted(),"duplicate id");
    wrong=inventory(2U);wrong["devices"]["devices"][1]["last_connected_at"]="2026-10-09T05:00:01Z";
    expect(!acceptClientDevices(sign(wrong),trust,Actor).accepted(),"future row timestamp");
    wrong=inventory(2U);wrong["devices"]["devices"][1]["kind"]="subscription";wrong["devices"]["devices"][1]["state"]="observed";
    expect(!acceptClientDevices(sign(wrong),trust,Actor).accepted(),"subscription cannot revoke");
    wrong=inventory(2U);wrong["devices"]["devices"][1]["name_b64"]="TmV3";
    expect(!acceptClientDevices(sign(wrong),trust,Actor,SignedEnvelopeMode::FreshOnly,ClientDeviceRenameBinding{std::string(Target),"Other"}).accepted(),"rename target binding");
    expect(floor.advances==before,"invalid bindings do not advance floor");
    expect(!normalizeClientDeviceName(std::string_view("\xf0\x9f",2U)),"truncated UTF8");
    expect(!normalizeClientDeviceName(QString(QChar(0xd800))),"unpaired surrogate");
    expect(!normalizeClientDeviceName(QStringLiteral("x\u202ey")),"bidi format");
    expect(!normalizeClientDeviceName(QStringLiteral(" \n")),"control and whitespace");
    expect(normalizeClientDeviceName(QStringLiteral("e\u0301"))==std::optional<std::string>("\xc3\xa9"),"NFC input");
    expect(normalizeClientDeviceName(QString(32,QChar(u'\u0414'))).has_value(),"32 codepoints accepted");
    expect(!normalizeClientDeviceName(QString(33,QChar(u'\u0414'))),"33 codepoints rejected");
    auto op=operation();const auto opBefore=floor.advances;
    expect(!acceptClientDeviceOperation(sign(op),trust,Actor,Actor).accepted() && floor.advances==opBefore,"wrong operation target");
    auto accepted=acceptClientDeviceOperation(sign(op),trust,Actor,Target);
    expect(accepted.accepted() && accepted.operation->state==ClientDeviceOperationState::Accepted,"accepted is not completed");
}
void runtimeTests(){
    QTemporaryDir directory;expect(directory.isValid(),"temp fixture");
#ifdef _WIN32
    const auto path=std::filesystem::path(directory.path().toStdWString()).make_preferred();
#else
    const auto path=std::filesystem::path(directory.path().toStdString());
#endif
    Floor floor;Clock clock;auto steady=std::chrono::steady_clock::time_point{}+100s;
    auto storage=std::make_shared<Storage>();auto protector=std::make_shared<Protector>();
    SignedClientDevicesConfiguration config{.cacheDirectory=path,.signingKeys={{"devices-fixture",Public}},
        .currentClientVersion={0,3,47},.pendingStorage=storage,.pendingProtector=protector};
    auto response=sign(inventory());bool unavailable=false,notModified=false,uncertain=true;
    int posts=0;std::string firstBody,firstKey;
    auto fetch=[&](std::string_view)->ClientApiResult<SignedResourceResponse>{
        if(unavailable)return {.error=ClientApiError::CapabilityUnavailable};
        return {.value=SignedResourceResponse{.available=true,
            .status=notModified ? ProfileFetchStatus::NotModified:ProfileFetchStatus::Modified,.document=response}};};
    auto mutate=[&](ClientDeviceAction,std::string_view,std::string_view body,std::string_view key)->ClientApiResult<SignedResourceResponse>{
        ++posts;expect(!storage->data.empty(),"durable pending before POST");
        if(posts==1){firstBody=body;firstKey=key;}else expect(firstBody==body && firstKey==key,"exact retry body/key");
        if(uncertain)return {.error=ClientApiError::TransportFailure};
        return {.value=SignedResourceResponse{.available=true,.document=sign(operation())}};};
    SignedClientDevicesRuntime runtime(config,floor,clock,fetch,mutate,[&]{return steady;},[]{return std::string(Operation);});
    auto state=runtime.execute({.audience=std::string(Actor)});expect(state.fresh && state.durable,"fresh network persisted");
    const auto deadline=state.freshnessDeadline;
    steady+=10s;
    state=runtime.execute({.audience=std::string(Actor)});expect(state.freshnessDeadline==deadline,"same 200 never extends lease");
    unavailable=true;expect(!runtime.execute({.audience=std::string(Actor)}).fresh,"404 withdraws actions");
    unavailable=false;notModified=true;expect(!runtime.execute({.audience=std::string(Actor)}).fresh,"304 cannot resurrect withdrawn capability");
    notModified=false;state=runtime.execute({.audience=std::string(Actor)});expect(state.fresh,"fresh full publication restores");
    auto command=ClientDeviceCommand{.action=ClientDeviceAction::Revoke,.audience=std::string(Actor),.target=std::string(Actor),
        .expectedVersion=1U,.deadline=steady+5s};
    expect(runtime.execute(command).apiError==ClientApiError::InvalidRequest && posts==0,"self revoke not substituted");
    command.target=Target;command.deadline=steady-1s;
    expect(runtime.execute(command).apiError==ClientApiError::InvalidRequest && posts==0,"queue deadline checked");
    command.deadline=steady+5s;storage->failSave=true;
    (void)runtime.execute(command);expect(posts==0,"storage failure blocks POST");storage->failSave=false;
    state=runtime.execute(command);expect(state.pending && posts==1,"uncertain request retained");
    const auto pendingBytes=storage->data;
    command.action=ClientDeviceAction::Rename;command.name="Other";(void)runtime.execute(command);expect(posts==1,"pending cannot be overwritten");
    SignedClientDevicesRuntime restarted(config,floor,clock,fetch,mutate,[&]{return steady;});
    state=restarted.loadCached(Actor);expect(state.pending && state.fresh,"protected pending survives reconstruction");
    uncertain=false;state=restarted.execute({.action=ClientDeviceAction::Retry,.audience=std::string(Actor),.deadline=steady+5s});
    expect(posts==2 && !state.pending && state.operation && state.operation->state==ClientDeviceOperationState::Accepted,"accepted receipt honest");
    storage->data=pendingBytes;
    state=restarted.execute({.action=ClientDeviceAction::DiscardPending,.audience=std::string(Actor),.target=std::string(Target),.deadline=steady+5s});
    expect(state.pending && posts==2,"wrong pending key cannot discard");
    state=restarted.execute({.action=ClientDeviceAction::DiscardPending,.audience=std::string(Actor),.target=std::string(Operation),.deadline=steady+5s});
    expect(!state.pending && !state.operation && posts==2,"explicit local discard never sends or claims remote undo");
    // A same-version response during clock rollback may shorten its lease,
    // but must never extend it or resurrect authority when the clock returns.
    const auto beforeRollback=state.freshnessDeadline;
    clock.time-=5s;
    state=restarted.execute({.audience=std::string(Actor)});
    expect(!state.fresh && state.freshnessDeadline && beforeRollback &&
        *state.freshnessDeadline<=*beforeRollback,"wall rollback cannot extend authority");
    clock.time+=5s;
    expect(!restarted.execute({.audience=std::string(Actor)}).fresh,"same version cannot resurrect shortened lease");
    steady+=100s;clock.time-=30s;expect(!restarted.execute({.audience=std::string(Actor)}).fresh,"wall rollback cannot extend monotonic authority");
    floor.records.clear();SignedClientDevicesRuntime missingFloor(config,floor,clock,fetch,mutate,[&]{return steady;});
    const auto advances=floor.advances;expect(!missingFloor.loadCached(Actor).fresh && floor.advances==advances,"cache never recreates missing floor");
}
void controllerTests(){
    Clock clock;auto steady=std::chrono::steady_clock::time_point{}+100s;int calls=0;ClientDeviceCommand submitted;
    ClientDevicesController controller({.steadyNow=[&]{return steady;},.wallNow=[&]{return clock.time;},
        .submit=[&](auto command){++calls;submitted=std::move(command);return true;}});
    ClientDevicesSnapshot value{.audience=std::string(Actor),.version=1U,.issuedAt=clock.time-1s,.expiresAt=clock.time+59s,
        .asOf=clock.time-1s,.deviceLimit=3U,.devices={{.id=std::string(Actor),.name="<b>self</b>",.canRename=true,.canRevoke=true},
            {.id=std::string(Target),.name="Other",.canRename=true,.canRevoke=true}}};
    const ClientDevicesResourceSnapshot snapshot{.value=value,.freshnessDeadline=steady+10s,.available=true,.fresh=true,.durable=true};
    controller.setSnapshot(snapshot,std::string(Actor));expect(controller.fresh(),"controller authority");
    expect(!controller.revoke(QString::fromLatin1(Actor.data(),36),true,controller.confirmationToken()) && calls==0,"UI self revoke");
    expect(!controller.revoke(QString::fromLatin1(Target.data(),36),false,controller.confirmationToken()) && calls==0,"explicit confirmation");
    expect(!controller.revoke(QString::fromLatin1(Target.data(),36),true,QStringLiteral("old-account:1")) && calls==0,"stale confirmation scope");
    expect(controller.rename(QString::fromLatin1(Target.data(),36),QStringLiteral("e\u0301")) && submitted.name=="\xc3\xa9","normalized body before queue");
    expect(submitted.deadline==snapshot.freshnessDeadline,"queue carries original expiry");
    controller.setSnapshot(snapshot,std::string(Actor));steady+=11s;
    expect(!controller.fresh() && !controller.rename(QString::fromLatin1(Target.data(),36),"Name"),"UI expiry");
    controller.setSnapshot(snapshot,std::string(Target));expect(controller.devices().empty() && !controller.fresh(),"cross audience hidden");
}
}
int main(int argc,char** argv){QCoreApplication app(argc,argv);try{contractTests();runtimeTests();controllerTests();
    std::cout<<"PASS client-devices: signed contracts, Unicode, durable exact retry, missing floor, leases, self-revoke and UI fences\n";return 0;
}catch(const std::exception& error){std::cerr<<"FAIL client-devices: "<<error.what()<<'\n';return 1;}}
