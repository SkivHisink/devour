#include "RuntimeOwnerLeaseTestFixture.h"
#include "client_runtime/RuntimeStorageOwnership.h"
#include "client/OwnLocalNetwork.h"
#include "profile/ManifestCache.h"
#include <QByteArray>
#include <QTemporaryDir>
#include <nlohmann/json.hpp>
#include <filesystem>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

namespace {
using namespace devour;
using namespace runtime_test;
using Json=nlohmann::json;
constexpr auto ProfileId="11111111-1111-4111-8111-111111111111";
constexpr auto DeviceId="22222222-2222-4222-8222-222222222222";
constexpr auto KeyId="33333333-3333-4333-8333-333333333333";
constexpr auto ChallengeId="66666666-6666-4666-8666-666666666666";
class AuxiliaryComposition final:public RuntimeComposition {};

template<typename Check>
void withStorageWriter(const std::filesystem::path& root,Check check)
{
    auto slot=std::make_shared<Slot>();Provider provider(slot);
    std::shared_ptr<RuntimeStorageOwnership> writer;
    auto owner=RuntimeFactoryHost::create(provider,[&](const RuntimeMutationTicket& ticket) {
        RuntimeStorageIdentity identity;
        identity.sid=identity.processSid="S-1-5-21-100-200-300-1001";
        identity.logonId=17U;identity.sessionId=1U;identity.rootDirectory=root;
        identity.held=std::make_shared<int>(1);
        writer=RuntimeStorageOwnership::create(ticket,std::move(identity)).ownership;
        return std::make_unique<AuxiliaryComposition>();
    });
    expect(owner.host && writer,"auxiliary storage owner did not pass actual A3 admission");
    check(writer);
}
void manifestCacheEffectsFollowOwnerAdmission()
{
    QTemporaryDir temporary;expect(temporary.isValid(),"auxiliary cache temporary root unavailable");
    const auto root=std::filesystem::path(temporary.path().toStdWString()).make_preferred();
    withStorageWriter(root,[&](const auto& writer) {
        profile::FileManifestCache cache(root/"cache",1024U,writer->admission(RuntimeStorageFamily::Floors));
        expect(cache.store(ProfileId,"synthetic-initial")==profile::ManifestCacheError::None &&
            cache.load(ProfileId).document=="synthetic-initial",
            "owner admission did not execute and retain concrete manifest cache write");
        expect(cache.remove(ProfileId)==profile::ManifestCacheError::None &&
            cache.load(ProfileId).error==profile::ManifestCacheError::NotFound,
            "owner admission did not execute concrete manifest cache removal");
        expect(cache.store(ProfileId,"synthetic-preserved")==profile::ManifestCacheError::None,
            "manifest cache could not restore synthetic sentinel");
        writer->freezeForMaintenance();
        expect(cache.store(ProfileId,"forbidden-replacement")==profile::ManifestCacheError::WriteAdmissionDenied,
            "frozen owner allowed manifest cache replacement");
        expect(cache.remove(ProfileId)==profile::ManifestCacheError::WriteAdmissionDenied,
            "frozen owner allowed manifest cache removal");
        const auto preserved=cache.load(ProfileId);
        expect(preserved.loaded() && preserved.document=="synthetic-preserved",
            "denied cache mutation changed existing file bytes");
        expect(writer->lastError()==RuntimeStorageError::MaintenanceFrozen,
            "cache denial lost typed runtime maintenance refusal");
        const auto absent=root/"denied-cache";
        profile::FileManifestCache denied(absent,1024U,writer->admission(RuntimeStorageFamily::Floors));
        expect(denied.store(ProfileId,"forbidden-create")==profile::ManifestCacheError::WriteAdmissionDenied &&
            !std::filesystem::exists(absent),"denied cache write created directories or a file");
    });
    const auto inertRoot=root/"uninvoked-cache";
    profile::FileManifestCache uninvoked(inertRoot,1024U,[](const auto&) {return true;});
    expect(uninvoked.store(ProfileId,"forbidden-create")==profile::ManifestCacheError::WriteAdmissionDenied &&
        !std::filesystem::exists(inertRoot),"uninvoked admission was treated as successful cache write");
}
client::OwnLocalNetworkBinding roomBinding()
{
    client::OwnLocalNetworkBinding value;
    value.metadata={.deploymentId=ProfileId,.entryCode="own",.controlIpv4="10.90.0.1",
        .endpointIpv4="192.0.2.20",.endpointPort=51820U,.sourceIpv4="10.90.0.2"};
    value.metadata.serverPublicKey.fill(7U);value.metadata.peerPublicKey.fill(9U);
    value.selection={ProfileId,"06a18d46-345e-5513-8e8d-868460e9185c",1U,KeyId};
    value.label="Synthetic A7 room";return value;
}
Json roomMetadata()
{
    return {{"schema",1},{"deployment_id",ProfileId},{"entry_code","own"},
        {"control_ipv4","10.90.0.1"},{"control_port",8462},
        {"server_public_key",QByteArray(32,'\7').toBase64().toStdString()}};
}
struct RoomState {
    static constexpr std::int64_t Now=1800000000;
    unsigned loads{},saves{},sends{},routeReads{};
    bool inStorage{};
    std::vector<std::string> savedDeviceIds;
    std::function<void()> beforeEnrollmentReply;
};
class InProcessRoomAgent final:public agent::ILocalAgentClient {
public:
    explicit InProcessRoomAgent(std::shared_ptr<RoomState> state):state_(std::move(state)) {}
    agent::LocalAgentCapabilities capabilities() override {return {};}
    agent::LocalAgentResult stageProfile(agent::StageProfileRequest) override
    {return {.error=agent::LocalAgentError::Rejected};}
    agent::LocalAgentTunnelRouteResult tunnelRoute() override {
        expect(!state_->inStorage,"room agent request ran inside storage admission");++state_->routeReads;
        return {.route=agent::LocalAgentTunnelRoute{roomBinding().selection,123U,{"10.90.0.2"},{}}};
    }
private:std::shared_ptr<RoomState> state_;
};
client::OwnLocalNetworkOptions roomOptions(const std::shared_ptr<RoomState>& state,
    const std::shared_ptr<RuntimeStorageOwnership>& writer)
{
    client::OwnLocalNetworkOptions options;
    options.now=[] {return RoomState::Now;};
    options.load=[state](const auto&)->client::OwnLocalNetworkIdentityLoad {
        expect(!state->inStorage,"room load ran inside write admission");++state->loads;return {.missing=true};
    };
    options.save=[state](const auto&,const auto& identity) {
        expect(state->inStorage,"room save escaped concrete runtime write admission");
        ++state->saves;state->savedDeviceIds.push_back(identity.deviceId);return true;
    };
    options.agentFactory=[state] {return std::make_unique<InProcessRoomAgent>(state);};
    options.routeProof=[state](const auto&,const auto&) {
        expect(!state->inStorage,"room route proof ran inside storage admission");return true;
    };
    options.send=[state](const auto&,const auto&,const client::OwnLocalNetworkHttpRequest& request,std::stop_token) {
        expect(!state->inStorage,"room transport callback ran inside storage admission");++state->sends;
        auto response=roomMetadata();
        if(request.path=="/v1/self-hosted/challenge") {
            response["challenge_id"]=ChallengeId;response["nonce"]=std::string(43U,'a');
            response["expires_at"]=RoomState::Now+60;
        } else if(request.path=="/v1/self-hosted/enroll") {
            response["device_id"]=DeviceId;response["access_token"]=std::string(48U,'s');
            response["access_expires_at"]=RoomState::Now+300;response["credential_generation"]=1;
            if(state->beforeEnrollmentReply) state->beforeEnrollmentReply();
        } else {
            expect(request.method=="GET" && request.path=="/v1/local-networks","unexpected auxiliary room request");
            response["device_id"]=DeviceId;response["roster_expires_at"]=RoomState::Now+60;
            response["networks"]=Json::array();
        }
        return client::OwnLocalNetworkHttpReply{200U,response.dump()};
    };
    const auto admission=writer->admission(RuntimeStorageFamily::Room);
    options.storageMutationAdmission=[state,admission](const auto& mutation) {
        return admission([&] {
            expect(!state->inStorage,"room storage admission unexpectedly nested");state->inStorage=true;
            try {mutation();}catch(...) {state->inStorage=false;throw;}
            state->inStorage=false;
        });
    };
    return options;
}
void roomRefusalPreventsNativeLockAndInjectedSaves()
{
    QTemporaryDir temporary;expect(temporary.isValid(),"auxiliary room denial temporary root unavailable");
    const auto root=std::filesystem::path(temporary.path().toStdWString()).make_preferred();
    withStorageWriter(root,[&](const auto& writer) {
        writer->freezeForMaintenance();
        auto nativeState=std::make_shared<RoomState>();auto nativeOptions=roomOptions(nativeState,writer);
        const auto nativeRoot=root/"never-created-native-room";nativeOptions.storageRoot=nativeRoot;
        client::OwnLocalNetworkClient nativeRoom(roomBinding(),std::move(nativeOptions));
        const auto lockDenied=nativeRoom.execute({});
        expect(lockDenied.storageError==client::OwnLocalNetworkStorageError::WriteAdmissionDenied &&
            lockDenied.snapshot.error==client::ClientApiError::Unauthorized,"room lock denial lost typed storage refusal");
        expect(!std::filesystem::exists(nativeRoot) && nativeState->loads==0U && nativeState->saves==0U &&
            nativeState->sends==0U && nativeState->routeReads==0U,
            "denied room lock created paths or reached load/save/transport");
        auto state=std::make_shared<RoomState>();
        client::OwnLocalNetworkClient room(roomBinding(),roomOptions(state,writer));const auto saveDenied=room.execute({});
        expect(saveDenied.storageError==client::OwnLocalNetworkStorageError::WriteAdmissionDenied &&
            saveDenied.snapshot.error==client::ClientApiError::Unauthorized && state->loads==1U &&
            state->saves==0U && state->sends==0U && state->routeReads==0U,
            "denied injected room save produced effects or lost typed refusal");
        expect(writer->lastError()==RuntimeStorageError::MaintenanceFrozen,"room denial lost maintenance classification");
    });
}
void roomSavesAreAdmittedAndLateFreezeDeniesCompletion()
{
    QTemporaryDir temporary;expect(temporary.isValid(),"auxiliary room enrollment temporary root unavailable");
    const auto root=std::filesystem::path(temporary.path().toStdWString()).make_preferred();
    withStorageWriter(root,[&](const auto& writer) {
        auto state=std::make_shared<RoomState>();
        client::OwnLocalNetworkClient room(roomBinding(),roomOptions(state,writer));const auto result=room.execute({});
        expect(result.snapshot.succeeded() && result.storageError==client::OwnLocalNetworkStorageError::None &&
            state->loads==1U && state->saves==2U && state->sends==3U && state->routeReads==3U &&
            state->savedDeviceIds==std::vector<std::string>{"",DeviceId},
            "room enrollment did not keep both synthetic saves inside runtime admission");
    });
    withStorageWriter(root,[&](const auto& writer) {
        auto state=std::make_shared<RoomState>();state->beforeEnrollmentReply=[writer] {writer->freezeForMaintenance();};
        client::OwnLocalNetworkClient room(roomBinding(),roomOptions(state,writer));const auto result=room.execute({});
        expect(result.storageError==client::OwnLocalNetworkStorageError::WriteAdmissionDenied &&
            result.snapshot.error==client::ClientApiError::Unauthorized && state->loads==1U &&
            state->saves==1U && state->sends==2U && state->routeReads==2U &&
            state->savedDeviceIds==std::vector<std::string>{""},
            "maintenance freeze failed to deny late identity save before roster work");
        expect(writer->lastError()==RuntimeStorageError::MaintenanceFrozen,"late room denial lost maintenance state");
    });
}
}

void runRuntimeStorageAuxiliaryTests()
{
    manifestCacheEffectsFollowOwnerAdmission();
    roomRefusalPreventsNativeLockAndInjectedSaves();
    roomSavesAreAdmittedAndLateFreezeDeniesCompletion();
}
