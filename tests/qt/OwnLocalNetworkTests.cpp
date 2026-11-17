#include "client/OwnLocalNetwork.h"
#include "client/ClientEncoding.h"
#include "client/LocalNetworkInvite.h"
#include "app/OwnLocalNetworkController.h"
#include "app/LocalNetworkController.h"
#include "profile/OpenSslCrypto.h"
#include "agent/windows/WindowsPrivateReceipt.h"

#include <QDateTime>
#include <QDir>
#include <QFile>
#include <QTemporaryDir>
#include <QSignalSpy>
#include <QtTest>
#include <nlohmann/json.hpp>
#include <openssl/evp.h>
#include <atomic>
#include <mutex>
#include <set>
#include <thread>

namespace {
using namespace devour;
using Json=nlohmann::json;
constexpr auto Deployment="11111111-1111-4111-8111-111111111111";
constexpr auto Device="22222222-2222-4222-8222-222222222222";
constexpr auto Key="33333333-3333-4333-8333-333333333333";
constexpr auto Network="44444444-4444-4444-8444-444444444444";
constexpr auto Other="55555555-5555-4555-8555-555555555555";
constexpr auto Challenge="66666666-6666-4666-8666-666666666666";
constexpr auto Request="77777777-7777-4777-8777-777777777777";
constexpr auto SecondNetwork="88888888-8888-4888-8888-888888888888";
client::OwnLocalNetworkBinding binding()
{
    client::OwnLocalNetworkBinding result;
    result.metadata={.deploymentId=Deployment,.entryCode="own",.controlIpv4="10.90.0.1",
        .endpointIpv4="192.0.2.20",.endpointPort=51820,.sourceIpv4="10.90.0.2"};
    result.metadata.serverPublicKey.fill(7U);result.metadata.peerPublicKey.fill(9U);
    result.selection={Deployment,"06a18d46-345e-4513-8e8d-868460e9185c",1U,Key};
    result.label="Synthetic desktop";return result;
}
Json metadata()
{
    const auto value=binding();
    return {{"schema",1},{"deployment_id",Deployment},{"entry_code","own"},{"control_ipv4","10.90.0.1"},
        {"control_port",8462},{"server_public_key",QByteArray(32,'\7').toBase64().toStdString()}};
}
Json roster(std::int64_t now,bool empty=false)
{
    auto result=metadata();result["device_id"]=Device;result["roster_expires_at"]=now+60;
    result["networks"]=Json::array();
    if (!empty) result["networks"].push_back({{"id",Network},{"name","Synthetic LAN"},{"entry_code","own"},{"owner_device_id",Device},
        {"members",Json::array({{{"device_id",Device},{"name","Mine"},{"online",true},{"available_on_entry",true},{"tunnel_addresses",{"10.90.0.2"}}},
            {{"device_id",Other},{"name","Other"},{"online",true},{"available_on_entry",true},{"tunnel_addresses",{"10.90.0.3"}}}})}});
    return result;
}
std::string invitation()
{
    client::LocalNetworkInvite value{Deployment,"own",Network,profile::SecretBytes(std::vector<std::uint8_t>(32U,8U))};
    return *client::renderLocalNetworkInviteKey(value);
}
struct State {
    std::int64_t now{QDateTime::currentSecsSinceEpoch()};
    std::vector<client::OwnLocalNetworkHttpRequest> calls;
    std::vector<std::uint8_t> privateKey;
    client::DevicePublicKey publicKey{};
    std::string deviceId;
    agent::LocalAgentTunnelRoute route{binding().selection,123U,{"10.90.0.2"},{}};
    bool proofAllowed{true},empty{false},metadataWrong{false},leaseWrong{false},failSave{false};
    std::optional<Json> fullRoster,mutationRoster;
    unsigned listStatus{200};
    std::optional<std::string> mutationError;
    bool breakFollowupRoute{false};
    int serverClockSkew{0};
    int saves{0},routeReads{0},operatorStages{0};
    std::atomic_bool wait{false},entered{false};
};
class FakeAgent final:public agent::ILocalAgentClient {
public:
    explicit FakeAgent(std::shared_ptr<State> state):state_(std::move(state)){}
    agent::LocalAgentCapabilities capabilities() override {return {};}
    agent::LocalAgentResult stageProfile(agent::StageProfileRequest) override {++state_->operatorStages;return {.error=agent::LocalAgentError::Rejected};}
    agent::LocalAgentTunnelRouteResult tunnelRoute() override {++state_->routeReads;return {.route=state_->route};}
private:std::shared_ptr<State> state_;
};
client::OwnLocalNetworkOptions options(const std::shared_ptr<State>& state)
{
    client::OwnLocalNetworkOptions result;
    result.agentFactory=[state] {return std::make_unique<FakeAgent>(state);};
    result.now=[state] {return state->now;};
    result.load=[state](const auto&) -> client::OwnLocalNetworkIdentityLoad {
        if (state->privateKey.empty()) return {.missing=true};
        return {.identity=client::OwnLocalNetworkIdentity{state->publicKey,profile::SecretBytes(state->privateKey),state->deviceId}};
    };
    result.save=[state](const auto&,const auto& identity) {
        ++state->saves;if (state->failSave) return false;
        state->publicKey=identity.publicKey;state->privateKey={identity.privateKey.bytes().begin(),identity.privateKey.bytes().end()};
        state->deviceId=identity.deviceId;return true;
    };
    result.routeProof=[state](const auto&,const auto&) {return state->proofAllowed;};
    result.send=[state](const auto&,const auto&,const client::OwnLocalNetworkHttpRequest& request,std::stop_token stop) {
        state->calls.push_back(request);state->entered=true;
        while (state->wait && !stop.stop_requested()) std::this_thread::yield();
        if (stop.stop_requested()) return client::OwnLocalNetworkHttpReply{};
        auto response=metadata();
        if (request.path=="/v1/self-hosted/challenge") {
            response["challenge_id"]=Challenge;response["nonce"]=std::string(43,'a');response["expires_at"]=state->now+state->serverClockSkew+60;
        } else if (request.path=="/v1/self-hosted/enroll") {
            response["device_id"]=Device;response["access_token"]=std::string(48,'s');response["access_expires_at"]=state->now+state->serverClockSkew+300;response["credential_generation"]=1;
        } else {
            const bool list=request.method=="GET" && request.path=="/v1/local-networks";
            if (!list && state->mutationError) return client::OwnLocalNetworkHttpReply{409,Json{{"code",*state->mutationError}}.dump()};
            if (list && state->listStatus!=200) return client::OwnLocalNetworkHttpReply{state->listStatus,"{}"};
            response=list ? state->fullRoster.value_or(roster(state->now+state->serverClockSkew,state->empty)) :
                state->mutationRoster.value_or(roster(state->now+state->serverClockSkew,state->empty));
            if (!list && state->breakFollowupRoute) state->route.selection.candidateId=Other;
        }
        if (state->metadataWrong) response["deployment_id"]=Other;
        if (state->leaseWrong && response.contains("roster_expires_at")) response["roster_expires_at"]=state->now+91;
        return client::OwnLocalNetworkHttpReply{200,response.dump()};
    };
    return result;
}
Json proofClaims(const std::string& jwt)
{
    const auto bytes=QByteArray::fromStdString(jwt).split('.');
    return Json::parse(QByteArray::fromBase64(bytes[1],QByteArray::Base64UrlEncoding).toStdString());
}
bool validSignature(const std::string& jwt,const client::DevicePublicKey& publicKey)
{
    const auto end=jwt.rfind('.');const auto raw=QByteArray::fromBase64(QByteArray::fromStdString(jwt.substr(end+1)),QByteArray::Base64UrlEncoding);
    auto* key=EVP_PKEY_new_raw_public_key(EVP_PKEY_ED25519,nullptr,publicKey.data(),publicKey.size());
    auto* context=EVP_MD_CTX_new();
    const bool result=key && context && EVP_DigestVerifyInit(context,nullptr,nullptr,nullptr,key)==1 &&
        EVP_DigestVerify(context,reinterpret_cast<const unsigned char*>(raw.data()),static_cast<std::size_t>(raw.size()),
            reinterpret_cast<const unsigned char*>(jwt.data()),end)==1;
    EVP_MD_CTX_free(context);EVP_PKEY_free(key);return result;
}
}

class OwnLocalNetworkTests final:public QObject {
    Q_OBJECT
private slots:
    void allNineCommandsUseOnlyOwnBoundRouteAndFreshProofs()
    {
        auto state=std::make_shared<State>();client::OwnLocalNetworkClient client(binding(),options(state));
        const std::array actions{client::LocalNetworkAction::Refresh,client::LocalNetworkAction::Create,client::LocalNetworkAction::Join,
            client::LocalNetworkAction::Leave,client::LocalNetworkAction::Kick,client::LocalNetworkAction::RotateInvite,client::LocalNetworkAction::Close,
            client::LocalNetworkAction::SetActive,client::LocalNetworkAction::Rename};
        std::set<std::string> jtis;
        for (const auto action:actions) {
            const auto previousCalls=state->calls.size();
            auto result=client.execute({.action=action,.networkId=Network,.entryCode="own",.name="Synthetic LAN",.invite=invitation(),.targetDeviceId=Other,.idempotencyKey=Request});
            QVERIFY(result.snapshot.succeeded());QCOMPARE(result.deviceId,std::string(Device));
            QCOMPARE(result.memberAddresses,std::vector<std::string>{"10.90.0.3"});
            const auto& call=state->calls[state->calls.size()-(action==client::LocalNetworkAction::Refresh?1U:2U)];const auto claims=proofClaims(call.proof);
            QCOMPARE(claims.at("htm").get<std::string>(),action==client::LocalNetworkAction::Refresh?std::string("GET"):std::string("POST"));
            QCOMPARE(claims.at("htu").get<std::string>(),"http://10.90.0.1:8462"+call.path);
            QVERIFY(claims.contains("ath"));QVERIFY(!claims.contains("nonce"));
            for (std::size_t index=previousCalls;index<state->calls.size();++index) {
                const auto& protectedCall=state->calls[index];if (!protectedCall.path.starts_with("/v1/local-networks")) continue;
                const auto protectedClaims=proofClaims(protectedCall.proof);
                QVERIFY(jtis.insert(protectedClaims.at("jti").get<std::string>()).second);QVERIFY(validSignature(protectedCall.proof,state->publicKey));
            }
            if (action!=client::LocalNetworkAction::Refresh) {
                QCOMPARE(state->calls.back().method,std::string("GET"));QCOMPARE(state->calls.back().path,std::string("/v1/local-networks"));
                QVERIFY(state->calls.back().idempotencyKey.empty());
            }
        }
        QCOMPARE(state->calls.size(),19U);QCOMPARE(state->saves,2);QCOMPARE(state->operatorStages,0);
        QVERIFY(state->calls[0].proof.empty());QVERIFY(!proofClaims(state->calls[1].proof).contains("ath"));
        QCOMPARE(proofClaims(state->calls[1].proof).at("nonce").get<std::string>(),std::string(43,'a'));
        QVERIFY(!Json::parse(state->calls[0].body).contains("private_key"));
    }
    void mutationRefreshPreservesAllSavedRoomsAndTransientInvite()
    {
        auto state=std::make_shared<State>();auto full=roster(state->now);
        auto second=full["networks"][0];second["id"]=SecondNetwork;second["name"]="Work";
        second["members"][1]["device_id"]=Request;second["members"][1]["tunnel_addresses"]=Json::array({"10.90.0.4"});
        full["networks"].push_back(second);state->fullRoster=full;
        state->mutationRoster=roster(state->now);(*state->mutationRoster)["invite"]=invitation();
        client::OwnLocalNetworkClient client(binding(),options(state));
        const auto result=client.execute({.action=client::LocalNetworkAction::RotateInvite,.networkId=Network});
        QVERIFY(result.snapshot.succeeded());QCOMPARE(result.snapshot.value->networks.size(),2U);
        QCOMPARE(result.snapshot.value->invite,invitation());
        const std::vector<std::string> expected{"10.90.0.3","10.90.0.4"};QCOMPARE(result.memberAddresses,expected);
        QCOMPARE(state->calls[state->calls.size()-2].method,std::string("POST"));QCOMPARE(state->calls.back().method,std::string("GET"));
        QVERIFY(state->calls[state->calls.size()-2].proof!=state->calls.back().proof);
    }
    void inactiveRoomsAndMembersAreNeverStagedAsDestinations()
    {
        auto state=std::make_shared<State>();auto full=roster(state->now);
        auto second=full["networks"][0];second["id"]=SecondNetwork;second["active"]=false;
        second["members"][1]["device_id"]=Request;second["members"][1]["tunnel_addresses"]=Json::array({"10.90.0.4"});
        full["networks"].push_back(second);full["networks"][0]["members"][1]["active"]=false;
        state->fullRoster=full;client::OwnLocalNetworkClient client(binding(),options(state));
        auto result=client.execute({});QVERIFY(result.snapshot.succeeded());QVERIFY(result.memberAddresses.empty());
        QCOMPARE(result.snapshot.value->networks.size(),2U);
        (*state->fullRoster)["networks"][0]["members"][1]["active"]=true;
        result=client.execute({});QVERIFY(result.snapshot.succeeded());QCOMPARE(result.memberAddresses,std::vector<std::string>{"10.90.0.3"});
        (*state->fullRoster)["networks"][0]["members"][0]["active"]=false;
        result=client.execute({});QVERIFY(result.snapshot.succeeded());QVERIFY(result.memberAddresses.empty());
    }
    void failedFullRosterCannotApplyPartialMutationOrItsInvitation()
    {
        auto state=std::make_shared<State>();state->listStatus=503;
        state->mutationRoster=roster(state->now);(*state->mutationRoster)["invite"]=invitation();
        client::OwnLocalNetworkClient client(binding(),options(state));
        const auto result=client.execute({.action=client::LocalNetworkAction::RotateInvite,.networkId=Network});
        QVERIFY(!result.snapshot.succeeded());QVERIFY(result.snapshot.value && result.snapshot.value->refreshRequired);
        QVERIFY(result.snapshot.value->networks.empty());QVERIFY(result.snapshot.value->invite.empty());QVERIFY(result.memberAddresses.empty());
        QCOMPARE(result.snapshot.error,client::ClientApiError::ServerUnavailable);
    }
    void appliedMutationKeepsAllRoomsAndBlocksReplayUntilCompleteRefresh()
    {
        auto state=std::make_shared<State>();auto full=roster(state->now);
        auto second=full["networks"][0];second["id"]=SecondNetwork;second["name"]="Work";
        full["networks"].push_back(second);state->fullRoster=full;
        app::OwnLocalNetworkController controller(options(state));
        QSignalSpy rosters(&controller,&app::OwnLocalNetworkController::rosterAuthenticated);
        controller.setSource(binding(),true);QTRY_COMPARE(rosters.size(),1);controller.routesApplied(true);
        QCOMPARE(controller.snapshot().value->networks.size(),2U);
        state->mutationRoster=roster(state->now);(*state->mutationRoster)["invite"]=invitation();state->listStatus=503;
        QVERIFY(controller.submit({.action=client::LocalNetworkAction::RotateInvite,.networkId=Network}));
        QTRY_VERIFY(!controller.busy());
        QVERIFY(controller.snapshot().value->refreshRequired);QCOMPARE(controller.snapshot().value->networks.size(),2U);
        QVERIFY(controller.snapshot().value->invite.empty());QCOMPARE(rosters.size(),1);
        const auto calls=state->calls.size();
        QVERIFY(!controller.submit({.action=client::LocalNetworkAction::RotateInvite,.networkId=Network}));QCOMPARE(state->calls.size(),calls);
        QVERIFY(controller.submit({}));QTRY_VERIFY(!controller.busy());QVERIFY(controller.snapshot().value->refreshRequired);
        QCOMPARE(controller.snapshot().value->networks.size(),2U);QCOMPARE(rosters.size(),1);
        state->listStatus=200;QVERIFY(controller.submit({}));QTRY_COMPARE(rosters.size(),2);
        QVERIFY(!controller.snapshot().value->refreshRequired);QCOMPARE(controller.snapshot().value->networks.size(),2U);
    }
    void ownQuotaAndRouteRefusalsHaveSpecificErrorCodes()
    {
        for (const auto& [code,expected]:std::vector<std::pair<std::string,client::ClientApiError>>{
            {"local_network_owned_room_limit",client::ClientApiError::LocalNetworkOwnedRoomLimit},
            {"local_network_saved_membership_limit",client::ClientApiError::LocalNetworkSavedMembershipLimit},
            {"local_network_route_limit",client::ClientApiError::LocalNetworkRouteLimit}}) {
            auto state=std::make_shared<State>();state->mutationError=code;
            client::OwnLocalNetworkClient client(binding(),options(state));
            const auto result=client.execute({.action=client::LocalNetworkAction::Create,.name="Extra"});
            QCOMPARE(result.snapshot.error,expected);QVERIFY(!result.snapshot.value);
            QCOMPARE(client::clientApiErrorCode(expected),std::string_view(code));
        }
    }
    void followupReadRechecksBoundRouteAndRejectsChangedAuthority()
    {
        auto state=std::make_shared<State>();state->breakFollowupRoute=true;
        client::OwnLocalNetworkClient client(binding(),options(state));
        auto result=client.execute({.action=client::LocalNetworkAction::Rename,.networkId=Network,.name="New name"});
        QVERIFY(!result.snapshot.succeeded());QCOMPARE(state->calls.size(),3U);
        auto wrong=std::make_shared<State>();wrong->fullRoster=roster(wrong->now);(*wrong->fullRoster)["deployment_id"]=Other;
        client::OwnLocalNetworkClient invalid(binding(),options(wrong));
        result=invalid.execute({.action=client::LocalNetworkAction::Rename,.networkId=Network,.name="New name"});
        QVERIFY(!result.snapshot.succeeded());QVERIFY(result.memberAddresses.empty());
    }
    void routeCapacityIncludesTheMandatoryControlAddress()
    {
        auto state=std::make_shared<State>();auto full=roster(state->now,true);
        for (unsigned roomIndex=0;roomIndex<3U;++roomIndex) {
            auto entry=roster(state->now)["networks"][0];
            entry["id"]=QStringLiteral("%1-1111-4111-8111-111111111111").arg(roomIndex+1,8,16,QChar('0')).toStdString();
            entry["members"]=Json::array({entry["members"][0]});
            const unsigned peers=roomIndex==2U?1U:15U;
            for (unsigned offset=0;offset<peers;++offset) {
                const auto number=roomIndex*15U+offset+10U;
                entry["members"].push_back({{"device_id",QStringLiteral("%1-1111-4111-8111-111111111111").arg(number,8,16,QChar('0')).toStdString()},
                    {"name","Synthetic peer"},{"online",false},{"available_on_entry",true},
                    {"tunnel_addresses",Json::array({"10.90.0."+std::to_string(number)})}});
            }
            full["networks"].push_back(entry);
        }
        state->fullRoster=full;client::OwnLocalNetworkClient client(binding(),options(state));
        auto result=client.execute({});QVERIFY(result.snapshot.succeeded());QCOMPARE(result.memberAddresses.size(),31U);
        auto extra=full["networks"][2]["members"][1];extra["device_id"]=Other;extra["tunnel_addresses"]=Json::array({"10.90.0.99"});
        (*state->fullRoster)["networks"][2]["members"].push_back(extra);
        result=client.execute({});QVERIFY(!result.snapshot.succeeded());QVERIFY(result.memberAddresses.empty());
    }
    void routeAndSourceMutationsNeverReachTransport()
    {
        const auto check=[](const std::function<void(State&)>& mutate) {
            auto state=std::make_shared<State>();mutate(*state);client::OwnLocalNetworkClient client(binding(),options(state));
            const auto result=client.execute({});return !result.snapshot.succeeded() && state->calls.empty();
        };
        QVERIFY(check([](auto& state){state.route.selection.profileId=Other;}));
        QVERIFY(check([](auto& state){state.route.selection.candidateId=Other;}));
        QVERIFY(check([](auto& state){++state.route.selection.manifestVersion;}));
        QVERIFY(check([](auto& state){state.route.sourceAddresses={"192.168.1.5"};}));
        QVERIFY(check([](auto& state){state.route.interfaceId=0;}));
        QVERIFY(check([](auto& state){state.proofAllowed=false;}));
    }
    void signingIdentityPersistsBeforeEnrollmentAndSurvivesRestart()
    {
        auto state=std::make_shared<State>();
        {client::OwnLocalNetworkClient client(binding(),options(state));QVERIFY(client.execute({}).snapshot.succeeded());}
        const auto pub=state->publicKey;const auto priv=state->privateKey;
        {client::OwnLocalNetworkClient client(binding(),options(state));QVERIFY(client.execute({}).snapshot.succeeded());}
        QCOMPARE(state->publicKey,pub);QCOMPARE(state->privateKey,priv);QCOMPARE(state->deviceId,std::string(Device));
        auto failed=std::make_shared<State>();failed->failSave=true;client::OwnLocalNetworkClient client(binding(),options(failed));
        QVERIFY(!client.execute({}).snapshot.succeeded());QVERIFY(failed->calls.empty());
    }
    void responseAuthorityAndExpiryAreMandatory()
    {
        auto state=std::make_shared<State>();client::OwnLocalNetworkClient client(binding(),options(state));
        QVERIFY(client.execute({}).snapshot.succeeded());
        state->metadataWrong=true;QVERIFY(!client.execute({}).snapshot.succeeded());state->metadataWrong=false;
        state->leaseWrong=true;QVERIFY(!client.execute({}).snapshot.succeeded());state->leaseWrong=false;
        state->empty=true;const auto empty=client.execute({.action=client::LocalNetworkAction::Close,.networkId=Network});
        QVERIFY(empty.snapshot.succeeded());QVERIFY(empty.memberAddresses.empty());
        auto wrong=binding();wrong.metadata.controlIpv4="entry.example";client::OwnLocalNetworkClient invalid(wrong,options(state));
        const auto calls=state->calls.size();QVERIFY(!invalid.execute({}).snapshot.succeeded());QCOMPARE(state->calls.size(),calls);
    }
    void sourceSwitchCancelsWorkerAndClearsInvitation()
    {
        auto state=std::make_shared<State>();state->wait=true;
        app::OwnLocalNetworkController controller(options(state));QSignalSpy rosters(&controller,&app::OwnLocalNetworkController::rosterAuthenticated);
        controller.setSource(binding(),true);QTRY_VERIFY(state->entered.load());
        controller.setSource(std::nullopt,false);state->wait=false;QTest::qWait(30);
        QCOMPARE(rosters.size(),0);QVERIFY(!controller.enabled());QVERIFY(!controller.snapshot().value);
    }
    void boundedServerClockSkewIsClampedToLocalLease()
    {
        auto state=std::make_shared<State>();state->serverClockSkew=2;
        client::OwnLocalNetworkClient client(binding(),options(state));const auto result=client.execute({});
        QVERIFY(result.snapshot.succeeded());QCOMPARE(result.rosterExpiresAt,state->now+60);
        auto invalid=std::make_shared<State>();invalid->serverClockSkew=31;
        client::OwnLocalNetworkClient rejected(binding(),options(invalid));QVERIFY(!rejected.execute({}).snapshot.succeeded());
    }
#if defined(_WIN32) || defined(WIN32)
    void productionDpapiIdentityPersistsAndCorruptionNeverReenrolls()
    {
        // The same Windows condition must be visible to both MSVC and moc;
        // CMake passes WIN32 to moc, which does not inherit MSVC's _WIN32.
        // Keep the native storage fixture under the resolved TEMP boundary.
        const auto temporaryRoot=agent::resolveWindowsKnownFolderStorageRoot(
            std::filesystem::temp_directory_path().lexically_normal().make_preferred());
        QVERIFY2(temporaryRoot.held,qPrintable(QStringLiteral("TEMP root refused: reason=%1 native=%2")
            .arg(temporaryRoot.refusalReason).arg(temporaryRoot.nativeError)));
        QTemporaryDir directory(QString::fromStdWString((temporaryRoot.path/"own-lan-dpapi-XXXXXX").wstring()));
        QVERIFY(directory.isValid());
        auto state=std::make_shared<State>();auto configured=options(state);
        configured.storageRoot=std::filesystem::path(directory.path().toStdWString()).make_preferred();configured.load={};configured.save={};
        const auto admitted=agent::admitWindowsStateStoragePath(configured.storageRoot);
        QVERIFY2(admitted.route==agent::WindowsStateStorageRoute::CurrentUser && admitted.held,
            qPrintable(QStringLiteral("Own fixture storage refused: reason=%1 native=%2")
                .arg(admitted.refusalReason).arg(admitted.nativeError)));
        std::string signingKey;
        {
            client::OwnLocalNetworkClient first(binding(),configured);
            const auto firstResult=first.execute({});
            const auto peerName=QString::fromStdString(client::base64UrlEncode(binding().metadata.peerPublicKey));
            const auto relative=QString::fromLatin1(Deployment)+QStringLiteral("/")+peerName;
            const auto deploymentAdmission=agent::admitWindowsStateStoragePath(
                configured.storageRoot/Deployment);
            QVERIFY2(firstResult.snapshot.succeeded(),qPrintable(QStringLiteral(
                "First native own enrollment failed: error=%1 calls=%2 lock=%3 record=%4 routeReads=%5 deploymentRoute=%6 refusal=%7 native=%8")
                .arg(static_cast<unsigned>(firstResult.snapshot.error)).arg(state->calls.size())
                .arg(QFile::exists(directory.filePath(relative+QStringLiteral(".lock"))))
                .arg(QFile::exists(directory.filePath(relative+QStringLiteral(".dpapi"))))
                .arg(state->routeReads).arg(static_cast<unsigned>(deploymentAdmission.route))
                .arg(deploymentAdmission.refusalReason).arg(deploymentAdmission.nativeError)));
            signingKey=Json::parse(state->calls[0].body).at("signing_jwk_x").get<std::string>();
            const auto count=state->calls.size();client::OwnLocalNetworkClient concurrent(binding(),configured);
            QVERIFY(!concurrent.execute({}).snapshot.succeeded());QCOMPARE(state->calls.size(),count);
        }
        state->calls.clear();
        {client::OwnLocalNetworkClient restarted(binding(),configured);
            const auto restartedResult=restarted.execute({});
            QVERIFY2(restartedResult.snapshot.succeeded(),qPrintable(QStringLiteral("Native own restart failed: error=%1 calls=%2 routeReads=%3")
                .arg(static_cast<unsigned>(restartedResult.snapshot.error)).arg(state->calls.size()).arg(state->routeReads)));
            QCOMPARE(Json::parse(state->calls[0].body).at("signing_jwk_x").get<std::string>(),signingKey);}
        const auto peer=QString::fromStdString(client::base64UrlEncode(binding().metadata.peerPublicKey));
        QFile protectedFile(directory.filePath(QString::fromLatin1(Deployment)+QStringLiteral("/")+peer+QStringLiteral(".dpapi")));
        QVERIFY(protectedFile.open(QIODevice::ReadOnly));const auto ciphertext=protectedFile.readAll();protectedFile.close();
        QVERIFY(!ciphertext.isEmpty());QVERIFY(!ciphertext.contains(QByteArray(48,'s')));
        QVERIFY(protectedFile.open(QIODevice::WriteOnly|QIODevice::Truncate));QCOMPARE(protectedFile.write("synthetic-corrupt"),17LL);protectedFile.close();
        state->calls.clear();client::OwnLocalNetworkClient corrupted(binding(),configured);
        QVERIFY(!corrupted.execute({}).snapshot.succeeded());QVERIFY(state->calls.empty());
        QVERIFY(protectedFile.open(QIODevice::ReadOnly));QCOMPARE(protectedFile.readAll(),QByteArray("synthetic-corrupt"));
    }
#endif
    void rosterLeaseExpiresAndWithdrawsExactRoutes()
    {
        auto state=std::make_shared<State>();app::OwnLocalNetworkController controller(options(state));
        QSignalSpy rosters(&controller,&app::OwnLocalNetworkController::rosterAuthenticated);
        controller.setSource(binding(),true);QTRY_COMPARE(rosters.size(),1);
        QVERIFY(controller.routesPending());controller.routesApplied(true);QVERIFY(controller.enabled());
        state->now+=61;QTRY_COMPARE(rosters.size(),2);QVERIFY(controller.expired());
        QVERIFY(rosters[1][2].toStringList().isEmpty());QCOMPARE(rosters[1][3].toLongLong(),0LL);
        controller.routesApplied(true);QVERIFY(controller.expired());
    }
};
QTEST_GUILESS_MAIN(OwnLocalNetworkTests)
#include "OwnLocalNetworkTests.moc"
