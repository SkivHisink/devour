#include "client/LocalNetworkApi.h"
#include <nlohmann/json.hpp>
#include <iostream>
#include <stdexcept>
namespace {
using namespace devour::client;
using Json=nlohmann::json;
constexpr auto Owner="11111111-1111-4111-8111-111111111111";
constexpr auto Network="22222222-2222-4222-8222-222222222222";
static_assert(static_cast<int>(LocalNetworkAction::Refresh)==0);
static_assert(static_cast<int>(LocalNetworkAction::Close)==6);
static_assert(static_cast<int>(LocalNetworkAction::SetActive)==7);
static_assert(static_cast<int>(LocalNetworkAction::Rename)==8);
void expect(bool value,const char* message) { if (!value) throw std::runtime_error(message); }
Json roster() {
    return {{"schema",1},{"networks",Json::array({{{"id",Network},{"name","Family"},{"entry_code","entry-a"},{"owner_device_id",Owner},
        {"members",Json::array({{{"device_id",Owner},{"name","Computer"},{"online",false},{"available_on_entry",true},{"tunnel_addresses",{"10.90.0.11","10.90.1.11"}}}})}}})}};
}
}
int main() {
    try {
        auto valid=roster(); auto parsed=parseLocalNetworksDocument(valid.dump());
        expect(parsed && parsed->available && parsed->networks.size()==1U,"roster accepted");
        expect(parsed->networks[0].members[0].availableOnEntry && !parsed->networks[0].members[0].online,"provisioning never implies online");
        expect(parsed->networks[0].members[0].tunnelAddresses.size()==2U,"both protocol addresses retained");
        expect(parsed->networks[0].active && parsed->networks[0].members[0].active,"legacy memberships stay active");
        expect(!parsed->limitsKnown && !parsed->ownedRoomLimit && !parsed->savedMembershipLimit &&
            !parsed->tariffExempt,"old server does not invent known tariff limits");
        expect(!parsed->activationSupported && !parsed->renameSupported,
            "old schema1 roster never confirms new operations");
        auto operations=valid;
        operations["supported_actions"]={"activation","future-action"};
        auto negotiated=parseLocalNetworksDocument(operations.dump());
        expect(negotiated && negotiated->activationSupported && !negotiated->renameSupported && !negotiated->limitsKnown,
            "activation negotiates independently of rename and limits");
        operations["supported_actions"]={"rename"};
        negotiated=parseLocalNetworksDocument(operations.dump());
        expect(negotiated && !negotiated->activationSupported && negotiated->renameSupported,
            "rename support never implies activation support");
        operations["supported_actions"]=Json::array();
        negotiated=parseLocalNetworksDocument(operations.dump());
        expect(negotiated && !negotiated->activationSupported && !negotiated->renameSupported,
            "empty supported_actions withdraws optional operations");
        for (const auto& invalid:Json::array({nullptr,true,"activation",Json::array({1}),
            Json::array({"activation","activation"}),Json::array({"Rename"}),Json::array({""}),
            Json::array({std::string(33U,'a')})})) {
            operations["supported_actions"]=invalid;
            expect(!parseLocalNetworksDocument(operations.dump()),"invalid operation negotiation rejected");
        }
        operations["supported_actions"]=Json::array();
        for (int i=0;i<33;++i) operations["supported_actions"].push_back("action-"+std::to_string(i));
        expect(!parseLocalNetworksDocument(operations.dump()),"operation offer remains bounded");
        expect(!parsed->networks[0].members[0].onlineKnown,"provisioned legacy peer has unknown online status");
        expect(parseLocalNetworksDocument("{\"schema\":1,\"networks\":[]}").has_value(),"empty membership accepted");
        auto metadata=valid;
        metadata["limits"]={{"owned_room_limit",3},{"saved_membership_limit",5},{"tariff_exempt",false}};
        metadata["usage"]={{"owned_rooms",2},{"saved_memberships",4}};
        metadata["networks"][0]["active"]=false;
        metadata["networks"][0]["members"][0]["active"]=false;
        metadata["networks"][0]["members"][0]["online_known"]=true;
        auto modern=parseLocalNetworksDocument(metadata.dump());
        expect(modern && modern->limitsKnown && modern->ownedRoomLimit==3 && modern->savedMembershipLimit==5 &&
            modern->ownedRooms==2 && modern->savedMemberships==4 && !modern->tariffExempt,"tariff caps and global usage retained");
        expect(!modern->activationSupported && !modern->renameSupported,"quota metadata never grants new operations");
        metadata["supported_actions"]={"activation","rename"};
        modern=parseLocalNetworksDocument(metadata.dump());
        expect(modern && modern->activationSupported && modern->renameSupported,"both explicitly offered operations retained");
        expect(!modern->networks[0].active && !modern->networks[0].members[0].active &&
            modern->networks[0].members[0].onlineKnown,"explicit activation and online knowledge retained");
        auto exempt=metadata;
        exempt["limits"]={{"owned_room_limit",nullptr},{"saved_membership_limit",nullptr},{"tariff_exempt",true}};
        auto parsedExempt=parseLocalNetworksDocument(exempt.dump());
        expect(parsedExempt && parsedExempt->limitsKnown && parsedExempt->tariffExempt &&
            !parsedExempt->ownedRoomLimit && !parsedExempt->savedMembershipLimit,"self-hosted metadata can declare tariff exemption");
        exempt["limits"]["tariff_exempt"]=false;
        auto unspecified=parseLocalNetworksDocument(exempt.dump());
        expect(unspecified && unspecified->limitsKnown && !unspecified->tariffExempt &&
            !unspecified->ownedRoomLimit,"unspecified cap does not become tariff exemption");
        for (const auto boundary:{0,128}) {
            auto item=metadata; item["limits"]["owned_room_limit"]=boundary; item["limits"]["saved_membership_limit"]=boundary;
            expect(parseLocalNetworksDocument(item.dump()).has_value(),"zero and maximum caps accepted");
        }
        for (const auto boundary:{0,4096}) {
            auto item=metadata; item["usage"]["owned_rooms"]=boundary; item["usage"]["saved_memberships"]=boundary;
            expect(parseLocalNetworksDocument(item.dump()).has_value(),"usage boundary accepted without truncation");
        }
        for (const auto* key:{"owned_room_limit","saved_membership_limit"}) {
            for (const auto& invalid:Json::array({-1,129,1.5,"3",true,9999999999999LL})) {
                auto item=metadata; item["limits"][key]=invalid;
                expect(!parseLocalNetworksDocument(item.dump()),"out-of-range or mistyped cap rejected");
            }
        }
        for (const auto* key:{"owned_rooms","saved_memberships"}) {
            for (const auto& invalid:Json::array({-1,4097,1.5,"3",true,nullptr,9999999999999LL})) {
                auto item=metadata; item["usage"][key]=invalid;
                expect(!parseLocalNetworksDocument(item.dump()),"out-of-range or mistyped usage rejected");
            }
        }
        for (const auto& invalid:Json::array({nullptr,1,"true"})) {
            auto item=metadata; item["limits"]["tariff_exempt"]=invalid;
            expect(!parseLocalNetworksDocument(item.dump()),"tariff exemption must be explicit boolean");
            item=metadata; item["networks"][0]["active"]=invalid;
            expect(!parseLocalNetworksDocument(item.dump()),"room activation must be boolean");
            item=metadata; item["networks"][0]["members"][0]["active"]=invalid;
            expect(!parseLocalNetworksDocument(item.dump()),"member activation must be boolean");
            item=metadata; item["networks"][0]["members"][0]["online_known"]=invalid;
            expect(!parseLocalNetworksDocument(item.dump()),"online proof knowledge must be boolean");
        }
        for (const auto* key:{"limits","usage"}) {
            auto item=metadata; item.erase(key);
            expect(!parseLocalNetworksDocument(item.dump()),"partial quota metadata rejected");
            item=metadata; item[key]=nullptr;
            expect(!parseLocalNetworksDocument(item.dump()),"null quota metadata object rejected");
        }
        auto missingField=metadata; missingField["limits"].erase("owned_room_limit");
        expect(!parseLocalNetworksDocument(missingField.dump()),"missing cap inside announced metadata rejected");
        expect(!parseLocalNetworksDocument("{\"schema\":1,\"networks\":[],\"limits\":{\"owned_room_limit\":1,\"owned_room_limit\":2,\"saved_membership_limit\":3,\"tariff_exempt\":false},\"usage\":{\"owned_rooms\":0,\"saved_memberships\":0}}"),"duplicate nested quota authority rejected");
        for (const auto* address:{"127.0.0.1","0.0.0.0","224.0.0.1","10.90.0.11/32","10.090.0.11","10.90.0.999","10.90.0.11 extra","10.1.2","::1"}) {
            auto item=valid; item["networks"][0]["members"][0]["tunnel_addresses"][0]=address;
            expect(!parseLocalNetworksDocument(item.dump()),"unsafe or noncanonical address rejected");
        }
        auto duplicate=valid; duplicate["networks"].push_back(duplicate["networks"][0]);
        expect(!parseLocalNetworksDocument(duplicate.dump()),"duplicate network rejected");
        duplicate=valid; duplicate["networks"][0]["members"].push_back(duplicate["networks"][0]["members"][0]);
        expect(!parseLocalNetworksDocument(duplicate.dump()),"duplicate member rejected");
        duplicate=valid; duplicate["networks"][0]["members"][0]["tunnel_addresses"][1]="10.90.0.11";
        expect(!parseLocalNetworksDocument(duplicate.dump()),"duplicate address rejected");
        expect(!parseLocalNetworksDocument("{\"schema\":1,\"schema\":1,\"networks\":[]}"),"duplicate JSON key rejected");
        for (auto mutate:{0,1,2,3,4}) {
            auto item=valid;
            if (mutate==0) item["schema"]=2;
            if (mutate==1) item["networks"][0]["owner_device_id"]="33333333-3333-4333-8333-333333333333";
            if (mutate==2) item["networks"][0]["entry_code"]="http://bad";
            if (mutate==3) item["networks"][0]["name"]="bad\nname";
            if (mutate==4) item["networks"][0]["members"][0]["online"]="yes";
            expect(!parseLocalNetworksDocument(item.dump()),"invalid roster rejected");
        }
        const std::string invitation="RBLN1.11111111-1111-4111-8111-111111111111.entry-a.22222222-2222-4222-8222-222222222222.AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8";
        valid["invite"]=invitation; expect(parseLocalNetworksDocument(valid.dump()).has_value(),"bound invitation accepted");
        valid["networks"]=Json::array(); expect(!parseLocalNetworksDocument(valid.dump()),"unbound invitation rejected");
        expect(localNetworkRequestPath({})=="/v1/local-networks","GET path");
        expect(!localNetworkRequestPath({.action=LocalNetworkAction::Close,.networkId="../devices"}),"path injection rejected");
        expect(localNetworkRequestPath({.action=LocalNetworkAction::Kick,.networkId=Network})==std::string("/v1/local-networks/")+Network+"/kick","exact mutation path");
        expect(localNetworkRequestPath({.action=LocalNetworkAction::SetActive,.networkId=Network})==std::string("/v1/local-networks/")+Network+"/activation","exact activation path");
        expect(localNetworkRequestPath({.action=LocalNetworkAction::Rename,.networkId=Network})==std::string("/v1/local-networks/")+Network+"/rename","exact rename path");
        expect(!localNetworkRequestPath({.action=LocalNetworkAction::SetActive,.networkId="../close"}),"activation path rejects invalid identity");
        expect(!localNetworkRequestPath({.action=static_cast<LocalNetworkAction>(99)}),"unrecognized appended actions stay rejected");
        const auto deactivate=localNetworkRequestBody({.action=LocalNetworkAction::SetActive,.networkId=Network,.active=false});
        expect(deactivate && Json::parse(*deactivate)==Json{{"active",false}},"deactivation is an explicit false boolean");
        const auto activate=localNetworkRequestBody({.action=LocalNetworkAction::SetActive,.networkId=Network});
        expect(activate && Json::parse(*activate)==Json{{"active",true}},"activation defaults to true");
        const auto rename=localNetworkRequestBody({.action=LocalNetworkAction::Rename,.networkId=Network,.name="Work \"LAN\""});
        expect(rename && Json::parse(*rename)==Json{{"name","Work \"LAN\""}},"rename escapes owner text");
        expect(!localNetworkRequestBody({.action=LocalNetworkAction::Rename,.networkId=Network,.name=""}),"empty rename rejected before transport");
        expect(!localNetworkRequestBody({.action=LocalNetworkAction::Rename,.networkId=Network,.name="bad\nname"}),"control character rename rejected before transport");
        expect(!localNetworkRequestBody({.action=LocalNetworkAction::Create,.entryCode="entry-a",.name=""}),"empty network name rejected");
        expect(!localNetworkRequestBody({.action=LocalNetworkAction::Join,.invite="bad"}),"invalid invite rejected before transport");
        const auto join=localNetworkRequestBody({.action=LocalNetworkAction::Join,.invite="devour://local-network/join?invite="+invitation});
        expect(join && Json::parse(*join)["invite"]==invitation,"QR payload normalized to special key");
        const auto create=localNetworkRequestBody({.action=LocalNetworkAction::Create,.entryCode="entry-a",.name="Family \"VPN\""});
        expect(create && Json::parse(*create)["name"]=="Family \"VPN\"","body escapes owner text");
        std::cout<<"PASS: local network API contracts and adversarial bounds\n"; return 0;
    } catch (const std::exception& error) { std::cerr<<error.what()<<'\n'; return 1; }
}
