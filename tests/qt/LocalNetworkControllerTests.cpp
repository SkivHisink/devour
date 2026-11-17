#include "app/LocalNetworkController.h"
#include "client/LocalNetworkInvite.h"
#include <QCoreApplication>
#include <QVariantMap>
#include <iostream>
#include <stdexcept>
namespace {
using namespace devour;
constexpr auto Owner="11111111-1111-4111-8111-111111111111";
constexpr auto Network="22222222-2222-4222-8222-222222222222";
constexpr auto Member="33333333-3333-4333-8333-333333333333";
constexpr auto AnotherNetwork="44444444-4444-4444-8444-444444444444";
void expect(bool value,const char* message) { if (!value) throw std::runtime_error(message); }
}
int main(int argc,char** argv) {
    QCoreApplication application(argc,argv);
    try {
        std::vector<client::LocalNetworkCommand> calls;
        app::LocalNetworkController controller([&](auto command) { calls.push_back(std::move(command)); return true; });
        expect(!controller.refresh(),"unconfigured source cannot issue operator requests");
        expect(!controller.offered() && controller.message().isEmpty(),"unconfigured source neither offers rooms nor repeats page warning");
        controller.setSnapshot({},Owner,false,true);
        expect(controller.available() && !controller.offered(),"optimistic availability must not confirm a room capability");
        controller.setSnapshot({.error=client::ClientApiError::TransportFailure},Owner,false,true);
        expect(!controller.offered(),"failed first refresh must not reveal create or join");
        client::LocalNetworks roster{.available=true,.networks={{.id=Network,.name="Family",.entryCode="entry-a",.ownerDeviceId=Owner,
            .members={{.deviceId=Owner,.name="Mine",.tunnelAddresses={"10.90.0.11"},.availableOnEntry=true}}}},.invite="transient-test"};
        controller.setSnapshot({.value=roster},Owner,false,true);
        expect(controller.offered(),"received available snapshot confirms room capability");
        expect(controller.networks().size()==1 && controller.networks()[0].toMap()["owner"].toBool(),"owner roster exposed");
        expect(controller.invite()=="transient-test","explicit returned invitation displayed");
        expect(!controller.leaveNetwork(Network),"owner must close");
        expect(controller.rotateInvite(Network) && calls.size()==1U,"owner rotates");
        expect(calls.back().audience==Owner && !calls.back().idempotencyKey.empty(),"device audience and idempotency bound");
        expect(!controller.refresh(),"serial request while busy rejected");
        controller.setSnapshot({.value=roster},Owner,false,true);
        expect(!controller.joinNetwork("invalid") && calls.size()==1U,"invalid invitation never submitted");
        expect(!controller.message().isEmpty(),"safe validation message");
        controller.setSnapshot({.value=roster},"33333333-3333-4333-8333-333333333333",false,true);
        expect(!controller.rotateInvite(Network) && !controller.closeNetwork(Network),"nonowner mutations rejected locally");
        expect(controller.leaveNetwork(Network),"member leaves");
        controller.setSnapshot({.value=roster},Owner,false,false);
        expect(controller.networks().isEmpty() && controller.invite().isEmpty() && !controller.refresh(),"own/thirdparty source clears operator state");
        controller.setSnapshot({.error=client::ClientApiError::LocalNetworkPremiumRequired},Owner,false,true);
        expect(controller.message().contains("current access") && !controller.message().contains("Premium"),"legacy gate explained without imposing a tariff name");
        controller.setSnapshot({.value=client::LocalNetworks{}},Owner,false,true);
        expect(!controller.available(),"older server optional capability unavailable");
        expect(!controller.offered() && controller.message().isEmpty(),"unavailable page warning is not repeated by the controller");
        expect(!controller.createNetwork("entry-a","Unavailable"),"unavailable operator cannot create");

        controller.setSnapshot({.value=roster},Owner,false,true);
        const auto beforeUnsupported=calls.size();
        expect(!controller.activationSupported() && !controller.renameSupported(),"old schema1 has no optional operation authority");
        expect(!controller.setNetworkActive(Network,false) && !controller.renameNetwork(Network,"Not sent") &&
            calls.size()==beforeUnsupported,"old server never receives unsupported action POSTs");
        expect(controller.message().contains("not confirmed support") && controller.networks()[0].toMap()["active"].toBool() &&
            controller.networks()[0].toMap()["name"]=="Family","unsupported operation explains refusal without local mutation");
        auto activationOnly=roster;activationOnly.activationSupported=true;
        controller.setSnapshot({.value=activationOnly},Owner,false,true);
        expect(controller.activationSupported() && !controller.renameSupported() && !controller.renameNetwork(Network,"Denied"),
            "activation offer does not allow rename even without quota metadata");
        expect(controller.setNetworkActive(Network,false),"individually confirmed activation accepted");
        auto renameOnly=roster;renameOnly.renameSupported=true;
        controller.setSnapshot({.value=renameOnly},Owner,false,true);
        expect(!controller.activationSupported() && controller.renameSupported() && !controller.setNetworkActive(Network,false),
            "rename offer does not allow activation");
        expect(controller.renameNetwork(Network,"Offered"),"individually confirmed rename accepted");

        client::LocalNetworks rooms=roster;
        rooms.activationSupported=true;rooms.renameSupported=true;
        rooms.networks.front().members.push_back({.deviceId=Member,.name="Friend",.tunnelAddresses={"10.90.0.12"},.online=true,.availableOnEntry=true});
        rooms.networks.push_back(rooms.networks.front());rooms.networks.back().id=AnotherNetwork;rooms.networks.back().active=false;
        rooms.ownedRoomLimit=3;rooms.savedMembershipLimit=5;rooms.ownedRooms=2;rooms.savedMemberships=2;rooms.limitsKnown=true;
        controller.setSnapshot({.value=rooms},Owner,false,true);
        expect(controller.ownedRoomLimit()==3 && controller.savedMembershipLimit()==5 && controller.ownedRooms()==2 && controller.savedMemberships()==2,
            "fresh account and device quotas exposed");
        expect(controller.limitsKnown() && !controller.tariffExempt(),"operator quota authority distinguished from exemption");
        const auto presentation=controller.networks();
        expect(presentation.size()==2 && !presentation[1].toMap()["active"].toBool(),"saved inactive room stays in list");
        expect(presentation[0].toMap()["onlineMembers"].toInt()==1 && !presentation[0].toMap()["onlineStatusKnown"].toBool(),
            "confirmed online presence does not turn unknown peers into offline counts");
        expect(controller.setNetworkActive(Network,false),"owner can deactivate locally");
        expect(calls.back().action==client::LocalNetworkAction::SetActive && !calls.back().active && calls.back().networkId==Network,
            "activation targets one saved room");
        controller.setSnapshot({.value=rooms},Member,false,true);
        expect(controller.setNetworkActive(Network,true),"ordinary member can activate locally");
        controller.setSnapshot({.value=rooms},Member,false,true);
        expect(!controller.renameNetwork(Network,"Denied"),"member cannot rename an owner's room");
        controller.setSnapshot({.value=rooms},Owner,false,true);
        expect(controller.renameNetwork(Network," Work "),"owner can rename");
        expect(calls.back().action==client::LocalNetworkAction::Rename && calls.back().name=="Work", "rename is trimmed and explicitly typed");
        controller.setSnapshot({.value=rooms},Owner,false,true);
        expect(!controller.renameNetwork(Network,"  "),"blank rename rejected before transport");
        expect(!controller.setNetworkActive("55555555-5555-4555-8555-555555555555",false),"unknown saved room cannot be toggled");

        for (const auto& [error, fragment]:std::vector<std::pair<client::ClientApiError,QString>>{
            {client::ClientApiError::LocalNetworkOwnedRoomLimit,"ownership limit"},
            {client::ClientApiError::LocalNetworkSavedMembershipLimit,"saved-room limit"},
            {client::ClientApiError::LocalNetworkRouteLimit,"route limit"}}) {
            controller.setSnapshot({.error=error},Owner,false,true);
            expect(controller.message().contains(fragment),"server-side quota races retain a specific explanation");
        }
        rooms.refreshRequired=true;
        controller.setSnapshot({.value=rooms,.error=client::ClientApiError::ServerUnavailable},Owner,false,true);
        expect(controller.networks().size()==2 && controller.refreshRequired(),"failed follow-up keeps the complete saved-room list visibly stale");
        expect(controller.message().contains("change was saved"),"successful mutation is never described as a failed mutation");
        const auto beforeRefresh=calls.size();
        expect(!controller.setNetworkActive(Network,false) && !controller.createNetwork("entry-a","Extra") && calls.size()==beforeRefresh,
            "a stale post-mutation roster cannot trigger more mutations");
        expect(controller.refresh() && calls.back().action==client::LocalNetworkAction::Refresh,"stale roster recovery performs only GET");
        rooms.refreshRequired=false;

        rooms.ownedRoomLimit=2;
        controller.setSnapshot({.value=rooms},Owner,false,true);const auto beforeQuota=calls.size();
        expect(!controller.createNetwork("entry-a","Extra") && calls.size()==beforeQuota && controller.message().contains("ownership limit"),
            "known account ownership cap explained before create");
        rooms.ownedRoomLimit=3;rooms.savedMembershipLimit=2;
        controller.setSnapshot({.value=rooms},Owner,false,true);
        expect(!controller.createNetwork("entry-a","Extra") && controller.message().contains("saved-room limit"),
            "creating also consumes a saved membership slot");
        client::LocalNetworkInvite invitation{Owner,"entry-a",Network,profile::SecretBytes(std::vector<std::uint8_t>(32U,8U))};
        const auto existingInvite=client::renderLocalNetworkInviteKey(invitation);
        expect(existingInvite.has_value(),"synthetic invitation generated");
        controller.setSnapshot({.value=rooms},Owner,false,true);
        expect(controller.joinNetwork(QString::fromStdString(*existingInvite)),"retry of existing saved membership bypasses local admission cap");
        rooms.tariffExempt=true;rooms.ownedRoomLimit=0;rooms.savedMembershipLimit=0;
        rooms.ownedRooms=0;rooms.savedMemberships=0; // Exempt rooms consume zero operator quota.
        controller.setSnapshot({.value=rooms},Owner,false,true);
        expect(controller.tariffExempt() && controller.ownedRoomLimit()==-1 && controller.savedMembershipLimit()==-1,
            "self-hosted exemption is distinct from a zero-room plan");
        expect(controller.ownedRooms()==2 && controller.savedMemberships()==2,
            "self-hosted display counts saved rooms instead of consumed tariff slots");
        expect(controller.createNetwork("entry-a","Own unlimited"),"tariff-exempt rooms bypass local tariff gates");

        controller.setSnapshot({.value=roster},Owner,false,true);
        expect(!controller.limitsKnown() && controller.ownedRoomLimit()==-1 && controller.ownedRooms()==1 && controller.savedMemberships()==1,
            "old servers retain active defaults without inventing quota metadata");
        controller.setSnapshot({.value=rooms},Owner,false,false);
        expect(controller.ownedRooms()==0 && controller.savedMemberships()==0 && !controller.limitsKnown(),"disabled source clears quota state");
        std::cout<<"PASS: local network controller source, rights, request and presentation contracts\n"; return 0;
    } catch (const std::exception& error) { std::cerr<<error.what()<<'\n'; return 1; }
}
