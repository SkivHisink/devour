#include "control/windows/WindowsRuntimePeerVerifier.h"
#include <functional>
#include <iostream>
#include <stdexcept>
#include <vector>

using namespace devour::control;
namespace {
void expect(bool value,const char* message) { if(!value) throw std::runtime_error(message); }
struct Held final : RuntimePeerLifetime {
    std::optional<RuntimeIdentity> observed;
    std::optional<RuntimeIdentity> observe() const noexcept override { return observed; }
};
struct Facts final : ContractRuntimePeerFactsProvider {
    RuntimePeerEvidence evidence;
    std::optional<RuntimePeerEvidence> capture(std::uintptr_t pipe,RuntimePeerRole) const override {
        return pipe==7U ? std::optional(evidence) : std::nullopt;
    }
};
struct Fixture {
    RuntimeEndpointPolicy policy;
    std::shared_ptr<Held> held=std::make_shared<Held>();
    std::shared_ptr<Facts> facts=std::make_shared<Facts>();
    explicit Fixture(RuntimePeerRole role=RuntimePeerRole::Frontend) {
        policy.principal={"S-1-5-21-100-200-300-1001",1234567U,2U};
        policy.pipeName="\\\\.\\pipe\\Devour.ClientRuntime.Control.v1.S-1-5-21-100-200-300-1001.1234567.2";
        auto& e=facts->evidence;
        e.identity={42U,999999U,policy.principal.sid,policy.principal.logonId,2U,role,
            role==RuntimePeerRole::Runtime ? "C:\\Program Files\\Devour\\devour-clientd.exe" : "C:\\Program Files\\Devour\\devour-cli.exe",
            std::string(64U,'a'),"0.4.43.0"};
        e.protectedReceipt={role,e.identity.imagePath,e.identity.imageSha256,e.identity.imageVersion};
        held->observed=e.identity;e.lifetime=held;e.endpointName=policy.pipeName;
        e.localEndpoint=e.firstInstance=e.sidAndSystemAcl=true;
        e.protectedInstalledImage=e.protectedReceiptFile=true;
    }
    std::shared_ptr<const AuthenticatedRuntimePeer> verify(RuntimePeerRole role=RuntimePeerRole::Frontend) const {
        return WindowsRuntimePeerVerifier::forContractTests(policy,facts).verify(7U,role);
    }
};
void pipeAuth() {
    Fixture good;
    expect(validRuntimeEndpointPolicy(good.policy),"valid local SID/logon/session endpoint policy refused");
    expect(runtimePipeName(good.policy.principal)==good.policy.pipeName,"endpoint namespace is not canonical");
    const auto peer=good.verify();expect(peer && peer->current(),"valid held frontend contract refused");
    expect(peer->contractOnly(),"contract evidence misclassified as native OS proof");
    using Mutation=std::function<void(RuntimePeerEvidence&)>;
    const std::vector<Mutation> negatives={
        [](auto& e){e.localEndpoint=false;},[](auto& e){e.firstInstance=false;},
        [](auto& e){e.sidAndSystemAcl=false;},[](auto& e){e.endpointName="\\\\remote\\pipe\\Devour";},
        [](auto& e){e.endpointName+=".spoof";},[](auto& e){e.protectedInstalledImage=false;},
        [](auto& e){e.protectedReceiptFile=false;},[](auto& e){e.pathHasReparsePoint=true;},
        [](auto& e){e.identity.processId=0;},[](auto& e){e.identity.creationTime=0;},
        [](auto& e){e.identity.sid="S-1-5-21-100-200-300-1002";},
        [](auto& e){++e.identity.logonId;},[](auto& e){++e.identity.sessionId;},
        [](auto& e){e.identity.imagePath="C:\\Users\\fixture\\devour-cli.exe";},
        [](auto& e){e.identity.imageSha256[0]='b';},[](auto& e){e.identity.imageVersion="0.4.42.0";},
        [](auto& e){e.protectedReceipt.installedImagePath="C:\\Users\\fixture\\devour-cli.exe";},
        [](auto& e){e.protectedReceipt.imageSha256[0]='b';},
        [](auto& e){e.protectedReceipt.imageVersion="0.4.42.0";},
        [](auto& e){e.protectedReceipt.role=RuntimePeerRole::Runtime;},
        [](auto& e){e.lifetime.reset();}
    };
    for(const auto& mutate:negatives) { Fixture f;mutate(f.facts->evidence);expect(!f.verify(),"untrusted endpoint/image/process contract admitted"); }
    for(unsigned mode=0;mode<7U;++mode) {
        Fixture f;
        if(mode==0) f.policy.pipeName="\\\\remote\\pipe\\Devour";
        if(mode==1) f.policy.firstInstance=false;
        if(mode==2) f.policy.localOnly=false;
        if(mode==3) f.policy.sidAndSystemOnly=false;
        if(mode==4) f.policy.maxFrameBytes=0;
        if(mode==5) f.policy.maxFrameBytes=RuntimeMaximumPipeFrameBytes+1U;
        if(mode==6) f.policy.principal.sid="S-1-5-01";
        expect(!validRuntimeEndpointPolicy(f.policy) && !f.verify(),"unsafe endpoint policy admitted");
    }
    const auto original=good.facts->evidence.protectedReceipt;
    auto encoded=encodeWindowsFrontendReceipt(original);
    expect(!encoded.empty() && encoded.size()<=WindowsFrontendReceiptMaximumBytes,"valid protected receipt failed to encode");
    expect(decodeWindowsFrontendReceipt(encoded)==original,"receipt codec failed exact roundtrip");
    for(std::size_t size=0;size<encoded.size();++size)
        expect(!decodeWindowsFrontendReceipt(std::span(encoded).first(size)),"truncated receipt accepted");
    auto trailing=encoded;trailing.push_back(0);expect(!decodeWindowsFrontendReceipt(trailing),"trailing receipt bytes accepted");
    auto magic=encoded;magic[0]^=1;expect(!decodeWindowsFrontendReceipt(magic),"unknown receipt format accepted");
    auto role=encoded;role[4]=255;expect(!decodeWindowsFrontendReceipt(role),"unknown receipt role accepted");
    std::vector<std::uint8_t> oversized(WindowsFrontendReceiptMaximumBytes+1U,0U);
    expect(!decodeWindowsFrontendReceipt(oversized),"oversized receipt accepted");
    for(const auto* path:{"devour-cli.exe","\\\\remote\\share\\devour-cli.exe","C:\\Program Files\\Devour\\..\\cli.exe",
        "C:/Program Files/Devour/cli.exe","C:\\Program Files\\Devour\\cli.exe ","C:\\Program Files\\Devour\\cli.exe:stream"}) {
        auto bad=original;bad.installedImagePath=path;expect(encodeWindowsFrontendReceipt(bad).empty(),"noncanonical installed receipt path encoded");
    }
    std::cout<<"CONTRACT pipe negatives="<<negatives.size()<<" policy=7 codec truncations="<<encoded.size()<<" native=NOT_EXECUTED\n";
}
void mutualTrust() {
    for(const auto role:{RuntimePeerRole::Frontend,RuntimePeerRole::Runtime}) {
        Fixture f(role);auto peer=f.verify(role);
        expect(peer && peer->current(),"mutual held peer contract refused");
        const auto opposite=role==RuntimePeerRole::Frontend ? RuntimePeerRole::Runtime : RuntimePeerRole::Frontend;
        expect(!f.verify(opposite),"frontend/runtime role confusion admitted");
        for(unsigned field=0;field<9U;++field) {
            auto changed=f.facts->evidence.identity;
            if(field==0) ++changed.processId;
            if(field==1) ++changed.creationTime;
            if(field==2) changed.sid="S-1-5-21-100-200-300-1002";
            if(field==3) ++changed.logonId;
            if(field==4) ++changed.sessionId;
            if(field==5) changed.role=opposite;
            if(field==6) changed.imagePath="C:\\Users\\fixture\\spoof.exe";
            if(field==7) changed.imageSha256[0]='b';
            if(field==8) changed.imageVersion="0.4.42.0";
            f.held->observed=changed;
            expect(!peer->current(),"held identity mutation/PID reuse bypassed revalidation");
            expect(!f.verify(role),"capture admitted identity inconsistent with held process");
        }
        f.held->observed.reset();expect(!peer->current() && !f.verify(role),"dead peer bypassed admission");
        f.held->observed=f.facts->evidence.identity;expect(peer->current(),"inert live identity restoration failed");
        expect(peer->contractOnly(),"mutual trust fixture claimed native proof");
    }
    std::cout<<"CONTRACT mutual roles=2 changed held identities=18 dead peers=2 native=NOT_EXECUTED\n";
}
}
int main(int argc,char** argv) {
    try {
        expect(argc==2,"exact selector required");const std::string mode=argv[1];
        if(mode=="pipe-auth-contract") pipeAuth();else if(mode=="mutual-trust") mutualTrust();
        else throw std::runtime_error("unknown selector");
        std::cout<<"PASS "<<mode<<" (pure contract; native ACL/process/install facts A12 NOT_EXECUTED)\n";return 0;
    } catch(const std::exception& error) { std::cerr<<"FAIL "<<error.what()<<'\n';return 1; }
}
