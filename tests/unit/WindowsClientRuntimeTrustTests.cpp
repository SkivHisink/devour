#include "agent/windows/WindowsClientRuntimeTrust.h"
#include "agent/windows/WindowsNamedPipeAgent.h"
#include "control/windows/WindowsRuntimePeerVerifier.h"
#include <chrono>
#include <future>
#include <iostream>
#include <stdexcept>
#include <string_view>
namespace devour::agent {
class DiagnosticActorTestFixture {
    class Lifetime final : public IDiagnosticActorLifetime {
        bool alive_;
    public:
        explicit Lifetime(bool alive):alive_(alive){}
        bool alive() const noexcept override{return alive_;}
    };
public:
    static AuthenticatedDiagnosticActor make(bool alive=true) {
        AuthenticatedDiagnosticActor::OwnerKey owner{},principal{},logon{};
        owner.fill(1U);principal.fill(2U);logon.fill(3U);
        return {owner,17U,std::make_shared<Lifetime>(alive),principal,logon};
    }
};
// Calls actual dispatch with contract-only evidence; never opens an IPC pipe,
// starts a process, queries native identity, touches registry or runs helpers.
class WindowsNamedPipeAgentServerTestFixture {
public:
    static LocalAgentWireResponse dispatch(WindowsNamedPipeAgentServer& server,
        LocalAgentWireRequest request,const AuthenticatedDiagnosticActor& actor,
        const WindowsAgentCallerCapture* caller=nullptr) {
        return server.handle(std::move(request),actor,{},caller);
    }
};
}
using namespace devour::agent;
namespace {
void require(bool value,const char* message) { if(!value)throw std::runtime_error(message); }
WindowsClientRuntimeTrust fixture(std::uint64_t epoch=1U) {
    return {epoch,"C:\\Program Files\\Devour\\bin\\Devour.exe",std::string(64,'a'),
        "C:\\ProgramData\\DevourA8Lab\\runtime\\devour-clientd.exe",std::string(64,'b'),
        "C:\\ProgramData\\DevourAgent\\DevourVpnAgent.exe",std::string(64,'c')};
}
WindowsAgentCallerFacts facts(const WindowsClientRuntimeTrust& trust,bool daemon=true) {
    return {daemon?trust.daemonPath:trust.guiPath,daemon?trust.daemonSha256:trust.guiSha256,
        trust.servicePath,trust.serviceSha256,"S-1-5-21-1-2-3-1001",41U,900U,42U,true,true,true};
}
void roles() {
    const auto trust=fixture();
    require(windowsAgentCallerRole(trust,facts(trust))==WindowsAgentCallerRole::Runtime,
        "final daemon bytes must be admitted as runtime by optional trust");
    require(windowsAgentCallerRole(trust,facts(trust,false))==WindowsAgentCallerRole::LegacyGui,
        "legacy GUI fallback pin lost");
    for(unsigned i=0;i<10;++i) {
        auto bad=facts(trust);
        switch(i) { case 0:bad.processId=0;break;case 1:bad.processStart=0;break;case 2:bad.logonId=0;break;
            case 3:bad.heldProcess=false;break;case 4:bad.protectedImage=false;break;case 5:bad.verifiedService=false;break;
            case 6:bad.userSid="S-1-5-18";break;case 7:bad.imagePath="C:\\Other\\devour-clientd.exe";break;
            case 8:bad.serviceSha256=std::string(64,'d');break;case 9:bad.imageSha256=std::string(64,'d');break; }
        require(!windowsAgentCallerRole(trust,bad),"foreign/stale/unheld caller or service accepted");
    }
    const auto canonical=encodeWindowsClientRuntimeTrust(trust);
    require(decodeWindowsClientRuntimeTrust(canonical,trust.guiSha256)==trust,"canonical trust roundtrip");
    for(const auto& bad:{" "+canonical,canonical+"\n",canonical.substr(0,canonical.size()-1)+",\"extra\":true}",
            canonical.substr(0,canonical.size()-1)+",\"epoch\":2}"})
        require(!decodeWindowsClientRuntimeTrust(bad,trust.guiSha256),"noncanonical/duplicate trust accepted");
    require(!decodeWindowsClientRuntimeTrust(canonical,std::string(64,'d')),"legacy GUI pin replacement accepted");
}
void atomicUpdate() {
    WindowsClientRuntimeTrustState state(fixture());const auto old=state.snapshot();
    auto next=fixture(2);next.daemonSha256=std::string(64,'d');
    unsigned calls{};
    require(!state.replace(next,[&](auto text){++calls;require(decodeWindowsClientRuntimeTrust(text,next.guiSha256)==next,"persist tuple");
        require(state.snapshot()==old,"partially published before durable commit");return false;}),"failed trust write succeeded");
    require(calls==1 && state.snapshot()==old,"failed trust write did not preserve exact old tuple");
    std::promise<void> entered,released;auto release=released.get_future().share();
    auto writer=std::async(std::launch::async,[&]{return state.replace(next,[&](auto){entered.set_value();release.wait();return true;});});
    entered.get_future().wait();
    const auto during=state.snapshot();
    const bool stop=state.permits(old,WindowsAgentCallerRole::Runtime,LocalAgentCommand::ReleaseOwnedProtection);
    released.set_value();const bool replaced=writer.get();
    require(during==old && stop && replaced,"held trust persistence blocked/readmitted owner Stop");
    require(*state.snapshot()==next,"atomic successor missing");
    require(!state.permits(old,WindowsAgentCallerRole::Runtime,LocalAgentCommand::ConnectSession),"stale Connect authority retained");
    require(state.permits(old,WindowsAgentCallerRole::Runtime,LocalAgentCommand::ReleaseOwnedProtection),"Stop authority revoked by trust epoch");
    require(!state.replace(next,[](auto){return true;}),"same epoch rewrite accepted");
    auto rollback=fixture(3);require(state.replace(rollback,[](auto){return true;}),"rollback must use new epoch");
    require(*state.snapshot()==rollback,"rollback pins lost");
    WindowsClientRuntimeTrustState foreign(fixture());
    require(!state.permits(foreign.snapshot(),WindowsAgentCallerRole::Runtime,LocalAgentCommand::ReleaseOwnedProtection),
        "foreign state snapshot obtained retained cleanup authority");
    require(!state.replace(fixture(4),[](auto)->bool{throw std::runtime_error("inert write failure");}) &&
        *state.snapshot()==rollback,"throwing persistence replaced trust");
}
struct FixedClock final:IProfileValidityClock {
    std::optional<ProfileValidityClockSample> sample() const noexcept override {
        return ProfileValidityClockSample{1000U,1000U,std::string(64,'b')};
    }
};
struct DispatchControl final:IProtectionControl {
    unsigned ownerStops{};
    protection::Generation captureGeneration() const noexcept override{return {};}
    LocalAgentWireResponse handle(const AuthenticatedDiagnosticActor&,const LocalAgentWireRequest& request,
        const protection::Generation&,const std::function<LocalAgentWireResponse()>&) override {
        if(request.command==LocalAgentCommand::ReleaseOwnedProtection)++ownerStops;
        return {.requestId=request.context.requestId};
    }
};
LocalAgentWireRequest request(LocalAgentCommand command) {
    const auto now=std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count();
    return {.command=command,.context={.requestId="11111111-1111-4111-8111-111111111111",
        .deadlineUnixMilliseconds=now+10000,.idempotencyKey="connect-session:11111111-1111-4111-8111-111111111111"}};
}
void actualDispatch() {
    auto trust=std::make_shared<WindowsClientRuntimeTrustState>(fixture());unsigned nativeCalls{};
    WindowsNamedPipeServerConfiguration configuration;
    configuration.pipeName=LR"(\\.\pipe\Devour.Unit.A8.NeverOpened)";
    configuration.allowedClientSid=L"S-1-5-21-1-2-3-1001";configuration.allowedClientImageSha256=fixture().guiSha256;
    configuration.capabilities={.available=true,.protocolVersion=LocalAgentProtocolVersion,.maximumRequestBytes=MaximumAgentRequestBytes};
    auto control=std::make_shared<DispatchControl>();
    configuration.validityClock=std::make_shared<FixedClock>();configuration.runtimeTrust=trust;configuration.protectionControl=control;
    configuration.updateAllowsMachineMutation=[&]{++nativeCalls;return false;};
    WindowsNamedPipeAgentServer server(std::move(configuration));const auto actor=DiagnosticActorTestFixture::make();
    auto alive=std::make_shared<bool>(true);const auto originalFacts=facts(fixture());
    const auto producer=[&](auto current)->std::optional<WindowsAgentCallerCapture> {
        const auto role=windowsAgentCallerRole(*current,originalFacts);if(!role)return {};
        return WindowsAgentCallerCapture{actor,*role,std::move(current),[alive]{return *alive;}};
    };
    const auto admittedProcess=trust->captureCallerForContractTests(41U,L"S-1-5-21-1-2-3-1001",17U,producer);
    require(admittedProcess&&admittedProcess->contractOnly,"contract native-capture seam misclassified");
    WindowsAgentCallerCapture runtime=*admittedProcess;
    WindowsAgentCallerCapture frontend=runtime;frontend.role=WindowsAgentCallerRole::Frontend;
    for(const auto* evidence:{static_cast<const WindowsAgentCallerCapture*>(nullptr),static_cast<const WindowsAgentCallerCapture*>(&frontend)}) {
        const auto refused=WindowsNamedPipeAgentServerTestFixture::dispatch(server,request(LocalAgentCommand::ConnectSession),actor,evidence);
        require(refused.error==LocalAgentError::AuthenticationRequired && nativeCalls==0U,
            "actual dispatcher called native admission for arbitrary frontend");
    }
    auto dead=runtime;dead.actor=DiagnosticActorTestFixture::make(false);
    require(WindowsNamedPipeAgentServerTestFixture::dispatch(server,request(LocalAgentCommand::ConnectSession),actor,&dead).error==
        LocalAgentError::AuthenticationRequired && nativeCalls==0U,"dead held caller bypassed role guard");
    const auto admitted=WindowsNamedPipeAgentServerTestFixture::dispatch(server,request(LocalAgentCommand::ConnectSession),actor,&runtime);
    require(admitted.error==LocalAgentError::CapabilityUnavailable && nativeCalls==1U,"runtime did not reach existing native update fence");
    auto next=fixture(2);next.daemonSha256=std::string(64,'d');
    require(trust->replace(next,[](auto){return true;}),"actual dispatch successor fixture failed");
    require(WindowsNamedPipeAgentServerTestFixture::dispatch(server,request(LocalAgentCommand::ConnectSession),actor,&runtime).error==
        LocalAgentError::AuthenticationRequired && nativeCalls==1U,"stale captured epoch reached native Connect admission");
    // Fresh pipe admission after replacement must reacquire the previously
    // admitted exact held process, rather than require the new daemon digest.
    const auto reacquired=trust->captureCallerForContractTests(41U,L"S-1-5-21-1-2-3-1001",17U,producer);
    require(reacquired&&reacquired->trust==runtime.trust,"new Stop request lost its original held process cleanup authority");
    require(WindowsNamedPipeAgentServerTestFixture::dispatch(server,request(LocalAgentCommand::ReleaseOwnedProtection),actor,&*reacquired).error==
        LocalAgentError::None&&control->ownerStops==1U&&nativeCalls==1U,"fresh postreplacement owner Stop did not reach existing control");
    require(WindowsNamedPipeAgentServerTestFixture::dispatch(server,request(LocalAgentCommand::ConnectSession),actor,&*reacquired).error==
        LocalAgentError::AuthenticationRequired,"cleanup reacquisition renewed Start authority");
    const WindowsClientRuntimeTrustState::ContractCapture absent=[](auto)->std::optional<WindowsAgentCallerCapture>{return {};};
    require(!trust->captureCallerForContractTests(42U,L"S-1-5-21-1-2-3-1001",17U,absent)&&
        !trust->captureCallerForContractTests(41U,L"S-1-5-21-1-2-3-1002",17U,absent)&&
        !trust->captureCallerForContractTests(41U,L"S-1-5-21-1-2-3-1001",18U,absent),"foreign PID/SID/users epoch acquired old cleanup role");
    auto status=request(LocalAgentCommand::ProtectionStatus);status.explicitStartAuthorityRequest=true;
    require(WindowsNamedPipeAgentServerTestFixture::dispatch(server,std::move(status),actor,&runtime).error==LocalAgentError::AuthenticationRequired,
        "retired cleanup status requested fresh Start authority");
    status=request(LocalAgentCommand::ProtectionStatus);status.includeConnectAuthority=true;
    require(WindowsNamedPipeAgentServerTestFixture::dispatch(server,std::move(status),actor,&runtime).error==LocalAgentError::AuthenticationRequired,
        "retired cleanup status requested fresh Connect authority");
    *alive=false;
    require(!trust->captureCallerForContractTests(41U,L"S-1-5-21-1-2-3-1001",17U,absent),
        "dead/reused PID reacquired previous process cleanup authority");
}
void receiptBinding() {
    using namespace devour::control;
    WindowsFrontendReceipt original{RuntimePeerRole::Runtime,fixture().daemonPath,fixture().daemonSha256,"0.4.43.0"};
    const auto legacy=encodeWindowsFrontendReceipt(original);
    require(legacy.size()>4U&&legacy[3]=='1'&&decodeWindowsFrontendReceipt(legacy)==original,"legacy RBF1 receipt compatibility");
    // Reconstruct historical encoder bytes independently to pin the GUI-only
    // default, rather than calling the new encoder twice as an oracle.
    std::vector<std::uint8_t> expected{'R','B','F','1',2};
    for(const auto* field:{&original.installedImagePath,&original.imageSha256,&original.imageVersion}) {
        expected.push_back(static_cast<std::uint8_t>(field->size()>>8U));expected.push_back(static_cast<std::uint8_t>(field->size()));
        expected.insert(expected.end(),field->begin(),field->end());
    }
    require(legacy==expected,"default receipt bytes changed");
    auto bound=original;bound.trustEpoch=7U;bound.trustedServiceSha256=fixture().serviceSha256;
    const auto encoded=encodeWindowsFrontendReceipt(bound);
    require(encoded.size()==legacy.size()+72U&&encoded[3]=='2'&&decodeWindowsFrontendReceipt(encoded)==bound,"RBF2 roundtrip failed");
    require(windowsFrontendReceiptTrustMatches(bound,7U,fixture().serviceSha256)&&
        !windowsFrontendReceiptTrustMatches(bound,6U,fixture().serviceSha256)&&
        !windowsFrontendReceiptTrustMatches(bound,7U,std::string(64,'d'))&&
        !windowsFrontendReceiptTrustMatches(bound,0U,{})&&
        !windowsFrontendReceiptTrustMatches(original,7U,fixture().serviceSha256),"stale/foreign/legacy trust receipt accepted");
    for(std::size_t n=0;n<encoded.size();++n)
        require(!decodeWindowsFrontendReceipt(std::span(encoded).first(n)),"truncated bound receipt accepted");
    auto extra=encoded;extra.push_back(0U);require(!decodeWindowsFrontendReceipt(extra),"trailing bound receipt accepted");
    struct Held final:RuntimePeerLifetime {
        RuntimeIdentity identity;
        std::optional<RuntimeIdentity> observe() const noexcept override{return identity;}
    };
    struct Provider final:ContractRuntimePeerFactsProvider {
        RuntimePeerEvidence evidence;
        std::optional<RuntimePeerEvidence> capture(std::uintptr_t,RuntimePeerRole) const override{return evidence;}
    };
    RuntimeEndpointPolicy policy;policy.principal={"S-1-5-21-1-2-3-1001",42U,2U};policy.pipeName=runtimePipeName(policy.principal);
    auto held=std::make_shared<Held>();held->identity={41U,900U,policy.principal.sid,42U,2U,RuntimePeerRole::Runtime,
        bound.installedImagePath,bound.imageSha256,bound.imageVersion};
    auto provider=std::make_shared<Provider>();provider->evidence={held->identity,bound,held,policy.pipeName,true,true,true,true,true,false};
    auto verify=[&](std::uint64_t epoch,std::string hash){return WindowsRuntimePeerVerifier::forContractTests(policy,provider,epoch,std::move(hash)).verify(7U,RuntimePeerRole::Runtime);};
    const auto peer=verify(7U,fixture().serviceSha256);
    require(peer&&peer->contractOnly(),"bound receipt verifier lost contract-only classification");
    require(!verify(6U,fixture().serviceSha256)&&!verify(7U,std::string(64,'d'))&&!verify(0U,{}),
        "actual verifier accepted receipt without expected epoch/service binding");
}
void frontend() {
    const auto trust=fixture();const auto daemon=windowsAgentCallerRole(trust,facts(trust));
    require(daemon && windowsAgentCallerCommandAllowed(*daemon,LocalAgentCommand::ConnectSession),"runtime Connect role missing");
    auto unpinned=facts(trust);unpinned.imageSha256=std::string(64,'e');
    require(!windowsAgentCallerRole(trust,unpinned),"arbitrary frontend obtained agent role");
    require(daemon && windowsAgentCallerCommandAllowed(*daemon, LocalAgentCommand::TrafficJournal) &&
        !windowsAgentTrustCleanupCommand(LocalAgentCommand::TrafficJournal), "journal must require current caller trust");
    require(daemon && windowsAgentCallerCommandAllowed(*daemon, LocalAgentCommand::SetDiagnosticsLogging) &&
        !windowsAgentTrustCleanupCommand(LocalAgentCommand::SetDiagnosticsLogging),
        "log switch must require current caller trust");
    for(unsigned command=0;command<=static_cast<unsigned>(LastLocalAgentCommand);++command)
        require(!windowsAgentCallerCommandAllowed(WindowsAgentCallerRole::Frontend,static_cast<LocalAgentCommand>(command)),
            "frontend privileged passthrough accepted");
    actualDispatch();receiptBinding();
}
}
int main(int argc,char** argv) {
    try { require(argc==2,"selector required");const std::string_view selector=argv[1];
        if(selector=="agent-caller-roles")roles();else if(selector=="trust-atomic-update")atomicUpdate();
        else if(selector=="frontend-cannot-call-agent")frontend();else throw std::runtime_error("unknown selector");
        std::cout<<"PASS "<<selector<<" (inert contract evidence; native lab not executed)\n";return 0;
    } catch(const std::exception& e) { std::cerr<<"FAIL "<<e.what()<<'\n';return 1; }
}
