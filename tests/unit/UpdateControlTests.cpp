#include "agent/UpdateControl.h"
#include "agent/LocalAgentWire.h"
#include "profile/SigningTrustConfiguration.h"
#include <nlohmann/json.hpp>
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
namespace devour::agent {
class DiagnosticActorTestFixture final {
public: static AuthenticatedDiagnosticActor make(std::shared_ptr<IDiagnosticActorLifetime> life, unsigned principal=1) {
    AuthenticatedDiagnosticActor::OwnerKey p{}, l{}, o{}; p.fill(static_cast<std::uint8_t>(principal)); l.fill(2); o.fill(3);
    return AuthenticatedDiagnosticActor(o,1,std::move(life),p,l);
}
};
}
namespace {
using namespace devour::client; using namespace devour::agent;
void expect(bool b,const char* message) { if(!b)throw std::runtime_error(message); }
struct Lifetime final:IDiagnosticActorLifetime { bool valid=true; bool alive() const noexcept override{return valid;} };
struct Clock final:devour::profile::IWallClock {
    std::shared_ptr<Lifetime> revoke;
    std::chrono::system_clock::time_point now() const override {
        if(revoke)revoke->valid=false;
        return std::chrono::sys_days(std::chrono::year{2026}/10/10);
    }
};
struct Backend final:IUpdateAuthorizationBackend {
    std::vector<std::uint8_t> record,floor; unsigned writes=0;
    UpdateAuthorizationBackendError lock()override{return UpdateAuthorizationBackendError::None;}
    UpdateAuthorizationBackendLoad readRecord(std::size_t)override{return {record,record.empty()?UpdateAuthorizationBackendError::NotFound:UpdateAuthorizationBackendError::None};}
    UpdateAuthorizationBackendLoad readFloor(std::size_t)override{return {floor,floor.empty()?UpdateAuthorizationBackendError::NotFound:UpdateAuthorizationBackendError::None};}
    UpdateAuthorizationBackendError writeRecordAtomic(std::span<const std::uint8_t> b)override {++writes;record.assign(b.begin(),b.end());return UpdateAuthorizationBackendError::None;}
    UpdateAuthorizationBackendError writeFloorAtomic(std::span<const std::uint8_t> b)override {++writes;floor.assign(b.begin(),b.end());return UpdateAuthorizationBackendError::None;}
};
std::string fixture() {std::ifstream f(std::string(DEVOUR_UPDATE_FIXTURE_DIR)+"/update-release-golden.json");return {std::istreambuf_iterator<char>(f),{}};}
AuthenticatedUpdatePrepareOptions options() {
    return {devour::profile::trustedSigningKeysFromConfiguration("fixture.update",
        "79b5562e8fe654f94078b112e8a98ba7901f853ae695bed7e0e3910bad049664",{},{}),"0.3.46","stable",[]{return true;}};
}
void test() {
    Backend backend;UpdateAuthorizationStore store(backend);Clock clock;
    expect(store.initializeBaselineFromTrustedProvisioning({"11111111-2222-3333-4444-555555555555",1},false)==UpdateAuthorizationStoreError::None,"baseline");
    auto life=std::make_shared<Lifetime>();auto actor=DiagnosticActorTestFixture::make(life);
    UpdatePrepareRequest request{"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee",fixture(),"C:\\cache\\release.part"};
    AuthenticatedUpdatePrepareService service(store,clock,options());
    const auto before=backend.writes;
    expect(service.prepare({},request).error==LocalAgentError::AuthenticationRequired && backend.writes==before,"unauthenticated wrote authority");
    auto disabled=options();disabled.updateKeys.clear();AuthenticatedUpdatePrepareService noPins(store,clock,disabled);
    expect(noPins.prepare(actor,request).error==LocalAgentError::CapabilityUnavailable && backend.writes==before,"missing pins wrote authority");
    disabled=options();disabled.policyAllowsUpdate=[]{return false;};AuthenticatedUpdatePrepareService noPolicy(store,clock,disabled);
    expect(noPolicy.prepare(actor,request).error==LocalAgentError::CapabilityUnavailable && backend.writes==before,"policy gate bypass");
    auto malformed=request;malformed.artifactSourcePath="\\\\host\\release.msi";
    expect(service.prepare(actor,malformed).error==LocalAgentError::InvalidRequest,"UNC source accepted");
    const auto result=service.prepare(actor,request);expect(result.prepared && result.operationId==request.operationId,"signed prepare failed");
    const auto state=store.load();expect(state.loaded() && state.record.authorizedFloor==1 && state.record.pendingPhase==UpdateAuthorizationPhase::PendingPrepared,"prepare advanced floor");
    expect(state.record.callerPrincipalDigest==actor.principalKey() && state.record.callerLogonDigest==actor.logonKey(),"kernel actor binding missing");
    expect(service.prepare(DiagnosticActorTestFixture::make(life,9),request).error==LocalAgentError::Rejected,"other principal reused pending op");
    expect(service.prepare(actor,request).prepared,"idempotent prepare rejected");
    Backend lateBackend;UpdateAuthorizationStore lateStore(lateBackend);
    expect(lateStore.initializeBaselineFromTrustedProvisioning({"11111111-2222-3333-4444-555555555555",1},false)==UpdateAuthorizationStoreError::None,"late baseline");
    Clock lateClock;lateClock.revoke=life;AuthenticatedUpdatePrepareService late(lateStore,lateClock,options());
    expect(late.prepare(actor,request).error==LocalAgentError::Rejected && lateStore.load().record.pendingPhase==UpdateAuthorizationPhase::Empty,"dead actor acquired operation");
    LocalAgentRequestContext context{"12345678-1234-4234-8234-123456789012",1785157200000LL,updatePrepareIdempotencyKey(request)};
    const auto bytes=encodeUpdatePrepareRequest(context,request);
    expect(decodeLocalAgentRequest(bytes).decoded(),"wire roundtrip");
    auto json=nlohmann::json::from_cbor(bytes);json[4].push_back("untrusted SID");
    expect(!decodeLocalAgentRequest(nlohmann::json::to_cbor(json)).decoded(),"wire accepted injected authority");
    json=nlohmann::json::from_cbor(bytes);json[4][2]="C:\\changed\\release.part";
    expect(!decodeLocalAgentRequest(nlohmann::json::to_cbor(json)).decoded(),"wire idempotency did not bind artifact");
    LocalAgentWireResponse response{.requestId=context.requestId,.updatePrepare=result};
    const auto validResponse=encodeLocalAgentResponse(response);
    expect(decodeLocalAgentResponse(validResponse).decoded(),"response roundtrip");
    response.error=LocalAgentError::Rejected;
    bool refused=false;try{(void)encodeLocalAgentResponse(response);}catch(const std::invalid_argument&){refused=true;}
    expect(refused,"encoder emitted error response with prepare authority");
    json=nlohmann::json::from_cbor(validResponse);json[3]=static_cast<unsigned>(LocalAgentError::Rejected);
    expect(!decodeLocalAgentResponse(nlohmann::json::to_cbor(json)).decoded(),"error response carried prepare authority");
    expect(static_cast<unsigned>(LocalAgentCommand::SessionHealth)==6 && static_cast<unsigned>(LocalAgentCommand::CounterHealth)==30 && LocalAgentProtocolVersion==6,"frozen wire changed");
}
}
int main(){try{test();std::cout<<"UpdateControlTests PASS\n";return 0;}catch(const std::exception& e){std::cerr<<e.what()<<'\n';return 1;}}
