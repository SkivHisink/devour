#include "agent/RulesetSplitExtension.h"
#include "RulesetFixtureSupport.h"
#include <iostream>
#include <set>

using namespace devour::client;
using namespace devour::agent;
using namespace devour::tests::ruleset;
namespace {
struct FakeStorage final:IRulesetCacheBackend {
    std::map<RulesetCacheSlot,std::string> saved,temp;
    bool locked{false};
    bool lock()override{if(locked)return false;locked=true;return true;}void unlock()noexcept override{locked=false;}
    RulesetCacheRead read(RulesetCacheSlot s)override{auto it=saved.find(s);return it==saved.end()?RulesetCacheRead{RulesetCacheReadStatus::Missing,{}}:RulesetCacheRead{RulesetCacheReadStatus::Present,it->second};}
    std::optional<std::string> seal(RulesetCacheSlot s,std::string_view v)override{return std::to_string(static_cast<unsigned>(s))+":"+rulesetSha256(v)+":"+std::string(v);}
    std::optional<std::string> unseal(RulesetCacheSlot s,std::string_view v)override{
        const auto prefix=std::to_string(static_cast<unsigned>(s))+":";if(!v.starts_with(prefix)||v.size()<prefix.size()+65)return std::nullopt;
        const auto raw=v.substr(prefix.size()+65);if(v.substr(prefix.size(),64)!=rulesetSha256(raw))return std::nullopt;return std::string(raw);
    }
    bool writeTemporary(RulesetCacheSlot s,std::string_view v)override{temp[s]=v;return true;}
    bool flushTemporary(RulesetCacheSlot)override{return true;}bool replace(RulesetCacheSlot s)override{saved[s]=temp.at(s);return true;}bool flushDirectory(RulesetCacheSlot)override{return true;}
};
struct FakeEffects final:IRoutingApplyEffects {
    FakeStorage& storage;unsigned applied{0},revoked{0};bool applyOk{true},revokeOk{true};std::string digest;
    explicit FakeEffects(FakeStorage& s):storage(s){}
    bool applyVerifiedBundle(const VerifiedRulesetBundle& bundle,std::uint64_t epoch)override{
        ++applied;expect(epoch>0&&storage.saved.contains(RulesetCacheSlot::Receipt),"apply before durable receipt");
        auto rec=parseRulesetJson(*storage.unseal(RulesetCacheSlot::Receipt,storage.saved.at(RulesetCacheSlot::Receipt)));
        expect(rec["digest"].get<std::string>()==bundle.digest(),"apply wrong durable digest");digest=bundle.digest();return applyOk;
    }
    bool revokeOwnedSplit()override{++revoked;if(revokeOk)digest.clear();return revokeOk;}
};
struct FakeAgent final:IRoutingExtensionTransport {
    RoutingExtensionAgent& agent;RulesetCacheClock& clock;RulesetCacheGates& gates;
    unsigned exchanges{0};bool oldAgent{false},dropApplyAck{false},dropAll{false},corruptReply{false},wrongRequestId{false},dropRevokeAck{false};
    std::vector<LocalAgentWireBytes> frames;
    FakeAgent(RoutingExtensionAgent& a,RulesetCacheClock& c,RulesetCacheGates& g):agent(a),clock(c),gates(g){}
    std::optional<LocalAgentWireBytes> exchange(const LocalAgentWireBytes& frame)override {
        ++exchanges;frames.push_back(frame);if(dropAll)return std::nullopt;
        const auto request=decodeRoutingRequest(frame);expect(request.has_value(),"client malformed extension frame");
        if(oldAgent){expect(!decodeLocalAgentRequest(frame).decoded(),"old agent accepted unknown extension");return encodeLocalAgentResponse({.requestId=request->context.requestId,.error=LocalAgentError::InvalidRequest});}
        auto r=agent.handle(*request,clock,gates);
        if(dropApplyAck&&request->command==RoutingExtensionCommand::Apply){dropApplyAck=false;return std::nullopt;}
        if(dropRevokeAck&&request->command==RoutingExtensionCommand::Revoke)return std::nullopt;
        if(wrongRequestId)r.requestId="99999999-9999-4999-8999-999999999999";
        auto raw=encodeRoutingReply(r);if(corruptReply&&!raw.empty())raw[0]=0xff;return raw;
    }
};
struct Context {
    RulesetJson f=fixture();std::int64_t now=f["now"].get<std::int64_t>();RulesetTrustService trust{authorities(f),true};
    RulesetDailyInput input=fullDay(f);RulesetCacheClock clock{now,"boot-fixture-1",100000,true};RulesetCacheGates gates{true,true,true,true,true,now+2592000};
    FakeStorage storage;RulesetCacheStore cache{storage,trust,"fixture-trust-epoch"};FakeEffects effects{storage};
    RoutingSessionBinding owner{"owner-fixture","11111111-2222-3333-4444-555555555555","22222222-3333-4444-5555-666666666666","candidate-fixture",1,1,RoutingEngine::Xray};
    RoutingCapabilitiesV1 caps;
    LocalAgentCapabilities base{.available=true,.protocolVersion=6,.maximumRequestBytes=MaximumAgentRequestBytes,.sessionCommandsAvailable=true};
    LocalAgentRequestContext request{"12345678-1234-4234-8234-123456789abc",now*1000+30000,"routing-fixture"};
    std::unique_ptr<RoutingExtensionAgent> agent;std::unique_ptr<FakeAgent> transport;std::unique_ptr<RoutingExtensionClient> client;
    Context(){expect(cache.initializeFromTrustedProvisioning(clock),"fixture initialization");base.supportedProtocols={"xray_reality"};caps.available=true;caps.bootId=clock.bootId;caps.sessionEpoch=1;caps.dailyLearned=caps.learnedIp=caps.ports=true;caps.maximumChunkBytes=2048;
        caps.engines={{RoutingEngine::Xray,true,true,true,true,true,true,true,true}};reset();}
    void reset(bool enabled=true,bool authenticated=true,bool manual=false){client.reset();transport.reset();agent.reset();agent=std::make_unique<RoutingExtensionAgent>(cache,effects,caps,owner,authenticated,enabled,manual);transport=std::make_unique<FakeAgent>(*agent,clock,gates);client=std::make_unique<RoutingExtensionClient>(*transport,base,enabled);}
    std::string payload(){return routingBundlePayload(input,control(f,false,1,now));}
    std::string content(){return trust.verifyDaily(input,now).digest();}
    RoutingReplyV1 apply(){expect(client->negotiate(request),"negotiate");return client->transferAndApply(request,owner,0,payload(),content());}
    RoutingRequestV1 command(RoutingExtensionCommand c,std::uint64_t epoch=0){RoutingRequestV1 r;r.command=c;r.context=request;r.binding=owner;r.bootId=caps.bootId;r.expectedAppliedEpoch=epoch;return r;}
};
void negotiation() {
    static_assert(LocalAgentProtocolVersion==6);
    Context off;off.reset(false);expect(!off.client->negotiate(off.request)&&off.transport->exchanges==0&&off.effects.applied==0,"default OFF touched old agent");
    RoutingExtensionClient defaults(*off.transport,off.base);expect(!defaults.negotiate(off.request)&&off.transport->exchanges==0,"client default ON");
    Context old;old.transport->oldAgent=true;expect(!old.client->negotiate(old.request)&&old.effects.applied==0,"legacy agent enabled split");
    Context protocol;protocol.base.protocolVersion=5;protocol.reset();expect(!protocol.client->negotiate(protocol.request)&&protocol.transport->exchanges==0,"wrong pipe protocol queried");
    Context auth;auth.reset(true,false);expect(!auth.client->negotiate(auth.request)&&auth.effects.applied==0,"unauthenticated peer accepted");
    Context manual;manual.reset(true,true,true);expect(!manual.client->negotiate(manual.request)&&manual.effects.applied==0,"manual bypass combined with preset");
    Context incomplete;incomplete.caps.engines[0].portSteering=false;incomplete.reset();expect(incomplete.client->negotiate(incomplete.request),"extension presence");const auto before=incomplete.transport->exchanges;
    expect(incomplete.client->transferAndApply(incomplete.request,incomplete.owner,0,incomplete.payload(),incomplete.content()).error==LocalAgentError::CapabilityUnavailable&&incomplete.transport->exchanges==before,"missing port proof mutated agent");
    for(unsigned n=0;n<8;++n){Context c;auto& e=c.caps.engines[0];if(n==0)e.ready=false;if(n==1)e.ipv4=false;if(n==2)e.ipv6=false;if(n==3)e.tunnelDnsAssociation=false;if(n==4)e.dynamicDirectGrants=false;if(n==5)e.protectedVpn=false;if(n==6)e.authoritativeDnsCoverage=false;if(n==7)c.caps.learnedIp=false;expect(!routingCapabilitiesUsable(c.caps,c.owner),"incomplete capability usable");}
    Context wrong;wrong.transport->wrongRequestId=true;expect(!wrong.client->negotiate(wrong.request),"wrong request ACK accepted");
    Context malformed;malformed.transport->corruptReply=true;expect(!malformed.client->negotiate(malformed.request),"malformed reply accepted");
}
void wire() {
    Context c;auto legacyContext=c.request;legacyContext.idempotencyKey.clear();auto legacy=encodeCapabilitiesRequest(legacyContext);auto decoded=decodeLocalAgentRequest(legacy);expect(decoded.decoded()&&decoded.value->command==LocalAgentCommand::Capabilities,"frozen capability request changed");
    auto baseResponse=encodeLocalAgentResponse({.requestId=c.request.requestId,.error=LocalAgentError::None,.capabilities=c.base});auto j=RulesetJson::from_cbor(baseResponse);
    expect(j[4].is_array()&&j[4].size()==8&&decodeLocalAgentResponse(baseResponse).decoded(),"frozen base capability shape changed");
    auto q=c.command(RoutingExtensionCommand::Prepare);q.totalBytes=c.payload().size();q.bundleSha256=rulesetSha256(c.payload());q.contentDigest=c.content();
    auto frame=encodeRoutingRequest(q);expect(decodeRoutingRequest(frame).has_value()&&!decodeLocalAgentRequest(frame).decoded(),"separate extension codec/frozen decoder");
    j=RulesetJson::from_cbor(frame);j[0]=7U;expect(!decodeRoutingRequest(RulesetJson::to_cbor(j)),"protocol7 accepted");j=RulesetJson::from_cbor(frame);j[4].push_back(nullptr);expect(!decodeRoutingRequest(RulesetJson::to_cbor(j)),"extra payload accepted");
    j=RulesetJson::from_cbor(frame);j[4][4]=1.0;expect(!decodeRoutingRequest(RulesetJson::to_cbor(j)),"float counter accepted");
    j=RulesetJson::from_cbor(frame);j[4][1][1]="C:\\unsafe\\profile";expect(!decodeRoutingRequest(RulesetJson::to_cbor(j)),"arbitrary path accepted");
    j=RulesetJson::from_cbor(frame);j[4][4]=MaximumRoutingBundleBytes+1U;expect(!decodeRoutingRequest(RulesetJson::to_cbor(j)),"unbounded transfer accepted");
    RoutingRequestV1 chunk=c.command(RoutingExtensionCommand::Chunk);chunk.operationId="operation-fixture";chunk.chunk.resize(MaximumRoutingChunkBytes+1,1);expect(!decodeRoutingRequest(encodeRoutingRequest(chunk)),"oversized chunk accepted");
    auto deep=RulesetJson::array();for(unsigned n=0;n<100;++n)deep=RulesetJson::array({deep});expect(!decodeRoutingRequest(RulesetJson::to_cbor(deep)),"unbounded frame depth accepted");
    expect(encodeCapabilitiesRequest(legacyContext)==legacy,"legacy bytes changed");
}
void staging() {
    Context c;expect(c.client->negotiate(c.request),"staging negotiation");const auto payload=c.payload();auto prepare=c.command(RoutingExtensionCommand::Prepare);
    prepare.totalBytes=payload.size();prepare.bundleSha256=rulesetSha256(payload);prepare.contentDigest=c.content();auto p=c.client->request(prepare);
    expect(p.error==LocalAgentError::None&&p.status.state==RoutingState::Prepared&&c.effects.applied==0&&!c.storage.saved.contains(RulesetCacheSlot::Receipt),"prepare eager activation");
    expect(c.client->request(prepare).operationId==p.operationId,"prepare idempotency lost");
    auto apply=c.command(RoutingExtensionCommand::Apply);apply.operationId=p.operationId;expect(c.client->request(apply).error==LocalAgentError::Rejected&&c.effects.applied==0,"partial apply accepted");
    Context gap;expect(gap.client->negotiate(gap.request),"gap negotiation");prepare=gap.command(RoutingExtensionCommand::Prepare);prepare.totalBytes=gap.payload().size();prepare.bundleSha256=rulesetSha256(gap.payload());prepare.contentDigest=gap.content();p=gap.client->request(prepare);
    auto chunk=gap.command(RoutingExtensionCommand::Chunk);chunk.operationId=p.operationId;chunk.offset=1;chunk.chunk={1};expect(gap.client->request(chunk).error==LocalAgentError::Rejected,"gap accepted");
    for(unsigned mode=0;mode<4;++mode) {
        Context bound;expect(bound.client->negotiate(bound.request),"bound chunk negotiation");auto prep=bound.command(RoutingExtensionCommand::Prepare);const auto raw=bound.payload();
        prep.totalBytes=raw.size();prep.bundleSha256=rulesetSha256(raw);prep.contentDigest=bound.content();const auto ready=bound.client->request(prep);
        expect(ready.operationId.starts_with("rsplit-")&&ready.operationId.size()==43,"operation id must be opaque random UUID");
        auto part=bound.command(RoutingExtensionCommand::Chunk);part.operationId=ready.operationId;part.chunk.assign(raw.begin(),raw.begin()+1024);
        if(mode==0){part.binding={};expect(!decodeRoutingRequest(encodeRoutingRequest(part)),"ownerless chunk accepted");continue;}
        if(mode==1)part.binding.ownerScope="wrong-owner";
        if(mode==2)part.expectedAppliedEpoch=1;
        if(mode==3){expect(bound.client->request(part).error==LocalAgentError::None,"initial chunk");expect(bound.client->request(part).error==LocalAgentError::None,"identical chunk retry");part.chunk[0]^=1;}
        expect(bound.client->request(part).error==LocalAgentError::Rejected&&bound.effects.applied==0,"unbound/stale/conflicting chunk accepted");
    }
    Context mismatch;expect(mismatch.client->negotiate(mismatch.request),"binding negotiation");prepare=mismatch.command(RoutingExtensionCommand::Prepare);prepare.totalBytes=1;prepare.bundleSha256=rulesetSha256("x");prepare.contentDigest=mismatch.content();prepare.binding.ownerScope="another-owner";expect(mismatch.client->request(prepare).error==LocalAgentError::Rejected,"owner mismatch accepted");
    Context stale;expect(stale.client->negotiate(stale.request),"epoch negotiation");prepare=stale.command(RoutingExtensionCommand::Prepare,1);prepare.totalBytes=1;prepare.bundleSha256=rulesetSha256("x");prepare.contentDigest=stale.content();expect(stale.client->request(prepare).error==LocalAgentError::Rejected,"stale/future epoch accepted");
    Context timeout;expect(timeout.client->negotiate(timeout.request),"timeout negotiation");prepare=timeout.command(RoutingExtensionCommand::Prepare);prepare.totalBytes=1;prepare.bundleSha256=rulesetSha256("x");prepare.contentDigest=timeout.content();p=timeout.client->request(prepare);timeout.clock.bootElapsedMilliseconds+=30000;
    apply=timeout.command(RoutingExtensionCommand::Apply);apply.operationId=p.operationId;expect(timeout.client->request(apply).error==LocalAgentError::Rejected&&timeout.effects.applied==0,"expired stage applied");
    Context boot;expect(boot.client->negotiate(boot.request),"boot negotiation");prepare=boot.command(RoutingExtensionCommand::Prepare);prepare.totalBytes=1;prepare.bundleSha256=rulesetSha256("x");prepare.contentDigest=boot.content();prepare.bootId="old-boot";expect(boot.agent->handle(prepare,boot.clock,boot.gates).error==LocalAgentError::Rejected,"old boot stage accepted");
}
void applyAndRecovery() {
    Context c;auto r=c.apply();expect(r.error==LocalAgentError::None&&r.status.state==RoutingState::Applied&&r.status.appliedEpoch==1&&c.effects.applied==1,"complete verified apply ACK");
    expect(c.transport->frames.size()>3,"bounded chunks not exercised");for(const auto& f:c.transport->frames)expect(f.size()<MaximumAgentRequestBytes,"legacy request limit increased");
    std::set<std::string> requestIds;for(const auto& frame:c.transport->frames)expect(requestIds.insert(decodeRoutingRequest(frame)->context.requestId).second,"RPC request ID reused across chunks");
    const auto retry=decodeRoutingRequest(c.transport->frames.back());expect(retry.has_value()&&retry->command==RoutingExtensionCommand::Apply,"apply retry fixture");
    expect(c.client->request(*retry).error==LocalAgentError::None&&c.effects.applied==1,"apply ACK retry executed effects twice");
    auto revoke=c.command(RoutingExtensionCommand::Revoke,1);expect(c.client->request(revoke).status.state==RoutingState::FullTunnel&&c.effects.revoked==1,"explicit owned revoke");
    expect(c.client->request(revoke).error==LocalAgentError::None&&c.effects.revoked==1,"revoke not idempotent");
    Context stop;expect(stop.apply().error==LocalAgentError::None,"stop apply");(void)stop.cache.observeControl(control(stop.f,true,2,stop.now),stop.clock,stop.gates);auto status=stop.client->request(stop.command(RoutingExtensionCommand::Status,1));expect(status.status.state==RoutingState::FullTunnel&&stop.effects.revoked==1,"signed STOP left applied split");
    Context loss;expect(loss.apply().error==LocalAgentError::None,"loss apply");loss.gates.healthyVpn=false;status=loss.client->request(loss.command(RoutingExtensionCommand::Status,1));expect(status.status.state==RoutingState::FullTunnel&&loss.effects.revoked==1,"tunnel loss left direct");
    Context crash;expect(crash.apply().error==LocalAgentError::None,"crash apply");crash.agent->connectionLost();expect(crash.effects.revoked==1,"connection loss left direct");
    Context clock;expect(clock.apply().error==LocalAgentError::None,"clock apply");clock.clock.trusted=false;status=clock.client->request(clock.command(RoutingExtensionCommand::Status,1));expect(status.status.state==RoutingState::FullTunnel&&clock.effects.revoked==1,"untrusted clock left direct");
    Context lostAck;lostAck.transport->dropApplyAck=true;r=lostAck.apply();expect(r.error==LocalAgentError::Unavailable,"lost apply ACK wrong transport error");expect(r.status.state==RoutingState::FullTunnel&&lostAck.effects.applied==1&&lostAck.effects.revoked==1,"lost apply ACK not reconciled");
    Context unproven;unproven.transport->dropApplyAck=true;unproven.transport->dropRevokeAck=true;r=unproven.apply();expect(r.error==LocalAgentError::Unavailable&&r.status.state==RoutingState::RecoveryRequired,"missing cleanup ACK counted as full tunnel");
    Context fail;fail.effects.applyOk=false;r=fail.apply();expect(r.error==LocalAgentError::Rejected&&r.status.state==RoutingState::FullTunnel&&fail.effects.revoked>=1,"partial apply failure not revoked");
    Context debt;debt.effects.applyOk=false;debt.effects.revokeOk=false;r=debt.apply();expect(r.error==LocalAgentError::Rejected&&r.status.state==RoutingState::RecoveryRequired,"cleanup debt lost");expect(!debt.client->negotiate(debt.request),"cleanup debt advertised capability");
    Context bad;auto in=bad.input;auto metadata=parseRulesetJson(in.metadata);metadata["composite_sha256"]=std::string(64,'0');in.metadata=sign(metadata,3);expect(bad.client->negotiate(bad.request),"bad signature negotiation");r=bad.client->transferAndApply(bad.request,bad.owner,0,routingBundlePayload(in,control(bad.f,false,1,bad.now)),bad.content());expect(r.error==LocalAgentError::Rejected&&bad.effects.applied==0,"agent trusted GUI digest instead of full signature/bundle");
}
}
int main(){try{negotiation();std::cout<<"[PASS] default OFF/capability/auth/manual/legacy negotiation\n";wire();std::cout<<"[PASS] immutable pipe6/base shapes/strict bounded CBOR\n";staging();std::cout<<"[PASS] bounded prepare/chunks/owner/boot/epoch/expiry, no eager activation\n";applyAndRecovery();std::cout<<"[PASS] FakeAgent full verification/ACK/loss/STOP/revoke/debt\n";return 0;}catch(const std::exception& e){std::cerr<<"[FAIL] "<<e.what()<<'\n';return 1;}}
