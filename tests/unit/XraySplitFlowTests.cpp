#include "agent/XraySplitClientConfig.h"
#include "RulesetFixtureSupport.h"
#include <iostream>

using namespace devour::client;
using namespace devour::agent;
using namespace devour::agent::w2;
using namespace devour::tests::ruleset;
namespace {
struct Store final:IRulesetCacheBackend {
    std::map<RulesetCacheSlot,std::string> saved,temp;bool held{false};
    bool lock()override{if(held)return false;held=true;return true;}void unlock()noexcept override{held=false;}
    RulesetCacheRead read(RulesetCacheSlot s)override{auto i=saved.find(s);return i==saved.end()?RulesetCacheRead{RulesetCacheReadStatus::Missing,{}}:RulesetCacheRead{RulesetCacheReadStatus::Present,i->second};}
    std::optional<std::string> seal(RulesetCacheSlot s,std::string_view v)override{return std::to_string(static_cast<unsigned>(s))+":"+rulesetSha256(v)+":"+std::string(v);}
    std::optional<std::string> unseal(RulesetCacheSlot s,std::string_view v)override{const auto prefix=std::to_string(static_cast<unsigned>(s))+":";if(!v.starts_with(prefix)||v.size()<prefix.size()+65)return std::nullopt;const auto raw=v.substr(prefix.size()+65);if(v.substr(prefix.size(),64)!=rulesetSha256(raw))return std::nullopt;return std::string(raw);}
    bool writeTemporary(RulesetCacheSlot s,std::string_view v)override{temp[s]=v;return true;}bool flushTemporary(RulesetCacheSlot)override{return true;}
    bool replace(RulesetCacheSlot s)override{saved[s]=temp.at(s);return true;}bool flushDirectory(RulesetCacheSlot)override{return true;}
};
struct Dns final:ITunnelDnsExchange {
    std::vector<TunnelDnsAnswer> answers{{"203.0.113.10",60}};
    std::vector<std::pair<std::string,std::uint32_t>> aliases;bool fail{false},wrongResolver{false};unsigned queries{0};
    std::optional<TunnelDnsReply> query(std::string_view name,const TunnelDnsProfileProof& p)override {
        ++queries;if(fail)return std::nullopt;return TunnelDnsReply{std::string(name),wrongResolver?"192.0.2.99":p.resolver,p.privateProfileToken,p.tunnelInterfaceId,aliases,answers,true};
    }
};
struct Native final:IXraySplitNativeBackend {
    std::map<std::string,XrayDynamicGrant> sockets;std::map<std::uint64_t,XrayDynamicGrant> grants;
    std::vector<std::string> events;bool session{false},badReadback{false};std::string fail,throws;unsigned ordinal{0};
    bool step(const char* name){events.emplace_back(name);if(throws==name)throw std::runtime_error("fake_native_exception");return fail!=name;}
    bool openOwnedDynamicSession(const XraySplitOwnerProof& p)override{expect(p.dynamicSession&&p.sameFirewallOwner&&p.exactServiceScope,"invalid firewall ownership");session=true;return step("open");}
    std::optional<XraySocketProof> createBoundUnconnectedSocket(const XrayDynamicGrant& g)override{
        if(!step("socket"))return std::nullopt;auto id="socket-"+std::to_string(++ordinal);auto copy=g;copy.socketId=id;copy.sourcePort=static_cast<std::uint16_t>(40000+ordinal);sockets[id]=copy;
        return XraySocketProof{id,g.sourceAddress,g.heldInstance,fail=="bind"||badReadback?"wrong-underlay":g.underlayIdentity,copy.sourcePort,g.underlayInterfaceId};
    }
    bool installExactDynamicGrant(const XrayDynamicGrant& g)override{expect(session&&g.sourcePort>0&&g.destinationPort>0&&g.underlayInterfaceId>0&&!g.heldInstance.empty()&&g.generation>0,"broad/nonowned grant");grants[g.flowId]=g;return step("grant");}
    bool inspectExactGrantAndSocket(const XrayDynamicGrant& g)override{if(!step("inspect"))return false;auto i=grants.find(g.flowId);return i!=grants.end()&&i->second.socketId==g.socketId&&sockets.contains(g.socketId);}
    bool connectExactBoundSocket(const XrayDynamicGrant& g)override{expect(grants.contains(g.flowId),"connect before grant");return step("connect");}
    bool removeExactDynamicGrant(const XrayDynamicGrant& g)override{if(!step("remove"))return false;grants.erase(g.flowId);return true;}
    bool closeSocket(std::string_view id)override{if(!step("close"))return false;sockets.erase(std::string(id));return true;}
    bool drainAndProveNoDirectIo()override{return step("drain")&&sockets.empty();}
    bool proveOwnedDynamicInventoryEmpty()override{return step("inventory")&&grants.empty();}
    bool closeOwnedDynamicSession()override{if(!step("session-close"))return false;session=false;return true;}
};
struct Context {
    RulesetJson f=fixture();std::int64_t now=f["now"].get<std::int64_t>();RulesetTrustService trust{authorities(f),true};
    RulesetDailyInput input=fullDay(f);Store store;RulesetCacheStore cache{store,trust,"fixture-epoch"};
    RulesetCacheClock clock{now,"boot-fixture-1",100000,true};RulesetCacheGates gates{true,true,true,true,true,now+2592000};
    Dns dnsBackend;TunnelDnsAssociationBroker dns{dnsBackend,SplitExecutionScope::FixtureOnly};Native native;
    XraySplitOwnerProof owner{"boot-fixture-1","fixture-owner","held-fixture-instance",std::string(64,'a'),"underlay-fixture","203.0.113.2",17,true,true,true,true,true,true,true,true,true};
    TunnelDnsProfileProof dnsProof{"boot-fixture-1","fixture-owner","192.0.2.53","private-fixture-profile",19,true,true};
    XraySplitHealth health{true,true,true,true,false,false,100000,"underlay-fixture"};
    XraySplitFlowController controller{cache,dns,native,SplitExecutionScope::FixtureOnly,true};
    Context(){owner.underlaySourceIpv6="2001:db8:ffff::2";owner.legacyBypassAbsent=true;expect(cache.initializeFromTrustedProvisioning(clock),"baseline");expect(cache.acceptFreshBundle(input,control(f,false,1,now),clock,gates).bundle.has_value(),"verified bundle");}
    void active(){expect(controller.activate(controller.generation(),owner,dnsProof,clock,gates,health,true),"fixture activate");}
    XrayFlowRequest literal(std::string ip="203.0.113.10",std::string proto="tcp",std::uint32_t port=9340){XrayFlowRequest q;q.destination.destinationIp=ip;q.destination.protocol=proto;q.destination.destinationPort=port;q.destination.now=now;q.literalOriginProven=true;return q;}
    XrayFlowRequest named(std::string name="allowed.test"){auto q=literal();q.literalOriginProven=false;q.destination.domain=name;auto receipt=dns.query(name,clock,now+86400);expect(receipt.has_value(),"DNS receipt");q.dnsReceiptId=receipt->id;return q;}
    void tick(std::uint64_t ms){clock.bootElapsedMilliseconds+=ms;clock.wallUnixSeconds+=static_cast<std::int64_t>(ms/1000);health.ownerHeartbeatElapsedMilliseconds=clock.bootElapsedMilliseconds;}
};
void decisions() {
    Context c;c.active();auto q=c.literal();auto d=c.controller.admit(q,c.clock,c.gates,c.health);expect(d.action==RulesetAction::Direct&&d.grant&&d.grant->underlayInterfaceId==17,"direct exact grant");
    expect(c.controller.authorizeIoBatch(d.flowId,c.clock,c.gates,c.health),"direct IO lease");
    q=c.literal("192.0.2.10");q.destination.domain="allowed.test";expect(c.controller.admit(q,c.clock,c.gates,c.health).action==RulesetAction::Vpn,"IP over name allowance");
    q=c.literal();q.destination.domain="a.guard.test";expect(c.controller.admit(q,c.clock,c.gates,c.health).action==RulesetAction::Vpn,"never direct suffix");
    q.destination.domain="blocked.test";expect(c.controller.admit(q,c.clock,c.gates,c.health).action==RulesetAction::Vpn,"blocked via VPN");
    expect(c.controller.admit(c.literal("203.0.113.10","tcp",9339),c.clock,c.gates,c.health).action==RulesetAction::Vpn,"TCP9339");
    expect(c.controller.admit(c.literal("203.0.113.10","udp",9339),c.clock,c.gates,c.health).action==RulesetAction::Direct,"UDP9339");
    expect(c.controller.admit(c.literal("2001:db8:2::1"),c.clock,c.gates,c.health).action==RulesetAction::Direct,"IPv6 direct");
    expect(c.controller.admit(c.literal("2001:db8:1::1"),c.clock,c.gates,c.health).action==RulesetAction::Vpn,"IPv6 protection");
    expect(c.controller.admit(c.literal("::ffff:192.0.2.10"),c.clock,c.gates,c.health).action==RulesetAction::Vpn,"mapped IP protection");
    expect(c.controller.admit(c.literal("10.0.0.1"),c.clock,c.gates,c.health).action==RulesetAction::Vpn,"LAN does not get default direct");
    expect(c.controller.admit(c.literal("203.0.113.10","udp",53),c.clock,c.gates,c.health).action==RulesetAction::Vpn,"all DNS tunnel");
    expect(c.controller.admit(c.literal("203.0.113.10","tcp",853),c.clock,c.gates,c.health).action==RulesetAction::Vpn,"TCP encrypted DNS tunnel");
    expect(c.controller.admit(c.literal("203.0.113.10","udp",853),c.clock,c.gates,c.health).action==RulesetAction::Vpn,"UDP encrypted DNS tunnel");
    auto unknown=c.literal();unknown.literalOriginProven=false;expect(c.controller.admit(unknown,c.clock,c.gates,c.health).action==RulesetAction::Vpn,"ambiguous origin direct");
    expect(c.controller.quiesce(true)&&c.native.grants.empty()&&c.native.sockets.empty(),"drain");
    auto remove=std::find(c.native.events.begin(),c.native.events.end(),"remove"),close=std::find(c.native.events.begin(),c.native.events.end(),"close");expect(remove<close,"close before revoke");
}
void dnsLifecycle() {
    Context c;c.active();c.dnsBackend.aliases={{"alias.test",2}};auto q=c.named();auto d=c.controller.admit(q,c.clock,c.gates,c.health);expect(d.action==RulesetAction::Direct,"named direct");c.tick(2000);
    expect(!c.controller.authorizeIoBatch(d.flowId,c.clock,c.gates,c.health)&&c.native.sockets.empty(),"CNAME TTL did not close established IO");
    Context shared;shared.active();auto allowed=shared.named();auto flow=shared.controller.admit(allowed,shared.clock,shared.gates,shared.health);expect(flow.action==RulesetAction::Direct,"shared initial direct");
    (void)shared.named("guard.test");expect(!shared.controller.authorizeIoBatch(flow.flowId,shared.clock,shared.gates,shared.health),"new shared-IP protection did not revoke old direct");
    expect(shared.controller.admit(allowed,shared.clock,shared.gates,shared.health).action==RulesetAction::Vpn,"shared-IP allowance over protection");
    Context lost;lost.active();auto named=lost.named();flow=lost.controller.admit(named,lost.clock,lost.gates,lost.health);lost.dns.invalidate();expect(!lost.controller.authorizeIoBatch(flow.flowId,lost.clock,lost.gates,lost.health),"association loss kept IO");
    Context zero;zero.active();zero.dnsBackend.answers[0].ttlSeconds=0;expect(!zero.dns.query("allowed.test",zero.clock,zero.now+86400),"TTL0 reused");
    Context bad;bad.active();bad.dnsBackend.wrongResolver=true;expect(!bad.dns.query("allowed.test",bad.clock,bad.now+86400),"public/wrong resolver accepted");
    bad.dnsBackend.wrongResolver=false;bad.dnsBackend.answers[0].address="127.0.0.1";expect(!bad.dns.query("allowed.test",bad.clock,bad.now+86400),"rebinding private accepted");
    bad.dnsBackend.fail=true;expect(!bad.dns.query("allowed.test",bad.clock,bad.now+86400),"DNS failure created receipt");
    Context cap;TunnelDnsAssociationBroker small(cap.dnsBackend,SplitExecutionScope::FixtureOnly,1);expect(small.bind(cap.dnsProof,1),"capacity bind");expect(small.query("guard.test",cap.clock,cap.now+86400).has_value(),"first receipt");expect(!small.query("allowed.test",cap.clock,cap.now+86400)&&small.safetyFailed(),"capacity LRU evicted protection");
}
void faultsAndChanges() {
    for(const bool throwing:{false,true}){Context c;if(throwing)c.native.throws="open";else c.native.fail="open";try{expect(!c.controller.activate(0,c.owner,c.dnsProof,c.clock,c.gates,c.health,true),"partial open accepted");}catch(const std::exception&){expect(throwing,"unexpected open exception");}expect(!c.native.session&&c.native.grants.empty()&&c.native.sockets.empty(),"partial open lost session cleanup intent");}
    for(const auto fault:{"socket","bind","grant","inspect","connect"}){Context c;c.active();c.native.fail=fault;auto d=c.controller.admit(c.literal(),c.clock,c.gates,c.health);expect(d.action==RulesetAction::Vpn&&c.native.sockets.empty()&&c.native.grants.empty(),"failed boundary retained grant/socket");}
    for(const auto fault:{"remove","close","drain","inventory","session-close"}){Context c;c.active();expect(c.controller.admit(c.literal(),c.clock,c.gates,c.health).action==RulesetAction::Direct,"fault baseline");c.native.fail=fault;expect(!c.controller.quiesce(true)&&c.controller.state()==XraySplitState::Closed,"cleanup failure claimed full tunnel");c.native.fail.clear();expect(c.controller.quiesce(true),"cleanup debt recovery");}
    Context readback;readback.active();readback.native.badReadback=true;readback.native.fail="close";auto refused=readback.controller.admit(readback.literal(),readback.clock,readback.gates,readback.health);expect(refused.closed&&readback.controller.state()==XraySplitState::Closed&&!readback.native.sockets.empty(),"readback close failure lost debt or claimed VPN");readback.native.fail.clear();expect(readback.controller.quiesce(true)&&readback.native.sockets.empty(),"readback debt could not retry");
    Context dnsDead;dnsDead.active();auto literal=dnsDead.controller.admit(dnsDead.literal(),dnsDead.clock,dnsDead.gates,dnsDead.health);dnsDead.dns.invalidate();expect(!dnsDead.controller.authorizeIoBatch(literal.flowId,dnsDead.clock,dnsDead.gates,dnsDead.health)&&dnsDead.native.sockets.empty(),"DNS broker loss kept literal flow");
    Context exception;exception.active();exception.native.throws="connect";try{(void)exception.controller.admit(exception.literal(),exception.clock,exception.gates,exception.health);}catch(const std::exception&){}expect(exception.controller.state()==XraySplitState::Closed&&exception.native.sockets.empty(),"exception left active IO");
    Context change;change.active();auto named=change.named();auto old=change.controller.admit(named,change.clock,change.gates,change.health);const auto generation=change.controller.generation();expect(change.controller.activate(generation,change.owner,change.dnsProof,change.clock,change.gates,change.health,true),"generation activation");expect(!change.controller.authorizeIoBatch(old.flowId,change.clock,change.gates,change.health)&&change.native.sockets.empty(),"mid-flow generation retained direct");expect(!change.dns.matches(named.dnsReceiptId,"203.0.113.10","allowed.test",change.clock,change.controller.generation()),"old DNS epoch reused");
    Context stop;stop.active();auto f=stop.controller.admit(stop.literal(),stop.clock,stop.gates,stop.health);(void)stop.cache.observeControl(control(stop.f,true,2,stop.now),stop.clock,stop.gates);expect(!stop.controller.authorizeIoBatch(f.flowId,stop.clock,stop.gates,stop.health)&&stop.controller.state()==XraySplitState::FullTunnel,"STOP not full tunnel");
    Context expiry;expiry.active();f=expiry.controller.admit(expiry.literal(),expiry.clock,expiry.gates,expiry.health);expiry.tick(86400000);expect(!expiry.controller.authorizeIoBatch(f.flowId,expiry.clock,expiry.gates,expiry.health)&&expiry.native.grants.empty(),"24h expiry kept grant");
    Context heartbeat;heartbeat.active();f=heartbeat.controller.admit(heartbeat.literal(),heartbeat.clock,heartbeat.gates,heartbeat.health);heartbeat.clock.bootElapsedMilliseconds+=5000;expect(!heartbeat.controller.authorizeIoBatch(f.flowId,heartbeat.clock,heartbeat.gates,heartbeat.health)&&heartbeat.native.grants.empty(),"missed heartbeat continued established flow");
    Context strict;strict.health.strict=true;strict.active();f=strict.controller.admit(strict.literal(),strict.clock,strict.gates,strict.health);strict.health.tunnelHealthy=false;expect(!strict.controller.authorizeIoBatch(f.flowId,strict.clock,strict.gates,strict.health)&&strict.controller.state()==XraySplitState::Closed,"Strict loss left network open");
    Context death;death.active();(void)death.controller.admit(death.literal(),death.clock,death.gates,death.health);death.controller.engineOrOwnerDied();expect(death.controller.state()==XraySplitState::Closed&&death.native.grants.empty()&&death.native.sockets.empty(),"engine death retained direct");
    XraySplitFlowController restart(death.cache,death.dns,death.native);expect(restart.state()==XraySplitState::FullTunnel&&!restart.activate(0,death.owner,death.dnsProof,death.clock,death.gates,death.health,true),"agent restart/native proof manufactured split");
    Context manual;manual.health.manualBypassEnabled=true;expect(!manual.controller.activate(0,manual.owner,manual.dnsProof,manual.clock,manual.gates,manual.health,true),"manual combined");
    Context residual;residual.owner.legacyBypassAbsent=false;expect(!residual.controller.activate(0,residual.owner,residual.dnsProof,residual.clock,residual.gates,residual.health,true),"unproved legacy bypass cleanup accepted");
}
void renderer() {
    Context c;auto bundle=c.trust.verifyDaily(c.input,c.now);XrayRealityConfiguration config;
    config.endpoint.address.address.family=WireGuardAddressFamily::Ipv4;config.endpoint.address.address.bytes={203,0,113,9};config.endpoint.address.port=443;
    config.userId.fill(0x11);config.userId[6]=0x41;config.userId[8]=0x81;config.realityPublicKey.fill(0x22);config.serverName="www.example.com";config.shortIdBytes=4;config.shortId.fill(0x33);config.mtu=1400;
    auto rendered=renderXrayW2Client(config,"fixture-interface",bundle,1,true);expect(!rendered.splitAllowed&&rendered.refusalReason=="native_proof_missing"&&!XraySplitNativeCapabilityClaimed,"renderer claimed native readiness");
    const auto json=RulesetJson::parse(std::string_view(reinterpret_cast<const char*>(rendered.fullTunnelRuntimeJson.bytes().data()),rendered.fullTunnelRuntimeJson.bytes().size()));
    expect(json["inbounds"].size()==1&&json["inbounds"][0]["protocol"]=="tun"&&!json.contains("api")&&json["outbounds"].size()==1&&json["outbounds"][0]["tag"]=="devour-reality","renderer listener/proxy/direct leak");
}
RulesetDestination destination(const RulesetJson& i) {
    RulesetDestination d;if(i.contains("preset"))d.preset=i["preset"].get<std::string>();
    if(i.contains("domain")&&!i["domain"].is_null())d.domain=i["domain"].get<std::string>();if(i.contains("destination_ip")&&!i["destination_ip"].is_null())d.destinationIp=i["destination_ip"].get<std::string>();
    d.dnsFailed=i.contains("dns_failed")&&(!i["dns_failed"].is_boolean()||i["dns_failed"].get<bool>());
    if(i.contains("proto")&&i["proto"].is_string())d.protocol=i["proto"].get<std::string>();
    if(i.contains("destination_port")&&i["destination_port"].is_number_unsigned()&&i["destination_port"].get<std::uint64_t>()<=65535)d.destinationPort=i["destination_port"].get<std::uint32_t>();d.now=i.value("now",0LL);return d;
}
void oracle(const RulesetJson& f,const std::string& output) {
    const auto& content=f["content"];RulesetEvaluator evaluator(content,content["synthetic"].get<bool>(),{"ruleset-ports-v1","ruleset-learned-ip-v1"});RulesetJson rows=RulesetJson::array();
    for(const auto& v:f["vectors"]){const auto d=destination(v["input"]);const auto action=XraySplitFlowController::classifyCommon(evaluator,d);const auto text=action==RulesetAction::Direct?"direct":"vpn";expect(text==v["expected"].get<std::string>(),"Xray/common differential mismatch");rows.push_back({{"input",v["input"]},{"expected",v["expected"]},{"common_cpp_decision",text}});}
    if(!output.empty()){std::ofstream file(output,std::ios::binary);expect(bool(file),"transcript path");file<<RulesetJson{{"schema",1U},{"vectors",rows}}.dump();expect(bool(file),"transcript write");}
    std::cout<<"Xray common decision vectors="<<rows.size()<<" PASS\n";
}
}
int main(int argc,char** argv){try{if(argc==5&&std::string_view(argv[1])=="--oracle"&&std::string_view(argv[3])=="--transcript"){std::ifstream file(argv[2],std::ios::binary);expect(bool(file),"oracle input");oracle(RulesetJson::parse(file),argv[4]);return 0;}decisions();dnsLifecycle();faultsAndChanges();renderer();oracle(fixture(),{});std::cout<<"[PASS] Xray decisions/DNS/grant faults/lifecycle/renderer native gate\n";return 0;}catch(const std::exception& e){std::cerr<<"[FAIL] "<<e.what()<<'\n';return 1;}}
