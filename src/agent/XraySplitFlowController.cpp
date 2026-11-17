#include "agent/XraySplitFlowController.h"
#include <algorithm>
#include <exception>

namespace devour::agent::w2 {
namespace {
bool ownerValid(const XraySplitOwnerProof& p) {
    return p.fixtureProof&&p.heldJobKillOnClose&&p.dynamicSession&&p.sameFirewallOwner&&p.exactServiceScope&&
        p.ipv4&&p.ipv6&&p.portSteering&&p.authoritativeTunnelDns&&p.legacyBypassAbsent&&p.underlayInterfaceId>0&&
        !p.bootId.empty()&&!p.ownerScope.empty()&&!p.heldInstance.empty()&&p.imageDigest.size()==64&&
        !p.underlayIdentity.empty()&&canonicalSplitAddress(p.underlaySource,true).has_value()&&
        p.underlaySource.find(':')==p.underlaySource.npos&&canonicalSplitAddress(p.underlaySourceIpv6,true).has_value()&&
        p.underlaySourceIpv6.find(':')!=p.underlaySourceIpv6.npos;
}
struct FailureGuard {
    XraySplitFlowController& owner;int count{std::uncaught_exceptions()};
    ~FailureGuard(){if(std::uncaught_exceptions()>count)owner.engineOrOwnerDied();}
};
}
XraySplitFlowController::XraySplitFlowController(client::RulesetCacheStore& cache,TunnelDnsAssociationBroker& dns,
    IXraySplitNativeBackend& backend,SplitExecutionScope scope,bool synthetic,std::size_t capacity)
    :cache_(cache),dns_(dns),backend_(backend),scope_(scope),synthetic_(synthetic),capacity_(std::min<std::size_t>(capacity,4096)){}
XraySplitFlowController::~XraySplitFlowController(){engineOrOwnerDied();}
client::RulesetAction XraySplitFlowController::classifyCommon(const client::RulesetEvaluator& e,const client::RulesetDestination& d) noexcept{return e.decide(d);}
bool XraySplitFlowController::healthy(const client::RulesetCacheClock& c,const client::RulesetCacheGates& gates,const XraySplitHealth& h) {
    if(!c.trusted||c.bootId!=owner_.bootId||!h.engineAlive||!h.agentAlive||!h.tunnelHealthy||!h.guardHealthy||
        h.manualBypassEnabled||h.underlayIdentity!=owner_.underlayIdentity||c.bootElapsedMilliseconds<h.ownerHeartbeatElapsedMilliseconds||
        c.bootElapsedMilliseconds-h.ownerHeartbeatElapsedMilliseconds>=5000||!dns_.ready())return false;
    const auto cached=cache_.cached(c,gates);
    return cached.bundle&&cached.bundle->digest()==appliedDigest_&&cached.bundle->floors()==appliedFloors_;
}
bool XraySplitFlowController::activate(std::uint64_t expected,const XraySplitOwnerProof& owner,
    const TunnelDnsProfileProof& dnsProof,const client::RulesetCacheClock& c,const client::RulesetCacheGates& gates,
    const XraySplitHealth& h,bool requested) {
    FailureGuard onFailure{*this};
    if(expected!=generation_||state_==XraySplitState::Closed)return false;
    if(!quiesce(h.tunnelHealthy))return false;
    if(!requested||scope_!=SplitExecutionScope::FixtureOnly||!ownerValid(owner)||owner.bootId!=c.bootId||
        !h.engineAlive||!h.agentAlive||!h.tunnelHealthy||!h.guardHealthy||h.manualBypassEnabled||
        h.underlayIdentity!=owner.underlayIdentity||dnsProof.ownerScope!=owner.ownerScope||dnsProof.bootId!=owner.bootId||
        c.bootElapsedMilliseconds<h.ownerHeartbeatElapsedMilliseconds||c.bootElapsedMilliseconds-h.ownerHeartbeatElapsedMilliseconds>=5000)return false;
    const auto accepted=cache_.cached(c,gates);if(!accepted.bundle||generation_==client::RulesetMaximumVersion)return false;
    state_=XraySplitState::Preparing;owner_=owner;++generation_;
    if(!dns_.bind(dnsProof,generation_)){dns_.invalidate();state_=XraySplitState::FullTunnel;return false;}
    sessionOpen_=true; // Retain cleanup intent even if open partially fails.
    if(!backend_.openOwnedDynamicSession(owner_)){(void)quiesce(h.tunnelHealthy);return false;}
    evaluator_.emplace(accepted.bundle->content(),synthetic_,std::vector<std::string>{"ruleset-ports-v1","ruleset-learned-ip-v1"});
    appliedFloors_=accepted.bundle->floors();appliedDigest_=accepted.bundle->digest();state_=XraySplitState::Active;return true;
}
bool XraySplitFlowController::closeFlow(std::uint64_t id) {
    const auto it=flows_.find(id);if(it==flows_.end())return true;
    const bool removed=backend_.removeExactDynamicGrant(it->second.grant);
    const bool closed=backend_.closeSocket(it->second.grant.socketId);
    if(removed&&closed){flows_.erase(it);return true;}
    state_=XraySplitState::Closed;return false;
}
XrayFlowDecision XraySplitFlowController::admit(const XrayFlowRequest& request,const client::RulesetCacheClock& c,
    const client::RulesetCacheGates& gates,const XraySplitHealth& h) {
    FailureGuard onFailure{*this};
    if(state_!=XraySplitState::Active||!healthy(c,gates,h)){(void)quiesce(h.tunnelHealthy&&h.engineAlive&&h.agentAlive&&h.guardHealthy);return {.closed=state_==XraySplitState::Closed,.reason="full_tunnel_or_closed"};}
    auto d=request.destination;d.now=c.wallUnixSeconds;
    if(classifyCommon(*evaluator_,d)!=client::RulesetAction::Direct)return {.reason="common_protection"};
    if(!d.destinationIp||!d.protocol||!d.destinationPort||(*d.protocol!="tcp"&&*d.protocol!="udp")||*d.destinationPort<1||*d.destinationPort>65535)return {.reason="invalid_tuple"};
    const auto ip=canonicalSplitAddress(*d.destinationIp,synthetic_);if(!ip)return {.reason="numeric_public_destination_required"};
    if(*d.destinationPort==53||*d.destinationPort==853||(*d.protocol=="tcp"&&*d.destinationPort==9339))return {.reason="dns_or_port_vpn"};
    if(!request.literalOriginProven&&(!d.domain||!dns_.matches(request.dnsReceiptId,*ip,*d.domain,c,generation_)))return {.reason="dns_association_missing"};
    if(dns_.sharedIpProtected(*ip,d,*evaluator_,c))return {.reason="shared_ip_or_cname_protection"};
    if(flows_.size()>=capacity_||nextFlow_==client::RulesetMaximumVersion){(void)quiesce(h.tunnelHealthy);return {.reason="capacity_full_tunnel"};}
    const auto cached=cache_.cached(c,gates);if(!cached.bundle){(void)quiesce(h.tunnelHealthy);return {.reason="lease_full_tunnel"};}
    auto deadline=cached.usableUntilUnixSeconds;
    const auto remaining=static_cast<std::uint64_t>(deadline-c.wallUnixSeconds)*1000;
    if(c.bootElapsedMilliseconds>UINT64_MAX-remaining)return {.reason="elapsed_overflow"};
    auto elapsed=c.bootElapsedMilliseconds+remaining;
    if(!request.literalOriginProven){const auto receipt=dns_.receipt(request.dnsReceiptId);if(!receipt)return {.reason="dns_association_missing"};deadline=std::min(deadline,receipt->expiresUnixSeconds);elapsed=std::min(elapsed,receipt->expiresElapsedMilliseconds);}
    XrayDynamicGrant grant{.flowId=++nextFlow_,.generation=generation_,.underlayInterfaceId=owner_.underlayInterfaceId,
        .bootId=owner_.bootId,.heldInstance=owner_.heldInstance,.imageDigest=owner_.imageDigest,.ownerScope=owner_.ownerScope,
        .underlayIdentity=owner_.underlayIdentity,.protocol=*d.protocol,.sourceAddress=ip->find(':')==ip->npos?owner_.underlaySource:owner_.underlaySourceIpv6,.destinationAddress=*ip,
        .destinationPort=static_cast<std::uint16_t>(*d.destinationPort),.expiresElapsedMilliseconds=elapsed,.expiresUnixSeconds=deadline};
    const auto socket=backend_.createBoundUnconnectedSocket(grant);
    if(!socket)return {.reason="bound_socket_refused"};
    grant.socketId=socket->socketId;grant.sourcePort=socket->sourcePort;
    // Keep ownership/cleanup intent before any read-back refusal. A failed close
    // must not lose the only socket record needed by the next recovery attempt.
    flows_.emplace(grant.flowId,Flow{grant,request});
    if(grant.socketId.empty()||socket->sourceAddress!=grant.sourceAddress||socket->sourcePort==0||socket->heldInstance!=grant.heldInstance||
        socket->underlayIdentity!=grant.underlayIdentity||socket->underlayInterfaceId!=grant.underlayInterfaceId){
        if(!closeFlow(grant.flowId))(void)quiesce(h.tunnelHealthy);
        return {.closed=state_==XraySplitState::Closed,.reason="bind_readback_refused"};
    }
    if(!backend_.installExactDynamicGrant(grant)||!backend_.inspectExactGrantAndSocket(grant)||
        !backend_.connectExactBoundSocket(grant)||!backend_.inspectExactGrantAndSocket(grant)){
        if(!closeFlow(grant.flowId))(void)quiesce(h.tunnelHealthy);
        return {.closed=state_==XraySplitState::Closed,.reason="grant_or_connect_refused"};
    }
    return {.action=client::RulesetAction::Direct,.flowId=grant.flowId,.reason="verified_exact_direct",.grant=grant};
}
bool XraySplitFlowController::authorizeIoBatch(std::uint64_t id,const client::RulesetCacheClock& c,
    const client::RulesetCacheGates& gates,const XraySplitHealth& h) {
    FailureGuard onFailure{*this};
    if(state_!=XraySplitState::Active||!healthy(c,gates,h)){(void)quiesce(h.tunnelHealthy&&h.engineAlive&&h.agentAlive&&h.guardHealthy);return false;}
    const auto it=flows_.find(id);if(it==flows_.end())return false;const auto& f=it->second;
    if(f.grant.generation!=generation_||f.grant.bootId!=c.bootId||c.wallUnixSeconds>=f.grant.expiresUnixSeconds||
        c.bootElapsedMilliseconds>=f.grant.expiresElapsedMilliseconds||(!f.request.literalOriginProven&&
        (!f.request.destination.domain||!dns_.matches(f.request.dnsReceiptId,f.grant.destinationAddress,*f.request.destination.domain,c,generation_)))||
        dns_.sharedIpProtected(f.grant.destinationAddress,f.request.destination,*evaluator_,c)||!backend_.inspectExactGrantAndSocket(f.grant)){
        (void)closeFlow(id);return false;
    }
    return true;
}
bool XraySplitFlowController::quiesce(bool tunnelHealthy) {
    state_=XraySplitState::Quiescing;bool clean=true;
    // Revoke BEFORE close/drain, including sockets whose grant failed to commit.
    for(const auto& [id,f]:flows_)clean=backend_.removeExactDynamicGrant(f.grant)&&clean;
    for(const auto& [id,f]:flows_)clean=backend_.closeSocket(f.grant.socketId)&&clean;
    if(sessionOpen_||!flows_.empty())clean=backend_.drainAndProveNoDirectIo()&&backend_.proveOwnedDynamicInventoryEmpty()&&clean;
    if(sessionOpen_)clean=backend_.closeOwnedDynamicSession()&&clean;
    dns_.invalidate();evaluator_.reset();
    if(clean){flows_.clear();sessionOpen_=false;state_=tunnelHealthy?XraySplitState::FullTunnel:XraySplitState::Closed;}
    else state_=XraySplitState::Closed;
    return clean;
}
void XraySplitFlowController::engineOrOwnerDied() noexcept {try{(void)quiesce(false);}catch(...){state_=XraySplitState::Closed;}}
} // namespace devour::agent::w2
