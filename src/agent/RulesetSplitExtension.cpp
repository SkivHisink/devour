#include "agent/RulesetSplitExtension.h"
#include <algorithm>
#include <set>
#include <openssl/rand.h>

namespace devour::agent {
namespace {
using J=nlohmann::json;
bool opaque(std::string_view s) {return !s.empty()&&s.size()<=128&&std::all_of(s.begin(),s.end(),[](char c){return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')||c=='-'||c=='_';});}
bool digest(std::string_view s) {return s.size()==64&&std::all_of(s.begin(),s.end(),[](char c){return (c>='a'&&c<='f')||(c>='0'&&c<='9');});}
void require(bool ok) {if(!ok)throw std::runtime_error("routing_extension_contract");}
bool array(const J& j,std::size_t n) {return j.is_array()&&j.size()==n;}
std::uint64_t u(const J& j,std::uint64_t max=client::RulesetMaximumVersion) {require(j.is_number_unsigned());const auto v=j.get<std::uint64_t>();require(v<=max);return v;}
bool b(const J& j) {require(j.is_boolean());return j.get<bool>();}
std::string text(const J& j,bool empty=false) {require(j.is_string());const auto s=j.get<std::string>();require((empty&&s.empty())||opaque(s));return s;}
std::string hash(const J& j,bool empty=false) {require(j.is_string());const auto s=j.get<std::string>();require((empty&&s.empty())||digest(s));return s;}
bool bindingValid(const RoutingSessionBinding& x) {return opaque(x.ownerScope)&&opaque(x.profileId)&&opaque(x.deviceId)&&opaque(x.candidateId)&&x.manifestVersion>0&&x.manifestVersion<=client::RulesetMaximumVersion&&x.tunnelGeneration>0&&x.tunnelGeneration<=client::RulesetMaximumVersion&&static_cast<unsigned>(x.engine)<=3;}
J binding(const RoutingSessionBinding& x) {return J::array({x.ownerScope,x.profileId,x.deviceId,x.candidateId,x.manifestVersion,x.tunnelGeneration,static_cast<unsigned>(x.engine)});}
RoutingSessionBinding binding(const J& j) {require(array(j,7));RoutingSessionBinding x{text(j[0]),text(j[1]),text(j[2]),text(j[3]),u(j[4]),u(j[5]),static_cast<RoutingEngine>(u(j[6],3))};require(bindingValid(x));return x;}
J capabilities(const RoutingCapabilitiesV1& c) {
    J engines=J::array();for(const auto& e:c.engines)engines.push_back(J::array({static_cast<unsigned>(e.engine),e.ready,e.ipv4,e.ipv6,e.tunnelDnsAssociation,e.portSteering,e.dynamicDirectGrants,e.protectedVpn,e.authoritativeDnsCoverage}));
    return J::array({"routing_capabilities_v1",c.available,c.contractVersion,c.semanticsVersion,c.bootId,c.sessionEpoch,c.maximumBundleBytes,c.maximumChunkBytes,c.preparedLifetimeMilliseconds,c.dailyLearned,c.learnedIp,c.ports,engines});
}
RoutingCapabilitiesV1 capabilities(const J& j) {
    require(array(j,13)&&j[0]=="routing_capabilities_v1");RoutingCapabilitiesV1 c;
    c.available=b(j[1]);c.contractVersion=static_cast<std::uint32_t>(u(j[2],1));c.semanticsVersion=static_cast<std::uint32_t>(u(j[3],1));
    require(c.contractVersion==1&&c.semanticsVersion==1);c.bootId=text(j[4],!c.available);c.sessionEpoch=u(j[5]);
    c.maximumBundleBytes=static_cast<std::size_t>(u(j[6],MaximumRoutingBundleBytes));c.maximumChunkBytes=static_cast<std::size_t>(u(j[7],MaximumRoutingChunkBytes));
    c.preparedLifetimeMilliseconds=static_cast<std::uint32_t>(u(j[8],30000));c.dailyLearned=b(j[9]);c.learnedIp=b(j[10]);c.ports=b(j[11]);
    require(j[12].is_array()&&j[12].size()<=4);std::set<unsigned> unique;
    for(const auto& row:j[12]) {require(array(row,9));auto engine=static_cast<unsigned>(u(row[0],3));require(unique.insert(engine).second);
        c.engines.push_back({static_cast<RoutingEngine>(engine),b(row[1]),b(row[2]),b(row[3]),b(row[4]),b(row[5]),b(row[6]),b(row[7]),b(row[8])});}
    return c;
}
struct FrameBounds final:nlohmann::json_sax<J> {
    std::size_t depth{0},nodes{0};bool ok(){return ++nodes<=512;}
    bool null()override{return ok();}bool boolean(bool)override{return ok();}
    bool number_integer(number_integer_t)override{return ok();}bool number_unsigned(number_unsigned_t)override{return ok();}
    bool number_float(number_float_t,const string_t&)override{return false;}
    bool string(string_t& s)override{return s.size()<=256&&ok();}
    bool binary(binary_t& v)override{return v.size()<=MaximumRoutingChunkBytes&&ok();}
    bool start_object(std::size_t)override{return false;}bool key(string_t&)override{return false;}bool end_object()override{return false;}
    bool start_array(std::size_t n)override{return n<=64&&++depth<=16&&ok();}bool end_array()override{require(depth>0);--depth;return true;}
    bool parse_error(std::size_t,const std::string&,const nlohmann::detail::exception&)override{return false;}
};
J parse(const LocalAgentWireBytes& frame) {
    require(!frame.empty()&&frame.size()<=MaximumRoutingChunkBytes+4096&&frame.size()<=MaximumAgentRequestBytes);
    FrameBounds bounds;require(J::sax_parse(frame,&bounds,J::input_format_t::cbor,true));return J::from_cbor(frame,true,true);
}
void contextValid(const LocalAgentRequestContext& c,bool mutation) {
    require(isCanonicalRequestId(c.requestId)&&c.deadlineUnixMilliseconds>0&&c.idempotencyKey.size()<=128);
    require(!mutation||!c.idempotencyKey.empty());
    require(mutation||c.idempotencyKey.empty());
    require(std::all_of(c.idempotencyKey.begin(),c.idempotencyKey.end(),[](char x){return (x>='a'&&x<='z')||(x>='A'&&x<='Z')||(x>='0'&&x<='9')||x=='_'||x=='-'||x==':'||x=='.';}));
}
bool mutation(RoutingExtensionCommand c) {return c!=RoutingExtensionCommand::Capabilities&&c!=RoutingExtensionCommand::Status;}
J requestPayload(const RoutingRequestV1& q) {
    switch(q.command) {
    case RoutingExtensionCommand::Capabilities:return nullptr;
    case RoutingExtensionCommand::Prepare:return J::array({"routing_prepare_v1",binding(q.binding),q.bootId,q.expectedAppliedEpoch,q.totalBytes,q.bundleSha256,q.contentDigest});
    case RoutingExtensionCommand::Chunk:return J::array({"routing_chunk_v1",binding(q.binding),q.bootId,q.expectedAppliedEpoch,q.operationId,q.offset,J::binary(q.chunk)});
    case RoutingExtensionCommand::Apply:return J::array({"routing_apply_v1",binding(q.binding),q.bootId,q.expectedAppliedEpoch,q.operationId});
    case RoutingExtensionCommand::Revoke:return J::array({"routing_revoke_v1",binding(q.binding),q.bootId,q.expectedAppliedEpoch});
    case RoutingExtensionCommand::Status:return J::array({"routing_status_request_v1",binding(q.binding),q.bootId,q.expectedAppliedEpoch});
    }throw std::runtime_error("routing_command");
}
RoutingReplyV1 unavailable(const std::string& id,LocalAgentError error=LocalAgentError::Unavailable) {return {.requestId=id,.error=error};}
std::string freshRequestId() {
    std::array<unsigned char,16> raw{};require(RAND_bytes(raw.data(),static_cast<int>(raw.size()))==1);
    raw[6]=static_cast<unsigned char>((raw[6]&15U)|64U);raw[8]=static_cast<unsigned char>((raw[8]&63U)|128U);
    constexpr char h[]="0123456789abcdef";std::string out;out.reserve(36);
    for(std::size_t i=0;i<raw.size();++i){if(i==4||i==6||i==8||i==10)out+='-';out+=h[raw[i]>>4];out+=h[raw[i]&15];}return out;
}
}
bool routingCapabilitiesUsable(const RoutingCapabilitiesV1& c,const RoutingSessionBinding& owner) noexcept {
    if(!bindingValid(owner)||!c.available||c.contractVersion!=1||c.semanticsVersion!=1||!opaque(c.bootId)||c.sessionEpoch==0||
        !c.dailyLearned||!c.learnedIp||!c.ports||c.maximumBundleBytes==0||c.maximumBundleBytes>MaximumRoutingBundleBytes||
        c.sessionEpoch>client::RulesetMaximumVersion||c.maximumChunkBytes==0||c.maximumChunkBytes>MaximumRoutingChunkBytes||c.preparedLifetimeMilliseconds==0||c.preparedLifetimeMilliseconds>30000||c.engines.size()>4)return false;
    std::set<unsigned> engines;for(const auto& e:c.engines)if(static_cast<unsigned>(e.engine)>3||!engines.insert(static_cast<unsigned>(e.engine)).second)return false;
    const auto row=std::find_if(c.engines.begin(),c.engines.end(),[&](const auto& e){return e.engine==owner.engine;});
    return row!=c.engines.end()&&row->ready&&row->ipv4&&row->ipv6&&row->tunnelDnsAssociation&&row->portSteering&&row->dynamicDirectGrants&&row->protectedVpn&&row->authoritativeDnsCoverage;
}
LocalAgentWireBytes encodeRoutingRequest(const RoutingRequestV1& q) {
    contextValid(q.context,mutation(q.command));return J::to_cbor(J::array({LocalAgentProtocolVersion,3U,static_cast<unsigned>(q.command),J::array({q.context.requestId,q.context.deadlineUnixMilliseconds,q.context.idempotencyKey}),requestPayload(q)}));
}
std::optional<RoutingRequestV1> decodeRoutingRequest(const LocalAgentWireBytes& frame) noexcept {
    try {
        const auto j=parse(frame);require(array(j,5)&&u(j[0],6)==LocalAgentProtocolVersion&&u(j[1],3)==3);
        auto command=u(j[2],37);require(command>=32);RoutingRequestV1 q;q.command=static_cast<RoutingExtensionCommand>(command);
        require(array(j[3],3));q.context={j[3][0].get<std::string>(),static_cast<std::int64_t>(u(j[3][1],253402300799000ULL)),j[3][2].get<std::string>()};contextValid(q.context,mutation(q.command));const auto& p=j[4];
        if(q.command==RoutingExtensionCommand::Capabilities)require(p.is_null());
        else if(q.command==RoutingExtensionCommand::Chunk) {require(array(p,7)&&p[0]=="routing_chunk_v1");q.binding=binding(p[1]);q.bootId=text(p[2]);q.expectedAppliedEpoch=u(p[3]);q.operationId=text(p[4]);q.offset=static_cast<std::size_t>(u(p[5],MaximumRoutingBundleBytes));require(p[6].is_binary());q.chunk=p[6].get_binary();require(!q.chunk.empty()&&q.chunk.size()<=MaximumRoutingChunkBytes);}
        else {
            const auto n=q.command==RoutingExtensionCommand::Prepare?7U:q.command==RoutingExtensionCommand::Apply?5U:4U;require(array(p,n));
            const char* tag=q.command==RoutingExtensionCommand::Prepare?"routing_prepare_v1":q.command==RoutingExtensionCommand::Apply?"routing_apply_v1":q.command==RoutingExtensionCommand::Revoke?"routing_revoke_v1":"routing_status_request_v1";
            require(p[0]==tag);q.binding=binding(p[1]);q.bootId=text(p[2]);q.expectedAppliedEpoch=u(p[3]);
            if(q.command==RoutingExtensionCommand::Prepare) {q.totalBytes=static_cast<std::size_t>(u(p[4],MaximumRoutingBundleBytes));require(q.totalBytes>0);q.bundleSha256=hash(p[5]);q.contentDigest=hash(p[6]);}
            else if(q.command==RoutingExtensionCommand::Apply)q.operationId=text(p[4]);
        }
        return q;
    }catch(...){return std::nullopt;}
}
LocalAgentWireBytes encodeRoutingReply(const RoutingReplyV1& r) {
    J payload=r.capabilities?capabilities(*r.capabilities):J::array({"routing_status_v1",r.operationId,static_cast<unsigned>(r.status.state),r.status.appliedEpoch,r.status.bootId,r.status.contentDigest});
    return J::to_cbor(J::array({LocalAgentProtocolVersion,4U,r.requestId,static_cast<unsigned>(r.error),payload}));
}
std::optional<RoutingReplyV1> decodeRoutingReply(const LocalAgentWireBytes& frame) noexcept {
    try {
        const auto j=parse(frame);require(array(j,5)&&u(j[0],6)==LocalAgentProtocolVersion&&u(j[1],4)==4);RoutingReplyV1 r;
        r.requestId=j[2].get<std::string>();require(isCanonicalRequestId(r.requestId));r.error=static_cast<LocalAgentError>(u(j[3],static_cast<unsigned>(LocalAgentError::ProfileNotYetValid)));
        const auto& p=j[4];require(p.is_array()&&!p.empty());
        if(p[0]=="routing_capabilities_v1")r.capabilities=capabilities(p);
        else {require(array(p,6)&&p[0]=="routing_status_v1");r.operationId=text(p[1],true);r.status={static_cast<RoutingState>(u(p[2],3)),u(p[3]),text(p[4],true),hash(p[5],true)};
            require(r.status.state!=RoutingState::Applied||(!r.status.bootId.empty()&&!r.status.contentDigest.empty()&&r.status.appliedEpoch>0));}
        return r;
    }catch(...){return std::nullopt;}
}
std::string routingBundlePayload(const client::RulesetDailyInput& in,std::string_view control) {
    return client::canonicalRulesetJson(J{{"input",{{"metadata",in.metadata},{"master",in.master},{"learned",in.learned},{"master_blobs",in.masterBlobs},{"learned_blobs",in.learnedBlobs}}},{"control",control}});
}

struct RoutingExtensionAgent::State {
    client::RulesetCacheStore& cache;IRoutingApplyEffects& effects;RoutingCapabilitiesV1 caps;RoutingSessionBinding owner;
    bool authenticated,enabled,manual,active{false},debt{false};std::uint64_t epoch{0},operationCounter{0};
    struct Prepared {RoutingRequestV1 request;std::string id;std::uint64_t elapsed{0};std::string bytes;};
    std::optional<Prepared> prepared;std::string activeDigest,lastOperation,lastKey;std::uint64_t lastExpected{0};
    State(client::RulesetCacheStore& s,IRoutingApplyEffects& e,RoutingCapabilitiesV1 c,RoutingSessionBinding o,bool a,bool on,bool m):cache(s),effects(e),caps(std::move(c)),owner(std::move(o)),authenticated(a),enabled(on),manual(m){}
    RoutingStatusV1 status() const {return {debt?RoutingState::RecoveryRequired:active?RoutingState::Applied:prepared?RoutingState::Prepared:RoutingState::FullTunnel,epoch,caps.bootId,activeDigest};}
    void revoke() {
        prepared.reset();lastOperation.clear();lastKey.clear();
        if(active||debt) {
            const bool removed=effects.revokeOwnedSplit();debt=!removed;active=false;activeDigest.clear();
            require(epoch<client::RulesetMaximumVersion);++epoch;
        }
    }
};
RoutingExtensionAgent::RoutingExtensionAgent(client::RulesetCacheStore& s,IRoutingApplyEffects& e,RoutingCapabilitiesV1 c,RoutingSessionBinding o,bool a,bool on,bool manual)
    :state_(std::make_unique<State>(s,e,std::move(c),std::move(o),a,on,manual)){}
RoutingExtensionAgent::~RoutingExtensionAgent(){connectionLost();}
void RoutingExtensionAgent::connectionLost() noexcept {try{state_->revoke();}catch(...){state_->debt=true;state_->active=false;state_->prepared.reset();}}
RoutingReplyV1 RoutingExtensionAgent::handle(const RoutingRequestV1& q,const client::RulesetCacheClock& clock,const client::RulesetCacheGates& gates) noexcept {
    auto& s=*state_;RoutingReplyV1 reply{.requestId=q.context.requestId};
    try {
        require(decodeRoutingRequest(encodeRoutingRequest(q)).has_value());
        if(!s.authenticated){reply.error=LocalAgentError::AuthenticationRequired;return reply;}
        if(!s.enabled)return reply;
        require(clock.trusted&&clock.wallUnixSeconds>0&&clock.wallUnixSeconds<=253402300799LL&&clock.bootId==s.caps.bootId);
        const auto millis=clock.wallUnixSeconds*1000;
        require(q.context.deadlineUnixMilliseconds>millis&&q.context.deadlineUnixMilliseconds-millis<=60000);
        if(s.prepared&&(clock.bootElapsedMilliseconds<s.prepared->elapsed||clock.bootElapsedMilliseconds-s.prepared->elapsed>=s.caps.preparedLifetimeMilliseconds))s.prepared.reset();
        if(s.active&&!s.cache.cached(clock,gates).bundle)s.revoke();
        if(q.command==RoutingExtensionCommand::Capabilities) {
            auto c=s.caps;c.available=c.available&&!s.debt&&!s.manual&&gates.featureEnabled&&gates.healthyVpn;
            reply.error=LocalAgentError::None;reply.capabilities=c;return reply;
        }
        require(q.bootId==s.caps.bootId);
        require(q.binding==s.owner);
        if(q.command==RoutingExtensionCommand::Revoke) {require(q.expectedAppliedEpoch<=s.epoch);s.revoke();reply.error=s.debt?LocalAgentError::Rejected:LocalAgentError::None;reply.status=s.status();return reply;}
        if(!routingCapabilitiesUsable(s.caps,s.owner)||s.debt||s.manual||!gates.featureEnabled||!gates.dailyLearned||!gates.learnedIp||!gates.ports||!gates.healthyVpn||gates.authorizationExpiresAt<=clock.wallUnixSeconds) {s.revoke();reply.status=s.status();return reply;}
        if(q.command==RoutingExtensionCommand::Status){require(q.expectedAppliedEpoch<=s.epoch);reply.error=LocalAgentError::None;reply.status=s.status();return reply;}
        if(q.command==RoutingExtensionCommand::Prepare) {
            require(q.expectedAppliedEpoch==s.epoch&&q.totalBytes<=s.caps.maximumBundleBytes);
            if(s.prepared) {const auto& before=s.prepared->request;require(before.context.idempotencyKey==q.context.idempotencyKey&&before.binding==q.binding&&before.expectedAppliedEpoch==q.expectedAppliedEpoch&&before.bundleSha256==q.bundleSha256&&before.contentDigest==q.contentDigest&&before.totalBytes==q.totalBytes);}
            else {require(s.operationCounter<client::RulesetMaximumVersion);++s.operationCounter;const auto op="rsplit-"+freshRequestId();s.prepared=State::Prepared{q,op,clock.bootElapsedMilliseconds,{}};}
            reply.error=LocalAgentError::None;reply.operationId=s.prepared->id;reply.status=s.status();return reply;
        }
        if(q.command==RoutingExtensionCommand::Apply&&s.active&&q.operationId==s.lastOperation&&q.context.idempotencyKey==s.lastKey&&q.expectedAppliedEpoch==s.lastExpected&&s.epoch==s.lastExpected+1) {reply.error=LocalAgentError::None;reply.status=s.status();return reply;}
        require(s.prepared&&q.operationId==s.prepared->id);
        auto& p=*s.prepared;
        if(q.command==RoutingExtensionCommand::Chunk) {
            require(q.expectedAppliedEpoch==s.epoch&&q.expectedAppliedEpoch==p.request.expectedAppliedEpoch&&q.binding==p.request.binding&&q.chunk.size()<=s.caps.maximumChunkBytes&&q.offset<=p.bytes.size()&&q.offset+q.chunk.size()<=p.request.totalBytes);
            const std::string raw(q.chunk.begin(),q.chunk.end());
            if(q.offset<p.bytes.size())require(q.offset+raw.size()<=p.bytes.size()&&p.bytes.compare(q.offset,raw.size(),raw)==0);
            else p.bytes+=raw;
            reply.error=LocalAgentError::None;reply.operationId=p.id;reply.status=s.status();return reply;
        }
        require(q.command==RoutingExtensionCommand::Apply&&q.expectedAppliedEpoch==s.epoch&&s.epoch==p.request.expectedAppliedEpoch&&s.epoch<client::RulesetMaximumVersion);
        require(p.bytes.size()==p.request.totalBytes&&client::rulesetSha256(p.bytes)==p.request.bundleSha256);
        auto doc=client::parseRulesetJson(p.bytes,MaximumRoutingBundleBytes);require(client::canonicalRulesetJson(doc)==p.bytes&&doc.is_object()&&doc.size()==2&&doc.contains("input")&&doc.contains("control"));
        const auto& in=doc["input"];require(in.is_object()&&in.size()==5&&in.contains("metadata")&&in.contains("master")&&in.contains("learned")&&in.contains("master_blobs")&&in.contains("learned_blobs"));
        client::RulesetDailyInput input{in["metadata"].get<std::string>(),in["master"].get<std::string>(),in["learned"].get<std::string>(),in["master_blobs"].get<client::RulesetBlobs>(),in["learned_blobs"].get<client::RulesetBlobs>()};
        auto accepted=s.cache.acceptFreshBundle(input,doc["control"].get<std::string>(),clock,gates);
        if(!accepted.bundle||accepted.bundle->digest()!=p.request.contentDigest) {s.revoke();reply.error=LocalAgentError::Rejected;reply.status=s.status();return reply;}
        const auto op=p.id;const auto key=q.context.idempotencyKey;const auto before=s.epoch;
        // There is no native effects implementation/link in phase1.
        if(!s.effects.applyVerifiedBundle(*accepted.bundle,s.epoch+1)) {s.debt=true;s.revoke();reply.error=LocalAgentError::Rejected;reply.status=s.status();return reply;}
        ++s.epoch;s.active=true;s.activeDigest=accepted.bundle->digest();s.prepared.reset();s.lastOperation=op;s.lastKey=key;s.lastExpected=before;
        reply.error=LocalAgentError::None;reply.status=s.status();return reply;
    }catch(...) {
        try{s.revoke();}catch(...){s.debt=true;s.active=false;s.prepared.reset();s.activeDigest.clear();}
        reply.error=LocalAgentError::Rejected;reply.status=s.status();return reply;
    }
}
RoutingExtensionClient::RoutingExtensionClient(IRoutingExtensionTransport& t,LocalAgentCapabilities base,bool enabled):transport_(t),base_(std::move(base)),enabled_(enabled){}
bool RoutingExtensionClient::negotiate(const LocalAgentRequestContext& c) {
    negotiated_.reset();if(!enabled_||!base_.available||base_.protocolVersion!=LocalAgentProtocolVersion||!base_.sessionCommandsAvailable||base_.supportedProtocols.empty()||base_.maximumRequestBytes<MaximumRoutingChunkBytes+4096||base_.maximumRequestBytes>MaximumAgentRequestBytes)return false;
    RoutingRequestV1 q;q.context=c;q.context.idempotencyKey.clear();
    try {q.context.requestId=freshRequestId();const auto raw=transport_.exchange(encodeRoutingRequest(q));if(!raw)return false;auto reply=decodeRoutingReply(*raw);
        if(!reply||reply->requestId!=q.context.requestId||reply->error!=LocalAgentError::None||!reply->capabilities||!reply->capabilities->available)return false;
        negotiated_=std::move(reply->capabilities);return true;}catch(...){return false;}
}
RoutingReplyV1 RoutingExtensionClient::request(RoutingRequestV1 q) {
    if(!enabled_||!negotiated_||q.command==RoutingExtensionCommand::Capabilities)return unavailable(q.context.requestId,LocalAgentError::CapabilityUnavailable);
    q.bootId=negotiated_->bootId;
    if(!mutation(q.command))q.context.idempotencyKey.clear();
    try {q.context.requestId=freshRequestId();auto raw=transport_.exchange(encodeRoutingRequest(q));if(!raw)return unavailable(q.context.requestId);auto r=decodeRoutingReply(*raw);
        if(!r||r->requestId!=q.context.requestId||r->capabilities||(!r->status.bootId.empty()&&r->status.bootId!=negotiated_->bootId))return unavailable(q.context.requestId);return *r;}catch(...){return unavailable(q.context.requestId);}
}
RoutingReplyV1 RoutingExtensionClient::transferAndApply(const LocalAgentRequestContext& c,const RoutingSessionBinding& owner,
    std::uint64_t expected,std::string_view payload,std::string_view content) {
    if(!negotiated_||!routingCapabilitiesUsable(*negotiated_,owner))return unavailable(c.requestId,LocalAgentError::CapabilityUnavailable);
    if(payload.empty()||payload.size()>negotiated_->maximumBundleBytes||!digest(content)||c.idempotencyKey.empty())return unavailable(c.requestId,LocalAgentError::InvalidRequest);
    const auto key="rsplit-"+client::rulesetSha256(c.idempotencyKey);
    RoutingRequestV1 q;q.command=RoutingExtensionCommand::Prepare;q.context=c;q.context.idempotencyKey=key+":prepare";q.binding=owner;q.expectedAppliedEpoch=expected;q.totalBytes=payload.size();q.bundleSha256=client::rulesetSha256(payload);q.contentDigest=content;
    auto reply=request(q);if(reply.error!=LocalAgentError::None||reply.operationId.empty())return reply;const auto op=reply.operationId;
    for(std::size_t offset=0;offset<payload.size();offset+=negotiated_->maximumChunkBytes) {
        RoutingRequestV1 chunk;chunk.command=RoutingExtensionCommand::Chunk;chunk.context=c;chunk.context.idempotencyKey=key+":chunk-"+std::to_string(offset);chunk.binding=owner;chunk.expectedAppliedEpoch=expected;chunk.operationId=op;chunk.offset=offset;
        const auto part=payload.substr(offset,negotiated_->maximumChunkBytes);chunk.chunk.assign(part.begin(),part.end());reply=request(chunk);
        if(reply.error!=LocalAgentError::None||reply.operationId!=op)return reply;
    }
    q.command=RoutingExtensionCommand::Apply;q.context.idempotencyKey=key+":apply";q.operationId=op;reply=request(q);
    if(reply.error!=LocalAgentError::None||reply.status.state!=RoutingState::Applied||reply.status.appliedEpoch!=expected+1||reply.status.contentDigest!=content) {
        const auto failure=reply.error==LocalAgentError::None?LocalAgentError::Unavailable:reply.error;
        RoutingRequestV1 revoke;revoke.command=RoutingExtensionCommand::Revoke;revoke.context=c;revoke.context.idempotencyKey=key+":reconcile";revoke.binding=owner;revoke.expectedAppliedEpoch=expected;
        const auto cleanup=request(revoke);
        if(cleanup.error==LocalAgentError::None&&cleanup.status.state==RoutingState::FullTunnel)return {.requestId=c.requestId,.error=failure,.status=cleanup.status};
        return {.requestId=c.requestId,.error=failure,.status={.state=RoutingState::RecoveryRequired}};
    }
    return reply;
}
} // namespace devour::agent
