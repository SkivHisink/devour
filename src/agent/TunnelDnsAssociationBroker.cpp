#include "agent/TunnelDnsAssociationBroker.h"
#include <QHostAddress>
#include <algorithm>
#include <limits>

namespace devour::agent::w2 {
std::optional<std::string> canonicalSplitAddress(std::string_view raw,bool synthetic) {
    try {
        if(raw.empty()||raw.size()>45||raw.find('%')!=raw.npos||raw.find('/')!=raw.npos)return std::nullopt;
        QHostAddress addr(QString::fromUtf8(raw.data(),static_cast<qsizetype>(raw.size())));
        if(addr.isNull())return std::nullopt;
        bool v4=false;const auto ip4=addr.toIPv4Address(&v4);
        if(v4)addr=QHostAddress(ip4);
        const auto s=addr.toString().toStdString();
        const auto prefix=s.find(':')==s.npos?"/32":"/128";
        const auto rows=client::RulesetJson::array({{{"category","blocked_via_vpn"},{"match_type","cidr"},{"value",s+prefix}}});
        const auto normalized=client::normalizeRulesetRecords(rows,synthetic);
        auto cidr=normalized["categories"]["blocked_via_vpn"][0]["value"].get<std::string>();
        return cidr.substr(0,cidr.find('/'));
    }catch(...){return std::nullopt;}
}
TunnelDnsAssociationBroker::TunnelDnsAssociationBroker(ITunnelDnsExchange& exchange,SplitExecutionScope scope,std::size_t capacity)
    :exchange_(exchange),scope_(scope),capacity_(std::min<std::size_t>(capacity,16384)){}
bool TunnelDnsAssociationBroker::bind(const TunnelDnsProfileProof& proof,std::uint64_t generation) {
    invalidate();proof_=proof;generation_=generation;
    bound_=scope_==SplitExecutionScope::FixtureOnly&&proof.fixtureProof&&proof.verifiedPrivateProfile&&
        proof.tunnelInterfaceId>0&&!proof.bootId.empty()&&!proof.ownerScope.empty()&&!proof.privateProfileToken.empty()&&
        generation>0&&canonicalSplitAddress(proof.resolver,true).has_value();
    return bound_; // No native private-profile/DNS transport proof exists yet.
}
bool TunnelDnsAssociationBroker::live(const DnsAssociationReceipt& r,const client::RulesetCacheClock& c,std::uint64_t generation) const {
    return bound_&&!failed_&&c.trusted&&c.bootId==proof_.bootId&&c.bootId==r.bootId&&generation==generation_&&
        r.generation==generation&&c.wallUnixSeconds>=r.issuedUnixSeconds&&c.bootElapsedMilliseconds>=r.issuedElapsedMilliseconds&&
        c.wallUnixSeconds<r.expiresUnixSeconds&&c.bootElapsedMilliseconds<r.expiresElapsedMilliseconds;
}
std::optional<DnsAssociationReceipt> TunnelDnsAssociationBroker::query(std::string_view raw,
    const client::RulesetCacheClock& c,std::int64_t deadline) {
    try {
        if(!bound_||failed_||!c.trusted||c.wallUnixSeconds<=0||c.wallUnixSeconds>253402300799LL||c.bootId!=proof_.bootId||deadline<=c.wallUnixSeconds)return std::nullopt;
        const auto name=client::normalizeRulesetDomain(raw);
        const auto reply=exchange_.query(name,proof_);
        if(!reply||!reply->validatedTunnelRoundTrip||reply->question!=name||reply->resolver!=proof_.resolver||
            reply->privateProfileToken!=proof_.privateProfileToken||reply->tunnelInterfaceId!=proof_.tunnelInterfaceId||
            reply->answers.empty()||reply->answers.size()>32||reply->cnameChain.size()>8)return std::nullopt;
        DnsAssociationReceipt r;r.question=name;r.bootId=c.bootId;r.generation=generation_;r.names.push_back(name);
        std::uint64_t ttl=std::min<std::int64_t>(300,deadline-c.wallUnixSeconds);
        std::set<std::string> names{name},addresses;
        for(const auto& [alias,seconds]:reply->cnameChain) {
            const auto n=client::normalizeRulesetDomain(alias);
            if(!names.insert(n).second)return std::nullopt;
            r.names.push_back(n);ttl=std::min<std::uint64_t>(ttl,seconds);
        }
        for(const auto& answer:reply->answers) {
            const auto ip=canonicalSplitAddress(answer.address,scope_==SplitExecutionScope::FixtureOnly);
            if(!ip||!addresses.insert(*ip).second)return std::nullopt;
            r.addresses.push_back(*ip);ttl=std::min<std::uint64_t>(ttl,answer.ttlSeconds);
        }
        if(ttl==0)return std::nullopt; // TTL0 never creates a reusable permission.
        if(receipts_.size()>=capacity_){failed_=true;return std::nullopt;} // Do not LRU-evict a protection.
        if(c.bootElapsedMilliseconds>UINT64_MAX-ttl*1000||counter_==UINT64_MAX)return std::nullopt;
        r.id=client::rulesetSha256(proof_.privateProfileToken+":"+std::to_string(generation_)+":"+std::to_string(++counter_));
        r.issuedElapsedMilliseconds=c.bootElapsedMilliseconds;r.issuedUnixSeconds=c.wallUnixSeconds;
        r.expiresElapsedMilliseconds=c.bootElapsedMilliseconds+ttl*1000;r.expiresUnixSeconds=c.wallUnixSeconds+static_cast<std::int64_t>(ttl);
        receipts_.emplace(r.id,r);for(const auto& ip:r.addresses)reverse_[ip].insert(r.id);
        return r;
    }catch(...){return std::nullopt;}
}
bool TunnelDnsAssociationBroker::matches(std::string_view id,std::string_view rawIp,std::string_view rawName,
    const client::RulesetCacheClock& c,std::uint64_t generation) const {
    try {
        const auto ip=canonicalSplitAddress(rawIp,scope_==SplitExecutionScope::FixtureOnly);
        const auto name=client::normalizeRulesetDomain(rawName);const auto it=receipts_.find(std::string(id));
        return ip&&it!=receipts_.end()&&live(it->second,c,generation)&&it->second.question==name&&
            std::find(it->second.addresses.begin(),it->second.addresses.end(),*ip)!=it->second.addresses.end();
    }catch(...){return false;}
}
bool TunnelDnsAssociationBroker::sharedIpProtected(std::string_view rawIp,const client::RulesetDestination& destination,
    const client::RulesetEvaluator& evaluator,const client::RulesetCacheClock& c) const {
    const auto ip=canonicalSplitAddress(rawIp,scope_==SplitExecutionScope::FixtureOnly);
    if(!ip)return true;
    auto found=reverse_.find(*ip);if(found==reverse_.end())return false;
    for(const auto& id:found->second) {
        const auto it=receipts_.find(id);if(it==receipts_.end()||!live(it->second,c,generation_))continue;
        for(const auto& name:it->second.names) {
            auto d=destination;d.domain=name;d.destinationIp=*ip;d.now=c.wallUnixSeconds;
            if(evaluator.decide(d)==client::RulesetAction::Vpn)return true;
        }
    }
    return false;
}
std::optional<DnsAssociationReceipt> TunnelDnsAssociationBroker::receipt(std::string_view id) const {
    const auto it=receipts_.find(std::string(id));return it==receipts_.end()?std::nullopt:std::optional(it->second);
}
void TunnelDnsAssociationBroker::invalidate() noexcept {receipts_.clear();reverse_.clear();bound_=false;failed_=false;}
} // namespace devour::agent::w2
