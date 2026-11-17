#pragma once
#include "client/RulesetCache.h"
#include <map>
#include <set>

namespace devour::agent::w2 {
enum class SplitExecutionScope { Native, FixtureOnly };
struct TunnelDnsProfileProof {
    std::string bootId,ownerScope,resolver,privateProfileToken;
    std::uint64_t tunnelInterfaceId{0};
    bool verifiedPrivateProfile{false},fixtureProof{false};
};
struct TunnelDnsAnswer {
    std::string address;
    std::uint32_t ttlSeconds{0};
};
struct TunnelDnsReply {
    std::string question,resolver,privateProfileToken;
    std::uint64_t tunnelInterfaceId{0};
    std::vector<std::pair<std::string,std::uint32_t>> cnameChain;
    std::vector<TunnelDnsAnswer> answers;
    bool validatedTunnelRoundTrip{false};
};
class ITunnelDnsExchange {
public:
    virtual ~ITunnelDnsExchange()=default;
    virtual std::optional<TunnelDnsReply> query(std::string_view canonicalName,
        const TunnelDnsProfileProof&)=0;
};
struct DnsAssociationReceipt {
    std::string id,question,bootId;
    std::vector<std::string> names,addresses;
    std::uint64_t generation{0},issuedElapsedMilliseconds{0},expiresElapsedMilliseconds{0};
    std::int64_t issuedUnixSeconds{0},expiresUnixSeconds{0};
};
[[nodiscard]] std::optional<std::string> canonicalSplitAddress(std::string_view,bool allowSynthetic=false);
class TunnelDnsAssociationBroker {
public:
    explicit TunnelDnsAssociationBroker(ITunnelDnsExchange&,SplitExecutionScope=SplitExecutionScope::Native,
        std::size_t capacity=16384);
    bool bind(const TunnelDnsProfileProof&,std::uint64_t generation);
    [[nodiscard]] std::optional<DnsAssociationReceipt> query(std::string_view,
        const client::RulesetCacheClock&,std::int64_t authorizationDeadline);
    [[nodiscard]] bool matches(std::string_view receiptId,std::string_view ip,std::string_view name,
        const client::RulesetCacheClock&,std::uint64_t generation) const;
    [[nodiscard]] bool sharedIpProtected(std::string_view,const client::RulesetDestination&,
        const client::RulesetEvaluator&,const client::RulesetCacheClock&) const;
    [[nodiscard]] std::optional<DnsAssociationReceipt> receipt(std::string_view) const;
    [[nodiscard]] bool safetyFailed() const noexcept {return failed_;}
    [[nodiscard]] bool ready() const noexcept {return bound_&&!failed_;}
    void invalidate() noexcept;
private:
    bool live(const DnsAssociationReceipt&,const client::RulesetCacheClock&,std::uint64_t) const;
    ITunnelDnsExchange& exchange_;SplitExecutionScope scope_;
    std::size_t capacity_;std::uint64_t generation_{0},counter_{0};bool failed_{false},bound_{false};
    TunnelDnsProfileProof proof_;
    std::map<std::string,DnsAssociationReceipt> receipts_;
    std::map<std::string,std::set<std::string>> reverse_;
};
} // namespace devour::agent::w2
