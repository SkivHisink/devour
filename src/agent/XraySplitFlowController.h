#pragma once
#include "agent/TunnelDnsAssociationBroker.h"

namespace devour::agent::w2 {
inline constexpr bool XraySplitNativeCapabilityClaimed=false;
enum class XraySplitState { FullTunnel, Preparing, Active, Quiescing, Closed };
struct XraySplitOwnerProof {
    std::string bootId,ownerScope,heldInstance,imageDigest,underlayIdentity,underlaySource;
    std::uint64_t underlayInterfaceId{0};
    bool fixtureProof{false},heldJobKillOnClose{false},dynamicSession{false},sameFirewallOwner{false},
        exactServiceScope{false},ipv4{false},ipv6{false},portSteering{false},authoritativeTunnelDns{false};
    std::string underlaySourceIpv6;
    bool legacyBypassAbsent{false};
};
struct XraySplitHealth {
    bool engineAlive{false},agentAlive{false},tunnelHealthy{false},guardHealthy{false};
    bool manualBypassEnabled{false},strict{false};
    std::uint64_t ownerHeartbeatElapsedMilliseconds{0};
    std::string underlayIdentity;
};
struct XrayFlowRequest {
    client::RulesetDestination destination;
    std::string dnsReceiptId;
    bool literalOriginProven{false};
};
struct XraySocketProof {
    std::string socketId,sourceAddress,heldInstance,underlayIdentity;
    std::uint16_t sourcePort{0};std::uint64_t underlayInterfaceId{0};
};
struct XrayDynamicGrant {
    std::uint64_t flowId{0},generation{0},underlayInterfaceId{0};
    std::string bootId,heldInstance,imageDigest,ownerScope,underlayIdentity,protocol,
        sourceAddress,destinationAddress,socketId;
    std::uint16_t sourcePort{0},destinationPort{0};
    std::uint64_t expiresElapsedMilliseconds{0};
    std::int64_t expiresUnixSeconds{0};
    // No persistent role/provider/tag fields. Must be a true dynamic session.
};
class IXraySplitNativeBackend {
public:
    virtual ~IXraySplitNativeBackend()=default;
    virtual bool openOwnedDynamicSession(const XraySplitOwnerProof&)=0;
    virtual std::optional<XraySocketProof> createBoundUnconnectedSocket(const XrayDynamicGrant&)=0;
    virtual bool installExactDynamicGrant(const XrayDynamicGrant&)=0;
    virtual bool inspectExactGrantAndSocket(const XrayDynamicGrant&)=0;
    virtual bool connectExactBoundSocket(const XrayDynamicGrant&)=0;
    virtual bool removeExactDynamicGrant(const XrayDynamicGrant&)=0;
    virtual bool closeSocket(std::string_view)=0;
    virtual bool drainAndProveNoDirectIo()=0;
    virtual bool proveOwnedDynamicInventoryEmpty()=0;
    virtual bool closeOwnedDynamicSession()=0;
};
struct XrayFlowDecision {
    client::RulesetAction action{client::RulesetAction::Vpn};
    bool closed{false};
    std::uint64_t flowId{0};std::string reason;
    std::optional<XrayDynamicGrant> grant;
};
class XraySplitFlowController {
public:
    XraySplitFlowController(client::RulesetCacheStore&,TunnelDnsAssociationBroker&,IXraySplitNativeBackend&,
        SplitExecutionScope=SplitExecutionScope::Native,bool allowSynthetic=false,std::size_t flowCapacity=4096);
    ~XraySplitFlowController();
    XraySplitFlowController(const XraySplitFlowController&)=delete;
    [[nodiscard]] bool activate(std::uint64_t expectedGeneration,const XraySplitOwnerProof&,
        const TunnelDnsProfileProof&,const client::RulesetCacheClock&,const client::RulesetCacheGates&,
        const XraySplitHealth&,bool requested=false);
    [[nodiscard]] XrayFlowDecision admit(const XrayFlowRequest&,const client::RulesetCacheClock&,
        const client::RulesetCacheGates&,const XraySplitHealth&);
    [[nodiscard]] bool authorizeIoBatch(std::uint64_t flowId,const client::RulesetCacheClock&,
        const client::RulesetCacheGates&,const XraySplitHealth&);
    [[nodiscard]] bool quiesce(bool tunnelHealthy);
    void engineOrOwnerDied() noexcept;
    [[nodiscard]] XraySplitState state() const noexcept {return state_;}
    [[nodiscard]] std::uint64_t generation() const noexcept {return generation_;}
    // Same authority for raw differential classification and admission; no Go
    // copy of domain/CIDR/learned matching is used by the engine seam.
    [[nodiscard]] static client::RulesetAction classifyCommon(const client::RulesetEvaluator&,
        const client::RulesetDestination&) noexcept;
private:
    bool healthy(const client::RulesetCacheClock&,const client::RulesetCacheGates&,const XraySplitHealth&);
    bool closeFlow(std::uint64_t);
    client::RulesetCacheStore& cache_;TunnelDnsAssociationBroker& dns_;IXraySplitNativeBackend& backend_;
    SplitExecutionScope scope_;bool synthetic_;std::size_t capacity_;XraySplitState state_{XraySplitState::FullTunnel};
    XraySplitOwnerProof owner_;std::uint64_t generation_{0},nextFlow_{0};bool sessionOpen_{false};
    std::optional<client::RulesetEvaluator> evaluator_;
    client::RulesetFloors appliedFloors_;std::string appliedDigest_;
    struct Flow {XrayDynamicGrant grant;XrayFlowRequest request;};
    std::map<std::uint64_t,Flow> flows_;
};
} // namespace devour::agent::w2
