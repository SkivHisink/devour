#pragma once
#include "agent/LocalAgentWire.h"
#include "client/RulesetCache.h"
#include <memory>

namespace devour::agent {
// Separate extension shapes: the frozen enum/arrays/command13 are NOT changed.
// These IDs are reserved here only; no production pipe dispatch is registered.
enum class RoutingExtensionCommand : std::uint8_t { Capabilities=32, Prepare=33, Chunk=34, Apply=35, Revoke=36, Status=37 };
enum class RoutingEngine : std::uint8_t { WireGuard=0, AmneziaWireGuard=1, Hysteria2=2, Xray=3 };
inline constexpr std::size_t MaximumRoutingChunkBytes=65536;
inline constexpr std::size_t MaximumRoutingBundleBytes=40U*1024U*1024U;
struct RoutingEngineCapabilities {
    RoutingEngine engine{RoutingEngine::WireGuard};
    bool ready{false},ipv4{false},ipv6{false},tunnelDnsAssociation{false},portSteering{false},
        dynamicDirectGrants{false},protectedVpn{false},authoritativeDnsCoverage{false};
};
struct RoutingCapabilitiesV1 {
    bool available{false};
    std::uint32_t contractVersion{1},semanticsVersion{1};
    std::string bootId;
    std::uint64_t sessionEpoch{0};
    std::size_t maximumBundleBytes{MaximumRoutingBundleBytes},maximumChunkBytes{MaximumRoutingChunkBytes};
    std::uint32_t preparedLifetimeMilliseconds{30000};
    bool dailyLearned{false},learnedIp{false},ports{false};
    std::vector<RoutingEngineCapabilities> engines;
};
struct RoutingSessionBinding {
    std::string ownerScope,profileId,deviceId,candidateId;
    std::uint64_t manifestVersion{0},tunnelGeneration{0};
    RoutingEngine engine{RoutingEngine::WireGuard};
    bool operator==(const RoutingSessionBinding&) const = default;
};
struct RoutingRequestV1 {
    RoutingExtensionCommand command{RoutingExtensionCommand::Capabilities};
    LocalAgentRequestContext context;
    RoutingSessionBinding binding;
    std::string bootId,operationId,bundleSha256,contentDigest;
    std::uint64_t expectedAppliedEpoch{0};
    std::size_t totalBytes{0},offset{0};
    LocalAgentWireBytes chunk;
};
enum class RoutingState : std::uint8_t { FullTunnel=0, Prepared=1, Applied=2, RecoveryRequired=3 };
struct RoutingStatusV1 {
    RoutingState state{RoutingState::FullTunnel};
    std::uint64_t appliedEpoch{0};
    std::string bootId,contentDigest;
};
struct RoutingReplyV1 {
    std::string requestId;
    LocalAgentError error{LocalAgentError::CapabilityUnavailable};
    std::optional<RoutingCapabilitiesV1> capabilities;
    std::string operationId;
    RoutingStatusV1 status;
};
[[nodiscard]] bool routingCapabilitiesUsable(const RoutingCapabilitiesV1&,const RoutingSessionBinding&) noexcept;
[[nodiscard]] LocalAgentWireBytes encodeRoutingRequest(const RoutingRequestV1&);
[[nodiscard]] std::optional<RoutingRequestV1> decodeRoutingRequest(const LocalAgentWireBytes&) noexcept;
[[nodiscard]] LocalAgentWireBytes encodeRoutingReply(const RoutingReplyV1&);
[[nodiscard]] std::optional<RoutingReplyV1> decodeRoutingReply(const LocalAgentWireBytes&) noexcept;
[[nodiscard]] std::string routingBundlePayload(const client::RulesetDailyInput&,std::string_view signedControl);

// Future native host must provide authenticated pipe/profile custody and complete
// engine proof. Phase1 supplies these ONLY through in-process FakeAgent tests.
class IRoutingApplyEffects {
public:
    virtual ~IRoutingApplyEffects()=default;
    virtual bool applyVerifiedBundle(const client::VerifiedRulesetBundle&,std::uint64_t epoch)=0;
    virtual bool revokeOwnedSplit()=0;
};
class RoutingExtensionAgent {
public:
    RoutingExtensionAgent(client::RulesetCacheStore&,IRoutingApplyEffects&,RoutingCapabilitiesV1,
        RoutingSessionBinding authenticatedOwner,bool authenticatedPeer=false,bool enabled=false,bool manualBypassEnabled=false);
    ~RoutingExtensionAgent();
    RoutingExtensionAgent(const RoutingExtensionAgent&)=delete;
    [[nodiscard]] RoutingReplyV1 handle(const RoutingRequestV1&,const client::RulesetCacheClock&,
        const client::RulesetCacheGates&) noexcept;
    void connectionLost() noexcept;
private:
    struct State;
    std::unique_ptr<State> state_;
};
class IRoutingExtensionTransport {
public:
    virtual ~IRoutingExtensionTransport()=default;
    // Uses the EXISTING authenticated pipe exchange; phase1 has no native adapter.
    virtual std::optional<LocalAgentWireBytes> exchange(const LocalAgentWireBytes&)=0;
};
class RoutingExtensionClient {
public:
    RoutingExtensionClient(IRoutingExtensionTransport&,LocalAgentCapabilities,bool enabled=false);
    [[nodiscard]] bool negotiate(const LocalAgentRequestContext&);
    [[nodiscard]] RoutingReplyV1 transferAndApply(const LocalAgentRequestContext&,const RoutingSessionBinding&,
        std::uint64_t expectedEpoch,std::string_view payload,std::string_view contentDigest);
    [[nodiscard]] RoutingReplyV1 request(RoutingRequestV1);
private:
    IRoutingExtensionTransport& transport_;
    LocalAgentCapabilities base_;
    bool enabled_{false};
    std::optional<RoutingCapabilitiesV1> negotiated_;
};
} // namespace devour::agent
