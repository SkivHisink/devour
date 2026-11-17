#include "agent/XraySplitClientConfig.h"
namespace devour::agent::w2 {
XrayW2RenderedClient renderXrayW2Client(const XrayRealityConfiguration& config,std::string_view interfaceName,
    const client::VerifiedRulesetBundle& bundle,std::uint64_t generation,bool requested) {
    if(generation==0||generation>client::RulesetMaximumVersion)throw std::invalid_argument("invalid W2 generation");
    XrayW2RenderedClient out;out.fullTunnelRuntimeJson=renderXrayRealityClientJson(config,interfaceName);
    out.splitDescriptor=client::canonicalRulesetJson(client::RulesetJson{{"contract","xray-w2-split-v1"},{"schema",1U},
        {"generation",generation},{"content_sha256",bundle.digest()},{"requested",requested},{"enabled",false},
        {"native_capability_claimed",false},{"dns","private-profile-tunnel-only"},{"vpn_outbound","devour-reality"}});
    if(!requested)out.refusalReason="feature_off";
    return out;
}
} // namespace devour::agent::w2
