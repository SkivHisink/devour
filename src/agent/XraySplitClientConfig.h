#pragma once
#include "agent/XrayRealityClientConfig.h"
#include "agent/XraySplitFlowController.h"

namespace devour::agent::w2 {
struct XrayW2RenderedClient {
    profile::SecretBytes fullTunnelRuntimeJson;
    std::string splitDescriptor;
    bool splitAllowed{false};
    std::string refusalReason{"native_proof_missing"};
};
// Credentials remain protected bytes; descriptor has only aggregate hashes/
// epochs and no names/IPs/credentials/listeners. It never claims native proof.
[[nodiscard]] XrayW2RenderedClient renderXrayW2Client(const XrayRealityConfiguration&,
    std::string_view underlayInterface,const client::VerifiedRulesetBundle&,
    std::uint64_t generation,bool requested=false);
} // namespace devour::agent::w2
