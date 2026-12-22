#pragma once

#include "agent/TypedProtocolConfigurations.h"

#include <cstdint>
#include <optional>
#include <span>
#include <string>
#include <string_view>
#include <vector>

#ifdef _WIN32
#include "agent/windows/WindowsUserspaceRuntimeSupport.h"
#endif

namespace devour::agent {

struct SplitTunnelPolicy;

inline constexpr std::string_view XrayRealityTunnelInterfaceName =
    "DevourXray";

// Produces the complete and only Xray client configuration accepted by the
// privileged runtime. It has one TUN inbound and one typed entry outbound
// (VLESS/REALITY, VMess AEAD or Trojan); the historical runtime/tag names stay
// stable across those protocols. The endpoint must already be resolved;
// callers cannot inject arbitrary Xray JSON, routing rules, local proxies, or
// API listeners. The result contains user identity material and must stay in a
// protected in-memory/pipe path.
[[nodiscard]] profile::SecretBytes renderXrayRealityClientJson(
    const XrayRealityConfiguration& configuration,
    std::string_view outboundInterface);

// Platform runtimes may select their native TUN name and, on Linux, a socket
// mark used by policy routing to keep Xray's own uplink out of the tunnel.
// `routingRules`, when set, must be a rules-mode policy (device routing rules);
// its direct outbound then requires the socket mark.
// A non-empty `entryProbeUrl` (https only) adds Xray's observatory for the
// entry outbound alone: Xray itself requests that URL through the entry at
// start and then every XrayEntryProbeInterval, and logs
// XrayEntryProbeAliveMessage on any HTTP response. That owned response is the
// runtime's authentication evidence on an otherwise idle tunnel.
inline constexpr std::string_view XrayEntryProbeAliveMessage =
    "[Info] app/observatory: the outbound devour-reality is alive:";
inline constexpr std::string_view XrayEntryProbeInterval = "30s";
[[nodiscard]] profile::SecretBytes renderXrayRealityClientJsonForPlatform(
    const XrayRealityConfiguration& configuration,
    std::string_view tunnelInterface,
    std::string_view outboundInterface,
    std::optional<std::uint32_t> outboundSocketMark,
    const SplitTunnelPolicy* routingRules = nullptr,
    std::string_view entryProbeUrl = {},
    std::string_view readinessProbeSocket = {});

#ifdef _WIN32
struct WindowsXrayLanRouting {
    bool allowed{false};
    std::span<const std::string> onLink;
};

// The payload for the inherited control pipe contains only the routing object.
[[nodiscard]] std::vector<std::uint8_t> renderWindowsManagedXrayRoutingJson(
    const SplitTunnelPolicy& policy, std::string_view routingSnapshotPath,
    WindowsXrayLanRouting lan = {});

// Agent-private listener and fixed slot identity; never accepts listener,
// routing or proxy fields from a profile or the app IPC boundary.
// An admitted inverse policy adds bounded domain/IP selectors. The native
// policy owns inclusion routes. With application selectors, the TUN captures
// all destinations and Xray selects by executable OR included site/IP. Only
// positively identified unselected applications can reach the physical-direct
// fallback; unresolved identities retain the entry. Both outbounds bind their
// sockets to the same verified physical interface.
[[nodiscard]] profile::SecretBytes renderWindowsManagedXrayRealityClientJson(
    const XrayRealityConfiguration& configuration,
    const WindowsUserspaceSlotIdentity& slot,
    std::string_view physicalOutboundInterface,
    WindowsUserspaceProxyRenderView proxy,
    const SplitTunnelPolicy* splitTunnel = nullptr,
    std::string_view routingSnapshotPath = {},
    std::uint64_t physicalOutboundLuid = 0U,
    WindowsXrayLanRouting lan = {});

// The Windows TUN and routing policy stay the same. The encrypted outbound
// uses a resolved, authenticated WireGuard candidate in Xray's userspace stack.
[[nodiscard]] profile::SecretBytes renderWindowsManagedXrayRealityClientJson(
    const WireGuardConfiguration& configuration,
    const WindowsUserspaceSlotIdentity& slot,
    std::string_view physicalOutboundInterface,
    WindowsUserspaceProxyRenderView proxy,
    const SplitTunnelPolicy* splitTunnel,
    std::string_view routingSnapshotPath,
    std::uint64_t physicalOutboundLuid,
    WindowsXrayLanRouting lan = {});

[[nodiscard]] profile::SecretBytes renderWindowsManagedXrayRealityClientJson(
    const Hysteria2Configuration& configuration, const WindowsUserspaceSlotIdentity& slot,
    std::string_view physicalOutboundInterface, WindowsUserspaceProxyRenderView proxy,
    const SplitTunnelPolicy* splitTunnel, std::string_view routingSnapshotPath,
    std::uint64_t physicalOutboundLuid,
    WindowsXrayLanRouting lan = {});

[[nodiscard]] profile::SecretBytes renderWindowsManagedXrayRealityClientJson(
    const AmneziaWireGuardConfiguration& configuration, const WindowsUserspaceSlotIdentity& slot,
    std::string_view physicalOutboundInterface, WindowsUserspaceProxyRenderView proxy,
    const SplitTunnelPolicy* splitTunnel, std::string_view routingSnapshotPath,
    std::uint64_t physicalOutboundLuid,
    WindowsXrayLanRouting lan = {});
#endif

} // namespace devour::agent
