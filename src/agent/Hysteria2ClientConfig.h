#pragma once

#include "agent/TypedProtocolConfigurations.h"

#include <string_view>

namespace devour::agent {

inline constexpr std::string_view Hysteria2TunnelInterfaceName =
    "DevourHy2";
inline constexpr std::string_view Hysteria2ReserveTunnelInterfaceName =
    "DevourHy2S1";

// Legacy portable renderer. Windows rejects this auto-route/firewall surface
// and requires renderWindowsManagedHysteria2ClientYaml instead.
// The result is secret because it contains the userpass credential. Callers
// must pass it through a protected IPC primitive, never a command line or an
// ordinary configuration file.
[[nodiscard]] profile::SecretBytes renderHysteria2ClientYaml(
    const Hysteria2Configuration& configuration);

#ifdef _WIN32
struct WindowsUserspaceSlotIdentity;
struct WindowsUserspaceProxyRenderView;
// Agent-private Windows surface. It assigns only the fixed slot addresses;
// all payload routes, DNS and WFP belong to the agent's network policy.
[[nodiscard]] profile::SecretBytes renderWindowsManagedHysteria2ClientYaml(
    const Hysteria2Configuration& configuration,
    const WindowsUserspaceSlotIdentity& slot,
    WindowsUserspaceProxyRenderView proxy);
#endif

} // namespace devour::agent
