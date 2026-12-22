#pragma once

#include "agent/TypedProtocolConfigurations.h"

#include <cstdint>

namespace devour::agent {

// Renders one complete AmneziaWG userspace UAPI set transaction. The caller
// must resolve the endpoint first. Interface addresses, routes, MTU and DNS are
// deliberately excluded because they belong to the host network transaction.
// The returned buffer owns all key material and wipes it on destruction.
[[nodiscard]] profile::SecretBytes renderLinuxAmneziaWireGuardUapiSet(
    const AmneziaWireGuardConfiguration& configuration,
    const WireGuardEndpoint& resolvedEndpoint,
    std::uint32_t firewallMark);

[[nodiscard]] profile::SecretBytes renderLinuxAmneziaWireGuardUapiKeepalive(
    const std::array<std::uint8_t, WireGuardKeyBytes>& peerKey, std::uint16_t interval);

// Removes all device and peer key material before the userspace process is
// stopped. This is also secret-owned so future protocol additions cannot turn
// a teardown request into an ordinary, copyable string.
[[nodiscard]] profile::SecretBytes
renderLinuxAmneziaWireGuardUapiClear();

} // namespace devour::agent
