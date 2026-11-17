#pragma once

#include "agent/TypedProtocolConfigurations.h"

namespace devour::agent {

// Renders a configuration already accepted by
// parseAmneziaWireGuardConfiguration(). The returned bytes own every textual
// credential and wipe them on destruction.
[[nodiscard]] profile::SecretBytes renderAmneziaWireGuardQuickConfig(
    const AmneziaWireGuardConfiguration& configuration);

} // namespace devour::agent
