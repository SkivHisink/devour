#pragma once

#if defined(__ANDROID__)

#include "agent/LocalAgentContract.h"

#include <functional>
#include <memory>
#include <optional>

namespace devour::app {

// Device routing rules (ROADMAP 19) on Android: the app writes the
// Xray-format document the VPN process binds to its sing-box Xray engine.
// Off removes it. Returns false when the private file could not be replaced.
[[nodiscard]] bool publishAndroidRoutingRules(const std::optional<agent::SplitTunnelPolicy>& policy);

// True while the published document exists (the VPN process's view).
[[nodiscard]] bool androidRoutingRulesActive();

// Own transport for the RAM traffic journal (ROADMAP 18) over the private
// same-UID Binder; it never creates or stops a VPN session.
[[nodiscard]] std::function<std::unique_ptr<agent::ILocalAgentClient>()> makeAndroidTrafficJournalClientFactory();

} // namespace devour::app

#endif
