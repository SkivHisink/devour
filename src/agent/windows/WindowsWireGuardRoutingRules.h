#pragma once

#include "agent/windows/WindowsWireGuardNetworkPolicy.h"

#include <filesystem>
#include <memory>
#include <optional>
#include <string_view>
#include <vector>

namespace devour::agent {

inline constexpr std::size_t MaximumWindowsWireGuardRoutingPrefixes = 32768U;
inline constexpr std::size_t MaximumWindowsWireGuardRoutingDomains = 200000U;
inline constexpr std::size_t MaximumWindowsWireGuardRoutingRegexps = 512U;

[[nodiscard]] bool windowsWireGuardRoutingRuleNetworksSupported(const SplitTunnelPolicy&) noexcept;

struct WindowsRoutingDomainDecision {
    std::optional<RoutingRuleAction> action;
    bool blockTcp{false};
    bool blockUdp{false};
};

// A connection owns an immutable compilation. Numeric selectors use ordered,
// disjoint CIDRs. DNS names use first-match independently of resolved IPs,
// because Windows routes cannot distinguish two names using the same address.
class WindowsWireGuardRoutingRules final {
public:
    [[nodiscard]] static std::optional<WindowsWireGuardRoutingRules> compile(
        const SplitTunnelPolicy&, const std::filesystem::path& trustedGeoAssets,
        bool verifyPinnedAssets = false) noexcept;

    [[nodiscard]] const std::vector<WireGuardIpPrefix>& direct() const noexcept;
    // The regular full-tunnel plan supplies the Proxy final action. This
    // list contains the explicit Proxy prefixes that survived earlier rules.
    [[nodiscard]] const std::vector<WireGuardIpPrefix>& proxy() const noexcept;
    [[nodiscard]] const std::vector<WindowsRoutingRuleBlock>& blocked() const noexcept;
    [[nodiscard]] bool needsDns() const noexcept;
    [[nodiscard]] RoutingRuleAction addressAction(const WireGuardIpAddress&,
        RoutingRuleNetwork network = RoutingRuleNetwork::Any) const noexcept;
    [[nodiscard]] bool addressExplicitlyBlocked(const WireGuardIpAddress&) const noexcept;
    // A matching resource failure is Block, so callers never fall through
    // from an unevaluable earlier matcher to a potentially permissive rule.
    [[nodiscard]] WindowsRoutingDomainDecision domainDecision(std::string_view) const noexcept;

private:
    struct Program;
    explicit WindowsWireGuardRoutingRules(std::shared_ptr<const Program> program) noexcept;
    std::shared_ptr<const Program> program_;
};

[[nodiscard]] bool windowsWireGuardRoutingPrefixContains(
    const WireGuardIpPrefix&, const WireGuardIpAddress&) noexcept;
[[nodiscard]] bool windowsWireGuardRoutingIsIpv4Mapped(const WireGuardIpAddress&) noexcept;
[[nodiscard]] bool windowsWireGuardRoutingIsPrivateLan(const WireGuardIpAddress&) noexcept;

} // namespace devour::agent
