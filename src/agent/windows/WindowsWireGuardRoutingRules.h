#pragma once

#include "agent/ProtocolDescriptor.h"
#include "agent/windows/WindowsWireGuardNetworkPolicy.h"

#include <array>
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
[[nodiscard]] std::optional<ProtocolEngineKind> windowsConnectionRoutingRulesEngine(
    const ProtocolDescriptor&, bool applicationSplit, bool hysteriaCapture) noexcept;

struct WindowsRoutingDomainDecision {
    std::optional<RoutingRuleAction> action;
    bool blockTcp{false};
    bool blockUdp{false};
    bool matchedName{false};
    bool nameBlocked{false};
};

struct WindowsRoutingNameMatches {
    std::array<std::size_t, 3U> indices{MaximumRoutingRules, MaximumRoutingRules, MaximumRoutingRules};
    bool failed{false};
};

// A connection owns an immutable compilation. Numeric selectors use ordered,
// disjoint CIDRs. Resolving a name merges its rule order with that of the IP.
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
    [[nodiscard]] bool addressExplicitlyBlocked(const WireGuardIpAddress&, RoutingRuleNetwork) const noexcept;
    // A matching resource failure is Block, so callers never fall through
    // from an unevaluable earlier matcher to a potentially permissive rule.
    [[nodiscard]] WindowsRoutingDomainDecision domainDecision(std::string_view) const noexcept;
    [[nodiscard]] WindowsRoutingNameMatches matchName(std::string_view) const noexcept;
    [[nodiscard]] bool blocksNameWithoutAddress(const WindowsRoutingNameMatches&) const noexcept;
    [[nodiscard]] WindowsRoutingDomainDecision resolvedDecision(const WindowsRoutingNameMatches&,
        const WireGuardIpAddress&) const noexcept;

private:
    struct Program;
    [[nodiscard]] WindowsRoutingDomainDecision decision(const WindowsRoutingNameMatches&,
        const WireGuardIpAddress*) const noexcept;
    explicit WindowsWireGuardRoutingRules(std::shared_ptr<const Program> program) noexcept;
    std::shared_ptr<const Program> program_;
};

[[nodiscard]] bool windowsWireGuardRoutingPrefixContains(
    const WireGuardIpPrefix&, const WireGuardIpAddress&) noexcept;
[[nodiscard]] bool windowsWireGuardRoutingIsIpv4Mapped(const WireGuardIpAddress&) noexcept;
[[nodiscard]] bool windowsWireGuardRoutingIsPrivateLan(const WireGuardIpAddress&) noexcept;

} // namespace devour::agent
