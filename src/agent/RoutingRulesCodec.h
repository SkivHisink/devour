#pragma once

#include "agent/LocalAgentContract.h"

#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {

// Covers a pretty-printed export at the count limits even when every
// printable regexp character requires JSON escaping.
inline constexpr std::size_t MaximumRoutingRulesDocumentBytes = 10U * 1024U * 1024U;

// User-facing routing rules document (ROADMAP 19): Xray-compatible. Import
// accepts a whole Xray config, its "routing" object or a bare "rules" array;
// export writes an Xray "routing" block plus Devour's own "final" action.
// Shadowsocks-app style configs are not accepted (owner/tester decision).
struct RoutingRulesDocument {
    RoutingRuleAction final{RoutingRuleAction::Proxy};
    std::vector<RoutingRule> rules;

    [[nodiscard]] bool operator==(const RoutingRulesDocument&) const noexcept = default;
};

struct RoutingRulesImport {
    std::optional<RoutingRulesDocument> document;
    // Stable reason codes for the UI: "json", "shape", "compound", "empty", "limits".
    std::string error;
    // Xray rules/values that have no Devour equivalent (ports, protocols,
    // inbound tags, ext: lists...). They are reported, never silently mixed in.
    std::size_t skippedRules{0U};
    std::size_t skippedValues{0U};
};

// Only the editor restores disabled marks on the rules it imports.
[[nodiscard]] RoutingRulesImport importRoutingRulesJson(std::string_view json, bool preserveRuleMarks = false);
[[nodiscard]] std::string exportRoutingRulesJson(const RoutingRulesDocument& document);

// One matcher typed by a person: "music.yandex.ru", "geosite:category-ru",
// "10.0.0.0/8". Returns the canonical domain/IP matcher or nothing.
struct RoutingMatcherInput {
    bool ip{false};
    std::string matcher;
};
[[nodiscard]] std::optional<RoutingMatcherInput> normalizeRoutingMatcher(std::string_view text);

// Built-in presets: "all-vpn" (no rules, the default). "russia-direct" and
// "blocked-only" are no longer offered; they remain only so an old untouched
// default can be recognised and dropped.
[[nodiscard]] std::optional<RoutingRulesDocument> routingRulesPreset(std::string_view id);

[[nodiscard]] SplitTunnelPolicy routingRulesPolicy(const RoutingRulesDocument& document);

} // namespace devour::agent
