#include "agent/RoutingRulesCodec.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <set>

namespace devour::agent {
namespace {

using Json = nlohmann::json;

std::string lowercase(std::string_view value)
{
    std::string result(value);
    std::ranges::transform(result, result.begin(), [](const char c) {
        return c >= 'A' && c <= 'Z' ? static_cast<char>(c - 'A' + 'a') : c;
    });
    return result;
}

std::string trimmed(std::string_view value)
{
    while (!value.empty() && (value.front() == ' ' || value.front() == '\t' || value.front() == '\r' || value.front() == '\n'))
        value.remove_prefix(1U);
    while (!value.empty() && (value.back() == ' ' || value.back() == '\t' || value.back() == '\r' || value.back() == '\n'))
        value.remove_suffix(1U);
    return std::string(value);
}

std::optional<RoutingRuleAction> actionForTag(std::string tag)
{
    tag = lowercase(tag);
    if (tag.find("block") != std::string::npos || tag.find("blackhole") != std::string::npos ||
        tag.find("reject") != std::string::npos || tag.find("deny") != std::string::npos)
        return RoutingRuleAction::Block;
    if (tag.find("direct") != std::string::npos || tag.find("freedom") != std::string::npos ||
        tag.find("bypass") != std::string::npos)
        return RoutingRuleAction::Direct;
    if (tag.empty()) return std::nullopt;
    return RoutingRuleAction::Proxy;
}

std::string_view tagForAction(const RoutingRuleAction action)
{
    switch (action) {
    case RoutingRuleAction::Direct: return "direct";
    case RoutingRuleAction::Block: return "block";
    case RoutingRuleAction::Proxy: break;
    }
    return "proxy";
}

std::optional<RoutingRuleNetwork> importNetwork(const Json& rule)
{
    const auto network = rule.find("network");
    if (network == rule.end()) return RoutingRuleNetwork::Any;
    if (*network == "tcp") return RoutingRuleNetwork::Tcp;
    if (*network == "udp") return RoutingRuleNetwork::Udp;
    return std::nullopt;
}

// Xray domain value -> our canonical matcher. A bare Xray string is a
// substring match, so it becomes keyword:.
std::optional<std::string> importDomainValue(const std::string_view raw)
{
    auto value = trimmed(raw);
    const auto colon = value.find(':');
    const auto kind = colon == std::string::npos ? std::string{} : lowercase(std::string_view(value).substr(0U, colon));
    std::string matcher;
    // Whitespace in a pattern, including an escaped trailing space, is data.
    if (kind == "regexp") matcher = "regexp:" + std::string(raw.substr(raw.find(':') + 1U));
    else if (kind == "domain" || kind == "full" || kind == "keyword" || kind == "geosite") matcher = lowercase(value);
    else if (colon == std::string::npos) matcher = "keyword:" + lowercase(value);
    else return std::nullopt; // ext:, dotless:, unknown prefixes
    return isValidRoutingDomainMatcher(matcher) ? std::optional{matcher} : std::nullopt;
}

std::optional<std::string> importIpValue(const std::string& raw)
{
    auto value = lowercase(trimmed(raw));
    return isValidRoutingIpMatcher(value) ? std::optional{value} : std::nullopt;
}

Json routingDocumentJson(const RoutingRulesDocument& document)
{
    Json rules = Json::array();
    int version = 1;
    for (const auto& rule : document.rules) {
        Json entry{{"type", "field"}, {"outboundTag", std::string(tagForAction(rule.action))}};
        if (!rule.domains.empty()) entry["domain"] = rule.domains;
        if (!rule.ips.empty()) entry["ip"] = rule.ips;
        if (rule.network == RoutingRuleNetwork::Tcp) entry["network"] = "tcp";
        if (rule.network == RoutingRuleNetwork::Udp) entry["network"] = "udp";
        // Consumers that only implement version 1 must refuse a document
        // with transport selectors rather than apply those rules to all traffic.
        if (rule.network != RoutingRuleNetwork::Any) version = 2;
        rules.push_back(std::move(entry));
    }
    return {{"routing", {{"domainStrategy", "AsIs"}, {"rules", std::move(rules)}}},
            {"devour", {{"version", version}, {"final", std::string(tagForAction(document.final))}}}};
}

bool isExportableRuleTag(const std::string_view tag)
{
    // Match cleanRuleName and its 64 UTF-16 code unit limit in RoutingRulesController.
    // The JSON parser has already validated the UTF-8 string.
    constexpr std::size_t MaximumNameLength = 64U;
    std::size_t length = 0U;
    bool previousSpace = true;
    for (std::size_t i = 0U; i < tag.size();) {
        const auto lead = static_cast<unsigned char>(tag[i++]);
        const auto width = lead < 0x80U ? 1U : lead < 0xe0U ? 2U : lead < 0xf0U ? 3U : 4U;
        unsigned codePoint = width == 1U ? lead : lead & (0x7fU >> width);
        for (unsigned byte = 1U; byte < width; ++byte) {
            codePoint = (codePoint << 6U) | (static_cast<unsigned char>(tag[i++]) & 0x3fU);
        }
        length += codePoint > 0xffffU ? 2U : 1U;
        if (length > MaximumNameLength) return false;

        // Controls and Unicode separators other than plain space are replaced by the GUI.
        if (codePoint < 0x20U || (codePoint >= 0x7fU && codePoint <= 0x9fU) || codePoint == 0xa0U ||
            codePoint == 0x1680U || (codePoint >= 0x2000U && codePoint <= 0x200aU) || codePoint == 0x2028U ||
            codePoint == 0x2029U || codePoint == 0x202fU || codePoint == 0x205fU || codePoint == 0x3000U) return false;
        const bool space = codePoint == 0x20U;
        if (space && previousSpace) return false;
        previousSpace = space;
    }
    return !previousSpace;
}

bool isDevourExport(const Json& root, const Json& rules, const RoutingRulesDocument& document)
{
    auto exported = routingDocumentJson(document);
    auto& exportedRules = exported["routing"]["rules"];
    // The editor adds a label for named rules and a false flag for disabled rules.
    for (std::size_t i = 0U; i < rules.size(); ++i) {
        const auto& rule = rules[i];
        const auto tag = rule.find("ruleTag");
        if (tag != rule.end()) {
            if (!tag->is_string() || !isExportableRuleTag(tag->get_ref<const std::string&>())) return false;
            exportedRules[i]["ruleTag"] = *tag;
        }
        if (rule.contains("enabled") && rule["enabled"] == false) exportedRules[i]["enabled"] = false;
    }
    return root == exported;
}

RoutingRulesImport importRules(const Json& rules, const bool preserveRuleMarks)
{
    RoutingRulesImport result;
    RoutingRulesDocument document;
    std::size_t total = 0U;
    for (const auto& rule : rules) {
        if (!rule.is_object()) { ++result.skippedRules; continue; }
        // Only destination rules have a Devour meaning; rules that also key
        // on ports, protocols, users or inbounds would change their sense.
        bool unsupported = false;
        for (const auto& [key, value] : rule.items()) {
            static_cast<void>(value);
            if (key == "enabled" && preserveRuleMarks) continue;
            if (key != "type" && key != "domain" && key != "domains" && key != "ip" && key != "network" && key != "outboundTag" &&
                key != "ruleTag" && key != "balancerTag") unsupported = true;
        }
        const auto tag = rule.contains("outboundTag") && rule["outboundTag"].is_string()
            ? actionForTag(rule["outboundTag"].get<std::string>()) : std::nullopt;
        const auto network = importNetwork(rule);
        if (unsupported || !tag || !network) {
            ++result.skippedRules;
            continue;
        }
        RoutingRule imported{.action = *tag, .network = *network};
        std::set<std::string> seenDomains, seenIps;
        std::size_t count = 0U;
        const auto append = [&](std::vector<std::string>& values, std::set<std::string>& seen,
                                std::optional<std::string> matcher) {
            if (!matcher) {
                ++result.skippedValues;
            } else if (seen.insert(*matcher).second) {
                if (++count > MaximumRoutingRuleMatchers || ++total > MaximumRoutingMatchersTotal)
                    return false;
                values.push_back(std::move(*matcher));
            }
            return true;
        };
        for (const auto* field : {"domain", "domains"}) {
            if (!rule.contains(field) || !rule[field].is_array()) continue;
            for (const auto& value : rule[field]) {
                if (!append(imported.domains, seenDomains,
                        value.is_string() ? importDomainValue(value.get<std::string>()) : std::nullopt)) {
                    result.error = "limits";
                    return result;
                }
            }
        }
        if (rule.contains("ip") && rule["ip"].is_array()) {
            for (const auto& value : rule["ip"]) {
                if (!append(imported.ips, seenIps,
                        value.is_string() ? importIpValue(value.get<std::string>()) : std::nullopt)) {
                    result.error = "limits";
                    return result;
                }
            }
        }
        if (imported.domains.empty() && imported.ips.empty()) { ++result.skippedRules; continue; }
        if (document.rules.size() == MaximumRoutingRules) {
            result.error = "limits";
            return result;
        }
        document.rules.push_back(std::move(imported));
    }
    if (!isValidSplitTunnelPolicy(routingRulesPolicy(document))) {
        result.error = "limits";
        return result;
    }
    result.document = std::move(document);
    return result;
}

} // namespace

RoutingRulesImport importRoutingRulesJson(const std::string_view text, const bool preserveRuleMarks)
{
    if (text.size() > MaximumRoutingRulesDocumentBytes) return {.error = "limits"};
    Json root;
    try {
        root = Json::parse(text.begin(), text.end());
    } catch (...) {
        return {.error = "json"};
    }
    const Json* rules = nullptr;
    if (root.is_array()) {
        rules = &root;
    } else if (root.is_object()) {
        const Json& routing = root.contains("routing") && root["routing"].is_object() ? root["routing"] : root;
        if (routing.contains("rules") && routing["rules"].is_array()) rules = &routing["rules"];
    }
    if (!rules) return {.error = "shape"};

    const bool marked = root.contains("devour") && root["devour"].is_object();
    const bool compound = std::ranges::any_of(*rules, [](const Json& rule) {
        return rule.contains("ip") && (rule.contains("domain") || rule.contains("domains"));
    });
    if (!marked && compound) return {.error = "compound"};

    auto result = importRules(*rules, preserveRuleMarks || marked);
    const auto final = marked && root["devour"].contains("final") && root["devour"]["final"] == "direct"
        ? RoutingRuleAction::Direct : RoutingRuleAction::Proxy;
    bool devourExport = false;
    if (marked && result.document && result.skippedRules == 0U && result.skippedValues == 0U) {
        result.document->final = final;
        devourExport = isDevourExport(root, *rules, *result.document);
    }
    // Importing the remaining rules could expose traffic protected by the
    // compound rule. Xray combines domain and IP conditions with AND.
    if (!devourExport && compound) return {.error = "compound"};

    // The CLI has no disabled-rule editor. Preserve its existing handling
    // after checking the entire marked export for exact equality.
    if (!preserveRuleMarks && marked && std::ranges::any_of(*rules, [](const Json& rule) {
            return rule.contains("enabled");
        })) result = importRules(*rules, false);
    if (result.document) {
        if (result.document->rules.empty() && (!devourExport || !rules->empty())) {
            result.document.reset();
            result.error = "empty";
        } else {
            result.document->final = devourExport ? final : RoutingRuleAction::Proxy;
        }
    }
    return result;
}

std::string exportRoutingRulesJson(const RoutingRulesDocument& document)
{
    return routingDocumentJson(document).dump(2);
}

std::optional<RoutingMatcherInput> normalizeRoutingMatcher(const std::string_view text)
{
    auto value = trimmed(text);
    if (value.empty()) return std::nullopt;
    const auto colon = value.find(':');
    const auto kind = colon == std::string::npos ? std::string{} : lowercase(std::string_view(value).substr(0U, colon));
    if (kind == "geoip") {
        auto matcher = lowercase(value);
        if (isValidRoutingIpMatcher(matcher)) return RoutingMatcherInput{.ip = true, .matcher = std::move(matcher)};
        return std::nullopt;
    }
    if (kind == "domain" || kind == "full" || kind == "keyword" || kind == "geosite" || kind == "regexp") {
        if (auto matcher = importDomainValue(text))
            return RoutingMatcherInput{.ip = false, .matcher = std::move(*matcher)};
        return std::nullopt;
    }
    // Plain address or prefix.
    if (auto ip = lowercase(value); isValidRoutingIpMatcher(ip)) return RoutingMatcherInput{.ip = true, .matcher = std::move(ip)};
    // A plain name means "this site and its subdomains".
    auto name = lowercase(value);
    if (name.starts_with("http://")) name.erase(0U, 7U);
    if (name.starts_with("https://")) name.erase(0U, 8U);
    if (const auto slash = name.find('/'); slash != std::string::npos) name.resize(slash);
    if (name.starts_with("*.")) name.erase(0U, 2U);
    if (name.starts_with(".")) name.erase(0U, 1U);
    auto matcher = "domain:" + name;
    if (isValidRoutingDomainMatcher(matcher)) return RoutingMatcherInput{.ip = false, .matcher = std::move(matcher)};
    return std::nullopt;
}

std::optional<RoutingRulesDocument> routingRulesPreset(const std::string_view id)
{
    if (id == "russia-direct") {
        return RoutingRulesDocument{.final = RoutingRuleAction::Proxy, .rules = {
            {.action = RoutingRuleAction::Direct, .domains = {"geosite:category-ru"}, .ips = {"geoip:ru", "geoip:private"}}}};
    }
    if (id == "blocked-only") {
        return RoutingRulesDocument{.final = RoutingRuleAction::Direct, .rules = {
            {.action = RoutingRuleAction::Proxy, .domains = {"geosite:ru-blocked"}, .ips = {"geoip:ru-blocked"}}}};
    }
    if (id == "all-vpn") return RoutingRulesDocument{.final = RoutingRuleAction::Proxy};
    return std::nullopt;
}

SplitTunnelPolicy routingRulesPolicy(const RoutingRulesDocument& document)
{
    return SplitTunnelPolicy{.routingRulesEnabled = true, .routingFinal = document.final, .routingRules = document.rules};
}

} // namespace devour::agent
