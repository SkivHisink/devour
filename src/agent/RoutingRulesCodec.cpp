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

Json routingDocumentJson(Json rules, const RoutingRuleAction finalAction, const int version)
{
    return {{"routing", {{"domainStrategy", "AsIs"}, {"rules", std::move(rules)}}},
            {"devour", {{"version", version}, {"final", std::string(tagForAction(finalAction))}}}};
}

} // namespace

RoutingRulesImport importRoutingRulesJson(const std::string_view text)
{
    RoutingRulesImport result;
    if (text.size() > MaximumRoutingRulesDocumentBytes) {
        result.error = "limits";
        return result;
    }
    Json root;
    try {
        root = Json::parse(text.begin(), text.end());
    } catch (...) {
        result.error = "json";
        return result;
    }
    const Json* rules = nullptr;
    RoutingRulesDocument document;
    if (root.is_array()) {
        rules = &root;
    } else if (root.is_object()) {
        const Json* routing = root.contains("routing") && root["routing"].is_object() ? &root["routing"] : &root;
        if (routing->contains("rules") && (*routing)["rules"].is_array()) rules = &(*routing)["rules"];
        if (root.contains("devour") && root["devour"].is_object() && root["devour"].contains("final") &&
            root["devour"]["final"].is_string() && root["devour"]["final"] == "direct")
            document.final = RoutingRuleAction::Direct;
    }
    if (rules == nullptr) {
        result.error = "shape";
        return result;
    }
    std::size_t total = 0U;
    for (const auto& rule : *rules) {
        if (!rule.is_object()) { ++result.skippedRules; continue; }
        // Only destination rules have a Devour meaning; rules that also key
        // on ports, protocols, users or inbounds would change their sense.
        bool unsupported = false;
        for (const auto& [key, value] : rule.items()) {
            static_cast<void>(value);
            if (key != "type" && key != "domain" && key != "domains" && key != "ip" && key != "network" && key != "outboundTag" &&
                key != "ruleTag" && key != "balancerTag") unsupported = true;
        }
        const auto tag = rule.contains("outboundTag") && rule["outboundTag"].is_string()
            ? actionForTag(rule["outboundTag"].get<std::string>()) : std::nullopt;
        const auto network = importNetwork(rule);
        if (unsupported || !tag || !network) { ++result.skippedRules; continue; }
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
    if (document.rules.empty()) {
        // Only a Devour export explicitly represents a policy with no rules.
        // An arbitrary empty list or a list of skipped rules must not clear it.
        if (!rules->empty() || root != routingDocumentJson(Json::array(), document.final, 1) ||
            !root.at("devour").at("version").is_number_unsigned()) {
            result.error = "empty";
            return result;
        }
    }
    if (!isValidSplitTunnelPolicy(routingRulesPolicy(document))) {
        result.error = "limits";
        return result;
    }
    result.document = std::move(document);
    return result;
}

std::string exportRoutingRulesJson(const RoutingRulesDocument& document)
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
    return routingDocumentJson(std::move(rules), document.final, version).dump(2);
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
