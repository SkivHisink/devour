#include "agent/linux/LinuxNftablesGuardHandover.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {
namespace {

using Json = nlohmann::json;

struct Table {
    Json metadata;
    std::vector<Json> chains;
    std::vector<Json> rules;
    bool extraObjects{false};
};

[[nodiscard]] bool asciiId(const std::string_view value,
    const std::size_t maximum, const bool interfaceName = false)
{
    return value.size() >= 2U && value.size() <= maximum &&
        std::ranges::all_of(value, [interfaceName](const char character) {
            return (character >= 'a' && character <= 'z') ||
                (character >= '0' && character <= '9') ||
                (interfaceName && ((character >= 'A' && character <= 'Z') ||
                    character == '_' || character == '-'));
        });
}

[[nodiscard]] bool managedTableName(const std::string_view name)
{
    if (name.starts_with("devour_u_")) {
        const auto id = name.substr(9U);
        return asciiId(id, 8U) && id.front() >= 'a' && id.front() <= 'z';
    }
    if (!name.starts_with("devour_")) {
        return false;
    }
    const auto interfaceName = name.substr(7U);
    if (interfaceName == "rbaw0" || interfaceName == "rbxr0" ||
        interfaceName == "rbov0") {
        return true;
    }
    if (!interfaceName.starts_with("rbwg")) {
        return false;
    }
    const auto suffix = interfaceName.substr(4U);
    return !suffix.empty() && suffix.size() <= 2U &&
        (suffix.size() == 1U || suffix.front() != '0') &&
        std::ranges::all_of(suffix, [](const char character) {
            return character >= '0' && character <= '9';
        });
}

[[nodiscard]] bool textEquals(const Json& object, const char* key,
    const std::string_view expected)
{
    const auto found = object.find(key);
    return found != object.end() && found->is_string() &&
        found->get_ref<const std::string&>() == expected;
}

[[nodiscard]] bool optionalTextEquals(const Json& object, const char* key,
    const std::string_view expected)
{
    return !object.contains(key) || textEquals(object, key, expected);
}

[[nodiscard]] bool verdict(const Json& expression, const char* name)
{
    return expression.is_object() && expression.size() == 1U &&
        expression.contains(name);
}

[[nodiscard]] Json metaMatch(const char* key, const Json& right)
{
    return Json{{"match", {{"op", "=="},
        {"left", {{"meta", {{"key", key}}}}}, {"right", right}}}};
}

[[nodiscard]] Json payloadMatch(const char* protocol, const char* field,
    const Json& right)
{
    return Json{{"match", {{"op", "=="},
        {"left", {{"payload", {{"protocol", protocol}, {"field", field}}}}},
        {"right", right}}}};
}

[[nodiscard]] bool allowedFields(const Json& object,
    const std::initializer_list<std::string_view> names)
{
    if (!object.is_object()) {
        return false;
    }
    for (auto item = object.begin(); item != object.end(); ++item) {
        if (std::ranges::find(names, item.key()) == names.end()) {
            return false;
        }
    }
    return true;
}

[[nodiscard]] std::optional<std::uint64_t> ownedTableHandle(
    const std::string& name, const Table& table)
{
    const bool userspace = name.starts_with("devour_u_");
    const std::string prefix = userspace ? "devour-vpn:u1:" : "devour-vpn:v1:";
    const auto& metadata = table.metadata;
    if (table.extraObjects || table.chains.size() != 1U ||
        table.rules.size() != (userspace ? 4U : 5U) ||
        !allowedFields(metadata, {"family", "name", "handle", "comment", "flags"}) ||
        !textEquals(metadata, "family", "inet") ||
        !textEquals(metadata, "name", name) ||
        !metadata.contains("handle") || !metadata["handle"].is_number_unsigned() ||
        metadata["handle"].get<std::uint64_t>() == 0U ||
        (metadata.contains("flags") && metadata["flags"] != Json::array())) {
        return std::nullopt;
    }
    const auto& chain = table.chains.front();
    if (!allowedFields(chain, {"family", "table", "name", "handle", "type",
            "hook", "prio", "policy", "comment", "flags"}) ||
        !textEquals(chain, "family", "inet") || !textEquals(chain, "table", name) ||
        !textEquals(chain, "name", "output") || !textEquals(chain, "type", "filter") ||
        !textEquals(chain, "hook", "output") || !textEquals(chain, "policy", "accept") ||
        !chain.contains("prio") || chain["prio"] != (userspace ? -149 : -150) ||
        !optionalTextEquals(chain, "comment", prefix + "output") ||
        (chain.contains("flags") && chain["flags"] != Json::array())) {
        return std::nullopt;
    }
    const std::vector<std::string> comments = userspace
        ? std::vector<std::string>{"loopback", "tunnel", "endpoint", "fail-closed"}
        : std::vector<std::string>{"loopback", "tunnel", "endpoint", "wireguard-mark", "fail-closed"};
    for (std::size_t index = 0U; index < table.rules.size(); ++index) {
        const auto& rule = table.rules[index];
        if (!allowedFields(rule, {"family", "table", "chain", "handle", "comment", "expr"}) ||
            !textEquals(rule, "family", "inet") || !textEquals(rule, "table", name) ||
            !textEquals(rule, "chain", "output") ||
            !textEquals(rule, "comment", prefix + comments[index]) ||
            !rule.contains("expr") || !rule["expr"].is_array()) {
            return std::nullopt;
        }
    }
    const auto& loopback = table.rules[0]["expr"];
    const auto& tunnel = table.rules[1]["expr"];
    const auto& endpoint = table.rules[2]["expr"];
    const auto& reject = table.rules.back()["expr"];
    if (loopback.size() != 2U || loopback[0] != metaMatch("oifname", "lo") ||
        !verdict(loopback[1], "accept") || tunnel.size() != 2U ||
        !verdict(tunnel[1], "accept") || endpoint.size() != 3U ||
        !verdict(endpoint[2], "accept") || reject.size() != 1U ||
        !verdict(reject[0], "reject")) {
        return std::nullopt;
    }
    // Access via at() is deliberate: malformed selectors are rejected by the
    // outer exception boundary without issuing any kernel mutation.
    const std::string interfaceName = tunnel[0].at("match").at("right").get<std::string>();
    const std::string family = endpoint[0].at("match").at("left").at("payload")
        .at("protocol").get<std::string>();
    const std::string address = endpoint[0].at("match").at("right").get<std::string>();
    const std::string transport = endpoint[1].at("match").at("left").at("payload")
        .at("protocol").get<std::string>();
    const auto& portValue = endpoint[1].at("match").at("right");
    if (!asciiId(interfaceName, 15U, true) ||
        (!userspace && interfaceName != name.substr(7U)) ||
        (family != "ip" && family != "ip6") ||
        (transport != "udp" && (!userspace || transport != "tcp")) ||
        address.empty() || address.size() > 45U ||
        !std::ranges::all_of(address, [](const char character) {
            return (character >= '0' && character <= '9') ||
                (character >= 'a' && character <= 'f') ||
                character == '.' || character == ':';
        }) || !portValue.is_number_unsigned() ||
        portValue.get<std::uint64_t>() == 0U || portValue.get<std::uint64_t>() > 65535U ||
        tunnel[0] != metaMatch("oifname", interfaceName) ||
        endpoint[0] != payloadMatch(family.c_str(), "daddr", address) ||
        endpoint[1] != payloadMatch(transport.c_str(), "dport", portValue)) {
        return std::nullopt;
    }
    std::string signature;
    if (userspace) {
        signature = prefix + name.substr(9U) + ":" + interfaceName + ":" +
            transport + ":" + address + ":" + std::to_string(portValue.get<std::uint64_t>());
    } else {
        const auto& markExpressions = table.rules[3]["expr"];
        if (markExpressions.size() != 2U || !verdict(markExpressions[1], "accept")) {
            return std::nullopt;
        }
        const auto& mark = markExpressions[0].at("match").at("right");
        if (!mark.is_number_unsigned() || mark.get<std::uint64_t>() == 0U ||
            mark.get<std::uint64_t>() > 0xffffffffULL ||
            markExpressions[0] != metaMatch("mark", mark)) {
            return std::nullopt;
        }
        signature = prefix + interfaceName + ":" +
            std::to_string(mark.get<std::uint64_t>()) + ":" + address + ":" +
            std::to_string(portValue.get<std::uint64_t>());
    }
    return optionalTextEquals(metadata, "comment", signature)
        ? std::optional<std::uint64_t>(metadata["handle"].get<std::uint64_t>())
        : std::nullopt;
}

} // namespace

std::optional<std::string> linuxNftablesGuardRemovalCommands(
    const std::string_view rulesetJson, const std::string_view targetTable,
    const bool singleSessionHandover) noexcept
{
    try {
        if (!managedTableName(targetTable) || rulesetJson.empty() ||
            rulesetJson.size() > 1024U * 1024U) {
            return std::nullopt;
        }
        const auto document = Json::parse(rulesetJson, nullptr, false);
        if (!document.is_object() || !document.contains("nftables") ||
            !document["nftables"].is_array()) {
            return std::nullopt;
        }
        const auto& entries = document["nftables"];
        std::map<std::string, Table> tables;
        for (const auto& entry : entries) {
            if (!entry.is_object() || entry.size() != 1U) {
                return std::nullopt;
            }
            if (!entry.contains("table")) {
                continue;
            }
            const auto& table = entry["table"];
            if (!table.is_object() || !table.contains("name") || !table["name"].is_string()) {
                return std::nullopt;
            }
            const auto name = table["name"].get<std::string>();
            if (textEquals(table, "family", "inet") && managedTableName(name)) {
                if (!tables.emplace(name, Table{
                    .metadata = table, .chains = {}, .rules = {},
                    .extraObjects = false}).second) {
                    return std::nullopt;
                }
            }
        }
        for (const auto& entry : entries) {
            if (entry.contains("table") || entry.contains("metainfo")) {
                continue;
            }
            const auto& object = entry.begin().value();
            if (!object.is_object() || !textEquals(object, "family", "inet") ||
                !object.contains("table") || !object["table"].is_string()) {
                continue;
            }
            const auto found = tables.find(object["table"].get<std::string>());
            if (found == tables.end()) {
                continue;
            }
            if (entry.contains("chain")) {
                found->second.chains.push_back(object);
            } else if (entry.contains("rule")) {
                found->second.rules.push_back(object);
            } else {
                found->second.extraObjects = true;
            }
        }
        std::string commands;
        for (const auto& [name, table] : tables) {
            if (!singleSessionHandover && name != targetTable) {
                continue;
            }
            std::optional<std::uint64_t> handle;
            try {
                handle = ownedTableHandle(name, table);
            } catch (...) {
                // A malformed foreign table must not authorize its removal.
            }
            if (!handle) {
                if (name == targetTable) {
                    return std::nullopt;
                }
                continue;
            }
            commands += "delete table inet handle " + std::to_string(*handle) + "\n";
        }
        return commands;
    } catch (...) {
        return std::nullopt;
    }
}

} // namespace devour::agent
