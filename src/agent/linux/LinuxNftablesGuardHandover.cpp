#include "agent/linux/LinuxNftablesGuardHandover.h"
#include "agent/linux/LinuxNetworkRestore.h"
#include "agent/linux/LinuxTunnelLinkOwnership.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cstdint>
#include <charconv>
#include <map>
#include <optional>
#include <string>
#include <string_view>
#include <vector>

namespace devour::agent {
namespace {

using Json = nlohmann::json;
constexpr std::size_t MaximumNftOutputBytes = 1024U * 1024U;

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
    const bool directMark = userspace && table.rules.size() == 5U;
    const std::string prefix = userspace ? "devour-vpn:u1:" : "devour-vpn:v1:";
    const auto& metadata = table.metadata;
    if (table.extraObjects || table.chains.size() != 1U ||
        table.rules.size() != (userspace && !directMark ? 4U : 5U) ||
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
    std::vector<std::string_view> comments{"loopback", "tunnel", "endpoint"};
    if (directMark) comments.push_back("direct");
    if (!userspace) comments.push_back("wireguard-mark");
    comments.push_back("fail-closed");
    for (std::size_t index = 0U; index < table.rules.size(); ++index) {
        const auto& rule = table.rules[index];
        if (!allowedFields(rule, {"family", "table", "chain", "handle", "comment", "expr"}) ||
            !textEquals(rule, "family", "inet") || !textEquals(rule, "table", name) ||
            !textEquals(rule, "chain", "output") ||
            !textEquals(rule, "comment", prefix + std::string(comments[index])) ||
            !rule.contains("expr") || !rule["expr"].is_array()) {
            return std::nullopt;
        }
    }
    const auto& loopback = table.rules[0]["expr"];
    const auto& tunnel = table.rules[1]["expr"];
    const auto& endpoint = table.rules[2]["expr"];
    const auto& reject = table.rules.back()["expr"];
    if (loopback.size() != 2U || loopback[0] != metaMatch("oifname", "lo") ||
        loopback[1] != Json{{"accept", nullptr}} || tunnel.size() != 2U ||
        tunnel[1] != Json{{"accept", nullptr}} || endpoint.size() != 3U ||
        endpoint[2] != Json{{"accept", nullptr}} || reject.size() != 1U ||
        (reject[0] != Json{{"reject", nullptr}} &&
         reject[0] != Json{{"reject", {{"type", "icmpx"}, {"expr", "port-unreachable"}}}})) {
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
    std::string markText;
    if (!userspace || directMark) {
        const auto& markExpressions = table.rules[3]["expr"];
        if (markExpressions.size() != 2U || markExpressions[1] != Json{{"accept", nullptr}}) {
            return std::nullopt;
        }
        const auto& mark = markExpressions[0].at("match").at("right");
        if (!mark.is_number_unsigned() || mark.get<std::uint64_t>() == 0U ||
            mark.get<std::uint64_t>() > 0xffffffffULL ||
            markExpressions[0] != metaMatch("mark", mark)) {
            return std::nullopt;
        }
        markText = std::to_string(mark.get<std::uint64_t>());
    }
    const std::string signature = userspace
        ? prefix + name.substr(9U) + ":" + interfaceName + ":" +
            transport + ":" + address + ":" + std::to_string(portValue.get<std::uint64_t>()) +
            (directMark ? ":direct-" + markText : std::string{})
        : prefix + interfaceName + ":" + markText + ":" + address + ":" +
            std::to_string(portValue.get<std::uint64_t>());
    // Jammy's JSON output omits table and chain comments. The exact set of
    // rule comments written by Devour still proves provenance in that schema.
    return optionalTextEquals(metadata, "comment", signature)
        ? std::optional<std::uint64_t>(metadata["handle"].get<std::uint64_t>())
        : std::nullopt;
}

[[nodiscard]] bool journalRuleMatches(const Json& rule, const std::string_view chain,
    const std::string_view marker, const bool isDns, const bool legacy, Json& interfaceIndex)
{
    if (!allowedFields(rule, {"family", "table", "chain", "handle", "comment", "expr"}) ||
        !textEquals(rule, "family", "inet") || !textEquals(rule, "table", LinuxNftablesJournalTable) ||
        !textEquals(rule, "chain", chain) ||
        (legacy ? rule.contains("comment") :
            !textEquals(rule, "comment", std::string(LinuxNftablesJournalMarker) + ":" + std::string(marker))) ||
        !rule.contains("expr") || !rule["expr"].is_array()) return false;

    const auto& expressions = rule["expr"];
    const std::size_t selectors = isDns ? 3U : 5U;
    if (expressions.size() != selectors + 3U) return false;
    for (std::size_t i = 0U; i < selectors; ++i) {
        if (!verdict(expressions[i], "match")) return false;
    }
    if (!verdict(expressions[selectors], "counter") ||
        !verdict(expressions[selectors + 1U], "limit") ||
        !verdict(expressions.back(), "log")) return false;
    {
        const auto match = [](const Json& left, const char* op, const Json& right) {
            return Json{{"match", {{"op", op}, {"left", left}, {"right", right}}}};
        };
        const auto meta = [](const char* key) { return Json{{"meta", {{"key", key}}}}; };
        const auto state = Json{{"ct", {{"key", "state"}}}};
        const auto transport = match(meta("l4proto"), "==", Json{{"set", {"tcp", "udp"}}});
        if (isDns) {
            if (expressions[0] != match(state, "in", "established") || expressions[1] != transport ||
                expressions[2] != payloadMatch("th", "sport", 53)) return false;
        } else {
            if (expressions[0] != match(state, "in", "new") ||
                expressions[1] != match(meta("oifname"), "!=", "lo") ||
                expressions[2] != match(meta("skuid"), "!=", 4294967295U) || expressions[3] != transport)
                return false;
            const auto& index = expressions[4].at("match").at("right");
            const bool validIndex = index.is_number_unsigned() && index != 0 && index.get<std::uint64_t>() <= 0x7fffffffU;
            const bool validName = index.is_string() && !expectedLinuxTunnelLinkKind(index.get_ref<const std::string&>()).empty();
            if ((!validIndex && !validName) ||
                expressions[4] != match(meta("oif"), marker == "tunnel" ? "==" : "!=", index)) return false;
            if (marker == "tunnel") interfaceIndex = index;
            else if (interfaceIndex != index) return false;
        }
        const auto& counter = expressions[selectors]["counter"];
        if (!allowedFields(counter, {"packets", "bytes"}) || !counter.contains("packets") ||
            !counter["packets"].is_number_unsigned() || !counter.contains("bytes") ||
            !counter["bytes"].is_number_unsigned()) return false;
        const bool tunnel = marker == "tunnel";
        if (expressions[selectors + 1U]["limit"] != Json{{"rate", tunnel ? 200 : 100},
                {"per", "second"}, {"burst", tunnel ? 100 : 50}}) return false;
    }
    const auto& log = expressions.back()["log"];
    return log == Json{{"prefix", isDns ? "devour-journal-dns" : "devour-journal-flow"},
        {"group", isDns ? 42761U : 42760U}, {"snaplen", isDns ? 2048U : 256U},
        {"queue-threshold", 4U}};
}

[[nodiscard]] std::optional<std::uint64_t> journalTableHandle(const Table& table, const bool legacy = false)
{
    const auto& metadata = table.metadata;
    if (table.extraObjects || table.chains.size() != 2U || table.rules.size() != 3U ||
        !allowedFields(metadata, {"family", "name", "handle", "comment", "flags"}) ||
        (legacy ? metadata.contains("comment") : !optionalTextEquals(metadata, "comment", LinuxNftablesJournalMarker)) ||
        !metadata.contains("handle") || !metadata["handle"].is_number_unsigned() ||
        metadata["handle"].get<std::uint64_t>() == 0U ||
        (metadata.contains("flags") && metadata["flags"] != Json::array())) return std::nullopt;

    for (const auto* name : {"input", "output"}) {
        const auto chains = std::ranges::count_if(table.chains, [name, legacy](const auto& chain) {
            return allowedFields(chain, {"family", "table", "name", "handle", "type",
                       "hook", "prio", "policy", "comment", "flags"}) &&
                textEquals(chain, "name", name) && textEquals(chain, "hook", name) &&
                textEquals(chain, "type", "filter") && textEquals(chain, "policy", "accept") &&
                chain.contains("prio") && chain["prio"] == 100 &&
                (!legacy || !chain.contains("comment")) &&
                ( !chain.contains("flags") || chain["flags"] == Json::array());
        });
        if (chains != 1) return std::nullopt;
    }
    unsigned outputRules = 0U;
    unsigned inputRules = 0U;
    Json interfaceIndex;
    for (const auto& rule : table.rules) {
        if (textEquals(rule, "chain", "input")) {
            if (++inputRules != 1U || !journalRuleMatches(rule, "input", "dns", true, legacy, interfaceIndex)) return std::nullopt;
        } else if (++outputRules > 2U || !journalRuleMatches(rule, "output",
                       outputRules == 1U ? "tunnel" : "split", false, legacy, interfaceIndex)) {
            return std::nullopt;
        }
    }
    return outputRules == 2U && inputRules == 1U
        ? std::optional(metadata["handle"].get<std::uint64_t>()) : std::nullopt;
}

[[nodiscard]] std::optional<std::map<std::string, Table>> parseInventory(
    const std::string_view rulesetJson)
{
    if (rulesetJson.empty() || rulesetJson.size() > MaximumNftOutputBytes) return std::nullopt;
    const auto document = Json::parse(rulesetJson, nullptr, false);
    if (!document.is_object() || !document.contains("nftables") ||
        !document["nftables"].is_array()) return std::nullopt;
    const auto& entries = document["nftables"];
    std::map<std::string, Table> tables;
    for (const auto& entry : entries) {
        if (!entry.is_object() || entry.size() != 1U) return std::nullopt;
        if (!entry.contains("table")) continue;
        const auto& table = entry["table"];
        if (!table.is_object() || !table.contains("name") || !table["name"].is_string() ||
            !table.contains("family") || !table["family"].is_string()) return std::nullopt;
        const auto& name = table["name"].get_ref<const std::string&>();
        if (textEquals(table, "family", "inet") &&
            (managedTableName(name) || name == LinuxNftablesJournalTable) &&
            !tables.emplace(name, Table{.metadata = table, .chains = {}, .rules = {}}).second) {
            return std::nullopt;
        }
    }
    for (const auto& entry : entries) {
        if (entry.contains("table") || entry.contains("metainfo")) continue;
        const auto& object = entry.begin().value();
        if (!object.is_object() || !object.contains("table") || !object["table"].is_string() ||
            !object.contains("family") || !object["family"].is_string()) return std::nullopt;
        if (!textEquals(object, "family", "inet")) continue;
        const auto found = tables.find(object["table"].get_ref<const std::string&>());
        if (found == tables.end()) continue;
        if (entry.contains("chain")) {
            found->second.chains.push_back(object);
        } else if (entry.contains("rule")) {
            found->second.rules.push_back(object);
        } else {
            found->second.extraObjects = true;
        }
    }
    return tables;
}

[[nodiscard]] std::optional<std::uint64_t> verifiedHandle(
    const std::string& name, const Table& table) noexcept
{
    try {
        if (name != LinuxNftablesJournalTable) return ownedTableHandle(name, table);
        const auto marked = journalTableHandle(table);
        return marked ? marked : journalTableHandle(table, true);
    } catch (...) {
        // A malformed candidate must not authorize its removal.
        return std::nullopt;
    }
}

[[nodiscard]] std::string eraseCommand(const std::uint64_t handle)
{
    return "delete table inet handle " + std::to_string(handle) + "\n";
}

} // namespace

std::optional<std::vector<LinuxNftTableIdentity>> classifyLinuxNftTables(
    const std::string_view json, const std::vector<std::uint64_t>& recorded)
{
    const auto tables = parseInventory(json);
    if (!tables) return std::nullopt;
    std::vector<LinuxNftTableIdentity> identities;
    for (const auto& [name, table] : *tables) {
        if (!isLinuxNetworkRestoreGuard(name) && name != LinuxNftablesJournalTable) continue;
        const auto handle = table.metadata.find("handle");
        const auto id = handle != table.metadata.end() && handle->is_number_unsigned()
            ? handle->get<std::uint64_t>() : 0U;
        auto provenance = LinuxNftTableProvenance::Ambiguous;
        std::string tunnel;
        std::string endpoint;
        if (id != 0U && std::ranges::find(recorded, id) != recorded.end()) {
            provenance = LinuxNftTableProvenance::RecordedDevour;
        } else if (verifiedHandle(name, table)) {
            provenance = LinuxNftTableProvenance::LegacyDevour;
            if (name != LinuxNftablesJournalTable) {
                tunnel = table.rules[1]["expr"][0]["match"]["right"].get<std::string>();
                const auto expected = name == "devour_u_hy2" ? "DevourHy2" :
                    name == "devour_u_xray" ? "rbxr0" : name == "devour_u_openvpn" ? "rbov0" : "";
                if (*expected && tunnel != expected) {
                    provenance = LinuxNftTableProvenance::Ambiguous;
                    tunnel.clear();
                }
                if (!tunnel.empty()) endpoint = table.rules[2]["expr"][0]["match"]["right"].get<std::string>();
            }
        }
        identities.push_back({name, id, provenance, std::move(tunnel), std::move(endpoint)});
    }
    return identities;
}

std::optional<std::uint64_t> linuxNftCreatedTableHandle(std::string_view echo, const std::string_view name)
{
    // libnftables renders native-input echo events as `add table ... # handle N`.
    const std::string target = "table inet " + std::string(name) + ' ';
    std::optional<std::uint64_t> handle;
    while (!echo.empty()) {
        const auto end = echo.find('\n');
        const auto line = echo.substr(0, end);
        if ((line.starts_with("add ") && line.substr(4U).starts_with(target)) ||
            (line.starts_with("create ") && line.substr(7U).starts_with(target))) {
            constexpr std::string_view marker = "# handle ";
            const auto start = line.rfind(marker);
            if (handle || start == std::string_view::npos) return std::nullopt;
            const auto number = line.substr(start + marker.size());
            std::uint64_t value = 0;
            const auto result = std::from_chars(number.data(), number.data() + number.size(), value);
            if (result.ec != std::errc{} || result.ptr != number.data() + number.size() || value == 0U)
                return std::nullopt;
            handle = value;
        }
        if (end == std::string_view::npos) break;
        echo.remove_prefix(end + 1U);
    }
    return handle;
}

std::vector<std::string> retireLinuxNftTables(const std::string_view target,
    const std::vector<LinuxNftTableIdentity>& recorded, const LinuxNftablesInventory& inventory,
    const LinuxNftGenerationRead& generation, const LinuxNftCompareErase& erase,
    const std::function<void(unsigned)>& backoff)
{
    const auto matches = [target](const std::string& name) {
        return target.empty() ? isLinuxNetworkRestoreGuard(name) : target == name;
    };
    std::vector<std::uint64_t> handles;
    for (const auto& receipt : recorded) if (matches(receipt.name)) handles.push_back(receipt.handle);
    const auto observe = [&]() -> std::optional<std::vector<LinuxNftTableIdentity>> {
        const auto json = inventory();
        return json ? classifyLinuxNftTables(*json, handles) : std::nullopt;
    };
    for (unsigned attempt = 0; attempt < 3; ++attempt) {
        if (attempt) backoff(attempt);
        const auto before = generation();
        const auto tables = observe();
        if (!before || !tables || generation() != before) continue;
        std::vector<std::uint64_t> owned;
        std::vector<std::string> foreign;
        for (const auto& table : *tables) {
            if (!matches(table.name)) continue;
            if (table.provenance != LinuxNftTableProvenance::Ambiguous) owned.push_back(table.handle);
            else foreign.push_back("table:inet:" + table.name);
        }
        if (owned.empty()) return foreign;
        if (!erase(owned, before)) continue;
        const auto after = observe();
        if (!after) {
            foreign.push_back("table:inet:inventory-unverified");
            return foreign;
        }
        foreign.clear();
        for (const auto& table : *after) if (matches(table.name)) foreign.push_back("table:inet:" + table.name);
        return foreign;
    }
    // The generation precondition is needed for shape-derived ownership. A
    // kernel creation handle identifies our table even without an inventory.
    const auto remaining = observe();
    std::vector<std::string> debt;
    if (!remaining) debt.push_back("table:inet:inventory-unverified");
    else for (const auto& table : *remaining) {
        if (matches(table.name) && std::ranges::find(handles, table.handle) == handles.end())
            debt.push_back("table:inet:" + table.name);
    }
    for (const auto& receipt : recorded) {
        if (matches(receipt.name) && !erase({receipt.handle}, std::nullopt))
            debt.push_back("table:inet:" + receipt.name + ":handle:" + std::to_string(receipt.handle));
    }
    return debt;
}

std::optional<std::string> linuxNftablesGuardRemovalCommands(
    const std::string_view rulesetJson, const std::string_view targetTable,
    const bool singleSessionHandover, const std::vector<std::uint64_t>* recordedHandles) noexcept
{
    try {
        if (!managedTableName(targetTable)) return std::nullopt;
        const auto tables = parseInventory(rulesetJson);
        if (!tables) return std::nullopt;
        std::string commands;
        for (const auto& [name, table] : *tables) {
            if (name == LinuxNftablesJournalTable || (!singleSessionHandover && name != targetTable)) {
                continue;
            }
            auto handle = verifiedHandle(name, table);
            if (recordedHandles) {
                // Live replacement uses only creation receipts. Shape-only
                // migration runs separately with a kernel generation assertion.
                const auto found = table.metadata.find("handle");
                const auto receipt = found != table.metadata.end() && found->is_number_unsigned() &&
                    std::ranges::find(*recordedHandles, found->get<std::uint64_t>()) != recordedHandles->end()
                    ? std::optional(found->get<std::uint64_t>()) : std::nullopt;
                if (handle && !receipt) return std::nullopt;
                handle = receipt;
            }
            if (!handle) {
                if (name == targetTable) {
                    return std::nullopt;
                }
                continue;
            }
            commands += eraseCommand(*handle);
        }
        return commands;
    } catch (...) {
        return std::nullopt;
    }
}

std::optional<std::string> linuxNftablesJournalRemovalCommands(const std::string_view rulesetJson) noexcept
{
    try {
        const auto tables = parseInventory(rulesetJson);
        if (!tables) return std::nullopt;
        const auto found = tables->find(std::string(LinuxNftablesJournalTable));
        if (found == tables->end()) return std::string{};
        const auto handle = verifiedHandle(found->first, found->second);
        return handle ? std::optional(eraseCommand(*handle)) : std::nullopt;
    } catch (...) {
        return std::nullopt;
    }
}

std::vector<std::string> restoreLinuxNftablesOwnedTables(const bool guards,
    const LinuxNftablesInventory& inventory, const LinuxNftablesEraseTable& erase)
{
    const auto candidate = [guards](const std::string& name) {
        return guards ? isLinuxNetworkRestoreGuard(name) : name == LinuxNftablesJournalTable;
    };
    const auto observe = [&] {
        const auto json = inventory();
        return json ? parseInventory(*json) : std::nullopt;
    };
    const std::string unavailable = guards ? "table:inet:guards:unverified" : "table:inet:devour_journal";
    const auto before = observe();
    if (!before) return {unavailable};
    std::vector<std::string> residuals;
    bool attempted = false;
    for (const auto& [name, table] : *before) {
        if (!candidate(name)) continue;
        residuals.push_back("table:inet:" + name);
        if (const auto handle = verifiedHandle(name, table)) {
            erase(*handle);
            attempted = true;
        }
    }
    if (!attempted) return residuals;
    const auto after = observe();
    if (!after) {
        if (guards) residuals.push_back(unavailable);
        return residuals;
    }
    residuals.clear();
    for (const auto& [name, table] : *after) {
        if (candidate(name)) residuals.push_back("table:inet:" + name);
    }
    return residuals;
}

} // namespace devour::agent
