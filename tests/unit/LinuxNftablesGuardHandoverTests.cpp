#include "agent/linux/LinuxNftablesGuardHandover.h"

#include <nlohmann/json.hpp>

#include <functional>
#include <iostream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using Json = nlohmann::json;
using devour::agent::linuxNftablesGuardRemovalCommands;

void expect(const bool condition, const char* message)
{
    if (!condition) {
        throw std::runtime_error(message);
    }
}

Json meta(const char* key, const Json& value)
{
    return {{"match", {{"op", "=="},
        {"left", {{"meta", {{"key", key}}}}}, {"right", value}}}};
}

Json payload(const char* protocol, const char* field, const Json& value)
{
    return {{"match", {{"op", "=="},
        {"left", {{"payload", {{"protocol", protocol}, {"field", field}}}}},
        {"right", value}}}};
}

Json guard(const std::string& name, const std::uint64_t handle,
    const std::string& interfaceName, const bool userspace = false,
    const bool ipv6 = false, const bool tcp = false)
{
    const std::string prefix = userspace ? "devour-vpn:u1:" : "devour-vpn:v1:";
    const std::string endpoint = ipv6 ? "2001:db8::1" : "203.0.113.1";
    const std::string signature = userspace
        ? prefix + name.substr(9U) + ":" + interfaceName + ":" +
            (tcp ? "tcp" : "udp") + ":" + endpoint + ":443"
        : prefix + interfaceName + ":51820:" + endpoint + ":443";
    Json entries = Json::array({
        {{"table", {{"family", "inet"}, {"name", name},
            {"handle", handle}, {"comment", signature}}}},
        {{"chain", {{"family", "inet"}, {"table", name},
            {"name", "output"}, {"handle", 2}, {"type", "filter"},
            {"hook", "output"}, {"prio", userspace ? -149 : -150},
            {"policy", "accept"}, {"comment", prefix + "output"}}}},
    });
    const auto rule = [&](const char* suffix, Json expressions) {
        entries.push_back({{"rule", {{"family", "inet"}, {"table", name},
            {"chain", "output"}, {"handle", entries.size() + 1U},
            {"comment", prefix + suffix}, {"expr", std::move(expressions)}}}});
    };
    rule("loopback", Json::array({meta("oifname", "lo"), {{"accept", nullptr}}}));
    rule("tunnel", Json::array({meta("oifname", interfaceName), {{"accept", nullptr}}}));
    rule("endpoint", Json::array({payload(ipv6 ? "ip6" : "ip", "daddr", endpoint),
        payload(tcp ? "tcp" : "udp", "dport", 443), {{"accept", nullptr}}}));
    if (!userspace) {
        rule("wireguard-mark", Json::array({meta("mark", 51820), {{"accept", nullptr}}}));
    }
    rule("fail-closed", Json::array({{{"reject", {{"type", "icmpx"},
        {"expr", "admin-prohibited"}}}}}));
    return entries;
}

std::string ruleset(const Json& entries)
{
    return Json{{"nftables", entries}}.dump();
}

void firstInstallHasNoRetirement()
{
    const auto commands = linuxNftablesGuardRemovalCommands(
        ruleset(Json::array()), "devour_rbwg0", true);
    expect(commands.has_value() && commands->empty(),
        "first install generated a destructive prefix");
}

void sameTableUsesObservedHandle()
{
    const auto commands = linuxNftablesGuardRemovalCommands(
        ruleset(guard("devour_rbwg0", 42U, "rbwg0")), "devour_rbwg0");
    expect(commands == std::optional<std::string>("delete table inet handle 42\n"),
        "same-table replacement was not pinned to the verified kernel handle");
}

void singleSessionHandoverAuthenticatesAllSupportedEngines()
{
    Json entries = Json::array();
    const std::vector<Json> guards{
        guard("devour_rbwg0", 1U, "rbwg0"),
        guard("devour_rbaw0", 2U, "rbaw0"),
        guard("devour_u_hy2", 3U, "DevourHy2", true),
        guard("devour_u_xray", 4U, "rbxr0", true, true, true),
        guard("devour_u_openvpn", 5U, "rbov0", true, false, true),
    };
    for (const auto& part : guards) {
        for (const auto& entry : part) {
            entries.push_back(entry);
        }
    }
    entries.push_back({{"table", {{"family", "inet"}, {"name", "host_firewall"},
        {"handle", 99}}}});
    const auto commands = linuxNftablesGuardRemovalCommands(
        ruleset(entries), "devour_rbwg0", true);
    expect(commands.has_value(), "supported engine guard was not recognized");
    for (const unsigned int handle : {1U, 2U, 3U, 4U, 5U}) {
        expect(commands->find("delete table inet handle " + std::to_string(handle) + "\n") !=
            std::string::npos, "retained engine guard would block the replacement tunnel");
    }
    expect(commands->find("99") == std::string::npos &&
        commands->find("flush") == std::string::npos,
        "handover removed a foreign firewall table");
}

void defaultKeepsOtherActiveLegs()
{
    auto entries = guard("devour_rbwg0", 1U, "rbwg0");
    for (const auto& entry : guard("devour_rbwg1", 2U, "rbwg1")) {
        entries.push_back(entry);
    }
    const auto commands = linuxNftablesGuardRemovalCommands(
        ruleset(entries), "devour_rbwg0");
    expect(commands == std::optional<std::string>("delete table inet handle 1\n"),
        "default handover deleted a separately active WireGuard leg");
}

void foreignSameNameAndSpoofedCommentsCannotAuthorizeDeletion()
{
    auto entries = guard("devour_rbwg0", 1U, "rbwg0");
    entries[3]["rule"]["expr"][0] = meta("oifname", "eth0");
    expect(!linuxNftablesGuardRemovalCommands(ruleset(entries), "devour_rbwg0", true),
        "spoofed rule comments authorized replacement of a foreign target table");
    const auto untouched = linuxNftablesGuardRemovalCommands(
        ruleset(entries), "devour_u_hy2", true);
    expect(untouched.has_value() && untouched->empty(),
        "foreign non-target table was deleted during engine handover");
}

void legacyMissingContainerCommentsStillRequiresExactRules()
{
    auto entries = guard("devour_u_xray", 8U, "rbxr0", true, true, true);
    entries[0]["table"].erase("comment");
    entries[1]["chain"].erase("comment");
    expect(linuxNftablesGuardRemovalCommands(ruleset(entries), "devour_u_xray") ==
        std::optional<std::string>("delete table inet handle 8\n"),
        "Ubuntu 22.04 comment omission prevented exact owned handover");
    entries[4]["rule"]["expr"][1] = payload("udp", "dport", 443);
    // Changing TCP to UDP is a different valid legacy owned guard; without
    // container comments the exact rule expressions remain its identity.
    expect(linuxNftablesGuardRemovalCommands(ruleset(entries), "devour_u_xray").has_value(),
        "legacy UDP endpoint guard was not recognized");
    entries.back()["rule"]["expr"] = Json::array({{{"accept", nullptr}}});
    expect(!linuxNftablesGuardRemovalCommands(ruleset(entries), "devour_u_xray"),
        "missing final fail-closed rule authorized deletion");
}

void malformedAndExtendedOwnedShapesFailClosed()
{
    const std::vector<std::function<void(Json&)>> mutations{
        [](auto& entries) { entries[0]["table"]["comment"] = "someone-else"; },
        [](auto& entries) { entries[0]["table"].erase("handle"); },
        [](auto& entries) { entries[0]["table"]["handle"] = -1; },
        [](auto& entries) { entries[0]["table"]["flags"] = Json::array({"dormant"}); },
        [](auto& entries) { entries[1]["chain"]["prio"] = -1; },
        [](auto& entries) { entries[1]["chain"]["hook"] = "input"; },
        [](auto& entries) { std::swap(entries[2], entries.back()); },
        [](auto& entries) { entries.push_back(entries[2]); },
        [](auto& entries) { entries.push_back({{"set", {{"family", "inet"},
            {"table", "devour_rbwg0"}, {"name", "foreign_set"}}}}); },
        [](auto& entries) { entries[4]["rule"]["expr"][1] = payload("tcp", "dport", 443); },
    };
    for (const auto& mutate : mutations) {
        auto entries = guard("devour_rbwg0", 1U, "rbwg0");
        mutate(entries);
        expect(!linuxNftablesGuardRemovalCommands(ruleset(entries), "devour_rbwg0", true),
            "malformed or extended ruleset authorized deletion");
    }
}

void malformedInventoryAndCommandInjectionFailClosed()
{
    for (const auto* target : {"foreign", "devour_rbwg0\nflush ruleset", "devour_rbwg01",
            "devour_u_", "devour_u_../"}) {
        expect(!linuxNftablesGuardRemovalCommands(ruleset(Json::array()), target, true),
            "untrusted target identifier reached command construction");
    }
    for (const auto* document : {"{}", "[]", "{", "{\"nftables\":[1]}"}) {
        expect(!linuxNftablesGuardRemovalCommands(document, "devour_rbwg0", true),
            "malformed inventory authorized kernel mutation");
    }
}
} // namespace

int main()
{
    const std::vector<std::pair<const char*, std::function<void()>>> tests{
        {"first install has no retirement", firstInstallHasNoRetirement},
        {"same table is pinned to handle", sameTableUsesObservedHandle},
        {"supported engines hand over", singleSessionHandoverAuthenticatesAllSupportedEngines},
        {"default preserves active legs", defaultKeepsOtherActiveLegs},
        {"foreign table and spoof rejected", foreignSameNameAndSpoofedCommentsCannotAuthorizeDeletion},
        {"legacy JSON retains ownership checks", legacyMissingContainerCommentsStillRequiresExactRules},
        {"malformed guards fail closed", malformedAndExtendedOwnedShapesFailClosed},
        {"malformed inventory and injection rejected", malformedInventoryAndCommandInjectionFailClosed},
    };
    std::size_t passed = 0U;
    for (const auto& [name, test] : tests) {
        try {
            test();
            ++passed;
            std::cout << "[PASS] " << name << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] " << name << ": " << error.what() << '\n';
        }
    }
    std::cout << passed << '/' << tests.size() << " tests passed\n";
    return passed == tests.size() ? 0 : 1;
}
