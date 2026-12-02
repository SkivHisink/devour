#include "agent/linux/LinuxNftablesGuardHandover.h"
#if defined(__linux__)
#include "agent/linux/LinuxNftGuardRetirement.h"
#endif

#include <nlohmann/json.hpp>

#include <algorithm>
#include <functional>
#include <fstream>
#include <iostream>
#include <iterator>
#include <map>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {
using Json = nlohmann::json;
using devour::agent::linuxNftablesGuardRemovalCommands;
using devour::agent::linuxNftablesJournalRemovalCommands;
using devour::agent::restoreLinuxNftablesOwnedTables;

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
    const bool ipv6 = false, const bool tcp = false, const bool direct = false)
{
    const std::string prefix = userspace ? "devour-vpn:u1:" : "devour-vpn:v1:";
    const std::string endpoint = ipv6 ? "2001:db8::1" : "203.0.113.1";
    const std::string signature = userspace
        ? prefix + name.substr(9U) + ":" + interfaceName + ":" +
            (tcp ? "tcp" : "udp") + ":" + endpoint + ":443" + (direct ? ":direct-51821" : "")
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
    } else if (direct) {
        rule("direct", Json::array({meta("mark", 51821), {{"accept", nullptr}}}));
    }
    rule("fail-closed", Json::array({{{"reject", {{"type", "icmpx"},
        {"expr", "port-unreachable"}}}}}));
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
        guard("devour_u_hy2", 3U, "DevourHy2", true, false, false, true),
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
    for (const auto& [target, handle] : std::vector<std::pair<std::string_view, unsigned>>{
             {"devour_rbwg0", 1U}, {"devour_rbaw0", 2U}, {"devour_u_hy2", 3U},
             {"devour_u_xray", 4U}, {"devour_u_openvpn", 5U}}) {
        expect(linuxNftablesGuardRemovalCommands(ruleset(entries), target, false) ==
                std::optional("delete table inet handle " + std::to_string(handle) + "\n"),
            "engine guard repair tried to retire another engine's protection");
    }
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

Json foreign(const std::string& name, const std::uint64_t handle)
{
    return Json::array({{{"table", {{"family", "inet"}, {"name", name}, {"handle", handle}}}}});
}

Json markedJournal(const std::uint64_t handle)
{
    const std::string name("devour_journal");
    auto entries = foreign(name, handle);
    entries[0]["table"]["comment"] = "devour-journal:v1";
    for (const auto* chain : {"input", "output"}) {
        entries.push_back({{"chain", {{"family", "inet"}, {"table", name}, {"name", chain},
            {"hook", chain}, {"handle", entries.size()}, {"type", "filter"},
            {"policy", "accept"}, {"prio", 100}}}});
    }
    const auto rule = [&](const char* chain, const char* marker, const bool dns, const bool tunnel) {
        const Json ct{{"match", {{"op", "in"}, {"left", {{"ct", {{"key", "state"}}}}},
            {"right", dns ? "established" : "new"}}}};
        const auto protocols = meta("l4proto", Json{{"set", Json::array({"tcp", "udp"})}});
        Json expressions = dns ? Json::array({ct, protocols, payload("th", "sport", 53)})
            : Json::array({ct, meta("oifname", "lo"), meta("skuid", 4294967295U),
                           protocols, meta("oif", 7)});
        if (!dns) {
            expressions[1]["match"]["op"] = "!=";
            expressions[2]["match"]["op"] = "!=";
            expressions[4]["match"]["op"] = tunnel ? "==" : "!=";
        }
        expressions.push_back({{"counter", {{"packets", 0}, {"bytes", 0}}}});
        expressions.push_back({{"limit", {{"rate", tunnel ? 200 : 100}, {"per", "second"},
            {"burst", tunnel ? 100 : 50}}}});
        expressions.push_back({{"log", {{"prefix", dns ? "devour-journal-dns" : "devour-journal-flow"},
            {"group", dns ? 42761U : 42760U}, {"snaplen", dns ? 2048U : 256U},
            {"queue-threshold", 4U}}}});
        entries.push_back({{"rule", {{"family", "inet"}, {"table", name}, {"chain", chain},
            {"handle", entries.size()}, {"expr", std::move(expressions)},
            {"comment", std::string("devour-journal:v1:") + marker}}}});
    };
    rule("input", "dns", true, false);
    rule("output", "tunnel", false, true);
    rule("output", "split", false, false);
    return entries;
}

struct RestoreFixture {
    std::map<std::uint64_t, Json> tables;
    std::vector<std::uint64_t> deleted;
    bool failInventory{false};
    std::function<void(std::uint64_t)> beforeErase;

    std::vector<std::string> restore(const bool guards)
    {
        return restoreLinuxNftablesOwnedTables(guards, [&]() -> std::optional<std::string> {
            if (failInventory) return std::nullopt;
            Json entries = Json::array();
            for (const auto& [handle, table] : tables) {
                for (const auto& entry : table) entries.push_back(entry);
            }
            return ruleset(entries);
        }, [&](const std::uint64_t handle) {
            if (beforeErase) beforeErase(handle);
            deleted.push_back(handle);
            tables.erase(handle);
        });
    }
};

void restorePreservesForeignNamesAndReportsThem()
{
    RestoreFixture fixture;
    fixture.tables.emplace(10U, foreign("devour_rbwg0", 10U));
    fixture.tables.emplace(20U, guard("devour_rbwg1", 20U, "rbwg1"));
    fixture.tables.emplace(30U, foreign("devour_u_hy2", 30U));
    fixture.tables.emplace(40U, foreign("host_firewall", 40U));
    fixture.tables.emplace(50U, foreign("devour_journal", 50U));
    const auto guardDebt = fixture.restore(true);
    const auto journalDebt = fixture.restore(false);
    expect(guardDebt == std::vector<std::string>{"table:inet:devour_rbwg0", "table:inet:devour_u_hy2"} &&
        journalDebt == std::vector<std::string>{"table:inet:devour_journal"}, "same-name residuals not listed");
    expect(fixture.deleted == std::vector<std::uint64_t>{20U} && fixture.tables.size() == 4U &&
        fixture.tables.contains(10U) && fixture.tables.contains(30U) &&
        fixture.tables.contains(40U) && fixture.tables.contains(50U),
        "a foreign table was removed or an owned leg was retained");
}

void restoreReplacementUsesOnlyObservedHandle()
{
    RestoreFixture fixture;
    fixture.tables.emplace(10U, guard("devour_rbwg0", 10U, "rbwg0"));
    fixture.tables.emplace(20U, guard("devour_rbwg1", 20U, "rbwg1"));
    fixture.tables.emplace(30U, markedJournal(30U));
    fixture.beforeErase = [&](const std::uint64_t handle) {
        if (handle == 10U || handle == 30U) {
            fixture.tables.erase(handle);
            fixture.tables.emplace(handle + 1U, foreign(handle == 10U ? "devour_rbwg0" : "devour_journal", handle + 1U));
        }
    };
    expect(fixture.restore(false) == std::vector<std::string>{"table:inet:devour_journal"} &&
        fixture.restore(true) == std::vector<std::string>{"table:inet:devour_rbwg0"},
        "replacement was reported absent");
    expect(fixture.deleted == std::vector<std::uint64_t>{30U, 10U, 20U} && fixture.tables.size() == 2U &&
        fixture.tables.contains(11U) && fixture.tables.contains(31U),
        "cleanup did not retire the observed handles and preserve both replacements");
}

void restoreInventoryFailureCannotCauseBlindDeletion()
{
    RestoreFixture fixture;
    fixture.tables.emplace(10U, guard("devour_rbwg0", 10U, "rbwg0"));
    fixture.tables.emplace(20U, foreign("devour_rbwg1", 20U));
    fixture.tables.emplace(30U, markedJournal(30U));
    fixture.failInventory = true;
    expect(fixture.restore(true) == std::vector<std::string>{"table:inet:guards:unverified"} &&
        fixture.restore(false) == std::vector<std::string>{"table:inet:devour_journal"} &&
        fixture.deleted.empty() && fixture.tables.size() == 3U, "failed inventory caused a blind delete");
    fixture.failInventory = false;
    expect(fixture.restore(true) == std::vector<std::string>{"table:inet:devour_rbwg1"} &&
        fixture.restore(false).empty() && fixture.deleted == std::vector<std::uint64_t>{10U, 30U} &&
        fixture.tables.size() == 1U && fixture.tables.contains(20U),
        "retry did not retire owned tables with foreign state preserved");
}

void ordinaryJournalRequiresRuleMarkersAndShape()
{
    auto entries = markedJournal(91U);
    expect(linuxNftablesJournalRemovalCommands(ruleset(entries)) ==
        std::optional<std::string>("delete table inet handle 91\n"), "marked journal handle missing");
    entries[0]["table"].erase("comment");
    expect(linuxNftablesJournalRemovalCommands(ruleset(entries)).has_value(),
        "Jammy inventory omitted the container comment and lost rule-marker proof");
    entries.back()["rule"]["expr"].back()["log"]["group"] = 1;
    expect(!linuxNftablesJournalRemovalCommands(ruleset(entries)), "wrong log shape authorized retirement");
    entries = markedJournal(91U);
    entries.back()["rule"].erase("comment");
    expect(!linuxNftablesJournalRemovalCommands(ruleset(entries)),
        "container marker alone authorized removal");
    expect(linuxNftablesJournalRemovalCommands(ruleset(foreign("devour_rbwg0", 18U))) ==
        std::optional<std::string>(std::string{}), "journal absence was not proved");
}

void legacyJournalMatchesTheUnmarkedTransaction()
{
    auto entries = markedJournal(9U);
    for (auto& entry : entries) entry.begin().value().erase("comment");
    const auto classified = devour::agent::classifyLinuxNftTables(ruleset(entries), {});
    expect(classified && classified->size() == 1 &&
        classified->front().provenance == devour::agent::LinuxNftTableProvenance::LegacyDevour,
        "the unmarked legacy journal shape was rejected");
    entries.back()["rule"]["expr"][4]["match"]["right"] = 8;
    expect(!linuxNftablesJournalRemovalCommands(ruleset(entries)),
        "an unrelated rule with a different output ifindex was deleted");
}

void compareAndDeleteWithDriftFailureAndReplacement()
{
    using namespace devour::agent;
    for (const bool unreadable : {false, true}) {
        auto drifted = guard("devour_rbwg0", 10U, "rbwg0");
        drifted.back()["rule"].erase("comment");
        drifted.push_back({{"chain", {{"family", "inet"}, {"table", "devour_rbwg0"}, {"name", "extra"}}}});
        std::map<std::uint64_t, Json> state{{10U, drifted}, {20U, guard("devour_rbwg1", 20U, "rbwg1")},
            {30U, foreign("devour_u_xray", 30U)}};
        if (unreadable) state.erase(20U);
        std::uint32_t generation = 4U;
        unsigned waits = 0;
        bool replaced = false;
        const auto debt = retireLinuxNftTables({}, {{"devour_rbwg0", 10U, LinuxNftTableProvenance::RecordedDevour, {}}},
            [&]() -> std::optional<std::string> {
                if (unreadable) return std::nullopt;
                Json entries = Json::array();
                for (const auto& item : state) for (const auto& entry : item.second) entries.push_back(entry);
                return ruleset(entries);
            }, [&] { return generation; },
            [&](const auto& handles, const auto expected) {
                if (expected && !replaced) {
                    replaced = true;
                    state.erase(20U);
                    state.emplace(21U, foreign("devour_rbwg1", 21U));
                    ++generation;
                }
                if (expected && *expected != generation) return false;
                if (!expected) expect(handles == std::vector<std::uint64_t>{10U}, "fallback used an unrecorded handle");
                for (const auto handle : handles) state.erase(handle);
                return true;
            }, [&](unsigned) { ++waits; });
        expect(!state.contains(10U) && !state.contains(20U) && state.contains(30U) &&
            (unreadable || state.contains(21U)), "blocking guard survived or a foreign table was erased");
        expect(!debt.empty() && waits == (unreadable ? 2U : 1U), "retry or residual proof was lost");
    }
    expect(linuxNftCreatedTableHandle("delete table inet devour_rbwg0 # handle 8\n"
        "create table inet devour_rbwg0 # handle 12\n", "devour_rbwg0") == 12U,
        "exclusive creation did not bind its own echoed handle");
}

#if defined(__linux__)
void nativeRetirementPreservesMixedTableChildren()
{
    using namespace devour::agent;
    const std::vector<LinuxNftTableIdentity> receipts{{"devour_rbwg0", 42U, LinuxNftTableProvenance::RecordedDevour, {}}};
    auto entries = guard("devour_rbwg0", 42U, "rbwg0");
    entries[1]["chain"]["handle"] = 2U;
    const auto full = captureLinuxNftRetirement(ruleset(entries), receipts);
    expect(full && full->size() == 1 && full->front().whole && full->front().objects.size() == 6,
        "a clean table did not record every owned chain and rule");
    expect(linuxNftReplacementHandles(ruleset(entries), "devour_rbwg0", true, receipts)
            == std::optional(std::vector<std::uint64_t>{42U}),
        "ordinary handover did not select a clean creation handle");
    auto afterFallback = entries;
    afterFallback.erase(afterFallback.size() - 1U);
    const auto retry = captureLinuxNftRetirement(ruleset(afterFallback), receipts);
    expect(retry && retry->size() == 1U && retry->front().whole && retry->front().objects.size() == 5U,
        "verified inventory could not retire a guard after reject-only fallback");
    entries.push_back({{"set", {{"family", "inet"}, {"table", "devour_rbwg0"},
        {"name", "foreign_set"}, {"handle", 90U}, {"type", "ipv4_addr"}}}});
    entries.push_back({{"rule", {{"family", "inet"}, {"table", "devour_rbwg0"},
        {"chain", "output"}, {"handle", 91U}, {"expr", Json::array({{{"accept", nullptr}}})}}}});
    const auto mixed = captureLinuxNftRetirement(ruleset(entries), receipts);
    expect(mixed && mixed->size() == 1 && !mixed->front().whole, "creation receipt authorized a cascade into foreign data");
    expect(!linuxNftReplacementHandles(ruleset(entries), "devour_rbwg0", true, receipts),
        "ordinary replacement could delete a mixed table");
    for (const auto* saved : {&*full, &*mixed}) {
        std::vector<std::string> residual;
        const auto pending = pendingLinuxNftRetirement(ruleset(entries), *saved, {}, residual);
        expect(pending && pending->size() == 1 && !pending->front().whole && pending->front().objects.size() == 5 &&
            std::ranges::all_of(pending->front().objects, [](const auto& item) { return item.rule && item.handle < 90U; }) &&
            residual == std::vector<std::string>{"preserved:nft:inet:devour_rbwg0:set:foreign_set:handle:90",
                "preserved:nft:inet:devour_rbwg0:rule:output:handle:91", "preserved:table:inet:devour_rbwg0:handle:42"},
            "foreign children were not preserved if already present or inserted after persistence");
    }
    entries[2]["rule"]["expr"] = Json::array({{{"accept", nullptr}}});
    std::vector<std::string> residual;
    const auto pending = pendingLinuxNftRetirement(ruleset(entries), *full, {}, residual);
    expect(pending && pending->size() == 1 && pending->front().objects.size() == 4 &&
        std::ranges::none_of(pending->front().objects, [](const auto& item) { return item.handle == 3U; }),
        "foreign same-handle replacement was selected by the saved plan");
}

void nativeLegacyShapesSupplyNoRetirementAuthority()
{
    using namespace devour::agent;
    for (const auto& unowned : {guard("devour_rbwg0", 1U, "rbwg0"),
            guard("devour_u_hy2", 1U, "DevourHy2", true)}) {
        const auto plan = captureLinuxNftRetirement(ruleset(unowned), {});
        expect(plan && plan->empty(), "a historical guard supplied retirement authority");
        expect(!linuxNftReplacementHandles(ruleset(unowned),
            unowned[0]["table"]["name"].get<std::string>(), true, {}),
            "replacement was allowed to overwrite a legacy guard");
    }
    auto entries = markedJournal(9U);
    for (auto& entry : entries) entry.begin().value().erase("comment");
    const auto absent = captureLinuxNftRetirement(ruleset(entries), {});
    expect(absent && absent->empty(), "unmarked journal was selected without a legacy record");
}

void pendingIntentSelectsOnlyItsMarkedChildren()
{
    using namespace devour::agent;
    const LinuxNftTableIdentity identity{"devour_rbwg0", 42U, LinuxNftTableProvenance::Ambiguous, {}};
    LinuxNftCreationIntent intent{identity.name, "guard-specification", {}, false};
    auto entries = guard(identity.name, identity.handle, "rbwg0");
    entries[1]["chain"]["handle"] = 2U;
    for (const auto& role : {"table", "output", "loopback", "tunnel", "endpoint", "wireguard-mark", "fail-closed"})
        intent.nonces.emplace(role, std::string(32, static_cast<char>('0' + intent.nonces.size())));
    const auto taggedChain = [&](std::string_view chain, std::uint64_t handle, std::string_view marker) {
        return chain == "output" && handle == 2U && marker == intent.comment("output", "devour-vpn:v1:output");
    };
    constexpr std::string_view prefix = "devour-vpn:v1:";
    const auto foreign = captureLinuxNftIntentChildren(entries, identity, intent,
        [](auto, auto, auto) { return false; });
    expect(!foreign.whole && foreign.objects.empty(), "an intent claimed a guard with the same names and expressions");
    for (auto& entry : entries) {
        if (!entry.contains("rule")) continue;
        auto& comment = entry["rule"]["comment"].get_ref<std::string&>();
        comment = intent.comment(std::string_view(comment).substr(prefix.size()), comment);
    }
    const auto committed = captureLinuxNftIntentChildren(entries, identity, intent, taggedChain);
    expect(committed.whole && committed.objects.size() == 6U,
        "an intent could not prove a committed guard and all of its children");
    auto unmarked = guard(identity.name, identity.handle, "rbwg0").back();
    unmarked["rule"]["handle"] = 99U;
    entries.push_back(std::move(unmarked));
    const auto mixed = captureLinuxNftIntentChildren(entries, identity, intent, taggedChain);
    expect(!mixed.whole && mixed.objects == committed.objects,
        "intent cleanup adopted an unmarked duplicate rule or authorized a cascading delete");
}
#endif

void replayArchivedCreation(const char* path)
{
    using namespace devour::agent;
    std::ifstream stream(path);
    expect(stream.good(), "could not load legacy creation replay");
    auto entries = Json::parse(stream)["nftables"];
    const auto identities = classifyLinuxNftTables(ruleset(entries), {});
    expect(identities && std::ranges::count_if(*identities, [](const auto& table) {
        return table.provenance == LinuxNftTableProvenance::LegacyDevour;
    }) >= 2, "archive did not expose the guard and journal shapes");
#if defined(__linux__)
    const auto plan = captureLinuxNftRetirement(ruleset(entries), {});
    expect(plan && plan->empty(), "archived kernel shapes seeded a native delete plan");
#endif
}
} // namespace

int main(int argc, char** argv)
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
        {"restore preserves foreign same-name state", restorePreservesForeignNamesAndReportsThem},
        {"restore deletes only observed handles", restoreReplacementUsesOnlyObservedHandle},
        {"restore inventory failure is non-destructive", restoreInventoryFailureCannotCauseBlindDeletion},
        {"ordinary journal requires rule provenance", ordinaryJournalRequiresRuleMarkersAndShape},
        {"unmarked journal requires the complete legacy shape", legacyJournalMatchesTheUnmarkedTransaction},
        {"generation assertion and handle-only fallback preserve foreign state", compareAndDeleteWithDriftFailureAndReplacement},
#if defined(__linux__)
        {"native retirement preserves foreign table children", nativeRetirementPreservesMixedTableChildren},
        {"native legacy detection never authorizes retirement", nativeLegacyShapesSupplyNoRetirementAuthority},
        {"pending intent selects only its nonce-marked children", pendingIntentSelectsOnlyItsMarkedChildren},
#endif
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
    for (int index = 1; index < argc; ++index) {
        try {
            replayArchivedCreation(argv[index]);
            std::cout << "[PASS] legacy creation replay " << argv[index] << '\n';
        } catch (const std::exception& error) {
            std::cerr << "[FAIL] legacy creation replay " << argv[index] << ": " << error.what() << '\n';
            return 1;
        }
    }
    return passed == tests.size() ? 0 : 1;
}
