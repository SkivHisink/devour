#pragma once

#include "agent/linux/LinuxNetworkRestore.h"
#include "agent/linux/LinuxNftablesGuardHandover.h"
#include "agent/linux/LinuxWireGuardRuntime.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <initializer_list>
#include <map>
#include <ranges>
#include <thread>

namespace devour::agent {

struct LinuxNftRetirementObject {
    std::string chain;
    std::uint64_t handle{};
    bool rule{};
    std::string shape;

    bool operator==(const LinuxNftRetirementObject&) const = default;
};

struct LinuxNftRetirementTable {
    std::string name;
    std::uint64_t handle{};
    std::vector<LinuxNftRetirementObject> objects;
    bool whole{};
};

using LinuxNftRetirementPlan = std::vector<LinuxNftRetirementTable>;
using LinuxNftJson = nlohmann::json;

[[nodiscard]] inline std::uint64_t linuxNftObjectHandle(const LinuxNftJson& object)
{
    const auto handle = object.find("handle");
    return handle != object.end() && handle->is_number_unsigned() ? handle->get<std::uint64_t>() : 0U;
}

[[nodiscard]] inline std::string linuxNftObjectShape(LinuxNftJson object)
{
    if (const auto expressions = object.find("expr"); expressions != object.end() && expressions->is_array()) {
        for (auto& expression : *expressions) {
            const auto counter = expression.find("counter");
            if (counter == expression.end() || !counter->is_object()) continue;
            for (const auto* name : {"packets", "bytes"}) {
                if (auto field = counter->find(name); field != counter->end() && field->is_number_unsigned()) *field = 0U;
            }
        }
    }
    return object.dump();
}

[[nodiscard]] inline bool linuxNftRetirementMatches(std::string_view target, std::string_view name)
{
    return target.empty() ? isLinuxNetworkRestoreGuard(name) : target == name;
}

using LinuxNftChildProof = std::function<bool(const LinuxNftRetirementTable&, const LinuxNftRetirementObject&)>;

[[nodiscard]] bool linuxNftChildMatchesCreation(const LinuxNftRetirementTable& table,
    const LinuxNftRetirementObject& child, std::chrono::steady_clock::time_point deadline);

// The shared recognizer validates the emitted chains and expressions. Project
// out unrelated children first, so a mixed table can still retire its own
// rules. The projection is never used to authorize deleting the container.
[[nodiscard]] inline std::optional<LinuxNftRetirementPlan> captureLinuxNftRetirement(
    std::string_view json, const std::vector<LinuxNftTableIdentity>& receipts, const LinuxNftChildProof& prove = {}) try
{
    const auto identities = classifyLinuxNftTables(json, {});
    if (!identities) return std::nullopt;
    const auto entries = LinuxNftJson::parse(json).at("nftables");
    LinuxNftRetirementPlan result;
    for (const auto& identity : *identities) {
        const auto& name = identity.name;
        const bool journal = name == LinuxNftablesJournalTable;
        const bool recorded = std::ranges::any_of(receipts, [&](const auto& item) {
            return item.name == name && item.handle == identity.handle;
        });
        if (!recorded) continue;
        LinuxNftJson projection = LinuxNftJson::array();
        LinuxNftRetirementTable table{name, identity.handle, {}, true};
        for (const auto& entry : entries) {
            const auto kind = entry.begin().key();
            if (kind == "metainfo") continue;
            const auto& object = entry.begin().value();
            if (object.value("family", "") != "inet" ||
                object.value(kind == "table" ? "name" : "table", "") != name) continue;
            if (kind == "table") {
                projection.push_back(entry);
                continue;
            }
            const std::string chain = object.value(kind == "chain" ? "name" : "chain", "");
            const auto comment = object.value("comment", "");
            const auto prefix = journal ? "devour-journal:v1:" : name.starts_with("devour_u_")
                ? "devour-vpn:u1:" : "devour-vpn:v1:";
            const bool expectedChain = chain == "output" || (journal && chain == "input");
            const bool expectedRule = comment.starts_with(prefix);
            const auto handle = linuxNftObjectHandle(object);
            if (!expectedChain || (kind != "rule" && kind != "chain") ||
                (kind == "rule" && !expectedRule) || !handle) {
                table.whole = false;
                continue;
            }
            LinuxNftRetirementObject child{chain, handle, kind == "rule", linuxNftObjectShape(object)};
            if (prove && !prove(table, child)) {
                table.whole = false;
                continue;
            }
            projection.push_back(entry);
            table.objects.push_back(std::move(child));
        }
        if (!table.handle) continue;
        // The recovery fallback can remove the reject without touching any
        // other child. On a later full inventory validate the remaining
        // program against the same emitted shape, with no synthetic handle
        // added to the deletion plan.
        const auto blockerComment = name.starts_with("devour_u_")
            ? "devour-vpn:u1:fail-closed" : "devour-vpn:v1:fail-closed";
        if (!journal && std::ranges::none_of(projection, [&](const auto& entry) {
            return entry.contains("rule") && entry.at("rule").value("comment", "") == blockerComment;
        })) {
            projection.push_back({{"rule", {{"family", "inet"}, {"table", name}, {"chain", "output"},
                {"handle", std::uint64_t{1}}, {"comment", blockerComment},
                {"expr", LinuxNftJson::array({{{"reject", {{"type", "icmpx"}, {"expr", "port-unreachable"}}}}})}}}});
        }
        const auto verified = classifyLinuxNftTables(LinuxNftJson{{"nftables", projection}}.dump(), {});
        if (verified && verified->size() == 1 && verified->front().provenance == LinuxNftTableProvenance::LegacyDevour) result.push_back(std::move(table));
    }
    return result;
} catch (...) { return std::nullopt; }

// Recheck the same handles in a fresh inventory. New children may downgrade
// a complete table delete to individual rules, even after plan persistence.
[[nodiscard]] inline std::optional<LinuxNftRetirementPlan> pendingLinuxNftRetirement(
    std::string_view json, const LinuxNftRetirementPlan& saved, std::string_view target,
    std::vector<std::string>& residual, const LinuxNftChildProof& prove = {}) try
{
    const auto identities = classifyLinuxNftTables(json, {});
    if (!identities) return std::nullopt;
    const auto entries = LinuxNftJson::parse(json).at("nftables");
    LinuxNftRetirementPlan result;
    for (const auto& identity : *identities) {
        if (!linuxNftRetirementMatches(target, identity.name)) continue;
        const auto plan = std::ranges::find_if(saved, [&](const auto& item) {
            return item.name == identity.name && item.handle == identity.handle;
        });
        const auto debt = "table:inet:" + identity.name + ":handle:" + std::to_string(identity.handle);
        if (plan == saved.end()) {
            residual.push_back("preserved:" + debt);
            continue;
        }
        LinuxNftRetirementTable pending{plan->name, plan->handle, {}, plan->whole};
        for (const auto& entry : entries) {
            const auto kind = entry.begin().key();
            if (kind == "metainfo" || kind == "table") continue;
            const auto& object = entry.begin().value();
            if (object.value("family", "") != "inet" || object.value("table", "") != plan->name) continue;
            const LinuxNftRetirementObject live{object.value(kind == "chain" ? "name" : "chain", ""),
                linuxNftObjectHandle(object), kind == "rule", linuxNftObjectShape(object)};
            if ((kind != "rule" && kind != "chain") ||
                std::ranges::find(plan->objects, live) == plan->objects.end() || (prove && !prove(*plan, live))) {
                pending.whole = false;
                const auto objectName = object.value("name", live.chain);
                residual.push_back("preserved:nft:inet:" + plan->name + ':' + kind + ':' + objectName +
                    ":handle:" + std::to_string(live.handle));
            } else if (live.rule) pending.objects.push_back(live);
        }
        if (!pending.whole) residual.push_back("preserved:" + debt);
        if (pending.whole || !pending.objects.empty()) result.push_back(std::move(pending));
    }
    return result;
} catch (...) { return std::nullopt; }

[[nodiscard]] inline std::optional<std::vector<std::uint64_t>> linuxNftReplacementHandles(
    std::string_view json, std::string_view target, const bool handover,
    const std::vector<LinuxNftTableIdentity>& receipts, const LinuxNftChildProof& prove = {})
{
    const auto identities = classifyLinuxNftTables(json, {});
    const auto plan = captureLinuxNftRetirement(json, receipts, prove);
    if (!identities || !plan) return std::nullopt;
    std::vector<std::uint64_t> handles;
    for (const auto& live : *identities) {
        if (!isLinuxNetworkRestoreGuard(live.name) || (!handover && live.name != target)) continue;
        const auto owned = std::ranges::find_if(*plan, [&](const auto& table) {
            return table.whole && table.name == live.name && table.handle == live.handle;
        });
        if (owned != plan->end()) handles.push_back(live.handle);
        else if (live.name == target || std::ranges::any_of(receipts, [&](const auto& receipt) {
            return receipt.name == live.name && receipt.handle == live.handle;
        })) return std::nullopt;
    }
    return handles;
}

struct LinuxNftGuardSpec {
    std::string table;
    std::string interfaceName;
    std::string marker;
    std::string rulePrefix;
    std::string markComment;
    int priority;
    WireGuardEndpoint endpoint;
    bool udp;
    std::uint32_t mark;
};

// One nft transaction can create the entire table. Each declared child has
// its own nonce in that transaction and in the same durable intent.
struct LinuxNftCreationIntent {
    std::string table;
    std::string signature;
    std::map<std::string, std::string> nonces;
    bool finalized{};

    [[nodiscard]] std::string comment(std::string_view role, std::string_view base = {}) const
    {
        const auto nonce = nonces.find(std::string(role));
        if (nonce == nonces.end()) return {};
        if (base.empty()) base = signature;
        return std::string(base) + ":owned:" + nonce->second;
    }
};

class LinuxNftOwnershipLock {
public:
    explicit LinuxNftOwnershipLock(std::chrono::steady_clock::time_point waitUntil = {});
    ~LinuxNftOwnershipLock();
    LinuxNftOwnershipLock(const LinuxNftOwnershipLock&) = delete;
    LinuxNftOwnershipLock& operator=(const LinuxNftOwnershipLock&) = delete;
    [[nodiscard]] explicit operator bool() const noexcept { return fd_ >= 0; }

private:
    int fd_;
};

[[nodiscard]] std::optional<LinuxNftCreationIntent> makeLinuxNftCreationIntent(std::string table,
    std::string signature, std::initializer_list<std::string_view> roles);
[[nodiscard]] bool recordLinuxNftCreationIntent(const LinuxNftCreationIntent& intent);
[[nodiscard]] bool finalizeLinuxNftCreationIntent(const LinuxNftCreationIntent& intent);

[[nodiscard]] std::optional<LinuxNftRetirementPlan> captureLinuxNftKernelRetirement(std::string_view json,
    std::chrono::steady_clock::time_point deadline, std::string_view target = {}, bool pruneIntents = false,
    bool nonceOnly = false);

using LinuxNftChainMarkerProof = std::function<bool(std::string_view, std::uint64_t, std::string_view)>;

// The caller has proved the table marker. A table containing an unrelated
// child may lose its own rules, but its chains and container must survive.
[[nodiscard]] inline LinuxNftRetirementTable captureLinuxNftIntentChildren(const LinuxNftJson& entries,
    const LinuxNftTableIdentity& identity, const LinuxNftCreationIntent& intent,
    const LinuxNftChainMarkerProof& chainMarker, const LinuxNftChildProof& prove = {})
{
    const auto prefix = identity.name == LinuxNftablesJournalTable ? "devour-journal:v1:" :
        identity.name.starts_with("devour_u_") ? "devour-vpn:u1:" : "devour-vpn:v1:";
    LinuxNftRetirementTable table{identity.name, identity.handle, {}, true};
    for (const auto& entry : entries) {
        const auto kind = entry.begin().key();
        if (kind == "metainfo" || kind == "table") continue;
        const auto& object = entry.begin().value();
        if (object.value("family", "") != "inet" || object.value("table", "") != identity.name) continue;
        const auto chain = object.value(kind == "chain" ? "name" : "chain", "");
        const auto handle = linuxNftObjectHandle(object);
        bool owned = false;
        if (handle && kind == "chain" && (chain == "output" || chain == "input")) {
            const auto marker = intent.comment(chain, prefix + chain);
            owned = !marker.empty() && chainMarker(chain, handle, marker);
        } else if (handle && kind == "rule") {
            const auto comment = object.value("comment", "");
            for (const auto& [role, nonce] : intent.nonces) {
                if (role == "table" || role == "input" || role == "output") continue;
                if (chain == (role == "dns" ? "input" : "output") && comment == intent.comment(role, prefix + role)) {
                    owned = true;
                    break;
                }
            }
        }
        const LinuxNftRetirementObject child{chain, handle, kind == "rule", linuxNftObjectShape(object)};
        if (owned && (!prove || prove(table, child))) table.objects.push_back(child);
        else table.whole = false;
    }
    return table;
}

[[nodiscard]] inline std::string_view linuxNftUnmarkedComment(std::string_view comment)
{
    constexpr std::size_t suffixSize = 39U; // ":owned:" and a 128-bit hexadecimal nonce
    if (comment.size() < suffixSize) return comment;
    const auto suffix = comment.substr(comment.size() - suffixSize);
    if (!suffix.starts_with(":owned:") || !std::ranges::all_of(suffix.substr(7), [](char digit) {
        return (digit >= '0' && digit <= '9') || (digit >= 'a' && digit <= 'f');
    })) return comment;
    return comment.substr(0, comment.size() - suffixSize);
}

[[nodiscard]] bool replaceLinuxNftGuard(const LinuxNftGuardSpec& spec, std::string_view inventory,
    bool handover, std::uint32_t generation, std::chrono::steady_clock::time_point deadline);

[[nodiscard]] std::vector<std::string> withdrawLinuxRecordedNftBlockers(std::string_view target,
    std::chrono::steady_clock::time_point deadline, bool nonceOnly = false);

[[nodiscard]] bool eraseLinuxNftRetirement(const LinuxNftRetirementPlan& plan, std::uint32_t generation,
    std::chrono::steady_clock::time_point deadline);

[[nodiscard]] inline std::vector<std::string> retireLinuxNftWithKernel(std::string_view target,
    const LinuxNftablesInventory& inventory, std::chrono::steady_clock::time_point deadline,
    const LinuxNftRetirementPlan* saved = nullptr)
{
    using namespace std::chrono_literals;
    const auto inventoryDeadline = deadline - 600ms;
    const LinuxNftOwnershipLock ownership((std::min)(inventoryDeadline,
        std::chrono::steady_clock::now() + 100ms));
    const auto step = [&] { return (std::min)(inventoryDeadline, std::chrono::steady_clock::now() + 300ms); };
    const auto records = readLinuxNftGuardHandles();
    for (unsigned attempt = 0; attempt != 3U; ++attempt) {
        if (attempt) std::this_thread::sleep_until((std::min)(inventoryDeadline,
            std::chrono::steady_clock::now() + attempt * 40ms));
        if (std::chrono::steady_clock::now() >= inventoryDeadline) break;
        const auto generation = linuxNftGeneration(step());
        const auto json = inventory();
        if (!generation || !json || linuxNftGeneration(step()) != generation) continue;
        auto observed = captureLinuxNftKernelRetirement(*json, step(), target, bool(ownership), !ownership);
        if (!observed) continue;
        bool guardOutsideSnapshot = false;
        if (saved) {
            const auto isTargetGuard = [&](const auto& table) {
                return isLinuxNetworkRestoreGuard(table.name) && linuxNftRetirementMatches(target, table.name);
            };
            const auto snapshotOf = [&](const auto& table) {
                return std::ranges::find_if(*saved, [&](const auto& item) {
                    return item.name == table.name && item.handle == table.handle;
                });
            };
            std::erase_if(*observed, [&](const auto& table) {
                if (snapshotOf(table) != saved->end()) return false;
                guardOutsideSnapshot |= isTargetGuard(table);
                return true;
            });
            for (auto& table : *observed) {
                const auto original = snapshotOf(table);
                if (std::erase_if(table.objects, [&](const auto& child) {
                    return std::ranges::find(original->objects, child) == original->objects.end();
                })) {
                    guardOutsideSnapshot |= isTargetGuard(table);
                    table.whole = false;
                }
                table.whole = table.whole && original->whole;
            }
        }
        const auto* plan = &*observed;
        std::vector<std::string> residual;
        const auto pending = pendingLinuxNftRetirement(*json, *plan, target, residual);
        if (!pending) continue;
        const auto needsBlockerFallback = guardOutsideSnapshot || std::ranges::any_of(records, [&](const auto& table) {
            return isLinuxNetworkRestoreGuard(table.name) && linuxNftRetirementMatches(target, table.name) &&
                std::ranges::find(residual, "preserved:table:inet:" + table.name + ":handle:" +
                    std::to_string(table.handle)) != residual.end() &&
                std::ranges::none_of(*plan, [&](const auto& savedTable) {
                    return savedTable.name == table.name && savedTable.handle == table.handle;
                });
        });
        if (pending->empty()) {
            if (!needsBlockerFallback) return residual;
            break;
        }
        if (!eraseLinuxNftRetirement(*pending, *generation, step())) continue;
        if (ownership) for (const auto& item : *pending)
            if (item.whole) forgetLinuxNftGuardHandle(item.handle, item.name);
        const auto after = inventory();
        if (!after) continue;
        if (ownership && !captureLinuxNftKernelRetirement(*after, step(), target, true)) continue;
        residual.clear();
        const auto remaining = pendingLinuxNftRetirement(*after, *plan, target, residual);
        if (remaining && remaining->empty()) {
            if (!needsBlockerFallback) return residual;
            break;
        }
    }
    // The boot-local receipt binds the exact blocking rule. A missing
    // inventory never makes foreign children eligible for table deletion.
    auto debt = withdrawLinuxRecordedNftBlockers(target, (std::max)(deadline,
        std::chrono::steady_clock::now() + 600ms), !ownership);
    debt.emplace_back("table:inet:inventory-or-delete-unverified");
    if (saved) for (const auto& table : *saved) {
        if (linuxNftRetirementMatches(target, table.name))
            debt.push_back("table:inet:" + table.name + ":handle:" + std::to_string(table.handle));
    }
    return debt;
}

[[nodiscard]] inline bool linuxNftRetirementComplete(const std::vector<std::string>& residual)
{
    return std::ranges::all_of(residual, [](const auto& item) {
        if (!item.starts_with("preserved:")) return false;
        std::fprintf(stderr, "Devour Linux nft retirement %s\n", item.c_str());
        return true;
    });
}

} // namespace devour::agent
