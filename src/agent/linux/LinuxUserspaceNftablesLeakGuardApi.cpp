#include "agent/linux/LinuxUserspaceNftablesLeakGuardApi.h"
#include "agent/linux/LinuxNftablesGuardHandover.h"

#if defined(__linux__)

#include <arpa/inet.h>
#include <dlfcn.h>

#include <nlohmann/json.hpp>

#include <algorithm>
#include <array>
#include <cstdint>
#include <cstring>
#include <memory>
#include <optional>
#include <ranges>
#include <set>
#include <string>
#include <string_view>
#include <utility>

namespace devour::agent {
namespace {

struct nft_ctx;

constexpr unsigned int NftJsonOutputFlag = 1U << 4U;
constexpr std::size_t MaximumNftOutputBytes = 1024U * 1024U;
constexpr std::string_view TablePrefix = "devour_u_";
constexpr std::string_view OutputChain = "output";
constexpr std::string_view CommentPrefix = "devour-vpn:u1:";
constexpr int OutputPriority = -149;

class SharedLibrary final {
public:
    SharedLibrary() noexcept
    {
        for (const char* name : {"libnftables.so.1", "libnftables.so"}) {
            handle_ = dlopen(name, RTLD_NOW | RTLD_LOCAL);
            if (handle_ != nullptr) {
                break;
            }
        }
    }
    SharedLibrary(const SharedLibrary&) = delete;
    SharedLibrary& operator=(const SharedLibrary&) = delete;
    ~SharedLibrary()
    {
        if (handle_ != nullptr) {
            dlclose(handle_);
        }
    }

    template <typename Function>
    [[nodiscard]] Function symbol(const char* name) const noexcept
    {
        static_assert(sizeof(Function) == sizeof(void*));
        Function function = nullptr;
        if (handle_ == nullptr) {
            return function;
        }
        void* address = dlsym(handle_, name);
        std::memcpy(&function, &address, sizeof(function));
        return function;
    }

    [[nodiscard]] explicit operator bool() const noexcept
    {
        return handle_ != nullptr;
    }

private:
    void* handle_{nullptr};
};

class NftablesLibrary final {
public:
    using NewContext = nft_ctx* (*)(std::uint32_t);
    using FreeContext = void (*)(nft_ctx*);
    using GetOutputFlags = unsigned int (*)(nft_ctx*);
    using SetOutputFlags = void (*)(nft_ctx*, unsigned int);
    using Buffer = int (*)(nft_ctx*);
    using GetBuffer = const char* (*)(nft_ctx*);
    using RunBuffer = int (*)(nft_ctx*, const char*);

    NftablesLibrary() noexcept
        : newContext_(library_.symbol<NewContext>("nft_ctx_new"))
        , freeContext_(library_.symbol<FreeContext>("nft_ctx_free"))
        , getOutputFlags_(
              library_.symbol<GetOutputFlags>("nft_ctx_output_get_flags"))
        , setOutputFlags_(
              library_.symbol<SetOutputFlags>("nft_ctx_output_set_flags"))
        , bufferOutput_(library_.symbol<Buffer>("nft_ctx_buffer_output"))
        , unbufferOutput_(library_.symbol<Buffer>("nft_ctx_unbuffer_output"))
        , getOutputBuffer_(
              library_.symbol<GetBuffer>("nft_ctx_get_output_buffer"))
        , bufferError_(library_.symbol<Buffer>("nft_ctx_buffer_error"))
        , unbufferError_(library_.symbol<Buffer>("nft_ctx_unbuffer_error"))
        , runBuffer_(library_.symbol<RunBuffer>("nft_run_cmd_from_buffer"))
    {
    }

    [[nodiscard]] bool available() const noexcept
    {
        return library_ && newContext_ && freeContext_ && getOutputFlags_ &&
            setOutputFlags_ && bufferOutput_ && unbufferOutput_ &&
            getOutputBuffer_ && bufferError_ && unbufferError_ && runBuffer_;
    }

    [[nodiscard]] nft_ctx* createContext(const bool json) const noexcept
    {
        if (!available()) {
            return nullptr;
        }
        nft_ctx* context = newContext_(0U);
        if (!context || bufferOutput_(context) != 0 ||
            bufferError_(context) != 0) {
            if (context) {
                freeContext_(context);
            }
            return nullptr;
        }
        if (json) {
            setOutputFlags_(
                context, getOutputFlags_(context) | NftJsonOutputFlag);
        }
        return context;
    }

    void freeContext(nft_ctx* context) const noexcept
    {
        if (context) {
            (void)unbufferOutput_(context);
            (void)unbufferError_(context);
            freeContext_(context);
        }
    }

    [[nodiscard]] int run(
        nft_ctx* context, const std::string& commands) const noexcept
    {
        return runBuffer_(context, commands.c_str());
    }

    [[nodiscard]] std::optional<std::string> output(
        nft_ctx* context) const
    {
        const char* value = getOutputBuffer_(context);
        if (!value) {
            return std::nullopt;
        }
        const std::size_t length =
            strnlen(value, MaximumNftOutputBytes + 1U);
        if (length > MaximumNftOutputBytes) {
            return std::nullopt;
        }
        return std::string(value, length);
    }

private:
    SharedLibrary library_;
    NewContext newContext_{nullptr};
    FreeContext freeContext_{nullptr};
    GetOutputFlags getOutputFlags_{nullptr};
    SetOutputFlags setOutputFlags_{nullptr};
    Buffer bufferOutput_{nullptr};
    Buffer unbufferOutput_{nullptr};
    GetBuffer getOutputBuffer_{nullptr};
    Buffer bufferError_{nullptr};
    Buffer unbufferError_{nullptr};
    RunBuffer runBuffer_{nullptr};
};

class OwnedContext final {
public:
    OwnedContext(
        std::shared_ptr<const NftablesLibrary> library,
        const bool json) noexcept
        : library_(std::move(library))
        , context_(library_ ? library_->createContext(json) : nullptr)
    {
    }
    OwnedContext(const OwnedContext&) = delete;
    OwnedContext& operator=(const OwnedContext&) = delete;
    ~OwnedContext()
    {
        if (library_) {
            library_->freeContext(context_);
        }
    }
    [[nodiscard]] nft_ctx* get() const noexcept { return context_; }
    [[nodiscard]] explicit operator bool() const noexcept
    {
        return context_ != nullptr;
    }

private:
    std::shared_ptr<const NftablesLibrary> library_;
    nft_ctx* context_{nullptr};
};

[[nodiscard]] std::string tableName(const LinuxUserspaceTunnelPlan& plan)
{
    return std::string(TablePrefix) + plan.guardId;
}

[[nodiscard]] std::optional<std::string> addressText(
    const WireGuardIpAddress& address)
{
    std::array<char, INET6_ADDRSTRLEN> buffer{};
    const int family = address.family == WireGuardAddressFamily::Ipv4
        ? AF_INET
        : AF_INET6;
    if (inet_ntop(
            family, address.bytes.data(), buffer.data(), buffer.size()) ==
        nullptr) {
        return std::nullopt;
    }
    return std::string(buffer.data());
}

[[nodiscard]] std::string_view transportName(
    const LinuxUserspaceEndpointTransport transport) noexcept
{
    return transport == LinuxUserspaceEndpointTransport::Udp ? "udp" : "tcp";
}

[[nodiscard]] std::optional<std::string> signature(
    const LinuxUserspaceTunnelPlan& plan)
{
    const auto endpoint = addressText(plan.endpoint.address);
    if (!endpoint) {
        return std::nullopt;
    }
    return std::string(CommentPrefix) + plan.guardId + ":" +
        plan.interfaceName + ":" + std::string(transportName(plan.transport)) +
        ":" + *endpoint + ":" + std::to_string(plan.endpoint.port) +
        (plan.directMark != 0U ? ":direct-" + std::to_string(plan.directMark) : std::string{});
}

[[nodiscard]] bool jsonStringEquals(
    const nlohmann::json& object,
    const char* key,
    const std::string_view expected)
{
    const auto iterator = object.find(key);
    return iterator != object.end() && iterator->is_string() &&
        iterator->get<std::string>() == expected;
}

// Ubuntu 22.04's nftables 1.0.2 omits table and chain comments from JSON even
// though it preserves them in the native ruleset. Exact rule comments and
// expressions stay mandatory, and a container comment must match when the
// installed nftables version does expose it.
[[nodiscard]] bool optionalJsonStringEquals(
    const nlohmann::json& object,
    const char* key,
    const std::string_view expected)
{
    const auto iterator = object.find(key);
    return iterator == object.end() ||
        (iterator->is_string() &&
         iterator->get<std::string>() == expected);
}

[[nodiscard]] bool verdict(
    const nlohmann::json& expression,
    const std::string_view expected)
{
    return expression.is_object() && expression.size() == 1U &&
        expression.contains(std::string(expected));
}

[[nodiscard]] bool metaMatch(
    const nlohmann::json& expression,
    const std::string_view key,
    const nlohmann::json& right)
{
    if (!expression.is_object() || !expression.contains("match")) {
        return false;
    }
    const auto& match = expression["match"];
    if (!match.is_object() || !jsonStringEquals(match, "op", "==") ||
        !match.contains("left") || !match.contains("right") ||
        match["right"] != right) {
        return false;
    }
    const auto& left = match["left"];
    return left.is_object() && left.contains("meta") &&
        left["meta"].is_object() &&
        jsonStringEquals(left["meta"], "key", key);
}

[[nodiscard]] bool payloadMatch(
    const nlohmann::json& expression,
    const std::string_view protocol,
    const std::string_view field,
    const nlohmann::json& right)
{
    if (!expression.is_object() || !expression.contains("match")) {
        return false;
    }
    const auto& match = expression["match"];
    if (!match.is_object() || !jsonStringEquals(match, "op", "==") ||
        !match.contains("left") || !match.contains("right") ||
        match["right"] != right) {
        return false;
    }
    const auto& left = match["left"];
    if (!left.is_object() || !left.contains("payload")) {
        return false;
    }
    const auto& payload = left["payload"];
    return payload.is_object() &&
        jsonStringEquals(payload, "protocol", protocol) &&
        jsonStringEquals(payload, "field", field);
}

[[nodiscard]] bool validateRule(
    const nlohmann::json& rule,
    const std::string_view comment,
    const LinuxUserspaceTunnelPlan& plan,
    const std::string& endpoint)
{
    const auto iterator = rule.find("expr");
    if (iterator == rule.end() || !iterator->is_array()) {
        return false;
    }
    const auto& expressions = *iterator;
    if (comment == "devour-vpn:u1:loopback") {
        return expressions.size() == 2U &&
            metaMatch(expressions[0], "oifname", "lo") &&
            verdict(expressions[1], "accept");
    }
    if (comment == "devour-vpn:u1:tunnel") {
        return expressions.size() == 2U &&
            metaMatch(expressions[0], "oifname", plan.interfaceName) &&
            verdict(expressions[1], "accept");
    }
    if (comment == "devour-vpn:u1:endpoint") {
        const std::string_view family =
            plan.endpoint.address.family == WireGuardAddressFamily::Ipv4
            ? "ip"
            : "ip6";
        return expressions.size() == 3U &&
            payloadMatch(expressions[0], family, "daddr", endpoint) &&
            payloadMatch(
                expressions[1], transportName(plan.transport), "dport",
                plan.endpoint.port) &&
            verdict(expressions[2], "accept");
    }
    if (comment == "devour-vpn:u1:direct") {
        return plan.directMark != 0U && expressions.size() == 2U &&
            metaMatch(expressions[0], "mark", plan.directMark) &&
            verdict(expressions[1], "accept");
    }
    if (comment == "devour-vpn:u1:fail-closed") {
        return expressions.size() == 1U &&
            verdict(expressions[0], "reject");
    }
    return false;
}

[[nodiscard]] bool validateRuleset(
    const std::string& output,
    const LinuxUserspaceTunnelPlan& plan)
{
    const auto expectedSignature = signature(plan);
    const auto endpoint = addressText(plan.endpoint.address);
    if (!expectedSignature || !endpoint) {
        return false;
    }
    const auto document = nlohmann::json::parse(output, nullptr, false);
    if (document.is_discarded() || !document.is_object() ||
        !document.contains("nftables") ||
        !document["nftables"].is_array()) {
        return false;
    }
    const std::string expectedTable = tableName(plan);
    std::size_t tables = 0U;
    std::size_t chains = 0U;
    std::set<std::string> comments;
    for (const auto& entry : document["nftables"]) {
        if (!entry.is_object() || entry.contains("metainfo")) {
            continue;
        }
        if (entry.contains("table")) {
            const auto& table = entry["table"];
            if (!table.is_object() ||
                !jsonStringEquals(table, "family", "inet") ||
                !jsonStringEquals(table, "name", expectedTable) ||
                !optionalJsonStringEquals(
                    table, "comment", *expectedSignature)) {
                return false;
            }
            ++tables;
            continue;
        }
        if (entry.contains("chain")) {
            const auto& chain = entry["chain"];
            const auto priority = chain.find("prio");
            if (!chain.is_object() ||
                !jsonStringEquals(chain, "family", "inet") ||
                !jsonStringEquals(chain, "table", expectedTable) ||
                !jsonStringEquals(chain, "name", OutputChain) ||
                !jsonStringEquals(chain, "type", "filter") ||
                !jsonStringEquals(chain, "hook", "output") ||
                !jsonStringEquals(chain, "policy", "accept") ||
                !optionalJsonStringEquals(
                    chain, "comment", "devour-vpn:u1:output") ||
                priority == chain.end() || !priority->is_number_integer() ||
                priority->get<int>() != OutputPriority) {
                return false;
            }
            ++chains;
            continue;
        }
        if (entry.contains("rule")) {
            const auto& rule = entry["rule"];
            if (!rule.is_object() ||
                !jsonStringEquals(rule, "family", "inet") ||
                !jsonStringEquals(rule, "table", expectedTable) ||
                !jsonStringEquals(rule, "chain", OutputChain)) {
                return false;
            }
            const auto comment = rule.find("comment");
            if (comment == rule.end() || !comment->is_string()) {
                return false;
            }
            const std::string value = comment->get<std::string>();
            if (!comments.insert(value).second ||
                !validateRule(rule, value, plan, *endpoint)) {
                return false;
            }
            continue;
        }
        return false;
    }
    std::set<std::string> expected{
        "devour-vpn:u1:endpoint",
        "devour-vpn:u1:fail-closed",
        "devour-vpn:u1:loopback",
        "devour-vpn:u1:tunnel",
    };
    if (plan.directMark != 0U) {
        expected.insert("devour-vpn:u1:direct");
    }
    return tables == 1U && chains == 1U && comments == expected;
}

[[nodiscard]] std::optional<std::string> installTransaction(
    const LinuxUserspaceTunnelPlan& plan)
{
    const auto expectedSignature = signature(plan);
    const auto endpoint = addressText(plan.endpoint.address);
    if (!expectedSignature || !endpoint) {
        return std::nullopt;
    }
    const std::string table = tableName(plan);
    const std::string family =
        plan.endpoint.address.family == WireGuardAddressFamily::Ipv4
        ? "ip"
        : "ip6";
    const std::string transport(transportName(plan.transport));
    std::string transaction;
    transaction.reserve(1024U);
    transaction += "create table inet " + table + " { comment \"" +
        *expectedSignature + "\"; }\n";
    transaction += "add chain inet " + table + " " +
        std::string(OutputChain) +
        " { type filter hook output priority " +
        std::to_string(OutputPriority) +
        "; policy accept; comment \"devour-vpn:u1:output\"; }\n";
    transaction += "add rule inet " + table + " " +
        std::string(OutputChain) +
        " oifname \"lo\" accept comment \"devour-vpn:u1:loopback\"\n";
    transaction += "add rule inet " + table + " " +
        std::string(OutputChain) + " oifname \"" + plan.interfaceName +
        "\" accept comment \"devour-vpn:u1:tunnel\"\n";
    transaction += "add rule inet " + table + " " +
        std::string(OutputChain) + " " + family + " daddr " + *endpoint +
        " " + transport + " dport " + std::to_string(plan.endpoint.port) +
        " accept comment \"devour-vpn:u1:endpoint\"\n";
    if (plan.directMark != 0U) {
        transaction += "add rule inet " + table + " " +
            std::string(OutputChain) + " meta mark " +
            std::to_string(plan.directMark) +
            " accept comment \"devour-vpn:u1:direct\"\n";
    }
    transaction += "add rule inet " + table + " " +
        std::string(OutputChain) +
        " reject comment \"devour-vpn:u1:fail-closed\"\n";
    return transaction;
}

class LinuxUserspaceNftablesLeakGuardApi final
    : public ILinuxUserspaceLeakGuardApi {
public:
    explicit LinuxUserspaceNftablesLeakGuardApi(const bool singleSessionHandover)
        : library_(std::make_shared<NftablesLibrary>())
        , singleSessionHandover_(singleSessionHandover)
    {
    }

    bool install(const LinuxUserspaceTunnelPlan& plan) override
    {
        try {
            const auto create = installTransaction(plan);
            OwnedContext inventory(library_, true);
            OwnedContext context(library_, false);
            if (!isValidLinuxUserspaceTunnelPlan(plan) || !create ||
                !inventory || !context ||
                library_->run(inventory.get(), "list ruleset inet\n") != 0) {
                return false;
            }
            const auto output = library_->output(inventory.get());
            const auto retire = output
                ? linuxNftablesGuardRemovalCommands(
                    *output, tableName(plan), singleSessionHandover_)
                : std::nullopt;
            if (!retire || library_->run(context.get(), *retire + *create) != 0) {
                return false;
            }
            // Readback failure leaves protection installed. Only an explicit
            // ReleaseProtection operation is allowed to remove the last guard.
            return observe(plan);
        } catch (...) {
            return false;
        }
    }

    bool observe(const LinuxUserspaceTunnelPlan& plan) override
    {
        try {
            if (!isValidLinuxUserspaceTunnelPlan(plan)) {
                return false;
            }
            OwnedContext context(library_, true);
            if (!context) {
                return false;
            }
            if (library_->run(
                    context.get(),
                    "list table inet " + tableName(plan) + "\n") != 0) {
                return false;
            }
            const auto output = library_->output(context.get());
            return output && validateRuleset(*output, plan);
        } catch (...) {
            return false;
        }
    }

    bool remove(const LinuxUserspaceTunnelPlan& plan) override
    {
        try {
            if (!isValidLinuxUserspaceTunnelPlan(plan)) {
                return false;
            }
            if (!observe(plan) && tableAbsent(plan)) {
                return true;
            }
            const auto commands = tableOwnedRemovalCommands(plan);
            if (!commands) {
                return false;
            }
            OwnedContext context(library_, false);
            if (!context ||
                library_->run(
                    context.get(),
                    *commands) != 0) {
                return false;
            }
            return tableAbsent(plan);
        } catch (...) {
            return false;
        }
    }

private:
    [[nodiscard]] std::optional<std::string> tableOwnedRemovalCommands(
        const LinuxUserspaceTunnelPlan& plan) const
    {
        const auto expectedSignature = signature(plan);
        OwnedContext context(library_, true);
        if (!expectedSignature || !context ||
            library_->run(
                context.get(),
                "list table inet " + tableName(plan) + "\n") != 0) {
            return std::nullopt;
        }
        const auto output = library_->output(context.get());
        if (!output || !validateRuleset(*output, plan)) {
            return std::nullopt;
        }
        return linuxNftablesGuardRemovalCommands(*output, tableName(plan));
    }

    [[nodiscard]] bool tableAbsent(
        const LinuxUserspaceTunnelPlan& plan) const
    {
        OwnedContext context(library_, true);
        if (!context ||
            library_->run(context.get(), "list tables inet\n") != 0) {
            return false;
        }
        const auto output = library_->output(context.get());
        if (!output) {
            return false;
        }
        const auto document = nlohmann::json::parse(*output, nullptr, false);
        if (document.is_discarded() || !document.is_object() ||
            !document.contains("nftables") ||
            !document["nftables"].is_array()) {
            return false;
        }
        const std::string expected = tableName(plan);
        return std::ranges::none_of(
            document["nftables"], [&](const nlohmann::json& entry) {
                if (!entry.is_object() || !entry.contains("table")) {
                    return false;
                }
                const auto& table = entry["table"];
                return table.is_object() &&
                    jsonStringEquals(table, "family", "inet") &&
                    jsonStringEquals(table, "name", expected);
            });
    }

    std::shared_ptr<const NftablesLibrary> library_;
    bool singleSessionHandover_{false};
};

} // namespace

std::shared_ptr<ILinuxUserspaceLeakGuardApi>
makeLinuxUserspaceNftablesLeakGuardApi(const bool singleSessionHandover)
{
    return std::make_shared<LinuxUserspaceNftablesLeakGuardApi>(singleSessionHandover);
}

} // namespace devour::agent

#endif
