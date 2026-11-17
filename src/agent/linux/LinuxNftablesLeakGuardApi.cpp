#include "agent/linux/LinuxNftablesLeakGuardApi.h"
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
#include <set>
#include <span>
#include <string>
#include <string_view>
#include <utility>

namespace devour::agent {
namespace {

struct nft_ctx;

constexpr unsigned int NftJsonOutputFlag = 1U << 4U;
constexpr std::size_t MaximumNftOutputBytes = 1024U * 1024U;
constexpr std::string_view TablePrefix = "devour_";
constexpr std::string_view OutputChain = "output";
constexpr int OutputPriority = -150;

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
        , bufferOutput_(
              library_.symbol<Buffer>("nft_ctx_buffer_output"))
        , unbufferOutput_(
              library_.symbol<Buffer>("nft_ctx_unbuffer_output"))
        , getOutputBuffer_(
              library_.symbol<GetBuffer>("nft_ctx_get_output_buffer"))
        , bufferError_(library_.symbol<Buffer>("nft_ctx_buffer_error"))
        , unbufferError_(
              library_.symbol<Buffer>("nft_ctx_unbuffer_error"))
        , runBuffer_(
              library_.symbol<RunBuffer>("nft_run_cmd_from_buffer"))
    {
    }

    [[nodiscard]] bool available() const noexcept
    {
        return library_ && newContext_ != nullptr && freeContext_ != nullptr &&
            getOutputFlags_ != nullptr && setOutputFlags_ != nullptr &&
            bufferOutput_ != nullptr && unbufferOutput_ != nullptr &&
            getOutputBuffer_ != nullptr && bufferError_ != nullptr &&
            unbufferError_ != nullptr && runBuffer_ != nullptr;
    }

    [[nodiscard]] nft_ctx* createContext(const bool json) const noexcept
    {
        if (!available()) {
            return nullptr;
        }
        nft_ctx* context = newContext_(0U);
        if (context == nullptr || bufferOutput_(context) != 0 ||
            bufferError_(context) != 0) {
            if (context != nullptr) {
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
        if (context != nullptr) {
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
        if (value == nullptr) {
            return std::nullopt;
        }
        const std::size_t length = strnlen(value, MaximumNftOutputBytes + 1U);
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

[[nodiscard]] std::string tableName(
    const LinuxWireGuardNetworkPlan& plan)
{
    return std::string(TablePrefix) + plan.interfaceName;
}

[[nodiscard]] std::optional<std::string> addressText(
    const WireGuardIpAddress& address)
{
    std::array<char, INET6_ADDRSTRLEN> buffer{};
    const int family = address.family == WireGuardAddressFamily::Ipv4
        ? AF_INET
        : AF_INET6;
    const void* bytes = address.bytes.data();
    if (inet_ntop(family, bytes, buffer.data(), buffer.size()) == nullptr) {
        return std::nullopt;
    }
    return std::string(buffer.data());
}

[[nodiscard]] std::optional<std::string> signature(
    const LinuxWireGuardNetworkPlan& plan)
{
    const auto endpoint = addressText(plan.endpoint.address);
    if (!endpoint.has_value()) {
        return std::nullopt;
    }
    return "devour-vpn:v1:" + plan.interfaceName + ":" +
        std::to_string(plan.firewallMark) + ":" + *endpoint + ":" +
        std::to_string(plan.endpoint.port);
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

// nftables 1.0.2 on Ubuntu 22.04 preserves table and chain comments in the
// ruleset but omits them from JSON output. Rule comments are still emitted and
// remain mandatory below, so an absent container comment is compatible while
// a present, mismatched comment is always rejected.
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

[[nodiscard]] bool isVerdict(
    const nlohmann::json& expression,
    const std::string_view verdict)
{
    return expression.is_object() && expression.size() == 1U &&
        expression.contains(std::string(verdict));
}

[[nodiscard]] bool isMatch(
    const nlohmann::json& expression,
    const std::string_view source,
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
    if (!left.is_object() || !left.contains(std::string(source))) {
        return false;
    }
    const auto& selector = left[std::string(source)];
    return selector.is_object() && jsonStringEquals(selector, "key", key);
}

[[nodiscard]] bool isPayloadMatch(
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

[[nodiscard]] bool validateRuleExpressions(
    const nlohmann::json& rule,
    const std::string_view comment,
    const LinuxWireGuardNetworkPlan& plan,
    const std::string& endpoint)
{
    const auto expressionIterator = rule.find("expr");
    if (expressionIterator == rule.end() ||
        !expressionIterator->is_array()) {
        return false;
    }
    const auto& expressions = *expressionIterator;
    if (comment == "devour-vpn:v1:loopback") {
        return expressions.size() == 2U &&
            isMatch(expressions[0], "meta", "oifname", "lo") &&
            isVerdict(expressions[1], "accept");
    }
    if (comment == "devour-vpn:v1:tunnel") {
        return expressions.size() == 2U &&
            isMatch(
                expressions[0], "meta", "oifname", plan.interfaceName) &&
            isVerdict(expressions[1], "accept");
    }
    if (comment == "devour-vpn:v1:endpoint") {
        const std::string_view protocol =
            plan.endpoint.address.family == WireGuardAddressFamily::Ipv4
            ? "ip"
            : "ip6";
        return expressions.size() == 3U &&
            isPayloadMatch(expressions[0], protocol, "daddr", endpoint) &&
            isPayloadMatch(
                expressions[1], "udp", "dport", plan.endpoint.port) &&
            isVerdict(expressions[2], "accept");
    }
    if (comment == "devour-vpn:v1:wireguard-mark") {
        return expressions.size() == 2U &&
            isMatch(
                expressions[0], "meta", "mark", plan.firewallMark) &&
            isVerdict(expressions[1], "accept");
    }
    if (comment == "devour-vpn:v1:fail-closed") {
        return expressions.size() == 1U &&
            isVerdict(expressions[0], "reject");
    }
    return false;
}

[[nodiscard]] bool validateRuleset(
    const std::string& output,
    const LinuxWireGuardNetworkPlan& plan)
{
    const auto expectedSignature = signature(plan);
    const auto endpoint = addressText(plan.endpoint.address);
    if (!expectedSignature.has_value() || !endpoint.has_value()) {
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
                    chain, "comment", "devour-vpn:v1:output") ||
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
                !validateRuleExpressions(rule, value, plan, *endpoint)) {
                return false;
            }
            continue;
        }
        return false;
    }
    return tables == 1U && chains == 1U && comments == std::set<std::string>{
        "devour-vpn:v1:endpoint",
        "devour-vpn:v1:fail-closed",
        "devour-vpn:v1:loopback",
        "devour-vpn:v1:tunnel",
        "devour-vpn:v1:wireguard-mark",
    };
}

[[nodiscard]] std::optional<std::string> buildInstallTransaction(
    const LinuxWireGuardNetworkPlan& plan)
{
    const auto expectedSignature = signature(plan);
    const auto endpoint = addressText(plan.endpoint.address);
    if (!expectedSignature.has_value() || !endpoint.has_value()) {
        return std::nullopt;
    }
    const std::string table = tableName(plan);
    const std::string protocol =
        plan.endpoint.address.family == WireGuardAddressFamily::Ipv4
        ? "ip"
        : "ip6";
    std::string transaction;
    transaction.reserve(1024U);
    transaction += "create table inet " + table +
        " { comment \"" + *expectedSignature + "\"; }\n";
    transaction += "add chain inet " + table + " " +
        std::string(OutputChain) +
        " { type filter hook output priority " +
        std::to_string(OutputPriority) +
        "; policy accept; comment \"devour-vpn:v1:output\"; }\n";
    transaction += "add rule inet " + table + " " +
        std::string(OutputChain) +
        " oifname \"lo\" accept comment \"devour-vpn:v1:loopback\"\n";
    transaction += "add rule inet " + table + " " +
        std::string(OutputChain) + " oifname \"" + plan.interfaceName +
        "\" accept comment \"devour-vpn:v1:tunnel\"\n";
    transaction += "add rule inet " + table + " " +
        std::string(OutputChain) + " " + protocol + " daddr " +
        *endpoint + " udp dport " + std::to_string(plan.endpoint.port) +
        " accept comment \"devour-vpn:v1:endpoint\"\n";
    transaction += "add rule inet " + table + " " +
        std::string(OutputChain) + " meta mark " +
        std::to_string(plan.firewallMark) +
        " accept comment \"devour-vpn:v1:wireguard-mark\"\n";
    transaction += "add rule inet " + table + " " +
        std::string(OutputChain) +
        " reject comment \"devour-vpn:v1:fail-closed\"\n";
    return transaction;
}

class LinuxNftablesLeakGuardApi final :
    public ILinuxNftablesLeakGuardApi {
public:
    explicit LinuxNftablesLeakGuardApi(const bool singleSessionHandover)
        : library_(std::make_shared<NftablesLibrary>())
        , singleSessionHandover_(singleSessionHandover)
    {
    }

    [[nodiscard]] bool install(
        const LinuxWireGuardNetworkPlan& plan) override
    {
        try {
            const auto create = buildInstallTransaction(plan);
            OwnedContext inventory(library_, true);
            OwnedContext context(library_, false);
            if (!isValidLinuxWireGuardNetworkPlan(plan) ||
                !create.has_value() || !inventory || !context ||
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
            // The delete/create batch commits atomically. If readback fails,
            // preserve the new fail-closed guard for journal recovery; removing
            // it here would expose the machine after a successful handover.
            return observe(plan);
        } catch (...) {
            return false;
        }
    }

    [[nodiscard]] bool observe(
        const LinuxWireGuardNetworkPlan& plan) override
    {
        try {
            if (!isValidLinuxWireGuardNetworkPlan(plan)) {
                return false;
            }
            OwnedContext context(library_, true);
            if (!context) {
                return false;
            }
            const std::string command =
                "list table inet " + tableName(plan) + "\n";
            if (library_->run(context.get(), command) != 0) {
                return false;
            }
            const auto output = library_->output(context.get());
            return output.has_value() && validateRuleset(*output, plan);
        } catch (...) {
            return false;
        }
    }

    [[nodiscard]] bool remove(
        const LinuxWireGuardNetworkPlan& plan) override
    {
        try {
            if (!isValidLinuxWireGuardNetworkPlan(plan)) {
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
            if (!context) {
                return false;
            }
            return library_->run(context.get(), *commands) == 0 &&
                tableAbsent(plan);
        } catch (...) {
            return false;
        }
    }

private:
    [[nodiscard]] std::optional<std::string> tableOwnedRemovalCommands(
        const LinuxWireGuardNetworkPlan& plan) const
    {
        const auto expectedSignature = signature(plan);
        if (!expectedSignature.has_value()) {
            return std::nullopt;
        }
        OwnedContext context(library_, true);
        if (!context) {
            return std::nullopt;
        }
        const std::string command =
            "list table inet " + tableName(plan) + "\n";
        if (library_->run(context.get(), command) != 0) {
            return std::nullopt;
        }
        const auto output = library_->output(context.get());
        if (!output.has_value() || !validateRuleset(*output, plan)) {
            return std::nullopt;
        }
        // Delete by the handle read with this exact plan, never by a name
        // that a newer profile or another owner may have replaced meanwhile.
        return linuxNftablesGuardRemovalCommands(*output, tableName(plan));
    }

    [[nodiscard]] bool tableAbsent(
        const LinuxWireGuardNetworkPlan& plan) const
    {
        OwnedContext context(library_, true);
        if (!context) {
            return false;
        }
        const std::string command = "list tables inet\n";
        if (library_->run(context.get(), command) != 0) {
            return false;
        }
        const auto output = library_->output(context.get());
        if (!output.has_value()) {
            return false;
        }
        const auto document = nlohmann::json::parse(
            *output, nullptr, false);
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

std::shared_ptr<ILinuxNftablesLeakGuardApi>
makeLinuxNftablesLeakGuardApi(const bool singleSessionHandover)
{
    return std::make_shared<LinuxNftablesLeakGuardApi>(singleSessionHandover);
}

} // namespace devour::agent

#endif
