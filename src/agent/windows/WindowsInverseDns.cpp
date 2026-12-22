#include "agent/windows/WindowsInverseDns.h"
#include "agent/LocalAgentContract.h"
#include "diagnostics/DiagnosticLog.h"

#include <algorithm>
#include <array>
#include <limits>
#include <set>
#include <tuple>
#include <utility>

namespace devour::agent {
namespace {
constexpr std::size_t MaximumPacket = 65535U;
constexpr std::size_t MaximumQuestions = 1024U;
thread_local std::uint32_t publicationStage = 0U, publicationError = 0U;
std::uint16_t word(std::span<const std::uint8_t> b, std::size_t p)
{ return static_cast<std::uint16_t>((static_cast<unsigned>(b[p]) << 8U) | b[p + 1U]); }
std::uint32_t dword(std::span<const std::uint8_t> b, std::size_t p)
{ return (static_cast<std::uint32_t>(word(b, p)) << 16U) | word(b, p + 2U); }
void put(std::vector<std::uint8_t>& b, std::uint16_t n)
{ b.push_back(static_cast<std::uint8_t>(n >> 8U)); b.push_back(static_cast<std::uint8_t>(n)); }
void put32(std::vector<std::uint8_t>& b, std::uint32_t n)
{ put(b, static_cast<std::uint16_t>(n >> 16U)); put(b, static_cast<std::uint16_t>(n)); }
bool validName(std::string_view name)
{
    if (name.empty() || name.size() > 253U || name.front() == '.' || name.back() == '.') return false;
    std::size_t count = 0U;
    char previous = '.';
    for (const unsigned char c : name) {
        if (c == '.') { if (!count || count > 63U || previous == '-') return false; count = 0U; }
        else {
            if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_') || (!count && c == '-')) return false;
            ++count;
        }
        previous = static_cast<char>(c);
    }
    return count && count <= 63U && previous != '-';
}
bool nameAt(std::span<const std::uint8_t> packet, std::size_t& cursor, std::string& name)
{
    std::size_t p = cursor;
    bool jumped = false;
    std::array<std::size_t, 128U> visited{};
    std::size_t visits = 0U;
    name.clear();
    while (p < packet.size() && visits < visited.size()) {
        if (std::find(visited.begin(), visited.begin() + static_cast<std::ptrdiff_t>(visits), p) !=
            visited.begin() + static_cast<std::ptrdiff_t>(visits)) return false;
        visited[visits++] = p;
        const auto length = packet[p++];
        if ((length & 0xc0U) == 0xc0U) {
            if (p >= packet.size()) return false;
            const auto target = static_cast<std::size_t>(((length & 63U) << 8U) | packet[p++]);
            if (target >= packet.size()) return false;
            if (!jumped) cursor = p;
            jumped = true; p = target; continue;
        }
        if (length & 0xc0U) return false;
        if (!length) { if (!jumped) cursor = p; return name.empty() || validName(name); }
        if (length > 63U || p + length > packet.size()) return false;
        if (!name.empty()) name.push_back('.');
        for (unsigned i = 0U; i < length; ++i) {
            auto c = packet[p++];
            if (c >= 'A' && c <= 'Z') c = static_cast<std::uint8_t>(c + ('a' - 'A'));
            name.push_back(static_cast<char>(c));
        }
        if (name.size() > 253U) return false;
    }
    return false;
}
void putName(std::vector<std::uint8_t>& packet, std::string_view name)
{
    std::size_t start = 0U;
    while (start < name.size()) {
        const auto dot = name.find('.', start), end = dot == std::string_view::npos ? name.size() : dot;
        packet.push_back(static_cast<std::uint8_t>(end - start));
        packet.insert(packet.end(), name.begin() + static_cast<std::ptrdiff_t>(start), name.begin() + static_cast<std::ptrdiff_t>(end));
        start = end + 1U;
    }
    packet.push_back(0U);
}
struct Question { std::string name; std::uint16_t type{0U}; std::size_t end{0U}; };
std::optional<Question> question(std::span<const std::uint8_t> packet, bool response)
{
    if (packet.size() < 12U || packet.size() > MaximumPacket || word(packet, 4U) != 1U ||
        (word(packet, 2U) & 0x7800U) || ((word(packet, 2U) & 0x8000U) != (response ? 0x8000U : 0U))) return {};
    Question result; std::size_t cursor = 12U;
    if (!nameAt(packet, cursor, result.name) || !validName(result.name) || cursor + 4U > packet.size() || word(packet, cursor + 2U) != 1U) return {};
    result.type = word(packet, cursor); result.end = cursor + 4U;
    return result;
}
std::vector<std::uint8_t> failure(std::span<const std::uint8_t> query, std::uint16_t rcode = 2U)
{
    const auto q = question(query, false);
    if (!q) return {};
    std::vector<std::uint8_t> result(query.begin(), query.begin() + static_cast<std::ptrdiff_t>(q->end));
    result[2U] = static_cast<std::uint8_t>(0x80U | (query[2U] & 1U)); result[3U] = static_cast<std::uint8_t>(0x80U | rcode);
    std::fill(result.begin() + 6, result.begin() + 12, 0U);
    return result;
}
struct Record {
    std::string owner;
    std::uint16_t type{0U};
    std::uint32_t ttl{0U};
    bool answerSection{false};
    std::optional<WireGuardIpPrefix> prefix;
    std::string alias;
    std::vector<WireGuardIpPrefix> hints;
    std::size_t ttlOffset{0U};
};
struct Parsed { std::vector<Record> records; std::uint16_t rcode{0U}; bool truncated{false}; std::uint32_t negativeTtl{300U}; };
bool usable(const WireGuardIpAddress& address)
{
    const auto& b = address.bytes;
    if (address.family == WireGuardAddressFamily::Ipv4)
        return b[0] != 0U && b[0] != 127U && b[0] < 224U && !(b[0] == 169U && b[1] == 254U);
    const bool zeroPrefix = std::all_of(b.begin(), b.begin() + 15, [](auto n) { return n == 0U; });
    const bool mapped = std::all_of(b.begin(), b.begin() + 10, [](auto n) { return n == 0U; }) && b[10] == 255U && b[11] == 255U;
    return !(zeroPrefix && b[15] <= 1U) && !mapped && b[0] != 255U && !(b[0] == 254U && (b[1] & 0xc0U) == 0x80U);
}
bool readServiceBindingHints(std::span<const std::uint8_t> packet, std::size_t cursor,
    const std::size_t end, std::vector<WireGuardIpPrefix>& hints)
{
    if (end - cursor < 3U) return false;
    cursor += 2U;
    std::string target;
    if (!nameAt(packet, cursor, target) || cursor > end) return false;
    // RFC 9460 clients ignore AliasMode parameters. Guard any hints we pass
    // through in either mode, including for clients that consume them.
    int previous = -1;
    while (cursor < end) {
        if (end - cursor < 4U) return false;
        const auto key = word(packet, cursor), length = word(packet, cursor + 2U);
        cursor += 4U;
        if (key <= previous || length > end - cursor) return false;
        previous = key;
        if (key == 4U || key == 6U) {
            const auto width = key == 4U ? 4U : 16U;
            if (!length || length % width) return false;
            for (std::size_t offset = cursor; offset < cursor + length; offset += width) {
                WireGuardIpPrefix prefix{.address = {.family = key == 4U ? WireGuardAddressFamily::Ipv4 :
                    WireGuardAddressFamily::Ipv6}, .prefixLength = static_cast<std::uint8_t>(width * 8U)};
                std::copy_n(packet.begin() + static_cast<std::ptrdiff_t>(offset), width, prefix.address.bytes.begin());
                if (!usable(prefix.address)) return false;
                hints.push_back(prefix);
            }
        }
        cursor += length;
    }
    return true;
}

std::optional<Parsed> parse(std::span<const std::uint8_t> response, std::span<const std::uint8_t> query,
    const bool inspectServiceBindings = false)
{
    const auto wanted = question(query, false), q = question(response, true);
    if (!wanted || !q || word(response, 0U) != word(query, 0U) || q->name != wanted->name || q->type != wanted->type) return {};
    Parsed result; result.rcode = word(response, 2U) & 15U; result.truncated = (word(response, 2U) & 0x200U) != 0U;
    if (result.truncated) return result;
    const auto count = static_cast<unsigned>(word(response, 6U)) + word(response, 8U) + word(response, 10U);
    if (count > 1024U) return {};
    std::size_t cursor = q->end;
    for (unsigned i = 0U; i < count; ++i) {
        Record record;
        record.answerSection = i < word(response, 6U);
        if (!nameAt(response, cursor, record.owner) || cursor + 10U > response.size()) return {};
        record.type = word(response, cursor); const auto klass = word(response, cursor + 2U);
        record.ttlOffset = cursor + 4U;
        record.ttl = dword(response, record.ttlOffset); const auto size = word(response, cursor + 8U); cursor += 10U;
        if (cursor + size > response.size()) return {};
        if (klass == 1U && (record.type == 1U || record.type == 28U)) {
            const auto expected = record.type == 1U ? 4U : 16U;
            if (size != expected) return {};
            WireGuardIpPrefix prefix{.address = {.family = record.type == 1U ? WireGuardAddressFamily::Ipv4 : WireGuardAddressFamily::Ipv6},
                .prefixLength = static_cast<std::uint8_t>(record.type == 1U ? 32U : 128U)};
            std::copy_n(response.begin() + static_cast<std::ptrdiff_t>(cursor), expected, prefix.address.bytes.begin());
            if (!usable(prefix.address)) return {};
            record.prefix = prefix;
        } else if (inspectServiceBindings && klass == 1U && (record.type == 64U || record.type == 65U)) {
            if (!readServiceBindingHints(response, cursor, cursor + size, record.hints)) return {};
        } else if (klass == 1U && record.type == 5U) {
            auto aliasCursor = cursor;
            if (!nameAt(response, aliasCursor, record.alias) || aliasCursor != cursor + size || !validName(record.alias)) return {};
        } else if (klass == 1U && record.type == 6U) {
            auto soaCursor = cursor; std::string ignored;
            if (!nameAt(response, soaCursor, ignored) || !nameAt(response, soaCursor, ignored) || soaCursor + 20U != cursor + size) return {};
            result.negativeTtl = std::min(result.negativeTtl, std::min(record.ttl, dword(response, soaCursor + 16U)));
        }
        if (record.prefix || !record.alias.empty() || !record.hints.empty()) result.records.push_back(std::move(record));
        cursor += size;
    }
    if (cursor != response.size() || (inspectServiceBindings && result.rcode != 0U &&
            std::ranges::any_of(result.records, [](const auto& row) { return row.prefix || !row.hints.empty(); })))
        return {};
    return result;
}
std::vector<std::uint8_t> makeQuery(std::string_view name, std::uint16_t type, std::uint16_t id)
{
    std::vector<std::uint8_t> q; put(q, id); put(q, 0x100U); put(q, 1U); put(q, 0U); put(q, 0U); put(q, 0U);
    putName(q, name); put(q, type); put(q, 1U); return q;
}
bool sameQuestion(std::span<const std::uint8_t> a, std::span<const std::uint8_t> b)
{
    const auto first = question(a, false), second = question(b, false);
    return first && second && first->name == second->name && first->type == second->type;
}
std::vector<std::uint8_t> combined(std::span<const std::uint8_t> query, const Question& q, const std::vector<Record>& records)
{
    if (records.size() > MaximumWindowsInverseDnsAddresses + 16U) return {};
    auto result = failure(query, 0U);
    const auto count = static_cast<std::uint16_t>(records.size()); result[6] = static_cast<std::uint8_t>(count >> 8U); result[7] = static_cast<std::uint8_t>(count);
    for (const auto& record : records) {
        putName(result, record.owner); put(result, record.type); put(result, 1U); put32(result, record.ttl);
        if (record.prefix) {
            const auto size = record.prefix->address.family == WireGuardAddressFamily::Ipv4 ? 4U : 16U;
            put(result, static_cast<std::uint16_t>(size)); result.insert(result.end(), record.prefix->address.bytes.begin(), record.prefix->address.bytes.begin() + size);
        } else {
            std::vector<std::uint8_t> alias; putName(alias, record.alias); put(result, static_cast<std::uint16_t>(alias.size())); result.insert(result.end(), alias.begin(), alias.end());
        }
        if (result.size() > MaximumPacket) return {};
    }
    (void)q; return result;
}
} // namespace

void windowsInverseDnsSetPublicationFailure(const std::uint32_t stage, const std::uint32_t error) noexcept
{ publicationStage = stage; publicationError = error; }
bool windowsInverseDnsOwnsRule(const std::wstring_view marker) noexcept
{ return marker == L"DevourInverseDnsV1"; }
std::vector<std::uint8_t> windowsInverseDnsHealthQuery(const std::uint16_t id, const std::string_view name)
{ return makeQuery(name, 1U, id); }
bool windowsInverseDnsHealthAnswer(const std::span<const std::uint8_t> query,
    const std::span<const std::uint8_t> answer, const WindowsInverseDnsReason reason)
{
    const auto parsed = parse(answer, query);
    if (reason == WindowsInverseDnsReason::PolicyDenied && parsed && !parsed->truncated && parsed->rcode == 3U &&
        word(answer, 6U) == 0U && word(answer, 8U) == 0U && word(answer, 10U) == 0U) return true;
    return parsed && parsed->rcode == 0U && !parsed->truncated &&
        std::ranges::any_of(parsed->records, [](const auto& record) {
            return record.answerSection && record.type == 1U && record.prefix.has_value();
        });
}
bool WindowsInverseDnsReloadFence::afterRulesUpdate(const bool changed, const bool forceReload,
    const std::function<bool()>& reload)
{
    if (!changed && !forceReload && !pending_.load()) return true;
    pending_.store(true);
    if (!reload || !reload()) return false;
    pending_.store(false);
    return true;
}

bool windowsInverseDnsMatches(std::string_view name, std::span<const std::string> domains) noexcept
{
    for (const auto& domain : domains) if (name == domain || (name.size() > domain.size() &&
        name[name.size() - domain.size() - 1U] == '.' && name.ends_with(domain))) return true;
    return false;
}
bool windowsInverseDnsBindingMatches(const WindowsInverseDnsNetwork& network, std::uint64_t observedLuid,
    std::uint32_t observedIndex, const WireGuardIpAddress& source) noexcept
{
    return network.interfaceLuid && network.interfaceLuid == observedLuid && network.interfaceIndex &&
        network.interfaceIndex == observedIndex && std::find(network.sourceAddresses.begin(), network.sourceAddresses.end(), source) != network.sourceAddresses.end();
}
WindowsInverseDnsController::WindowsInverseDnsController(std::shared_ptr<IWindowsInverseDnsBackend> backend,
    Protect protect, Diagnostic diagnostic, PublishRoutingAnswers publishRoutingAnswers, BlockRoutingName blockRoutingName)
    : backend_(std::move(backend)), protect_(std::move(protect)), diagnostic_(std::move(diagnostic)),
      publishRoutingAnswers_(std::move(publishRoutingAnswers)), blockRoutingName_(std::move(blockRoutingName)) { }
bool WindowsInverseDnsController::setDomains(const std::vector<std::string>& domains, const bool ipv4Only)
{
    if (domains.size() > MaximumSplitTunnelDomains) return false;
    std::set<std::string> unique;
    for (const auto& domain : domains) if (!validName(domain) || !unique.insert(domain).second) return false;
    if ((ipv4Only || ipv4Only_) && (domains_ != domains || ipv4Only_ != ipv4Only)) learned_.clear();
    domains_ = domains;
    ipv4Only_ = ipv4Only;
    routingRules_ = false;
    std::erase_if(observations_, [&](const auto& observation) {
        const auto q = question(observation.query, false); return !q || !windowsInverseDnsMatches(q->name, domains_);
    });
    return true;
}
bool WindowsInverseDnsController::setRoutingRules()
{
    if (!publishRoutingAnswers_) return false;
    domains_.clear();
    observations_.clear();
    learned_.clear();
    ipv4Only_ = false;
    routingRules_ = true;
    nextRoutingExpirySweep_ = {};
    return true;
}
void WindowsInverseDnsController::setNetwork(std::optional<WindowsInverseDnsNetwork> network)
{
    if (network && (!network->interfaceIndex || network->interfaceIndex > 0xffffffU || !network->interfaceLuid ||
        network->sourceAddresses.empty() || network->sourceAddresses.size() > MaximumWireGuardInterfaceAddresses ||
        network->dnsServers.empty() || network->dnsServers.size() > 4U ||
        std::any_of(network->sourceAddresses.begin(), network->sourceAddresses.end(), [](const auto& ip) { return !usable(ip); }) ||
        std::any_of(network->dnsServers.begin(), network->dnsServers.end(), [](const auto& ip) { return !usable(ip); }))) network.reset();
    if (network != network_) for (auto& observation : observations_) observation.refreshAt = WindowsInverseDnsTime{};
    network_ = std::move(network);
}
void WindowsInverseDnsController::setLanNamespace(std::optional<WindowsInverseDnsLanNamespace> lan)
{ lan_ = std::move(lan); }
void WindowsInverseDnsController::primeDomains(WindowsInverseDnsTime now)
{
    for (const auto& domain : domains_) for (const auto type : {1U, 28U}) {
        if (ipv4Only_ && type == 28U) continue;
        auto request = makeQuery(domain, static_cast<std::uint16_t>(type), static_cast<std::uint16_t>(observations_.size() + 1U));
        if (std::none_of(observations_.begin(), observations_.end(), [&](const auto& observation) { return sameQuestion(observation.query, request); }) &&
            observations_.size() < MaximumQuestions) observations_.push_back({std::move(request), now});
    }
}
std::vector<std::uint8_t> WindowsInverseDnsController::answer(std::span<const std::uint8_t> query, WindowsInverseDnsTime now,
    bool tcp, bool ownProbe)
{
    return resolve(query, now, true, tcp, ownProbe);
}
std::vector<std::uint8_t> WindowsInverseDnsController::resolve(std::span<const std::uint8_t> query, WindowsInverseDnsTime now,
    bool observe, bool tcp, bool ownProbe)
{
    const auto started = std::chrono::steady_clock::now();
    const auto q = question(query, false);
    WindowsInverseDnsDiagnostic detail;
    if (q) detail.questionType = q->type;
    if (network_) { detail.interfaceIndex = network_->interfaceIndex; detail.interfaceLuid = network_->interfaceLuid; }
    const auto finish = [&](std::vector<std::uint8_t> response, WindowsInverseDnsReason reason,
                            const std::uint32_t stage) {
        const bool ok = reason == WindowsInverseDnsReason::Answered || reason == WindowsInverseDnsReason::SuppressedType ||
            reason == WindowsInverseDnsReason::PolicyDenied;
        detail.reason = reason; detail.stage = stage;
        if (!routingRules_) detail.addressCount = static_cast<std::uint32_t>(learned_.size());
        // Two healthy probes every three seconds would be the whole idle log.
        if (ownProbe && ok) { lastDiagnostic_ = detail; return response; }
        if (diagnosticCount_ == 0U || now < diagnosticWindow_ || now - diagnosticWindow_ >= std::chrono::seconds(10)) {
            diagnosticWindow_ = now; diagnosticCount_ = 0U;
        }
        detail.suppressedRecords = suppressedDiagnostics_;
        lastDiagnostic_ = detail;
        // At most eight query records in any fixed ten-second window. A busy
        // local caller cannot flood the shared sink; the next row reports loss.
        if (diagnosticCount_ < 8U) {
            ++diagnosticCount_; suppressedDiagnostics_ = 0U;
            if (diagnostic_) diagnostic_(detail);
            else diagnostics::record(ok ? diagnostics::Event::ConnectPhase : diagnostics::Event::RuntimeFailure, {
                {diagnostics::Field::Operation, 120U}, {diagnostics::Field::NativeSubstep, static_cast<std::uint32_t>(reason)},
                {diagnostics::Field::ProbeStage, stage}, {diagnostics::Field::Error, detail.upstreamRcode},
                {diagnostics::Field::SystemError, detail.exchange.error}, {diagnostics::Field::ProbeResolver, detail.exchange.resolver},
                {diagnostics::Field::UdpFailureStage, detail.exchange.stage}, {diagnostics::Field::Protocol, detail.exchange.tcp ? 6U : 17U},
                {diagnostics::Field::WalPhase, detail.publicationStage}, {diagnostics::Field::ApiError, detail.publicationError},
                {diagnostics::Field::Configured, detail.questionType}, {diagnostics::Field::Count, detail.addressCount},
                {diagnostics::Field::InterfaceIndex, detail.interfaceIndex}, {diagnostics::Field::InterfaceLuid, detail.interfaceLuid},
                {diagnostics::Field::RetryAttempt, detail.suppressedRecords},
                {diagnostics::Field::Success, ok},
            });
        } else if (suppressedDiagnostics_ != std::numeric_limits<std::uint32_t>::max()) ++suppressedDiagnostics_;
        return response;
    };
    const auto refuse = [&](const WindowsInverseDnsReason reason, const std::uint32_t stage) {
        return finish(failure(query), reason, stage);
    };
    if (!q) return finish({}, WindowsInverseDnsReason::MalformedQuery, 1U);
    // Signal that the system resolver applies name policy to Firefox's
    // automatic DNS-over-HTTPS mode without querying an upstream resolver.
    if (routingRules_ && q->name == "use-application-dns.net")
        return finish(failure(query, 3U), WindowsInverseDnsReason::Answered, 5U);
    if (!routingRules_ && !windowsInverseDnsMatches(q->name, domains_))
        return finish(failure(query, 5U), WindowsInverseDnsReason::UnselectedName, 1U);
    if (!network_) return routingRules_ ? finish({}, WindowsInverseDnsReason::NoNetwork, 1U) :
        refuse(WindowsInverseDnsReason::NoNetwork, 1U);
    if (!backend_ || (!routingRules_ && !protect_)) return refuse(WindowsInverseDnsReason::Unavailable, 1U);
    const bool lanQuery = routingRules_ && lan_ && windowsInverseDnsMatches(q->name, lan_->suffixes);
    const auto nameBlocked = [&] { return routingRules_ && blockRoutingName_ && blockRoutingName_(q->name, lanQuery); };
    const auto nameBlockedWithoutAnswer = [&] { return blockRoutingName_ && blockRoutingName_(q->name, true); };
    const auto policyDenial = [&](const std::uint32_t stage) {
        return finish(failure(query, 3U), WindowsInverseDnsReason::PolicyDenied, stage);
    };
    if (nameBlocked()) return policyDenial(1U);
    auto publicationRefusal = WindowsInverseDnsReason::PublicationFailure;
    auto publicationStatus = WindowsRoutingDnsPublication::Status::Failed;
    std::vector<WireGuardIpPrefix> denied;
    const auto publicationFailure = [&] {
        if (publicationStatus == WindowsRoutingDnsPublication::Status::Blocked)
            return policyDenial(4U);
        // Mixed packets with opaque RDATA cannot be safely shortened without
        // rewriting compression pointers and invalidating signed RRsets.
        if (publicationStatus == WindowsRoutingDnsPublication::Status::Suppressed)
            return finish(failure(query, 0U), WindowsInverseDnsReason::SuppressedType, 4U);
        return refuse(publicationRefusal, 4U);
    };
    const auto publish = [&](std::vector<WindowsRoutingDnsAddress>& addresses, const bool allowPartial) {
        if (addresses.empty()) return true;
        const auto byObservation = [](const auto& address) {
            return std::tie(address.prefix.address.family, address.prefix.address.bytes,
                address.allowDirect, address.allowProxy);
        };
        std::ranges::sort(addresses, [&](const auto& a, const auto& b) {
            if (byObservation(a) == byObservation(b)) return a.ttl > b.ttl;
            return byObservation(a) < byObservation(b);
        });
        const auto duplicates = std::ranges::unique(addresses, {}, byObservation);
        addresses.erase(duplicates.begin(), duplicates.end());
        // Keep a single DNS packet from evicting addresses in its own answer.
        // Session pressure is handled independently by the publisher's LRU.
        if (addresses.size() > MaximumWindowsInverseDnsAddresses) {
            publicationRefusal = WindowsInverseDnsReason::AddressCapacity;
            return false;
        }
        detail.addressCount = static_cast<std::uint32_t>(addresses.size());
        windowsInverseDnsSetPublicationFailure(0U);
        const auto observed = now + (std::chrono::steady_clock::now() - started);
        auto result = publishRoutingAnswers_(q->name, addresses, observed, network_->interfaceLuid, allowPartial);
        publicationStatus = result.status;
        denied = std::move(result.denied);
        if (result.status != WindowsRoutingDnsPublication::Status::Published) {
            detail.publicationStage = publicationStage; detail.publicationError = publicationError;
            return false;
        }
        detail.publicationStage = 20U;
        return true;
    };
    const auto publishPacket = [&](const Parsed& packet, std::vector<std::uint8_t>& wire, const bool lan) {
        std::vector<WindowsRoutingDnsAddress> addresses;
        if (packet.rcode != 0U) return true;
        for (const auto& record : packet.records) {
            if (!record.prefix && record.hints.empty()) continue;
            const auto ttl = std::min(record.ttl, MaximumWindowsRoutingDnsTtl);
            for (unsigned byte = 0U; byte < 4U; ++byte)
                wire[record.ttlOffset + byte] = static_cast<std::uint8_t>(ttl >> (24U - 8U * byte));
            if (record.prefix) addresses.push_back({*record.prefix, ttl,
                !lan && record.answerSection && record.owner == q->name, !lan});
            for (const auto& hint : record.hints) addresses.push_back({hint, ttl,
                !lan && record.answerSection && record.owner == q->name, !lan});
        }
        if (addresses.empty() && nameBlockedWithoutAnswer()) {
            publicationStatus = WindowsRoutingDnsPublication::Status::Blocked;
            return false;
        }
        return publish(addresses, false);
    };
    backend_->beginQuery();
    // Exclude has IPv4 route/permit authority. Do not hand out IPv6 or
    // non-address alias/hint data which could take an unbypassed path.
    if (ipv4Only_ && q->type != 1U) return finish(failure(query, 0U), WindowsInverseDnsReason::SuppressedType, 1U);
    // HTTPS/SVCB can carry address hints and alternate names outside ordinary
    // A/AAAA resolution. NODATA makes clients use the guarded address path.
    if (!routingRules_ && (q->type == 5U || q->type == 64U || q->type == 65U))
        return finish(failure(query, 0U), WindowsInverseDnsReason::SuppressedType, 1U);
    const auto& upstream = lanQuery ? lan_->network : *network_;
    auto exchange = [&](std::span<const std::uint8_t> request) {
        auto response = backend_->exchange(upstream, request, routingRules_ && tcp);
        const auto first = parse(response, request);
        if (first && first->truncated && (!routingRules_ || !tcp)) response = backend_->exchange(upstream, request, true);
        detail.exchange = backend_->lastExchangeStatus();
        if (response.size() >= 4U) detail.upstreamRcode = word(response, 2U) & 15U;
        return response;
    };
    auto response = exchange(query);
    auto parsed = parse(response, query, routingRules_);
    if (response.empty()) return routingRules_ ? finish({}, WindowsInverseDnsReason::UpstreamFailure, 2U) :
        refuse(WindowsInverseDnsReason::UpstreamFailure, 2U);
    if (!parsed || parsed->truncated) return lanQuery ? finish({}, WindowsInverseDnsReason::InvalidResponse, 2U) :
        refuse(WindowsInverseDnsReason::InvalidResponse, 3U);
    // Keep offsets and opaque RDATA intact for non-address records, including
    // CNAME, DNSSEC and negative answers. Guard any glue and hints in-band.
    if (routingRules_ && ((q->type != 1U && q->type != 28U) || (lanQuery && parsed->rcode != 0U))) {
        if (nameBlocked()) return policyDenial(5U);
        if (!publishPacket(*parsed, response, lanQuery)) return publicationFailure();
        return finish(std::move(response), WindowsInverseDnsReason::Answered, 5U);
    }
    if (parsed->rcode != 0U && parsed->rcode != 3U) return refuse(WindowsInverseDnsReason::UpstreamRcode, 2U);
    const auto containsAddress = [](const Parsed& packet) {
        return std::ranges::any_of(packet.records, [](const auto& record) { return record.prefix.has_value(); });
    };
    if (parsed->rcode == 3U && containsAddress(*parsed))
        return refuse(WindowsInverseDnsReason::InvalidResponse, 3U);
    const bool addressQuestion = q->type == 1U || q->type == 28U || q->type == 255U;
    std::vector<Record> selected;
    std::string current = q->name;
    std::set<std::string> visited;
    std::uint32_t ttl = parsed->negativeTtl;
    bool completed = false;
    for (unsigned hop = 0U; hop < 16U; ++hop) {
        if (!visited.insert(current).second) return refuse(WindowsInverseDnsReason::AliasFailure, 3U);
        bool found = false;
        for (const auto& record : parsed->records) if (record.owner == current && record.prefix && addressQuestion &&
            (!routingRules_ || (record.answerSection && record.type == q->type)) &&
            (!ipv4Only_ || record.prefix->address.family == WireGuardAddressFamily::Ipv4)) {
            selected.push_back(record); ttl = std::min(ttl, record.ttl); found = true;
        }
        if (found || parsed->rcode == 3U) { completed = true; break; }
        const auto alias = std::find_if(parsed->records.begin(), parsed->records.end(), [&](const auto& r) {
            return r.owner == current && !r.alias.empty() && (!routingRules_ || r.answerSection);
        });
        if (alias == parsed->records.end()) { completed = true; break; }
        selected.push_back(*alias); ttl = std::min(ttl, alias->ttl); current = alias->alias;
        if (q->type != 1U && q->type != 28U && q->type != 255U) { completed = true; break; }
        if (std::any_of(parsed->records.begin(), parsed->records.end(), [&](const auto& r) {
            return r.owner == current && (!routingRules_ || (r.answerSection && (!r.prefix || r.type == q->type)));
        })) continue;
        // Let the client resolve a LAN alias target absent from this packet
        // under its own namespace rules, as with the original LAN reply.
        if (lanQuery) { completed = true; break; }
        const auto follow = makeQuery(current, q->type, static_cast<std::uint16_t>(word(query, 0U) + hop + 1U));
        auto nextResponse = exchange(follow); auto next = parse(nextResponse, follow);
        if (!next || next->truncated) return refuse(WindowsInverseDnsReason::AliasFailure, nextResponse.empty() ? 2U : 3U);
        if (next->rcode != 0U) {
            if (!routingRules_ || next->rcode != 3U) return refuse(WindowsInverseDnsReason::AliasFailure, 3U);
            if (containsAddress(*next)) return refuse(WindowsInverseDnsReason::InvalidResponse, 3U);
        }
        parsed = std::move(next);
    }
    if (!completed) return refuse(WindowsInverseDnsReason::AliasFailure, 3U);
    const bool aliases = std::any_of(selected.begin(), selected.end(), [](const auto& r) { return !r.alias.empty(); });
    const bool addresses = std::any_of(selected.begin(), selected.end(), [](const auto& r) { return r.prefix.has_value(); });
    if (aliases && !addressQuestion) return refuse(WindowsInverseDnsReason::AliasFailure, 3U);
    if (routingRules_) {
        if (nameBlocked()) return policyDenial(5U);
        // A verified alias target can legitimately have no address records.
        if (!addresses) {
            if (parsed->rcode == 3U)
                return finish(failure(query, 3U), WindowsInverseDnsReason::Answered, 5U);
            if (nameBlockedWithoutAnswer()) return policyDenial(5U);
            if (!lanQuery || !aliases)
                return finish(failure(query, parsed->rcode), WindowsInverseDnsReason::Answered, 5U);
        }
        std::vector<WindowsRoutingDnsAddress> hosts;
        for (auto& record : selected) {
            record.ttl = std::min(record.ttl, MaximumWindowsRoutingDnsTtl);
            if (record.prefix) hosts.push_back({*record.prefix, record.ttl, !lanQuery, !lanQuery});
        }
        auto encoded = combined(query, *q, selected);
        if (encoded.empty()) return refuse(WindowsInverseDnsReason::EncodingFailure, 5U);
        if (!publish(hosts, true)) return publicationFailure();
        if (!denied.empty()) {
            std::erase_if(selected, [&](const auto& record) {
                return record.prefix && std::ranges::find(denied, *record.prefix) != denied.end();
            });
            if (std::ranges::none_of(selected, [](const auto& record) { return record.prefix.has_value(); }))
                return policyDenial(4U);
            encoded = combined(query, *q, selected);
            if (encoded.empty()) return refuse(WindowsInverseDnsReason::EncodingFailure, 5U);
        }
        return finish(std::move(encoded), WindowsInverseDnsReason::Answered, 5U);
    }
    if (aliases && !addresses) return refuse(WindowsInverseDnsReason::AliasFailure, 3U);
    auto learned = learned_;
    for (const auto& record : selected) if (record.prefix && std::find(learned.begin(), learned.end(), *record.prefix) == learned.end()) learned.push_back(*record.prefix);
    // Non-address questions (for example MX) can legitimately return address
    // records in Additional. Every address that leaves this proxy is guarded.
    if (!addressQuestion) for (const auto& record : parsed->records) if (record.prefix &&
        std::find(learned.begin(), learned.end(), *record.prefix) == learned.end()) learned.push_back(*record.prefix);
    if (learned.size() > MaximumWindowsInverseDnsAddresses) return refuse(WindowsInverseDnsReason::AddressCapacity, 4U);
    windowsInverseDnsSetPublicationFailure(0U);
    if (!protect_(learned)) {
        detail.publicationStage = publicationStage; detail.publicationError = publicationError;
        return refuse(WindowsInverseDnsReason::PublicationFailure, 4U);
    }
    detail.publicationStage = 20U;
    learned_ = std::move(learned);
    // The protect callback has completed before any address reaches the client.
    if (observe) {
        auto prior = std::find_if(observations_.begin(), observations_.end(), [&](const auto& o) { return sameQuestion(o.query, query); });
        const auto at = now + std::chrono::seconds(std::max(1U, ttl));
        if (prior != observations_.end()) prior->refreshAt = at;
        else if (observations_.size() < MaximumQuestions) observations_.push_back({{query.begin(), query.end()}, at});
        else return refuse(WindowsInverseDnsReason::ObservationCapacity, 4U);
    }
    // Re-encode address replies: unselected Additional records cannot poison
    // the Windows cache, and both A and AAAA data for a selected owner have
    // passed the same guard transaction, regardless of the requested type.
    if (addressQuestion && parsed->rcode == 0U && (aliases || addresses || !parsed->records.empty())) {
        auto encoded = combined(query, *q, selected);
        return encoded.empty() ? refuse(WindowsInverseDnsReason::EncodingFailure, 5U) :
            finish(std::move(encoded), WindowsInverseDnsReason::Answered, 5U);
    }
    return finish(ipv4Only_ ? failure(query, parsed->rcode) : std::move(response), WindowsInverseDnsReason::Answered, 5U);
}
void WindowsInverseDnsController::refresh(WindowsInverseDnsTime now)
{
    if (!network_) return;
    if (routingRules_) {
        if (now >= nextRoutingExpirySweep_) {
            nextRoutingExpirySweep_ = now + std::chrono::seconds(1);
            (void)publishRoutingAnswers_({}, {}, now, network_->interfaceLuid, true);
        }
        return;
    }
    // Work on copies because a successful resolution reschedules the same row.
    std::vector<std::vector<std::uint8_t>> due;
    for (auto& o : observations_) if (o.refreshAt <= now && due.size() < 4U) { due.push_back(o.query); o.refreshAt = now + std::chrono::seconds(5); }
    for (const auto& query : due) (void)resolve(query, now, true);
}
void WindowsInverseDnsController::resetAfterDisarm()
{ domains_.clear(); observations_.clear(); learned_.clear(); network_.reset(); lan_.reset(); ipv4Only_ = false; routingRules_ = false; }
} // namespace devour::agent
